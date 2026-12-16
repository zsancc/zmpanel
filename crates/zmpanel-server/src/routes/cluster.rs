use axum::{
    Json,
    body::Body,
    extract::{Path, Query, State, WebSocketUpgrade},
    http::{HeaderValue, StatusCode, header},
    response::Response,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tokio_util::io::ReaderStream;
use uuid::Uuid;
use zmpanel_core::{
    ApiResponse, AppError, ClusterJobRecord, ClusterLinkConfig, ClusterLinkStatus,
    ClusterNodeRecord, DownloadProxyConfig, MasterBackupRecord, MasterToAgentMsg, NotifyConfig,
    PanelTlsConfig, PanelTlsStatus, ProxyTestResult, UpdateManifest,
};

use crate::auth::{AuthUser, generate_alnum, generate_random_token, sha256_hex};
use crate::cluster;
use crate::error::ServerResult;
use crate::notify;
use crate::state::AppState;
use crate::updater;

#[derive(Debug, Deserialize)]
pub struct AgentWsQuery {
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub token: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateNodeRequest {
    pub name: String,
    pub group_name: Option<String>,
    pub panel_url: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateNodeRequest {
    pub name: String,
    pub group_name: Option<String>,
    pub panel_url: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct CreateNodeResponse {
    pub node: ClusterNodeRecord,
    pub node_token: String,
    pub agent_ws_path: String,
    pub github_proxy_prefix: String,
}

#[derive(Debug, Deserialize)]
pub struct BatchExecRequest {
    pub node_ids: Vec<String>,
    pub command: String,
}

#[derive(Debug, Deserialize)]
pub struct BatchUpdateSoftwareRequest {
    pub node_ids: Vec<String>,
    pub package: String, // nginx / redis / postgresql / system-security
}

#[derive(Debug, Deserialize)]
pub struct BatchSelfUpdateRequest {
    pub node_ids: Vec<String>,
    #[serde(default)]
    pub download_url: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub target_version: String,
    #[serde(default)]
    pub auto_official: bool,
}

#[derive(Debug, Deserialize)]
pub struct PullBackupRequest {
    pub name: Option<String>,
    pub include_websites: Option<bool>,
    pub include_docker: Option<bool>,
    pub include_ssl: Option<bool>,
    pub include_panel_db: Option<bool>,
    pub custom_dirs: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
pub struct PushRestoreRequest {
    pub target_node_id: String,
    pub restore_dir: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CheckUpdateRequest {
    #[serde(default)]
    pub manifest_url: String,
}

#[derive(Debug, Deserialize)]
pub struct ApplySelfUpdateRequest {
    pub download_url: String,
    pub sha256: String,
    pub target_version: String,
}

/// Outbound Agent reverse WebSocket endpoint (authenticated by node_id + node_token hash).
/// Returns stealth 404 on invalid/missing token or non-WS probe so scanners cannot fingerprint `/api/agent/ws`.
pub async fn agent_ws(
    State(state): State<AppState>,
    query_res: Result<Query<AgentWsQuery>, axum::extract::rejection::QueryRejection>,
    ws_res: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> ServerResult<Response> {
    use axum::response::IntoResponse;

    let stealth_404 = || {
        (
            StatusCode::NOT_FOUND,
            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
            "404 Not Found",
        )
            .into_response()
    };

    let Ok(Query(query)) = query_res else {
        return Ok(stealth_404());
    };
    let nid = query.node_id.trim();
    let tok = query.token.trim();
    if nid.is_empty() || tok.is_empty() {
        return Ok(stealth_404());
    }
    let token_hash = sha256_hex(tok);
    let verified = state.db.verify_cluster_node_token(nid, &token_hash)?;
    if verified.is_none() {
        return Ok(stealth_404());
    }
    let Ok(ws) = ws_res else {
        return Ok(stealth_404());
    };
    let node_id = nid.to_string();
    Ok(ws.on_upgrade(move |socket| cluster::handle_agent_socket(state, node_id, socket)))
}

pub async fn list_nodes(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> ServerResult<Json<ApiResponse<Vec<ClusterNodeRecord>>>> {
    let mut nodes = state.db.list_cluster_nodes()?;
    for n in &mut nodes {
        n.status = if state.cluster.is_online(&n.id) {
            "online".to_string()
        } else {
            "offline".to_string()
        };
    }
    Ok(Json(ApiResponse::success(nodes)))
}

pub async fn create_node(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<CreateNodeRequest>,
) -> ServerResult<Json<ApiResponse<CreateNodeResponse>>> {
    let name = payload.name.trim().to_string();
    if name.is_empty() {
        return Err(AppError::BadRequest("节点名称不能为空".to_string()).into());
    }
    let id = format!("node_{}", generate_alnum(8));
    let raw_token = generate_random_token(24);
    let token_hash = sha256_hex(&raw_token);
    let group_name = payload
        .group_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "默认分组".to_string());

    let panel_url = payload
        .panel_url
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .unwrap_or_default();
    if !panel_url.is_empty()
        && !panel_url.starts_with("http://")
        && !panel_url.starts_with("https://")
    {
        return Err(AppError::BadRequest(
            "独立面板直连地址需以 http:// 或 https:// 开头".to_string(),
        )
        .into());
    }

    let node = state
        .db
        .create_cluster_node(&id, &name, &group_name, &token_hash, &panel_url)?;
    // Entry-independent WS path so rotating Web UI security_entry never breaks existing NAT Agents
    let agent_ws_path = "/api/agent/ws".to_string();

    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "cluster.node_create",
        &node.name,
        &format!("id={}", node.id),
    );
    let github_proxy_prefix = updater::load_proxy_config(&state.db).github_proxy_prefix;
    Ok(Json(ApiResponse::success(CreateNodeResponse {
        node,
        node_token: raw_token,
        agent_ws_path,
        github_proxy_prefix,
    })))
}

pub async fn update_node(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    Json(payload): Json<UpdateNodeRequest>,
) -> ServerResult<Json<ApiResponse<ClusterNodeRecord>>> {
    let existing = state
        .db
        .get_cluster_node(&id)?
        .ok_or_else(|| AppError::NotFound("节点不存在".to_string()))?;
    let name = payload.name.trim().to_string();
    if name.is_empty() {
        return Err(AppError::BadRequest("节点名称不能为空".to_string()).into());
    }
    let group_name = payload
        .group_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(existing.group_name);
    let panel_url = payload
        .panel_url
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .unwrap_or(existing.panel_url);
    if !panel_url.is_empty()
        && !panel_url.starts_with("http://")
        && !panel_url.starts_with("https://")
    {
        return Err(AppError::BadRequest(
            "独立面板直连地址需以 http:// 或 https:// 开头".to_string(),
        )
        .into());
    }
    state
        .db
        .update_cluster_node_meta(&id, &name, &group_name, &panel_url)?;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "cluster.node_update",
        &name,
        &format!("id={}, group={}", id, group_name),
    );
    let mut updated = state
        .db
        .get_cluster_node(&id)?
        .ok_or_else(|| AppError::NotFound("节点不存在".to_string()))?;
    updated.status = if state.cluster.is_online(&updated.id) {
        "online".to_string()
    } else {
        "offline".to_string()
    };
    Ok(Json(ApiResponse::success(updated)))
}

pub async fn get_cluster_link(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> ServerResult<Json<ApiResponse<ClusterLinkStatus>>> {
    Ok(Json(ApiResponse::success(state.link.status(&state.db))))
}

pub async fn save_cluster_link(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<ClusterLinkConfig>,
) -> ServerResult<Json<ApiResponse<ClusterLinkStatus>>> {
    let saved = cluster::save_cluster_link_config(&state.db, payload)?;
    state.link.reload(state.clone());
    let detail = if saved.enabled {
        format!(
            "enabled=true, master={}, backup={}, scope={}",
            saved.master_url,
            if saved.backup_master_url.is_empty() {
                "(无)"
            } else {
                &saved.backup_master_url
            },
            saved.access_scope
        )
    } else {
        "已断开并关闭上级主控接入".to_string()
    };
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "cluster.link_update",
        "upstream_master",
        &detail,
    );
    Ok(Json(ApiResponse::success(state.link.status(&state.db))))
}

pub async fn delete_node(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ServerResult<Json<ApiResponse<bool>>> {
    state.cluster.disconnect(&id);
    state.db.delete_cluster_node(&id)?;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "cluster.node_delete",
        &id,
        "移除受控节点",
    );
    Ok(Json(ApiResponse::success(true)))
}

pub async fn batch_exec(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<BatchExecRequest>,
) -> ServerResult<Json<ApiResponse<ClusterJobRecord>>> {
    if payload.node_ids.is_empty() {
        return Err(AppError::BadRequest("请至少选择一个目标节点".to_string()).into());
    }
    if payload.command.trim().is_empty() {
        return Err(AppError::BadRequest("下发命令不能为空".to_string()).into());
    }
    let cmd_str = payload.command.clone();
    let results = cluster::dispatch_batch(
        &state,
        payload.node_ids,
        move |req_id| MasterToAgentMsg::ExecCommand {
            request_id: req_id,
            command: cmd_str.clone(),
        },
        90,
    )
    .await;

    let job = ClusterJobRecord {
        id: Uuid::new_v4().to_string(),
        action: "batch_exec".to_string(),
        payload_summary: payload.command,
        created_at: Utc::now().timestamp(),
        results,
    };
    state.db.insert_cluster_job(&job)?;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "cluster.batch_exec",
        &format!("{} 台节点", job.results.len()),
        &job.payload_summary,
    );
    Ok(Json(ApiResponse::success(job)))
}

pub async fn batch_update_software(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<BatchUpdateSoftwareRequest>,
) -> ServerResult<Json<ApiResponse<ClusterJobRecord>>> {
    if payload.node_ids.is_empty() {
        return Err(AppError::BadRequest("请至少选择一个目标节点".to_string()).into());
    }
    let pkg = payload.package.trim().to_string();
    let pkg_clone = pkg.clone();
    let results = cluster::dispatch_batch(
        &state,
        payload.node_ids,
        move |req_id| MasterToAgentMsg::UpdateSoftware {
            request_id: req_id,
            package: pkg_clone.clone(),
        },
        180,
    )
    .await;

    let job = ClusterJobRecord {
        id: Uuid::new_v4().to_string(),
        action: "batch_update_software".to_string(),
        payload_summary: format!("批量升级软件: {}", pkg),
        created_at: Utc::now().timestamp(),
        results,
    };
    state.db.insert_cluster_job(&job)?;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "cluster.batch_update_software",
        &pkg,
        &format!("覆盖 {} 台节点", job.results.len()),
    );
    Ok(Json(ApiResponse::success(job)))
}

pub async fn batch_self_update(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<BatchSelfUpdateRequest>,
) -> ServerResult<Json<ApiResponse<ClusterJobRecord>>> {
    if payload.node_ids.is_empty() {
        return Err(AppError::BadRequest("请至少选择一个目标节点".to_string()).into());
    }
    let proxy = updater::load_proxy_config(&state.db);
    let raw_url = payload.download_url.trim().to_string();
    let raw_sha = payload.sha256.trim().to_string();
    let raw_ver = payload.target_version.trim().to_string();
    let auto_mode = payload.auto_official || (raw_url.is_empty() && raw_sha.is_empty());

    // Resolve each node's CPU arch from DB so x86_64 and aarch64 nodes ALWAYS receive their matching binary + SHA256.
    let mut node_arches: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut needed_targets: std::collections::HashSet<&'static str> =
        std::collections::HashSet::new();
    let manual_url_target = updater::detect_arch_target_in_url(&raw_url);
    let manual_is_official = !raw_url.is_empty() && updater::is_official_release_url(&raw_url);

    for nid in &payload.node_ids {
        let arch = state
            .db
            .get_cluster_node(nid)
            .ok()
            .flatten()
            .map(|n| n.arch)
            .unwrap_or_default();
        if !arch.trim().is_empty() {
            let target = updater::normalize_release_target_for_arch(&arch);
            if auto_mode || (manual_is_official && manual_url_target.is_some_and(|t| t != target)) {
                needed_targets.insert(target);
            }
            node_arches.insert(nid.clone(), target.to_string());
        }
    }

    // Pre-fetch one official manifest per distinct required architecture (e.g. x86_64 + aarch64)
    let mut manifests_by_target: std::collections::HashMap<String, UpdateManifest> =
        std::collections::HashMap::new();
    if !needed_targets.is_empty() {
        let targets: Vec<&'static str> = needed_targets.into_iter().collect();
        let ver_for_fetch = raw_ver.clone();
        let proxy_for_fetch = proxy.clone();
        let fetched = tokio::task::spawn_blocking(move || {
            let mut out = std::collections::HashMap::new();
            let ver_opt = if ver_for_fetch.is_empty() {
                None
            } else {
                Some(ver_for_fetch.as_str())
            };
            for target in targets {
                let arch_key = if target.starts_with("aarch64") {
                    "aarch64"
                } else {
                    "x86_64"
                };
                if let Ok(m) =
                    updater::fetch_official_manifest_for_arch(ver_opt, arch_key, &proxy_for_fetch)
                {
                    out.insert(target.to_string(), m);
                }
            }
            out
        })
        .await
        .unwrap_or_default();
        manifests_by_target = fetched;
    }

    let fallback_url = updater::apply_github_proxy_prefix(&raw_url, &proxy.github_proxy_prefix);
    let fallback_sha = raw_sha.clone();
    let fallback_ver = raw_ver.clone();
    let display_ver = if !raw_ver.is_empty() {
        raw_ver.clone()
    } else {
        manifests_by_target
            .values()
            .next()
            .map(|m| m.version.clone())
            .unwrap_or_else(|| "latest".to_string())
    };

    let results = cluster::dispatch_batch_per_node(
        &state,
        payload.node_ids,
        move |nid, req_id| {
            let node_target = node_arches.get(nid).map(|s| s.as_str());
            if auto_mode {
                if let Some(t) = node_target
                    && let Some(m) = manifests_by_target.get(t)
                {
                    return Ok(MasterToAgentMsg::SelfUpdate {
                        request_id: req_id,
                        download_url: m.download_url.clone(),
                        sha256: m.sha256.clone(),
                        target_version: m.version.clone(),
                        manifest_url: String::new(),
                    });
                }
                // Let the target node resolve its own official arch manifest locally
                return Ok(MasterToAgentMsg::SelfUpdate {
                    request_id: req_id,
                    download_url: String::new(),
                    sha256: String::new(),
                    target_version: fallback_ver.clone(),
                    manifest_url: String::new(),
                });
            }

            if manual_is_official
                && let Some(t) = node_target
                && manual_url_target.is_some_and(|mt| mt != t)
            {
                if let Some(m) = manifests_by_target.get(t) {
                    return Ok(MasterToAgentMsg::SelfUpdate {
                        request_id: req_id,
                        download_url: m.download_url.clone(),
                        sha256: m.sha256.clone(),
                        target_version: m.version.clone(),
                        manifest_url: String::new(),
                    });
                }
                return Ok(MasterToAgentMsg::SelfUpdate {
                    request_id: req_id,
                    download_url: String::new(),
                    sha256: String::new(),
                    target_version: fallback_ver.clone(),
                    manifest_url: String::new(),
                });
            }

            Ok(MasterToAgentMsg::SelfUpdate {
                request_id: req_id,
                download_url: fallback_url.clone(),
                sha256: fallback_sha.clone(),
                target_version: fallback_ver.clone(),
                manifest_url: String::new(),
            })
        },
        180,
    )
    .await;

    let job = ClusterJobRecord {
        id: Uuid::new_v4().to_string(),
        action: "batch_self_update".to_string(),
        payload_summary: format!(
            "批量升级 Agent 至 {} ({})",
            display_ver,
            if auto_mode {
                "按节点架构自动匹配官方包"
            } else {
                "指定包/自动纠偏架构"
            }
        ),
        created_at: Utc::now().timestamp(),
        results,
    };
    state.db.insert_cluster_job(&job)?;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "cluster.batch_self_update",
        &display_ver,
        &format!("覆盖 {} 台节点", job.results.len()),
    );
    Ok(Json(ApiResponse::success(job)))
}

pub async fn list_jobs(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> ServerResult<Json<ApiResponse<Vec<ClusterJobRecord>>>> {
    let jobs = state.db.list_cluster_jobs(30)?;
    Ok(Json(ApiResponse::success(jobs)))
}

// ---------- Master Central Backup Repository (Pull from NAT VPS / Cross-Machine Restore) ----------

pub async fn pull_node_backup(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(node_id): Path<String>,
    Json(payload): Json<PullBackupRequest>,
) -> ServerResult<Json<ApiResponse<MasterBackupRecord>>> {
    let record = cluster::pull_backup_from_agent_rpc(
        &state,
        &node_id,
        payload.name,
        payload.include_websites.unwrap_or(true),
        payload.include_docker.unwrap_or(true),
        payload.include_ssl.unwrap_or(true),
        payload.include_panel_db.unwrap_or(true),
        payload.custom_dirs.unwrap_or_default(),
    )
    .await?;

    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "cluster.pull_backup",
        &record.node_name,
        &format!("{} ({} bytes)", record.name, record.size_bytes),
    );
    Ok(Json(ApiResponse::success(record)))
}

pub async fn list_master_backups(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> ServerResult<Json<ApiResponse<Vec<MasterBackupRecord>>>> {
    let list = state.db.list_master_backups()?;
    Ok(Json(ApiResponse::success(list)))
}

pub async fn push_restore_backup(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(backup_id): Path<String>,
    Json(payload): Json<PushRestoreRequest>,
) -> ServerResult<Json<ApiResponse<String>>> {
    let msg = cluster::push_restore_to_agent(
        &state,
        &backup_id,
        &payload.target_node_id,
        payload.restore_dir,
    )
    .await?;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "cluster.push_restore",
        &payload.target_node_id,
        &msg,
    );
    Ok(Json(ApiResponse::success(msg)))
}

pub async fn download_master_backup(
    State(state): State<AppState>,
    _auth: AuthUser,
    Path(id): Path<String>,
) -> ServerResult<Response> {
    let bk = state
        .db
        .get_master_backup(&id)?
        .ok_or_else(|| AppError::NotFound("主控仓库中不存在该备份".to_string()))?;
    let path = PathBuf::from(&bk.file_path);
    if !path.is_file() {
        return Err(AppError::NotFound("主控备份归档文件已丢失".to_string()).into());
    }
    let fname = format!("{}-{}.tar.gz", bk.node_name, bk.name).replace('"', "");
    let file = tokio::fs::File::open(&path)
        .await
        .map_err(|e| AppError::Forbidden(format!("打开文件失败: {}", e)))?;
    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/gzip")
        .body(Body::from_stream(ReaderStream::new(file)))
        .map_err(|e| AppError::Internal(e.to_string()))?;
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{}\"", fname)) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, cd);
    }
    Ok(resp)
}

pub async fn delete_master_backup(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ServerResult<Json<ApiResponse<bool>>> {
    if let Some(bk) = state.db.get_master_backup(&id)? {
        let p = PathBuf::from(&bk.file_path);
        if p.is_file() {
            let _ = std::fs::remove_file(p);
        }
    }
    state.db.delete_master_backup(&id)?;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "cluster.master_backup_delete",
        &id,
        "删除主控中央仓库备份",
    );
    Ok(Json(ApiResponse::success(true)))
}

// ---------- Self-Update, GitHub Proxy Acceleration & Notification Settings ----------

pub async fn get_proxy_config(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> ServerResult<Json<ApiResponse<DownloadProxyConfig>>> {
    Ok(Json(ApiResponse::success(updater::load_proxy_config(
        &state.db,
    ))))
}

pub async fn save_proxy_config(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<DownloadProxyConfig>,
) -> ServerResult<Json<ApiResponse<DownloadProxyConfig>>> {
    let db = state.db.clone();
    let saved = tokio::task::spawn_blocking(move || updater::save_proxy_config(&db, payload))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "settings.download_proxy",
        "github_proxy",
        if saved.github_proxy_prefix.is_empty() && saved.http_proxy.is_empty() {
            "恢复直连官方 GitHub 源".to_string()
        } else {
            format!(
                "prefix={}, http_proxy={}, fallback={}",
                if saved.github_proxy_prefix.is_empty() {
                    "(直连)"
                } else {
                    &saved.github_proxy_prefix
                },
                if saved.http_proxy.is_empty() {
                    "(无)"
                } else {
                    &saved.http_proxy
                },
                saved.fallback_direct
            )
        }
        .as_str(),
    );
    Ok(Json(ApiResponse::success(saved)))
}

#[derive(Debug, Deserialize)]
pub struct SavePanelTlsRequest {
    pub enabled: bool,
    pub mode: String,
    #[serde(default)]
    pub ssl_cert_id: Option<String>,
    #[serde(default)]
    pub self_signed_hosts: Vec<String>,
    #[serde(default = "default_true_req")]
    pub force_https: bool,
    #[serde(default)]
    pub bind_domain: String,
    #[serde(default)]
    pub hsts: bool,
    #[serde(default)]
    pub manual_cert_pem: Option<String>,
    #[serde(default)]
    pub manual_key_pem: Option<String>,
    #[serde(default)]
    pub regenerate_self_signed: bool,
}

fn default_true_req() -> bool {
    true
}

pub async fn get_panel_tls(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> ServerResult<Json<ApiResponse<PanelTlsStatus>>> {
    let data_dir = state.config_snapshot().data_dir;
    let status = state.tls.status(&state.db, &data_dir);
    Ok(Json(ApiResponse::success(status)))
}

pub async fn save_panel_tls(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<SavePanelTlsRequest>,
) -> ServerResult<Json<ApiResponse<PanelTlsStatus>>> {
    let data_dir = state.config_snapshot().data_dir;
    let tls = state.tls.clone();
    let db = state.db.clone();
    let cfg = PanelTlsConfig {
        enabled: payload.enabled,
        mode: payload.mode,
        ssl_cert_id: payload.ssl_cert_id,
        self_signed_hosts: payload.self_signed_hosts,
        force_https: payload.force_https,
        bind_domain: payload.bind_domain,
        hsts: payload.hsts,
    };
    let manual_cert = payload.manual_cert_pem;
    let manual_key = payload.manual_key_pem;
    let regen = payload.regenerate_self_signed;

    let status = tokio::task::spawn_blocking(move || {
        tls.apply_config(
            &db,
            &data_dir,
            cfg,
            manual_cert.as_deref(),
            manual_key.as_deref(),
            regen,
        )
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    let detail = if status.config.enabled {
        format!(
            "enabled=true, mode={}, force_https={}, bind_domain={}, hsts={}",
            status.config.mode,
            status.config.force_https,
            if status.config.bind_domain.is_empty() {
                "(不限)"
            } else {
                &status.config.bind_domain
            },
            status.config.hsts
        )
    } else {
        "已关闭面板原生 HTTPS，回退为 HTTP".to_string()
    };
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "settings.panel_tls",
        "panel_https",
        &detail,
    );
    Ok(Json(ApiResponse::success(status)))
}

pub async fn test_proxy_config(
    _auth: AuthUser,
    Json(payload): Json<DownloadProxyConfig>,
) -> ServerResult<Json<ApiResponse<ProxyTestResult>>> {
    let res = tokio::task::spawn_blocking(move || updater::test_proxy_connectivity(payload))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    Ok(Json(ApiResponse::success(res)))
}

pub async fn check_update(
    State(state): State<AppState>,
    _auth: AuthUser,
    Json(payload): Json<CheckUpdateRequest>,
) -> ServerResult<Json<ApiResponse<UpdateManifest>>> {
    let proxy = updater::load_proxy_config(&state.db);
    let manifest = tokio::task::spawn_blocking(move || {
        updater::fetch_manifest_with_proxy(&payload.manifest_url, &proxy)
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;
    Ok(Json(ApiResponse::success(manifest)))
}

pub async fn apply_self_update(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<ApplySelfUpdateRequest>,
) -> ServerResult<Json<ApiResponse<String>>> {
    let updates_dir = state.config_snapshot().updates_dir();
    let proxy = updater::load_proxy_config(&state.db);
    let ver = payload.target_version.clone();
    let msg = tokio::task::spawn_blocking(move || {
        updater::perform_self_update_with_proxy(
            &updates_dir,
            &payload.download_url,
            &payload.sha256,
            &payload.target_version,
            &proxy,
        )
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "system.self_update",
        &ver,
        &msg,
    );
    #[cfg(unix)]
    {
        updater::schedule_service_restart(800);
    }
    Ok(Json(ApiResponse::success(msg)))
}

pub async fn get_notify_config(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> ServerResult<Json<ApiResponse<NotifyConfig>>> {
    Ok(Json(ApiResponse::success(notify::load_notify_config(
        &state,
    ))))
}

pub async fn save_notify_config(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<NotifyConfig>,
) -> ServerResult<Json<ApiResponse<NotifyConfig>>> {
    let raw = serde_json::to_string(&payload).map_err(|e| AppError::Internal(e.to_string()))?;
    if !(1..=31).contains(&payload.traffic_reset_day) {
        return Err(AppError::BadRequest("重置日须为 1 至 31".into()).into());
    }
    state.db.set_setting("notify_config", &raw)?;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "settings.notify",
        "notify",
        &format!("enabled={}", payload.enabled),
    );
    Ok(Json(ApiResponse::success(payload)))
}

pub async fn test_notify(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> ServerResult<Json<ApiResponse<String>>> {
    let cfg = notify::load_notify_config(&state);
    let proxy = updater::load_proxy_config(&state.db).http_proxy;
    let msg = tokio::task::spawn_blocking(move || {
        notify::send_notification(
            &cfg,
            Some(&proxy),
            "告警测试",
            "这是一条来自 zmpanel 的本地主动测试通知，通道正常。",
        )
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;
    Ok(Json(ApiResponse::success(msg)))
}
