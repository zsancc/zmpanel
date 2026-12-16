use axum::{
    Json,
    extract::{Path, Query, State},
};
use chrono::Utc;
use serde::Deserialize;
use uuid::Uuid;
use zmpanel_core::{ApiResponse, AppError, WebsiteKind, WebsiteRecord, WebsiteWithRuntime};

use crate::auth::AuthUser;
use crate::error::ServerResult;
use crate::files;
use crate::state::AppState;
use crate::websites;

#[derive(Debug, Deserialize)]
pub struct UpsertWebsiteRequest {
    pub id: Option<String>,
    pub name: String,
    pub kind: WebsiteKind,
    pub domains: Vec<String>,
    pub listen_port: Option<u16>,
    pub root_dir: String,
    pub start_cmd: Option<String>,
    pub env_vars: Option<String>,
    pub python_venv: Option<String>,
    pub proxy_target: Option<String>,
    pub websocket_enabled: Option<bool>,
    pub spa_fallback: Option<bool>,
    pub ssl_cert_id: Option<String>,
    pub force_https: Option<bool>,
    pub auto_restart: Option<bool>,
    pub client_max_body_mb: Option<u32>,
    pub custom_nginx: Option<String>,
    pub reset_custom_nginx: Option<bool>,
    pub remark: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SiteActionRequest {
    pub action: String, // start / stop / restart
}

#[derive(Debug, Deserialize)]
pub struct SiteLogsQuery {
    pub lines: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct SaveNginxRequest {
    pub content: String,
}

pub async fn list_websites(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> ServerResult<Json<ApiResponse<Vec<WebsiteWithRuntime>>>> {
    let sites = state.db.list_websites()?;
    let nginx_dir = state.config_snapshot().nginx_sites_dir();
    let issuing_sites = state.acme_jobs.binding_site_ids();
    let result = sites
        .into_iter()
        .map(|site| {
            let st = state.supervisor.get_status(&site.id, &site.kind);
            let conf_path =
                files::normalize_display_path(&nginx_dir.join(format!("{}.conf", site.id)));
            let ssl_issuing = issuing_sites.contains(&site.id);
            WebsiteWithRuntime {
                site,
                runtime_status: st.status,
                pid: st.pid,
                restart_count: st.restart_count,
                nginx_conf_path: conf_path,
                ssl_issuing,
            }
        })
        .collect();
    Ok(Json(ApiResponse::success(result)))
}

pub async fn upsert_website(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<UpsertWebsiteRequest>,
) -> ServerResult<Json<ApiResponse<WebsiteWithRuntime>>> {
    let name = payload.name.trim().to_string();
    if name.is_empty() {
        return Err(AppError::BadRequest("网站名称不能为空".to_string()).into());
    }
    let raw_domains: Vec<String> = payload
        .domains
        .into_iter()
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
        .collect();
    if raw_domains.is_empty() {
        return Err(AppError::BadRequest("请至少填写一个域名或访问地址".to_string()).into());
    }
    let mut clean_domains = Vec::with_capacity(raw_domains.len());
    for d in &raw_domains {
        clean_domains.push(websites::validate_website_domain(d)?);
    }

    let root_path = files::resolve_safe_path(&payload.root_dir)?;
    let normalized_root = files::normalize_display_path(&root_path);
    websites::validate_nginx_path(&normalized_root)?;
    if !root_path.exists() {
        std::fs::create_dir_all(&root_path)
            .map_err(|e| AppError::Forbidden(format!("自动创建项目根目录失败: {}", e)))?;
    }

    let validated_proxy_target = match payload.proxy_target.filter(|s| !s.trim().is_empty()) {
        Some(t) => Some(websites::validate_proxy_target(&t)?),
        None => None,
    };

    let now = Utc::now().timestamp();
    let existing = payload
        .id
        .as_deref()
        .and_then(|id| state.db.get_website(id).ok().flatten());

    let resolved_custom_nginx = if payload.reset_custom_nginx.unwrap_or(false) {
        None
    } else if payload.custom_nginx.is_some() {
        payload.custom_nginx.filter(|s| !s.trim().is_empty())
    } else {
        existing.as_ref().and_then(|e| e.custom_nginx.clone())
    };

    let requested_ssl_id = payload.ssl_cert_id.filter(|s| !s.trim().is_empty());
    let ssl_cert = if let Some(ref cid) = requested_ssl_id {
        let cert = state
            .db
            .get_ssl_cert(cid)?
            .ok_or_else(|| AppError::BadRequest("所选 SSL 证书不存在".to_string()))?;
        if !std::path::Path::new(&cert.cert_path).is_file()
            || !std::path::Path::new(&cert.key_path).is_file()
        {
            return Err(AppError::BadRequest(
                "所选 SSL 证书尚未完成签发（证书文件不存在），请先前往「SSL 证书」点击立即签发后再绑定"
                    .to_string(),
            )
            .into());
        }
        Some(cert)
    } else {
        None
    };

    let site = WebsiteRecord {
        id: existing
            .as_ref()
            .map(|e| e.id.clone())
            .unwrap_or_else(|| Uuid::new_v4().to_string()),
        name,
        kind: payload.kind,
        domains: clean_domains,
        listen_port: payload.listen_port.unwrap_or(8000),
        root_dir: normalized_root,
        start_cmd: payload.start_cmd.unwrap_or_default(),
        env_vars: payload.env_vars.unwrap_or_default(),
        python_venv: payload.python_venv.filter(|s| !s.trim().is_empty()),
        proxy_target: validated_proxy_target,
        websocket_enabled: payload.websocket_enabled.unwrap_or(true),
        spa_fallback: payload.spa_fallback.unwrap_or(false),
        ssl_cert_id: requested_ssl_id,
        force_https: payload.force_https.unwrap_or(false),
        auto_restart: payload.auto_restart.unwrap_or(true),
        desired_running: existing.as_ref().map(|e| e.desired_running).unwrap_or(true),
        client_max_body_mb: payload.client_max_body_mb.filter(|&v| v > 0),
        custom_nginx: resolved_custom_nginx,
        remark: payload.remark.unwrap_or_default(),
        created_at: existing.as_ref().map(|e| e.created_at).unwrap_or(now),
        updated_at: now,
    };

    let cfg_snap = state.config_snapshot();
    let nginx_main_dir = cfg_snap.nginx_dir();
    let nginx_dir = cfg_snap.nginx_sites_dir();
    let db_for_sec = state.db.clone();
    let site_for_conf = site.clone();
    let conf_path = tokio::task::spawn_blocking(move || {
        let _ = crate::store::ensure_nginx_security_files(&nginx_main_dir, &db_for_sec);
        websites::write_site_nginx_conf(&nginx_dir, &site_for_conf, ssl_cert.as_ref())
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;
    state.db.upsert_website(&site)?;

    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "websites.save",
        &site.name,
        &format!("类型: {}", site.kind.as_str()),
    );

    let st = state.supervisor.get_status(&site.id, &site.kind);
    let ssl_issuing = state.acme_jobs.binding_site_ids().contains(&site.id);
    Ok(Json(ApiResponse::success(WebsiteWithRuntime {
        site,
        runtime_status: st.status,
        pid: st.pid,
        restart_count: st.restart_count,
        nginx_conf_path: files::normalize_display_path(&conf_path),
        ssl_issuing,
    })))
}

pub async fn delete_website(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ServerResult<Json<ApiResponse<bool>>> {
    state.db.set_website_desired_running(&id, false)?;
    state.supervisor.stop_site(&id)?;
    let nginx_sites_dir = state.config_snapshot().nginx_sites_dir();
    let id_for_nginx = id.clone();
    let _ = tokio::task::spawn_blocking(move || {
        websites::remove_site_nginx_conf(&nginx_sites_dir, &id_for_nginx);
    })
    .await;
    state.db.delete_website(&id)?;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "websites.delete",
        &id,
        "删除网站记录及对应 Nginx 配置（保留源码目录）",
    );
    Ok(Json(ApiResponse::success(true)))
}

pub async fn site_action(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    Json(payload): Json<SiteActionRequest>,
) -> ServerResult<Json<ApiResponse<String>>> {
    let site = state
        .db
        .get_website(&id)?
        .ok_or_else(|| AppError::NotFound("网站不存在".to_string()))?;
    let logs_dir = state.config_snapshot().logs_dir();
    let msg = match payload.action.as_str() {
        "start" => {
            let _ = state.db.set_website_desired_running(&site.id, true);
            let pid = state.supervisor.start_site(&site, &logs_dir)?;
            format!("进程已启动 (PID {})", pid)
        }
        "stop" => {
            let _ = state.db.set_website_desired_running(&site.id, false);
            state.supervisor.stop_site(&site.id)?;
            "进程已停止".to_string()
        }
        "restart" => {
            let _ = state.db.set_website_desired_running(&site.id, true);
            let pid = state.supervisor.start_site(&site, &logs_dir)?;
            format!("进程已重启 (PID {})", pid)
        }
        _ => return Err(AppError::BadRequest("未知进程动作".to_string()).into()),
    };
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "websites.process",
        &site.name,
        &msg,
    );
    Ok(Json(ApiResponse::success(msg)))
}

pub async fn site_logs(
    State(state): State<AppState>,
    _auth: AuthUser,
    Path(id): Path<String>,
    Query(q): Query<SiteLogsQuery>,
) -> ServerResult<Json<ApiResponse<String>>> {
    let logs_dir = state.config_snapshot().logs_dir();
    let lines = q.lines.unwrap_or(200);
    let txt = tokio::task::spawn_blocking(move || websites::read_site_logs(&logs_dir, &id, lines))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    Ok(Json(ApiResponse::success(txt)))
}

pub async fn get_site_nginx(
    State(state): State<AppState>,
    _auth: AuthUser,
    Path(id): Path<String>,
) -> ServerResult<Json<ApiResponse<String>>> {
    let site = state
        .db
        .get_website(&id)?
        .ok_or_else(|| AppError::NotFound("网站不存在".to_string()))?;
    let ssl_cert = site
        .ssl_cert_id
        .as_deref()
        .and_then(|cid| state.db.get_ssl_cert(cid).ok().flatten());
    let data_dir = state.config_snapshot().data_dir;
    let conf = websites::generate_nginx_config_with_dirs(&site, ssl_cert.as_ref(), Some(&data_dir));
    Ok(Json(ApiResponse::success(conf)))
}

pub async fn save_site_nginx(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    Json(payload): Json<SaveNginxRequest>,
) -> ServerResult<Json<ApiResponse<bool>>> {
    let mut site = state
        .db
        .get_website(&id)?
        .ok_or_else(|| AppError::NotFound("网站不存在".to_string()))?;
    let trimmed = payload.content.trim();
    site.custom_nginx = if trimmed.is_empty() {
        None
    } else {
        Some(payload.content)
    };
    site.updated_at = Utc::now().timestamp();
    let ssl_cert = site
        .ssl_cert_id
        .as_deref()
        .and_then(|cid| state.db.get_ssl_cert(cid).ok().flatten());
    let cfg_snap = state.config_snapshot();
    let nginx_main_dir = cfg_snap.nginx_dir();
    let nginx_dir = cfg_snap.nginx_sites_dir();
    let db_for_sec = state.db.clone();
    let site_for_conf = site.clone();
    let is_reset = site.custom_nginx.is_none();
    tokio::task::spawn_blocking(move || {
        let _ = crate::store::ensure_nginx_security_files(&nginx_main_dir, &db_for_sec);
        websites::write_site_nginx_conf(&nginx_dir, &site_for_conf, ssl_cert.as_ref())
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;
    state.db.upsert_website(&site)?;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "websites.nginx_edit",
        &site.name,
        if is_reset {
            "恢复网站默认生成的 Nginx 配置"
        } else {
            "自定义保存网站 Nginx 配置"
        },
    );
    Ok(Json(ApiResponse::success(true)))
}
