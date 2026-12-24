use axum::{
    Json,
    extract::{Path, State},
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use zmpanel_core::{
    ApiResponse, AppError, SecurityBanItem, SecurityConfig, SecurityEventItem,
    SecurityWhitelistItem, SshHardeningStatus, VulnScanReport, VulnWatchConfig,
};

use crate::auth::AuthUser;
use crate::error::ServerResult;
use crate::firewall;
use crate::security;
use crate::ssh_config;
use crate::state::AppState;
use crate::vuln;

#[derive(Debug, Serialize)]
pub struct SecurityOverviewResponse {
    pub config: SecurityConfig,
    pub bans: Vec<SecurityBanItem>,
    pub events: Vec<SecurityEventItem>,
    pub whitelist: Vec<SecurityWhitelistItem>,
    pub ssh_hardening: SshHardeningStatus,
}

#[derive(Debug, Deserialize)]
pub struct ManualBanRequest {
    pub ip: String,
    pub reason: Option<String>,
    pub duration_secs: Option<i64>, // 0 = permanent
}

#[derive(Debug, Deserialize)]
pub struct WhitelistRequest {
    pub ip: String,
    pub remark: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SshHardeningRequest {
    pub port: u16,
    pub password_auth: bool,
    pub permit_root_login: String,
    pub pubkey_auth: bool,
}

#[derive(Debug, Deserialize)]
pub struct AnalyzeSampleRequest {
    pub kind: String, // ssh / port_scan / web
    pub log_text: String,
}

pub async fn overview(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> ServerResult<Json<ApiResponse<SecurityOverviewResponse>>> {
    let config = security::load_security_config(&state);
    let bans = state.db.list_security_bans()?;
    let events = state.db.list_security_events(120)?;
    let whitelist = state.db.list_security_whitelist()?;
    let st = state.clone();
    let ssh_hardening = tokio::task::spawn_blocking(move || ssh_config::read_status(&st))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;

    Ok(Json(ApiResponse::success(SecurityOverviewResponse {
        config,
        bans,
        events,
        whitelist,
        ssh_hardening,
    })))
}

pub async fn save_config(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(mut payload): Json<SecurityConfig>,
) -> ServerResult<Json<ApiResponse<SecurityConfig>>> {
    for rr in &mut payload.port_rate_rules {
        let (_, _, norm_port) = firewall::validate_port_spec(&rr.port)?;
        rr.port = norm_port;
        rr.protocol = match rr.protocol.to_ascii_lowercase().as_str() {
            "tcp" => "tcp".to_string(),
            "udp" => "udp".to_string(),
            "both" => "both".to_string(),
            _ => {
                return Err(AppError::BadRequest("限速规则协议仅支持 tcp / udp / both".to_string()).into());
            }
        };
        rr.max_conns_per_min = rr.max_conns_per_min.clamp(1, 6000);
        rr.burst = rr.burst.clamp(1, 10000);
        rr.ban_minutes = rr.ban_minutes.clamp(1, 10080);
        if rr.id.trim().is_empty() {
            rr.id = uuid::Uuid::new_v4().to_string();
        }
    }
    let raw = serde_json::to_string(&payload)
        .map_err(|e| AppError::Internal(format!("序列化安全配置失败: {}", e)))?;
    state.db.set_setting("security_engine_config", &raw)?;
    // Re-sync firewall rules immediately so toggling `port_scan_enabled` or `port_rate_guard_enabled` updates nftables
    let st = state.clone();
    let _ = tokio::task::spawn_blocking(move || security::resync_firewall(&st)).await;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "security.config",
        "engine",
        &format!(
            "enabled={}, ssh={}, scan={}, web={}, rate_guard={}({})",
            payload.enabled,
            payload.ssh_guard_enabled,
            payload.port_scan_enabled,
            payload.web_guard_enabled,
            payload.port_rate_guard_enabled,
            payload.port_rate_rules.len()
        ),
    );
    Ok(Json(ApiResponse::success(payload)))
}

pub async fn manual_ban(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<ManualBanRequest>,
) -> ServerResult<Json<ApiResponse<String>>> {
    let ip = firewall::validate_ip_or_cidr(&payload.ip)?;
    if ip == "any" {
        return Err(AppError::BadRequest("不能封禁 any，请输入具体 IP 地址".to_string()).into());
    }
    if state.db.is_ip_whitelisted(&ip)? {
        return Err(
            AppError::Forbidden(format!("IP {} 在安全白名单中，请先移除白名单再封禁", ip)).into(),
        );
    }
    let now = Utc::now().timestamp();
    let duration = payload.duration_secs.unwrap_or(86400);
    let expires_at = if duration > 0 { now + duration } else { 0 };
    let reason = payload
        .reason
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "管理员手动封禁".to_string());

    state.db.upsert_security_ban(&SecurityBanItem {
        ip: ip.clone(),
        reason: reason.clone(),
        category: "manual".to_string(),
        hits: 1,
        banned_at: now,
        expires_at,
    })?;
    let _ = state
        .db
        .insert_security_event("manual", &ip, &reason, "manual_banned", "");

    let sync_msg = {
        let st = state.clone();
        tokio::task::spawn_blocking(move || security::resync_firewall(&st))
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?
    };

    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "security.ban",
        &ip,
        &format!("{} ({})", reason, sync_msg),
    );
    Ok(Json(ApiResponse::success(sync_msg)))
}

pub async fn unban_ip(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(ip): Path<String>,
) -> ServerResult<Json<ApiResponse<String>>> {
    state.db.delete_security_ban(&ip)?;
    state.security_rt.clear_ip(&ip);
    let _ = state
        .db
        .insert_security_event("manual", &ip, "管理员手动解封", "unbanned", "");
    let sync_msg = {
        let st = state.clone();
        tokio::task::spawn_blocking(move || security::resync_firewall(&st))
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?
    };
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "security.unban",
        &ip,
        &sync_msg,
    );
    Ok(Json(ApiResponse::success(sync_msg)))
}

pub async fn add_whitelist(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<WhitelistRequest>,
) -> ServerResult<Json<ApiResponse<bool>>> {
    let ip = firewall::validate_ip_or_cidr(&payload.ip)?;
    if ip == "any" {
        return Err(AppError::BadRequest("白名单需指定具体 IP 地址".to_string()).into());
    }
    state
        .db
        .upsert_security_whitelist(&ip, payload.remark.as_deref().unwrap_or(""))?;
    // Remove from ban list if present
    let _ = state.db.delete_security_ban(&ip);
    let st = state.clone();
    let _ = tokio::task::spawn_blocking(move || security::resync_firewall(&st)).await;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "security.whitelist_add",
        &ip,
        "加入安全白名单",
    );
    Ok(Json(ApiResponse::success(true)))
}

pub async fn remove_whitelist(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(ip): Path<String>,
) -> ServerResult<Json<ApiResponse<bool>>> {
    state.db.delete_security_whitelist(&ip)?;
    let st = state.clone();
    let _ = tokio::task::spawn_blocking(move || security::resync_firewall(&st)).await;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "security.whitelist_del",
        &ip,
        "移出安全白名单",
    );
    Ok(Json(ApiResponse::success(true)))
}

pub async fn scan_now(
    State(state): State<AppState>,
    auth: AuthUser,
) -> ServerResult<Json<ApiResponse<usize>>> {
    let st = state.clone();
    let count = tokio::task::spawn_blocking(move || security::run_security_cycle(&st))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "security.scan_now",
        "engine",
        &format!("立即巡检完成，新增封禁 {} 个 IP", count),
    );
    Ok(Json(ApiResponse::success(count)))
}

/// Analyze supplied log lines through the real built-in detection engine and apply bans (useful for live verification).
pub async fn analyze_sample(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<AnalyzeSampleRequest>,
) -> ServerResult<Json<ApiResponse<usize>>> {
    let cfg = security::load_security_config(&state);
    let lines: Vec<String> = payload.log_text.lines().map(|s| s.to_string()).collect();
    let findings = match payload.kind.as_str() {
        "ssh" => security::analyze_ssh_lines(&lines, cfg.ssh_max_failures),
        "port_scan" => security::analyze_port_scan_lines(&lines, cfg.port_scan_threshold),
        "web" => security::analyze_web_lines(&lines, cfg.web_scan_threshold),
        _ => {
            return Err(
                AppError::BadRequest("检测类型仅支持 ssh / port_scan / web".to_string()).into(),
            );
        }
    };
    let st = state.clone();
    let count = tokio::task::spawn_blocking(move || {
        let n = security::apply_findings(&st, &cfg, findings);
        if n > 0 {
            let _ = security::resync_firewall(&st);
        }
        n
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "security.analyze",
        &payload.kind,
        &format!("分析完成，新增封禁 {} 个 IP", count),
    );
    Ok(Json(ApiResponse::success(count)))
}

pub async fn update_ssh_hardening(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<SshHardeningRequest>,
) -> ServerResult<Json<ApiResponse<String>>> {
    let st = state.clone();
    let msg = tokio::task::spawn_blocking(move || {
        ssh_config::apply(
            &st,
            payload.port,
            payload.password_auth,
            &payload.permit_root_login,
            payload.pubkey_auth,
        )
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "security.ssh_hardening",
        ssh_config::SSHD_CONFIG,
        &msg,
    );
    Ok(Json(ApiResponse::success(msg)))
}

/// 确认保留刚生效的 SSH 改动（取消超时自动回滚）。
pub async fn confirm_ssh_hardening(
    State(state): State<AppState>,
    auth: AuthUser,
) -> ServerResult<Json<ApiResponse<String>>> {
    let st = state.clone();
    let msg = tokio::task::spawn_blocking(move || ssh_config::confirm(&st))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "security.ssh_confirm",
        ssh_config::SSHD_CONFIG,
        &msg,
    );
    Ok(Json(ApiResponse::success(msg)))
}

/// 立即回滚等待确认的 SSH 改动。
pub async fn rollback_ssh_hardening(
    State(state): State<AppState>,
    auth: AuthUser,
) -> ServerResult<Json<ApiResponse<String>>> {
    let st = state.clone();
    let msg = tokio::task::spawn_blocking(move || ssh_config::rollback(&st, None))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "security.ssh_rollback",
        ssh_config::SSHD_CONFIG,
        &msg,
    );
    Ok(Json(ApiResponse::success(msg)))
}

#[derive(Debug, Deserialize)]
pub struct VulnScanRequest {
    #[serde(default)]
    pub refresh_index: bool,
}

#[derive(Debug, Deserialize)]
pub struct VulnFixRequest {
    #[serde(default)]
    pub packages: Vec<String>,
    #[serde(default)]
    pub fix_all_security: bool,
}

pub async fn scan_vulnerabilities(
    State(state): State<AppState>,
    auth: AuthUser,
    payload: Option<Json<VulnScanRequest>>,
) -> ServerResult<Json<ApiResponse<VulnScanReport>>> {
    let refresh = payload.map(|p| p.refresh_index).unwrap_or(false);
    let report = tokio::task::spawn_blocking(move || vuln::run_vuln_scan(refresh))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "security.vuln_scan",
        &report.os_family,
        &report.summary,
    );
    Ok(Json(ApiResponse::success(report)))
}

pub async fn fix_vulnerabilities(
    State(state): State<AppState>,
    auth: AuthUser,
    op: Option<axum::Extension<crate::routes::operations::OpSink>>,
    Json(payload): Json<VulnFixRequest>,
) -> ServerResult<Json<ApiResponse<String>>> {
    let pkgs = payload.packages.clone();
    let all_sec = payload.fix_all_security;
    let op_sink = op.map(|e| e.0);
    let out = tokio::task::spawn_blocking(move || vuln::fix_packages_op(&pkgs, all_sec, op_sink.as_ref()))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let target = if payload.packages.is_empty() {
        "all-security".to_string()
    } else {
        payload.packages.join(",")
    };
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "security.vuln_fix",
        &target,
        "执行漏洞安全补丁修复",
    );
    Ok(Json(ApiResponse::success(out)))
}

pub async fn get_vuln_watch_config(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> ServerResult<Json<ApiResponse<VulnWatchConfig>>> {
    Ok(Json(ApiResponse::success(vuln::load_watch_config(&state))))
}

pub async fn save_vuln_watch_config(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(mut payload): Json<VulnWatchConfig>,
) -> ServerResult<Json<ApiResponse<VulnWatchConfig>>> {
    payload.interval_hours = payload.interval_hours.clamp(1, 168);
    if payload.alert_min_severity != "critical" && payload.alert_min_severity != "high" {
        payload.alert_min_severity = "high".to_string();
    }
    let existing = vuln::load_watch_config(&state);
    payload.last_scan_at = existing.last_scan_at;
    payload.last_alert_at = existing.last_alert_at;
    payload.last_summary = existing.last_summary;
    vuln::save_watch_config(&state, &payload)?;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "security.vuln_watch_config",
        "vuln_watcher",
        &format!(
            "enabled={}, interval={}h, alert_min={}, auto_fix={}",
            payload.enabled,
            payload.interval_hours,
            payload.alert_min_severity,
            payload.auto_fix_non_kernel
        ),
    );
    Ok(Json(ApiResponse::success(payload)))
}
