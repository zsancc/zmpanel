use axum::{
    Json,
    extract::{Path, Query, State, WebSocketUpgrade},
    http::HeaderMap,
    response::Response,
};
use chrono::Utc;
use serde::Deserialize;
use uuid::Uuid;
use zmpanel_core::{ApiResponse, AppError, CommandSnippet};

use crate::auth::{AuthUser, ClientIp, authenticate_token, extract_token_from_headers};
use crate::cluster;
use crate::error::ServerResult;
use crate::state::AppState;
use crate::terminal;

#[derive(Debug, Deserialize)]
pub struct TerminalWsQuery {
    pub cwd: Option<String>,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
    pub token: Option<String>,
    pub node_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpsertSnippetRequest {
    pub id: Option<String>,
    pub name: String,
    pub category: String,
    pub command: String,
    pub description: Option<String>,
}

/// Verify the browser `Origin` header matches the request `Host` (or `X-Forwarded-Host`) to prevent
/// Cross-Site WebSocket Hijacking (CSWSH) via same-site cookies from sibling subdomains.
/// Requests without an `Origin` header (non-browser CLI/SDK clients) are allowed.
pub fn verify_ws_origin(headers: &HeaderMap) -> Result<(), AppError> {
    let Some(origin_raw) = headers.get("origin").and_then(|v| v.to_str().ok()) else {
        return Ok(());
    };
    let origin = origin_raw.trim();
    if origin.is_empty() || origin.eq_ignore_ascii_case("null") {
        return Err(AppError::Forbidden(
            "安全校验拦截：禁止空或 null Origin 发起终端 WebSocket 连接".to_string(),
        ));
    }

    let (scheme, rest) = origin
        .split_once("://")
        .ok_or_else(|| AppError::Forbidden("无效的 WebSocket Origin 请求头".to_string()))?;
    let origin_authority = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    if origin_authority.is_empty() {
        return Err(AppError::Forbidden("无效的 WebSocket Origin 主机".to_string()));
    }

    let host_raw = headers
        .get("x-forwarded-host")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            headers
                .get("host")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
        })
        .ok_or_else(|| AppError::Forbidden("缺少 Host 请求头，已拒绝终端 WebSocket".to_string()))?;

    let norm_origin = normalize_authority_for_origin(origin_authority, Some(scheme));
    let norm_host = normalize_authority_for_origin(host_raw, Some(scheme));
    if norm_origin != norm_host {
        return Err(AppError::Forbidden(format!(
            "跨站 WebSocket Origin 校验失败（Origin={} 与 Host={} 不一致）",
            origin_authority, host_raw
        )));
    }
    Ok(())
}

fn normalize_authority_for_origin(authority: &str, scheme: Option<&str>) -> String {
    let lower = authority.trim().to_ascii_lowercase();
    let default_port = match scheme.map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("https") | Some("wss") => Some(":443"),
        Some("http") | Some("ws") => Some(":80"),
        _ => None,
    };
    // Strip standard default port only when it matches the scheme (preserves IPv6 `[::1]:8080`)
    if let Some(dp) = default_port
        && lower.ends_with(dp)
    {
        return lower[..lower.len() - dp.len()].to_string();
    }
    lower
}

pub async fn ws_terminal(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Query(query): Query<TerminalWsQuery>,
    ws_res: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> ServerResult<Response> {
    verify_ws_origin(&headers)?;
    let raw_token = extract_token_from_headers(&headers)
        .or(query.token)
        .ok_or(AppError::Unauthorized)?;
    let auth = authenticate_token(&state, &raw_token, ip)?;
    let ws = ws_res.map_err(|e| AppError::BadRequest(format!("WebSocket 升级失败: {}", e)))?;

    let cwd = query.cwd.clone();
    let cols = query.cols.unwrap_or(120);
    let rows = query.rows.unwrap_or(32);
    let target_node = query
        .node_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s != "local");

    if let Some(nid) = target_node {
        if !state.cluster.is_online(&nid) {
            return Err(AppError::BadRequest(format!("节点 {} 当前离线，无法打开远程终端", nid)).into());
        }
        let _ = state.db.write_audit(
            &auth.user.username,
            &auth.client_ip,
            "terminal.remote_open",
            &nid,
            cwd.as_deref().unwrap_or("default"),
        );
        let st = state.clone();
        let actor = auth.user.username;
        let client_ip = auth.client_ip;
        return Ok(ws.on_upgrade(move |socket| {
            cluster::bridge_remote_terminal_socket(st, nid, socket, cwd, cols, rows, actor, client_ip)
        }));
    }

    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "terminal.open",
        cwd.as_deref().unwrap_or("default"),
        "打开 Web 终端会话",
    );

    Ok(ws.on_upgrade(move |socket| terminal::handle_terminal_socket(socket, cwd, cols, rows)))
}

pub async fn list_snippets(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> ServerResult<Json<ApiResponse<Vec<CommandSnippet>>>> {
    let items = state.db.list_snippets()?;
    Ok(Json(ApiResponse::success(items)))
}

pub async fn upsert_snippet(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<UpsertSnippetRequest>,
) -> ServerResult<Json<ApiResponse<CommandSnippet>>> {
    if payload.name.trim().is_empty() || payload.command.trim().is_empty() {
        return Err(AppError::BadRequest("名称和命令内容不能为空".to_string()).into());
    }
    let item = CommandSnippet {
        id: payload
            .id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| Uuid::new_v4().to_string()),
        name: payload.name.trim().to_string(),
        category: if payload.category.trim().is_empty() {
            "常用命令".to_string()
        } else {
            payload.category.trim().to_string()
        },
        command: payload.command,
        description: payload.description.unwrap_or_default(),
        updated_at: Utc::now().timestamp(),
    };
    state.db.upsert_snippet(&item)?;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "terminal.snippet_save",
        &item.name,
        "保存命令收藏片段",
    );
    Ok(Json(ApiResponse::success(item)))
}

pub async fn delete_snippet(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ServerResult<Json<ApiResponse<bool>>> {
    state.db.delete_snippet(&id)?;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "terminal.snippet_delete",
        &id,
        "删除命令收藏片段",
    );
    Ok(Json(ApiResponse::success(true)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn ws_origin_verification_blocks_cross_origin_and_allows_same_origin() {
        // No Origin header (native WS client) -> allowed
        let empty = HeaderMap::new();
        assert!(verify_ws_origin(&empty).is_ok());

        // Same-origin HTTPS with implicit vs explicit :443 -> allowed
        let mut same = HeaderMap::new();
        same.insert("origin", HeaderValue::from_static("https://panel.example.com:8443"));
        same.insert("host", HeaderValue::from_static("panel.example.com:8443"));
        assert!(verify_ws_origin(&same).is_ok());

        let mut same_default_port = HeaderMap::new();
        same_default_port.insert("origin", HeaderValue::from_static("https://panel.example.com"));
        same_default_port.insert("host", HeaderValue::from_static("panel.example.com:443"));
        assert!(verify_ws_origin(&same_default_port).is_ok());

        // Sibling subdomain CSWSH attack -> blocked
        let mut sibling = HeaderMap::new();
        sibling.insert("origin", HeaderValue::from_static("https://blog.example.com"));
        sibling.insert("host", HeaderValue::from_static("panel.example.com"));
        assert!(verify_ws_origin(&sibling).is_err());

        // Null Origin -> blocked
        let mut null_orig = HeaderMap::new();
        null_orig.insert("origin", HeaderValue::from_static("null"));
        null_orig.insert("host", HeaderValue::from_static("panel.example.com"));
        assert!(verify_ws_origin(&null_orig).is_err());
    }
}
