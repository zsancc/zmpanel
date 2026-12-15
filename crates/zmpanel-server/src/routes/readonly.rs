//! Node-local monitoring surface. Only connect handlers returning public status data.
use super::system;
use crate::{auth::AuthUser, error::ServerResult, state::AppState};
use axum::{
    Json, Router,
    extract::{Query, State},
    routing::{MethodRouter, get},
};
use serde_json::{Value, json};
use zmpanel_core::{ApiResponse, AppError};

type Summary = ServerResult<Json<ApiResponse<Value>>>;

fn endpoints() -> [(&'static str, MethodRouter<AppState>); 6] {
    [
        ("/api/system/snapshot", get(system::get_snapshot)),
        ("/api/system/metrics", get(system::get_metrics)),
        ("/api/system/ports", get(system::get_listening_ports)),
        ("/api/system/processes", get(processes)),
        ("/api/websites", get(websites)),
        ("/api/firewall/overview", get(firewall)),
    ]
}

pub fn router(state: AppState) -> Router {
    endpoints()
        .into_iter()
        .fold(Router::new(), |r, (path, handler)| r.route(path, handler))
        .with_state(state)
}

pub fn allowed(path: &str) -> bool {
    static PATHS: std::sync::OnceLock<Vec<&str>> = std::sync::OnceLock::new();
    PATHS
        .get_or_init(|| endpoints().map(|(p, _)| p).to_vec())
        .contains(&path)
}

async fn processes(_: AuthUser, Query(q): Query<system::ProcessQuery>) -> Summary {
    let items = tokio::task::spawn_blocking(move || {
        crate::monitor::process_summary(
            q.sort.as_deref().unwrap_or("mem"),
            q.q.as_deref(),
            q.limit.unwrap_or(80),
        )
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(Json(ApiResponse::success(Value::Array(items.into_iter().map(|p| json!({
        "pid": p.pid, "name": p.name, "cpu_usage": p.cpu_usage, "memory_bytes": p.memory_bytes, "status": p.status
    })).collect()))))
}

async fn websites(State(state): State<AppState>, _: AuthUser) -> Summary {
    let sites = state
        .db
        .list_websites()?
        .into_iter()
        .map(|site| {
            let status = state.supervisor.get_status(&site.id, &site.kind);
            json!({
                "id": site.id, "name": site.name, "kind": site.kind, "domains": site.domains,
                "listen_port": site.listen_port, "runtime_status": status.status,
                "pid": status.pid, "restart_count": status.restart_count
            })
        })
        .collect();
    Ok(Json(ApiResponse::success(Value::Array(sites))))
}

async fn firewall(State(state): State<AppState>, _: AuthUser) -> Summary {
    let port = state.config_snapshot().port;
    let status = tokio::task::spawn_blocking(move || crate::firewall::get_status(&state.db, port))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(Json(ApiResponse::success(json!({"status": {
        "backend": status.backend, "active": status.active, "default_policy": status.default_policy,
        "protected_ports": status.protected_ports, "ssh_port": status.ssh_port, "panel_port": status.panel_port
    }, "rules": []}))))
}
