pub mod auth;
pub mod backup;
pub mod cluster;
pub mod cron;
pub mod docker;
pub mod files;
pub mod firewall;
pub mod logs;
pub mod mongo;
pub mod operations;
pub mod pg;
pub(crate) mod readonly;
pub mod redis;
pub mod security;
pub mod ssl;
pub mod store;
pub mod system;
pub mod terminal;
pub mod websites;

use axum::{
    Router,
    body::Body,
    extract::{ConnectInfo, DefaultBodyLimit, Request, State},
    http::{HeaderName, HeaderValue, StatusCode, Uri, header},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
};
use std::net::SocketAddr;
use tower::ServiceExt;
use tower_http::trace::TraceLayer;

use crate::assets;
use crate::auth as auth_util;
use crate::cluster::{MAX_TUNNEL_HTTP_BYTES, TUNNEL_HTTP_TIMEOUT_SECS};
use crate::panel_tls::{self, RequestIsHttps};
use crate::state::AppState;

pub fn build_app(state: AppState) -> Router {
    let inner = build_inner_router(state.clone());
    Router::new()
        .fallback(entry_dispatcher)
        .with_state((state, inner))
        .layer(TraceLayer::new_for_http())
}

pub fn build_inner_router(state: AppState) -> Router {
    let background = axum::middleware::from_fn_with_state(state.clone(), operations::submit);
    let api = Router::new()
        .route("/operations", get(operations::list))
        .route("/operations/{id}", get(operations::poll))
        .route("/operations/{id}/detail", get(operations::detail))
        // Public auth endpoints (still behind security entry)
        .route("/auth/login", post(auth::login))
        .route("/auth/status", get(auth::auth_status))
        // Authenticated auth/profile endpoints
        .route("/auth/logout", post(auth::logout))
        .route("/auth/me", get(auth::me))
        .route("/auth/password", put(auth::change_password))
        .route("/auth/totp/setup", post(auth::totp_setup))
        .route("/auth/totp/enable", post(auth::totp_enable))
        .route("/auth/totp/disable", post(auth::totp_disable))
        .route("/settings/security", put(auth::update_security_settings))
        // System & monitoring
        .route("/system/snapshot", get(system::get_snapshot))
        .route("/system/metrics", get(system::get_metrics))
        .route("/system/processes", get(system::get_processes))
        .route("/system/ports", get(system::get_listening_ports))
        .route("/system/processes/{pid}", delete(system::kill_process))
        .route("/system/swap", post(system::configure_swap))
        .route("/system/power", post(system::power_action))
        .route("/system/audit", get(system::get_audit_logs))
        .route("/nodes", get(system::list_nodes))
        // Files
        .route("/files/list", get(files::list_dir))
        .route(
            "/files/content",
            get(files::read_file).put(files::write_file),
        )
        .route("/files/create", post(files::create_entry))
        .route("/files/rename", post(files::rename_entry))
        .route("/files/copy", post(files::copy_entry))
        .route("/files/delete", post(files::delete_entry))
        .route("/files/chmod", post(files::chmod_entry))
        .route("/files/compress", post(files::compress_entries))
        .route("/files/extract", post(files::extract_archive))
        .route(
            "/files/upload",
            post(files::upload_files).layer(DefaultBodyLimit::max(512 * 1024 * 1024)),
        )
        .route("/files/download", get(files::download_file))
        .route(
            "/files/trash",
            get(files::list_trash).delete(files::empty_trash),
        )
        .route("/files/trash/restore", post(files::restore_trash))
        .route("/files/trash/{id}", delete(files::delete_trash_item))
        // Terminal & Snippets
        .route("/terminal/ws", get(terminal::ws_terminal))
        .route(
            "/terminal/snippets",
            get(terminal::list_snippets).post(terminal::upsert_snippet),
        )
        .route("/terminal/snippets/{id}", delete(terminal::delete_snippet))
        // Stage 2: Websites (Rust / Go / Python / Proxy / Static)
        .route(
            "/websites",
            get(websites::list_websites).post(websites::upsert_website),
        )
        .route("/websites/{id}", delete(websites::delete_website))
        .route("/websites/{id}/action", post(websites::site_action))
        .route("/websites/{id}/logs", get(websites::site_logs))
        .route(
            "/websites/{id}/nginx",
            get(websites::get_site_nginx).put(websites::save_site_nginx),
        )
        // Stage 2: Docker Workspace & Containers
        .route("/docker/status", get(docker::status))
        .route(
            "/docker/install",
            post(docker::install_engine).layer(background.clone()),
        )
        .route("/docker/containers", get(docker::list_containers))
        .route(
            "/docker/containers/{id}/action",
            post(docker::container_action),
        )
        .route("/docker/containers/{id}/logs", get(docker::container_logs))
        .route("/docker/images", get(docker::list_images))
        .route("/docker/images/{id}", delete(docker::remove_image))
        .route("/docker/prune", post(docker::prune))
        .route(
            "/docker/projects",
            get(docker::list_projects).post(docker::upsert_project),
        )
        .route("/docker/projects/{id}", delete(docker::delete_project))
        .route(
            "/docker/projects/{id}/action",
            post(docker::project_compose_action).layer(background.clone()),
        )
        // Stage 2: SSL Certificate Center
        .route("/ssl/certs", get(ssl::list_certs))
        .route("/ssl/acme-logs", get(ssl::get_acme_logs))
        .route("/ssl/certs/import", post(ssl::import_cert))
        .route("/ssl/certs/self-signed", post(ssl::generate_self_signed))
        .route("/ssl/certs/acme", post(ssl::create_acme_cert))
        .route("/ssl/certs/{id}/acme", put(ssl::update_acme_cert))
        .route("/ssl/certs/{id}/renew", post(ssl::renew_cert))
        .route(
            "/ssl/certs/{id}/manual/prepare",
            post(ssl::manual_prepare).layer(background.clone()),
        )
        .route(
            "/ssl/certs/{id}/manual/check",
            post(ssl::manual_check).layer(background.clone()),
        )
        .route(
            "/ssl/certs/{id}/manual/complete",
            post(ssl::manual_complete),
        )
        .route("/ssl/certs/{id}/manual", delete(ssl::manual_cancel))
        .route("/ssl/certs/{id}/logs", get(ssl::get_cert_logs))
        .route("/ssl/certs/{id}/export", get(ssl::export_cert))
        .route("/ssl/certs/{id}", delete(ssl::delete_cert))
        .route("/ssl/dns-providers", get(ssl::list_dns_providers))
        .route(
            "/ssl/dns-accounts",
            get(ssl::list_dns_accounts).post(ssl::upsert_dns_account),
        )
        .route("/ssl/dns-accounts/test", post(ssl::test_dns_account))
        .route("/ssl/dns-accounts/{id}", delete(ssl::delete_dns_account))
        .route(
            "/ssl/acme-settings",
            get(ssl::get_acme_settings).put(ssl::save_acme_settings),
        )
        // Stage 2: Software Store (Nginx Security + Python uv)
        .route("/store/apps", get(store::list_apps))
        .route(
            "/store/apps/{id}/install",
            post(store::install_app).layer(background.clone()),
        )
        .route(
            "/store/nginx/security",
            get(store::get_nginx_security).put(store::save_nginx_security),
        )
        .route("/store/nginx/control", post(store::nginx_control))
        .route("/store/uv/overview", get(store::uv_overview))
        .route(
            "/store/uv/python/install",
            post(store::uv_install_python).layer(background.clone()),
        )
        .route(
            "/store/uv/venvs",
            post(store::uv_create_venv).layer(background.clone()),
        )
        .route("/store/uv/venvs/{id}", delete(store::uv_delete_venv))
        .route(
            "/store/uv/pip/install",
            post(store::uv_pip_install).layer(background.clone()),
        )
        .route(
            "/store/services/redis",
            get(store::get_redis_service).put(store::save_redis_service),
        )
        .route(
            "/store/services/postgresql",
            get(store::get_postgres_service).put(store::save_postgres_service),
        )
        .route(
            "/store/services/mongodb",
            get(store::get_mongo_service).put(store::save_mongo_service),
        )
        .route(
            "/store/services/to-docker",
            post(store::create_docker_workspace_for_service),
        )
        // Native PostgreSQL administration (peer auth, stdin SQL, pg_dump backups)
        .route("/store/pg/overview", get(pg::overview))
        .route("/store/pg/databases", post(pg::create_database))
        .route("/store/pg/databases/{name}", delete(pg::drop_database))
        .route(
            "/store/pg/databases/{name}/backup",
            post(pg::backup_database).layer(background.clone()),
        )
        .route("/store/pg/roles", post(pg::create_role))
        .route("/store/pg/roles/{name}", delete(pg::drop_role))
        .route("/store/pg/roles/{name}/password", put(pg::reset_password))
        .route("/store/pg/grant", post(pg::grant_privilege))
        .route("/store/pg/settings", put(pg::update_settings))
        .route("/store/pg/control", post(pg::control))
        .route(
            "/store/pg/backups/{filename}",
            get(pg::download_backup).delete(pg::delete_backup),
        )
        // Native Redis administration (direct loopback RESP2 + atomic redis.conf)
        .route("/store/redis/overview", get(redis::overview))
        .route("/store/redis/settings", put(redis::update_settings))
        .route("/store/redis/control", post(redis::control))
        .route("/store/redis/keys", get(redis::scan_keys).post(redis::set_key).delete(redis::delete_key))
        .route("/store/redis/key", get(redis::get_key))
        .route("/store/redis/flushdb", post(redis::flush_db))
        .route("/store/redis/bgsave", post(redis::bgsave))
        .route(
            "/store/redis/backup",
            post(redis::backup_rdb).layer(background.clone()),
        )
        .route(
            "/store/redis/backups/{filename}",
            get(redis::download_backup).delete(redis::delete_backup),
        )
        // Native MongoDB administration (0600 temp JS/YAML scripts + mongod.conf)
        .route("/store/mongo/overview", get(mongo::overview))
        .route(
            "/store/mongo/auth",
            put(mongo::save_auth).delete(mongo::clear_auth),
        )
        .route("/store/mongo/databases", post(mongo::create_database))
        .route("/store/mongo/databases/{name}", delete(mongo::drop_database))
        .route(
            "/store/mongo/databases/{name}/backup",
            post(mongo::backup_database).layer(background.clone()),
        )
        .route("/store/mongo/users", post(mongo::create_user))
        .route("/store/mongo/users/{name}", delete(mongo::drop_user))
        .route(
            "/store/mongo/users/{name}/password",
            put(mongo::reset_password),
        )
        .route("/store/mongo/settings", put(mongo::update_settings))
        .route("/store/mongo/control", post(mongo::control))
        .route(
            "/store/mongo/backups/{filename}",
            get(mongo::download_backup).delete(mongo::delete_backup),
        )
        // Stage 2: Backup & Migration Framework
        .route(
            "/backups",
            get(backup::list_backups).merge(post(backup::create_backup).layer(background.clone())),
        )
        .route("/backups/{id}", delete(backup::delete_backup))
        .route(
            "/backups/{id}/restore",
            post(backup::restore_backup).layer(background.clone()),
        )
        .route("/backups/{id}/download", get(backup::download_backup))
        // Stage 3: Firewall (Anti-Lockout + Pure Native nftables + Conflict Takeover)
        .route("/firewall/overview", get(firewall::overview))
        .route("/firewall/rules", post(firewall::upsert_rule))
        .route("/firewall/rules/{id}", delete(firewall::delete_rule))
        .route("/firewall/policy", put(firewall::set_policy))
        .route("/firewall/takeover", post(firewall::takeover_firewall))
        .route("/firewall/sync", post(firewall::sync_now))
        // Stage 3: Security Center (Built-in Lightweight IPS + SSH Hardening)
        .route("/security/overview", get(security::overview))
        .route("/security/config", put(security::save_config))
        .route("/security/bans", post(security::manual_ban))
        .route("/security/bans/{ip}", delete(security::unban_ip))
        .route("/security/whitelist", post(security::add_whitelist))
        .route(
            "/security/whitelist/{ip}",
            delete(security::remove_whitelist),
        )
        .route("/security/scan", post(security::scan_now))
        .route("/security/analyze", post(security::analyze_sample))
        .route("/security/ssh", put(security::update_ssh_hardening))
        .route(
            "/security/ssh/confirm",
            post(security::confirm_ssh_hardening),
        )
        .route(
            "/security/ssh/rollback",
            post(security::rollback_ssh_hardening),
        )
        .route("/security/vuln/scan", post(security::scan_vulnerabilities))
        .route(
            "/security/vuln/fix",
            post(security::fix_vulnerabilities).layer(background.clone()),
        )
        .route(
            "/security/vuln/config",
            get(security::get_vuln_watch_config).put(security::save_vuln_watch_config),
        )
        // Stage 3: Log Center
        .route("/logs/sources", get(logs::list_sources))
        .route("/logs/tail", get(logs::tail_log))
        .route("/logs/truncate", post(logs::truncate_log))
        // Stage 3: Cron Jobs
        .route("/cron/jobs", get(cron::list_jobs).post(cron::upsert_job))
        .route("/cron/jobs/{id}", delete(cron::delete_job))
        .route(
            "/cron/jobs/{id}/run",
            post(cron::run_now).layer(background.clone()),
        )
        .route("/cron/runs", get(cron::list_runs))
        // Stage 4: Master/Agent Cluster, NAT Reverse WS, Batch Ops, Central Backups & Self-Update
        .route("/agent/ws", get(cluster::agent_ws))
        .route(
            "/cluster/nodes",
            get(cluster::list_nodes).post(cluster::create_node),
        )
        .route(
            "/cluster/nodes/{id}",
            put(cluster::update_node).delete(cluster::delete_node),
        )
        .route(
            "/cluster/link",
            get(cluster::get_cluster_link).put(cluster::save_cluster_link),
        )
        .route(
            "/cluster/nodes/{id}/pull-backup",
            post(cluster::pull_node_backup),
        )
        .route("/cluster/batch/exec", post(cluster::batch_exec))
        .route(
            "/cluster/batch/update-software",
            post(cluster::batch_update_software),
        )
        .route(
            "/cluster/batch/self-update",
            post(cluster::batch_self_update),
        )
        .route("/cluster/jobs", get(cluster::list_jobs))
        .route("/cluster/backups", get(cluster::list_master_backups))
        .route(
            "/cluster/backups/{id}/push-restore",
            post(cluster::push_restore_backup),
        )
        .route(
            "/cluster/backups/{id}/download",
            get(cluster::download_master_backup),
        )
        .route(
            "/cluster/backups/{id}",
            delete(cluster::delete_master_backup),
        )
        .route("/update/check", post(cluster::check_update))
        .route("/update/apply", post(cluster::apply_self_update))
        .route(
            "/settings/proxy",
            get(cluster::get_proxy_config).put(cluster::save_proxy_config),
        )
        .route("/settings/proxy/test", post(cluster::test_proxy_config))
        .route(
            "/settings/tls",
            get(cluster::get_panel_tls).put(cluster::save_panel_tls),
        )
        .route(
            "/notify/config",
            get(cluster::get_notify_config).put(cluster::save_notify_config),
        )
        .route("/notify/test", post(cluster::test_notify));

    Router::new()
        .nest("/api", api)
        .route("/", get(assets::serve_index))
        .route("/{*path}", get(assets::serve_static))
        .with_state(state)
}

async fn entry_dispatcher(
    State((state, inner)): State<(AppState, Router)>,
    mut req: Request,
) -> Response {
    let entry = state.current_entry();
    let orig_path = req.uri().path().to_string();
    let is_https = req
        .extensions()
        .get::<RequestIsHttps>()
        .map(|r| r.0)
        .unwrap_or(false);
    let tls_cfg = state.tls.config_snapshot();

    // Optional strict Host/domain binding: return stealth 404 when accessed by raw IP or other Host.
    // Exempt `/api/agent/ws` so existing NAT Agent reverse tunnels never break if admin binds a Web domain.
    if !tls_cfg.bind_domain.is_empty() && orig_path != "/api/agent/ws" {
        let host_hdr = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok());
        if !panel_tls::host_matches_bind_domain(host_hdr, &tls_cfg.bind_domain) {
            return (
                StatusCode::NOT_FOUND,
                [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                "404 Not Found",
            )
                .into_response();
        }
    }

    // Allow outbound NAT Agents to connect via `/api/agent/ws` independently of Web UI `security_entry`
    // changes so rotating the admin security entry never disconnects deployed Agent nodes.
    // (`agent_ws` itself enforces 256-bit `node_token` verification and returns stealth 404 on mismatch.)
    if !entry.is_empty() && orig_path != "/api/agent/ws" {
        let entry_slash = format!("{}/", entry);

        let stripped = if orig_path == entry {
            "/".to_string()
        } else if let Some(rest) = orig_path.strip_prefix(&entry_slash) {
            format!("/{}", rest)
        } else {
            return (
                StatusCode::NOT_FOUND,
                [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                "404 Not Found",
            )
                .into_response();
        };

        let new_pq = match req.uri().query() {
            Some(q) => format!("{}?{}", stripped, q),
            None => stripped,
        };
        if let Ok(new_uri) = new_pq.parse::<Uri>() {
            *req.uri_mut() = new_uri;
        }
    }

    // Transparent Master -> Target Node HTTP API tunneling when `X-Target-Node` header or `_node` query is set.
    if let Some(target_node) = extract_target_node_id(&req)
        && should_proxy_api_to_node(req.uri().path())
    {
        let mut resp = handle_tunneled_api_request(&state, &target_node, req).await;
        if is_https && tls_cfg.enabled && tls_cfg.hsts && tls_cfg.mode != "self_signed" {
            resp.headers_mut().insert(
                header::STRICT_TRANSPORT_SECURITY,
                HeaderValue::from_static("max-age=15552000; includeSubDomains"),
            );
        }
        return resp;
    }

    match inner.oneshot(req).await {
        Ok(mut resp) => {
            if is_https && tls_cfg.enabled && tls_cfg.hsts && tls_cfg.mode != "self_signed" {
                resp.headers_mut().insert(
                    header::STRICT_TRANSPORT_SECURITY,
                    HeaderValue::from_static("max-age=15552000; includeSubDomains"),
                );
            }
            resp
        }
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error").into_response(),
    }
}

fn extract_target_node_id(req: &Request) -> Option<String> {
    if let Some(val) = req
        .headers()
        .get("x-target-node")
        .and_then(|v| v.to_str().ok())
    {
        let t = val.trim();
        if !t.is_empty() && t != "local" {
            return Some(t.to_string());
        }
    }
    if let Some(q) = req.uri().query() {
        for pair in q.split('&') {
            if let Some(v) = pair.strip_prefix("_node=") {
                let decoded = v.trim();
                if !decoded.is_empty() && decoded != "local" {
                    return Some(decoded.to_string());
                }
            }
        }
    }
    None
}

fn should_proxy_api_to_node(path: &str) -> bool {
    if !path.starts_with("/api/") {
        return false;
    }
    let master_only_prefixes = [
        "/api/auth/",
        "/api/nodes",
        "/api/cluster/",
        "/api/agent/",
        "/api/settings/security",
        "/api/settings/tls",
        "/api/terminal/ws",
    ];
    !master_only_prefixes
        .iter()
        .any(|p| path == *p || path.starts_with(p))
}

fn strip_node_query_param(uri: &Uri) -> String {
    let path = uri.path();
    let Some(q) = uri.query() else {
        return path.to_string();
    };
    let kept: Vec<&str> = q
        .split('&')
        .filter(|pair| !pair.is_empty() && !pair.starts_with("_node="))
        .collect();
    if kept.is_empty() {
        path.to_string()
    } else {
        format!("{}?{}", path, kept.join("&"))
    }
}

fn json_error_response(status: StatusCode, msg: impl Into<String>) -> Response {
    let env = zmpanel_core::ApiResponse::<()>::fail(status.as_u16(), msg);
    let body = serde_json::to_vec(&env).unwrap_or_default();
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap()
}

async fn handle_tunneled_api_request(
    state: &AppState,
    target_node: &str,
    req: Request,
) -> Response {
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0);
    let client_ip = auth_util::extract_real_client_ip(peer, req.headers());
    let raw_token = auth_util::extract_token_from_headers(req.headers());
    let Some(token) = raw_token else {
        return json_error_response(StatusCode::UNAUTHORIZED, "未授权或登录已过期");
    };
    let auth_user = match auth_util::authenticate_token(state, &token, client_ip) {
        Ok(u) => u,
        Err(err) => return json_error_response(StatusCode::UNAUTHORIZED, err.to_string()),
    };

    let method = req.method().as_str().to_string();
    let path_and_query = strip_node_query_param(req.uri());

    // Forward only safe content headers; never forward Master's Authorization/Cookie credentials to nodes
    let mut fwd_headers = Vec::new();
    for (k, v) in req.headers() {
        let lower = k.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "content-type" | "accept" | "range" | "user-agent" | "prefer"
        ) && let Ok(val) = v.to_str()
        {
            fwd_headers.push((lower, val.to_string()));
        }
    }

    let body_bytes = match axum::body::to_bytes(req.into_body(), MAX_TUNNEL_HTTP_BYTES).await {
        Ok(b) => b.to_vec(),
        Err(_) => {
            return json_error_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                format!(
                    "单次隧道请求体超过 {} MB 上限，请点击节点「独立直连 ↗」直传大文件",
                    MAX_TUNNEL_HTTP_BYTES / (1024 * 1024)
                ),
            );
        }
    };

    match state
        .cluster
        .proxy_http_request(
            target_node,
            method,
            path_and_query,
            fwd_headers,
            body_bytes,
            auth_user.user.username,
            auth_user.client_ip,
            TUNNEL_HTTP_TIMEOUT_SECS,
        )
        .await
    {
        Ok(proxied) => {
            let status = StatusCode::from_u16(proxied.status).unwrap_or(StatusCode::BAD_GATEWAY);
            let mut builder = Response::builder().status(status);
            for (k, v) in proxied.headers {
                if let (Ok(hn), Ok(hv)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(&v),
                ) {
                    builder = builder.header(hn, hv);
                }
            }
            builder.body(Body::from(proxied.body)).unwrap_or_else(|_| {
                json_error_response(StatusCode::BAD_GATEWAY, "构造隧道响应失败")
            })
        }
        Err(err) => {
            let status = match err {
                zmpanel_core::AppError::NotFound(_) => StatusCode::BAD_GATEWAY,
                zmpanel_core::AppError::BadRequest(_) => StatusCode::BAD_REQUEST,
                zmpanel_core::AppError::Forbidden(_) => StatusCode::FORBIDDEN,
                _ => StatusCode::BAD_GATEWAY,
            };
            json_error_response(status, err.to_string())
        }
    }
}
