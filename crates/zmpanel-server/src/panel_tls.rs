use axum::{
    Router,
    body::Body,
    extract::ConnectInfo,
    http::{Request, Response, StatusCode, header},
};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use hyper_util::server::conn::auto::Builder as AutoConnBuilder;
use hyper_util::rt::TokioExecutor;
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use std::convert::Infallible;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Once, RwLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;
use tracing::{debug, info, warn};
use zmpanel_core::{AppError, PanelTlsConfig, PanelTlsStatus};

use crate::db::Database;
use crate::files;
use crate::ssl;
use crate::state::AppState;

pub const SETTING_PANEL_TLS: &str = "panel_tls_config";

static CRYPTO_INIT: Once = Once::new();

pub fn ensure_crypto_provider() {
    CRYPTO_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Request extension injected by the listener so handlers can distinguish genuine TLS connections.
#[derive(Debug, Clone, Copy)]
pub struct RequestIsHttps(pub bool);

#[derive(Clone, Default)]
pub struct PanelTlsRuntime {
    pub config: PanelTlsConfig,
    pub acceptor: Option<TlsAcceptor>,
    pub subject_names: Vec<String>,
    pub issuer: String,
    pub not_before: i64,
    pub not_after: i64,
    pub cert_path: String,
}

#[derive(Clone, Default)]
pub struct PanelTlsState {
    inner: Arc<RwLock<PanelTlsRuntime>>,
}

impl PanelTlsState {
    pub fn new() -> Self {
        ensure_crypto_provider();
        Self {
            inner: Arc::new(RwLock::new(PanelTlsRuntime::default())),
        }
    }

    pub fn runtime_snapshot(&self) -> PanelTlsRuntime {
        self.inner.read().expect("tls lock poisoned").clone()
    }

    pub fn is_active(&self) -> bool {
        self.inner.read().expect("tls lock poisoned").acceptor.is_some()
    }

    pub fn config_snapshot(&self) -> PanelTlsConfig {
        self.inner.read().expect("tls lock poisoned").config.clone()
    }

    /// Bootstrap panel TLS from SQLite at process startup.
    /// If stored cert files are missing/corrupt, logs a warning and degrades safely to HTTP so the panel always boots.
    pub fn bootstrap_from_db(&self, db: &Database, data_dir: &Path) {
        ensure_crypto_provider();
        let cfg = load_tls_config(db);
        if !cfg.enabled {
            let mut rt = self.inner.write().expect("tls lock poisoned");
            *rt = PanelTlsRuntime {
                config: cfg,
                ..Default::default()
            };
            return;
        }
        match resolve_and_build_runtime(db, data_dir, cfg.clone()) {
            Ok(rt_new) => {
                info!(
                    "Panel native HTTPS active (mode={}, issuer={}, SANs={:?})",
                    rt_new.config.mode, rt_new.issuer, rt_new.subject_names
                );
                let mut rt = self.inner.write().expect("tls lock poisoned");
                *rt = rt_new;
            }
            Err(err) => {
                warn!(
                    "Failed to initialize saved panel HTTPS config ({}), falling back to HTTP: {}",
                    cfg.mode, err
                );
                let mut rt = self.inner.write().expect("tls lock poisoned");
                *rt = PanelTlsRuntime {
                    config: cfg,
                    ..Default::default()
                };
            }
        }
    }

    /// Hot-reload active TLS cert from disk/DB (e.g. immediately after ACME renewal succeeds).
    pub fn reload_from_db(&self, db: &Database, data_dir: &Path) -> Result<bool, AppError> {
        let cfg = load_tls_config(db);
        if !cfg.enabled {
            return Ok(false);
        }
        let rt_new = resolve_and_build_runtime(db, data_dir, cfg)?;
        let mut rt = self.inner.write().expect("tls lock poisoned");
        *rt = rt_new;
        Ok(true)
    }

    /// Validate, persist, and atomically hot-swap panel TLS configuration without restarting the process.
    pub fn apply_config(
        &self,
        db: &Database,
        data_dir: &Path,
        mut cfg: PanelTlsConfig,
        manual_cert_pem: Option<&str>,
        manual_key_pem: Option<&str>,
        regenerate_self_signed: bool,
    ) -> Result<PanelTlsStatus, AppError> {
        ensure_crypto_provider();

        cfg.mode = normalize_tls_mode(&cfg.mode)?;
        cfg.bind_domain = normalize_bind_domain(&cfg.bind_domain)?;
        cfg.self_signed_hosts = clean_hosts_list(&cfg.self_signed_hosts);

        if cfg.mode == "self_signed" {
            // Never allow HSTS with self-signed certificates so browsers won't lock the user out.
            cfg.hsts = false;
        }

        if !cfg.enabled {
            // Preserve existing non-active preferences, save disabled state, and immediately drop acceptor.
            save_tls_config(db, &cfg)?;
            {
                let mut rt = self.inner.write().expect("tls lock poisoned");
                *rt = PanelTlsRuntime {
                    config: cfg,
                    ..Default::default()
                };
            }
            return Ok(self.status(db, data_dir));
        }

        let panel_ssl_dir = panel_ssl_dir(data_dir);
        fs::create_dir_all(&panel_ssl_dir)
            .map_err(|e| AppError::Internal(format!("创建面板 SSL 目录失败: {}", e)))?;

        match cfg.mode.as_str() {
            "ssl_cert" => {
                let cert_id = cfg
                    .ssl_cert_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        AppError::BadRequest("请选择一个已在「SSL 证书中心」签发完成的证书".to_string())
                    })?
                    .to_string();
                let cert_rec = db
                    .get_ssl_cert(&cert_id)
                    .map_err(|e| AppError::Internal(e.to_string()))?
                    .ok_or_else(|| AppError::NotFound("所选 SSL 证书不存在".to_string()))?;
                if !Path::new(&cert_rec.cert_path).is_file() || !Path::new(&cert_rec.key_path).is_file()
                {
                    return Err(AppError::BadRequest(format!(
                        "证书「{}」尚未完成签发落盘，请先在 SSL 证书中心点击「立即签发/续期」",
                        cert_rec.name
                    )));
                }
                cfg.ssl_cert_id = Some(cert_id);
            }
            "self_signed" => {
                let (cert_path, key_path) = self_signed_paths(data_dir);
                if cfg.self_signed_hosts.is_empty() {
                    cfg.self_signed_hosts = default_self_signed_hosts();
                }
                let need_gen = regenerate_self_signed
                    || !cert_path.is_file()
                    || !key_path.is_file()
                    || hosts_changed_from_cert(&cert_path, &cfg.self_signed_hosts);
                if need_gen {
                    let (cert_pem, key_pem, normalized_hosts) =
                        ssl::generate_self_signed_pem(&cfg.self_signed_hosts, 825)?;
                    // Validate with rustls before writing
                    let _ = build_rustls_server_config(&cert_pem, &key_pem)?;
                    fs::write(&cert_path, &cert_pem)
                        .map_err(|e| AppError::Forbidden(format!("写入面板自签证书失败: {}", e)))?;
                    fs::write(&key_path, &key_pem)
                        .map_err(|e| AppError::Forbidden(format!("写入面板自签私钥失败: {}", e)))?;
                    ssl::restrict_key_permissions_pub(&key_path);
                    cfg.self_signed_hosts = normalized_hosts;
                }
            }
            "manual" => {
                let (cert_path, key_path) = manual_cert_paths(data_dir);
                let new_c = manual_cert_pem.map(str::trim).unwrap_or("");
                let new_k = manual_key_pem.map(str::trim).unwrap_or("");
                if !new_c.is_empty() || !new_k.is_empty() {
                    if new_c.is_empty() || new_k.is_empty() {
                        return Err(AppError::BadRequest(
                            "手动导入模式需同时提供 PEM 证书链与私钥".to_string(),
                        ));
                    }
                    // Validate certificate + private key match with rustls BEFORE writing to disk
                    let _ = build_rustls_server_config(new_c, new_k)?;
                    fs::write(&cert_path, new_c)
                        .map_err(|e| AppError::Forbidden(format!("写入面板证书失败: {}", e)))?;
                    fs::write(&key_path, new_k)
                        .map_err(|e| AppError::Forbidden(format!("写入面板私钥失败: {}", e)))?;
                    ssl::restrict_key_permissions_pub(&key_path);
                } else if !cert_path.is_file() || !key_path.is_file() {
                    return Err(AppError::BadRequest(
                        "请粘贴有效的 PEM 证书链（fullchain）和私钥（privkey）".to_string(),
                    ));
                }
            }
            _ => unreachable!(),
        }

        // Build final runtime (strict rustls cert+key verification) before committing DB state
        let rt_new = resolve_and_build_runtime(db, data_dir, cfg.clone())?;
        save_tls_config(db, &cfg)?;
        {
            let mut rt = self.inner.write().expect("tls lock poisoned");
            *rt = rt_new;
        }
        Ok(self.status(db, data_dir))
    }

    pub fn status(&self, _db: &Database, _data_dir: &Path) -> PanelTlsStatus {
        let rt = self.inner.read().expect("tls lock poisoned").clone();
        PanelTlsStatus {
            config: rt.config,
            active: rt.acceptor.is_some(),
            subject_names: rt.subject_names,
            issuer: rt.issuer,
            not_before: rt.not_before,
            not_after: rt.not_after,
            cert_path: rt.cert_path,
            detected_ips: detect_local_ips(),
        }
    }
}

pub fn load_tls_config(db: &Database) -> PanelTlsConfig {
    if let Ok(Some(raw)) = db.get_setting(SETTING_PANEL_TLS)
        && let Ok(parsed) = serde_json::from_str::<PanelTlsConfig>(&raw)
    {
        return parsed;
    }
    PanelTlsConfig::default()
}

pub fn save_tls_config(db: &Database, cfg: &PanelTlsConfig) -> Result<(), AppError> {
    let raw = serde_json::to_string(cfg).map_err(|e| AppError::Internal(e.to_string()))?;
    db.set_setting(SETTING_PANEL_TLS, &raw)
        .map_err(|e| AppError::Internal(format!("保存面板 HTTPS 配置失败: {}", e)))?;
    Ok(())
}

/// Offline emergency switch for `zmpanel disable-ssl` CLI recovery.
pub fn disable_tls_in_db(db: &Database) -> Result<PanelTlsConfig, AppError> {
    let mut cfg = load_tls_config(db);
    cfg.enabled = false;
    cfg.bind_domain.clear();
    cfg.hsts = false;
    save_tls_config(db, &cfg)?;
    Ok(cfg)
}

pub fn panel_ssl_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("ssl").join("panel")
}

fn self_signed_paths(data_dir: &Path) -> (PathBuf, PathBuf) {
    let dir = panel_ssl_dir(data_dir);
    (dir.join("self_signed.crt"), dir.join("self_signed.key"))
}

fn manual_cert_paths(data_dir: &Path) -> (PathBuf, PathBuf) {
    let dir = panel_ssl_dir(data_dir);
    (dir.join("manual.crt"), dir.join("manual.key"))
}

fn normalize_tls_mode(mode: &str) -> Result<String, AppError> {
    match mode.trim().to_lowercase().as_str() {
        "ssl_cert" | "self_signed" | "manual" => Ok(mode.trim().to_lowercase()),
        other => Err(AppError::BadRequest(format!(
            "不支持的面板 HTTPS 证书模式: {}（支持 ssl_cert / self_signed / manual）",
            other
        ))),
    }
}

pub fn normalize_bind_domain(raw: &str) -> Result<String, AppError> {
    let trimmed = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let host_only = strip_host_port(trimmed).to_ascii_lowercase();
    if host_only.is_empty()
        || host_only.contains('*')
        || !host_only
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
    {
        return Err(AppError::BadRequest(
            "绑定访问域名格式无效（请填具体域名，不含通配符、空格或路径，如 panel.example.com）"
                .to_string(),
        ));
    }
    Ok(host_only)
}

/// Strip `:port` from an HTTP `Host` header (supporting both IPv4/domain and bracketed IPv6 `[::1]:8443`).
pub fn strip_host_port(host: &str) -> &str {
    let h = host.trim();
    if let Some(rest) = h.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &rest[..end];
        }
        return h;
    }
    // Only split on ':' if there is a single colon (IPv4/domain:port); leave bare IPv6 intact
    if h.matches(':').count() == 1
        && let Some((left, _)) = h.split_once(':')
    {
        return left;
    }
    h
}

pub fn host_matches_bind_domain(host_header: Option<&str>, bind_domain: &str) -> bool {
    let expected = bind_domain.trim();
    if expected.is_empty() {
        return true;
    }
    let Some(raw_host) = host_header else {
        return false;
    };
    let actual = strip_host_port(raw_host).to_ascii_lowercase();
    actual == expected.to_ascii_lowercase()
}

fn clean_hosts_list(hosts: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in hosts {
        let h = raw
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .trim();
        let h = strip_host_port(h).trim().to_string();
        if !h.is_empty() && !out.contains(&h) {
            out.push(h);
        }
    }
    out
}

fn hosts_changed_from_cert(cert_path: &Path, desired_hosts: &[String]) -> bool {
    let Ok(pem) = fs::read_to_string(cert_path) else {
        return true;
    };
    let Ok(meta) = ssl::parse_pem_certificate(&pem) else {
        return true;
    };
    if meta.domains.len() != desired_hosts.len() {
        return true;
    }
    desired_hosts
        .iter()
        .any(|h| !meta.domains.iter().any(|d| d.eq_ignore_ascii_case(h)))
}

fn default_self_signed_hosts() -> Vec<String> {
    let mut hosts = detect_local_ips();
    if !hosts.iter().any(|h| h == "localhost") {
        hosts.push("localhost".to_string());
    }
    if hosts.is_empty() {
        hosts.push("127.0.0.1".to_string());
    }
    hosts
}

/// Discover local interface IP addresses without any outbound network call (strict zero-telemetry).
pub fn detect_local_ips() -> Vec<String> {
    let mut ips: Vec<String> = Vec::new();
    let networks = sysinfo::Networks::new_with_refreshed_list();
    for (_name, data) in &networks {
        for ip_net in data.ip_networks() {
            let ip = ip_net.addr;
            if ip.is_unspecified() || ip.is_multicast() {
                continue;
            }
            if let IpAddr::V6(v6) = ip {
                // Skip link-local fe80:: addresses
                if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                    continue;
                }
            }
            let s = ip.to_string();
            if !ips.contains(&s) {
                ips.push(s);
            }
        }
    }
    // Sort non-loopback IPv4 first for user readability
    ips.sort_by_key(|s| {
        match s.parse::<IpAddr>() {
            Ok(IpAddr::V4(v4)) if !v4.is_loopback() && !v4.is_private() => 0,
            Ok(IpAddr::V4(v4)) if !v4.is_loopback() => 1,
            Ok(IpAddr::V6(v6)) if !v6.is_loopback() => 2,
            _ => 3,
        }
    });
    if !ips.iter().any(|s| s == "127.0.0.1") {
        ips.push("127.0.0.1".to_string());
    }
    ips
}

fn resolve_and_build_runtime(
    db: &Database,
    data_dir: &Path,
    cfg: PanelTlsConfig,
) -> Result<PanelTlsRuntime, AppError> {
    let (cert_path, key_path) = match cfg.mode.as_str() {
        "ssl_cert" => {
            let cid = cfg
                .ssl_cert_id
                .as_deref()
                .ok_or_else(|| AppError::BadRequest("未指定关联的 SSL 证书".to_string()))?;
            let rec = db
                .get_ssl_cert(cid)
                .map_err(|e| AppError::Internal(e.to_string()))?
                .ok_or_else(|| AppError::NotFound("关联的 SSL 证书不存在".to_string()))?;
            (PathBuf::from(rec.cert_path), PathBuf::from(rec.key_path))
        }
        "self_signed" => self_signed_paths(data_dir),
        "manual" => manual_cert_paths(data_dir),
        other => {
            return Err(AppError::BadRequest(format!("不支持的证书模式: {}", other)));
        }
    };

    let cert_pem = fs::read_to_string(&cert_path)
        .map_err(|e| AppError::BadRequest(format!("读取证书文件失败 ({}): {}", cert_path.display(), e)))?;
    let key_pem = fs::read_to_string(&key_path)
        .map_err(|e| AppError::BadRequest(format!("读取私钥文件失败 ({}): {}", key_path.display(), e)))?;

    let server_cfg = build_rustls_server_config(&cert_pem, &key_pem)?;
    let meta = ssl::parse_pem_certificate(&cert_pem)?;

    Ok(PanelTlsRuntime {
        config: cfg,
        acceptor: Some(TlsAcceptor::from(server_cfg)),
        subject_names: meta.domains,
        issuer: meta.issuer,
        not_before: meta.not_before,
        not_after: meta.not_after,
        cert_path: files::normalize_display_path(&cert_path),
    })
}

pub fn build_rustls_server_config(
    cert_pem: &str,
    key_pem: &str,
) -> Result<Arc<ServerConfig>, AppError> {
    ensure_crypto_provider();

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| AppError::BadRequest(format!("解析 PEM 证书链失败: {}", e)))?;
    if certs.is_empty() {
        return Err(AppError::BadRequest(
            "未在证书文件中解析到有效的 PEM 证书（应包含 -----BEGIN CERTIFICATE-----）".to_string(),
        ));
    }

    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|e| {
        AppError::BadRequest(format!(
            "解析 PEM 私钥失败（支持 PKCS#8 / RSA / EC 私钥）: {}",
            e
        ))
    })?;

    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| {
            AppError::BadRequest(format!("证书与私钥校验不匹配或无效，已拒绝启用: {}", e))
        })?;
    // Prefer HTTP/1.1 so WebSocket upgrades (Web Terminal & NAT Agent WS) work universally across all browsers/clients
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

    Ok(Arc::new(cfg))
}

fn sanitize_redirect_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '/' | '\\' | '@' | '?' | '#'))
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn build_https_redirect_response(req: &Request<Incoming>, fallback_port: u16) -> Response<Body> {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .and_then(sanitize_redirect_host);

    let Some(host) = host else {
        return Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
            .body(Body::from(format!(
                "Plain HTTP request sent to HTTPS port ({}). Please use https://.",
                fallback_port
            )))
            .unwrap();
    };

    let pq = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    let location = format!("https://{}{}", host, pq);

    Response::builder()
        .status(StatusCode::PERMANENT_REDIRECT)
        .header(header::LOCATION, location)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from("Redirecting to HTTPS..."))
        .unwrap()
}

async fn serve_http_stream<IO>(
    io: IO,
    app: Router,
    peer: SocketAddr,
    is_https: bool,
) where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service = hyper::service::service_fn(move |req: Request<Incoming>| {
        let app = app.clone();
        async move {
            let (mut parts, body) = req.into_parts();
            parts.extensions.insert(ConnectInfo(peer));
            parts.extensions.insert(RequestIsHttps(is_https));
            let axum_req = Request::from_parts(parts, Body::new(body));
            let resp = app
                .oneshot(axum_req)
                .await
                .unwrap_or_else(|e| match e {});
            Ok::<_, Infallible>(resp)
        }
    });

    let builder = AutoConnBuilder::new(TokioExecutor::new());
    if let Err(err) = builder
        .serve_connection_with_upgrades(TokioIo::new(io), service)
        .await
    {
        debug!("HTTP connection closed ({}, tls={}): {}", peer, is_https, err);
    }
}

async fn serve_https_redirect_stream<IO>(io: IO, fallback_port: u16)
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service = hyper::service::service_fn(move |req: Request<Incoming>| async move {
        Ok::<_, Infallible>(build_https_redirect_response(&req, fallback_port))
    });
    let builder = AutoConnBuilder::new(TokioExecutor::new());
    let _ = builder.serve_connection(TokioIo::new(io), service).await;
}

/// Serve Axum router with live hot-reloading TLS and same-port HTTP -> HTTPS 308 redirect.
pub async fn serve_with_dynamic_tls(
    listener: TcpListener,
    app: Router,
    state: AppState,
) -> std::io::Result<()> {
    let local_port = listener.local_addr().map(|a| a.port()).unwrap_or(18080);

    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                warn!("TCP accept error: {}", err);
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let _ = tcp.set_nodelay(true);

        let app_c = app.clone();
        let rt = state.tls.runtime_snapshot();

        tokio::spawn(async move {
            let Some(acceptor) = rt.acceptor else {
                serve_http_stream(tcp, app_c, peer, false).await;
                return;
            };

            // Peek first byte to detect TLS ClientHello (0x16) vs accidental plain HTTP on the same port
            let mut peek_buf = [0u8; 1];
            let peek_res =
                tokio::time::timeout(Duration::from_secs(5), tcp.peek(&mut peek_buf)).await;
            match peek_res {
                Ok(Ok(1)) if peek_buf[0] == 0x16 => {
                    match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await
                    {
                        Ok(Ok(tls_stream)) => {
                            serve_http_stream(tls_stream, app_c, peer, true).await;
                        }
                        Ok(Err(err)) => {
                            debug!("TLS handshake failed from {}: {}", peer, err);
                        }
                        Err(_) => {
                            debug!("TLS handshake timed out from {}", peer);
                        }
                    }
                }
                Ok(Ok(1)) => {
                    if rt.config.force_https {
                        serve_https_redirect_stream(tcp, local_port).await;
                    } else {
                        serve_http_stream(tcp, app_c, peer, false).await;
                    }
                }
                _ => {}
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_signed_ip_san_builds_valid_rustls_config_and_parses_ip() {
        ensure_crypto_provider();
        let hosts = vec![
            "203.0.113.10".to_string(),
            "127.0.0.1".to_string(),
            "p1.example.com".to_string(),
        ];
        let (cert_pem, key_pem, clean) = ssl::generate_self_signed_pem(&hosts, 365).unwrap();
        assert_eq!(clean, hosts);

        // Must parse both IPv4 SANs and DNS SAN back out of X.509
        let meta = ssl::parse_pem_certificate(&cert_pem).unwrap();
        assert!(meta.domains.contains(&"203.0.113.10".to_string()));
        assert!(meta.domains.contains(&"127.0.0.1".to_string()));
        assert!(meta.domains.contains(&"p1.example.com".to_string()));
        assert!(meta.not_after > meta.not_before + 300 * 86400);

        // Must load cleanly into rustls::ServerConfig
        let cfg = build_rustls_server_config(&cert_pem, &key_pem).unwrap();
        assert_eq!(cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);

        // Mismatched key must be rejected before activation
        let (_other_cert, other_key, _) =
            ssl::generate_self_signed_pem(&["127.0.0.1".to_string()], 30).unwrap();
        assert!(build_rustls_server_config(&cert_pem, &other_key).is_err());
    }

    #[test]
    fn bind_domain_normalization_and_matching_works() {
        assert_eq!(
            normalize_bind_domain("https://P1.example.com:8443/login").unwrap(),
            "p1.example.com"
        );
        assert!(normalize_bind_domain("*.example.com").is_err());
        assert!(host_matches_bind_domain(
            Some("p1.example.com:8443"),
            "p1.example.com"
        ));
        assert!(!host_matches_bind_domain(
            Some("203.0.113.10:8443"),
            "p1.example.com"
        ));
        assert!(host_matches_bind_domain(Some("203.0.113.10:8443"), ""));
        assert_eq!(strip_host_port("[::1]:8443"), "::1");
        assert_eq!(strip_host_port("example.com:443"), "example.com");
    }
}
