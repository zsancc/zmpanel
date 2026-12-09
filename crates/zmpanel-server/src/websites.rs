use chrono::Utc;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zmpanel_core::{AppError, NginxSecurityConfig, SslCertificate, WebsiteKind, WebsiteRecord};

use crate::docker::split_command_args;
use crate::files;
use crate::state::AppState;
use crate::store;

struct ManagedProc {
    child: OptionalChild,
    pid: Option<u32>,
    restart_count: u32,
    recent_crashes: Vec<i64>,
    cooldown_until: i64,
}

enum OptionalChild {
    Running(Child),
    Exited,
}

/// Built-in cross-platform lightweight process supervisor for Rust / Go / Python web apps.
/// Works seamlessly on Debian (systemd), Alpine (OpenRC), LXC/OpenVZ NAT VPS without systemd, and Windows.
#[derive(Default)]
pub struct ProcessSupervisor {
    procs: Mutex<HashMap<String, ManagedProc>>,
}

#[derive(Debug, Clone)]
pub struct RuntimeStatus {
    pub status: String,
    pub pid: Option<u32>,
    pub restart_count: u32,
}

impl ProcessSupervisor {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn get_status(&self, site_id: &str, kind: &WebsiteKind) -> RuntimeStatus {
        if matches!(kind, WebsiteKind::Proxy | WebsiteKind::Static) {
            return RuntimeStatus {
                status: "nginx".to_string(),
                pid: None,
                restart_count: 0,
            };
        }
        let mut guard = self.procs.lock().expect("supervisor poisoned");
        let now = Utc::now().timestamp();
        if let Some(proc_info) = guard.get_mut(site_id) {
            if let OptionalChild::Running(ref mut ch) = proc_info.child {
                match ch.try_wait() {
                    Ok(None) => {
                        return RuntimeStatus {
                            status: "running".to_string(),
                            pid: proc_info.pid,
                            restart_count: proc_info.restart_count,
                        };
                    }
                    Ok(Some(_)) | Err(_) => {
                        proc_info.child = OptionalChild::Exited;
                        proc_info.pid = None;
                    }
                }
            }
            let status = if proc_info.cooldown_until > now {
                "backoff".to_string()
            } else {
                "exited".to_string()
            };
            return RuntimeStatus {
                status,
                pid: None,
                restart_count: proc_info.restart_count,
            };
        }
        RuntimeStatus {
            status: "stopped".to_string(),
            pid: None,
            restart_count: 0,
        }
    }

    pub fn start_site(&self, site: &WebsiteRecord, logs_dir: &Path) -> Result<u32, AppError> {
        self.start_site_internal(site, logs_dir, false)
    }

    fn start_site_internal(
        &self,
        site: &WebsiteRecord,
        logs_dir: &Path,
        is_auto_heal: bool,
    ) -> Result<u32, AppError> {
        if matches!(site.kind, WebsiteKind::Proxy | WebsiteKind::Static) {
            return Err(AppError::BadRequest(
                "静态站点和纯反向代理站点由 Nginx 托管，无需启动独立后端进程".to_string(),
            ));
        }

        let prev_restarts = {
            let mut guard = self.procs.lock().expect("supervisor poisoned");
            let prev = guard.get(&site.id).map(|p| p.restart_count).unwrap_or(0);
            if let Some(mut old) = guard.remove(&site.id)
                && let OptionalChild::Running(ref mut ch) = old.child
            {
                let _ = ch.kill();
                let _ = ch.wait();
            }
            prev
        };

        let tokens = split_command_args(&site.start_cmd)?;
        if tokens.is_empty() {
            return Err(AppError::BadRequest("请先填写启动命令".to_string()));
        }

        let work_dir = files::resolve_safe_path(&site.root_dir)?;
        if !work_dir.is_dir() {
            return Err(AppError::NotFound(format!(
                "项目根目录不存在: {}",
                site.root_dir
            )));
        }

        let site_logs_dir = logs_dir.join("sites");
        fs::create_dir_all(&site_logs_dir)
            .map_err(|e| AppError::Internal(format!("创建日志目录失败: {}", e)))?;
        let log_path = site_logs_dir.join(format!("{}.log", site.id));
        let stdout_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .map_err(|e| AppError::Internal(format!("打开项目日志文件失败: {}", e)))?;
        let stderr_file = stdout_file
            .try_clone()
            .map_err(|e| AppError::Internal(format!("克隆日志句柄失败: {}", e)))?;

        let mut program = tokens[0].clone();
        let args = &tokens[1..];

        // Resolve Python virtual environment executable / PATH when kind == Python
        let mut extra_path_prefix: Option<PathBuf> = None;
        if site.kind == WebsiteKind::Python
            && let Some(ref venv) = site.python_venv
            && !venv.trim().is_empty()
        {
            let venv_path = PathBuf::from(venv.trim());
            #[cfg(windows)]
            let bin_dir = venv_path.join("Scripts");
            #[cfg(not(windows))]
            let bin_dir = venv_path.join("bin");

            if bin_dir.is_dir() {
                let candidate = bin_dir.join(&program);
                if candidate.is_file() {
                    program = candidate.to_string_lossy().to_string();
                } else {
                    #[cfg(windows)]
                    {
                        let exe_cand = bin_dir.join(format!("{}.exe", program));
                        if exe_cand.is_file() {
                            program = exe_cand.to_string_lossy().to_string();
                        }
                    }
                }
                extra_path_prefix = Some(bin_dir);
            }
        }

        let mut cmd = Command::new(&program);
        cmd.args(args)
            .current_dir(&work_dir)
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::from(stderr_file));

        if let Some(bin_dir) = extra_path_prefix {
            let cur_path = std::env::var_os("PATH").unwrap_or_default();
            let mut paths = vec![bin_dir];
            paths.extend(std::env::split_paths(&cur_path));
            if let Ok(joined) = std::env::join_paths(paths) {
                cmd.env("PATH", joined);
            }
            if let Some(ref venv) = site.python_venv {
                cmd.env("VIRTUAL_ENV", venv);
            }
        }

        for line in site.env_vars.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim();
                if !key.is_empty() {
                    cmd.env(key, v.trim());
                }
            }
        }
        cmd.env("PORT", site.listen_port.to_string());

        let child = cmd
            .spawn()
            .map_err(|e| AppError::BadRequest(format!("启动项目进程失败 ({}): {}", program, e)))?;
        let pid = child.id();

        let mut guard = self.procs.lock().expect("supervisor poisoned");
        guard.insert(
            site.id.clone(),
            ManagedProc {
                child: OptionalChild::Running(child),
                pid: Some(pid),
                restart_count: if is_auto_heal { prev_restarts + 1 } else { 0 },
                recent_crashes: Vec::new(),
                cooldown_until: 0,
            },
        );
        Ok(pid)
    }

    pub fn stop_site(&self, site_id: &str) -> Result<(), AppError> {
        let mut guard = self.procs.lock().expect("supervisor poisoned");
        if let Some(mut proc_info) = guard.remove(site_id)
            && let OptionalChild::Running(ref mut ch) = proc_info.child
        {
            let _ = ch.kill();
            let _ = ch.wait();
        }
        Ok(())
    }

    /// Reconcile running children against desired DB state:
    /// - Bootstraps sites with `desired_running == true` on panel startup;
    /// - Automatically restarts crashed processes when `auto_restart == true`, with crash-loop backoff.
    pub fn reconcile(&self, sites: &[WebsiteRecord], logs_dir: &Path) {
        let now = Utc::now().timestamp();
        for site in sites {
            if matches!(site.kind, WebsiteKind::Proxy | WebsiteKind::Static) {
                continue;
            }
            if !site.desired_running || site.start_cmd.trim().is_empty() {
                continue;
            }

            let mut should_spawn = false;
            let mut is_heal = false;
            let mut entered_backoff = false;

            {
                let mut guard = self.procs.lock().expect("supervisor poisoned");
                match guard.get_mut(&site.id) {
                    None => {
                        // Initial boot recovery
                        should_spawn = true;
                        is_heal = false;
                    }
                    Some(info) => {
                        let exited = match info.child {
                            OptionalChild::Running(ref mut ch) => match ch.try_wait() {
                                Ok(None) => false,
                                Ok(Some(_)) | Err(_) => {
                                    info.child = OptionalChild::Exited;
                                    info.pid = None;
                                    info.recent_crashes.retain(|&ts| now - ts <= 30);
                                    info.recent_crashes.push(now);
                                    if info.recent_crashes.len() >= 5 {
                                        info.cooldown_until = now + 60;
                                        info.recent_crashes.clear();
                                        entered_backoff = true;
                                    }
                                    true
                                }
                            },
                            OptionalChild::Exited => true,
                        };
                        if exited && site.auto_restart && now >= info.cooldown_until {
                            should_spawn = true;
                            is_heal = true;
                        }
                    }
                }
            }

            if entered_backoff {
                let log_path = logs_dir.join("sites").join(format!("{}.log", site.id));
                if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
                    let _ = writeln!(
                        f,
                        "[zmpanel supervisor] 进程在 30 秒内连续异常退出 5 次，进入 60 秒冷却退避保护..."
                    );
                }
            }

            if should_spawn {
                let prev_crashes = {
                    let guard = self.procs.lock().expect("supervisor poisoned");
                    guard
                        .get(&site.id)
                        .map(|p| p.recent_crashes.clone())
                        .unwrap_or_default()
                };
                if self.start_site_internal(site, logs_dir, is_heal).is_ok() && !prev_crashes.is_empty() {
                    let mut guard = self.procs.lock().expect("supervisor poisoned");
                    if let Some(p) = guard.get_mut(&site.id) {
                        p.recent_crashes = prev_crashes;
                    }
                }
            }
        }
    }
}

pub fn spawn_website_supervisor(state: AppState) {
    tokio::spawn(async move {
        // Ensure Nginx global http_security.conf, server_waf.conf, managed site configs,
        // and /etc/nginx/.../00-zmpanel.conf bridge are reconciled immediately on startup/upgrade.
        {
            let st_ng = state.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if let Err(err) = reconcile_all_nginx_configs(&st_ng) {
                    tracing::warn!("Startup Nginx config reconciliation warning: {}", err);
                }
            })
            .await;
        }

        // Bootstrap desired running websites shortly after startup, then monitor every 5s
        tokio::time::sleep(Duration::from_millis(500)).await;
        loop {
            let st = state.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(sites) = st.db.list_websites() {
                    let logs_dir = st.config_snapshot().logs_dir();
                    st.supervisor.reconcile(&sites, &logs_dir);
                }
            })
            .await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
}

pub fn read_site_logs(logs_dir: &Path, site_id: &str, max_lines: usize) -> Result<String, AppError> {
    let cap = max_lines.clamp(20, 2000);
    let mut sections = Vec::new();

    let proc_log = logs_dir.join("sites").join(format!("{}.log", site_id));
    if proc_log.is_file() {
        let lines = files::read_file_tail_lines(&proc_log, 512 * 1024, cap);
        if !lines.is_empty() {
            sections.push(format!("=== 进程守护输出 ({}) ===\n{}", files::normalize_display_path(&proc_log), lines.join("\n")));
        }
    }

    let ng_err = logs_dir.join("nginx").join(format!("{}.error.log", site_id));
    if ng_err.is_file() {
        let lines = files::read_file_tail_lines(&ng_err, 256 * 1024, cap.min(300));
        if !lines.is_empty() {
            sections.push(format!("=== Nginx 站点错误日志 ===\n{}", lines.join("\n")));
        }
    }

    let ng_acc = logs_dir.join("nginx").join(format!("{}.access.log", site_id));
    if ng_acc.is_file() {
        let lines = files::read_file_tail_lines(&ng_acc, 256 * 1024, cap.min(300));
        if !lines.is_empty() {
            sections.push(format!("=== Nginx 最近访问日志 ===\n{}", lines.join("\n")));
        }
    }

    if sections.is_empty() {
        Ok("暂无运行或访问日志输出（若外部浏览器无法打开，请检查域名 DNS 解析、国内机房未备案 SNI 拦截、安全组端口或 SSL 证书绑定状态）".to_string())
    } else {
        Ok(sections.join("\n\n"))
    }
}

pub fn parse_nginx_version(version_text: &str) -> Option<(u32, u32, u32)> {
    let idx = version_text.find('/')?;
    let ver_part = &version_text[idx + 1..];
    let clean: String = ver_part
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let mut nums = clean.split('.').filter_map(|s| s.parse::<u32>().ok());
    let major = nums.next()?;
    let minor = nums.next().unwrap_or(0);
    let patch = nums.next().unwrap_or(0);
    Some((major, minor, patch))
}

pub fn system_nginx_supports_http2_directive() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("nginx").arg("-v").output() {
            let txt = format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            if let Some(ver) = parse_nginx_version(&txt) {
                return ver >= (1, 25, 1);
            }
        }
    }
    // Default to universally compatible `listen 443 ssl http2;` when Nginx version is unknown
    // (because `http2 on;` is a fatal `[emerg]` on Debian 11/12 & Ubuntu 22.04 Nginx < 1.25.1,
    // and `reconcile_all_nginx_configs` upgrades to `http2 on;` once Nginx >= 1.25.1 is detected).
    false
}

pub fn generate_nginx_config(site: &WebsiteRecord, ssl_cert: Option<&SslCertificate>) -> String {
    generate_nginx_config_with_dirs(site, ssl_cert, None)
}

pub fn generate_nginx_config_with_dirs(
    site: &WebsiteRecord,
    ssl_cert: Option<&SslCertificate>,
    data_dir: Option<&Path>,
) -> String {
    generate_nginx_config_full(
        site,
        ssl_cert,
        data_dir,
        system_nginx_supports_http2_directive(),
    )
}

pub fn generate_nginx_config_full(
    site: &WebsiteRecord,
    ssl_cert: Option<&SslCertificate>,
    data_dir: Option<&Path>,
    modern_http2_directive: bool,
) -> String {
    if let Some(ref custom) = site.custom_nginx
        && !custom.trim().is_empty()
    {
        return custom.clone();
    }

    let server_names = if site.domains.is_empty() {
        "_".to_string()
    } else {
        site.domains.join(" ")
    };

    let mut common_snippets = String::new();
    if let Some(mb) = site.client_max_body_mb.filter(|&v| v > 0) {
        common_snippets.push_str(&format!(
            "    client_max_body_size {}m;\n\n",
            mb.clamp(1, 4096)
        ));
    }

    if let Some(dd) = data_dir {
        let ng_log_dir = dd.join("logs").join("nginx");
        let _ = fs::create_dir_all(&ng_log_dir);
        let acc_path = files::normalize_display_path(&ng_log_dir.join(format!("{}.access.log", site.id)));
        let err_path = files::normalize_display_path(&ng_log_dir.join(format!("{}.error.log", site.id)));
        common_snippets.push_str(&format!(
            "    access_log {};\n    error_log  {} warn;\n\n",
            acc_path, err_path
        ));
        let acme_root = files::normalize_display_path(&dd.join("acme-webroot"));
        common_snippets.push_str(&format!(
            "    location ^~ /.well-known/acme-challenge/ {{\n        root {};\n        default_type \"text/plain\";\n        allow all;\n    }}\n\n",
            acme_root
        ));
        let nginx_dir = dd.join("nginx");
        let _ = fs::create_dir_all(&nginx_dir);
        let waf_file = nginx_dir.join("server_waf.conf");
        if !waf_file.is_file() {
            let _ = fs::write(
                &waf_file,
                store::render_nginx_server_waf_conf(&NginxSecurityConfig::default()),
            );
        }
        common_snippets.push_str(&format!(
            "    include {};\n\n",
            files::normalize_display_path(&waf_file)
        ));
    }

    let location_block = match site.kind {
        WebsiteKind::Static => {
            let try_line = if site.spa_fallback {
                "        try_files $uri $uri/ /index.html;"
            } else {
                "        try_files $uri $uri/ =404;"
            };
            format!(
                "    root {};\n    index index.html index.htm;\n\n{}    location / {{\n{}\n    }}",
                site.root_dir, common_snippets, try_line
            )
        }
        WebsiteKind::Proxy | WebsiteKind::Rust | WebsiteKind::Go | WebsiteKind::Python => {
            let upstream = match site.kind {
                WebsiteKind::Proxy => site
                    .proxy_target
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| format!("http://127.0.0.1:{}", site.listen_port)),
                _ => format!("http://127.0.0.1:{}", site.listen_port),
            };
            let ws_lines = if site.websocket_enabled {
                "\n        proxy_http_version 1.1;\n        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection \"upgrade\";"
            } else {
                ""
            };
            format!(
                "{}    location / {{\n        proxy_pass {upstream};{ws}\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto $scheme;\n        proxy_read_timeout 120s;\n    }}",
                common_snippets,
                upstream = upstream,
                ws = ws_lines
            )
        }
    };

    if let Some(cert) = ssl_cert {
        let mut out = String::new();
        if site.force_https {
            let acme_http_loc = if let Some(dd) = data_dir {
                let acme_root = files::normalize_display_path(&dd.join("acme-webroot"));
                format!(
                    "    location ^~ /.well-known/acme-challenge/ {{\n        root {};\n        default_type \"text/plain\";\n        allow all;\n    }}\n    location / {{\n        return 301 https://$host$request_uri;\n    }}",
                    acme_root
                )
            } else {
                "    return 301 https://$host$request_uri;".to_string()
            };
            out.push_str(&format!(
                "server {{\n    listen 80;\n    listen [::]:80;\n    server_name {server_names};\n{acme_http_loc}\n}}\n\n"
            ));
        }
        let listen_https = if modern_http2_directive {
            "    listen 443 ssl;\n    listen [::]:443 ssl;\n    http2 on;"
        } else {
            "    listen 443 ssl http2;\n    listen [::]:443 ssl http2;"
        };
        out.push_str(&format!(
            "# Managed by zmpanel ({kind} site: {name})\nserver {{\n{listen_https}\n    server_name {server_names};\n\n    ssl_certificate {cert_path};\n    ssl_certificate_key {key_path};\n    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_ciphers HIGH:!aNULL:!MD5;\n\n{location_block}\n}}\n",
            kind = site.kind.as_str(),
            name = site.name,
            listen_https = listen_https,
            cert_path = cert.cert_path,
            key_path = cert.key_path,
        ));
        out
    } else {
        format!(
            "# Managed by zmpanel ({kind} site: {name})\nserver {{\n    listen 80;\n    listen [::]:80;\n    server_name {server_names};\n\n{location_block}\n}}\n",
            kind = site.kind.as_str(),
            name = site.name,
        )
    }
}

/// Inspect `/etc/nginx/nginx.conf`, neutralize conflicting `http`-level `client_max_body_size` (e.g. Alpine `1m`),
/// ensure an active drop-in include (`conf.d/*.conf` or `http.d/*.conf`) exists in `http {}`, and return that drop-in directory.
pub fn ensure_system_nginx_main_prepared() -> Result<Option<PathBuf>, AppError> {
    #[cfg(not(target_os = "linux"))]
    {
        Ok(None)
    }
    #[cfg(target_os = "linux")]
    {
        let main_conf = Path::new("/etc/nginx/nginx.conf");
        if !main_conf.is_file() {
            return Ok(None);
        }
        let raw = fs::read_to_string(main_conf)
            .map_err(|e| AppError::Forbidden(format!("读取 /etc/nginx/nginx.conf 失败: {}", e)))?;

        let preferred_fallback = if Path::new("/etc/nginx/http.d").is_dir()
            && !Path::new("/etc/nginx/conf.d").is_dir()
        {
            "/etc/nginx/http.d"
        } else {
            "/etc/nginx/conf.d"
        };

        let analysis = store::analyze_and_prepare_nginx_conf(&raw, preferred_fallback);
        if analysis.modified {
            let bak = Path::new("/etc/nginx/nginx.conf.zmpanel.bak");
            if !bak.exists() {
                let _ = fs::write(bak, &raw);
            }
            fs::write(main_conf, &analysis.normalized_content).map_err(|e| {
                AppError::Forbidden(format!("更新 /etc/nginx/nginx.conf 挂载配置失败: {}", e))
            })?;
        }

        let (active_dir, stale_dir) = if analysis.includes_conf_d {
            (Path::new("/etc/nginx/conf.d"), Path::new("/etc/nginx/http.d"))
        } else if analysis.includes_http_d {
            (Path::new("/etc/nginx/http.d"), Path::new("/etc/nginx/conf.d"))
        } else {
            (Path::new(preferred_fallback), Path::new(""))
        };

        if !stale_dir.as_os_str().is_empty() {
            let stale_bridge = stale_dir.join("00-zmpanel.conf");
            if stale_bridge.exists() {
                let _ = fs::remove_file(stale_bridge);
            }
        }

        fs::create_dir_all(active_dir).map_err(|e| {
            AppError::Forbidden(format!("创建 Nginx 挂载目录 {} 失败: {}", active_dir.display(), e))
        })?;
        Ok(Some(active_dir.to_path_buf()))
    }
}

/// Inspect whether `http_security.conf` exists on disk and whether `/etc/nginx/.../00-zmpanel.conf`
/// is actually mounted and referencing it.
pub fn inspect_nginx_bridge_status(nginx_dir: &Path) -> (bool, bool, String) {
    let http_sec = nginx_dir.join("http_security.conf");
    let conf_exists = http_sec.is_file();
    let expected_inc = files::normalize_display_path(&http_sec);

    #[cfg(target_os = "linux")]
    {
        let main_conf = Path::new("/etc/nginx/nginx.conf");
        if main_conf.is_file()
            && let Ok(raw) = fs::read_to_string(main_conf)
        {
            let analysis = store::analyze_and_prepare_nginx_conf(&raw, "/etc/nginx/conf.d");
            let dropin = if analysis.includes_conf_d {
                Path::new("/etc/nginx/conf.d")
            } else if analysis.includes_http_d {
                Path::new("/etc/nginx/http.d")
            } else {
                Path::new("/etc/nginx/conf.d")
            };
            let bridge = dropin.join("00-zmpanel.conf");
            let bridge_path = files::normalize_display_path(&bridge);
            let mounted = conf_exists
                && (analysis.includes_conf_d || analysis.includes_http_d || analysis.includes_zmpanel_directly)
                && fs::read_to_string(&bridge)
                    .map(|c| c.contains(&expected_inc))
                    .unwrap_or(false);
            return (conf_exists, mounted, bridge_path);
        }
        (conf_exists, false, "/etc/nginx/conf.d/00-zmpanel.conf".to_string())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = expected_inc;
        (
            conf_exists,
            conf_exists,
            files::normalize_display_path(&nginx_dir.join("00-zmpanel.conf")),
        )
    }
}

/// Ensure `http_security.conf`, `server_waf.conf`, and `/etc/nginx/{conf.d,http.d}/00-zmpanel.conf` are written
/// and aligned with files on disk (without reloading Nginx yet).
pub fn refresh_system_nginx_bridge_only(nginx_dir: &Path) -> Result<(), AppError> {
    let sites_dir = nginx_dir.join("sites");
    fs::create_dir_all(&sites_dir)
        .map_err(|e| AppError::Internal(format!("创建 Nginx 站点配置目录失败: {}", e)))?;
    if let Some(data_dir) = nginx_dir.parent() {
        let _ = fs::create_dir_all(
            data_dir
                .join("acme-webroot")
                .join(".well-known")
                .join("acme-challenge"),
        );
        let _ = fs::create_dir_all(data_dir.join("logs").join("nginx"));
    }

    #[cfg(target_os = "linux")]
    let target_dropin = {
        let has_nginx = Command::new("nginx").arg("-v").output().is_ok();
        if has_nginx {
            ensure_system_nginx_main_prepared()?
        } else {
            None
        }
    };

    // Guarantee http_security.conf and server_waf.conf always exist on disk (never missing!)
    let http_sec = nginx_dir.join("http_security.conf");
    if !http_sec.is_file() {
        fs::write(
            &http_sec,
            store::render_nginx_http_conf(&NginxSecurityConfig::default()),
        )
        .map_err(|e| AppError::Forbidden(format!("写入默认 http_security.conf 失败: {}", e)))?;
    }
    let waf_sec = nginx_dir.join("server_waf.conf");
    if !waf_sec.is_file() {
        fs::write(
            &waf_sec,
            store::render_nginx_server_waf_conf(&NginxSecurityConfig::default()),
        )
        .map_err(|e| AppError::Forbidden(format!("写入默认 server_waf.conf 失败: {}", e)))?;
    }

    #[cfg(target_os = "linux")]
    if let Some(dropin) = target_dropin {
        let bridge_file = dropin.join("00-zmpanel.conf");
        let mut bridge_content = String::from("# Managed by zmpanel - DO NOT EDIT MANUALLY\n");
        if http_sec.is_file() {
            bridge_content.push_str(&format!(
                "include {};\n",
                files::normalize_display_path(&http_sec)
            ));
        }
        bridge_content.push_str(&format!(
            "include {}/*.conf;\n",
            files::normalize_display_path(&sites_dir)
        ));
        fs::write(&bridge_file, bridge_content).map_err(|e| {
            AppError::Forbidden(format!(
                "写入 Nginx 全局挂载文件 {} 失败（需 root 权限）: {}",
                bridge_file.display(),
                e
            ))
        })?;
    }

    Ok(())
}

/// Ensure `/etc/nginx/conf.d/00-zmpanel.conf` (Debian/Ubuntu) or `/etc/nginx/http.d/00-zmpanel.conf` (Alpine)
/// includes our managed `http_security.conf` and `sites/*.conf`, validate via `nginx -t`, and reload Nginx.
pub fn sync_and_reload_system_nginx(nginx_dir: &Path) -> Result<(), AppError> {
    refresh_system_nginx_bridge_only(nginx_dir)?;

    #[cfg(target_os = "linux")]
    {
        let has_nginx = Command::new("nginx").arg("-v").output().is_ok();
        if !has_nginx {
            return Ok(());
        }

        let test_out = Command::new("nginx")
            .arg("-t")
            .output()
            .map_err(|e| AppError::Internal(format!("执行 nginx -t 失败: {}", e)))?;
        if !test_out.status.success() {
            let err_txt = format!(
                "{}\n{}",
                String::from_utf8_lossy(&test_out.stdout),
                String::from_utf8_lossy(&test_out.stderr)
            )
            .trim()
            .to_string();
            return Err(AppError::BadRequest(format!(
                "Nginx 配置语法校验失败（已自动回滚变更）：\n{}",
                err_txt
            )));
        }

        // Reload running Nginx or start it if currently inactive
        let reload = Command::new("nginx").args(["-s", "reload"]).output();
        if !matches!(reload, Ok(ref o) if o.status.success()) {
            let started_systemd = Command::new("systemctl")
                .args(["start", "nginx"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !started_systemd {
                let started_openrc = Command::new("rc-service")
                    .args(["nginx", "start"])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if !started_openrc {
                    let _ = Command::new("nginx").status();
                }
            }
        }
    }

    Ok(())
}

/// Full reconciliation of `http_security.conf`, `server_waf.conf`, all managed websites, and system Nginx bridge.
/// Safe to invoke at panel startup, after Nginx installation, after saving Nginx security settings, or after SSL renewal.
pub fn reconcile_all_nginx_configs(state: &AppState) -> Result<(), AppError> {
    let cfg_snap = state.config_snapshot();
    let data_dir = cfg_snap.data_dir.clone();
    let nginx_dir = cfg_snap.nginx_dir();
    let sites_dir = cfg_snap.nginx_sites_dir();
    fs::create_dir_all(&sites_dir)
        .map_err(|e| AppError::Internal(format!("创建 Nginx 站点目录失败: {}", e)))?;

    let _ = ensure_system_nginx_main_prepared();

    let sec_cfg = store::load_nginx_security_config(&state.db);
    fs::write(
        nginx_dir.join("http_security.conf"),
        store::render_nginx_http_conf(&sec_cfg),
    )
    .map_err(|e| AppError::Forbidden(format!("同步 http_security.conf 失败: {}", e)))?;
    fs::write(
        nginx_dir.join("server_waf.conf"),
        store::render_nginx_server_waf_conf(&sec_cfg),
    )
    .map_err(|e| AppError::Forbidden(format!("同步 server_waf.conf 失败: {}", e)))?;

    if let Ok(sites) = state.db.list_websites() {
        let modern_http2 = system_nginx_supports_http2_directive();
        for site in sites {
            let site_conf_path = sites_dir.join(format!("{}.conf", site.id));
            let has_custom = site
                .custom_nginx
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            if has_custom {
                if !site_conf_path.is_file()
                    && let Some(ref custom) = site.custom_nginx
                {
                    let _ = fs::write(&site_conf_path, custom);
                }
                continue;
            }
            let cert = site
                .ssl_cert_id
                .as_deref()
                .and_then(|cid| state.db.get_ssl_cert(cid).ok().flatten())
                .filter(|c| Path::new(&c.cert_path).is_file() && Path::new(&c.key_path).is_file());
            let content =
                generate_nginx_config_full(&site, cert.as_ref(), Some(&data_dir), modern_http2);
            let _ = fs::write(&site_conf_path, content);
        }
    }

    sync_and_reload_system_nginx(&nginx_dir)
}

pub fn write_site_nginx_conf(
    nginx_sites_dir: &Path,
    site: &WebsiteRecord,
    ssl_cert: Option<&SslCertificate>,
) -> Result<PathBuf, AppError> {
    fs::create_dir_all(nginx_sites_dir)
        .map_err(|e| AppError::Internal(format!("创建 Nginx 站点目录失败: {}", e)))?;
    let nginx_dir = nginx_sites_dir.parent().unwrap_or(nginx_sites_dir);
    let data_dir = nginx_dir.parent();
    let path = nginx_sites_dir.join(format!("{}.conf", site.id));
    let prev = fs::read_to_string(&path).ok();
    let content = generate_nginx_config_with_dirs(site, ssl_cert, data_dir);
    fs::write(&path, content)
        .map_err(|e| AppError::Forbidden(format!("写入 Nginx 站点配置失败: {}", e)))?;

    if let Err(err) = sync_and_reload_system_nginx(nginx_dir) {
        match prev {
            Some(old) => {
                let _ = fs::write(&path, old);
            }
            None => {
                let _ = fs::remove_file(&path);
            }
        }
        let _ = refresh_system_nginx_bridge_only(nginx_dir);
        return Err(err);
    }
    Ok(path)
}

pub fn remove_site_nginx_conf(nginx_sites_dir: &Path, site_id: &str) {
    let conf = nginx_sites_dir.join(format!("{}.conf", site_id));
    if conf.exists() {
        let _ = fs::remove_file(&conf);
    }
    if let Some(nginx_dir) = nginx_sites_dir.parent() {
        let _ = sync_and_reload_system_nginx(nginx_dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_nginx_version_and_adapts_http2_syntax() {
        assert_eq!(
            parse_nginx_version("nginx version: nginx/1.26.3"),
            Some((1, 26, 3))
        );
        assert_eq!(
            parse_nginx_version("nginx version: nginx/1.22.1 (Debian)"),
            Some((1, 22, 1))
        );
        assert!(parse_nginx_version("nginx version: nginx/1.26.3").unwrap() >= (1, 25, 1));
        assert!(parse_nginx_version("nginx version: nginx/1.22.1").unwrap() < (1, 25, 1));

        let dir = tempfile::tempdir().unwrap();
        let cert = crate::ssl::generate_self_signed_certificate(
            &dir.path().join("ssl"),
            "demo",
            &["demo.test".to_string()],
            30,
            "",
        )
        .unwrap();
        let site = WebsiteRecord {
            id: "s1".into(),
            name: "demo".into(),
            kind: WebsiteKind::Proxy,
            domains: vec!["demo.test".into()],
            listen_port: 8080,
            root_dir: "/tmp/demo".into(),
            start_cmd: String::new(),
            env_vars: String::new(),
            python_venv: None,
            proxy_target: Some("http://127.0.0.1:8080".into()),
            websocket_enabled: true,
            spa_fallback: false,
            ssl_cert_id: Some(cert.id.clone()),
            force_https: true,
            auto_restart: true,
            desired_running: true,
            client_max_body_mb: Some(128),
            custom_nginx: None,
            remark: String::new(),
            created_at: 0,
            updated_at: 0,
        };

        let modern = generate_nginx_config_full(&site, Some(&cert), Some(dir.path()), true);
        assert!(modern.contains("listen 443 ssl;\n    listen [::]:443 ssl;\n    http2 on;"));
        assert!(!modern.contains("listen 443 ssl http2;"));
        assert!(modern.contains("client_max_body_size 128m;"));
        assert!(modern.contains("server_waf.conf"));

        let legacy = generate_nginx_config_full(&site, Some(&cert), Some(dir.path()), false);
        assert!(legacy.contains("listen 443 ssl http2;"));
        assert!(!legacy.contains("http2 on;"));
    }
}
