use serde::Deserialize;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use sysinfo::System;
use zmpanel_core::{
    AppError, DownloadProxyConfig, MongoServiceConfig, NginxSecurityConfig, PostgresServiceConfig,
    RedisServiceConfig, StoreAppItem,
};

use crate::db::Database;
use crate::files;
use crate::runtime_env;

const BUILTIN_CATALOG_TOML: &str = r#"
[[apps]]
id = "docker"
name = "Docker 引擎 (含 Compose)"
category = "容器运行环境"
description = "轻量容器化运行与 Compose 编排引擎，自动校验宿主机是否支持嵌套（禁止在 OpenVZ / Docker 鸡套娃）。"
min_mem_mb = 256
supported_os = ["debian", "ubuntu", "alpine"]
install_modes = ["native"]
binary = "docker"
version_args = ["--version"]
has_manager = false

[[apps]]
id = "nginx"
name = "Nginx"
category = "Web 服务器"
description = "高性能反向代理与静态 Web 服务器，内置 zmpanel 轻量安全/限流配置面板（替代重型 WAF）。"
min_mem_mb = 32
supported_os = ["debian", "ubuntu", "alpine"]
install_modes = ["native", "docker"]
binary = "nginx"
version_args = ["-v"]
has_manager = true

[[apps]]
id = "python-uv"
name = "Python 管理器 (uv)"
category = "运行环境"
description = "基于 Rust 极速工具 uv 管理多版本 Python、虚拟环境与镜像源，极低内存占用。"
min_mem_mb = 64
supported_os = ["debian", "ubuntu", "alpine", "windows"]
install_modes = ["native"]
binary = "uv"
version_args = ["--version"]
has_manager = true

[[apps]]
id = "redis"
name = "Redis"
category = "缓存 / KV"
description = "轻量级内存键值存储与消息队列，支持内存上限与持久化可视化配置及 Docker 一键部署。"
min_mem_mb = 64
supported_os = ["debian", "ubuntu", "alpine"]
install_modes = ["native", "docker"]
binary = "redis-server"
version_args = ["--version"]
has_manager = true

[[apps]]
id = "postgresql"
name = "PostgreSQL"
category = "关系数据库"
description = "强一致现代关系型数据库，内置小内存服务器参数调优与 Docker 一键编排模板。"
min_mem_mb = 192
supported_os = ["debian", "ubuntu", "alpine"]
install_modes = ["native", "docker"]
binary = "postgres"
version_args = ["--version"]
has_manager = true

[[apps]]
id = "mongodb"
name = "MongoDB"
category = "文档数据库"
description = "NoSQL 文档型数据库。内置 WiredTiger 缓存限制，支持 4.4（兼容无 AVX NAT 鸡）与 7.x Docker 编排。"
min_mem_mb = 384
supported_os = ["debian", "ubuntu"]
install_modes = ["docker", "native"]
binary = "mongod"
version_args = ["--version"]
has_manager = true
"#;

#[derive(Debug, Deserialize)]
struct CatalogFile {
    apps: Vec<CatalogEntry>,
}

#[derive(Debug, Deserialize)]
struct CatalogEntry {
    id: String,
    name: String,
    category: String,
    description: String,
    min_mem_mb: u64,
    supported_os: Vec<String>,
    install_modes: Vec<String>,
    binary: String,
    version_args: Vec<String>,
    has_manager: bool,
}

pub fn detect_os_family() -> String {
    #[cfg(target_os = "linux")]
    {
        if let Ok(txt) = fs::read_to_string("/etc/os-release") {
            let lower = txt.to_lowercase();
            if lower.contains("alpine") {
                return "alpine".to_string();
            }
            if lower.contains("ubuntu") {
                return "ubuntu".to_string();
            }
            if lower.contains("debian") {
                return "debian".to_string();
            }
        }
        "linux".to_string()
    }
    #[cfg(windows)]
    {
        "windows".to_string()
    }
    #[cfg(all(not(target_os = "linux"), not(windows)))]
    {
        std::env::consts::OS.to_string()
    }
}

pub fn list_store_apps(store_dir: &Path) -> Vec<StoreAppItem> {
    let mut entries: Vec<CatalogEntry> = toml::from_str::<CatalogFile>(BUILTIN_CATALOG_TOML)
        .map(|c| c.apps)
        .unwrap_or_default();

    // Load user custom TOML manifests from <data_dir>/store/custom/*.toml
    let custom_dir = store_dir.join("custom");
    if let Ok(rd) = fs::read_dir(&custom_dir) {
        for item in rd.flatten() {
            let path = item.path();
            if path.extension().and_then(|s| s.to_str()) == Some("toml")
                && let Ok(raw) = fs::read_to_string(&path)
                && let Ok(parsed) = toml::from_str::<CatalogFile>(&raw)
            {
                entries.extend(parsed.apps);
            }
        }
    }

    let os_family = detect_os_family();
    let host_env = runtime_env::detect_runtime_env(false);
    let mut sys = System::new();
    sys.refresh_memory();
    let total_mem_mb = sys.total_memory() / (1024 * 1024);

    entries
        .into_iter()
        .map(|e| {
            let (installed, version) = probe_binary(&e.binary, &e.version_args);
            let mut warnings = Vec::new();
            if total_mem_mb > 0 && total_mem_mb < e.min_mem_mb {
                warnings.push(format!(
                    "当前总内存 {} MB 低于建议值 {} MB",
                    total_mem_mb, e.min_mem_mb
                ));
            }
            if !e.supported_os.iter().any(|o| o == &os_family) {
                if host_env.docker_nesting_supported {
                    warnings.push(format!(
                        "当前系统 ({}) 不支持原生包安装，建议改用 Docker 方式或 Linux 节点",
                        os_family
                    ));
                } else {
                    warnings.push(format!(
                        "当前系统 ({} · {}) 不支持原生包安装，且容器环境禁止嵌套 Docker",
                        os_family, host_env.virt_label
                    ));
                }
            } else if !host_env.docker_nesting_supported
                && e.install_modes.iter().any(|m| m == "docker")
                && !e.install_modes.iter().any(|m| m == "native")
            {
                warnings.push(format!(
                    "当前为 {}，不支持嵌套运行 Docker，无法使用容器方式部署",
                    host_env.virt_label
                ));
            }
            let running = if installed {
                probe_service_running(&e.id)
            } else {
                false
            };
            StoreAppItem {
                id: e.id,
                name: e.name,
                category: e.category,
                description: e.description,
                min_mem_mb: e.min_mem_mb,
                supported_os: e.supported_os,
                install_modes: e.install_modes,
                installed,
                running,
                version,
                has_manager: e.has_manager,
                compat_warning: if warnings.is_empty() {
                    None
                } else {
                    Some(warnings.join("；"))
                },
            }
        })
        .collect()
}

fn probe_service_running(app_id: &str) -> bool {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = app_id;
        true
    }
    #[cfg(target_os = "linux")]
    {
        let os = detect_os_family();
        let svc = match (os.as_str(), app_id) {
            (_, "python-uv") => return true,
            (_, "docker") => "docker",
            (_, "nginx") => "nginx",
            ("alpine", "redis") => "redis",
            (_, "redis") => "redis-server",
            (_, "postgresql") => "postgresql",
            (_, "mongodb") => "mongod",
            _ => return true,
        };
        if os == "alpine" {
            Command::new("rc-service")
                .args([svc, "status"])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        } else {
            Command::new("systemctl")
                .args(["is-active", "--quiet", svc])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        }
    }
}

/// Sort Debian/Ubuntu `/usr/lib/postgresql/<major>/bin/postgres` entries by descending version.
#[cfg(any(target_os = "linux", test))]
fn discover_postgres_bins(base_dir: &Path) -> Vec<String> {
    let Ok(rd) = fs::read_dir(base_dir) else {
        return Vec::new();
    };
    let mut found: Vec<(Vec<u32>, PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name();
        let ver_str = name.to_string_lossy();
        let parts: Vec<u32> = ver_str
            .split('.')
            .filter_map(|p| p.parse::<u32>().ok())
            .collect();
        if parts.is_empty() {
            continue;
        }
        let bin = entry.path().join("bin").join("postgres");
        if bin.is_file() {
            found.push((parts, bin));
        }
    }
    found.sort_by(|a, b| b.0.cmp(&a.0));
    found
        .into_iter()
        .map(|(_, p)| p.to_string_lossy().to_string())
        .collect()
}

fn resolve_binary_candidates(bin: &str) -> Vec<String> {
    #[allow(unused_mut)]
    let mut list = vec![bin.to_string()];
    #[cfg(target_os = "linux")]
    {
        match bin {
            "uv" => {
                list.push("/usr/local/bin/uv".to_string());
                list.push("/root/.local/bin/uv".to_string());
                if let Ok(home) = std::env::var("HOME") {
                    list.push(format!("{}/.local/bin/uv", home.trim_end_matches('/')));
                }
            }
            "postgres" => {
                // Debian/Ubuntu place server binaries under /usr/lib/postgresql/<major>/bin (not in PATH).
                list.extend(discover_postgres_bins(Path::new("/usr/lib/postgresql")));
                list.push("/usr/local/pgsql/bin/postgres".to_string());
            }
            "nginx" => {
                list.push("/usr/sbin/nginx".to_string());
                list.push("/usr/local/nginx/sbin/nginx".to_string());
            }
            "redis-server" => {
                list.push("/usr/sbin/redis-server".to_string());
                list.push("/usr/local/bin/redis-server".to_string());
            }
            "mongod" => {
                list.push("/usr/sbin/mongod".to_string());
                list.push("/usr/local/bin/mongod".to_string());
            }
            _ => {}
        }
    }
    list
}

fn probe_binary(bin: &str, args: &[String]) -> (bool, String) {
    for candidate in resolve_binary_candidates(bin) {
        if let Ok(out) = Command::new(&candidate).args(args).output() {
            if !out.status.success() {
                continue;
            }
            let text = if !out.stdout.is_empty() {
                String::from_utf8_lossy(&out.stdout).to_string()
            } else {
                String::from_utf8_lossy(&out.stderr).to_string()
            };
            let first_line = text.lines().next().unwrap_or("").trim().to_string();
            return (true, first_line);
        }
    }
    (false, String::new())
}

pub fn install_native_app(app_id: &str) -> Result<String, AppError> {
    install_native_app_with_proxy(app_id, &DownloadProxyConfig::default())
}

pub fn install_native_app_with_proxy(
    app_id: &str,
    proxy: &DownloadProxyConfig,
) -> Result<String, AppError> {
    install_native_app_with_proxy_op(app_id, proxy, None)
}

pub fn install_native_app_with_proxy_op(
    app_id: &str,
    proxy: &DownloadProxyConfig,
    op: Option<&crate::routes::operations::OpSink>,
) -> Result<String, AppError> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (app_id, proxy, op);
        return Err(AppError::BadRequest(
            "软件商店原生包安装仅支持 Debian / Ubuntu / Alpine Linux 服务器".to_string(),
        ));
    }

    #[cfg(target_os = "linux")]
    {
        if app_id == "docker" {
            return crate::docker::install_docker_engine_op(op);
        }
        if app_id == "python-uv" {
            return install_uv_linux(proxy, op);
        }
        let os = detect_os_family();
        let pkg = match (os.as_str(), app_id) {
            ("alpine", "nginx") => "nginx",
            ("alpine", "redis") => "redis",
            ("alpine", "postgresql") => "postgresql",
            ("alpine", "mongodb") => {
                return Err(AppError::BadRequest(
                    "Alpine Linux 官方仓库已移除 MongoDB，请前往 Docker 工作区部署 MongoDB 容器"
                        .to_string(),
                ));
            }
            (_, "nginx") => "nginx",
            (_, "redis") => "redis-server",
            (_, "postgresql") => "postgresql",
            (_, "mongodb") => {
                return Err(AppError::BadRequest(
                    "MongoDB 需按 CPU AVX 支持情况选择版本，建议通过 Docker 工作区部署以避免依赖冲突"
                        .to_string(),
                ));
            }
            _ => return Err(AppError::BadRequest(format!("未知软件标识: {}", app_id))),
        };

        let out = if os == "alpine" {
            if let Some(s) = op {
                s.step(format!("正在通过 apk 安装 {pkg}..."));
            }
            crate::routes::operations::run_command(
                op,
                Command::new("apk").args(["add", "--no-cache", pkg]),
            )
            .map_err(|e| AppError::Internal(format!("执行 apk 失败: {}", e)))?
        } else {
            if let Some(s) = op {
                s.step("正在更新 apt 软件源索引...");
            }
            let _ = crate::routes::operations::run_command(
                op,
                Command::new("apt-get").args(["update"]),
            );
            if let Some(s) = op {
                s.step(format!("正在通过 apt-get 安装 {pkg}..."));
            }
            crate::routes::operations::run_command(
                op,
                Command::new("apt-get")
                    .args(["install", "-y", pkg])
                    .env("DEBIAN_FRONTEND", "noninteractive"),
            )
            .map_err(|e| AppError::Internal(format!("执行 apt-get 失败: {}", e)))?
        };

        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .trim()
        .to_string();
        if out.status.success() {
            let svc_name = match (os.as_str(), app_id) {
                ("alpine", "redis") => Some("redis"),
                (_, "redis") => Some("redis-server"),
                (_, "nginx") => Some("nginx"),
                (_, "postgresql") => Some("postgresql"),
                _ => None,
            };
            if let Some(svc) = svc_name {
                if let Some(s) = op {
                    s.step(format!("正在启用并启动系统服务 {svc}..."));
                }
                if os == "alpine" {
                    let _ = crate::routes::operations::run_command(
                        op,
                        Command::new("rc-update").args(["add", svc, "default"]),
                    );
                    let _ = crate::routes::operations::run_command(
                        op,
                        Command::new("rc-service").args([svc, "start"]),
                    );
                } else {
                    let _ = crate::routes::operations::run_command(
                        op,
                        Command::new("systemctl").args(["enable", "--now", svc]),
                    );
                }
            }
            Ok(combined)
        } else {
            Err(AppError::BadRequest(format!("安装失败:\n{}", combined)))
        }
    }
}

#[cfg(target_os = "linux")]
fn install_uv_linux(
    proxy: &DownloadProxyConfig,
    op: Option<&crate::routes::operations::OpSink>,
) -> Result<String, AppError> {
    use flate2::read::GzDecoder;
    use std::os::unix::fs::PermissionsExt;

    let arch_triple = match std::env::consts::ARCH {
        "x86_64" => "x86_64-unknown-linux-musl",
        "aarch64" => "aarch64-unknown-linux-musl",
        other => {
            return Err(AppError::BadRequest(format!(
                "暂不支持该 CPU 架构一键安装 uv: {}",
                other
            )));
        }
    };
    let url = format!(
        "https://github.com/astral-sh/uv/releases/latest/download/uv-{}.tar.gz",
        arch_triple
    );
    let io = |e: std::io::Error| AppError::Internal(e.to_string());
    let dest_dir = PathBuf::from("/usr/local/bin");
    fs::create_dir_all(&dest_dir).map_err(io)?;
    let stage = tempfile::tempdir_in(&dest_dir).map_err(io)?;
    let tmp_tar = stage.path().join("uv.tar.gz");
    if let Some(s) = op {
        s.step("正在获取官方 uv SHA256 校验值...");
    }
    let digest = crate::updater::official_https_bytes(&format!("{url}.sha256"), proxy)?;
    let digest = std::str::from_utf8(&digest)
        .ok()
        .and_then(|s| s.split_whitespace().next())
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| AppError::BadRequest("官方 uv 校验文件格式错误".into()))?;
    if let Some(s) = op {
        s.step(format!("正在下载 uv 静态包 ({arch_triple})..."));
        s.log(format!("[下载] {url}"));
    }
    crate::updater::curl_download_to_file(&url, &tmp_tar, proxy, 180)?;
    if let Some(s) = op {
        s.step("正在校验 SHA256 完整性...");
    }
    if !crate::updater::sha256_file(&tmp_tar)?.eq_ignore_ascii_case(digest) {
        return Err(AppError::BadRequest("uv SHA256 校验失败，未安装".into()));
    }
    if let Some(s) = op {
        s.step("正在解压并安装至 /usr/local/bin...");
    }

    let file = fs::File::open(&tmp_tar)
        .map_err(|e| AppError::Internal(format!("打开下载包失败: {}", e)))?;
    let mut archive = tar::Archive::new(GzDecoder::new(file));
    let mut installed_bins = Vec::new();
    for entry_res in archive
        .entries()
        .map_err(|e| AppError::Internal(format!("解析 uv 压缩包失败: {}", e)))?
    {
        let mut entry = entry_res.map_err(|e| AppError::Internal(e.to_string()))?;
        let path = entry
            .path()
            .map_err(|e| AppError::Internal(e.to_string()))?
            .into_owned();
        let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if entry.header().entry_type().is_file() && matches!(fname, "uv" | "uvx") {
            let dest = stage.path().join(fname);
            let mut out = fs::File::create(&dest).map_err(|e| {
                AppError::Forbidden(format!(
                    "写入 {} 失败（需 root 权限）: {}",
                    dest.display(),
                    e
                ))
            })?;
            std::io::copy(&mut entry, &mut out)
                .map_err(|e| AppError::Internal(format!("解压 {} 失败: {}", fname, e)))?;
            fs::set_permissions(&dest, fs::Permissions::from_mode(0o755))
                .map_err(|e| AppError::Internal(e.to_string()))?;
            installed_bins.push(fname.to_owned());
        }
    }
    if !stage.path().join("uv").is_file() {
        return Err(AppError::Internal("官方压缩包缺少 uv".into()));
    }
    for name in &installed_bins {
        fs::rename(stage.path().join(name), dest_dir.join(name)).map_err(io)?;
    }
    let (_, ver) = probe_binary("uv", &["--version".to_string()]);
    Ok(format!(
        "已通过官方静态包安装 uv ({}) 至 {}",
        ver,
        installed_bins.join(", ")
    ))
}

fn find_uv_bin() -> String {
    for candidate in resolve_binary_candidates("uv") {
        if Command::new(&candidate)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
        {
            return candidate;
        }
    }
    "uv".to_string()
}

// ---------- Nginx Security & Config Engine ----------

#[derive(Debug, Clone)]
pub struct NginxMainConfAnalysis {
    /// Directives already defined directly at the `http {}` top level (depth 1 inside `http {}`).
    pub top_http_directives: HashSet<String>,
    /// Whether `http {}` includes `/etc/nginx/conf.d/*.conf` (or `conf.d/*.conf`).
    pub includes_conf_d: bool,
    /// Whether `http {}` includes `/etc/nginx/http.d/*.conf` (or `http.d/*.conf`).
    pub includes_http_d: bool,
    /// Whether `http {}` already directly includes `00-zmpanel.conf`.
    pub includes_zmpanel_directly: bool,
    /// Normalized `/etc/nginx/nginx.conf` content (only differs if conflicting `http`-level
    /// `client_max_body_size` needed commenting out or missing drop-in `include` needed injection).
    pub normalized_content: String,
    pub modified: bool,
}

fn strip_nginx_comment(line: &str) -> &str {
    // Strip `#` comments outside quotes
    let mut in_single = false;
    let mut in_double = false;
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double => {
                if i == 0
                    || bytes[i - 1].is_ascii_whitespace()
                    || matches!(bytes[i - 1], b';' | b'{' | b'}')
                {
                    return &line[..i];
                }
            }
            _ => {}
        }
    }
    line
}

/// Brace-aware parser and surgical normalizer for `/etc/nginx/nginx.conf`.
/// - Accurately detects directives at `http {}` depth 1 (handles spaces, tabs, and multi-block files,
///   ignoring nested `server {}` / `location {}` directives).
/// - Neutralizes hardcoded `http`-level `client_max_body_size` (e.g. Alpine's default `client_max_body_size 1m;`)
///   so `http_security.conf` never triggers `"client_max_body_size" directive is duplicate`.
/// - Injects `include <preferred_dropin>/*.conf;` into `http {}` if neither `conf.d` nor `http.d` is included.
pub fn analyze_and_prepare_nginx_conf(
    raw: &str,
    preferred_fallback_dropin: &str,
) -> NginxMainConfAnalysis {
    let mut top_http_directives = HashSet::new();
    let mut includes_conf_d = false;
    let mut includes_http_d = false;
    let mut includes_zmpanel_directly = false;

    let mut lines_out: Vec<String> = Vec::new();
    let mut modified = false;

    let mut depth: i32 = 0;
    let mut pending_http_open = false;
    let mut http_enter_depth: Option<i32> = None;
    let mut http_closing_line_idx: Option<usize> = None;

    for orig_line in raw.lines() {
        let code = strip_nginx_comment(orig_line).trim();
        let in_top_http_before = http_enter_depth == Some(depth);

        let mut replace_line: Option<String> = None;

        if !code.is_empty() && in_top_http_before {
            // Inspect semicolon-delimited statements on this line before any `{`
            let before_brace = code.split('{').next().unwrap_or("").trim();
            for stmt in before_brace.split(';') {
                let st = stmt.trim();
                if st.is_empty() {
                    continue;
                }
                let mut parts = st.split_whitespace();
                if let Some(dir) = parts.next() {
                    if dir == "include" {
                        let rest: String = parts.collect::<Vec<_>>().join(" ");
                        if rest.contains("00-zmpanel.conf") {
                            includes_zmpanel_directly = true;
                        }
                        if rest.contains("conf.d/") && rest.contains("*.conf") {
                            includes_conf_d = true;
                        }
                        if rest.contains("http.d/") && rest.contains("*.conf") {
                            includes_http_d = true;
                        }
                    } else if dir == "client_max_body_size" {
                        // Comment out hardcoded http-level client_max_body_size so zmpanel's
                        // http_security.conf controls it dynamically without duplicate directive error.
                        if !code.contains('{') && !code.contains('}') {
                            let indent: String = orig_line
                                .chars()
                                .take_while(|c| c.is_whitespace())
                                .collect();
                            replace_line = Some(format!(
                                "{}# [zmpanel managed in http_security.conf] {}",
                                indent,
                                orig_line.trim()
                            ));
                            modified = true;
                        } else {
                            top_http_directives.insert(dir.to_string());
                        }
                    } else {
                        top_http_directives.insert(dir.to_string());
                    }
                }
            }
        }

        // Advance brace depth across `code`
        let mut tok_buf = String::new();
        for ch in code.chars() {
            match ch {
                '{' => {
                    let kw = tok_buf.split_whitespace().last().unwrap_or("");
                    if depth == 0 && (kw == "http" || pending_http_open) {
                        http_enter_depth = Some(depth + 1);
                    }
                    pending_http_open = false;
                    tok_buf.clear();
                    depth += 1;
                }
                '}' => {
                    pending_http_open = false;
                    tok_buf.clear();
                    if http_enter_depth == Some(depth) {
                        http_closing_line_idx = Some(lines_out.len());
                        http_enter_depth = None;
                    }
                    depth = (depth - 1).max(0);
                }
                ';' => {
                    pending_http_open = false;
                    tok_buf.clear();
                }
                _ => tok_buf.push(ch),
            }
        }
        if depth == 0 && tok_buf.split_whitespace().last() == Some("http") {
            pending_http_open = true;
        }

        lines_out.push(replace_line.unwrap_or_else(|| orig_line.to_string()));
    }

    if !includes_conf_d
        && !includes_http_d
        && !includes_zmpanel_directly
        && let Some(close_idx) = http_closing_line_idx
    {
        let dropin = preferred_fallback_dropin.trim_end_matches('/');
        lines_out.insert(close_idx, format!("    include {}/*.conf;", dropin));
        if dropin.ends_with("http.d") {
            includes_http_d = true;
        } else {
            includes_conf_d = true;
        }
        modified = true;
    }

    let mut normalized_content = lines_out.join("\n");
    if raw.ends_with('\n') || modified {
        normalized_content.push('\n');
    }

    NginxMainConfAnalysis {
        top_http_directives,
        includes_conf_d,
        includes_http_d,
        includes_zmpanel_directly,
        normalized_content,
        modified,
    }
}

pub(crate) fn collect_system_top_http_directives() -> HashSet<String> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = fs::read_to_string("/etc/nginx/nginx.conf") {
            let analysis = analyze_and_prepare_nginx_conf(&raw, "/etc/nginx/conf.d");
            return analysis.top_http_directives;
        }
    }
    HashSet::new()
}

pub fn load_nginx_security_config(db: &Database) -> NginxSecurityConfig {
    db.get_setting("nginx_security_config")
        .ok()
        .flatten()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default()
}

/// Ensure `http_security.conf` and `server_waf.conf` exist on disk (initializing from DB or defaults if missing).
pub fn ensure_nginx_security_files(nginx_dir: &Path, db: &Database) -> Result<(), AppError> {
    fs::create_dir_all(nginx_dir.join("sites"))
        .map_err(|e| AppError::Internal(format!("创建 Nginx 配置目录失败: {}", e)))?;
    let cfg = load_nginx_security_config(db);
    let http_path = nginx_dir.join("http_security.conf");
    let waf_path = nginx_dir.join("server_waf.conf");
    if !http_path.is_file() {
        fs::write(&http_path, render_nginx_http_conf(&cfg))
            .map_err(|e| AppError::Forbidden(format!("初始化 http_security.conf 失败: {}", e)))?;
    }
    if !waf_path.is_file() {
        fs::write(&waf_path, render_nginx_server_waf_conf(&cfg))
            .map_err(|e| AppError::Forbidden(format!("初始化 server_waf.conf 失败: {}", e)))?;
    }
    Ok(())
}

/// Deduplicate an existing `http_security.conf` against top-level `http {}` directives
/// present in `/etc/nginx/nginx.conf` (handles the case where `zmpanel` initialized
/// `http_security.conf` before system Nginx was installed).
pub fn deduplicate_http_conf_against_existing(
    conf: &str,
    existing_top_directives: &HashSet<String>,
) -> (String, bool) {
    let mut changed = false;
    let mut out = Vec::new();
    for line in conf.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.contains('{') {
            let dir = trimmed
                .split(|c: char| c.is_whitespace() || c == ';')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if !dir.is_empty() && dir != "limit_req_zone" && existing_top_directives.contains(&dir)
            {
                changed = true;
                continue;
            }
        }
        out.push(line);
    }
    let mut result = out.join("\n");
    if conf.ends_with('\n') && !result.ends_with('\n') {
        result.push('\n');
    }
    (result, changed)
}

/// Render pure `http {}`-level directives (`http_security.conf`).
/// Never emits `location` or `if ($http_...)` blocks here so `include` inside `http {}` is 100% valid.
pub fn render_nginx_http_conf(cfg: &NginxSecurityConfig) -> String {
    let existing = collect_system_top_http_directives();
    render_nginx_http_conf_with_existing(cfg, &existing)
}

pub fn render_nginx_http_conf_with_existing(
    cfg: &NginxSecurityConfig,
    existing_top_directives: &HashSet<String>,
) -> String {
    let mut s = String::from("# Generated by zmpanel (HTTP-level global directives)\n\n");
    if cfg.hide_version && !existing_top_directives.contains("server_tokens") {
        s.push_str("server_tokens off;\n");
    }
    if !existing_top_directives.contains("client_max_body_size") {
        s.push_str(&format!(
            "client_max_body_size {}m;\n\n",
            cfg.client_max_body_mb.clamp(1, 2048)
        ));
    }

    if cfg.gzip_enabled {
        if !existing_top_directives.contains("gzip") {
            s.push_str("gzip on;\n");
        }
        if !existing_top_directives.contains("gzip_vary") {
            s.push_str("gzip_vary on;\n");
        }
        if !existing_top_directives.contains("gzip_min_length") {
            s.push_str("gzip_min_length 1024;\n");
        }
        if !existing_top_directives.contains("gzip_comp_level") {
            s.push_str("gzip_comp_level 5;\n");
        }
        if !existing_top_directives.contains("gzip_types") {
            s.push_str("gzip_types text/plain text/css application/json application/javascript text/xml application/xml image/svg+xml;\n");
        }
        s.push('\n');
    }

    if cfg.rate_limit_enabled {
        s.push_str(&format!(
            "limit_req_zone $binary_remote_addr zone=zmpanel_cc:10m rate={}r/s;\n\n",
            cfg.rate_limit_rps.clamp(1, 5000)
        ));
    }

    if !cfg.blocked_ips.is_empty() {
        s.push_str("# Global IP Blacklist\n");
        for ip in &cfg.blocked_ips {
            let clean = ip.trim();
            if !clean.is_empty()
                && clean
                    .chars()
                    .all(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '/'))
            {
                s.push_str(&format!("deny {};\n", clean));
            }
        }
        s.push('\n');
    }
    s
}

/// Render pure `server {}`-level WAF directives (`server_waf.conf`), included inside each managed site's `server {}`.
pub fn render_nginx_server_waf_conf(cfg: &NginxSecurityConfig) -> String {
    let mut s = String::from("# Generated by zmpanel (Server-level lightweight WAF snippet)\n");

    if cfg.rate_limit_enabled {
        s.push_str(&format!(
            "limit_req zone=zmpanel_cc burst={} nodelay;\nlimit_req_status 429;\n",
            cfg.rate_limit_burst.clamp(1, 10000)
        ));
    }

    if cfg.block_sensitive_paths {
        s.push_str(
            "location ~* (\\.env|\\.git|\\.svn|wp-login\\.php|xmlrpc\\.php|phpmyadmin|\\.sql|\\.bak)$ {\n    return 444;\n}\n",
        );
    }

    if cfg.block_bad_ua {
        s.push_str(
            "if ($http_user_agent ~* (sqlmap|nikto|nmap|masscan|acunetix|netsparker|dirbuster)) {\n    return 444;\n}\n",
        );
    }

    if !cfg.custom_rules.trim().is_empty() {
        s.push_str("# Custom server rules\n");
        s.push_str(cfg.custom_rules.trim());
        s.push('\n');
    }
    s
}

/// Combined human-readable preview returned to UI.
pub fn render_nginx_security_conf(cfg: &NginxSecurityConfig) -> String {
    format!(
        "# === [1/2] http_security.conf (挂载于 Nginx http 全局层) ===\n{}\n# === [2/2] server_waf.conf (自动注入各站点 server 层) ===\n{}",
        render_nginx_http_conf(cfg).trim_end(),
        render_nginx_server_waf_conf(cfg)
    )
}

pub fn write_nginx_security_conf(
    nginx_dir: &Path,
    cfg: &NginxSecurityConfig,
) -> Result<PathBuf, AppError> {
    fs::create_dir_all(nginx_dir.join("sites"))
        .map_err(|e| AppError::Internal(format!("创建 Nginx 配置目录失败: {}", e)))?;
    // Normalize /etc/nginx/nginx.conf first on Linux so conflicting hardcoded client_max_body_size
    // is commented out BEFORE we inspect existing top-level directives!
    let _ = crate::websites::ensure_system_nginx_main_prepared();

    let http_path = nginx_dir.join("http_security.conf");
    let waf_path = nginx_dir.join("server_waf.conf");
    let prev_http = fs::read_to_string(&http_path).ok();
    let prev_waf = fs::read_to_string(&waf_path).ok();

    fs::write(&http_path, render_nginx_http_conf(cfg))
        .map_err(|e| AppError::Forbidden(format!("写入 http_security.conf 失败: {}", e)))?;
    fs::write(&waf_path, render_nginx_server_waf_conf(cfg))
        .map_err(|e| AppError::Forbidden(format!("写入 server_waf.conf 失败: {}", e)))?;

    // Sync into system /etc/nginx and validate with `nginx -t && nginx -s reload` if Nginx is installed
    if let Err(err) = crate::websites::sync_and_reload_system_nginx(nginx_dir) {
        match prev_http {
            Some(old) => {
                let _ = fs::write(&http_path, old);
            }
            None => {
                let _ = fs::remove_file(&http_path);
            }
        }
        match prev_waf {
            Some(old) => {
                let _ = fs::write(&waf_path, old);
            }
            None => {
                let _ = fs::remove_file(&waf_path);
            }
        }
        // Refresh bridge file so it never points at a rolled-back/deleted file
        let _ = crate::websites::refresh_system_nginx_bridge_only(nginx_dir);
        return Err(err);
    }

    Ok(http_path)
}

pub fn nginx_control(action: &str, nginx_dir: Option<&Path>) -> Result<String, AppError> {
    if let Some(nd) = nginx_dir
        && matches!(action, "test" | "reload" | "start")
    {
        if action == "reload" || action == "start" {
            crate::websites::sync_and_reload_system_nginx(nd)?;
            if action == "reload" {
                return Ok("已同步挂载 00-zmpanel.conf 并完成 Nginx 配置校验与热重载".to_string());
            }
        } else {
            crate::websites::refresh_system_nginx_bridge_only(nd)?;
        }
    }

    let args: Vec<&str> = match action {
        "test" => vec!["-t"],
        "reload" => vec!["-s", "reload"],
        "stop" => vec!["-s", "quit"],
        "start" => vec![],
        _ => {
            return Err(AppError::BadRequest(format!(
                "不支持的 Nginx 操作: {}",
                action
            )));
        }
    };
    let out = Command::new("nginx").args(&args).output().map_err(|e| {
        AppError::BadRequest(format!("无法执行 nginx（请确认已安装 Nginx）: {}", e))
    })?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .trim()
    .to_string();
    if out.status.success() {
        Ok(if combined.is_empty() {
            format!("nginx {} 执行成功", action)
        } else {
            combined
        })
    } else {
        Err(AppError::BadRequest(format!(
            "Nginx 执行失败:\n{}",
            combined
        )))
    }
}

// ---------- Python uv Manager ----------

pub fn uv_status() -> (bool, String, String) {
    let (ok, ver) = probe_binary("uv", &["--version".to_string()]);
    if !ok {
        return (false, String::new(), String::new());
    }
    let uv_bin = find_uv_bin();
    let py_list = Command::new(&uv_bin)
        .args(["python", "list", "--only-installed"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();
    (true, ver, py_list)
}

pub fn uv_install_python(version: &str) -> Result<String, AppError> {
    uv_install_python_op(version, None)
}

pub fn uv_install_python_op(
    version: &str,
    op: Option<&crate::routes::operations::OpSink>,
) -> Result<String, AppError> {
    let clean = version.trim();
    if clean.is_empty()
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
    {
        return Err(AppError::BadRequest(
            "无效的 Python 版本号（例如 3.12 或 3.13）".to_string(),
        ));
    }
    let uv_bin = find_uv_bin();
    if let Some(s) = op {
        s.step(format!("正在通过 uv 安装 Python {clean}..."));
    }
    let out = crate::routes::operations::run_command(
        op,
        Command::new(&uv_bin).args(["python", "install", clean]),
    )
    .map_err(|e| AppError::BadRequest(format!("无法调用 uv（请确认已安装 uv）: {}", e)))?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .trim()
    .to_string();
    if out.status.success() {
        Ok(combined)
    } else {
        Err(AppError::BadRequest(format!(
            "安装 Python {} 失败:\n{}",
            clean, combined
        )))
    }
}

pub fn uv_create_venv(path_raw: &str, python_version: &str) -> Result<String, AppError> {
    uv_create_venv_op(path_raw, python_version, None)
}

pub fn uv_create_venv_op(
    path_raw: &str,
    python_version: &str,
    op: Option<&crate::routes::operations::OpSink>,
) -> Result<String, AppError> {
    let target = files::resolve_safe_path(path_raw)?;
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| AppError::Forbidden(format!("创建虚拟环境父目录失败: {}", e)))?;
    }
    let mut args = vec!["venv".to_string(), target.to_string_lossy().to_string()];
    if !python_version.trim().is_empty() {
        args.push("--python".to_string());
        args.push(python_version.trim().to_string());
    }
    let uv_bin = find_uv_bin();
    if let Some(s) = op {
        s.step(format!("正在创建虚拟环境 {}...", target.display()));
    }
    let out = crate::routes::operations::run_command(op, Command::new(&uv_bin).args(&args))
        .map_err(|e| AppError::BadRequest(format!("无法调用 uv 创建虚拟环境: {}", e)))?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .trim()
    .to_string();
    if out.status.success() {
        Ok(files::normalize_display_path(&target))
    } else {
        Err(AppError::BadRequest(format!(
            "创建虚拟环境失败:\n{}",
            combined
        )))
    }
}

pub fn uv_pip_install(
    venv_path: &str,
    packages: &[String],
    index_url: Option<&str>,
) -> Result<String, AppError> {
    uv_pip_install_op(venv_path, packages, index_url, None)
}

pub fn uv_pip_install_op(
    venv_path: &str,
    packages: &[String],
    index_url: Option<&str>,
    op: Option<&crate::routes::operations::OpSink>,
) -> Result<String, AppError> {
    if packages.is_empty() {
        return Err(AppError::BadRequest("请输入至少一个包名".to_string()));
    }
    let venv_dir = files::resolve_safe_path(venv_path)?;
    #[cfg(windows)]
    let py_bin = venv_dir.join("Scripts").join("python.exe");
    #[cfg(not(windows))]
    let py_bin = venv_dir.join("bin").join("python");

    let mut args = vec![
        "pip".to_string(),
        "install".to_string(),
        "--python".to_string(),
        py_bin.to_string_lossy().to_string(),
    ];
    if let Some(url) = index_url
        && !url.trim().is_empty()
    {
        args.push("--index-url".to_string());
        args.push(url.trim().to_string());
    }
    for p in packages {
        let clean = p.trim();
        if !clean.is_empty() {
            args.push(clean.to_string());
        }
    }

    let uv_bin = find_uv_bin();
    if let Some(s) = op {
        s.step(format!("正在安装依赖包: {}", packages.join(", ")));
    }
    let out = crate::routes::operations::run_command(op, Command::new(&uv_bin).args(&args))
        .map_err(|e| AppError::BadRequest(format!("无法调用 uv pip install: {}", e)))?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .trim()
    .to_string();
    if out.status.success() {
        Ok(combined)
    } else {
        Err(AppError::BadRequest(format!(
            "安装依赖包失败:\n{}",
            combined
        )))
    }
}

// ---------- Stage 3: Redis / PostgreSQL / MongoDB Config & Docker Compose Generators ----------

pub fn render_redis_conf(cfg: &RedisServiceConfig) -> String {
    let mut s = format!(
        "# Generated by zmpanel Store (Redis)\n\
         bind {bind}\n\
         port {port}\n\
         protected-mode yes\n\
         maxmemory {mem}mb\n\
         maxmemory-policy {policy}\n\
         appendonly {aof}\n",
        bind = cfg.bind.trim(),
        port = cfg.port,
        mem = cfg.maxmemory_mb.clamp(16, 32768),
        policy = cfg.maxmemory_policy.trim(),
        aof = if cfg.appendonly { "yes" } else { "no" },
    );
    if !cfg.password.trim().is_empty() {
        s.push_str(&format!("requirepass {}\n", cfg.password.trim()));
    }
    s
}

pub fn render_redis_compose(cfg: &RedisServiceConfig) -> String {
    let mut cmd = format!(
        "redis-server --appendonly {} --maxmemory {}mb --maxmemory-policy {}",
        if cfg.appendonly { "yes" } else { "no" },
        cfg.maxmemory_mb.clamp(16, 32768),
        cfg.maxmemory_policy.trim()
    );
    if !cfg.password.trim().is_empty() {
        cmd.push_str(&format!(" --requirepass {}", cfg.password.trim()));
    }
    format!(
        "services:\n\
         \x20 redis:\n\
         \x20   image: redis:7-alpine\n\
         \x20   container_name: zmpanel-redis\n\
         \x20   restart: unless-stopped\n\
         \x20   ports:\n\
         \x20     - \"{bind}:{port}:6379\"\n\
         \x20   volumes:\n\
         \x20     - ./data:/data\n\
         \x20   command: {cmd}\n",
        bind = cfg.bind.trim(),
        port = cfg.port,
        cmd = cmd
    )
}

pub fn render_postgres_compose(cfg: &PostgresServiceConfig) -> String {
    let pass = if cfg.password.trim().is_empty() {
        "change_me_strong_pass"
    } else {
        cfg.password.trim()
    };
    format!(
        "services:\n\
         \x20 postgres:\n\
         \x20   image: postgres:16-alpine\n\
         \x20   container_name: zmpanel-postgres\n\
         \x20   restart: unless-stopped\n\
         \x20   environment:\n\
         \x20     POSTGRES_USER: {user}\n\
         \x20     POSTGRES_PASSWORD: {pass}\n\
         \x20     POSTGRES_DB: {db}\n\
         \x20   ports:\n\
         \x20     - \"{bind}:{port}:5432\"\n\
         \x20   volumes:\n\
         \x20     - ./pgdata:/var/lib/postgresql/data\n\
         \x20   command: [\"postgres\", \"-c\", \"shared_buffers={buf}MB\", \"-c\", \"max_connections={conn}\"]\n",
        user = cfg.superuser.trim(),
        pass = pass,
        db = cfg.default_db.trim(),
        bind = cfg.bind.trim(),
        port = cfg.port,
        buf = cfg.shared_buffers_mb.clamp(16, 8192),
        conn = cfg.max_connections.clamp(10, 500),
    )
}

pub fn render_mongo_compose(cfg: &MongoServiceConfig) -> String {
    let pass = if cfg.root_password.trim().is_empty() {
        "change_me_strong_pass"
    } else {
        cfg.root_password.trim()
    };
    let tag = if cfg.image_tag.trim().is_empty() {
        "4.4"
    } else {
        cfg.image_tag.trim()
    };
    format!(
        "services:\n\
         \x20 mongodb:\n\
         \x20   image: mongo:{tag}\n\
         \x20   container_name: zmpanel-mongodb\n\
         \x20   restart: unless-stopped\n\
         \x20   environment:\n\
         \x20     MONGO_INITDB_ROOT_USERNAME: {user}\n\
         \x20     MONGO_INITDB_ROOT_PASSWORD: {pass}\n\
         \x20   ports:\n\
         \x20     - \"{bind}:{port}:27017\"\n\
         \x20   volumes:\n\
         \x20     - ./mongodata:/data/db\n\
         \x20   command: [\"--wiredTigerCacheSizeGB\", \"{cache:.2}\"]\n",
        tag = tag,
        user = cfg.root_user.trim(),
        pass = pass,
        bind = cfg.bind.trim(),
        port = cfg.port,
        cache = cfg.cache_size_gb.clamp(0.1, 16.0),
    )
}

pub fn write_service_file(
    store_dir: &Path,
    sub: &str,
    filename: &str,
    content: &str,
) -> Result<PathBuf, AppError> {
    let dir = store_dir.join(sub);
    fs::create_dir_all(&dir)
        .map_err(|e| AppError::Internal(format!("创建服务配置目录失败: {}", e)))?;
    let p = dir.join(filename);
    fs::write(&p, content).map_err(|e| AppError::Forbidden(format!("写入服务配置失败: {}", e)))?;
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debian13_nginx_conf_stays_untouched_and_deduplicates_tab_directives() {
        let debian13_conf = "\
user www-data;
worker_processes auto;
events {
    worker_connections 768;
}
http {
    sendfile on;
    server_tokens off;
    gzip\ton;
    include /etc/nginx/conf.d/*.conf;
    include /etc/nginx/sites-enabled/*;
}
";
        let plan = analyze_and_prepare_nginx_conf(debian13_conf, "/etc/nginx/conf.d");
        assert!(
            !plan.modified,
            "Debian 13 default nginx.conf should not be modified"
        );
        assert!(plan.includes_conf_d);
        assert!(!plan.includes_http_d);
        assert!(plan.top_http_directives.contains("server_tokens"));
        assert!(plan.top_http_directives.contains("gzip"));

        let rendered = render_nginx_http_conf_with_existing(
            &NginxSecurityConfig::default(),
            &plan.top_http_directives,
        );
        assert!(rendered.contains("client_max_body_size 50m;"));
        assert!(!rendered.contains("server_tokens off;"));
        assert!(!rendered.contains("gzip on;"));
        assert!(rendered.contains("gzip_vary on;"));
    }

    #[test]
    fn alpine_nginx_conf_neutralizes_hardcoded_1m_limit_and_picks_http_d() {
        let alpine_conf = "\
worker_processes auto;
events { worker_connections 1024; }
http {
    include /etc/nginx/mime.types;
    server_tokens off;
    client_max_body_size 1m;
    gzip on;
    gzip_vary on;
    include /etc/nginx/http.d/*.conf;
}
";
        let plan = analyze_and_prepare_nginx_conf(alpine_conf, "/etc/nginx/http.d");
        assert!(plan.modified);
        assert!(plan.includes_http_d);
        assert!(!plan.top_http_directives.contains("client_max_body_size"));
        assert!(
            plan.normalized_content
                .contains("# [zmpanel managed in http_security.conf] client_max_body_size 1m;")
        );

        let rendered = render_nginx_http_conf_with_existing(
            &NginxSecurityConfig::default(),
            &plan.top_http_directives,
        );
        assert!(rendered.contains("client_max_body_size 50m;"));
    }

    #[test]
    fn custom_nginx_conf_injects_missing_include_and_ignores_nested_server_directives() {
        let custom_conf = "\
events { worker_connections 512; }
http {
    default_type application/octet-stream;
    server {
        listen 80;
        server_tokens off;
        client_max_body_size 100m;
    }
}
";
        let plan = analyze_and_prepare_nginx_conf(custom_conf, "/etc/nginx/conf.d");
        assert!(plan.modified);
        assert!(plan.includes_conf_d);
        assert!(
            plan.normalized_content
                .contains("include /etc/nginx/conf.d/*.conf;")
        );
        // Nested server-block directives must NOT suppress global http_security.conf directives!
        assert!(!plan.top_http_directives.contains("server_tokens"));
        assert!(!plan.top_http_directives.contains("client_max_body_size"));
        // And nested server-block client_max_body_size 100m must remain untouched!
        assert!(
            plan.normalized_content
                .contains("        client_max_body_size 100m;")
        );
    }

    #[test]
    fn discovers_debian_postgres_bins_sorted_descending() {
        let dir = tempfile::tempdir().unwrap();
        for ver in ["14", "16", "15", "not-a-ver"] {
            let bin_dir = dir.path().join(ver).join("bin");
            fs::create_dir_all(&bin_dir).unwrap();
            fs::write(bin_dir.join("postgres"), b"stub").unwrap();
        }
        let found = discover_postgres_bins(dir.path());
        assert_eq!(found.len(), 3);
        assert!(found[0].contains("16"));
        assert!(found[1].contains("15"));
        assert!(found[2].contains("14"));
    }

    #[test]
    fn strips_duplicate_http_directives_when_nginx_installed_after_panel() {
        let pre_existing = "# Generated by zmpanel\nserver_tokens off;\ngzip on;\ngzip_vary on;\nlimit_req_zone $binary_remote_addr zone=zmpanel_cc:10m rate=20r/s;\n";
        let mut system_dirs = HashSet::new();
        system_dirs.insert("gzip".to_string());
        let (cleaned, changed) = deduplicate_http_conf_against_existing(pre_existing, &system_dirs);
        assert!(changed);
        assert!(!cleaned.contains("\ngzip on;\n"));
        assert!(cleaned.contains("gzip_vary on;"));
        assert!(cleaned.contains("server_tokens off;"));
        assert!(cleaned.contains("limit_req_zone"));
    }
}
