use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::process::Command;
use std::time::Instant;
use zmpanel_core::{AppError, DownloadProxyConfig, ProxyTestResult, UpdateManifest};

use crate::db::Database;

pub const SETTING_DOWNLOAD_PROXY: &str = "download_proxy_config";

pub const OFFICIAL_RELEASES_PREFIX: &str = "https://github.com/zsancc/zmpanel/releases/";

pub fn normalize_release_target_for_arch(arch: &str) -> &'static str {
    match arch.trim().to_ascii_lowercase().as_str() {
        "aarch64" | "arm64" => "aarch64-unknown-linux-musl",
        _ => "x86_64-unknown-linux-musl",
    }
}

pub fn official_manifest_url_for_arch(arch: &str) -> String {
    format!(
        "{}latest/download/release-manifest-{}.json",
        OFFICIAL_RELEASES_PREFIX,
        normalize_release_target_for_arch(arch)
    )
}

pub fn official_manifest_url_for_version_and_arch(version: &str, arch: &str) -> String {
    let target = normalize_release_target_for_arch(arch);
    let clean = version.trim().trim_start_matches('v');
    if clean.is_empty() || clean.eq_ignore_ascii_case("latest") {
        return official_manifest_url_for_arch(arch);
    }
    format!(
        "{}download/v{}/release-manifest-{}.json",
        OFFICIAL_RELEASES_PREFIX, clean, target
    )
}

pub fn is_official_release_url(url: &str) -> bool {
    let direct = strip_github_proxy_prefix(url).unwrap_or_else(|| url.trim().to_string());
    direct.starts_with(OFFICIAL_RELEASES_PREFIX)
}

/// Returns `Some(target)` if an official release URL explicitly targets a known Linux musl triple.
pub fn detect_arch_target_in_url(url: &str) -> Option<&'static str> {
    if url.contains("aarch64-unknown-linux-musl") {
        Some("aarch64-unknown-linux-musl")
    } else if url.contains("x86_64-unknown-linux-musl") {
        Some("x86_64-unknown-linux-musl")
    } else {
        None
    }
}

pub fn default_official_manifest_url() -> String {
    official_manifest_url_for_arch(std::env::consts::ARCH)
}

pub fn fetch_official_manifest_for_arch(
    target_version: Option<&str>,
    arch: &str,
    proxy: &DownloadProxyConfig,
) -> Result<UpdateManifest, AppError> {
    let url = match target_version.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        Some(ver) if !ver.eq_ignore_ascii_case("latest") => {
            release_version(ver)?;
            official_manifest_url_for_version_and_arch(ver, arch)
        }
        _ => official_manifest_url_for_arch(arch),
    };
    fetch_manifest_with_proxy(&url, proxy)
}

// Published stable tags use vMAJOR.MINOR.PATCH. Parse before interpolating a
// requested tag into a URL, and compare numerically (0.10.0 > 0.9.0).
fn release_version(raw: &str) -> Result<[u64; 3], AppError> {
    let raw = raw.trim();
    let raw = raw.strip_prefix('v').unwrap_or(raw);
    let invalid = || AppError::BadRequest("更新版本必须为 x.y.z 或 vx.y.z".into());
    let mut parts = raw.split('.');
    let mut version = [0; 3];
    for part in &mut version {
        let text = parts.next().ok_or_else(invalid)?;
        if !text.bytes().all(|b| b.is_ascii_digit()) || (text.len() > 1 && text.starts_with('0')) {
            return Err(invalid());
        }
        *part = text.parse().map_err(|_| invalid())?;
    }
    if parts.next().is_some() {
        return Err(invalid());
    }
    Ok(version)
}

fn require_upgrade(version: &str) -> Result<(), AppError> {
    if release_version(version)? <= release_version(env!("CARGO_PKG_VERSION"))? {
        return Err(AppError::Forbidden(
            "仅监控节点只允许升级到更新的正式版本".into(),
        ));
    }
    Ok(())
}

fn verify_probe(output: &str, target: &str) -> Result<(), AppError> {
    let Some(actual) = output.trim().strip_prefix("zmpanel ") else {
        return Err(AppError::BadRequest("新程序未返回 zmpanel 版本信息".into()));
    };
    if release_version(actual)? != release_version(target)? {
        return Err(AppError::Forbidden(format!(
            "新程序版本 {actual} 与目标 {target} 不一致"
        )));
    }
    Ok(())
}

/// Resolve and security-verify self-update parameters on a managed node:
/// - In `monitor_only` mode: NEVER trust arbitrary Master-supplied URL/SHA256. The node independently
///   fetches the official GitHub Release manifest for its own CPU architecture and verifies version/SHA256.
/// - In `full` mode: if `download_url`/`sha256` are empty, or if an official release URL was built for a
///   different CPU architecture (e.g. x86_64 Master updating an aarch64 node), automatically resolve the
///   official manifest matching `local_arch`.
pub fn resolve_node_self_update_params(
    access_scope: &str,
    local_arch: &str,
    requested_url: &str,
    requested_sha256: &str,
    requested_version: &str,
    proxy: &DownloadProxyConfig,
) -> Result<(String, String, String), AppError> {
    let is_monitor_only = access_scope.eq_ignore_ascii_case("monitor_only");
    let local_target = normalize_release_target_for_arch(local_arch);
    let url_trim = requested_url.trim();
    let sha_trim = requested_sha256.trim().to_ascii_lowercase();
    let ver_trim = requested_version.trim();

    if is_monitor_only {
        if !url_trim.is_empty() && !is_official_release_url(url_trim) {
            return Err(AppError::Forbidden(
                "该节点为「仅监控与批量更新」权限，已拒绝非官方 GitHub Release 来源的二进制自更新请求"
                    .to_string(),
            ));
        }
        let ver_opt = if ver_trim.is_empty() || ver_trim.eq_ignore_ascii_case("latest") {
            None
        } else {
            require_upgrade(ver_trim)?;
            Some(ver_trim)
        };
        let official = fetch_official_manifest_for_arch(ver_opt, local_arch, proxy)?;
        require_upgrade(&official.version)?;
        if let Some(requested) = ver_opt
            && release_version(&official.version)? != release_version(requested)?
        {
            return Err(AppError::Forbidden("官方清单与请求版本不一致".into()));
        }
        if !sha_trim.is_empty()
            && detect_arch_target_in_url(url_trim).unwrap_or(local_target) == local_target
            && official.sha256.trim().to_ascii_lowercase() != sha_trim
        {
            return Err(AppError::Forbidden(
                "主控下发的 SHA256 与节点独立从官方 Release 清单核对的 SHA256 不一致，已中止更新"
                    .to_string(),
            ));
        }
        return Ok((official.download_url, official.sha256, official.version));
    }

    // Full mode: auto-resolve official manifest when empty OR when official URL targets a different arch
    let arch_mismatch_official = !url_trim.is_empty()
        && is_official_release_url(url_trim)
        && detect_arch_target_in_url(url_trim).is_some_and(|t| t != local_target);

    if url_trim.is_empty() || sha_trim.is_empty() || arch_mismatch_official {
        let ver_opt = if ver_trim.is_empty() {
            None
        } else {
            Some(ver_trim)
        };
        let official = fetch_official_manifest_for_arch(ver_opt, local_arch, proxy)?;
        return Ok((official.download_url, official.sha256, official.version));
    }

    Ok((url_trim.to_string(), sha_trim, ver_trim.to_string()))
}

pub fn is_raw_github_url(url: &str) -> bool {
    let trimmed = url.trim();
    [
        "https://github.com/",
        "https://raw.githubusercontent.com/",
        "https://gist.githubusercontent.com/",
        "https://objects.githubusercontent.com/",
        "https://release-assets.githubusercontent.com/",
        "https://codeload.github.com/",
    ]
    .iter()
    .any(|p| trimmed.starts_with(p))
}

pub fn normalize_proxy_config(
    mut cfg: DownloadProxyConfig,
) -> Result<DownloadProxyConfig, AppError> {
    let pfx = cfg.github_proxy_prefix.trim().to_string();
    if !pfx.is_empty() {
        if (!pfx.starts_with("http://") && !pfx.starts_with("https://"))
            || pfx
                .chars()
                .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | ';' | '`' | '$' | '\\'))
        {
            return Err(AppError::BadRequest(
                "GitHub 代理前缀必须以 http:// 或 https:// 开头，且不能包含空格或特殊引号/Shell 元字符".to_string(),
            ));
        }
        if !pfx.contains("{url}")
            && !pfx.contains("{no_scheme}")
            && !pfx.contains('?')
            && !pfx.contains('=')
            && !pfx.ends_with('/')
        {
            cfg.github_proxy_prefix = format!("{}/", pfx);
        } else {
            cfg.github_proxy_prefix = pfx;
        }
    } else {
        cfg.github_proxy_prefix.clear();
    }

    let hp = cfg.http_proxy.trim().to_string();
    if !hp.is_empty() {
        let valid_scheme = ["http://", "https://", "socks5://", "socks5h://"]
            .iter()
            .any(|s| hp.starts_with(s));
        if !valid_scheme
            || hp
                .chars()
                .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | ';' | '`' | '$' | '\\'))
        {
            return Err(AppError::BadRequest(
                "通用出站代理需以 http://、https://、socks5:// 或 socks5h:// 开头".to_string(),
            ));
        }
        cfg.http_proxy = hp;
    } else {
        cfg.http_proxy.clear();
    }

    Ok(cfg)
}

pub fn load_proxy_config(db: &Database) -> DownloadProxyConfig {
    if let Ok(Some(raw)) = db.get_setting(SETTING_DOWNLOAD_PROXY)
        && let Ok(parsed) = serde_json::from_str::<DownloadProxyConfig>(&raw)
    {
        return parsed;
    }
    // Bootstrap from GH_PROXY in /etc/zmpanel/install.env if user passed GH_PROXY during install.sh
    #[cfg(target_os = "linux")]
    if let Ok(env_txt) = fs::read_to_string("/etc/zmpanel/install.env") {
        for line in env_txt.lines() {
            if let Some(rest) = line.trim().strip_prefix("GH_PROXY=") {
                let val = rest.trim().trim_matches('"').trim_matches('\'').trim();
                if !val.is_empty() {
                    let init = DownloadProxyConfig {
                        github_proxy_prefix: val.to_string(),
                        ..Default::default()
                    };
                    if let Ok(norm) = normalize_proxy_config(init) {
                        return norm;
                    }
                }
            }
        }
    }
    DownloadProxyConfig::default()
}

pub fn save_proxy_config(
    db: &Database,
    input: DownloadProxyConfig,
) -> Result<DownloadProxyConfig, AppError> {
    let cfg = normalize_proxy_config(input)?;
    let raw = serde_json::to_string(&cfg).map_err(|e| AppError::Internal(e.to_string()))?;
    db.set_setting(SETTING_DOWNLOAD_PROXY, &raw)
        .map_err(|e| AppError::Internal(format!("保存代理配置失败: {}", e)))?;

    // Sync GH_PROXY into /etc/zmpanel/install.env on Linux so `zmpanel upgrade` in SSH CLI shares it
    #[cfg(target_os = "linux")]
    sync_cli_install_env_gh_proxy(&cfg.github_proxy_prefix);

    Ok(cfg)
}

#[cfg(target_os = "linux")]
fn sync_cli_install_env_gh_proxy(prefix: &str) {
    let env_path = Path::new("/etc/zmpanel/install.env");
    if !env_path.is_file() {
        return;
    }
    let Ok(raw) = fs::read_to_string(env_path) else {
        return;
    };
    let cli_val = prefix;
    let mut found = false;
    let mut lines: Vec<String> = raw
        .lines()
        .map(|l| {
            if l.trim_start().starts_with("GH_PROXY=") {
                found = true;
                format!("GH_PROXY=\"{}\"", cli_val)
            } else {
                l.to_string()
            }
        })
        .collect();
    if !found {
        lines.push(format!("GH_PROXY=\"{}\"", cli_val));
    }
    let _ = fs::write(env_path, lines.join("\n") + "\n");
}

/// Apply GitHub acceleration prefix to a raw GitHub URL without double-wrapping already-proxied URLs.
/// Supports:
/// - Standard `gh-proxy` prefix: `https://gh-proxy.com/` -> `https://gh-proxy.com/https://github.com/...`
/// - `{url}` template: `https://myproxy.com/fetch?url={url}`
/// - `{no_scheme}` template: `https://myproxy.com/{no_scheme}` -> `https://myproxy.com/github.com/...`
pub fn apply_github_proxy_prefix(url: &str, prefix: &str) -> String {
    let clean_url = url.trim();
    let clean_pfx = prefix.trim();
    if clean_pfx.is_empty() || !is_raw_github_url(clean_url) {
        return clean_url.to_string();
    }
    if clean_pfx.contains("{url}") {
        return clean_pfx.replace("{url}", clean_url);
    }
    if clean_pfx.contains("{no_scheme}") {
        let stripped = clean_url
            .strip_prefix("https://")
            .or_else(|| clean_url.strip_prefix("http://"))
            .unwrap_or(clean_url);
        return clean_pfx.replace("{no_scheme}", stripped);
    }
    if clean_pfx.ends_with('?') || clean_pfx.ends_with('=') || clean_pfx.ends_with('&') {
        return format!("{}{}", clean_pfx, clean_url);
    }
    format!("{}/{}", clean_pfx.trim_end_matches('/'), clean_url)
}

/// Extract inner direct `https://github.com/...` URL if `url` was wrapped by a standard proxy prefix.
pub fn strip_github_proxy_prefix(url: &str) -> Option<String> {
    let trimmed = url.trim();
    if is_raw_github_url(trimmed) {
        return None;
    }
    for marker in [
        "https://github.com/",
        "https://raw.githubusercontent.com/",
        "https://objects.githubusercontent.com/",
        "https://release-assets.githubusercontent.com/",
    ] {
        if let Some(idx) = trimmed.find(marker)
            && idx > 0
        {
            return Some(trimmed[idx..].to_string());
        }
    }
    // Support mirrors configured with the {no_scheme} template.
    if let Some((_, path)) = trimmed.split_once("/github.com/") {
        return Some(format!("https://github.com/{path}"));
    }
    None
}

fn build_curl_base_args(http_proxy: &str, connect_timeout: u32, max_time: u32) -> Vec<String> {
    let mut args = vec![
        "-q".to_string(),
        "-fsSL".to_string(),
        "--connect-timeout".to_string(),
        connect_timeout.to_string(),
        "--max-time".to_string(),
        max_time.to_string(),
    ];
    if !http_proxy.trim().is_empty() {
        args.push("-x".to_string());
        args.push(http_proxy.trim().to_string());
    }
    args
}

pub fn curl_download_bytes(
    raw_url: &str,
    proxy: &DownloadProxyConfig,
    max_time_secs: u32,
) -> Result<(Vec<u8>, String), AppError> {
    let primary_url = apply_github_proxy_prefix(raw_url, &proxy.github_proxy_prefix);
    let mut args = build_curl_base_args(&proxy.http_proxy, 10, max_time_secs);
    args.push(primary_url.clone());

    let out = Command::new("curl")
        .args(&args)
        .output()
        .map_err(|e| AppError::Internal(format!("执行网络请求失败 (需 curl): {}", e)))?;
    if out.status.success() {
        return Ok((out.stdout, primary_url));
    }

    let primary_err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let direct_fallback = if primary_url != raw_url.trim() {
        Some(raw_url.trim().to_string())
    } else {
        strip_github_proxy_prefix(raw_url)
    };

    if proxy.fallback_direct
        && let Some(direct_url) = direct_fallback
    {
        let mut fb_args = build_curl_base_args(&proxy.http_proxy, 12, max_time_secs);
        fb_args.push(direct_url.clone());
        if let Ok(fb_out) = Command::new("curl").args(&fb_args).output()
            && fb_out.status.success()
        {
            return Ok((fb_out.stdout, direct_url));
        }
    }

    Err(AppError::BadRequest(format!(
        "拉取 {} 失败: {}",
        primary_url, primary_err
    )))
}

pub fn curl_download_to_file(
    raw_url: &str,
    dest: &Path,
    proxy: &DownloadProxyConfig,
    max_time_secs: u32,
) -> Result<String, AppError> {
    let primary_url = apply_github_proxy_prefix(raw_url, &proxy.github_proxy_prefix);
    let dest_str = dest.to_string_lossy().to_string();
    let mut args = build_curl_base_args(&proxy.http_proxy, 12, max_time_secs);
    args.extend(["-o".to_string(), dest_str.clone(), primary_url.clone()]);

    let dl = Command::new("curl")
        .args(&args)
        .output()
        .map_err(|e| AppError::Internal(format!("调用 curl 下载失败: {}", e)))?;
    if dl.status.success() {
        return Ok(primary_url);
    }

    let _ = fs::remove_file(dest);
    let primary_err = String::from_utf8_lossy(&dl.stderr).trim().to_string();
    let direct_fallback = if primary_url != raw_url.trim() {
        Some(raw_url.trim().to_string())
    } else {
        strip_github_proxy_prefix(raw_url)
    };

    if proxy.fallback_direct
        && let Some(direct_url) = direct_fallback
    {
        let mut fb_args = build_curl_base_args(&proxy.http_proxy, 15, max_time_secs);
        fb_args.extend(["-o".to_string(), dest_str, direct_url.clone()]);
        if let Ok(fb_dl) = Command::new("curl").args(&fb_args).output()
            && fb_dl.status.success()
        {
            return Ok(direct_url);
        }
        let _ = fs::remove_file(dest);
    }

    Err(AppError::BadRequest(format!(
        "下载失败 ({}): {}",
        primary_url, primary_err
    )))
}

fn validate_manifest(url: &str, manifest: &UpdateManifest) -> Result<(), AppError> {
    release_version(&manifest.version)?;
    let version = manifest.version.trim().trim_start_matches('v');
    let valid = ["x86_64", "aarch64"].iter().any(|arch| {
        let target = normalize_release_target_for_arch(arch);
        (url == official_manifest_url_for_arch(arch)
            || url == official_manifest_url_for_version_and_arch(version, arch))
            && manifest.download_url
                == format!("{OFFICIAL_RELEASES_PREFIX}download/v{version}/zmpanel-{target}")
    });
    if !valid
        || manifest.sha256.len() != 64
        || !manifest.sha256.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(AppError::Forbidden(
            "官方清单的架构、版本、下载地址或 SHA256 不匹配".into(),
        ));
    }
    Ok(())
}

pub(crate) fn official_https_bytes(
    direct: &str,
    proxy: &DownloadProxyConfig,
) -> Result<Vec<u8>, AppError> {
    let out = Command::new("curl")
        .args(build_curl_base_args(&proxy.http_proxy, 10, 25))
        .args([
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--globoff",
            "--",
            direct,
        ])
        .output()
        .map_err(|e| AppError::Internal(format!("读取官方清单失败: {e}")))?;
    if !out.status.success() {
        return Err(AppError::BadRequest(
            "无法通过 HTTPS 独立核验 GitHub 官方清单，请检查直连或 HTTP/SOCKS 代理".into(),
        ));
    }
    Ok(out.stdout)
}

/// Fetch user-configured (or official default) self-update manifest JSON (zero background telemetry; only called on explicit user click).
pub fn fetch_manifest(manifest_url: &str) -> Result<UpdateManifest, AppError> {
    fetch_manifest_with_proxy(manifest_url, &DownloadProxyConfig::default())
}

pub fn fetch_manifest_with_proxy(
    manifest_url: &str,
    proxy: &DownloadProxyConfig,
) -> Result<UpdateManifest, AppError> {
    let owned_default;
    let trimmed =
        if manifest_url.trim().is_empty() || manifest_url.trim().eq_ignore_ascii_case("official") {
            owned_default = default_official_manifest_url();
            owned_default.as_str()
        } else {
            manifest_url.trim()
        };
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return Err(AppError::BadRequest(
            "更新清单 URL 必须以 http:// 或 https:// 开头".to_string(),
        ));
    }
    // Official digests must come from end-to-end HTTPS, independently of
    // the mirror serving the binary. A configured CONNECT/SOCKS proxy is OK.
    let direct = strip_github_proxy_prefix(trimmed).unwrap_or_else(|| trimmed.to_owned());
    let official = direct.starts_with(OFFICIAL_RELEASES_PREFIX);
    let bytes = if official {
        official_https_bytes(&direct, proxy)?
    } else {
        curl_download_bytes(trimmed, proxy, 25)?.0
    };
    let mut manifest = serde_json::from_slice::<UpdateManifest>(&bytes)
        .map_err(|e| AppError::BadRequest(format!("解析更新清单 JSON 失败: {}", e)))?;
    if official {
        validate_manifest(&direct, &manifest)?;
    }
    // Rewrite binary download_url through the configured GitHub proxy prefix as well
    manifest.download_url =
        apply_github_proxy_prefix(&manifest.download_url, &proxy.github_proxy_prefix);
    Ok(manifest)
}

/// Test real connectivity & latency of a candidate `DownloadProxyConfig` without direct fallback masking errors.
pub fn test_proxy_connectivity(input: DownloadProxyConfig) -> Result<ProxyTestResult, AppError> {
    let mut strict_cfg = normalize_proxy_config(input)?;
    strict_cfg.fallback_direct = false;

    let raw_manifest = default_official_manifest_url();
    let tested_url = apply_github_proxy_prefix(&raw_manifest, &strict_cfg.github_proxy_prefix);
    let t0 = Instant::now();
    let mut args = build_curl_base_args(&strict_cfg.http_proxy, 8, 15);
    args.push(tested_url.clone());

    let out = Command::new("curl")
        .args(&args)
        .output()
        .map_err(|e| AppError::Internal(format!("调用 curl 失败: {}", e)))?;
    let elapsed_ms = t0.elapsed().as_millis() as u64;

    if !out.status.success() {
        return Ok(ProxyTestResult {
            reachable: false,
            elapsed_ms,
            tested_url,
            detected_version: String::new(),
            message: format!(
                "连接失败 ({} ms): {}",
                elapsed_ms,
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        });
    }

    match serde_json::from_slice::<UpdateManifest>(&out.stdout) {
        Ok(m) => Ok(ProxyTestResult {
            reachable: true,
            elapsed_ms,
            tested_url,
            detected_version: m.version.clone(),
            message: format!(
                "测速成功！耗时 {} ms，成功读取最新清单 v{}",
                elapsed_ms, m.version
            ),
        }),
        Err(e) => Ok(ProxyTestResult {
            reachable: false,
            elapsed_ms,
            tested_url,
            detected_version: String::new(),
            message: format!(
                "节点可达 ({} ms)，但返回内容不是有效更新清单（可能被拦截或需更换前缀格式）: {}",
                elapsed_ms, e
            ),
        }),
    }
}

/// Download, verify SHA256, smoke-test `--version`, back up `.bak`, and atomically replace binary.
pub fn perform_self_update(
    updates_dir: &Path,
    download_url: &str,
    expected_sha256: &str,
    target_version: &str,
) -> Result<String, AppError> {
    perform_self_update_with_proxy(
        updates_dir,
        download_url,
        expected_sha256,
        target_version,
        &DownloadProxyConfig::default(),
    )
}

pub fn perform_self_update_with_proxy(
    updates_dir: &Path,
    download_url: &str,
    expected_sha256: &str,
    target_version: &str,
    proxy: &DownloadProxyConfig,
) -> Result<String, AppError> {
    let url = download_url.trim();
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err(AppError::BadRequest(
            "下载地址必须以 http:// 或 https:// 开头".to_string(),
        ));
    }
    let expected = expected_sha256.trim().to_lowercase();
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AppError::BadRequest(
            "必须提供有效的 64 位 SHA256 校验值以确保二进制完整性".to_string(),
        ));
    }

    fs::create_dir_all(updates_dir)
        .map_err(|e| AppError::Internal(format!("创建更新目录失败: {}", e)))?;
    release_version(target_version)?;
    let staging = updates_dir.join(format!("zmpanel-{}.new", uuid::Uuid::new_v4()));

    let effective_url = curl_download_to_file(url, &staging, proxy, 180)?;
    let _ = effective_url;

    let actual_sha = sha256_file(&staging)?;
    if actual_sha != expected {
        let _ = fs::remove_file(&staging);
        return Err(AppError::Forbidden(format!(
            "SHA256 校验失败！期望 {}，实际 {}，已删除可疑文件并中止更新",
            expected, actual_sha
        )));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o755))
            .map_err(|e| AppError::Internal(format!("设置可执行权限失败: {}", e)))?;
    }

    // Smoke-test the downloaded binary before replacing current executable
    let probe = Command::new(&staging)
        .arg("--version")
        .output()
        .map_err(|e| {
            let _ = fs::remove_file(&staging);
            AppError::BadRequest(format!("新版本二进制无法执行（可能架构不匹配）: {}", e))
        })?;
    if !probe.status.success() {
        let _ = fs::remove_file(&staging);
        return Err(AppError::BadRequest(
            "新版本二进制 --version 自检返回非零状态，已中止替换".to_string(),
        ));
    }
    let new_ver_str = String::from_utf8_lossy(&probe.stdout).trim().to_string();

    if let Err(e) = verify_probe(&new_ver_str, target_version) {
        let _ = fs::remove_file(&staging);
        return Err(e);
    }

    let current_exe = std::env::current_exe()
        .map_err(|e| AppError::Internal(format!("定位当前运行路径失败: {}", e)))?;
    let backup_exe = current_exe.with_extension("bak");

    #[cfg(unix)]
    {
        fs::copy(&current_exe, &backup_exe)
            .map_err(|e| AppError::Internal(format!("备份当前二进制失败: {e}")))?;
        // Atomic rename on Unix replaces directory entry cleanly while old inode keeps running until restart
        if fs::rename(&staging, &current_exe).is_err() {
            fs::copy(&staging, &current_exe)
                .map_err(|e| AppError::Forbidden(format!("覆盖二进制失败（需写权限）: {}", e)))?;
            let _ = fs::remove_file(&staging);
        }
        Ok(format!(
            "自更新替换完成 ({} / 目标 {})，旧版本已备份至 {}，正在自动重启服务使新版本生效...",
            new_ver_str,
            target_version,
            backup_exe.display()
        ))
    }

    #[cfg(not(unix))]
    {
        let _ = backup_exe;
        Ok(format!(
            "新版本已下载并校验通过 ({} / 目标 {})，位于 {}。Windows 无法覆盖运行中的 exe，请停止面板后手动替换。",
            new_ver_str,
            target_version,
            staging.display()
        ))
    }
}

pub fn sha256_file(path: &Path) -> Result<String, AppError> {
    let mut f = File::open(path).map_err(|e| AppError::Internal(e.to_string()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32768];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Asynchronously restart the running `zmpanel` service/process after a short delay
/// so the HTTP/WS response finishes flushing cleanly first.
pub fn schedule_service_restart(delay_ms: u64) {
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
        #[cfg(target_os = "linux")]
        {
            for svc in ["zmpanel", "zmpanel-agent"] {
                let is_systemd = Command::new("systemctl")
                    .args(["is-active", "--quiet", svc])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if is_systemd {
                    let _ = Command::new("systemctl").args(["restart", svc]).status();
                    return;
                }
                let is_openrc = Command::new("rc-service")
                    .args([svc, "status"])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if is_openrc {
                    let _ = Command::new("rc-service").args([svc, "restart"]).status();
                    return;
                }
            }
            std::process::exit(0);
        }
        #[cfg(not(target_os = "linux"))]
        {
            std::process::exit(0);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_proxy_prefix_rewrites_cleanly_without_double_wrapping() {
        let gh_bin = "https://github.com/zsancc/zmpanel/releases/download/v0.1.8/zmpanel-x86_64-unknown-linux-musl";
        let gh_raw = "https://raw.githubusercontent.com/zsancc/zmpanel/main/scripts/install.sh";
        let private_cdn = "https://cdn.example.com/custom/zmpanel.bin";

        // 1. Standard gh-proxy prefix (with or without trailing slash)
        let rewritten = apply_github_proxy_prefix(gh_bin, "https://gh-proxy.com");
        assert_eq!(rewritten, format!("https://gh-proxy.com/{}", gh_bin));
        // Must NEVER double-wrap an already-proxied URL
        assert_eq!(
            apply_github_proxy_prefix(&rewritten, "https://gh-proxy.com/"),
            rewritten
        );
        // Must leave non-GitHub custom mirrors untouched
        assert_eq!(
            apply_github_proxy_prefix(private_cdn, "https://gh-proxy.com/"),
            private_cdn
        );

        // 2. Custom self-hosted proxy templates ({url}, {no_scheme}, and ?url= query prefix)
        assert_eq!(
            apply_github_proxy_prefix(gh_raw, "https://zsproxy.example.com/gh?target={url}"),
            format!("https://zsproxy.example.com/gh?target={}", gh_raw)
        );
        assert_eq!(
            apply_github_proxy_prefix(gh_raw, "https://zsproxy.example.com/{no_scheme}"),
            "https://zsproxy.example.com/raw.githubusercontent.com/zsancc/zmpanel/main/scripts/install.sh"
        );
        assert_eq!(
            apply_github_proxy_prefix(gh_raw, "https://zsproxy.example.com/fetch?url="),
            format!("https://zsproxy.example.com/fetch?url={}", gh_raw)
        );

        // 3. Direct fallback extraction
        assert_eq!(
            strip_github_proxy_prefix(&rewritten),
            Some(gh_bin.to_string())
        );
        assert_eq!(strip_github_proxy_prefix(gh_bin), None);

        // 4. Validation & normalization
        let norm = normalize_proxy_config(DownloadProxyConfig {
            github_proxy_prefix: "https://gh-proxy.com".into(),
            http_proxy: "socks5h://127.0.0.1:1080".into(),
            fallback_direct: true,
        })
        .unwrap();
        assert_eq!(norm.github_proxy_prefix, "https://gh-proxy.com/");
        assert!(
            normalize_proxy_config(DownloadProxyConfig {
                github_proxy_prefix: "ftp://bad".into(),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            normalize_proxy_config(DownloadProxyConfig {
                github_proxy_prefix: "https://evil.test/ \"rm".into(),
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn arch_target_mapping_and_monitor_only_self_update_guard() {
        assert_eq!(
            normalize_release_target_for_arch("aarch64"),
            "aarch64-unknown-linux-musl"
        );
        assert_eq!(
            normalize_release_target_for_arch("arm64"),
            "aarch64-unknown-linux-musl"
        );
        assert_eq!(
            normalize_release_target_for_arch("x86_64"),
            "x86_64-unknown-linux-musl"
        );

        let x86_url = "https://gh-proxy.com/https://github.com/zsancc/zmpanel/releases/download/v0.2.1/zmpanel-x86_64-unknown-linux-musl";
        assert!(is_official_release_url(x86_url));
        assert_eq!(
            detect_arch_target_in_url(x86_url),
            Some("x86_64-unknown-linux-musl")
        );

        let evil_url = "https://attacker.example.com/backdoor.bin";
        assert!(!is_official_release_url(evil_url));
        let res = resolve_node_self_update_params(
            "monitor_only",
            "x86_64",
            evil_url,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "9.9.9",
            &DownloadProxyConfig::default(),
        );
        assert!(
            res.is_err(),
            "monitor_only node must reject non-official self-update URLs"
        );
    }

    #[test]
    fn official_manifest_binds_target_and_version() {
        let mirrored = apply_github_proxy_prefix(
            &default_official_manifest_url(),
            "https://example.org/{no_scheme}",
        );
        assert_eq!(
            strip_github_proxy_prefix(&mirrored),
            Some(default_official_manifest_url())
        );
        let url = official_manifest_url_for_arch("arm64");
        let mut m = UpdateManifest {
            version: "1.2.3".into(),
            changelog: String::new(),
            sha256: "a".repeat(64),
            download_url: format!(
                "{OFFICIAL_RELEASES_PREFIX}download/v1.2.3/zmpanel-aarch64-unknown-linux-musl"
            ),
        };
        assert!(validate_manifest(&url, &m).is_ok());
        assert!(validate_manifest(&official_manifest_url_for_arch("x86_64"), &m).is_err());
        assert!(
            validate_manifest(
                &official_manifest_url_for_version_and_arch("1.2.4", "arm64"),
                &m
            )
            .is_err()
        );
        m.download_url = "https://example.org/file".into();
        assert!(validate_manifest(&url, &m).is_err());
        assert!(verify_probe("zmpanel 1.2.3\n", "v1.2.3").is_ok());
        assert!(verify_probe("zmpanel 1.2.30", "1.2.3").is_err());
        assert!(verify_probe("other 1.2.3", "1.2.3").is_err());
        assert!(release_version("0.10.0").unwrap() > release_version("0.9.9").unwrap());
        for v in [
            "0.0.1",
            env!("CARGO_PKG_VERSION"),
            "1.2.3/../",
            "v999.0.0-beta",
        ] {
            assert!(
                resolve_node_self_update_params(
                    "monitor_only",
                    "x86_64",
                    "",
                    "",
                    v,
                    &Default::default()
                )
                .is_err()
            );
        }
    }
}
