//! Shared helpers for native database managers (PostgreSQL, Redis, MongoDB).
//! Zero shell interpolation; strict filename validation and atomic config replacement.
use serde::Serialize;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;
use zmpanel_core::AppError;

#[derive(Debug, Clone, Serialize)]
pub struct DbBackupFile {
    pub filename: String,
    pub size_bytes: u64,
    pub created_at: i64,
}

pub fn validate_backup_filename(name: &str, suffix: &str) -> Result<String, AppError> {
    let clean = name.trim();
    if clean.is_empty()
        || clean.contains("..")
        || clean.contains('/')
        || clean.contains('\\')
        || !clean.ends_with(suffix)
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(AppError::BadRequest("非法的备份文件名".to_string()));
    }
    Ok(clean.to_string())
}

pub fn list_backup_files(dir: &Path, suffix: &str) -> Vec<DbBackupFile> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut items = Vec::new();
    for entry in rd.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if validate_backup_filename(name, suffix).is_err() {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            let created_at = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            items.push(DbBackupFile {
                filename: name.to_string(),
                size_bytes: meta.len(),
                created_at,
            });
        }
    }
    items.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    items
}

pub fn format_bytes_human(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.2} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Validate a single bind IP or comma/space-separated IP list (no control chars or wildcards outside `*`).
pub fn validate_ip_list(raw: &str, sep: char, allow_wildcard: bool, allow_ipv6_optional_dash: bool) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest("监听地址不能为空".to_string()));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(AppError::BadRequest("监听地址包含非法控制字符".to_string()));
    }
    let mut normalized = Vec::new();
    let parts: Box<dyn Iterator<Item = &str>> = if sep == ',' {
        Box::new(trimmed.split(','))
    } else {
        Box::new(trimmed.split_whitespace())
    };
    for part in parts {
        let token = part.trim();
        if token.is_empty() {
            continue;
        }
        if allow_wildcard && token == "*" {
            normalized.push(token.to_string());
            continue;
        }
        if token.eq_ignore_ascii_case("localhost") {
            normalized.push(token.to_string());
            continue;
        }
        let ip_candidate = if allow_ipv6_optional_dash && token.starts_with('-') {
            &token[1..]
        } else {
            token
        };
        if ip_candidate.parse::<IpAddr>().is_ok() {
            normalized.push(token.to_string());
            continue;
        }
        return Err(AppError::BadRequest(format!("无效的监听地址项: {token}")));
    }
    if normalized.is_empty() {
        return Err(AppError::BadRequest("监听地址不能为空".to_string()));
    }
    if sep == ',' {
        Ok(normalized.join(","))
    } else {
        Ok(normalized.join(" "))
    }
}

/// Choose a safe loopback IP to connect to a local database given its configured bind string.
pub fn pick_local_connect_host(bind: &str) -> String {
    let tokens: Vec<&str> = bind
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if tokens.is_empty() {
        return "127.0.0.1".to_string();
    }
    for tok in &tokens {
        let t = tok.strip_prefix('-').unwrap_or(tok);
        if *tok == "*"
            || *tok == "0.0.0.0"
            || *tok == "::"
            || t == "127.0.0.1"
            || t.eq_ignore_ascii_case("localhost")
        {
            return "127.0.0.1".to_string();
        }
    }
    for tok in &tokens {
        let t = tok.strip_prefix('-').unwrap_or(tok);
        if let Ok(ip) = t.parse::<IpAddr>() {
            return match ip {
                IpAddr::V4(_) => ip.to_string(),
                IpAddr::V6(_) => format!("[{ip}]"),
            };
        }
    }
    "127.0.0.1".to_string()
}

pub fn pick_local_connect_ip(bind: &str) -> String {
    pick_local_connect_host(bind)
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string()
}

pub fn is_any_service_active(service_candidates: &[&str]) -> bool {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = service_candidates;
        true
    }
    #[cfg(target_os = "linux")]
    {
        let os = crate::store::detect_os_family();
        for svc in service_candidates {
            let ok = if os == "alpine" {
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
            };
            if ok {
                return true;
            }
        }
        false
    }
}

pub fn control_native_service(
    service_candidates: &[&str],
    action: &str,
    display_name: &str,
    allowed_actions: &[&str],
) -> Result<String, AppError> {
    let norm = action.trim().to_ascii_lowercase();
    if !allowed_actions.contains(&norm.as_str()) {
        return Err(AppError::BadRequest(format!(
            "仅支持 {}",
            allowed_actions.join(" / ")
        )));
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (service_candidates, display_name);
        return Err(AppError::BadRequest(format!(
            "{display_name} 服务控制仅支持 Linux 服务器"
        )));
    }
    #[cfg(target_os = "linux")]
    {
        let os = crate::store::detect_os_family();
        let target_svc = detect_existing_service(service_candidates, &os).unwrap_or(service_candidates[0]);
        let out = if os == "alpine" {
            Command::new("rc-service")
                .args([target_svc, &norm])
                .output()
                .map_err(|e| AppError::Internal(format!("执行 rc-service 失败: {e}")))?
        } else {
            Command::new("systemctl")
                .args([&norm, target_svc])
                .output()
                .map_err(|e| AppError::Internal(format!("执行 systemctl 失败: {e}")))?
        };
        if out.status.success() {
            Ok(format!("{display_name} 服务 ({target_svc}) 执行 {norm} 成功"))
        } else {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let detail = if !err.is_empty() { err } else { stdout };
            Err(AppError::BadRequest(format!(
                "{display_name} {norm} 失败: {detail}"
            )))
        }
    }
}

#[cfg(target_os = "linux")]
fn detect_existing_service<'a>(candidates: &[&'a str], os: &str) -> Option<&'a str> {
    for svc in candidates {
        if os == "alpine" {
            if Path::new(&format!("/etc/init.d/{svc}")).exists() {
                return Some(svc);
            }
        } else {
            let unit_exists = Path::new(&format!("/lib/systemd/system/{svc}.service")).exists()
                || Path::new(&format!("/usr/lib/systemd/system/{svc}.service")).exists()
                || Path::new(&format!("/etc/systemd/system/{svc}.service")).exists()
                || Path::new(&format!("/etc/init.d/{svc}")).exists();
            if unit_exists {
                return Some(svc);
            }
        }
    }
    None
}

/// Atomically replace a native service config file while preserving permissions/ownership
/// and writing a single `.zmpanel.bak` backup copy alongside it.
pub fn atomic_write_config(path: &Path, content: &str) -> Result<(), AppError> {
    let parent = path
        .parent()
        .ok_or_else(|| AppError::Internal("配置文件缺少父目录".to_string()))?;
    let existing_meta = fs::metadata(path).ok();

    if existing_meta.is_some() {
        let bak_name = format!(
            "{}.zmpanel.bak",
            path.file_name().and_then(|s| s.to_str()).unwrap_or("config")
        );
        let bak_path = parent.join(bak_name);
        let _ = fs::copy(path, &bak_path);
        #[cfg(target_os = "linux")]
        if let Some(meta) = &existing_meta {
            preserve_unix_meta(&bak_path, meta);
        }
    }

    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| AppError::Internal(format!("创建临时配置文件失败: {e}")))?;
    use std::io::Write;
    tmp.write_all(content.as_bytes())
        .map_err(|e| AppError::Internal(format!("写入临时配置文件失败: {e}")))?;
    tmp.flush()
        .map_err(|e| AppError::Internal(format!("刷新临时配置文件失败: {e}")))?;
    #[cfg(target_os = "linux")]
    if let Some(meta) = &existing_meta {
        preserve_unix_meta(tmp.path(), meta);
    }
    tmp.persist(path)
        .map_err(|e| AppError::Internal(format!("保存配置文件失败: {e}")))?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn preserve_unix_meta(path: &Path, orig: &fs::Metadata) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(orig.mode()));
    if let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) {
        unsafe {
            libc::chown(c_path.as_ptr(), orig.uid(), orig.gid());
        }
    }
}

pub fn find_existing_path(candidates: &[&str]) -> Option<PathBuf> {
    candidates.iter().map(PathBuf::from).find(|p| p.is_file())
}

#[cfg(target_os = "linux")]
pub fn find_executable(candidates: &[&str]) -> Option<PathBuf> {
    for c in candidates {
        let p = Path::new(c);
        if p.is_absolute() {
            if p.is_file() {
                return Some(p.to_path_buf());
            }
        } else if let Ok(path_var) = std::env::var("PATH") {
            for dir in path_var.split(':') {
                let full = Path::new(dir).join(c);
                if full.is_file() {
                    return Some(full);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ip_lists_and_local_connect_host() {
        assert_eq!(
            validate_ip_list("127.0.0.1 -::1", ' ', false, true).unwrap(),
            "127.0.0.1 -::1"
        );
        assert!(validate_ip_list("127.0.0.1\nrequirepass x", ' ', false, true).is_err());
        assert_eq!(
            validate_ip_list("127.0.0.1, localhost", ',', true, false).unwrap(),
            "127.0.0.1,localhost"
        );
        assert_eq!(pick_local_connect_ip("0.0.0.0"), "127.0.0.1");
        assert_eq!(pick_local_connect_ip("127.0.0.1 -::1"), "127.0.0.1");
        assert_eq!(pick_local_connect_ip("192.0.2.10"), "192.0.2.10");
        assert_eq!(pick_local_connect_ip("::1"), "::1");
        assert_eq!(pick_local_connect_host("::1"), "[::1]");
    }

    #[test]
    fn atomic_write_creates_backup_and_replaces_content() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("demo.conf");
        fs::write(&cfg, "old=1\n").unwrap();
        atomic_write_config(&cfg, "new=2\n").unwrap();
        assert_eq!(fs::read_to_string(&cfg).unwrap(), "new=2\n");
        assert_eq!(
            fs::read_to_string(dir.path().join("demo.conf.zmpanel.bak")).unwrap(),
            "old=1\n"
        );
    }

    #[test]
    fn backup_filename_validation_blocks_traversal() {
        assert!(validate_backup_filename("db-20261224.archive.gz", ".archive.gz").is_ok());
        assert!(validate_backup_filename("../db.archive.gz", ".archive.gz").is_err());
        assert!(validate_backup_filename("a/b.sql", ".sql").is_err());
        assert!(validate_backup_filename("a.txt", ".sql").is_err());
    }
}
