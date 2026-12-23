use chrono::Utc;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zmpanel_core::{SecurityBanItem, SecurityConfig};

use crate::firewall;
use crate::notify;
use crate::state::AppState;

#[derive(Debug, Clone)]
pub struct DetectionFinding {
    pub category: String,
    pub ip: String,
    pub hits: u32,
    pub reason: String,
    pub sample: String,
}

#[derive(Debug, Clone, Copy)]
struct FileCursor {
    dev_ino: Option<(u64, u64)>,
    offset: u64,
}

#[derive(Debug, Clone)]
enum WebHitKind {
    Severe(u32),
    Unique404(String),
}

#[derive(Debug, Clone)]
struct WebHitEntry {
    ts: i64,
    kind: WebHitKind,
    sample: String,
}

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
enum LogReader {
    Ssh,
    Kernel,
    Web,
}

#[derive(Debug, Default)]
struct SecurityRuntimeInner {
    file_cursors: HashMap<(LogReader, PathBuf), FileCursor>,
    #[cfg(target_os = "linux")]
    journal_ssh_since: Option<i64>,
    #[cfg(target_os = "linux")]
    journal_kern_since: Option<i64>,
    #[cfg(target_os = "linux")]
    dmesg_tail: Option<String>,
    ssh_hits: HashMap<String, Vec<(i64, String)>>,
    port_scan_hits: HashMap<String, Vec<(i64, u16, String)>>,
    web_hits: HashMap<String, Vec<WebHitEntry>>,
    ban_alerts: BanAlertDigest,
}

/// 新封禁 IP 的告警汇总：攻击持续时每个巡检周期都可能封禁新 IP，逐条推送会刷屏，
/// 因此先攒起来，按 `BAN_ALERT_INTERVAL_SECS` 节流合并成一条。
#[derive(Debug, Default)]
struct BanAlertDigest {
    lines: Vec<String>,
    /// 超出 `BAN_ALERT_MAX_LINES` 未列出的条数
    omitted: usize,
    last_sent: i64,
}

const BAN_ALERT_INTERVAL_SECS: i64 = 300;
const BAN_ALERT_MAX_LINES: usize = 20;

/// Per-instance incremental log reader and sliding-window IPS state.
/// Guarantees each log line is consumed at most once (eliminating permanent re-bans after expiry)
/// and expires old hits cleanly outside `ssh_window_secs` (eliminating multi-day false positives).
#[derive(Debug, Default)]
pub struct SecurityRuntime {
    inner: Mutex<SecurityRuntimeInner>,
}

impl SecurityRuntime {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn queue_ban_alert(&self, line: String) {
        let mut rt = self.inner.lock().expect("security_rt poisoned");
        let digest = &mut rt.ban_alerts;
        if digest.lines.len() < BAN_ALERT_MAX_LINES {
            digest.lines.push(line);
        } else {
            digest.omitted += 1;
        }
    }

    /// 距上次推送已满节流间隔且有待推送内容时取出汇总，并把本次记为已推送时间。
    fn take_ban_alerts(&self, now: i64) -> Option<(Vec<String>, usize)> {
        let mut rt = self.inner.lock().expect("security_rt poisoned");
        let digest = &mut rt.ban_alerts;
        if digest.lines.is_empty() || now - digest.last_sent < BAN_ALERT_INTERVAL_SECS {
            return None;
        }
        digest.last_sent = now;
        Some((
            std::mem::take(&mut digest.lines),
            std::mem::take(&mut digest.omitted),
        ))
    }

    /// Clear accumulated sliding-window hits for an IP (called when banned or unbanned).
    pub fn clear_ip(&self, ip: &str) {
        let mut rt = self.inner.lock().expect("security_rt poisoned");
        rt.ssh_hits.remove(ip);
        rt.port_scan_hits.remove(ip);
        rt.web_hits.remove(ip);
    }

    /// Position incremental cursors at current EOF for already-existing log files at daemon startup,
    /// so stale historical logs from days/weeks ago never trigger immediate false bans after reboot.
    pub fn prime_path(&self, path: &Path) {
        let Ok(meta) = fs::metadata(path) else {
            return;
        };
        if !meta.is_file() {
            return;
        }
        let cursor = FileCursor {
            dev_ino: file_dev_ino(&meta),
            offset: meta.len(),
        };
        let mut rt = self.inner.lock().expect("security_rt poisoned");
        for reader in [LogReader::Ssh, LogReader::Kernel, LogReader::Web] {
            rt.file_cursors
                .entry((reader, path.to_path_buf()))
                .or_insert(cursor);
        }
    }

    #[cfg(target_os = "linux")]
    pub fn prime_journal_now(&self, now: i64) {
        let mut rt = self.inner.lock().expect("security_rt poisoned");
        rt.journal_ssh_since.get_or_insert(now);
        rt.journal_kern_since.get_or_insert(now);
    }

    /// Read ONLY newly appended complete lines since the last cursor position for `path`.
    /// Handles log rotation/truncation automatically (`dev_ino` change or file size shrink resets to 0).
    pub fn read_incremental_lines(&self, path: &Path, max_bytes: u64) -> Vec<String> {
        self.read_for(LogReader::Web, path, max_bytes)
    }

    fn read_for(&self, reader: LogReader, path: &Path, max_bytes: u64) -> Vec<String> {
        let key = (reader, path.to_path_buf());
        let Ok(mut f) = File::open(path) else {
            return vec![];
        };
        let Ok(meta) = f.metadata() else {
            return vec![];
        };
        if !meta.is_file() {
            return vec![];
        }
        let total_len = meta.len();
        let dev_ino = file_dev_ino(&meta);

        let prev_offset = {
            let rt = self.inner.lock().expect("security_rt poisoned");
            match rt.file_cursors.get(&key) {
                Some(c) if c.dev_ino == dev_ino && total_len >= c.offset => c.offset,
                _ => 0,
            }
        };

        if total_len == prev_offset {
            let mut rt = self.inner.lock().expect("security_rt poisoned");
            rt.file_cursors.insert(
                key,
                FileCursor {
                    dev_ino,
                    offset: total_len,
                },
            );
            return vec![];
        }

        let unread = total_len.saturating_sub(prev_offset);
        let (start_pos, skipped_mid) = if unread > max_bytes {
            (total_len.saturating_sub(max_bytes), true)
        } else {
            (prev_offset, false)
        };

        if f.seek(SeekFrom::Start(start_pos)).is_err() {
            return vec![];
        }
        let to_read = total_len.saturating_sub(start_pos) as usize;
        let mut buf = Vec::with_capacity(to_read);
        if f.take(to_read as u64).read_to_end(&mut buf).is_err() {
            return vec![];
        }

        // Only advance cursor to the end of the last complete newline when partial line is mid-write,
        // or to EOF if the file ends with '\n' or has no trailing partial write wait needed.
        let (slice, next_offset) = if buf.last() == Some(&b'\n') {
            (&buf[..], start_pos + buf.len() as u64)
        } else if let Some(last_nl) = buf.iter().rposition(|&b| b == b'\n') {
            (&buf[..=last_nl], start_pos + last_nl as u64 + 1)
        } else {
            return Vec::new();
        };

        let effective = if skipped_mid {
            match slice.iter().position(|&b| b == b'\n') {
                Some(pos) if pos + 1 < slice.len() => &slice[pos + 1..],
                _ => slice,
            }
        } else {
            slice
        };

        {
            let mut rt = self.inner.lock().expect("security_rt poisoned");
            rt.file_cursors.insert(
                key,
                FileCursor {
                    dev_ino,
                    offset: next_offset,
                },
            );
        }

        String::from_utf8_lossy(effective)
            .lines()
            .map(|s| s.to_string())
            .collect()
    }

    pub fn ingest_ssh_lines(
        &self,
        lines: &[String],
        now: i64,
        window_secs: i64,
        threshold: u32,
    ) -> Vec<DetectionFinding> {
        let window = window_secs.clamp(60, 86400);
        let cutoff = now - window;
        let min_hits = threshold.max(1) as usize;
        let mut rt = self.inner.lock().expect("security_rt poisoned");

        // Evict stale entries outside sliding window
        rt.ssh_hits.retain(|_, list| {
            list.retain(|(ts, _)| *ts >= cutoff);
            !list.is_empty()
        });

        for line in lines {
            if let Some(ip) = extract_ssh_failure_ip(line) {
                let list = rt.ssh_hits.entry(ip).or_default();
                list.push((now, line.clone()));
                if list.len() > 256 {
                    let drop_n = list.len() - 256;
                    list.drain(0..drop_n);
                }
            }
        }

        rt.ssh_hits
            .iter()
            .filter(|(_, list)| list.len() >= min_hits)
            .map(|(ip, list)| {
                let sample = list.last().map(|(_, s)| s.as_str()).unwrap_or("");
                DetectionFinding {
                    category: "ssh".to_string(),
                    ip: ip.clone(),
                    hits: list.len() as u32,
                    reason: format!(
                        "SSH 爆破告警：{} 秒内检测到 {} 次认证失败尝试",
                        window,
                        list.len()
                    ),
                    sample: sample.chars().take(240).collect(),
                }
            })
            .collect()
    }

    pub fn ingest_port_scan_lines(
        &self,
        lines: &[String],
        now: i64,
        window_secs: i64,
        threshold: u32,
    ) -> Vec<DetectionFinding> {
        let window = window_secs.clamp(60, 86400);
        let cutoff = now - window;
        let min_ports = threshold.max(2) as usize;
        let mut rt = self.inner.lock().expect("security_rt poisoned");

        rt.port_scan_hits.retain(|_, list| {
            list.retain(|(ts, _, _)| *ts >= cutoff);
            !list.is_empty()
        });

        for line in lines {
            if let Some((ip, port)) = extract_port_scan_tuple(line) {
                let list = rt.port_scan_hits.entry(ip).or_default();
                list.push((now, port, line.clone()));
                if list.len() > 512 {
                    let drop_n = list.len() - 512;
                    list.drain(0..drop_n);
                }
            }
        }

        let mut findings = Vec::new();
        for (ip, list) in &rt.port_scan_hits {
            let distinct_ports: HashSet<u16> = list.iter().map(|(_, p, _)| *p).collect();
            if distinct_ports.len() >= min_ports {
                let sample = list.last().map(|(_, _, s)| s.as_str()).unwrap_or("");
                findings.push(DetectionFinding {
                    category: "port_scan".to_string(),
                    ip: ip.clone(),
                    hits: distinct_ports.len() as u32,
                    reason: format!(
                        "端口扫描告警：{} 秒内探测 {} 个不同端口",
                        window,
                        distinct_ports.len()
                    ),
                    sample: sample.chars().take(240).collect(),
                });
            }
        }
        findings
    }

    pub fn ingest_web_lines(
        &self,
        lines: &[String],
        now: i64,
        window_secs: i64,
        threshold: u32,
    ) -> Vec<DetectionFinding> {
        let window = window_secs.clamp(60, 86400);
        let cutoff = now - window;
        let mut rt = self.inner.lock().expect("security_rt poisoned");

        rt.web_hits.retain(|_, list| {
            list.retain(|e| e.ts >= cutoff);
            !list.is_empty()
        });

        for line in lines {
            if let Some((ip, kind)) = classify_web_log_line(line) {
                let list = rt.web_hits.entry(ip).or_default();
                list.push(WebHitEntry {
                    ts: now,
                    kind,
                    sample: line.clone(),
                });
                if list.len() > 512 {
                    let drop_n = list.len() - 512;
                    list.drain(0..drop_n);
                }
            }
        }

        let mut findings = Vec::new();
        for (ip, list) in &rt.web_hits {
            if let Some((score, reason)) = evaluate_web_entries(list, threshold) {
                let sample = list.last().map(|e| e.sample.as_str()).unwrap_or("");
                findings.push(DetectionFinding {
                    category: "web".to_string(),
                    ip: ip.clone(),
                    hits: score,
                    reason,
                    sample: sample.chars().take(240).collect(),
                });
            }
        }
        findings
    }
}

#[cfg(unix)]
fn file_dev_ino(meta: &fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.dev(), meta.ino()))
}

#[cfg(not(unix))]
fn file_dev_ino(_meta: &fs::Metadata) -> Option<(u64, u64)> {
    None
}

pub fn load_security_config(state: &AppState) -> SecurityConfig {
    state
        .db
        .get_setting("security_engine_config")
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn prime_existing_logs(state: &AppState) {
    let cfg = load_security_config(state);
    for p in [
        "/var/log/auth.log",
        "/var/log/messages",
        "/var/log/secure",
        "/var/log/kern.log",
        "/var/log/syslog",
    ] {
        state.security_rt.prime_path(Path::new(p));
    }
    state.security_rt.prime_path(Path::new(&cfg.nginx_log_path));
    let site_ng_dir = state.config_snapshot().logs_dir().join("nginx");
    if let Ok(rd) = fs::read_dir(&site_ng_dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.ends_with(".access.log"))
            {
                state.security_rt.prime_path(&p);
            }
        }
    }
    #[cfg(target_os = "linux")]
    state.security_rt.prime_journal_now(Utc::now().timestamp());
}

pub fn spawn_security_engine(state: AppState) {
    tokio::spawn(async move {
        // Restore persisted firewall rules & active IP bans into kernel netfilter/nftables right after boot,
        // and advance incremental log cursors to current EOF so stale historical logs don't trigger false bans.
        {
            let st_boot = state.clone();
            let _ = tokio::task::spawn_blocking(move || {
                bootstrap_firewall_state(&st_boot);
                prime_existing_logs(&st_boot);
            })
            .await;
        }
        // Lightweight background loop: checks incremental logs & expired bans every 20s (~0% CPU, <1MB RAM)
        loop {
            tokio::time::sleep(Duration::from_secs(20)).await;
            let st = state.clone();
            let _ = tokio::task::spawn_blocking(move || run_security_cycle(&st)).await;
        }
    });
}

/// Re-apply persisted firewall rules, policy and unexpired IP bans after panel or OS reboot.
pub fn bootstrap_firewall_state(state: &AppState) {
    let now = Utc::now().timestamp();
    let _ = state.db.purge_expired_bans(now);
    let has_rules = state
        .db
        .list_firewall_rules()
        .map(|rs| rs.iter().any(|r| r.enabled))
        .unwrap_or(false);
    let has_bans = state
        .db
        .list_security_bans()
        .map(|bs| !bs.is_empty())
        .unwrap_or(false);
    let strict_policy = firewall::load_default_policy(&state.db) == "drop";
    if has_rules || has_bans || strict_policy {
        let _ = resync_firewall(state);
    }
}

pub fn run_security_cycle(state: &AppState) -> usize {
    run_security_cycle_at(state, Utc::now().timestamp())
}

/// 推送上一批新封禁 IP 的汇总告警（开关见「告警通知 → 安全中心封禁 IP」）。
fn flush_ban_alerts(state: &AppState, now: i64) {
    let Some((lines, omitted)) = state.security_rt.take_ban_alerts(now) else {
        return;
    };
    let total = lines.len() + omitted;
    let mut body = lines.join("\n");
    if omitted > 0 {
        body.push_str(&format!("\n……另有 {} 个未列出", omitted));
    }
    let title = format!("安全中心自动封禁了 {} 个 IP", total);
    if let Err(e) = notify::notify_event(state, notify::NotifyEvent::Ban, &title, &body) {
        tracing::warn!("封禁告警推送失败: {}", e);
    }
}

pub fn run_security_cycle_at(state: &AppState, now: i64) -> usize {
    flush_ban_alerts(state, now);
    let mut need_fw_sync = false;

    // 1. Unban expired IPs and clear their sliding-window counters so they are never immediately re-banned
    if let Ok(expired) = state.db.purge_expired_bans(now)
        && !expired.is_empty()
    {
        for ip in &expired {
            state.security_rt.clear_ip(ip);
            let _ =
                state
                    .db
                    .insert_security_event("system", ip, "封禁期满自动解封", "unbanned", "");
        }
        need_fw_sync = true;
    }

    let cfg = load_security_config(state);
    if !cfg.enabled {
        if need_fw_sync {
            resync_firewall(state);
        }
        return 0;
    }

    let window_secs = cfg.ssh_window_secs.clamp(60, 86400);
    let mut findings = Vec::new();

    // 2. SSH Brute-Force Detection (incremental read + sliding window)
    if cfg.ssh_guard_enabled {
        let ssh_lines = read_ssh_log_incremental(&state.security_rt, now);
        findings.extend(state.security_rt.ingest_ssh_lines(
            &ssh_lines,
            now,
            window_secs,
            cfg.ssh_max_failures,
        ));
    }

    // 3. Port Scan Detection & kernel dynamic rate-limit ban events (incremental kernel firewall logs)
    if cfg.port_scan_enabled || cfg.port_rate_guard_enabled {
        let kern_lines = read_kernel_log_incremental(&state.security_rt, now);
        if cfg.port_rate_guard_enabled {
            for line in &kern_lines {
                if let Some((ip, port)) = extract_rate_ban_tuple(line) {
                    let reason = format!("端口 {} 触发动态限频防爆破，内核已临时静音丢弃", port);
                    let _ = state.db.insert_security_event(
                        "rate_limit",
                        &ip,
                        &reason,
                        "rate_banned",
                        &line.chars().take(240).collect::<String>(),
                    );
                    state
                        .security_rt
                        .queue_ban_alert(format!("{} [rate_limit] {}", ip, reason));
                }
            }
        }
        if cfg.port_scan_enabled {
            let scan_lines: Vec<String> = kern_lines
                .into_iter()
                .filter(|l| !l.contains("ZMPANEL_RATEBAN:"))
                .collect();
            findings.extend(state.security_rt.ingest_port_scan_lines(
                &scan_lines,
                now,
                window_secs,
                cfg.port_scan_threshold,
            ));
        }
    }

    // 4. Web Scanner / Abnormal HTTP Detection (incremental global + per-site managed access logs)
    if cfg.web_guard_enabled {
        let mut web_lines = state
            .security_rt
            .read_incremental_lines(Path::new(&cfg.nginx_log_path), 512 * 1024);
        let site_ng_dir = state.config_snapshot().logs_dir().join("nginx");
        if let Ok(rd) = fs::read_dir(&site_ng_dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.ends_with(".access.log"))
                {
                    web_lines.extend(state.security_rt.read_incremental_lines(&p, 512 * 1024));
                }
            }
        }
        findings.extend(state.security_rt.ingest_web_lines(
            &web_lines,
            now,
            window_secs,
            cfg.web_scan_threshold,
        ));
    }

    let banned_count = apply_findings(state, &cfg, findings);
    if banned_count > 0 || need_fw_sync {
        resync_firewall(state);
    }
    banned_count
}

pub fn apply_findings(
    state: &AppState,
    cfg: &SecurityConfig,
    findings: Vec<DetectionFinding>,
) -> usize {
    let now = Utc::now().timestamp();
    let existing_ips: HashSet<String> = state
        .db
        .list_security_bans()
        .unwrap_or_default()
        .into_iter()
        .map(|b| b.ip)
        .collect();

    let mut newly_banned = 0;
    for f in findings {
        if is_local_or_private_safe(&f.ip) {
            continue;
        }
        if state.db.is_ip_whitelisted(&f.ip).unwrap_or(false) {
            state.security_rt.clear_ip(&f.ip);
            continue;
        }
        if existing_ips.contains(&f.ip) {
            state.security_rt.clear_ip(&f.ip);
            continue;
        }
        let expires_at = if cfg.ban_duration_secs > 0 {
            now + cfg.ban_duration_secs
        } else {
            0
        };
        let ban = SecurityBanItem {
            ip: f.ip.clone(),
            reason: f.reason.clone(),
            category: f.category.clone(),
            hits: f.hits,
            banned_at: now,
            expires_at,
        };
        if state.db.upsert_security_ban(&ban).is_ok() {
            state.security_rt.clear_ip(&f.ip);
            let _ = state.db.insert_security_event(
                &f.category,
                &f.ip,
                &f.reason,
                "auto_banned",
                &f.sample,
            );
            state
                .security_rt
                .queue_ban_alert(format!("{} [{}] {}", f.ip, f.category, f.reason));
            newly_banned += 1;
        }
    }
    newly_banned
}

pub fn resync_firewall(state: &AppState) -> String {
    let rules = state.db.list_firewall_rules().unwrap_or_default();
    let bans: Vec<String> = state
        .db
        .list_security_bans()
        .unwrap_or_default()
        .into_iter()
        .map(|b| b.ip)
        .collect();
    let whitelist: Vec<String> = state
        .db
        .list_security_whitelist()
        .unwrap_or_default()
        .into_iter()
        .map(|w| w.ip)
        .collect();
    let policy = firewall::load_default_policy(&state.db);
    let sec_cfg = load_security_config(state);
    let log_port_scan = sec_cfg.enabled && sec_cfg.port_scan_enabled;
    let rate_rules = if sec_cfg.enabled && sec_cfg.port_rate_guard_enabled {
        sec_cfg.port_rate_rules.as_slice()
    } else {
        &[]
    };
    let protected = firewall::protected_ports(state.config_snapshot().port);
    firewall::sync_system_firewall_v2(
        &rules,
        &bans,
        &policy,
        &protected,
        log_port_scan,
        rate_rules,
        &whitelist,
    )
}

fn extract_ssh_failure_ip(line: &str) -> Option<String> {
    let is_fail = line.contains("Failed password")
        || line.contains("Invalid user")
        || line.contains("Failed publickey")
        || line.contains("Connection closed by authenticating user")
        || line.contains("maximum authentication attempts exceeded");
    if !is_fail {
        return None;
    }
    extract_ip_after_keyword(line, "from ")
        .or_else(|| extract_ip_after_keyword(line, "user "))
        .or_else(|| extract_first_ip(line))
}

/// Pure Rust SSH brute-force detector (zero regex crate overhead).
pub fn analyze_ssh_lines(lines: &[String], threshold: u32) -> Vec<DetectionFinding> {
    let mut counts: HashMap<String, (u32, String)> = HashMap::new();
    for line in lines {
        if let Some(ip) = extract_ssh_failure_ip(line) {
            let entry = counts.entry(ip).or_insert((0, line.clone()));
            entry.0 += 1;
            entry.1 = line.clone();
        }
    }

    let min_hits = threshold.max(1);
    counts
        .into_iter()
        .filter(|(_, (cnt, _))| *cnt >= min_hits)
        .map(|(ip, (hits, sample))| DetectionFinding {
            category: "ssh".to_string(),
            ip,
            hits,
            reason: format!("SSH 爆破告警：检测到 {} 次认证失败尝试", hits),
            sample: sample.chars().take(240).collect(),
        })
        .collect()
}

fn extract_rate_ban_tuple(line: &str) -> Option<(String, u16)> {
    if !line.contains("ZMPANEL_RATEBAN:") {
        return None;
    }
    extract_port_scan_tuple(line)
}

fn extract_port_scan_tuple(line: &str) -> Option<(String, u16)> {
    if !line.contains("SRC=") || !line.contains("DPT=") {
        return None;
    }
    let src = extract_kv_token(line, "SRC=")?;
    let dpt_str = extract_kv_token(line, "DPT=")?;
    let ip = src.parse::<IpAddr>().ok()?;
    let port = dpt_str.parse::<u16>().ok()?;
    Some((ip.to_string(), port))
}

/// Pure Rust port-scan detector parsing kernel netfilter `SRC=<ip> ... DPT=<port>` drop logs.
pub fn analyze_port_scan_lines(lines: &[String], threshold: u32) -> Vec<DetectionFinding> {
    let mut ports_by_ip: HashMap<String, (HashSet<u16>, String)> = HashMap::new();
    for line in lines {
        if let Some((ip, port)) = extract_port_scan_tuple(line) {
            let entry = ports_by_ip
                .entry(ip)
                .or_insert_with(|| (HashSet::new(), line.clone()));
            entry.0.insert(port);
            entry.1 = line.clone();
        }
    }

    let min_ports = threshold.max(2) as usize;
    ports_by_ip
        .into_iter()
        .filter(|(_, (ports, _))| ports.len() >= min_ports)
        .map(|(ip, (ports, sample))| DetectionFinding {
            category: "port_scan".to_string(),
            ip,
            hits: ports.len() as u32,
            reason: format!("端口扫描告警：短时间探测 {} 个不同端口", ports.len()),
            sample: sample.chars().take(240).collect(),
        })
        .collect()
}

fn extract_nginx_request_path(line: &str) -> Option<String> {
    let q1 = line.find('"')?;
    let rest = &line[q1 + 1..];
    let q2 = rest.find('"')?;
    let req_line = &rest[..q2];
    let mut parts = req_line.split_whitespace();
    let _method = parts.next()?;
    let raw_target = parts.next()?;
    let path_only = raw_target.split('?').next().unwrap_or(raw_target);
    Some(path_only.to_ascii_lowercase())
}

fn is_benign_404_path(lower_path: &str) -> bool {
    const EXACT_BENIGN: &[&str] = &[
        "/favicon.ico",
        "/robots.txt",
        "/sitemap.xml",
        "/manifest.json",
        "/site.webmanifest",
        "/browserconfig.xml",
        "/ads.txt",
        "/humans.txt",
    ];
    if EXACT_BENIGN.contains(&lower_path) {
        return true;
    }
    if lower_path.starts_with("/apple-touch-icon") || lower_path.starts_with("/.well-known/") {
        return true;
    }
    [".ico", ".map", ".woff", ".woff2", ".ttf", ".eot"]
        .iter()
        .any(|ext| lower_path.ends_with(ext))
}

fn classify_web_log_line(line: &str) -> Option<(String, WebHitKind)> {
    const BAD_PATTERNS: &[&str] = &[
        "/.env",
        "/.git",
        "/.svn",
        "/.hg",
        "/wp-login.php",
        "/wp-admin",
        "/xmlrpc.php",
        "/phpmyadmin",
        "/eval-stdin.php",
        "/boaform/admin",
        "/cgi-bin/",
        "/vendor/phpunit",
        "/actuator/env",
        "../",
    ];
    let first_tok = line.split_whitespace().next()?;
    if first_tok.parse::<IpAddr>().is_err() {
        return None;
    }

    let lower = line.to_ascii_lowercase();
    let req_path = extract_nginx_request_path(line).unwrap_or_default();
    let is_bad_path = BAD_PATTERNS
        .iter()
        .any(|p| req_path.contains(p) || lower.contains(p));
    if is_bad_path {
        return Some((first_tok.to_string(), WebHitKind::Severe(3)));
    }
    if line.contains("\" 444 ") || line.contains("\" 429 ") {
        return Some((first_tok.to_string(), WebHitKind::Severe(2)));
    }
    if line.contains("\" 403 ") {
        if !req_path.is_empty() && is_benign_404_path(&req_path) {
            return None;
        }
        return Some((first_tok.to_string(), WebHitKind::Severe(1)));
    }
    if line.contains("\" 404 ") {
        // Ignore routine browser probes & missing static assets so legitimate visitors are never banned.
        if req_path.is_empty() || is_benign_404_path(&req_path) {
            return None;
        }
        return Some((first_tok.to_string(), WebHitKind::Unique404(req_path)));
    }
    None
}

fn evaluate_web_entries(entries: &[WebHitEntry], threshold: u32) -> Option<(u32, String)> {
    let min_score = threshold.max(3);
    let mut severe_score: u32 = 0;
    let mut unique_404: HashSet<&str> = HashSet::new();
    for e in entries {
        match &e.kind {
            WebHitKind::Severe(w) => severe_score = severe_score.saturating_add(*w),
            WebHitKind::Unique404(p) => {
                unique_404.insert(p.as_str());
            }
        }
    }

    if severe_score >= min_score {
        return Some((
            severe_score,
            format!("异常 Web 扫描/高频探测（恶意特征分 {}）", severe_score),
        ));
    }
    if severe_score > 0 && severe_score.saturating_add(unique_404.len() as u32) >= min_score {
        let total = severe_score.saturating_add(unique_404.len() as u32);
        return Some((
            total,
            format!(
                "异常 Web 扫描/目录枚举（恶意分 {} + {} 个不同 404 路径）",
                severe_score,
                unique_404.len()
            ),
        ));
    }
    // Pure 404 directory brute-forcing requires many DISTINCT missing URLs (repeated hits on one missing file never trigger)
    let dir_enum_threshold = (min_score as usize * 2).max(24);
    if unique_404.len() >= dir_enum_threshold {
        return Some((
            unique_404.len() as u32,
            format!(
                "异常 Web 目录枚举扫描（短时间探测 {} 个不同不存在路径）",
                unique_404.len()
            ),
        ));
    }
    None
}

/// Pure Rust Nginx abnormal Web scanner / CC detector (misban-hardened against benign 404s like favicon.ico).
pub fn analyze_web_lines(lines: &[String], threshold: u32) -> Vec<DetectionFinding> {
    let mut by_ip: HashMap<String, Vec<WebHitEntry>> = HashMap::new();
    for line in lines {
        if let Some((ip, kind)) = classify_web_log_line(line) {
            by_ip.entry(ip).or_default().push(WebHitEntry {
                ts: 0,
                kind,
                sample: line.clone(),
            });
        }
    }

    let mut findings = Vec::new();
    for (ip, entries) in by_ip {
        if let Some((hits, reason)) = evaluate_web_entries(&entries, threshold) {
            let sample = entries.last().map(|e| e.sample.as_str()).unwrap_or("");
            findings.push(DetectionFinding {
                category: "web".to_string(),
                ip,
                hits,
                reason,
                sample: sample.chars().take(240).collect(),
            });
        }
    }
    findings
}

fn read_ssh_log_incremental(rt: &SecurityRuntime, now: i64) -> Vec<String> {
    let _ = now;
    for candidate in ["/var/log/auth.log", "/var/log/messages", "/var/log/secure"] {
        let p = Path::new(candidate);
        if p.is_file() {
            return rt.read_for(LogReader::Ssh, p, 512 * 1024);
        }
    }
    // Fallback for Debian 12+ where rsyslog is omitted and sshd logs to systemd-journald
    #[cfg(target_os = "linux")]
    {
        let since_ts = {
            let mut inner = rt.inner.lock().expect("security_rt poisoned");
            let prev = inner.journal_ssh_since.unwrap_or(now - 30);
            inner.journal_ssh_since = Some(now);
            prev
        };
        if let Ok(out) = Command::new("journalctl")
            .args([
                "-u",
                "ssh",
                "-u",
                "sshd",
                "--since",
                &format!("@{}", since_ts),
                "--until",
                &format!("@{}.999999", now - 1),
                "-n",
                "600",
                "--no-pager",
            ])
            .output()
            && out.status.success()
        {
            return String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(|s| s.to_string())
                .collect();
        }
    }
    vec![]
}

// Keep only the last timestamped record of the kernel ring. A first snapshot
// establishes the baseline; if the previous tail rotated out, the ring is new.
#[cfg(any(target_os = "linux", test))]
fn new_kernel_lines(tail: &mut Option<String>, snapshot: &str) -> Vec<String> {
    let Some(last) = snapshot.lines().next_back() else {
        return vec![];
    };
    let Some(previous) = tail.replace(last.to_owned()) else {
        return vec![];
    };
    let mut new = snapshot
        .lines()
        .rev()
        .take_while(|line| *line != previous)
        .filter(|line| line.contains("SRC=") && line.contains("DPT="))
        .map(str::to_owned)
        .collect::<Vec<_>>();
    new.reverse();
    new
}

fn read_kernel_log_incremental(rt: &SecurityRuntime, now: i64) -> Vec<String> {
    let _ = now;
    for candidate in ["/var/log/kern.log", "/var/log/syslog", "/var/log/messages"] {
        let p = Path::new(candidate);
        if p.is_file() {
            return rt.read_for(LogReader::Kernel, p, 512 * 1024);
        }
    }
    // Fallback for Debian 12+ (systemd-journald without rsyslog) or Alpine (kernel ring buffer `dmesg`)
    #[cfg(target_os = "linux")]
    {
        let since_ts = {
            let mut inner = rt.inner.lock().expect("security_rt poisoned");
            let prev = inner.journal_kern_since.unwrap_or(now - 30);
            inner.journal_kern_since = Some(now);
            prev
        };
        if let Ok(out) = Command::new("journalctl")
            .args([
                "-k",
                "--since",
                &format!("@{}", since_ts),
                "--until",
                &format!("@{}.999999", now - 1),
                "-n",
                "600",
                "--no-pager",
            ])
            .output()
            && out.status.success()
        {
            return String::from_utf8_lossy(&out.stdout)
                .lines()
                .map(|s| s.to_string())
                .collect();
        }
        if let Ok(out) = Command::new("dmesg").output()
            && out.status.success()
        {
            let mut inner = rt.inner.lock().expect("security_rt poisoned");
            return new_kernel_lines(&mut inner.dmesg_tail, &String::from_utf8_lossy(&out.stdout));
        }
    }
    vec![]
}

fn extract_ip_after_keyword(line: &str, kw: &str) -> Option<String> {
    let idx = line.find(kw)?;
    let rest = &line[idx + kw.len()..];
    for tok in rest.split_whitespace().take(3) {
        let clean = tok.trim_matches(|c: char| !c.is_ascii_hexdigit() && c != '.' && c != ':');
        if let Ok(ip) = clean.parse::<IpAddr>() {
            return Some(ip.to_string());
        }
    }
    None
}

fn extract_first_ip(line: &str) -> Option<String> {
    for tok in line.split_whitespace() {
        let clean = tok.trim_matches(|c: char| !c.is_ascii_hexdigit() && c != '.' && c != ':');
        if let Ok(ip) = clean.parse::<IpAddr>() {
            return Some(ip.to_string());
        }
    }
    None
}

fn extract_kv_token<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let idx = line.find(key)?;
    let rest = &line[idx + key.len()..];
    rest.split_whitespace().next()
}

fn is_local_or_private_safe(ip_str: &str) -> bool {
    let Ok(ip) = ip_str.parse::<IpAddr>() else {
        return true;
    };
    ip.is_loopback()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;
    use zmpanel_core::{PanelConfig, RunMode};

    #[test]
    fn ban_alerts_are_digested_and_throttled() {
        let rt = SecurityRuntime::default();
        assert!(rt.take_ban_alerts(1_000).is_none());
        for i in 0..(BAN_ALERT_MAX_LINES + 3) {
            rt.queue_ban_alert(format!("203.0.113.{}", i));
        }
        let (lines, omitted) = rt.take_ban_alerts(1_000).unwrap();
        assert_eq!(lines.len(), BAN_ALERT_MAX_LINES);
        assert_eq!(omitted, 3);

        rt.queue_ban_alert("198.51.100.1".to_string());
        assert!(
            rt.take_ban_alerts(1_000 + BAN_ALERT_INTERVAL_SECS - 1)
                .is_none()
        );
        let (lines, omitted) = rt.take_ban_alerts(1_000 + BAN_ALERT_INTERVAL_SECS).unwrap();
        assert_eq!(lines, vec!["198.51.100.1".to_string()]);
        assert_eq!(omitted, 0);
    }

    fn make_sec_state() -> (AppState, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Database::open(&dir.path().join("zmpanel.db")).expect("db");
        let cfg = PanelConfig {
            mode: RunMode::Standalone,
            bind_host: "127.0.0.1".into(),
            port: 18080,
            data_dir: dir.path().to_path_buf(),
            security_entry: "/test".into(),
            master_url: None,
            node_token: None,
            session_ttl_hours: 24,
            max_login_attempts: 5,
            lock_minutes: 10,
        };
        (AppState::new(cfg, db), dir)
    }

    #[test]
    fn web_guard_ignores_benign_404_and_catches_real_scanners() {
        // 1. Normal visitor hitting missing favicon.ico 50 times + one broken image 30 times => ZERO bans!
        let mut benign = Vec::new();
        for _ in 0..50 {
            benign.push("198.51.100.10 - - [15/Dec/2026:10:00:00 +0800] \"GET /favicon.ico HTTP/1.1\" 404 120 \"-\" \"Mozilla/5.0\"".to_string());
        }
        for _ in 0..30 {
            benign.push("198.51.100.10 - - [15/Dec/2026:10:00:01 +0800] \"GET /img/broken-avatar.png HTTP/1.1\" 404 120 \"-\" \"Mozilla/5.0\"".to_string());
        }
        assert!(
            analyze_web_lines(&benign, 12).is_empty(),
            "benign 404s must never trigger false ban"
        );

        // 2. Real scanner probing /.env 4 times (4 * 3 = 12) => banned
        let env_probe: Vec<String> = (0..4)
            .map(|_| "203.0.113.55 - - [15/Dec/2026:10:01:00 +0800] \"GET /.env HTTP/1.1\" 404 120 \"-\" \"curl\"".to_string())
            .collect();
        let res = analyze_web_lines(&env_probe, 12);
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].ip, "203.0.113.55");

        // 3. Directory brute-forcer probing 25 DISTINCT non-existent paths => banned
        let dir_enum: Vec<String> = (0..25)
            .map(|i| format!("203.0.113.66 - - [15/Dec/2026:10:02:00 +0800] \"GET /secret-backup-{}.zip HTTP/1.1\" 404 120 \"-\" \"ffuf\"", i))
            .collect();
        let res2 = analyze_web_lines(&dir_enum, 12);
        assert_eq!(res2.len(), 1);
        assert_eq!(res2[0].ip, "203.0.113.66");
    }

    #[test]
    fn sliding_window_expires_old_ssh_failures_and_expired_bans_are_never_rebanned() {
        let rt = SecurityRuntime::new();
        let fail_line = vec!["Dec 15 10:00:00 vps sshd[1]: Failed password for root from 203.0.113.88 port 50000 ssh2".to_string()];

        // 3 failures at t=1000, then 3 failures at t=2000 (1000s apart > 600s window) => never triggers threshold 5!
        for _ in 0..3 {
            assert!(rt.ingest_ssh_lines(&fail_line, 1000, 600, 5).is_empty());
        }
        for _ in 0..3 {
            assert!(rt.ingest_ssh_lines(&fail_line, 2000, 600, 5).is_empty());
        }
        // 2 more failures within the same 600s window (t=2050) => 5 hits => triggers!
        assert!(rt.ingest_ssh_lines(&fail_line, 2050, 600, 5).is_empty());
        assert_eq!(rt.ingest_ssh_lines(&fail_line, 2060, 600, 5).len(), 1);

        // Incremental file cursor + expiry test: once banned and expired, stale log lines must NOT re-ban!
        let (state, dir) = make_sec_state();
        let log_path = dir
            .path()
            .join("logs")
            .join("nginx")
            .join("site1.access.log");
        fs::create_dir_all(log_path.parent().unwrap()).unwrap();
        let mut payload = String::new();
        for _ in 0..5 {
            payload.push_str("203.0.113.77 - - [15/Dec/2026:10:00:00 +0800] \"GET /.env HTTP/1.1\" 444 0 \"-\" \"bot\"\n");
        }
        fs::write(&log_path, &payload).unwrap();

        let t0 = Utc::now().timestamp();
        assert_eq!(run_security_cycle_at(&state, t0), 1);
        assert_eq!(state.db.list_security_bans().unwrap().len(), 1);

        // Fast-forward past 1-hour ban expiry without adding new attack lines
        let t_after_expiry = t0 + 4000;
        assert_eq!(run_security_cycle_at(&state, t_after_expiry), 0);
        assert!(
            state.db.list_security_bans().unwrap().is_empty(),
            "expired IP must stay unbanned and not be re-banned by old log lines"
        );
    }

    #[test]
    fn shared_log_has_independent_consumers() {
        let rt = SecurityRuntime::new();
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("messages");
        fs::write(&p, "old\n").unwrap();
        rt.prime_path(&p);
        fs::write(&p, "old\nssh\nkernel\npartial").unwrap();
        for reader in [LogReader::Ssh, LogReader::Kernel, LogReader::Web] {
            assert_eq!(rt.read_for(reader, &p, 1024), ["ssh", "kernel"]);
            assert!(rt.read_for(reader, &p, 1024).is_empty());
        }
        fs::write(&p, "old\nssh\nkernel\npartial line\n").unwrap();
        assert_eq!(rt.read_for(LogReader::Kernel, &p, 1024), ["partial line"]);
    }

    #[test]
    fn kernel_ring_does_not_replay_large_snapshots() {
        let mut tail = None;
        let mut ring = (0..2100)
            .map(|i| format!("[{i}] SRC=192.0.2.1 DPT=22\n"))
            .collect::<String>();
        assert!(new_kernel_lines(&mut tail, &ring).is_empty());
        ring.push_str("[2101] SRC=192.0.2.1 DPT=23\n");
        assert_eq!(new_kernel_lines(&mut tail, &ring).len(), 1);
        assert!(new_kernel_lines(&mut tail, &ring).is_empty());
        assert_eq!(
            new_kernel_lines(&mut tail, "[5000] SRC=192.0.2.1 DPT=24\n").len(),
            1
        );
    }

    #[test]
    fn parses_kernel_rate_ban_log_line() {
        let line = "[123.4] ZMPANEL_RATEBAN: IN=eth0 OUT= SRC=203.0.113.42 DST=198.51.100.1 PROTO=TCP SPT=51234 DPT=33389 SYN";
        assert_eq!(
            extract_rate_ban_tuple(line),
            Some(("203.0.113.42".to_string(), 33389))
        );
        let drop_line = "[123.4] ZMPANEL_DROP: IN=eth0 OUT= SRC=203.0.113.42 DST=198.51.100.1 PROTO=TCP SPT=51234 DPT=33389 SYN";
        assert_eq!(extract_rate_ban_tuple(drop_line), None);
    }
}
