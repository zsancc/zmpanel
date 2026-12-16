use chrono::Utc;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use sysinfo::{Disks, Networks, Pid, ProcessesToUpdate, System};
use zmpanel_core::{AppError, DiskInfo, MetricPoint, PortListenItem, ProcessItem, SystemSnapshot};

use crate::runtime_env;
use crate::state::AppState;

pub fn spawn_monitor_task(state: AppState) {
    tokio::spawn(async move {
        // Probe host virtualization / container nesting capability once at startup (zero loop overhead).
        let runtime_env = runtime_env::detect_runtime_env(false);
        // Use System::new() instead of new_all() to avoid caching the full OS process table
        // permanently in RAM (critical for 256MB NAT VPS footprint).
        let mut sys = System::new();
        let mut disks = Disks::new_with_refreshed_list();
        let mut networks = Networks::new_with_refreshed_list();
        let self_pid = Pid::from_u32(std::process::id());

        let mut last_persist_ts: i64 = 0;
        let mut previous = counters(&networks);
        let mut next_check = 0;
        let mut disk_check = 0;
        let mut cfg = crate::notify::load_notify_config(&state);
        let mut last_tick = std::time::Instant::now();

        // Prime CPU readings
        sys.refresh_cpu_usage();
        tokio::time::sleep(Duration::from_millis(250)).await;

        loop {
            sys.refresh_cpu_usage();
            sys.refresh_memory();
            sys.refresh_processes(ProcessesToUpdate::Some(&[self_pid]), true);
            disks.refresh(true);
            networks.refresh(true);

            let elapsed = last_tick.elapsed().as_secs_f64().max(0.2);
            last_tick = std::time::Instant::now();

            let current = counters(&networks);
            let (rx_delta, tx_delta) = traffic_delta(&previous, &current);
            previous = current;

            let rx_rate = ((rx_delta as f64) / elapsed) as u64;
            let tx_rate = ((tx_delta as f64) / elapsed) as u64;

            let now = Utc::now();
            let now_ts = now.timestamp();
            if now_ts >= next_check {
                cfg = crate::notify::load_notify_config(&state);
            }
            let month_key = billing_key(now.date_naive(), cfg.traffic_reset_day);

            let (rx_month, tx_month) = if rx_delta > 0 || tx_delta > 0 {
                state
                    .db
                    .add_monthly_traffic(&month_key, rx_delta, tx_delta)
                    .unwrap_or((0, 0))
            } else {
                state.db.get_monthly_traffic(&month_key).unwrap_or((0, 0))
            };

            if now_ts >= next_check {
                next_check = now_ts + 60;
                let total = rx_month.saturating_add(tx_month);
                if cfg.enabled
                    && cfg.notify_on_traffic
                    && cfg.traffic_limit_gib > 0
                    && total >> 30 >= cfg.traffic_limit_gib
                    && state
                        .db
                        .get_setting("traffic_notified")
                        .ok()
                        .flatten()
                        .as_ref()
                        != Some(&month_key)
                {
                    let st = state.clone();
                    tokio::task::spawn_blocking(move || {
                        let msg = format!("本期收发合计 {:.2} GiB", total as f64 / 1073741824.);
                        if let Ok(Some(_)) = crate::notify::notify_event(
                            &st,
                            crate::notify::NotifyEvent::Traffic,
                            "流量达到阈值",
                            &msg,
                        ) {
                            let _ = st.db.set_setting("traffic_notified", &month_key);
                        }
                    });
                }
            }
            let load = System::load_average();
            let cpu_usage = sys.global_cpu_usage();
            let mem_total = sys.total_memory();
            let mem_used = sys.used_memory();
            let mem_available = sys.available_memory();
            let swap_total = sys.total_swap();
            let swap_used = sys.used_swap();

            let panel_rss_bytes = sys.process(self_pid).map(|p| p.memory()).unwrap_or(0);

            let disk_list: Vec<DiskInfo> = disks
                .list()
                .iter()
                .filter(|d| d.total_space() > 0)
                .map(|d| {
                    let total = d.total_space();
                    let avail = d.available_space();
                    DiskInfo {
                        name: d.name().to_string_lossy().to_string(),
                        mount_point: d.mount_point().to_string_lossy().to_string(),
                        fs_type: d.file_system().to_string_lossy().to_string(),
                        total_bytes: total,
                        available_bytes: avail,
                        used_bytes: total.saturating_sub(avail),
                    }
                })
                .collect();

            if cfg.enabled && cfg.notify_on_disk && disk_check <= now_ts {
                disk_check = now_ts + 300;
                let full: Vec<_> = disk_list
                    .iter()
                    .filter(|d| d.available_bytes <= d.total_bytes / 10)
                    .map(|d| d.mount_point.clone())
                    .collect();
                if !full.is_empty() {
                    let st = state.clone();
                    tokio::task::spawn_blocking(move || {
                        crate::notify::notify_throttled(
                            &st,
                            crate::notify::NotifyEvent::Disk,
                            "disk_warning",
                            86400,
                            "磁盘空间不足",
                            &format!("使用率达到 90% 的挂载点：{}", full.join("、")),
                        )
                    });
                }
            }
            let cpu_brand = sys
                .cpus()
                .first()
                .map(|c| c.brand().trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "Unknown CPU".to_string());

            let snapshot = SystemSnapshot {
                timestamp: now_ts,
                hostname: System::host_name().unwrap_or_else(|| "localhost".to_string()),
                os_name: System::name().unwrap_or_else(|| std::env::consts::OS.to_string()),
                os_version: System::os_version().unwrap_or_else(|| "-".to_string()),
                kernel_version: System::kernel_version().unwrap_or_else(|| "-".to_string()),
                arch: std::env::consts::ARCH.to_string(),
                uptime_secs: System::uptime(),
                load_avg: [load.one, load.five, load.fifteen],
                cpu_brand,
                cpu_cores: sys.cpus().len(),
                cpu_usage,
                mem_total,
                mem_used,
                mem_available,
                swap_total,
                swap_used,
                net_rx_rate: rx_rate,
                net_tx_rate: tx_rate,
                net_rx_month: rx_month,
                net_tx_month: tx_month,
                disks: disk_list,
                panel_rss_bytes,
                runtime_env: runtime_env.clone(),
            };

            if let Ok(mut guard) = state.latest_snapshot.write() {
                *guard = Some(snapshot);
            }

            if now_ts - last_persist_ts >= 30 {
                last_persist_ts = now_ts;
                let mem_pct = if mem_total > 0 {
                    (mem_used as f64 / mem_total as f64 * 100.0) as f32
                } else {
                    0.0
                };
                let swap_pct = if swap_total > 0 {
                    (swap_used as f64 / swap_total as f64 * 100.0) as f32
                } else {
                    0.0
                };
                let point = MetricPoint {
                    timestamp: now_ts,
                    cpu_usage,
                    mem_used_pct: mem_pct,
                    swap_used_pct: swap_pct,
                    load_1m: load.one,
                    net_rx_rate: rx_rate,
                    net_tx_rate: tx_rate,
                };
                let _ = state.db.insert_metric(&point);
            }

            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });
}

pub fn billing_key(date: chrono::NaiveDate, day: u32) -> String {
    use chrono::{Datelike, Months};
    let first = date.with_day(1).unwrap();
    if day <= 1 {
        return date.format("%Y-%m").to_string();
    }
    let end = (first + Months::new(1)).pred_opt().unwrap().day();
    let start = if date.day() >= day.min(end) {
        first
    } else {
        first - Months::new(1)
    };
    format!("{}@{day}", start.format("%Y-%m"))
}

fn counted(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name != "lo"
        && ![
            "loopback",
            "docker",
            "br-",
            "veth",
            "wg",
            "tun",
            "tap",
            "virbr",
            "cni",
            "flannel",
            "tailscale",
            "kube-",
        ]
        .iter()
        .any(|p| name.starts_with(p))
}
type Counters = HashMap<String, (u64, u64)>;
fn counters(networks: &Networks) -> Counters {
    networks
        .iter()
        .filter(|(name, _)| counted(name))
        .map(|(name, d)| (name.clone(), (d.total_received(), d.total_transmitted())))
        .collect()
}
fn traffic_delta(prev: &Counters, cur: &Counters) -> (u64, u64) {
    cur.iter()
        .filter_map(|(name, (rx, tx))| {
            prev.get(name)
                .map(|(a, b)| (rx.saturating_sub(*a), tx.saturating_sub(*b)))
        })
        .fold((0, 0), |(x, y), (a, b)| (x + a, y + b))
}

#[cfg(test)]
#[test]
fn traffic_handles_short_months_and_interface_changes() {
    let date = |d| chrono::NaiveDate::from_ymd_opt(2024, 2, d).unwrap();
    assert_eq!(billing_key(date(28), 31), "2024-01@31");
    assert_eq!(billing_key(date(29), 31), "2024-02@31");
    assert_eq!(billing_key(date(1), 1), "2024-02");
    assert!(
        counted("eth0")
            && counted("ens3")
            && !counted("br-abc")
            && !counted("wg0")
            && !counted("veth1")
    );
    let prev = Counters::from([("eth0".into(), (10, 20)), ("eth1".into(), (50, 100))]);
    let cur = Counters::from([("eth0".into(), (11, 22)), ("eth2".into(), (300, 100))]);
    assert_eq!(traffic_delta(&prev, &cur), (1, 2));
}

static PROC_SAMPLER: OnceLock<Mutex<Option<(Instant, System)>>> = OnceLock::new();

pub fn list_processes(sort_by: &str, keyword: Option<&str>, limit: usize) -> Vec<ProcessItem> {
    sample_processes(sort_by, keyword, limit, true)
}

pub fn process_summary(sort_by: &str, keyword: Option<&str>, limit: usize) -> Vec<ProcessItem> {
    sample_processes(sort_by, keyword, limit, false)
}

fn sample_processes(
    sort_by: &str,
    keyword: Option<&str>,
    limit: usize,
    include_cmd: bool,
) -> Vec<ProcessItem> {
    let kw = keyword.map(|k| k.to_lowercase());
    let mutex = PROC_SAMPLER.get_or_init(|| Mutex::new(None));
    let mut guard = mutex.lock().expect("proc sampler poisoned");

    let now = Instant::now();
    let need_double_sample = match guard.as_ref() {
        Some((last_ts, _)) => now.duration_since(*last_ts) > Duration::from_secs(30),
        None => true,
    };

    if need_double_sample {
        let mut sys = System::new();
        sys.refresh_processes(ProcessesToUpdate::All, true);
        std::thread::sleep(Duration::from_millis(160));
        sys.refresh_processes(ProcessesToUpdate::All, true);
        *guard = Some((Instant::now(), sys));
    } else if let Some((last_ts, sys)) = guard.as_mut() {
        let elapsed = now.duration_since(*last_ts);
        if elapsed < Duration::from_millis(160) {
            std::thread::sleep(Duration::from_millis(160) - elapsed);
        }
        sys.refresh_processes(ProcessesToUpdate::All, true);
        *last_ts = Instant::now();
    }

    let sys = &guard.as_ref().expect("initialized").1;
    let mut items: Vec<ProcessItem> = sys
        .processes()
        .iter()
        .map(|(pid, proc_)| {
            let cmd = if include_cmd {
                proc_
                    .cmd()
                    .iter()
                    .map(|s| s.to_string_lossy().to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            } else {
                String::new()
            };
            ProcessItem {
                pid: pid.as_u32(),
                name: proc_.name().to_string_lossy().to_string(),
                cpu_usage: proc_.cpu_usage(),
                memory_bytes: proc_.memory(),
                status: format!("{:?}", proc_.status()),
                cmd,
            }
        })
        .filter(|item| {
            if let Some(ref k) = kw
                && !k.is_empty()
            {
                return item.name.to_lowercase().contains(k)
                    || item.cmd.to_lowercase().contains(k)
                    || item.pid.to_string().contains(k);
            }
            true
        })
        .collect();

    match sort_by {
        "cpu" => items.sort_by(|a, b| {
            b.cpu_usage
                .partial_cmp(&a.cpu_usage)
                .unwrap_or(std::cmp::Ordering::Equal)
        }),
        "pid" => items.sort_by_key(|p| p.pid),
        _ => items.sort_by(|a, b| b.memory_bytes.cmp(&a.memory_bytes)),
    }

    items.truncate(limit.clamp(10, 500));
    items
}

pub fn list_listening_ports(keyword: Option<&str>) -> Vec<PortListenItem> {
    let mut raw_list = collect_platform_listening_ports();
    raw_list.sort_by(|a, b| {
        a.port
            .cmp(&b.port)
            .then_with(|| a.protocol.cmp(&b.protocol))
            .then_with(|| a.local_addr.cmp(&b.local_addr))
    });
    raw_list.dedup_by(|a, b| {
        a.port == b.port
            && a.protocol == b.protocol
            && a.local_addr == b.local_addr
            && a.pid == b.pid
    });

    if let Some(kw) = keyword
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty())
    {
        raw_list.retain(|item| {
            item.port.to_string().contains(&kw)
                || item.protocol.to_lowercase().contains(&kw)
                || item.local_addr.to_lowercase().contains(&kw)
                || item.process_name.to_lowercase().contains(&kw)
                || item
                    .pid
                    .map(|p| p.to_string().contains(&kw))
                    .unwrap_or(false)
        });
    }
    raw_list
}

pub fn parse_proc_net_hex_endpoint(hex_ep: &str, is_v6: bool) -> Option<(String, u16)> {
    let (addr_hex, port_hex) = hex_ep.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if !is_v6 {
        if addr_hex.len() != 8 {
            return None;
        }
        let raw = u32::from_str_radix(addr_hex, 16).ok()?;
        let octets = raw.to_le_bytes();
        let ip = std::net::Ipv4Addr::from(octets);
        Some((ip.to_string(), port))
    } else {
        if addr_hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let word = u32::from_str_radix(&addr_hex[i * 8..(i + 1) * 8], 16).ok()?;
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
        }
        let ip = std::net::Ipv6Addr::from(bytes);
        Some((ip.to_string(), port))
    }
}

#[cfg(target_os = "linux")]
fn collect_platform_listening_ports() -> Vec<PortListenItem> {
    use std::fs;

    // Map socket inode -> (pid, process_name) from /proc/<pid>/fd/*
    let mut inode_map: HashMap<u64, (u32, String)> = HashMap::new();
    if let Ok(proc_rd) = fs::read_dir("/proc") {
        for entry in proc_rd.flatten() {
            let fname = entry.file_name();
            let Ok(pid) = fname.to_string_lossy().parse::<u32>() else {
                continue;
            };
            let fd_dir = entry.path().join("fd");
            let Ok(fd_rd) = fs::read_dir(&fd_dir) else {
                continue;
            };
            let mut comm_cached: Option<String> = None;
            for fd in fd_rd.flatten() {
                if let Ok(link) = fs::read_link(fd.path()) {
                    let s = link.to_string_lossy();
                    if let Some(rest) = s.strip_prefix("socket:[")
                        && let Some(num_str) = rest.strip_suffix(']')
                        && let Ok(inode) = num_str.parse::<u64>()
                    {
                        let name = comm_cached
                            .get_or_insert_with(|| {
                                fs::read_to_string(entry.path().join("comm"))
                                    .unwrap_or_default()
                                    .trim()
                                    .to_string()
                            })
                            .clone();
                        inode_map.entry(inode).or_insert((pid, name));
                    }
                }
            }
        }
    }

    let sources = [
        ("tcp", "/proc/net/tcp", false, true),
        ("tcp6", "/proc/net/tcp6", true, true),
        ("udp", "/proc/net/udp", false, false),
        ("udp6", "/proc/net/udp6", true, false),
    ];

    let mut out = Vec::new();
    for (proto, path, is_v6, is_tcp) in sources {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            let local_ep = cols[1];
            let rem_ep = cols[2];
            let st_hex = cols[3];
            // TCP: 0A = TCP_LISTEN; UDP: unconnected bound socket (remote port :0000 and state 07)
            if is_tcp {
                if st_hex != "0A" {
                    continue;
                }
            } else if !rem_ep.ends_with(":0000") {
                continue;
            }
            let Some((local_addr, port)) = parse_proc_net_hex_endpoint(local_ep, is_v6) else {
                continue;
            };
            if port == 0 {
                continue;
            }
            let inode = cols[9].parse::<u64>().unwrap_or(0);
            let (pid, process_name) = match inode_map.get(&inode) {
                Some((p, n)) => (Some(*p), n.clone()),
                None => (None, "-".to_string()),
            };
            out.push(PortListenItem {
                protocol: proto.to_string(),
                local_addr,
                port,
                pid,
                process_name,
            });
        }
    }
    out
}

#[cfg(not(target_os = "linux"))]
fn collect_platform_listening_ports() -> Vec<PortListenItem> {
    let mut pid_names: HashMap<u32, String> = HashMap::new();
    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);
    for (pid, proc_) in sys.processes() {
        pid_names.insert(pid.as_u32(), proc_.name().to_string_lossy().to_string());
    }

    let Ok(out_cmd) = std::process::Command::new("netstat")
        .args(["-ano"])
        .output()
    else {
        return vec![];
    };
    let text = String::from_utf8_lossy(&out_cmd.stdout);
    let mut out = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let proto_upper = cols[0].to_uppercase();
        if proto_upper != "TCP" && proto_upper != "UDP" {
            continue;
        }
        if proto_upper == "TCP" && (cols.len() < 5 || !cols[3].eq_ignore_ascii_case("LISTENING")) {
            continue;
        }
        let local_spec = cols[1];
        let Some((addr_part, port_part)) = local_spec.rsplit_once(':') else {
            continue;
        };
        let Ok(port) = port_part.parse::<u16>() else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let pid_col = if proto_upper == "TCP" {
            cols[4]
        } else {
            cols[cols.len() - 1]
        };
        let pid = pid_col.parse::<u32>().ok();
        let process_name = pid
            .and_then(|p| pid_names.get(&p).cloned())
            .unwrap_or_else(|| "-".to_string());
        let is_v6 = addr_part.contains('[');
        let protocol = match (proto_upper.as_str(), is_v6) {
            ("TCP", true) => "tcp6",
            ("TCP", false) => "tcp",
            ("UDP", true) => "udp6",
            _ => "udp",
        }
        .to_string();
        out.push(PortListenItem {
            protocol,
            local_addr: addr_part.trim_matches(&['[', ']'][..]).to_string(),
            port,
            pid,
            process_name,
        });
    }
    out
}

pub fn kill_process(pid: u32) -> Result<(), AppError> {
    if pid == std::process::id() {
        return Err(AppError::Forbidden("禁止终止面板自身进程".to_string()));
    }
    let mut sys = System::new();
    let target = Pid::from_u32(pid);
    sys.refresh_processes(ProcessesToUpdate::Some(&[target]), true);
    let Some(process) = sys.process(target) else {
        return Err(AppError::NotFound(format!("未找到进程 PID {}", pid)));
    };
    if process.kill() {
        Ok(())
    } else {
        Err(AppError::Forbidden(format!(
            "无法终止进程 PID {}，可能权限不足",
            pid
        )))
    }
}

/// Write `size_mb` MiB of real zero bytes sequentially (never sparse `set_len` / `ftruncate`),
/// guaranteeing no filesystem holes so Linux `swapon` works reliably on ext4, xfs, and btrfs.
#[cfg(any(target_os = "linux", test))]
fn write_zero_filled_file(path: &std::path::Path, size_mb: u64) -> Result<(), AppError> {
    use std::fs::OpenOptions;
    use std::io::Write;

    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .map_err(|e| AppError::Forbidden(format!("创建 Swap 文件失败（需 root 权限）: {}", e)))?;

    #[cfg(target_os = "linux")]
    {
        // Best-effort disable COW on btrfs before writing data; harmless no-op on ext4/xfs.
        let _ = std::process::Command::new("chattr")
            .args(["+C", &path.to_string_lossy()])
            .output();
    }

    let zero_chunk = vec![0u8; 1024 * 1024];
    for _ in 0..size_mb {
        if let Err(e) = file.write_all(&zero_chunk) {
            let _ = std::fs::remove_file(path);
            return Err(AppError::Internal(format!(
                "写入 Swap 空间失败（请检查磁盘剩余空间）: {}",
                e
            )));
        }
    }
    if let Err(e) = file.sync_all() {
        let _ = std::fs::remove_file(path);
        return Err(AppError::Internal(format!("刷新 Swap 文件落盘失败: {}", e)));
    }
    Ok(())
}

/// Idempotently add or remove `/swapfile.zmpanel` in `/etc/fstab` content so Swap survives reboots.
pub fn update_fstab_swap_content(orig: &str, swap_path: &str, enable: bool) -> String {
    let mut kept: Vec<&str> = orig
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            if trimmed.starts_with('#') || trimmed.is_empty() {
                return true;
            }
            let first_col = trimmed.split_whitespace().next().unwrap_or("");
            first_col != swap_path
        })
        .collect();

    let entry_line = format!("{} none swap sw 0 0", swap_path);
    if enable {
        kept.push(&entry_line);
    }
    let mut out = kept.join("\n");
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

#[cfg(target_os = "linux")]
fn sync_fstab_swap(swap_path: &str, enable: bool) {
    let fstab_path = "/etc/fstab";
    let orig = std::fs::read_to_string(fstab_path).unwrap_or_default();
    let updated = update_fstab_swap_content(&orig, swap_path, enable);
    let _ = std::fs::write(fstab_path, updated);
}

#[cfg(target_os = "linux")]
pub fn configure_swap_file(size_mb: u64) -> Result<String, AppError> {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::Command;

    let swap_path = "/swapfile.zmpanel";
    // Disable existing zmpanel swapfile quietly only if it already exists
    if Path::new(swap_path).exists() {
        let _ = Command::new("swapoff").arg(swap_path).output();
    }

    if size_mb == 0 {
        let _ = std::fs::remove_file(swap_path);
        sync_fstab_swap(swap_path, false);
        return Ok("已关闭并清理 zmpanel Swap 文件及 /etc/fstab 开机挂载项".to_string());
    }

    if size_mb > 16384 {
        return Err(AppError::BadRequest(
            "单次 Swap 大小上限为 16384 MB".to_string(),
        ));
    }

    write_zero_filled_file(Path::new(swap_path), size_mb)?;
    std::fs::set_permissions(swap_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| AppError::Internal(format!("设置 Swap 文件权限失败: {}", e)))?;

    let mk = Command::new("mkswap")
        .arg(swap_path)
        .output()
        .map_err(|e| AppError::Internal(format!("执行 mkswap 失败: {}", e)))?;
    if !mk.status.success() {
        let _ = std::fs::remove_file(swap_path);
        return Err(AppError::Internal(format!(
            "mkswap 返回失败: {}",
            String::from_utf8_lossy(&mk.stderr).trim()
        )));
    }

    let on = Command::new("swapon")
        .arg(swap_path)
        .output()
        .map_err(|e| AppError::Internal(format!("执行 swapon 失败: {}", e)))?;
    if !on.status.success() {
        let _ = std::fs::remove_file(swap_path);
        let stderr = String::from_utf8_lossy(&on.stderr).trim().to_string();
        let env = runtime_env::detect_runtime_env(false);
        let hint = if env.inside_container {
            format!(
                "（当前运行在「{}」，宿主机可能限制容器开启 Swap）",
                env.virt_label
            )
        } else {
            String::new()
        };
        return Err(AppError::Internal(format!(
            "swapon 启用失败{}：{}",
            hint, stderr
        )));
    }

    sync_fstab_swap(swap_path, true);
    Ok(format!(
        "已启用 {} MB Swap 文件 ({}) 并写入 /etc/fstab 开机自动挂载",
        size_mb, swap_path
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn configure_swap_file(_size_mb: u64) -> Result<String, AppError> {
    Err(AppError::BadRequest(
        "Swap 文件管理仅支持 Linux 服务器环境（Debian / Ubuntu / Alpine）".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_zero_filled_file_allocates_real_blocks_without_holes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("swapfile.test");
        write_zero_filled_file(&path, 2).expect("write 2MB swapfile");
        let meta = std::fs::metadata(&path).expect("metadata");
        assert_eq!(meta.len(), 2 * 1024 * 1024);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert!(
                meta.blocks() * 512 >= meta.len(),
                "swapfile must have real allocated blocks without sparse holes"
            );
        }
    }

    #[test]
    fn fstab_swap_entry_is_idempotent_and_cleanly_removed() {
        let orig = "# /etc/fstab\nUUID=1234-5678 / ext4 defaults 0 1\n";
        let added = update_fstab_swap_content(orig, "/swapfile.zmpanel", true);
        assert!(added.contains("UUID=1234-5678 / ext4 defaults 0 1"));
        assert_eq!(added.matches("/swapfile.zmpanel").count(), 1);

        // Calling again must not duplicate the entry
        let twice = update_fstab_swap_content(&added, "/swapfile.zmpanel", true);
        assert_eq!(twice.matches("/swapfile.zmpanel").count(), 1);

        // Disabling must remove only our swap entry and preserve root mount
        let removed = update_fstab_swap_content(&twice, "/swapfile.zmpanel", false);
        assert!(!removed.contains("/swapfile.zmpanel"));
        assert!(removed.contains("UUID=1234-5678 / ext4 defaults 0 1"));
    }

    #[test]
    fn parses_linux_proc_net_hex_endpoints() {
        // 0100007F:46A0 -> 127.0.0.1:18080
        assert_eq!(
            parse_proc_net_hex_endpoint("0100007F:46A0", false),
            Some(("127.0.0.1".to_string(), 18080))
        );
        // 00000000:0016 -> 0.0.0.0:22
        assert_eq!(
            parse_proc_net_hex_endpoint("00000000:0016", false),
            Some(("0.0.0.0".to_string(), 22))
        );
    }
}
