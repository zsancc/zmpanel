use chrono::Utc;
use std::collections::HashSet;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
#[cfg(target_os = "linux")]
use std::process::Command;
use uuid::Uuid;
use zmpanel_core::{AppError, FirewallRule, FirewallStatus, PortRateRule};

use crate::db::Database;

pub const SETTING_FIREWALL_POLICY: &str = "firewall_default_policy";

pub fn load_default_policy(db: &Database) -> String {
    match db
        .get_setting(SETTING_FIREWALL_POLICY)
        .ok()
        .flatten()
        .as_deref()
    {
        Some("drop") => "drop".to_string(),
        _ => "accept".to_string(),
    }
}

pub fn save_default_policy(db: &Database, policy: &str) -> Result<String, AppError> {
    let norm = match policy.trim().to_ascii_lowercase().as_str() {
        "drop" | "deny" | "whitelist" => "drop".to_string(),
        "accept" | "allow" => "accept".to_string(),
        other => {
            return Err(AppError::BadRequest(format!(
                "无效的默认入站策略: {}（仅支持 accept / drop）",
                other
            )));
        }
    };
    db.set_setting(SETTING_FIREWALL_POLICY, &norm)
        .map_err(|e| AppError::Internal(format!("保存防火墙默认策略失败: {}", e)))?;
    Ok(norm)
}

/// 需要防自锁保护的端口：sshd 实际监听的全部端口 + 面板端口。
pub fn protected_ports(panel_port: u16) -> Vec<u16> {
    let mut ports = crate::ssh_config::effective_ports();
    if !ports.contains(&panel_port) {
        ports.push(panel_port);
    }
    ports
}

/// Pure native firewall engine detection: `nftables` primary, `iptables` fallback only when `nft` is absent.
/// External frontend wrappers (ufw / firewalld) are NEVER dual-managed; they are surfaced as conflicts
/// with a one-click safe takeover flow.
pub fn detect_backend() -> (String, bool, String) {
    #[cfg(not(target_os = "linux"))]
    {
        (
            "local-rules".to_string(),
            false,
            "当前为非 Linux 环境，防火墙规则保存在本地数据库，部署到 Debian / Ubuntu / Alpine 后将自动通过原生 nftables 生效".to_string(),
        )
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("nft").arg("--version").output()
            && out.status.success()
        {
            let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
            return (
                "nftables".to_string(),
                true,
                format!("已启用原生 {}（独占管理 table inet zmpanel）", ver),
            );
        }
        if let Ok(out) = Command::new("iptables").arg("--version").output()
            && out.status.success()
        {
            let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
            return (
                "iptables".to_string(),
                true,
                format!("系统未安装 nftables，已回退使用 {}", ver),
            );
        }
        (
            "none".to_string(),
            false,
            "未检测到 nftables 或 iptables，建议安装 nftables (apt install nftables / apk add nftables)".to_string(),
        )
    }
}

/// Detect conflicting external firewall frontends (ufw / firewalld) or non-zmpanel `policy drop` input tables.
pub fn detect_conflict_firewall() -> (String, String) {
    #[cfg(not(target_os = "linux"))]
    {
        (String::new(), String::new())
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("ufw").arg("status").output()
            && out.status.success()
            && String::from_utf8_lossy(&out.stdout)
                .to_ascii_lowercase()
                .contains("status: active")
        {
            return (
                "ufw".to_string(),
                "检测到系统正在运行 UFW 防火墙（默认拒绝入站）：Linux Netfilter 对多张防火墙表实行「一票否决」，UFW 会静默拦截你在 zmpanel 新放行的端口！建议点击下方「一键导入现有端口并接管」安全停用 UFW，统一交由 zmpanel 原生 nftables 接管。".to_string(),
            );
        }

        if let Ok(out) = Command::new("firewall-cmd").arg("--state").output()
            && out.status.success()
            && String::from_utf8_lossy(&out.stdout)
                .trim()
                .eq_ignore_ascii_case("running")
        {
            return (
                "firewalld".to_string(),
                "检测到系统正在运行 firewalld 防火墙：它与 zmpanel 的 nftables 表并存时可能拦截新放行端口！建议点击下方「一键导入现有端口并接管」安全停用 firewalld。".to_string(),
            );
        }

        if let Ok(out) = Command::new("nft").args(["list", "ruleset"]).output()
            && out.status.success()
        {
            let ruleset = String::from_utf8_lossy(&out.stdout);
            let ext_tables = detect_external_drop_input_tables(&ruleset);
            if !ext_tables.is_empty() {
                return (
                    "external_drop".to_string(),
                    format!(
                        "检测到内核中存在其他默认拒绝入站 (policy drop) 的防火墙表：{}。Linux 多表同时生效（任一丢弃即拦截），可能会拦住在 zmpanel 中新放行的端口，请排查或清理多余防火墙规则。",
                        ext_tables.join("、")
                    ),
                );
            }
        }

        (String::new(), String::new())
    }
}

/// Parse `nft list ruleset` output and return any non-`zmpanel` table that has an `input` hook chain with `policy drop`.
pub fn detect_external_drop_input_tables(ruleset: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut current_table: Option<String> = None;
    let mut depth: i32 = 0;
    let mut in_chain = false;
    let mut chain_is_input = false;
    let mut chain_is_drop = false;

    for raw_line in ruleset.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if depth == 0 && line.starts_with("table ") {
            let header = line.trim_end_matches('{').trim();
            current_table = Some(header.to_string());
        } else if depth == 1 && line.starts_with("chain ") {
            in_chain = true;
            chain_is_input = false;
            chain_is_drop = false;
        }

        if in_chain {
            if line.contains("hook input") {
                chain_is_input = true;
            }
            if line.contains("policy drop") {
                chain_is_drop = true;
            }
        }

        let opens = line.chars().filter(|&c| c == '{').count() as i32;
        let closes = line.chars().filter(|&c| c == '}').count() as i32;
        depth += opens - closes;

        if depth <= 1 && in_chain {
            if chain_is_input
                && chain_is_drop
                && let Some(ref tbl) = current_table
                && !tbl.ends_with(" zmpanel")
                && !found.contains(tbl)
            {
                found.push(tbl.clone());
            }
            in_chain = false;
            chain_is_input = false;
            chain_is_drop = false;
        }
        if depth <= 0 {
            depth = 0;
            current_table = None;
        }
    }

    found
}

pub fn read_system_rules_preview(backend: &str) -> String {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = backend;
        String::new()
    }
    #[cfg(target_os = "linux")]
    {
        match backend {
            "nftables" => {
                if let Ok(out) = Command::new("nft")
                    .args(["list", "table", "inet", "zmpanel"])
                    .output()
                    && out.status.success()
                {
                    return String::from_utf8_lossy(&out.stdout).trim().to_string();
                }
                "尚未初始化 table inet zmpanel（点击「立即同步至系统」即可生成）".to_string()
            }
            "iptables" => {
                let r1 = Command::new("iptables")
                    .args(["-S", "ZMPANEL_RULES"])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or_default();
                let r2 = Command::new("iptables")
                    .args(["-S", "ZMPANEL_BAN"])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                    .unwrap_or_default();
                format!("{}\n{}", r1, r2).trim().to_string()
            }
            _ => String::new(),
        }
    }
}

pub fn get_status(db: &Database, panel_port: u16) -> FirewallStatus {
    let protected = protected_ports(panel_port);
    let ssh_port = protected[0];
    let default_policy = load_default_policy(db);
    let (backend, active, message) = detect_backend();
    let (conflict_firewall, conflict_warning) = detect_conflict_firewall();
    let system_rules_preview = read_system_rules_preview(&backend);
    FirewallStatus {
        backend,
        active,
        default_policy,
        protected_ports: protected,
        ssh_port,
        panel_port,
        message,
        conflict_firewall,
        conflict_warning,
        system_rules_preview,
    }
}

pub fn validate_rule_source(input: &str) -> Result<String, AppError> {
    if input.trim().eq_ignore_ascii_case("bridge") {
        return Ok("bridge".into());
    }
    validate_ip_or_cidr(input)
}

pub fn validate_ip_or_cidr(input: &str) -> Result<String, AppError> {
    let clean = input.trim();
    if clean.is_empty() || clean.eq_ignore_ascii_case("any") {
        return Ok("any".to_string());
    }
    if let Some((ip_part, mask_part)) = clean.split_once('/') {
        let ip: IpAddr = ip_part
            .parse()
            .map_err(|_| AppError::BadRequest(format!("无效的 IP 地址: {}", ip_part)))?;
        let prefix: u8 = mask_part
            .parse()
            .map_err(|_| AppError::BadRequest(format!("无效的 CIDR 掩码: {}", mask_part)))?;
        let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
        if prefix > max_prefix {
            return Err(AppError::BadRequest("CIDR 掩码超出范围".to_string()));
        }
        Ok(format!("{}/{}", ip, prefix))
    } else {
        let ip: IpAddr = clean
            .parse()
            .map_err(|_| AppError::BadRequest(format!("无效的 IP 地址: {}", clean)))?;
        Ok(ip.to_string())
    }
}

pub fn validate_port_spec(spec: &str) -> Result<(u16, u16, String), AppError> {
    let clean = spec.trim();
    if clean.is_empty() {
        return Err(AppError::BadRequest("端口不能为空".to_string()));
    }
    if let Some((a, b)) = clean.split_once('-') {
        let start: u16 = a
            .trim()
            .parse()
            .map_err(|_| AppError::BadRequest("无效起始端口".to_string()))?;
        let end: u16 = b
            .trim()
            .parse()
            .map_err(|_| AppError::BadRequest("无效结束端口".to_string()))?;
        if start == 0 || end == 0 || start > end {
            return Err(AppError::BadRequest(
                "端口范围无效（需满足 1 <= 起始 <= 结束 <= 65535）".to_string(),
            ));
        }
        Ok((start, end, format!("{}-{}", start, end)))
    } else {
        let port: u16 = clean.parse().map_err(|_| {
            AppError::BadRequest("端口必须是 1~65535 的数字或范围（如 8000-8010）".to_string())
        })?;
        if port == 0 {
            return Err(AppError::BadRequest("端口不能为 0".to_string()));
        }
        Ok((port, port, port.to_string()))
    }
}

/// Anti-lockout guard: prevent denying SSH port or Panel port.
pub fn check_anti_lockout(
    port_start: u16,
    port_end: u16,
    action: &str,
    panel_port: u16,
) -> Result<(), AppError> {
    if action != "deny" {
        return Ok(());
    }
    if let Some(ssh_port) = crate::ssh_config::effective_ports()
        .into_iter()
        .find(|p| (port_start..=port_end).contains(p))
    {
        return Err(AppError::Forbidden(format!(
            "防自锁保护已拦截：禁止封禁当前 SSH 端口 ({})！如需修改请先在安全中心变更 SSH 端口。",
            ssh_port
        )));
    }
    if panel_port >= port_start && panel_port <= port_end {
        return Err(AppError::Forbidden(format!(
            "防自锁保护已拦截：禁止封禁当前面板监听端口 ({})！",
            panel_port
        )));
    }
    Ok(())
}

/// Check whether a normalized port spec (`"22"` or `"20-25"`) covers `target`.
pub fn port_spec_contains(spec: &str, target: u16) -> bool {
    let clean = spec.trim();
    if let Some((a, b)) = clean.split_once('-') {
        let Ok(start) = a.trim().parse::<u16>() else {
            return false;
        };
        let Ok(end) = b.trim().parse::<u16>() else {
            return false;
        };
        target >= start && target <= end
    } else {
        clean.parse::<u16>().ok() == Some(target)
    }
}

/// Return true when `rules` contains at least one enabled TCP `allow` rule restricted to a specific
/// source IP/CIDR (i.e. not `any` and not `bridge`) covering `port`.
/// When true, strict-mode anti-lockout skips emitting an unconditional `tcp dport <port> accept`
/// so explicit source-IP whitelists (e.g. SSH allowlists imported from UFW) stay strictly enforced.
pub fn has_source_allow_whitelist(rules: &[FirewallRule], port: u16) -> bool {
    rules.iter().any(|r| {
        if !r.enabled || r.action != "allow" {
            return false;
        }
        let proto_ok = r.protocol == "tcp" || r.protocol == "both";
        let src = r.source.trim();
        let restricted_src =
            !src.is_empty() && !src.eq_ignore_ascii_case("any") && src != "bridge";
        proto_ok && restricted_src && port_spec_contains(&r.port, port)
    })
}

/// Build an atomic native nftables script for `table inet zmpanel`.
/// - Always permits loopback (`lo`) and `ct state established,related` first (preserves internal proxies & outbound traffic)
/// - Enforces security IP ban sets (`banned_v4` / `banned_v6`) immediately
/// - Supports optional per-port dynamic kernel rate-limiting (`ratelimit_v4`/`ratelimit_v6`) with security whitelist exemption
/// - In strict whitelist mode (`default_policy == "drop"`), guarantees ICMP/ICMPv6 and anti-lockout `protected_ports`
///   (unless a protected port already has explicit source-IP allow whitelist rules)
/// - Applies explicit `deny` rules before `allow` rules so targeted blocks always win over broad allows
/// - Optionally appends a rate-limited `ZMPANEL_DROP:` kernel log rule at the end of `input` when `log_port_scan` is enabled under `policy drop`
/// - Never touches `forward` / `nat` hooks, leaving Docker container networking completely intact
pub fn build_nftables_script(
    rules: &[FirewallRule],
    banned_ips: &[String],
    default_policy: &str,
    protected_ports: &[u16],
) -> String {
    build_nftables_script_with_options(rules, banned_ips, default_policy, protected_ports, false)
}

pub fn build_nftables_script_with_options(
    rules: &[FirewallRule],
    banned_ips: &[String],
    default_policy: &str,
    protected_ports: &[u16],
    log_port_scan: bool,
) -> String {
    build_nftables_script_v2(
        rules,
        banned_ips,
        default_policy,
        protected_ports,
        log_port_scan,
        &[],
        &[],
    )
}

pub fn build_nftables_script_v2(
    rules: &[FirewallRule],
    banned_ips: &[String],
    default_policy: &str,
    protected_ports: &[u16],
    log_port_scan: bool,
    rate_rules: &[PortRateRule],
    whitelisted_ips: &[String],
) -> String {
    let policy = if default_policy == "drop" {
        "drop"
    } else {
        "accept"
    };

    let mut script = format!(
        "add table inet zmpanel\n\
         delete table inet zmpanel\n\
         add table inet zmpanel\n\
         add chain inet zmpanel input {{ type filter hook input priority 0; policy {}; }}\n\
         add set inet zmpanel banned_v4 {{ type ipv4_addr; }}\n\
         add set inet zmpanel banned_v6 {{ type ipv6_addr; }}\n\
         add rule inet zmpanel input iifname \"lo\" accept\n\
         add rule inet zmpanel input ct state established,related accept\n\
         add rule inet zmpanel input ip saddr @banned_v4 drop\n\
         add rule inet zmpanel input ip6 saddr @banned_v6 drop\n",
        policy
    );

    for ip_str in banned_ips {
        if let Ok(ip) = ip_str.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => {
                    script.push_str(&format!(
                        "add element inet zmpanel banned_v4 {{ {} }}\n",
                        v4
                    ));
                }
                IpAddr::V6(v6) => {
                    script.push_str(&format!(
                        "add element inet zmpanel banned_v6 {{ {} }}\n",
                        v6
                    ));
                }
            }
        }
    }

    // Kernel-level dynamic rate-limit brute-force protection for arbitrary ports (e.g. frp RDP/SSH forwards).
    // Whitelisted IPs/CIDRs are exempted via `!= @rate_wl_v4/v6` so they skip throttling without bypassing port denies.
    let active_rate_rules: Vec<&PortRateRule> = rate_rules
        .iter()
        .filter(|r| r.enabled && validate_port_spec(&r.port).is_ok())
        .collect();
    if !active_rate_rules.is_empty() {
        let mut wl_v4 = Vec::new();
        let mut wl_v6 = Vec::new();
        for raw in whitelisted_ips {
            if let Ok(norm) = validate_ip_or_cidr(raw)
                && norm != "any"
            {
                if norm.contains(':') {
                    wl_v6.push(norm);
                } else {
                    wl_v4.push(norm);
                }
            }
        }
        script.push_str("add set inet zmpanel rate_wl_v4 { type ipv4_addr; flags interval; auto-merge; }\n");
        script.push_str("add set inet zmpanel rate_wl_v6 { type ipv6_addr; flags interval; auto-merge; }\n");
        for item in &wl_v4 {
            script.push_str(&format!(
                "add element inet zmpanel rate_wl_v4 {{ {} }}\n",
                item
            ));
        }
        for item in &wl_v6 {
            script.push_str(&format!(
                "add element inet zmpanel rate_wl_v6 {{ {} }}\n",
                item
            ));
        }
        script.push_str(
            "add set inet zmpanel ratelimit_v4 { type ipv4_addr; flags dynamic, timeout; timeout 30m; }\n\
             add set inet zmpanel ratelimit_v6 { type ipv6_addr; flags dynamic, timeout; timeout 30m; }\n\
             add rule inet zmpanel input ip saddr != @rate_wl_v4 ip saddr @ratelimit_v4 drop\n\
             add rule inet zmpanel input ip6 saddr != @rate_wl_v6 ip6 saddr @ratelimit_v6 drop\n",
        );
        for (idx, rr) in active_rate_rules.iter().enumerate() {
            let Ok((_, _, norm_port)) = validate_port_spec(&rr.port) else {
                continue;
            };
            let rate = rr.max_conns_per_min.clamp(1, 6000);
            let burst = rr.burst.clamp(1, 10000);
            let ban_m = rr.ban_minutes.clamp(1, 10080);
            let protos: Vec<&str> = match rr.protocol.as_str() {
                "udp" => vec!["udp"],
                "both" => vec!["tcp", "udp"],
                _ => vec!["tcp"],
            };
            for proto in protos {
                script.push_str(&format!(
                    "add rule inet zmpanel input ip saddr != @rate_wl_v4 {proto} dport {norm_port} ct state new meter rl_v4_{idx}_{proto} {{ ip saddr limit rate over {rate}/minute burst {burst} packets }} add @ratelimit_v4 {{ ip saddr timeout {ban_m}m }} log prefix \"ZMPANEL_RATEBAN: \" level info drop\n\
                     add rule inet zmpanel input ip6 saddr != @rate_wl_v6 {proto} dport {norm_port} ct state new meter rl_v6_{idx}_{proto} {{ ip6 saddr limit rate over {rate}/minute burst {burst} packets }} add @ratelimit_v6 {{ ip6 saddr timeout {ban_m}m }} log prefix \"ZMPANEL_RATEBAN: \" level info drop\n"
                ));
            }
        }
    }

    if policy == "drop" {
        script.push_str("add rule inet zmpanel input ip protocol icmp accept\n");
        script.push_str("add rule inet zmpanel input ip6 nexthdr icmpv6 accept\n");
        let mut emitted_protected = HashSet::new();
        for &p in protected_ports {
            if p > 0 && emitted_protected.insert(p) && !has_source_allow_whitelist(rules, p) {
                script.push_str(&format!(
                    "add rule inet zmpanel input tcp dport {} accept\n",
                    p
                ));
            }
        }
    }

    // Emit explicit deny rules before allow rules so specific blocks override broad port allows
    let enabled_rules: Vec<&FirewallRule> = rules.iter().filter(|r| r.enabled).collect();
    for pass_action in ["deny", "allow"] {
        if pass_action == "allow" {
            // Only explicitly selected bridge services, after all explicit denies.
            for proto in ["tcp", "udp"] {
                let ports = enabled_rules
                    .iter()
                    .filter(|r| {
                        r.action == "allow"
                            && r.source == "bridge"
                            && (r.protocol == proto || r.protocol == "both")
                    })
                    .map(|r| r.port.as_str())
                    .collect::<Vec<_>>();
                let set = format!("bridge_{proto}");
                script.push_str(&format!("add set inet zmpanel {set} {{ type inet_service; flags interval; auto-merge; }}\n"));
                if !ports.is_empty() {
                    script.push_str(&format!(
                        "add element inet zmpanel {set} {{ {} }}\n",
                        ports.join(", ")
                    ));
                }
                for iface in ["docker0", "br-*"] {
                    script.push_str(&format!("add rule inet zmpanel input {proto} dport @{set} iifname \"{iface}\" accept\n"));
                }
            }
        }
        for r in enabled_rules.iter().filter(|r| r.action == pass_action) {
            let verdict = if r.action == "deny" { "drop" } else { "accept" };
            let protos: Vec<&str> = match r.protocol.as_str() {
                "udp" => vec!["udp"],
                "both" => vec!["tcp", "udp"],
                _ => vec!["tcp"],
            };
            for proto in protos {
                if r.source == "bridge" {
                    if r.action == "deny" {
                        for iface in ["docker0", "br-*"] {
                            script.push_str(&format!("add rule inet zmpanel input {proto} dport {} iifname \"{iface}\" drop\n", r.port));
                        }
                    }
                    continue;
                }
                let src_clause = if r.source == "any" || r.source.is_empty() {
                    String::new()
                } else if r.source.contains(':') {
                    format!("ip6 saddr {} ", r.source)
                } else {
                    format!("ip saddr {} ", r.source)
                };
                script.push_str(&format!(
                    "add rule inet zmpanel input {}{} dport {} {}\n",
                    src_clause, proto, r.port, verdict
                ));
            }
        }
    }

    if policy == "drop" && log_port_scan {
        // Rate-limited drop log for port-scan detection without flooding low-RAM VPS dmesg/syslog
        script.push_str(
            "add rule inet zmpanel input ct state new meta l4proto { tcp, udp } limit rate 10/second burst 30 packets log prefix \"ZMPANEL_DROP: \" level info\n",
        );
    }

    script
}

pub fn sync_system_firewall(rules: &[FirewallRule], banned_ips: &[String]) -> String {
    sync_system_firewall_with_policy(
        rules,
        banned_ips,
        "accept",
        &crate::ssh_config::effective_ports(),
    )
}

/// Sync enabled firewall rules, default inbound policy, anti-lockout ports and banned IPs to native nftables (or iptables fallback).
pub fn sync_system_firewall_with_policy(
    rules: &[FirewallRule],
    banned_ips: &[String],
    default_policy: &str,
    protected_ports: &[u16],
) -> String {
    sync_system_firewall_full(rules, banned_ips, default_policy, protected_ports, false)
}

pub fn sync_system_firewall_full(
    rules: &[FirewallRule],
    banned_ips: &[String],
    default_policy: &str,
    protected_ports: &[u16],
    log_port_scan: bool,
) -> String {
    sync_system_firewall_v2(
        rules,
        banned_ips,
        default_policy,
        protected_ports,
        log_port_scan,
        &[],
        &[],
    )
}

pub fn sync_system_firewall_v2(
    rules: &[FirewallRule],
    banned_ips: &[String],
    default_policy: &str,
    protected_ports: &[u16],
    log_port_scan: bool,
    rate_rules: &[PortRateRule],
    whitelisted_ips: &[String],
) -> String {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            rules,
            banned_ips,
            default_policy,
            protected_ports,
            log_port_scan,
            rate_rules,
            whitelisted_ips,
        );
        "规则已保存到本地数据库（Linux 服务器将自动同步至原生 nftables）".to_string()
    }
    #[cfg(target_os = "linux")]
    {
        let (backend, _, _) = detect_backend();
        match backend.as_str() {
            "nftables" => sync_nftables(
                rules,
                banned_ips,
                default_policy,
                protected_ports,
                log_port_scan,
                rate_rules,
                whitelisted_ips,
            ),
            "iptables" => sync_iptables_all(
                rules,
                banned_ips,
                default_policy,
                protected_ports,
                log_port_scan,
            ),
            _ => "规则已保存到本地数据库（未检测到 nftables / iptables）".to_string(),
        }
    }
}

pub fn format_iptables_port_spec(port: &str) -> String {
    port.trim().replace('-', ":")
}

#[cfg(target_os = "linux")]
fn sync_nftables(
    rules: &[FirewallRule],
    banned_ips: &[String],
    default_policy: &str,
    protected_ports: &[u16],
    log_port_scan: bool,
    rate_rules: &[PortRateRule],
    whitelisted_ips: &[String],
) -> String {
    let script = build_nftables_script_v2(
        rules,
        banned_ips,
        default_policy,
        protected_ports,
        log_port_scan,
        rate_rules,
        whitelisted_ips,
    );

    let mut child = match Command::new("nft")
        .arg("-f")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return format!("调用 nft 失败（规则已保存至数据库）: {}", e),
    };

    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        let _ = stdin.write_all(script.as_bytes());
    }
    match child.wait_with_output() {
        Ok(out) if out.status.success() => format!(
            "已原子同步至原生 nftables (table inet zmpanel · 默认策略: {})",
            if default_policy == "drop" {
                "严格白名单 drop"
            } else {
                "宽松 accept"
            }
        ),
        Ok(out) => format!(
            "规则已保存至数据库，同步 nftables 失败: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ),
        Err(e) => format!("等待 nft 执行失败: {}", e),
    }
}

#[cfg(target_os = "linux")]
fn ensure_netfilter_chain(bin: &str, chain: &str, pos: &str) -> bool {
    let _ = Command::new(bin).args(["-N", chain]).output();
    if Command::new(bin).args(["-F", chain]).status().is_err() {
        return false;
    }
    let check = Command::new(bin)
        .args(["-C", "INPUT", "-j", chain])
        .status();
    if !matches!(check, Ok(s) if s.success()) {
        let _ = Command::new(bin)
            .args(["-I", "INPUT", pos, "-j", chain])
            .status();
    }
    true
}

#[cfg(target_os = "linux")]
fn sync_netfilter_ban_chains(banned_ips: &[String]) {
    for (bin, want_v6) in [("iptables", false), ("ip6tables", true)] {
        if !ensure_netfilter_chain(bin, "ZMPANEL_BAN", "1") {
            continue;
        }
        for ip_str in banned_ips {
            if let Ok(ip) = ip_str.parse::<IpAddr>()
                && ip.is_ipv6() == want_v6
            {
                let _ = Command::new(bin)
                    .args(["-A", "ZMPANEL_BAN", "-s", &ip.to_string(), "-j", "DROP"])
                    .status();
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn sync_iptables_all(
    rules: &[FirewallRule],
    banned_ips: &[String],
    default_policy: &str,
    protected_ports: &[u16],
    log_port_scan: bool,
) -> String {
    sync_netfilter_ban_chains(banned_ips);

    for (bin, want_v6) in [("iptables", false), ("ip6tables", true)] {
        if !ensure_netfilter_chain(bin, "ZMPANEL_RULES", "2") {
            continue;
        }
        if default_policy == "drop" {
            let _ = Command::new(bin)
                .args(["-A", "ZMPANEL_RULES", "-i", "lo", "-j", "ACCEPT"])
                .status();
            let _ = Command::new(bin)
                .args([
                    "-A",
                    "ZMPANEL_RULES",
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "ESTABLISHED,RELATED",
                    "-j",
                    "ACCEPT",
                ])
                .status();
            let icmp_proto = if want_v6 { "ipv6-icmp" } else { "icmp" };
            let _ = Command::new(bin)
                .args(["-A", "ZMPANEL_RULES", "-p", icmp_proto, "-j", "ACCEPT"])
                .status();
            for &p in protected_ports {
                if p > 0 && !has_source_allow_whitelist(rules, p) {
                    let _ = Command::new(bin)
                        .args([
                            "-A",
                            "ZMPANEL_RULES",
                            "-p",
                            "tcp",
                            "--dport",
                            &p.to_string(),
                            "-j",
                            "ACCEPT",
                        ])
                        .status();
                }
            }
        }
        let enabled_rules: Vec<&FirewallRule> = rules.iter().filter(|r| r.enabled).collect();
        for pass_action in ["deny", "allow"] {
            for r in enabled_rules.iter().filter(|r| r.action == pass_action) {
                let src_trim = r.source.trim();
                let has_src = src_trim != "bridge"
                    && !src_trim.is_empty()
                    && !src_trim.eq_ignore_ascii_case("any");
                if has_src && src_trim.contains(':') != want_v6 {
                    continue;
                }
                let target = if r.action == "deny" { "DROP" } else { "ACCEPT" };
                let protos: Vec<&str> = match r.protocol.as_str() {
                    "udp" => vec!["udp"],
                    "both" => vec!["tcp", "udp"],
                    _ => vec!["tcp"],
                };
                let port_spec = format_iptables_port_spec(&r.port);
                for proto in protos {
                    let mut args = vec![
                        "-A".to_string(),
                        "ZMPANEL_RULES".to_string(),
                        "-p".to_string(),
                        proto.to_string(),
                    ];
                    if has_src {
                        args.push("-s".to_string());
                        args.push(src_trim.to_string());
                    }
                    args.push("--dport".to_string());
                    args.push(port_spec.clone());
                    args.push("-j".to_string());
                    args.push(target.to_string());
                    if src_trim == "bridge" {
                        for iface in ["docker0", "br-+"] {
                            let _ = Command::new(bin)
                                .args(&args[..2])
                                .args(["-i", iface])
                                .args(&args[2..])
                                .status();
                        }
                    } else {
                        let _ = Command::new(bin).args(&args).status();
                    }
                }
            }
        }
        if default_policy == "drop" {
            if log_port_scan {
                let _ = Command::new(bin)
                    .args([
                        "-A",
                        "ZMPANEL_RULES",
                        "-m",
                        "conntrack",
                        "--ctstate",
                        "NEW",
                        "-m",
                        "limit",
                        "--limit",
                        "10/sec",
                        "--limit-burst",
                        "30",
                        "-j",
                        "LOG",
                        "--log-prefix",
                        "ZMPANEL_DROP: ",
                    ])
                    .status();
            }
            let _ = Command::new(bin)
                .args(["-A", "ZMPANEL_RULES", "-j", "DROP"])
                .status();
        }
    }
    format!(
        "已同步至 iptables / ip6tables (ZMPANEL_BAN + ZMPANEL_RULES · 默认策略: {})",
        default_policy
    )
}

/// Parse `ufw status` output into deduplicated zmpanel `FirewallRule` entries for zero-downtime takeover.
pub fn parse_ufw_status_rules(output: &str) -> Vec<FirewallRule> {
    let mut rules = Vec::new();
    let mut seen = HashSet::new();
    let now = Utc::now().timestamp();
    let mut in_table = false;

    for raw in output.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("--") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }

        // Split columns separated by 2+ spaces (ufw aligns To / Action / From)
        let cols: Vec<&str> = split_ufw_columns(line);
        if cols.len() < 3 {
            continue;
        }
        let to_raw = cols[0].trim();
        let action_raw = cols[1].trim().to_ascii_uppercase();
        let from_raw = cols[2].trim();

        // Only import inbound rules; ignore OUT / FWD rules
        if action_raw.contains("OUT") || action_raw.contains("FWD") {
            continue;
        }
        let (action, remark) = if action_raw.starts_with("ALLOW") {
            ("allow", "从 UFW 接管自动导入")
        } else if action_raw.starts_with("LIMIT") {
            ("allow", "从 UFW LIMIT 接管自动导入（防爆破由安全中心接管）")
        } else if action_raw.starts_with("DENY") || action_raw.starts_with("REJECT") {
            ("deny", "从 UFW 接管自动导入")
        } else {
            continue;
        };

        // Strip trailing ` (v6)` suffix; inet zmpanel handles IPv4+IPv6 natively in one rule
        let to_clean = to_raw.strip_suffix("(v6)").unwrap_or(to_raw).trim();
        let from_clean = from_raw.strip_suffix("(v6)").unwrap_or(from_raw).trim();
        let source = if from_clean.eq_ignore_ascii_case("Anywhere") || from_clean.is_empty() {
            "any".to_string()
        } else {
            match validate_ip_or_cidr(from_clean) {
                Ok(v) => v,
                Err(_) => continue,
            }
        };

        let expanded = expand_ufw_target(to_clean);
        for (port, protocol) in expanded {
            let key = (
                port.clone(),
                protocol.clone(),
                action.to_string(),
                source.clone(),
            );
            if seen.insert(key) {
                rules.push(FirewallRule {
                    id: Uuid::new_v4().to_string(),
                    port,
                    protocol,
                    action: action.to_string(),
                    source: source.clone(),
                    remark: remark.to_string(),
                    enabled: true,
                    created_at: now,
                });
            }
        }
    }

    rules
}

fn split_ufw_columns(line: &str) -> Vec<&str> {
    let mut cols = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut start = 0;
    while i < bytes.len() {
        if bytes[i] == b' ' {
            let mut j = i;
            while j < bytes.len() && bytes[j] == b' ' {
                j += 1;
            }
            if j - i >= 2 {
                let piece = line[start..i].trim();
                if !piece.is_empty() {
                    cols.push(piece);
                }
                start = j;
                i = j;
                continue;
            }
        }
        i += 1;
    }
    let tail = line[start..].trim();
    if !tail.is_empty() {
        cols.push(tail);
    }
    cols
}

fn expand_ufw_target(target: &str) -> Vec<(String, String)> {
    expand_ufw_target_with_profiles_dir(target, Path::new("/etc/ufw/applications.d"))
}

pub fn expand_ufw_target_with_profiles_dir(
    target: &str,
    profiles_dir: &Path,
) -> Vec<(String, String)> {
    let t = target.trim();
    if t.is_empty() {
        return vec![];
    }

    // Well-known UFW application profile names (Debian / Ubuntu)
    let known: Option<&[(&str, &str)]> = match t.to_ascii_lowercase().as_str() {
        "openssh" | "ssh" => Some(&[("22", "tcp")]),
        "nginx http" | "http" | "apache" | "www" => Some(&[("80", "tcp")]),
        "nginx https" | "https" | "apache secure" | "www secure" => Some(&[("443", "tcp")]),
        "nginx full" | "apache full" | "www full" | "caddy" => {
            Some(&[("80", "tcp"), ("443", "tcp")])
        }
        "dns" | "bind9" => Some(&[("53", "both")]),
        "postgresql" => Some(&[("5432", "tcp")]),
        "mysql" | "mariadb" => Some(&[("3306", "tcp")]),
        "redis" => Some(&[("6379", "tcp")]),
        "smtp" | "postfix" => Some(&[("25", "tcp")]),
        "mail submission" | "postfix submission" => Some(&[("587", "tcp")]),
        "imap" | "dovecot imap" => Some(&[("143", "tcp")]),
        "imaps" | "dovecot secure imap" => Some(&[("993", "tcp")]),
        "pop3" | "dovecot pop3" => Some(&[("110", "tcp")]),
        "wireguard" => Some(&[("51820", "udp")]),
        _ => None,
    };
    if let Some(pairs) = known {
        return pairs
            .iter()
            .map(|(p, pr)| ((*p).to_string(), (*pr).to_string()))
            .collect();
    }

    // Parse explicit port/range specs first (e.g. `80/tcp`, `8000:8010/udp`, `80,443/tcp`, `11010`)
    let direct = parse_ufw_ports_spec(t);
    if !direct.is_empty() {
        return direct;
    }

    // Fallback: inspect `/etc/ufw/applications.d/*` INI profiles for custom app names (e.g. `Samba`, `MOSH`, etc.)
    resolve_ufw_app_profile(t, profiles_dir).unwrap_or_default()
}

fn parse_ufw_ports_spec(spec: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for segment in spec.split('|') {
        let seg = segment.trim();
        if seg.is_empty() {
            continue;
        }
        let (port_part, proto) = if let Some((p, pr)) = seg.rsplit_once('/') {
            let p_low = pr.trim().to_ascii_lowercase();
            let norm_pr = match p_low.as_str() {
                "tcp" => "tcp",
                "udp" => "udp",
                _ => continue,
            };
            (p.trim(), norm_pr.to_string())
        } else {
            (seg, "both".to_string())
        };

        for item in port_part.split(',') {
            let norm = item.trim().replace(':', "-");
            if let Ok((_, _, valid_port)) = validate_port_spec(&norm) {
                out.push((valid_port, proto.clone()));
            }
        }
    }
    out
}

/// Resolve a UFW application profile name (e.g. `Apache Full`, `Samba`, `CustomApp`) from `/etc/ufw/applications.d/`.
pub fn resolve_ufw_app_profile(
    app_name: &str,
    profiles_dir: &Path,
) -> Option<Vec<(String, String)>> {
    let rd = fs::read_dir(profiles_dir).ok()?;
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Ok(content) = fs::read_to_string(&p) else {
            continue;
        };
        let mut matched_section = false;
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                let sec = line[1..line.len() - 1].trim();
                matched_section = sec.eq_ignore_ascii_case(app_name);
                continue;
            }
            if matched_section
                && let Some((k, v)) = line.split_once('=')
                && k.trim().eq_ignore_ascii_case("ports")
            {
                let parsed = parse_ufw_ports_spec(v.trim());
                if !parsed.is_empty() {
                    return Some(parsed);
                }
            }
        }
    }
    None
}

/// Parse `firewall-cmd --list-ports` and `--list-services` into zmpanel rules.
pub fn parse_firewalld_rules(ports_out: &str, services_out: &str) -> Vec<FirewallRule> {
    let mut rules = Vec::new();
    let mut seen = HashSet::new();
    let now = Utc::now().timestamp();

    let mut push_one = |port: String, protocol: String| {
        if seen.insert((port.clone(), protocol.clone())) {
            rules.push(FirewallRule {
                id: Uuid::new_v4().to_string(),
                port,
                protocol,
                action: "allow".to_string(),
                source: "any".to_string(),
                remark: "从 firewalld 接管自动导入".to_string(),
                enabled: true,
                created_at: now,
            });
        }
    };

    for tok in ports_out.split_whitespace() {
        for (p, pr) in expand_ufw_target(tok) {
            push_one(p, pr);
        }
    }
    for svc in services_out.split_whitespace() {
        match svc.trim().to_ascii_lowercase().as_str() {
            "ssh" => push_one("22".to_string(), "tcp".to_string()),
            "http" => push_one("80".to_string(), "tcp".to_string()),
            "https" => push_one("443".to_string(), "tcp".to_string()),
            _ => {}
        }
    }
    rules
}

/// Zero-downtime takeover from conflicting UFW / firewalld to pure native `zmpanel` nftables:
/// 1. Parse and import existing allowed/denied ports + guarantee SSH & panel ports in DB
/// 2. Switch zmpanel default inbound policy to strict whitelist (`drop`) and atomically apply `table inet zmpanel` FIRST
/// 3. Disable & stop UFW / firewalld cleanly so only `table inet zmpanel` remains (zero exposure window, Docker untouched)
/// 4. Re-sync `table inet zmpanel` to guarantee final state
pub fn takeover_conflicting_firewall(
    db: &Database,
    panel_port: u16,
    banned_ips: &[String],
) -> Result<String, AppError> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (db, panel_port, banned_ips);
        return Err(AppError::BadRequest(
            "防火墙接管仅支持 Linux 服务器".to_string(),
        ));
    }

    #[cfg(target_os = "linux")]
    {
        let (backend, _, _) = detect_backend();
        if backend != "nftables" && backend != "iptables" {
            return Err(AppError::BadRequest(
                "系统尚未安装 nftables 或 iptables，无法接管防火墙，请先安装 nftables".to_string(),
            ));
        }

        let (conflict, _) = detect_conflict_firewall();
        let mut imported_rules: Vec<FirewallRule> = Vec::new();

        if conflict == "ufw" {
            if let Ok(out) = Command::new("ufw").arg("status").output()
                && out.status.success()
            {
                let txt = String::from_utf8_lossy(&out.stdout);
                imported_rules = parse_ufw_status_rules(&txt);
            }
        } else if conflict == "firewalld" {
            let ports = Command::new("firewall-cmd")
                .arg("--list-ports")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                .unwrap_or_default();
            let svcs = Command::new("firewall-cmd")
                .arg("--list-services")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                .unwrap_or_default();
            imported_rules = parse_firewalld_rules(&ports, &svcs);
        }

        // Always guarantee SSH port and Panel port are covered, WITHOUT overriding explicit source-IP whitelists.
        let now = Utc::now().timestamp();
        let ssh_ports = crate::ssh_config::effective_ports();
        let existing = db
            .list_firewall_rules()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let mut combined_check = existing.clone();
        combined_check.extend(imported_rules.iter().cloned());
        let labeled = ssh_ports
            .iter()
            .map(|p| (*p, "SSH 端口 (防自锁)"))
            .chain(std::iter::once((panel_port, "zmpanel 面板端口 (防自锁)")));
        for (p, label) in labeled {
            if !has_source_allow_whitelist(&combined_check, p) {
                imported_rules.push(FirewallRule {
                    id: Uuid::new_v4().to_string(),
                    port: p.to_string(),
                    protocol: "tcp".to_string(),
                    action: "allow".to_string(),
                    source: "any".to_string(),
                    remark: label.to_string(),
                    enabled: true,
                    created_at: now,
                });
            }
        }

        // Deduplicate against existing rules in DB
        let mut existing_keys: HashSet<(String, String, String, String)> = existing
            .iter()
            .map(|r| {
                (
                    r.port.clone(),
                    r.protocol.clone(),
                    r.action.clone(),
                    r.source.clone(),
                )
            })
            .collect();

        let mut added_ports = Vec::new();
        for r in imported_rules {
            let key = (
                r.port.clone(),
                r.protocol.clone(),
                r.action.clone(),
                r.source.clone(),
            );
            if existing_keys.insert(key) {
                let label = if r.source != "any" {
                    format!("{}/{} ({})", r.port, r.protocol, r.source)
                } else {
                    format!("{}/{}", r.port, r.protocol)
                };
                added_ports.push(label);
                db.upsert_firewall_rule(&r)
                    .map_err(|e| AppError::Internal(e.to_string()))?;
            }
        }

        // Step 2: Enable strict whitelist (`drop`) and atomically apply `table inet zmpanel` BEFORE disabling UFW
        save_default_policy(db, "drop")?;
        let all_rules = db
            .list_firewall_rules()
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let mut protected = ssh_ports;
        if !protected.contains(&panel_port) {
            protected.push(panel_port);
        }
        let sec_cfg = db
            .get_setting("security_engine_config")
            .ok()
            .flatten()
            .and_then(|s| serde_json::from_str::<zmpanel_core::SecurityConfig>(&s).ok())
            .unwrap_or_default();
        let log_port_scan = sec_cfg.enabled && sec_cfg.port_scan_enabled;
        let rate_rules: &[PortRateRule] = if sec_cfg.enabled && sec_cfg.port_rate_guard_enabled {
            &sec_cfg.port_rate_rules
        } else {
            &[]
        };
        let whitelist_ips: Vec<String> = db
            .list_security_whitelist()
            .unwrap_or_default()
            .into_iter()
            .map(|w| w.ip)
            .collect();
        let pre_sync = sync_system_firewall_v2(
            &all_rules,
            banned_ips,
            "drop",
            &protected,
            log_port_scan,
            rate_rules,
            &whitelist_ips,
        );
        if pre_sync.contains("失败") {
            return Err(AppError::Internal(format!(
                "下发 zmpanel 原生防火墙失败，已中止接管以防断网: {}",
                pre_sync
            )));
        }

        // Step 3: Cleanly disable conflicting frontend (preserves Docker chains)
        let mut stopped_label = String::new();
        if conflict == "ufw" {
            let out = Command::new("ufw").args(["--force", "disable"]).output();
            let _ = Command::new("systemctl")
                .args(["disable", "--now", "ufw"])
                .output();
            let _ = Command::new("rc-service").args(["ufw", "stop"]).output();
            let _ = Command::new("rc-update")
                .args(["del", "ufw", "default"])
                .output();
            if let Ok(o) = out
                && !o.status.success()
            {
                return Err(AppError::Internal(format!(
                    "停用 UFW 失败: {}",
                    String::from_utf8_lossy(&o.stderr).trim()
                )));
            }
            stopped_label = "已停用并禁用 UFW".to_string();
        } else if conflict == "firewalld" {
            let out = Command::new("systemctl")
                .args(["disable", "--now", "firewalld"])
                .output();
            if let Ok(o) = out
                && !o.status.success()
            {
                return Err(AppError::Internal(format!(
                    "停用 firewalld 失败: {}",
                    String::from_utf8_lossy(&o.stderr).trim()
                )));
            }
            stopped_label = "已停用并禁用 firewalld".to_string();
        }

        // Step 4: Final atomic re-sync to guarantee clean state
        let final_sync = sync_system_firewall_v2(
            &all_rules,
            banned_ips,
            "drop",
            &protected,
            log_port_scan,
            rate_rules,
            &whitelist_ips,
        );
        Ok(format!(
            "接管成功！{}，导入 {} 条规则（{}），并已切换至严格白名单模式 (policy drop)。{}",
            if stopped_label.is_empty() {
                "已启用 zmpanel 独立管控"
            } else {
                &stopped_label
            },
            added_ports.len(),
            if added_ports.is_empty() {
                "已有规则完整保留".to_string()
            } else {
                added_ports.join(", ")
            },
            final_sync
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_safe_nftables_script_for_drop_and_accept_policies() {
        let rules = vec![
            FirewallRule {
                id: "1".into(),
                port: "11010".into(),
                protocol: "both".into(),
                action: "allow".into(),
                source: "any".into(),
                remark: "EasyTier".into(),
                enabled: true,
                created_at: 0,
            },
            FirewallRule {
                id: "2".into(),
                port: "8000-8010".into(),
                protocol: "tcp".into(),
                action: "deny".into(),
                source: "10.0.0.0/8".into(),
                remark: "Block internal range".into(),
                enabled: true,
                created_at: 0,
            },
        ];
        let bans = vec!["198.51.100.7".to_string(), "2001:db8::9".to_string()];

        let drop_script =
            build_nftables_script_with_options(&rules, &bans, "drop", &[22, 8443], true);
        assert!(drop_script.contains("policy drop;"));
        assert!(drop_script.contains("iifname \"lo\" accept"));
        assert!(drop_script.contains("iifname \"docker0\" accept"));
        assert!(drop_script.contains("iifname \"br-*\" accept"));
        assert!(drop_script.contains("ct state established,related accept"));
        assert!(drop_script.contains("ip saddr @banned_v4 drop"));
        assert!(drop_script.contains("ip6 saddr @banned_v6 drop"));
        assert!(drop_script.contains("tcp dport 22 accept"));
        assert!(drop_script.contains("tcp dport 8443 accept"));
        assert!(drop_script.contains("tcp dport 11010 accept"));
        assert!(drop_script.contains("udp dport 11010 accept"));
        assert!(drop_script.contains("log prefix \"ZMPANEL_DROP: \""));
        // Explicit deny rule must appear before allow rules
        let pos_deny = drop_script
            .find("ip saddr 10.0.0.0/8 tcp dport 8000-8010 drop")
            .unwrap();
        let pos_allow = drop_script.find("tcp dport 11010 accept").unwrap();
        let pos_log = drop_script.find("log prefix \"ZMPANEL_DROP: \"").unwrap();
        assert!(pos_deny < pos_allow);
        assert!(pos_allow < pos_log);

        let accept_script =
            build_nftables_script_with_options(&rules, &bans, "accept", &[22, 8443], true);
        assert!(accept_script.contains("policy accept;"));
        assert!(!accept_script.contains("ip protocol icmp accept"));
        assert!(!accept_script.contains("ZMPANEL_DROP:"));
    }

    #[test]
    fn parses_ufw_status_and_detects_external_drop_tables() {
        let ufw_out = r#"
Status: active

To                         Action      From
--                         ------      ----
22/tcp                     LIMIT IN    Anywhere
80/tcp                     ALLOW       Anywhere
443/tcp                    ALLOW       Anywhere
8443/tcp                   ALLOW       Anywhere
3478/udp                   ALLOW       Anywhere
11010                      ALLOW       Anywhere
8000:8010/tcp              ALLOW       10.0.0.0/8
3306/tcp                   DENY        Anywhere
Apache Full                ALLOW       Anywhere
22/tcp (v6)                LIMIT IN    Anywhere (v6)
80/tcp (v6)                ALLOW       Anywhere (v6)
53                         ALLOW OUT   Anywhere
"#;
        let parsed = parse_ufw_status_rules(ufw_out);
        assert_eq!(parsed.len(), 8);
        assert!(
            parsed
                .iter()
                .any(|r| r.port == "22" && r.protocol == "tcp" && r.action == "allow")
        );
        assert!(
            parsed
                .iter()
                .any(|r| r.port == "3478" && r.protocol == "udp" && r.action == "allow")
        );
        assert!(
            parsed
                .iter()
                .any(|r| r.port == "11010" && r.protocol == "both" && r.action == "allow")
        );
        assert!(
            parsed
                .iter()
                .any(|r| r.port == "8000-8010" && r.source == "10.0.0.0/8")
        );
        assert!(
            parsed
                .iter()
                .any(|r| r.port == "3306" && r.action == "deny")
        );
        assert!(!parsed.iter().any(|r| r.port == "53")); // OUT rule ignored

        // Verify custom /etc/ufw/applications.d INI profile resolution
        let tmp_apps = tempfile::tempdir().unwrap();
        fs::write(
            tmp_apps.path().join("custom-app"),
            "[MyCustomApp]\ntitle=Demo\nports=9000,9001:9005/tcp|9100/udp\n",
        )
        .unwrap();
        let custom_ports = expand_ufw_target_with_profiles_dir("MyCustomApp", tmp_apps.path());
        assert_eq!(
            custom_ports,
            vec![
                ("9000".to_string(), "tcp".to_string()),
                ("9001-9005".to_string(), "tcp".to_string()),
                ("9100".to_string(), "udp".to_string()),
            ]
        );

        let ruleset = r#"
table ip filter {
    chain INPUT {
        type filter hook input priority filter; policy drop;
        jump ufw-before-input
    }
}
table inet zmpanel {
    chain input {
        type filter hook input priority 0; policy accept;
        tcp dport 11010 accept
    }
}
table ip6 filter {
    chain INPUT {
        type filter hook input priority filter; policy drop;
    }
}
"#;
        let ext = detect_external_drop_input_tables(ruleset);
        assert_eq!(ext, vec!["table ip filter", "table ip6 filter"]);
    }

    #[test]
    fn strict_default_has_no_unconditional_bridge_accept() {
        let script = build_nftables_script(&[], &[], "drop", &[22]);
        assert!(!script.contains("add element inet zmpanel bridge_"));
        let service = FirewallRule {
            id: "db".into(),
            port: "5432".into(),
            source: "bridge".into(),
            enabled: true,
            action: "allow".into(),
            protocol: "tcp".into(),
            remark: String::new(),
            created_at: 0,
        };
        let mut deny = service.clone();
        deny.source = "10.0.0.0/8".into();
        deny.action = "deny".into();
        let rules = build_nftables_script(&[deny, service], &[], "drop", &[22]);
        assert!(rules.contains("add element inet zmpanel bridge_tcp { 5432 }"));
        assert!(!rules.contains("add element inet zmpanel bridge_udp"));
        assert!(
            rules.find("tcp dport 5432 drop").unwrap()
                < rules.find("tcp dport @bridge_tcp").unwrap()
        );
        for iface in ["docker0", "br-*"] {
            assert!(!script.contains(&format!("input iifname \"{iface}\" accept")));
        }
    }

    #[test]
    fn preserves_ssh_source_whitelist_and_adds_port_rate_limits() {
        let ssh_wl = FirewallRule {
            id: "ssh-1".into(),
            port: "22".into(),
            protocol: "tcp".into(),
            action: "allow".into(),
            source: "198.51.100.10".into(),
            remark: "Home".into(),
            enabled: true,
            created_at: 0,
        };
        let rr = PortRateRule {
            id: "rl-rdp".into(),
            port: "33389".into(),
            protocol: "both".into(),
            max_conns_per_min: 6,
            burst: 8,
            ban_minutes: 60,
            remark: "RDP".into(),
            enabled: true,
        };
        let wl = vec!["198.51.100.10".to_string(), "2001:db8::1".to_string()];

        let s = build_nftables_script_v2(&[ssh_wl], &[], "drop", &[22, 18080], true, &[rr], &wl);
        // Port 22 has an explicit source-IP whitelist -> must NOT emit unconditional accept
        assert!(!s.contains("input tcp dport 22 accept"));
        assert!(s.contains("ip saddr 198.51.100.10 tcp dport 22 accept"));
        // Port 18080 has no source whitelist -> still emits anti-lockout accept
        assert!(s.contains("input tcp dport 18080 accept"));
        // Dynamic rate-limit rules and whitelist exemption emitted
        assert!(s.contains("add element inet zmpanel rate_wl_v4 { 198.51.100.10 }"));
        assert!(s.contains("add element inet zmpanel rate_wl_v6 { 2001:db8::1 }"));
        assert!(s.contains("ip saddr != @rate_wl_v4 ip saddr @ratelimit_v4 drop"));
        assert!(s.contains(
            "tcp dport 33389 ct state new meter rl_v4_0_tcp { ip saddr limit rate over 6/minute burst 8 packets } add @ratelimit_v4 { ip saddr timeout 60m }"
        ));
        assert!(s.contains("udp dport 33389 ct state new meter rl_v4_0_udp"));
    }
}
