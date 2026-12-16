//! sshd 配置的读取与加固写入。
//!
//! sshd 的配置语义（`man sshd_config`）：
//! - 按出现顺序处理，`Include` 原地展开；大多数指令**第一次出现的值生效**；
//! - `Port` / `ListenAddress` 可重复出现，所有值累加（都会监听）；
//! - `Match` 之后的指令只对匹配的连接生效，直到下一个 `Match` 或文件结束。
//!
//! Debian 12 / Ubuntu 22.04+ 在主配置第一行 `Include /etc/ssh/sshd_config.d/*.conf`，
//! 云镜像常带 `50-cloud-init.conf`（`PasswordAuthentication yes`），只改主配置里的同名行不会生效。
//! 因此这里：读取以 `sshd -T`（实际生效值）为准；写入时把托管块放在主配置**最前面**压过所有
//! drop-in，并注释掉其余全局 `Port` 行；写完用 `sshd -t` 校验、`sshd -T` 回读核对，
//! 按「套接字激活 / 普通服务」分别生效，最后探测新端口是否真的在监听。

// 写入相关逻辑只在 Linux 上执行；Windows 开发构建只用到读取部分
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;
#[cfg(target_os = "linux")]
use std::time::Duration;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use zmpanel_core::{AppError, FirewallRule, SshHardeningStatus};

use crate::state::AppState;

pub const SSHD_CONFIG: &str = "/etc/ssh/sshd_config";
#[cfg(target_os = "linux")]
const SSHD_DROPIN_DIR: &str = "/etc/ssh/sshd_config.d";
const MANAGED_BEGIN: &str = "# >>> zmpanel SSH 加固（面板托管，置于文件最前以优先生效）>>>";
const MANAGED_BEGIN_TAG: &str = "# >>> zmpanel";
const MANAGED_END: &str = "# <<< zmpanel SSH 加固 <<<";
const MANAGED_END_TAG: &str = "# <<< zmpanel";
/// 被托管块取代的原有全局指令以此前缀注释保留，便于人工比对
const DISABLED_PREFIX: &str = "#[zmpanel] ";
const MANAGED_KEYS: [&str; 4] = [
    "port",
    "passwordauthentication",
    "permitrootlogin",
    "pubkeyauthentication",
];

/// 可能导致失联的改动生效后，需在此时间内确认，否则自动回滚。
pub const CONFIRM_WINDOW_SECS: i64 = 180;
const SETTING_PENDING: &str = "ssh_hardening_pending";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshSettings {
    pub ports: Vec<u16>,
    pub password_auth: bool,
    pub permit_root_login: String,
    pub pubkey_auth: bool,
}

impl Default for SshSettings {
    /// OpenSSH 7.0+ 的内置默认值
    fn default() -> Self {
        Self {
            ports: vec![22],
            password_auth: true,
            permit_root_login: "prohibit-password".to_string(),
            pubkey_auth: true,
        }
    }
}

impl SshSettings {
    fn summary(&self) -> String {
        format!(
            "端口 {}，密码登录{}，公钥登录{}，Root 登录 {}",
            join_ports(&self.ports),
            if self.password_auth { "开" } else { "关" },
            if self.pubkey_auth { "开" } else { "关" },
            self.permit_root_login
        )
    }
}

pub fn join_ports(ports: &[u16]) -> String {
    ports
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join("/")
}

fn yes_no(v: bool) -> &'static str {
    if v { "yes" } else { "no" }
}

/// `sshd -T` 在旧版本里把 prohibit-password 输出为 without-password
fn normalize_root_login(v: &str) -> String {
    let v = v.to_ascii_lowercase();
    if v == "without-password" {
        "prohibit-password".to_string()
    } else {
        v
    }
}

/// 拆出一行配置的关键字（小写）和值；注释、空行返回 None。支持 `Key value` 与 `Key=value`。
fn split_directive(line: &str) -> Option<(String, String)> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    let end = t
        .find(|c: char| c.is_whitespace() || c == '=')
        .unwrap_or(t.len());
    let key = t[..end].to_ascii_lowercase();
    let rest = t[end..].trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim();
    let value = rest
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_matches('"')
        .to_string();
    Some((key, value))
}

/// 解析 `sshd -T` 输出（全部是展开、去重后的实际生效值，关键字小写）。
fn parse_sshd_t(out: &str) -> Option<SshSettings> {
    let mut s = SshSettings {
        ports: Vec::new(),
        ..Default::default()
    };
    let mut seen_any = false;
    let mut listeners = Vec::new();
    for line in out.lines() {
        let Some((k, v)) = split_directive(line) else {
            continue;
        };
        seen_any = true;
        match k.as_str() {
            "port" => {
                if let Ok(p) = v.parse::<u16>()
                    && !s.ports.contains(&p)
                {
                    s.ports.push(p);
                }
            }
            "listenaddress" => {
                if let Ok(addr) = v.parse::<std::net::SocketAddr>()
                    && !listeners.contains(&addr.port())
                {
                    listeners.push(addr.port());
                }
            }
            "passwordauthentication" => s.password_auth = v.eq_ignore_ascii_case("yes"),
            "pubkeyauthentication" => s.pubkey_auth = v.eq_ignore_ascii_case("yes"),
            "permitrootlogin" => s.permit_root_login = normalize_root_login(&v),
            _ => {}
        }
    }
    if !seen_any {
        return None;
    }
    if !listeners.is_empty() {
        s.ports = listeners;
    } else if s.ports.is_empty() {
        s.ports.push(22);
    }
    Some(s)
}

/// 无法运行 `sshd -T` 时（非 root、缺 sshd 等），按 sshd 规则直接解析配置文件。
struct FileParser {
    ports: Vec<u16>,
    password_auth: Option<bool>,
    pubkey_auth: Option<bool>,
    permit_root_login: Option<String>,
    in_match: bool,
}

impl FileParser {
    fn parse(main: &Path) -> Option<SshSettings> {
        let content = fs::read_to_string(main).ok()?;
        let mut p = FileParser {
            ports: Vec::new(),
            password_auth: None,
            pubkey_auth: None,
            permit_root_login: None,
            in_match: false,
        };
        p.feed(main.parent().unwrap_or(Path::new("/")), &content, 0);
        let d = SshSettings::default();
        Some(SshSettings {
            ports: if p.ports.is_empty() { d.ports } else { p.ports },
            password_auth: p.password_auth.unwrap_or(d.password_auth),
            pubkey_auth: p.pubkey_auth.unwrap_or(d.pubkey_auth),
            permit_root_login: p.permit_root_login.unwrap_or(d.permit_root_login),
        })
    }

    fn feed(&mut self, base: &Path, content: &str, depth: usize) {
        for line in content.lines() {
            let Some((k, v)) = split_directive(line) else {
                continue;
            };
            if k == "match" {
                self.in_match = true;
                continue;
            }
            if self.in_match {
                continue;
            }
            match k.as_str() {
                "include" if depth < 8 => {
                    for path in expand_include(base, line) {
                        if let Ok(c) = fs::read_to_string(&path) {
                            self.feed(base, &c, depth + 1);
                        }
                    }
                }
                "port" => {
                    if let Ok(port) = v.parse::<u16>()
                        && !self.ports.contains(&port)
                    {
                        self.ports.push(port);
                    }
                }
                "passwordauthentication" => {
                    self.password_auth
                        .get_or_insert(v.eq_ignore_ascii_case("yes"));
                }
                "pubkeyauthentication" => {
                    self.pubkey_auth
                        .get_or_insert(v.eq_ignore_ascii_case("yes"));
                }
                "permitrootlogin" => {
                    self.permit_root_login
                        .get_or_insert_with(|| normalize_root_login(&v));
                }
                _ => {}
            }
        }
    }
}

/// 展开 `Include` 的参数（可多个，相对路径基于 /etc/ssh，文件名部分支持 `*` / `?` 通配），按文件名排序。
fn expand_include(base: &Path, line: &str) -> Vec<PathBuf> {
    let t = line.trim();
    let args = t
        .find(|c: char| c.is_whitespace() || c == '=')
        .map(|i| t[i..].trim_start_matches(|c: char| c.is_whitespace() || c == '='))
        .unwrap_or("");
    let mut out = Vec::new();
    for pat in args.split_whitespace() {
        let pat = pat.trim_matches('"');
        let full = if Path::new(pat).is_absolute() {
            PathBuf::from(pat)
        } else {
            base.join(pat)
        };
        let (Some(dir), Some(name)) = (full.parent(), full.file_name().and_then(|n| n.to_str()))
        else {
            continue;
        };
        if !name.contains(['*', '?']) {
            out.push(full.clone());
            continue;
        }
        let Ok(rd) = fs::read_dir(dir) else {
            continue;
        };
        let mut matched: Vec<PathBuf> = rd
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| wildcard_match(name, n))
            })
            .map(|e| e.path())
            .collect();
        matched.sort();
        out.extend(matched);
    }
    out
}

fn wildcard_match(pattern: &str, name: &str) -> bool {
    fn rec(p: &[u8], n: &[u8]) -> bool {
        match (p.first(), n.first()) {
            (None, None) => true,
            (Some(b'*'), _) => rec(&p[1..], n) || (!n.is_empty() && rec(p, &n[1..])),
            (Some(b'?'), Some(_)) => rec(&p[1..], &n[1..]),
            (Some(a), Some(b)) if a == b => rec(&p[1..], &n[1..]),
            _ => false,
        }
    }
    // 与 glob 一致：通配符不匹配以 . 开头的隐藏文件
    !name.starts_with('.') && rec(pattern.as_bytes(), name.as_bytes())
}

/// 生成新的主配置：托管块置于最前；原有全局（Match 之前）的托管指令注释掉；Match 块原样保留。
fn render_main_config(orig: &str, s: &SshSettings) -> String {
    let mut out: Vec<String> = Vec::new();
    out.push(MANAGED_BEGIN.to_string());
    for p in &s.ports {
        out.push(format!("Port {}", p));
    }
    out.push(format!(
        "PasswordAuthentication {}",
        yes_no(s.password_auth)
    ));
    out.push(format!("PermitRootLogin {}", s.permit_root_login));
    out.push(format!("PubkeyAuthentication {}", yes_no(s.pubkey_auth)));
    out.push(MANAGED_END.to_string());

    let mut in_managed = false;
    let mut in_match = false;
    for line in orig.lines() {
        let t = line.trim();
        if t.starts_with(MANAGED_BEGIN_TAG) {
            in_managed = true;
            continue;
        }
        if in_managed {
            if t.starts_with(MANAGED_END_TAG) {
                in_managed = false;
            }
            continue;
        }
        match split_directive(line) {
            Some((k, _)) if k == "match" => {
                in_match = true;
                out.push(line.to_string());
            }
            Some((k, _)) if !in_match && MANAGED_KEYS.contains(&k.as_str()) => {
                out.push(format!("{}{}", DISABLED_PREFIX, line.trim_start()));
            }
            _ => out.push(line.to_string()),
        }
    }
    out.join("\n") + "\n"
}

/// drop-in 文件里的全局 `Port` 会与托管块的端口累加监听，必须注释掉；无需改动时返回 None。
fn disable_port_lines(content: &str) -> Option<String> {
    let mut changed = false;
    let mut in_match = false;
    let lines: Vec<String> = content
        .lines()
        .map(|line| match split_directive(line) {
            Some((k, _)) if k == "match" => {
                in_match = true;
                line.to_string()
            }
            Some((k, _)) if !in_match && k == "port" => {
                changed = true;
                format!("{}{}", DISABLED_PREFIX, line.trim_start())
            }
            _ => line.to_string(),
        })
        .collect();
    changed.then(|| lines.join("\n") + "\n")
}

/// 收紧了认证或改了端口——这类改动配错会把自己锁在外面，需要确认。
fn is_risky_change(old: &SshSettings, new: &SshSettings) -> bool {
    fn root_rank(v: &str) -> u8 {
        match v {
            "yes" => 2,
            "no" => 0,
            _ => 1,
        }
    }
    old.ports != new.ports
        || (old.password_auth && !new.password_auth)
        || (old.pubkey_auth && !new.pubkey_auth)
        || root_rank(&new.permit_root_login) < root_rank(&old.permit_root_login)
}

// ---------- 读取 ----------

#[cfg(target_os = "linux")]
fn sshd_bin() -> PathBuf {
    ["/usr/sbin/sshd", "/usr/local/sbin/sshd", "/sbin/sshd"]
        .iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
        .unwrap_or_else(|| PathBuf::from("sshd"))
}

/// 运行 `sshd <flag>`。Debian/Ubuntu 的 sshd 要求特权分离目录 /run/sshd 存在，
/// 套接字激活或 sshd 尚未启动过时它可能不存在（systemd 单元里由 RuntimeDirectory 创建），这里同样补建。
#[cfg(target_os = "linux")]
fn run_sshd(flag: &str) -> Result<std::process::Output, AppError> {
    if Path::new("/run").is_dir() && !Path::new("/run/sshd").exists() {
        // 建不了时 sshd 自己会报出具体原因，由下面的输出带回
        let _ = fs::create_dir_all("/run/sshd");
    }
    Command::new(sshd_bin()).arg(flag).output().map_err(|e| {
        AppError::BadRequest(format!(
            "无法执行 sshd {}（未安装 openssh-server？）: {}",
            flag, e
        ))
    })
}

fn read_configured() -> Option<(SshSettings, &'static str)> {
    #[cfg(target_os = "linux")]
    if let Ok(out) = run_sshd("-T")
        && out.status.success()
        && let Some(s) = parse_sshd_t(&String::from_utf8_lossy(&out.stdout))
    {
        return Some((s, "sshd -T（实际生效值）"));
    }
    FileParser::parse(Path::new(SSHD_CONFIG)).map(|s| (s, "配置文件解析（含 Include）"))
}

/// 套接字激活时端口由 systemd 持有，可能由独立的 ssh.socket.d 配置覆盖。
fn active_socket_ports(report: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    if !report.lines().any(|line| line == "ActiveState=active") {
        return ports;
    }
    for listen in report
        .lines()
        .filter_map(|line| line.strip_prefix("Listen="))
    {
        let parts: Vec<_> = listen.split_whitespace().collect();
        for pair in parts.windows(2) {
            if pair[1] == "(Stream)"
                && let Ok(addr) = pair[0].parse::<std::net::SocketAddr>()
                && addr.port() != 0
                && !ports.contains(&addr.port())
            {
                ports.push(addr.port());
            }
        }
    }
    ports
}

fn socket_ports() -> Vec<u16> {
    #[cfg(target_os = "linux")]
    if Path::new("/run/systemd/system").is_dir()
        && let Ok(out) = Command::new("systemctl")
            .args(["show", "--property=ActiveState,Listen", "ssh.socket"])
            .output()
        && out.status.success()
    {
        return active_socket_ports(&String::from_utf8_lossy(&out.stdout));
    }
    Vec::new()
}

/// 当前实际生效的 SSH 设置及其来源。
pub fn read_effective() -> Option<(SshSettings, &'static str)> {
    let (mut settings, source) = read_configured()?;
    let ports = socket_ports();
    if ports.is_empty() {
        return Some((settings, source));
    }
    settings.ports = ports;
    Some((settings, "ssh.socket 监听端口与 sshd 登录配置"))
}

/// 当前 SSH 监听端口（防火墙防自锁用）；读不到配置时为 22。
pub fn effective_ports() -> Vec<u16> {
    let ports = socket_ports();
    if !ports.is_empty() {
        return ports;
    }
    read_configured()
        .map(|(s, _)| s.ports)
        .unwrap_or_else(|| vec![22])
}

/// 从 `sshd -T` 的 `listenaddress` 行得出本机可探测的地址：通配地址换成回环。
fn listen_probe_addrs(sshd_t: &str, port: u16) -> Vec<std::net::SocketAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    let mut out: Vec<SocketAddr> = sshd_t
        .lines()
        .filter_map(split_directive)
        .filter(|(k, _)| k == "listenaddress")
        .filter_map(|(_, v)| v.parse::<SocketAddr>().ok())
        .filter(|a| a.port() == port)
        .map(|a| match a.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            IpAddr::V6(ip) if ip.is_unspecified() => SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
            _ => a,
        })
        .collect();
    out.dedup();
    if out.is_empty() {
        out = vec![
            SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
        ];
    }
    out
}

#[cfg(target_os = "linux")]
fn socket_activated() -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", "ssh.socket"])
        .status()
        .is_ok_and(|s| s.success())
}

pub fn read_status(state: &AppState) -> Result<SshHardeningStatus, AppError> {
    let pending = load_pending(state)?;
    let (settings, source, readable) = match read_effective() {
        Some((s, src)) => (s, src.to_string(), true),
        None => (SshSettings::default(), String::new(), false),
    };
    Ok(SshHardeningStatus {
        config_path: SSHD_CONFIG.to_string(),
        readable,
        port: settings.ports.first().copied().unwrap_or(22),
        ports: settings.ports,
        password_auth: settings.password_auth,
        permit_root_login: settings.permit_root_login,
        pubkey_auth: settings.pubkey_auth,
        source,
        #[cfg(target_os = "linux")]
        socket_activated: socket_activated(),
        #[cfg(not(target_os = "linux"))]
        socket_activated: false,
        pending_deadline: pending.as_ref().map(|p| p.deadline).unwrap_or(0),
        pending_summary: pending.map(|p| p.summary).unwrap_or_default(),
    })
}

// ---------- 待确认 / 回滚 ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FileBackup {
    path: String,
    content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingChange {
    #[serde(default)]
    new_rule: Option<String>,
    id: String,
    deadline: i64,
    summary: String,
    backups: Vec<FileBackup>,
    /// 为保证回滚后旧端口可达而临时放行的防火墙规则，确认保留后删除
    rollback_rule_ids: Vec<String>,
}

fn load_pending(state: &AppState) -> Result<Option<PendingChange>, AppError> {
    state
        .db
        .get_setting(SETTING_PENDING)
        .map_err(db_error)?
        .map(|data| {
            serde_json::from_str(&data)
                .map_err(|e| AppError::Internal(format!("无法解析 SSH 待确认记录: {e}")))
        })
        .transpose()
}

/// 放行端口的防火墙规则；已存在等效规则时返回 None，否则返回新建规则的 id。
static CHANGE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
fn db_error(e: rusqlite::Error) -> AppError {
    AppError::Internal(e.to_string())
}

fn ensure_port_allowed(
    state: &AppState,
    port: u16,
    remark: &str,
) -> Result<Option<String>, AppError> {
    let port_str = port.to_string();
    let exists = state
        .db
        .list_firewall_rules()
        .map_err(db_error)?
        .iter()
        .any(|r| {
            r.enabled
                && r.action == "allow"
                && (r.protocol == "tcp" || r.protocol == "both")
                && (r.source == "any" || r.source.is_empty())
                && r.port == port_str
        });
    if exists {
        return Ok(None);
    }
    let rule = FirewallRule {
        id: uuid::Uuid::new_v4().to_string(),
        port: port_str,
        protocol: "tcp".to_string(),
        action: "allow".to_string(),
        source: "any".to_string(),
        remark: remark.to_string(),
        enabled: true,
        created_at: Utc::now().timestamp(),
    };
    state.db.upsert_firewall_rule(&rule).map_err(db_error)?;
    Ok(Some(rule.id))
}

/// 应用 SSH 加固。返回给用户的说明；需要确认的改动会进入待确认状态。
pub fn apply(
    state: &AppState,
    port: u16,
    password_auth: bool,
    permit_root_login: &str,
    pubkey_auth: bool,
) -> Result<String, AppError> {
    if port == 0 {
        return Err(AppError::BadRequest(
            "SSH 端口必须在 1~65535 之间".to_string(),
        ));
    }
    if !matches!(permit_root_login, "yes" | "no" | "prohibit-password") {
        return Err(AppError::BadRequest(
            "PermitRootLogin 仅支持 yes / prohibit-password / no".to_string(),
        ));
    }
    if !password_auth && !pubkey_auth {
        return Err(AppError::Forbidden(
            "防自锁拦截：禁止同时关闭密码登录与公钥登录！".to_string(),
        ));
    }
    let _guard = CHANGE_LOCK.lock().expect("ssh change lock poisoned");
    if load_pending(state)?.is_some() {
        return Err(AppError::Conflict(
            "上一次 SSH 改动还在等待确认，请先「确认保留」或「立即回滚」".to_string(),
        ));
    }
    let desired = SshSettings {
        ports: vec![port],
        password_auth,
        permit_root_login: permit_root_login.to_string(),
        pubkey_auth,
    };
    let new_rule = ensure_port_allowed(state, port, &format!("SSH 端口 ({port}) 防自锁自动放行"))?;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (new_rule, desired);
        Err(AppError::BadRequest(
            "已保存端口防自锁规则，SSH 服务配置仅支持 Linux".into(),
        ))
    }
    #[cfg(target_os = "linux")]
    {
        let mut old_rules = Vec::new();
        let result = apply_linux(state, desired, &new_rule, &mut old_rules);
        if result.is_err() && load_pending(state)?.is_none() {
            for id in new_rule.iter().chain(old_rules.iter()) {
                state.db.delete_firewall_rule(id).map_err(db_error)?;
            }
            crate::security::resync_firewall(state);
        }
        result
    }
}

#[cfg(target_os = "linux")]
fn apply_linux(
    state: &AppState,
    desired: SshSettings,
    new_rule: &Option<String>,
    rollback_rule_ids: &mut Vec<String>,
) -> Result<String, AppError> {
    let current = read_effective()
        .ok_or_else(|| AppError::BadRequest("无法读取 SSH 生效配置".into()))?
        .0;
    for p in current.ports.iter().filter(|p| !desired.ports.contains(p)) {
        if let Some(id) = ensure_port_allowed(
            state,
            *p,
            &format!("SSH 旧端口 ({p}) 回滚保护（确认后自动删除）"),
        )? {
            rollback_rule_ids.push(id);
        }
    }
    if new_rule.is_some() || !rollback_rule_ids.is_empty() {
        crate::security::resync_firewall(state);
    }

    // 2. 备份并写入：主配置 + 含全局 Port 的 drop-in
    let orig_main = fs::read_to_string(SSHD_CONFIG).map_err(|e| {
        AppError::Forbidden(format!("读取 {} 失败（需 root 权限）: {}", SSHD_CONFIG, e))
    })?;
    let mut writes: Vec<(String, String, String)> = vec![(
        SSHD_CONFIG.to_string(),
        orig_main.clone(),
        render_main_config(&orig_main, &desired),
    )];
    if let Ok(rd) = fs::read_dir(SSHD_DROPIN_DIR) {
        let mut paths: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "conf"))
            .collect();
        paths.sort();
        for p in paths {
            if let Ok(c) = fs::read_to_string(&p)
                && let Some(updated) = disable_port_lines(&c)
            {
                writes.push((p.to_string_lossy().into_owned(), c, updated));
            }
        }
    }
    for (path, _, _) in &writes {
        let meta = fs::symlink_metadata(path).map_err(|e| AppError::Internal(e.to_string()))?;
        if !meta.is_file() {
            return Err(AppError::BadRequest(format!(
                "{path} 不是普通文件，无法安全接管"
            )));
        }
    }
    let backups: Vec<FileBackup> = writes
        .iter()
        .map(|(path, orig, _)| FileBackup {
            path: path.clone(),
            content: orig.clone(),
        })
        .collect();
    // Store the undo record before touching sshd. A crash during validation
    // must be recoverable on the next panel start.
    let pending = PendingChange {
        id: uuid::Uuid::new_v4().to_string(),
        deadline: Utc::now().timestamp() + CONFIRM_WINDOW_SECS,
        summary: format!("{} → {}", current.summary(), desired.summary()),
        backups,
        rollback_rule_ids: rollback_rule_ids.clone(),
        new_rule: new_rule.clone(),
    };
    let encoded = serde_json::to_string(&pending).map_err(|e| AppError::Internal(e.to_string()))?;
    state
        .db
        .set_setting(SETTING_PENDING, &encoded)
        .map_err(db_error)?;
    spawn_rollback_timer(state.clone(), pending.id.clone(), pending.deadline);
    let port_changed = current.ports != desired.ports;
    let mut attempted_reload = false;
    let result = (|| -> Result<String, AppError> {
        for (path, _, updated) in &writes {
            write_atomic(Path::new(path), updated)
                .map_err(|e| AppError::Forbidden(format!("写入 {path} 失败: {e}")))?;
        }
        let check = run_sshd("-t")?;
        if !check.status.success() {
            return Err(AppError::BadRequest(format!(
                "sshd -t 校验失败: {}",
                String::from_utf8_lossy(&check.stderr).trim()
            )));
        }
        let report = run_sshd("-T")?;
        let effective = parse_sshd_t(&String::from_utf8_lossy(&report.stdout));
        if !report.status.success() || effective.as_ref() != Some(&desired) {
            return Err(AppError::BadRequest(format!(
                "sshd -T 与期望不符，期望 {}，实际 {}",
                desired.summary(),
                effective
                    .map(|v| v.summary())
                    .unwrap_or_else(|| "无法读取".into())
            )));
        }
        attempted_reload = true;
        let how = reload_sshd(port_changed)?;
        let listeners = socket_ports();
        if !listeners.is_empty() && listeners != desired.ports {
            return Err(AppError::BadRequest(format!(
                "ssh.socket 实际监听 {}，与新端口不符，请检查套接字覆盖配置",
                join_ports(&listeners)
            )));
        }
        if port_changed && !wait_ssh_listening(desired.ports[0]) {
            return Err(AppError::BadRequest(format!(
                "未检测到新端口 {} 的 SSH 握手",
                desired.ports[0]
            )));
        }
        Ok(how)
    })();
    let how = match result {
        Ok(how) => how,
        Err(err) => {
            restore_files(&pending.backups)?;
            if attempted_reload {
                reload_sshd(port_changed)?;
            }
            state.db.delete_setting(SETTING_PENDING).map_err(db_error)?;
            return Err(AppError::BadRequest(format!("{err}，已恢复原配置")));
        }
    };
    if !is_risky_change(&current, &desired) {
        state.db.delete_setting(SETTING_PENDING).map_err(db_error)?;
        return Ok(format!("SSH 配置已生效（{}）：{}", how, desired.summary()));
    }
    Ok(format!(
        "SSH 配置已生效（{}）：{}。请在 {} 秒内新开一个 SSH 会话验证能登录，然后点「确认保留」，否则将自动回滚",
        how,
        desired.summary(),
        CONFIRM_WINDOW_SECS
    ))
}

#[cfg(target_os = "linux")]
fn write_atomic(path: &Path, content: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(std::io::Error::other("拒绝替换链接或特殊文件"));
    }
    let mode = meta.permissions().mode();
    tmp.write_all(content.as_bytes())?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(mode))?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn restore_files(backups: &[FileBackup]) -> Result<(), AppError> {
    for b in backups {
        write_atomic(Path::new(&b.path), &b.content)
            .map_err(|e| AppError::Internal(format!("回滚 {} 失败: {e}", b.path)))?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn systemctl_ok(args: &[&str]) -> bool {
    Command::new("systemctl")
        .args(args)
        .status()
        .is_ok_and(|s| s.success())
}

/// 让新配置生效。套接字激活（Ubuntu 22.10+）时端口由 systemd 生成器转成 ListenStream，
/// 必须 daemon-reload 并重启 ssh.socket；普通服务 reload（SIGHUP 重新执行）即可换端口。
#[cfg(target_os = "linux")]
fn reload_sshd(port_changed: bool) -> Result<String, AppError> {
    let has_systemctl = Command::new("systemctl").arg("--version").output().is_ok();
    if has_systemctl {
        if socket_activated() {
            if port_changed {
                if systemctl_ok(&["daemon-reload"]) && systemctl_ok(&["restart", "ssh.socket"]) {
                    return Ok("已重新生成并重启 ssh.socket".to_string());
                }
                return Err(AppError::Internal(
                    "systemctl restart ssh.socket 失败，已回滚".to_string(),
                ));
            }
            if systemctl_ok(&["is-active", "--quiet", "ssh.service"]) {
                return if systemctl_ok(&["reload", "ssh.service"]) {
                    Ok("已重载 ssh.service".to_string())
                } else {
                    Err(AppError::Internal(
                        "systemctl reload ssh.service 失败，已回滚".to_string(),
                    ))
                };
            }
            return Ok("套接字激活，新连接自动使用新配置".to_string());
        }
        for unit in ["ssh.service", "sshd.service"] {
            if systemctl_ok(&["is-active", "--quiet", unit]) {
                return if systemctl_ok(&["reload", unit]) {
                    Ok(format!("已重载 {}", unit))
                } else {
                    Err(AppError::Internal(format!(
                        "systemctl reload {} 失败，已回滚",
                        unit
                    )))
                };
            }
        }
    }
    if Command::new("rc-service")
        .args(["sshd", "status"])
        .status()
        .is_ok_and(|s| s.success())
    {
        return if Command::new("rc-service")
            .args(["sshd", "reload"])
            .status()
            .is_ok_and(|s| s.success())
        {
            Ok("已重载 OpenRC sshd".to_string())
        } else {
            Err(AppError::Internal(
                "rc-service sshd reload 失败，已回滚".to_string(),
            ))
        };
    }
    Err(AppError::BadRequest(
        "未找到正在运行的 ssh / sshd 服务，配置未生效，已回滚".to_string(),
    ))
}

/// 连接 sshd 的监听地址并读取 `SSH-` 握手串，确认 sshd 真的在该端口监听。
#[cfg(target_os = "linux")]
fn wait_ssh_listening(port: u16) -> bool {
    use std::io::Read;
    use std::net::TcpStream;
    let sshd_t = run_sshd("-T")
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let addrs = listen_probe_addrs(&sshd_t, port);
    for _ in 0..16 {
        for addr in &addrs {
            if let Ok(mut s) = TcpStream::connect_timeout(addr, Duration::from_millis(800)) {
                let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                let mut buf = [0u8; 4];
                if s.read_exact(&mut buf).is_ok() && &buf == b"SSH-" {
                    return true;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    false
}

/// 用户确认新配置可用：清除待确认状态，并删掉为回滚临时放行的旧端口规则。
pub fn confirm(state: &AppState) -> Result<String, AppError> {
    let _guard = CHANGE_LOCK.lock().expect("ssh change lock poisoned");
    let pending = load_pending(state)?
        .ok_or_else(|| AppError::BadRequest("当前没有等待确认的 SSH 改动".to_string()))?;
    if pending.deadline <= Utc::now().timestamp() {
        return Err(AppError::Conflict("已过确认期限，正在回滚".into()));
    }
    for id in &pending.rollback_rule_ids {
        state.db.delete_firewall_rule(id).map_err(db_error)?;
    }
    state.db.delete_setting(SETTING_PENDING).map_err(db_error)?;
    crate::security::resync_firewall(state);
    Ok(format!("已确认保留新的 SSH 配置：{}", pending.summary))
}

/// 立即回滚（用户手动或超时触发）。`expected_id` 用于确保超时任务只回滚自己那一次改动。
pub fn rollback(state: &AppState, expected_id: Option<&str>) -> Result<String, AppError> {
    let _guard = CHANGE_LOCK.lock().expect("ssh change lock poisoned");
    let pending = load_pending(state)?
        .ok_or_else(|| AppError::BadRequest("当前没有等待确认的 SSH 改动".to_string()))?;
    if expected_id.is_some_and(|id| id != pending.id) {
        return Err(AppError::Conflict("待确认的改动已变化".to_string()));
    }
    rollback_files(&pending)?;
    if let Some(id) = &pending.new_rule {
        state.db.delete_firewall_rule(id).map_err(db_error)?;
    }
    for id in &pending.rollback_rule_ids {
        state.db.delete_firewall_rule(id).map_err(db_error)?;
    }
    crate::security::resync_firewall(state);
    state
        .db
        .delete_setting(SETTING_PENDING)
        .map_err(|e| AppError::Internal(format!("清除待确认状态失败: {}", e)))?;
    Ok(format!("已回滚 SSH 配置（撤销：{}）", pending.summary))
}

#[cfg(target_os = "linux")]
fn rollback_files(pending: &PendingChange) -> Result<(), AppError> {
    restore_files(&pending.backups)?;
    reload_sshd(true).map(|_| ())
}

#[cfg(not(target_os = "linux"))]
fn rollback_files(_pending: &PendingChange) -> Result<(), AppError> {
    Err(AppError::BadRequest(
        "SSH 服务加固仅支持 Linux 服务器环境".to_string(),
    ))
}

fn spawn_rollback_timer(state: AppState, id: String, deadline: i64) {
    tokio::spawn(async move {
        let wait = (deadline - Utc::now().timestamp()).max(0) as u64;
        tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
        let st = state.clone();
        let result = tokio::task::spawn_blocking(move || {
            // 已确认或已手动回滚：待确认记录不存在或已换成新的一次改动
            match load_pending(&st) {
                Ok(Some(p)) if p.id == id => {}
                Ok(_) => return None,
                Err(e) => return Some(Err(e)),
            }
            Some(rollback(&st, Some(&id)))
        })
        .await;
        let Ok(Some(result)) = result else {
            return;
        };
        let detail = match &result {
            Ok(msg) => format!("超时未确认，{}", msg),
            Err(e) => format!("超时未确认，自动回滚失败: {}", e),
        };
        tracing::warn!("{}", detail);
        let _ = state.db.write_audit(
            "system",
            "127.0.0.1",
            "security.ssh_rollback",
            SSHD_CONFIG,
            &detail,
        );
    });
}

/// 面板启动时接管上次未确认的改动（重启期间超时的会立即回滚）。
pub fn resume_pending(state: &AppState) {
    match load_pending(state) {
        Ok(Some(p)) => spawn_rollback_timer(state.clone(), p.id, p.deadline),
        Ok(None) => {}
        Err(e) => tracing::error!("恢复 SSH 回滚计时器失败: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(port: u16, pwd: bool, root: &str) -> SshSettings {
        SshSettings {
            ports: vec![port],
            password_auth: pwd,
            permit_root_login: root.to_string(),
            pubkey_auth: true,
        }
    }

    #[test]
    fn managed_block_goes_first_and_global_duplicates_are_disabled() {
        let orig = "Include /etc/ssh/sshd_config.d/*.conf\n\
                    Port 22\n\
                    Port 2200\n\
                    PasswordAuthentication yes\n\
                    UsePAM yes\n\
                    Match User backup\n\
                    \tPasswordAuthentication yes\n";
        let s = settings(2222, false, "no");
        let out = render_main_config(orig, &s);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[0], MANAGED_BEGIN);
        assert_eq!(lines[1], "Port 2222");
        assert_eq!(lines[2], "PasswordAuthentication no");
        assert_eq!(lines[5], MANAGED_END);
        // 托管块在 Include 之前，才能压过 drop-in（第一次出现生效）
        assert_eq!(lines[6], "Include /etc/ssh/sshd_config.d/*.conf");
        assert!(out.contains("#[zmpanel] Port 22\n"));
        assert!(out.contains("#[zmpanel] Port 2200\n"));
        assert!(out.contains("#[zmpanel] PasswordAuthentication yes\n"));
        // Match 块内的条件覆盖保持原样
        assert!(out.contains("\tPasswordAuthentication yes\n"));
        assert!(out.contains("UsePAM yes\n"));

        // 再次应用：替换旧托管块而不是叠加
        let again = render_main_config(&out, &settings(2022, true, "prohibit-password"));
        assert_eq!(again.matches(MANAGED_BEGIN_TAG).count(), 1);
        assert!(again.starts_with(&format!("{}\nPort 2022\n", MANAGED_BEGIN)));
        assert!(!again.contains("\nPort 2222\n"));
    }

    #[test]
    fn dropin_port_lines_are_disabled_only_outside_match() {
        assert_eq!(disable_port_lines("PasswordAuthentication yes\n"), None);
        let out =
            disable_port_lines("Port=2200\nMatch Address 192.0.2.0/24\n  Banner none\n").unwrap();
        assert!(out.starts_with("#[zmpanel] Port=2200\n"));
        assert!(out.contains("Match Address"));
    }

    #[test]
    fn listen_addresses_and_active_socket_override_configured_port() {
        let out = "port 22\nlistenaddress [::]:2200\nlistenaddress 0.0.0.0:2200\n";
        assert_eq!(parse_sshd_t(out).unwrap().ports, vec![2200]);
        let socket = "Listen=[::]:2222 (Stream) 0.0.0.0:2222 (Stream)\n\
                      Listen=192.0.2.10:2201 (Stream)\n\
                      Listen=127.0.0.1:53 (Datagram)\nActiveState=active\n";
        assert_eq!(active_socket_ports(socket), vec![2222, 2201]);
        assert!(active_socket_ports(&socket.replace("=active", "=inactive")).is_empty());
        assert!(
            active_socket_ports("ActiveState=active\nListen=/run/example.sock (Stream)").is_empty()
        );
    }

    #[test]
    fn parses_sshd_t_output_and_legacy_root_value() {
        let out = "port 22\nport 2200\npasswordauthentication no\npermitrootlogin without-password\npubkeyauthentication yes\n";
        let s = parse_sshd_t(out).unwrap();
        assert_eq!(s.ports, vec![22, 2200]);
        assert!(!s.password_auth);
        assert_eq!(s.permit_root_login, "prohibit-password");
        assert!(s.pubkey_auth);
        assert_eq!(parse_sshd_t(""), None);
    }

    #[test]
    fn file_parser_follows_include_first_match_wins_and_stops_at_match() {
        let dir = std::env::temp_dir().join(format!("zmpanel-sshcfg-{}", uuid::Uuid::new_v4()));
        let d = dir.join("sshd_config.d");
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("50-cloud-init.conf"), "PasswordAuthentication yes\n").unwrap();
        fs::write(d.join(".hidden.conf"), "PasswordAuthentication no\n").unwrap();
        let main = dir.join("sshd_config");
        fs::write(
            &main,
            "Include sshd_config.d/*.conf\nPort 2200\nPasswordAuthentication no\nMatch User x\n  PermitRootLogin yes\n",
        )
        .unwrap();
        let s = FileParser::parse(&main).unwrap();
        assert_eq!(s.ports, vec![2200]);
        // drop-in 先出现，主配置后面的 no 不生效
        assert!(s.password_auth);
        // Match 块里的值不是全局值
        assert_eq!(s.permit_root_login, "prohibit-password");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn risky_changes_need_confirmation() {
        let base = settings(22, true, "yes");
        assert!(!is_risky_change(&base, &base));
        assert!(is_risky_change(&base, &settings(2222, true, "yes")));
        assert!(is_risky_change(&base, &settings(22, false, "yes")));
        assert!(is_risky_change(
            &base,
            &settings(22, true, "prohibit-password")
        ));
        // 放宽不需要确认
        assert!(!is_risky_change(
            &settings(22, false, "no"),
            &settings(22, true, "yes")
        ));
    }

    #[test]
    fn probe_addrs_follow_listen_address() {
        let t =
            "listenaddress 0.0.0.0:2222\nlistenaddress [::]:2222\nlistenaddress 192.0.2.10:22\n";
        let addrs = listen_probe_addrs(t, 2222);
        assert_eq!(addrs.len(), 2);
        assert!(addrs.iter().all(|a| a.ip().is_loopback()));
        let fixed = listen_probe_addrs("listenaddress 192.0.2.10:2222\n", 2222);
        assert_eq!(fixed[0].to_string(), "192.0.2.10:2222");
        assert_eq!(listen_probe_addrs("", 22).len(), 2);
    }

    #[test]
    fn wildcard_matches_like_glob() {
        assert!(wildcard_match("*.conf", "50-cloud-init.conf"));
        assert!(!wildcard_match("*.conf", "50-cloud-init.conf.bak"));
        assert!(!wildcard_match("*.conf", ".hidden.conf"));
        assert!(wildcard_match("0?-x.conf", "01-x.conf"));
    }
}
