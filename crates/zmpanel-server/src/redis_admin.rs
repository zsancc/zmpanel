//! Native Redis administration via direct RESP2 loopback TCP + atomic `redis.conf` management.
//! Zero shell interpolation, zero `redis-cli` argv/env password leaks.
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zmpanel_core::AppError;

pub use crate::db_common::DbBackupFile as RedisBackupFile;

const REDIS_CONF_CANDIDATES: &[&str] = &[
    "/etc/redis/redis.conf",
    "/etc/redis.conf",
    "/usr/local/etc/redis.conf",
];
const REDIS_SERVICE_CANDIDATES_DEFAULT: &[&str] = &["redis-server", "redis"];
const REDIS_SERVICE_CANDIDATES_ALPINE: &[&str] = &["redis", "redis-server"];
const ALLOWED_POLICIES: &[&str] = &[
    "noeviction",
    "allkeys-lru",
    "volatile-lru",
    "allkeys-lfu",
    "volatile-lfu",
    "allkeys-random",
    "volatile-random",
    "volatile-ttl",
];
const MAX_PREVIEW_BYTES: usize = 64 * 1024;
const RESP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Default)]
pub struct ParsedRedisConf {
    pub bind: String,
    pub port: u16,
    pub requirepass: Option<String>,
    pub maxmemory_mb: u64,
    pub maxmemory_policy: String,
    pub appendonly: bool,
    pub dir: String,
    pub dbfilename: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedisKeyspaceDb {
    pub db: u8,
    pub keys: u64,
    pub expires: u64,
    pub avg_ttl: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RedisOverview {
    pub installed: bool,
    pub running: bool,
    pub can_manage: bool,
    pub version: String,
    pub config_path: String,
    pub bind: String,
    pub port: u16,
    pub has_password: bool,
    pub maxmemory_mb: u64,
    pub maxmemory_human: String,
    pub maxmemory_policy: String,
    pub appendonly: bool,
    pub used_memory_human: String,
    pub connected_clients: u64,
    pub uptime_seconds: u64,
    pub rdb_path: String,
    pub keyspace: Vec<RedisKeyspaceDb>,
    pub backups: Vec<RedisBackupFile>,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct RedisSettingsRequest {
    pub bind: String,
    pub port: u16,
    pub maxmemory_mb: u64,
    pub maxmemory_policy: String,
    pub appendonly: bool,
    /// `"keep"` | `"set"` | `"clear"`
    #[serde(default = "default_keep")]
    pub password_mode: String,
    #[serde(default)]
    pub password: String,
}

fn default_keep() -> String {
    "keep".to_string()
}

#[derive(Debug, Serialize)]
pub struct RedisKeyItem {
    pub key: String,
    pub key_type: String,
    pub ttl: i64,
}

#[derive(Debug, Serialize)]
pub struct RedisScanResult {
    pub db: u8,
    pub cursor: String,
    pub finished: bool,
    pub keys: Vec<RedisKeyItem>,
}

#[derive(Debug, Serialize)]
pub struct RedisKeyDetail {
    pub db: u8,
    pub key: String,
    pub key_type: String,
    pub ttl: i64,
    pub value: String,
    pub truncated: bool,
}

#[derive(Debug, Deserialize)]
pub struct RedisSetKeyRequest {
    pub db: u8,
    pub key: String,
    pub value: String,
    pub ttl_seconds: Option<u64>,
}

#[derive(Debug, Clone, PartialEq)]
enum RespValue {
    Simple(String),
    Error(String),
    Int(i64),
    Bulk(Option<Vec<u8>>),
    Array(Option<Vec<RespValue>>),
}

impl RespValue {
    fn as_string_lossy(&self) -> Option<String> {
        match self {
            RespValue::Simple(s) => Some(s.clone()),
            RespValue::Bulk(Some(b)) => Some(String::from_utf8_lossy(b).into_owned()),
            RespValue::Int(n) => Some(n.to_string()),
            _ => None,
        }
    }
}

struct RespClient {
    reader: BufReader<TcpStream>,
}

impl RespClient {
    fn connect(host: &str, port: u16, password: Option<&str>) -> Result<Self, AppError> {
        let addr_str = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let addr = addr_str
            .to_socket_addrs()
            .map_err(|e| AppError::BadRequest(format!("无法解析 Redis 地址 {addr_str}: {e}")))?
            .next()
            .ok_or_else(|| AppError::BadRequest(format!("无法解析 Redis 地址 {addr_str}")))?;
        let stream = TcpStream::connect_timeout(&addr, RESP_TIMEOUT)
            .map_err(|e| AppError::BadRequest(format!("连接 Redis ({addr_str}) 失败: {e}")))?;
        let _ = stream.set_read_timeout(Some(RESP_TIMEOUT));
        let _ = stream.set_write_timeout(Some(RESP_TIMEOUT));
        let mut client = Self {
            reader: BufReader::new(stream),
        };
        if let Some(pw) = password
            && !pw.is_empty()
        {
            match client.cmd(&["AUTH", pw]) {
                Ok(RespValue::Simple(_)) => {}
                Ok(RespValue::Error(e)) => {
                    return Err(AppError::BadRequest(format!("Redis 密码认证失败: {e}")));
                }
                Ok(_) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(client)
    }

    fn cmd(&mut self, args: &[&str]) -> Result<RespValue, AppError> {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(format!("*{}\r\n", args.len()).as_bytes());
        for arg in args {
            buf.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
            buf.extend_from_slice(arg.as_bytes());
            buf.extend_from_slice(b"\r\n");
        }
        self.reader
            .get_mut()
            .write_all(&buf)
            .map_err(|e| AppError::BadRequest(format!("发送 Redis 命令失败: {e}")))?;
        self.reader
            .get_mut()
            .flush()
            .map_err(|e| AppError::BadRequest(format!("刷新 Redis 连接失败: {e}")))?;
        self.read_value(0)
    }

    fn read_line_crlf(&mut self) -> Result<String, AppError> {
        let mut line = Vec::new();
        let n = self
            .reader
            .read_until(b'\n', &mut line)
            .map_err(|e| AppError::BadRequest(format!("读取 Redis 响应失败: {e}")))?;
        if n == 0 {
            return Err(AppError::BadRequest("Redis 连接已意外断开".to_string()));
        }
        if line.len() > 2 * 1024 * 1024 {
            return Err(AppError::BadRequest("Redis 单行响应过长".to_string()));
        }
        while line.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
            line.pop();
        }
        Ok(String::from_utf8_lossy(&line).into_owned())
    }

    fn read_value(&mut self, depth: u8) -> Result<RespValue, AppError> {
        if depth > 8 {
            return Err(AppError::BadRequest("Redis 嵌套响应过深".to_string()));
        }
        let line = self.read_line_crlf()?;
        let (prefix, rest) = line
            .split_at_checked(1)
            .ok_or_else(|| AppError::BadRequest("Redis 响应为空".to_string()))?;
        match prefix {
            "+" => Ok(RespValue::Simple(rest.to_string())),
            "-" => Ok(RespValue::Error(rest.to_string())),
            ":" => {
                let n = rest
                    .parse::<i64>()
                    .map_err(|_| AppError::BadRequest(format!("无效的 Redis 整数响应: {rest}")))?;
                Ok(RespValue::Int(n))
            }
            "$" => {
                let len = rest
                    .parse::<isize>()
                    .map_err(|_| AppError::BadRequest(format!("无效的 Redis Bulk 长度: {rest}")))?;
                if len < 0 {
                    return Ok(RespValue::Bulk(None));
                }
                let ulen = len as usize;
                if ulen > 4 * 1024 * 1024 {
                    return Err(AppError::BadRequest(
                        "Redis 值超过 4 MB 安全预览上限".to_string(),
                    ));
                }
                let mut data = vec![0u8; ulen];
                self.reader
                    .read_exact(&mut data)
                    .map_err(|e| AppError::BadRequest(format!("读取 Redis 数据体失败: {e}")))?;
                let mut crlf = [0u8; 2];
                self.reader
                    .read_exact(&mut crlf)
                    .map_err(|e| AppError::BadRequest(format!("读取 Redis 结束符失败: {e}")))?;
                Ok(RespValue::Bulk(Some(data)))
            }
            "*" => {
                let len = rest
                    .parse::<isize>()
                    .map_err(|_| AppError::BadRequest(format!("无效的 Redis 数组长度: {rest}")))?;
                if len < 0 {
                    return Ok(RespValue::Array(None));
                }
                let ulen = (len as usize).min(10000);
                let mut items = Vec::with_capacity(ulen);
                for _ in 0..ulen {
                    items.push(self.read_value(depth + 1)?);
                }
                Ok(RespValue::Array(Some(items)))
            }
            _ => Err(AppError::BadRequest(format!(
                "不支持的 Redis 响应前缀: {prefix}"
            ))),
        }
    }

    fn cmd_ok(&mut self, args: &[&str]) -> Result<RespValue, AppError> {
        let v = self.cmd(args)?;
        if let RespValue::Error(e) = v {
            return Err(AppError::BadRequest(format!("Redis 命令失败: {e}")));
        }
        Ok(v)
    }

    fn select_db(&mut self, db: u8) -> Result<(), AppError> {
        if db > 15 {
            return Err(AppError::BadRequest("数据库索引需在 0~15 之间".to_string()));
        }
        let s = db.to_string();
        self.cmd_ok(&["SELECT", &s])?;
        Ok(())
    }
}

pub fn redis_backup_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("backups").join("redis")
}

pub fn validate_backup_filename(name: &str) -> Result<String, AppError> {
    crate::db_common::validate_backup_filename(name, ".rdb")
}

pub fn list_backups(data_dir: &Path) -> Vec<RedisBackupFile> {
    crate::db_common::list_backup_files(&redis_backup_dir(data_dir), ".rdb")
}

pub fn service_candidates() -> &'static [&'static str] {
    if crate::store::detect_os_family() == "alpine" {
        REDIS_SERVICE_CANDIDATES_ALPINE
    } else {
        REDIS_SERVICE_CANDIDATES_DEFAULT
    }
}

pub fn find_redis_conf() -> Option<PathBuf> {
    crate::db_common::find_existing_path(REDIS_CONF_CANDIDATES)
}

fn unquote_redis_token(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return s[1..s.len() - 1].to_string();
    }
    s.to_string()
}

fn quote_redis_value(raw: &str) -> String {
    if raw
        .chars()
        .any(|c| c.is_whitespace() || c == '"' || c == '\'' || c == '\\' || c == '#')
    {
        let escaped = raw.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        raw.to_string()
    }
}

fn parse_redis_memory_mb(raw: &str) -> u64 {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s == "0" {
        return 0;
    }
    let digit_end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let Ok(val) = s[..digit_end].parse::<u64>() else {
        return 0;
    };
    let unit = s[digit_end..].trim();
    match unit {
        "" | "b" => val.div_ceil(1024 * 1024),
        "k" => (val * 1000).div_ceil(1024 * 1024),
        "kb" => val.div_ceil(1024),
        "m" => (val * 1_000_000).div_ceil(1024 * 1024),
        "mb" => val,
        "g" => (val * 1_000_000_000).div_ceil(1024 * 1024),
        "gb" => val * 1024,
        _ => 0,
    }
}

pub fn parse_redis_conf(content: &str) -> ParsedRedisConf {
    let mut cfg = ParsedRedisConf {
        bind: "127.0.0.1".to_string(),
        port: 6379,
        maxmemory_policy: "noeviction".to_string(),
        dir: "/var/lib/redis".to_string(),
        dbfilename: "dump.rdb".to_string(),
        ..Default::default()
    };
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, rest)) = line.split_once(|c: char| c.is_whitespace()) else {
            continue;
        };
        let val = rest.trim();
        match key.to_ascii_lowercase().as_str() {
            "bind" => cfg.bind = val.to_string(),
            "port" => {
                if let Ok(p) = val.parse::<u16>() {
                    cfg.port = p;
                }
            }
            "requirepass" => {
                let unq = unquote_redis_token(val);
                cfg.requirepass = if unq.is_empty() { None } else { Some(unq) };
            }
            "maxmemory" => cfg.maxmemory_mb = parse_redis_memory_mb(val),
            "maxmemory-policy" => cfg.maxmemory_policy = unquote_redis_token(val),
            "appendonly" => cfg.appendonly = unquote_redis_token(val).eq_ignore_ascii_case("yes"),
            "dir" => cfg.dir = unquote_redis_token(val),
            "dbfilename" => cfg.dbfilename = unquote_redis_token(val),
            _ => {}
        }
    }
    cfg
}

pub fn validate_redis_password(raw: &str) -> Result<String, AppError> {
    if raw.len() < 8 {
        return Err(AppError::BadRequest("Redis 密码至少 8 个字符".to_string()));
    }
    if raw.len() > 128 || raw.chars().any(|c| c == '\0' || c == '\r' || c == '\n') {
        return Err(AppError::BadRequest(
            "Redis 密码包含非法控制字符或超过长度限制".to_string(),
        ));
    }
    Ok(raw.to_string())
}

pub fn validate_redis_settings(req: &RedisSettingsRequest) -> Result<RedisSettingsRequest, AppError> {
    let bind = crate::db_common::validate_ip_list(&req.bind, ' ', false, true)?;
    if req.port == 0 {
        return Err(AppError::BadRequest("端口需在 1~65535 之间".to_string()));
    }
    let policy = req.maxmemory_policy.trim().to_ascii_lowercase();
    if !ALLOWED_POLICIES.contains(&policy.as_str()) {
        return Err(AppError::BadRequest(format!(
            "不支持的内存淘汰策略: {policy}"
        )));
    }
    let pw_mode = req.password_mode.trim().to_ascii_lowercase();
    let password = match pw_mode.as_str() {
        "keep" | "clear" => String::new(),
        "set" => validate_redis_password(&req.password)?,
        _ => {
            return Err(AppError::BadRequest(
                "password_mode 仅支持 keep / set / clear".to_string(),
            ));
        }
    };
    Ok(RedisSettingsRequest {
        bind,
        port: req.port,
        maxmemory_mb: req.maxmemory_mb.min(65536),
        maxmemory_policy: policy,
        appendonly: req.appendonly,
        password_mode: pw_mode,
        password,
    })
}

pub fn update_redis_conf(content: &str, req: &RedisSettingsRequest) -> String {
    let mut updates: HashMap<&'static str, Option<String>> = HashMap::new();
    updates.insert("bind", Some(format!("bind {}", req.bind)));
    updates.insert("port", Some(format!("port {}", req.port)));
    updates.insert(
        "maxmemory",
        Some(if req.maxmemory_mb == 0 {
            "maxmemory 0".to_string()
        } else {
            format!("maxmemory {}mb", req.maxmemory_mb)
        }),
    );
    updates.insert(
        "maxmemory-policy",
        Some(format!("maxmemory-policy {}", req.maxmemory_policy)),
    );
    updates.insert(
        "appendonly",
        Some(format!(
            "appendonly {}",
            if req.appendonly { "yes" } else { "no" }
        )),
    );
    match req.password_mode.as_str() {
        "set" => {
            updates.insert(
                "requirepass",
                Some(format!("requirepass {}", quote_redis_value(&req.password))),
            );
        }
        "clear" => {
            updates.insert("requirepass", None);
        }
        _ => {}
    }

    let mut applied: HashMap<&'static str, bool> = HashMap::new();
    let mut out = Vec::new();
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        let mut matched_key = None;
        if !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && let Some((k, _)) = trimmed.split_once(|c: char| c.is_whitespace())
        {
            let lower = k.to_ascii_lowercase();
            if let Some((&static_k, _)) = updates.get_key_value(lower.as_str()) {
                matched_key = Some(static_k);
            }
        }
        if let Some(key) = matched_key {
            if applied.contains_key(key) {
                // Comment duplicate directive so Redis doesn't silently override our updated value.
                out.push(format!("# [zmpanel duplicate disabled] {raw_line}"));
            } else {
                applied.insert(key, true);
                match &updates[key] {
                    Some(new_line) => out.push(new_line.clone()),
                    None => out.push("# requirepass disabled by zmpanel".to_string()),
                }
            }
        } else {
            out.push(raw_line.to_string());
        }
    }

    let mut appended = false;
    for key in ["bind", "port", "maxmemory", "maxmemory-policy", "appendonly", "requirepass"] {
        if let Some(Some(new_line)) = updates.get(key)
            && !applied.contains_key(key)
        {
            if !appended {
                out.push(String::new());
                out.push("# Added by zmpanel".to_string());
                appended = true;
            }
            out.push(new_line.clone());
        }
    }

    let mut joined = out.join("\n");
    joined.push('\n');
    joined
}

fn parse_redis_info(raw: &str) -> (HashMap<String, String>, Vec<RedisKeyspaceDb>) {
    let mut kv = HashMap::new();
    let mut keyspace = Vec::new();
    for line in raw.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        if let Some(idx_str) = k.strip_prefix("db")
            && let Ok(db) = idx_str.parse::<u8>()
        {
            let mut keys = 0u64;
            let mut expires = 0u64;
            let mut avg_ttl = 0u64;
            for part in v.split(',') {
                if let Some(n) = part.strip_prefix("keys=") {
                    keys = n.parse().unwrap_or(0);
                } else if let Some(n) = part.strip_prefix("expires=") {
                    expires = n.parse().unwrap_or(0);
                } else if let Some(n) = part.strip_prefix("avg_ttl=") {
                    avg_ttl = n.parse().unwrap_or(0);
                }
            }
            keyspace.push(RedisKeyspaceDb {
                db,
                keys,
                expires,
                avg_ttl,
            });
        } else {
            kv.insert(k.to_string(), v.to_string());
        }
    }
    keyspace.sort_by_key(|k| k.db);
    (kv, keyspace)
}

fn read_local_conf() -> (Option<PathBuf>, ParsedRedisConf) {
    let Some(path) = find_redis_conf() else {
        return (None, parse_redis_conf(""));
    };
    let content = fs::read_to_string(&path).unwrap_or_default();
    (Some(path), parse_redis_conf(&content))
}

fn connect_local() -> Result<(RespClient, ParsedRedisConf), AppError> {
    let (_path, cfg) = read_local_conf();
    let host = crate::db_common::pick_local_connect_ip(&cfg.bind);
    let client = RespClient::connect(&host, cfg.port, cfg.requirepass.as_deref())?;
    Ok((client, cfg))
}

pub fn get_overview(data_dir: &Path) -> RedisOverview {
    let store_dir = data_dir.join("store");
    let app = crate::store::list_store_apps(&store_dir)
        .into_iter()
        .find(|a| a.id == "redis");
    let installed = app.as_ref().is_some_and(|a| a.installed);
    let running = app.as_ref().is_some_and(|a| a.running);
    let version = app.map(|a| a.version).unwrap_or_default();
    let (conf_path, cfg) = read_local_conf();
    let rdb_path = format!(
        "{}/{}",
        cfg.dir.trim_end_matches('/'),
        cfg.dbfilename.trim_start_matches('/')
    );
    let backups = list_backups(data_dir);

    let mut overview = RedisOverview {
        installed,
        running,
        can_manage: false,
        version,
        config_path: conf_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default(),
        bind: cfg.bind.clone(),
        port: cfg.port,
        has_password: cfg.requirepass.is_some(),
        maxmemory_mb: cfg.maxmemory_mb,
        maxmemory_human: if cfg.maxmemory_mb == 0 {
            "不限制".to_string()
        } else {
            format!("{} MB", cfg.maxmemory_mb)
        },
        maxmemory_policy: cfg.maxmemory_policy.clone(),
        appendonly: cfg.appendonly,
        used_memory_human: String::new(),
        connected_clients: 0,
        uptime_seconds: 0,
        rdb_path,
        keyspace: Vec::new(),
        backups,
        error: None,
    };

    if !installed {
        return overview;
    }
    if !running {
        overview.error = Some("Redis 服务当前未运行，请先点击「启动」后再管理实例".to_string());
        return overview;
    }

    let host = crate::db_common::pick_local_connect_ip(&cfg.bind);
    let mut client = match RespClient::connect(&host, cfg.port, cfg.requirepass.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            overview.error = Some(format!("无法连接本机 Redis 实例：{e}"));
            return overview;
        }
    };

    if let Ok(RespValue::Bulk(Some(bytes))) = client.cmd_ok(&["INFO"]) {
        let info_str = String::from_utf8_lossy(&bytes);
        let (kv, keyspace) = parse_redis_info(&info_str);
        overview.can_manage = true;
        if let Some(v) = kv.get("redis_version") {
            overview.version = format!("Redis {v}");
        }
        if let Some(v) = kv.get("used_memory_human") {
            overview.used_memory_human = v.clone();
        }
        if let Some(v) = kv.get("maxmemory_human")
            && v != "0B"
        {
            overview.maxmemory_human = v.clone();
        }
        overview.connected_clients = kv
            .get("connected_clients")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        overview.uptime_seconds = kv
            .get("uptime_in_seconds")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        overview.keyspace = keyspace;
    } else if let Ok(RespValue::Simple(pong)) = client.cmd_ok(&["PING"])
        && pong.eq_ignore_ascii_case("PONG")
    {
        overview.can_manage = true;
    } else {
        overview.error = Some("Redis 响应异常，可能未授权或配置了不支持的指令禁用".to_string());
    }

    overview
}

pub fn apply_native_settings(req: &RedisSettingsRequest) -> Result<String, AppError> {
    let clean = validate_redis_settings(req)?;
    let Some(conf_path) = find_redis_conf() else {
        return Err(AppError::NotFound(
            "未找到宿主机 Redis 配置文件（/etc/redis/redis.conf 或 /etc/redis.conf）".to_string(),
        ));
    };
    let old_content = fs::read_to_string(&conf_path)
        .map_err(|e| AppError::Forbidden(format!("读取 Redis 配置失败: {e}")))?;
    let old_cfg = parse_redis_conf(&old_content);
    let new_content = update_redis_conf(&old_content, &clean);
    crate::db_common::atomic_write_config(&conf_path, &new_content)?;

    // Hot-apply safe runtime directives when possible; bind/port/requirepass require restart or explicit confirm.
    let mut need_restart = old_cfg.bind != clean.bind
        || old_cfg.port != clean.port
        || clean.password_mode != "keep";
    let mut hot_applied = false;
    let host = crate::db_common::pick_local_connect_ip(&old_cfg.bind);
    if let Ok(mut client) = RespClient::connect(&host, old_cfg.port, old_cfg.requirepass.as_deref())
    {
        let mm_val = if clean.maxmemory_mb == 0 {
            "0".to_string()
        } else {
            format!("{}", clean.maxmemory_mb * 1024 * 1024)
        };
        let aof_val = if clean.appendonly { "yes" } else { "no" };
        let r1 = client.cmd_ok(&["CONFIG", "SET", "maxmemory", &mm_val]);
        let r2 = client.cmd_ok(&["CONFIG", "SET", "maxmemory-policy", &clean.maxmemory_policy]);
        let r3 = client.cmd_ok(&["CONFIG", "SET", "appendonly", aof_val]);
        if r1.is_ok() && r2.is_ok() && r3.is_ok() {
            hot_applied = true;
        } else {
            need_restart = true;
        }
    } else {
        need_restart = true;
    }

    let path_str = conf_path.to_string_lossy();
    Ok(match (hot_applied, need_restart) {
        (true, false) => format!("已保存至 {path_str}，内存与持久化参数已实时热生效"),
        (true, true) => format!(
            "已保存至 {path_str}（内存与持久化参数已热生效；监听地址、端口或密码变更需点击「重启」生效）"
        ),
        (false, _) => format!("已保存至 {path_str}（原配置已备份为 .zmpanel.bak），请点击「重启」使参数生效"),
    })
}

pub fn control_service(action: &str) -> Result<String, AppError> {
    crate::db_common::control_native_service(
        service_candidates(),
        action,
        "Redis",
        &["start", "stop", "restart"],
    )
}

pub fn scan_keys(db: u8, pattern: &str, cursor: &str, count: usize) -> Result<RedisScanResult, AppError> {
    let clean_cursor = if cursor.trim().is_empty() {
        "0"
    } else {
        cursor.trim()
    };
    if !clean_cursor.chars().all(|c| c.is_ascii_digit()) {
        return Err(AppError::BadRequest("非法的 SCAN 游标".to_string()));
    }
    let clean_pat = if pattern.trim().is_empty() {
        "*"
    } else {
        pattern.trim()
    };
    if clean_pat.len() > 256 || clean_pat.chars().any(|c| c.is_control()) {
        return Err(AppError::BadRequest("搜索表达式长度或格式无效".to_string()));
    }
    let batch = count.clamp(10, 100);
    let batch_s = batch.to_string();
    let (mut client, _) = connect_local()?;
    client.select_db(db)?;

    let mut cur = clean_cursor.to_string();
    let mut raw_keys = Vec::new();
    // Do up to 3 SCAN iterations when filtering so sparse patterns still return useful rows.
    for _ in 0..3 {
        let resp = client.cmd_ok(&["SCAN", &cur, "MATCH", clean_pat, "COUNT", &batch_s])?;
        let RespValue::Array(Some(parts)) = resp else {
            return Err(AppError::BadRequest("Redis SCAN 响应异常".to_string()));
        };
        if parts.len() != 2 {
            return Err(AppError::BadRequest("Redis SCAN 响应格式异常".to_string()));
        }
        cur = parts[0].as_string_lossy().unwrap_or_else(|| "0".to_string());
        if let RespValue::Array(Some(keys)) = &parts[1] {
            for k in keys {
                if let Some(name) = k.as_string_lossy()
                    && !raw_keys.contains(&name)
                {
                    raw_keys.push(name);
                }
            }
        }
        if cur == "0" || raw_keys.len() >= batch {
            break;
        }
    }
    raw_keys.truncate(batch);

    let mut items = Vec::with_capacity(raw_keys.len());
    for key in raw_keys {
        let key_type = client
            .cmd(&["TYPE", &key])
            .ok()
            .and_then(|v| v.as_string_lossy())
            .unwrap_or_else(|| "unknown".to_string());
        let ttl = match client.cmd(&["TTL", &key]) {
            Ok(RespValue::Int(n)) => n,
            _ => -1,
        };
        items.push(RedisKeyItem { key, key_type, ttl });
    }
    items.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(RedisScanResult {
        db,
        finished: cur == "0",
        cursor: cur,
        keys: items,
    })
}

fn validate_key_name(key: &str) -> Result<&str, AppError> {
    if key.is_empty() || key.len() > 1024 {
        return Err(AppError::BadRequest("Key 长度需在 1~1024 字节之间".to_string()));
    }
    Ok(key)
}

fn truncate_preview(mut s: String) -> (String, bool) {
    if s.len() <= MAX_PREVIEW_BYTES {
        return (s, false);
    }
    let mut cut = MAX_PREVIEW_BYTES;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    (s, true)
}

pub fn get_key_detail(db: u8, key: &str) -> Result<RedisKeyDetail, AppError> {
    let key = validate_key_name(key)?;
    let (mut client, _) = connect_local()?;
    client.select_db(db)?;
    let key_type = client
        .cmd_ok(&["TYPE", key])?
        .as_string_lossy()
        .unwrap_or_else(|| "none".to_string());
    if key_type == "none" {
        return Err(AppError::NotFound("Key 不存在或已过期".to_string()));
    }
    let ttl = match client.cmd(&["TTL", key]) {
        Ok(RespValue::Int(n)) => n,
        _ => -1,
    };

    let raw_val = match key_type.as_str() {
        "string" => client
            .cmd_ok(&["GET", key])?
            .as_string_lossy()
            .unwrap_or_default(),
        "list" => {
            let v = client.cmd_ok(&["LRANGE", key, "0", "99"])?;
            let items: Vec<String> = match v {
                RespValue::Array(Some(arr)) => {
                    arr.into_iter().filter_map(|i| i.as_string_lossy()).collect()
                }
                _ => Vec::new(),
            };
            serde_json::to_string_pretty(&items).unwrap_or_default()
        }
        "set" => {
            let v = client.cmd_ok(&["SSCAN", key, "0", "COUNT", "100"])?;
            let items: Vec<String> = match v {
                RespValue::Array(Some(parts)) if parts.len() == 2 => match &parts[1] {
                    RespValue::Array(Some(arr)) => {
                        arr.iter().filter_map(|i| i.as_string_lossy()).collect()
                    }
                    _ => Vec::new(),
                },
                _ => Vec::new(),
            };
            serde_json::to_string_pretty(&items).unwrap_or_default()
        }
        "hash" => {
            let v = client.cmd_ok(&["HSCAN", key, "0", "COUNT", "100"])?;
            let mut map = serde_json::Map::new();
            if let RespValue::Array(Some(parts)) = v
                && parts.len() == 2
                && let RespValue::Array(Some(arr)) = &parts[1]
            {
                let mut iter = arr.iter();
                while let (Some(k), Some(val)) = (iter.next(), iter.next()) {
                    if let Some(ks) = k.as_string_lossy() {
                        map.insert(
                            ks,
                            serde_json::Value::String(val.as_string_lossy().unwrap_or_default()),
                        );
                    }
                }
            }
            serde_json::to_string_pretty(&map).unwrap_or_default()
        }
        "zset" => {
            let v = client.cmd_ok(&["ZRANGE", key, "0", "99", "WITHSCORES"])?;
            let mut rows = Vec::new();
            if let RespValue::Array(Some(arr)) = v {
                let mut iter = arr.iter();
                while let (Some(member), Some(score)) = (iter.next(), iter.next()) {
                    rows.push(serde_json::json!({
                        "member": member.as_string_lossy().unwrap_or_default(),
                        "score": score.as_string_lossy().unwrap_or_default(),
                    }));
                }
            }
            serde_json::to_string_pretty(&rows).unwrap_or_default()
        }
        other => format!("当前暂不支持预览 {other} 类型详细内容"),
    };

    let (value, truncated) = truncate_preview(raw_val);
    Ok(RedisKeyDetail {
        db,
        key: key.to_string(),
        key_type,
        ttl,
        value,
        truncated,
    })
}

pub fn set_string_key(req: &RedisSetKeyRequest) -> Result<(), AppError> {
    let key = validate_key_name(&req.key)?;
    if req.value.len() > 256 * 1024 {
        return Err(AppError::BadRequest("写入值不能超过 256 KB".to_string()));
    }
    let (mut client, _) = connect_local()?;
    client.select_db(req.db)?;
    if let Some(ttl) = req.ttl_seconds.filter(|&t| t > 0) {
        let ttl_s = ttl.min(365 * 86400 * 10).to_string();
        client.cmd_ok(&["SET", key, &req.value, "EX", &ttl_s])?;
    } else {
        client.cmd_ok(&["SET", key, &req.value])?;
    }
    Ok(())
}

pub fn delete_key(db: u8, key: &str) -> Result<bool, AppError> {
    let key = validate_key_name(key)?;
    let (mut client, _) = connect_local()?;
    client.select_db(db)?;
    let res = client.cmd_ok(&["DEL", key])?;
    Ok(matches!(res, RespValue::Int(n) if n > 0))
}

pub fn flush_db(db: u8) -> Result<(), AppError> {
    let (mut client, _) = connect_local()?;
    client.select_db(db)?;
    match client.cmd(&["FLUSHDB", "ASYNC"])? {
        RespValue::Error(e) if e.to_ascii_lowercase().contains("syntax") => {
            client.cmd_ok(&["FLUSHDB"])?;
        }
        RespValue::Error(e) => {
            return Err(AppError::BadRequest(format!("清空数据库失败: {e}")));
        }
        _ => {}
    }
    Ok(())
}

pub fn trigger_bgsave() -> Result<String, AppError> {
    let (mut client, _) = connect_local()?;
    let res = client.cmd_ok(&["BGSAVE"])?;
    Ok(res
        .as_string_lossy()
        .unwrap_or_else(|| "已触发后台 RDB 持久化".to_string()))
}

pub fn backup_rdb(data_dir: &Path) -> Result<RedisBackupFile, AppError> {
    let (mut client, cfg) = connect_local()?;
    let before_save = query_last_save(&mut client);
    let _ = client.cmd(&["BGSAVE"]);
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut finished = false;
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(300));
        let in_progress = query_bgsave_in_progress(&mut client);
        let after_save = query_last_save(&mut client);
        if !in_progress && (after_save > before_save || before_save == 0) {
            finished = true;
            break;
        }
    }
    if !finished {
        return Err(AppError::BadRequest(
            "后台 RDB 持久化尚未完成（已等待 30 秒），请稍后重试备份".to_string(),
        ));
    }

    let rdb_src = PathBuf::from(&cfg.dir).join(&cfg.dbfilename);
    if !rdb_src.is_file() {
        return Err(AppError::NotFound(format!(
            "未找到 Redis RDB 文件：{}（请确认持久化已开启且当前目录可读）",
            rdb_src.display()
        )));
    }
    let dir = redis_backup_dir(data_dir);
    fs::create_dir_all(&dir)
        .map_err(|e| AppError::Internal(format!("创建 Redis 备份目录失败: {e}")))?;
    let ts = Utc::now().format("%Y%m%d-%H%M%S");
    let filename = format!("redis-{ts}.rdb");
    let out_path = dir.join(&filename);

    let mut tmp = tempfile::NamedTempFile::new_in(&dir)
        .map_err(|e| AppError::Internal(format!("创建临时 RDB 备份文件失败: {e}")))?;
    let mut src_file = fs::File::open(&rdb_src)
        .map_err(|e| AppError::Forbidden(format!("读取 RDB 文件失败: {e}")))?;
    std::io::copy(&mut src_file, &mut tmp)
        .map_err(|e| AppError::Internal(format!("复制 RDB 快照失败: {e}")))?;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| AppError::Internal(e.to_string()))?;
    }
    let persisted = tmp
        .persist(&out_path)
        .map_err(|e| AppError::Internal(format!("保存 RDB 备份失败: {e}")))?;
    let size_bytes = persisted.metadata().map(|m| m.len()).unwrap_or(0);
    Ok(RedisBackupFile {
        filename,
        size_bytes,
        created_at: Utc::now().timestamp(),
    })
}

fn query_last_save(client: &mut RespClient) -> i64 {
    match client.cmd(&["LASTSAVE"]) {
        Ok(RespValue::Int(n)) => n,
        _ => 0,
    }
}

fn query_bgsave_in_progress(client: &mut RespClient) -> bool {
    if let Ok(RespValue::Bulk(Some(bytes))) = client.cmd(&["INFO", "persistence"]) {
        let s = String::from_utf8_lossy(&bytes);
        for line in s.lines() {
            if let Some(v) = line.trim().strip_prefix("rdb_bgsave_in_progress:") {
                return v == "1";
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn parses_and_updates_redis_conf_safely() {
        let orig = "\
# Redis conf sample
bind 127.0.0.1 -::1
port 6379
maxmemory 64mb
maxmemory-policy allkeys-lru
appendonly no
requirepass \"my pass#1\"
# duplicate test
port 6380
dir /var/lib/redis
dbfilename dump.rdb
";
        let parsed = parse_redis_conf(orig);
        assert_eq!(parsed.bind, "127.0.0.1 -::1");
        assert_eq!(parsed.port, 6380); // last directive wins in Redis
        assert_eq!(parsed.requirepass.as_deref(), Some("my pass#1"));
        assert_eq!(parsed.maxmemory_mb, 64);
        assert_eq!(parsed.maxmemory_policy, "allkeys-lru");
        assert!(!parsed.appendonly);

        let req = validate_redis_settings(&RedisSettingsRequest {
            bind: "127.0.0.1".to_string(),
            port: 6381,
            maxmemory_mb: 128,
            maxmemory_policy: "volatile-lru".to_string(),
            appendonly: true,
            password_mode: "set".to_string(),
            password: "Str0ng pass!".to_string(),
        })
        .unwrap();
        let updated = update_redis_conf(orig, &req);
        assert!(updated.contains("bind 127.0.0.1\n"));
        assert!(updated.contains("port 6381\n"));
        assert!(updated.contains("# [zmpanel duplicate disabled] port 6380"));
        assert!(updated.contains("maxmemory 128mb\n"));
        assert!(updated.contains("maxmemory-policy volatile-lru\n"));
        assert!(updated.contains("appendonly yes\n"));
        assert!(updated.contains("requirepass \"Str0ng pass!\"\n"));

        let reparsed = parse_redis_conf(&updated);
        assert_eq!(reparsed.port, 6381);
        assert_eq!(reparsed.requirepass.as_deref(), Some("Str0ng pass!"));
        assert!(reparsed.appendonly);

        let clear_req = validate_redis_settings(&RedisSettingsRequest {
            bind: "127.0.0.1".to_string(),
            port: 6381,
            maxmemory_mb: 0,
            maxmemory_policy: "noeviction".to_string(),
            appendonly: false,
            password_mode: "clear".to_string(),
            password: String::new(),
        })
        .unwrap();
        let cleared = update_redis_conf(&updated, &clear_req);
        assert!(parse_redis_conf(&cleared).requirepass.is_none());
    }

    #[test]
    fn parses_redis_info_and_memory_units() {
        assert_eq!(parse_redis_memory_mb("256mb"), 256);
        assert_eq!(parse_redis_memory_mb("1gb"), 1024);
        assert_eq!(parse_redis_memory_mb("0"), 0);
        let raw = "\
# Server\r\nredis_version:7.2.4\r\nuptime_in_seconds:3600\r\n\
# Clients\r\nconnected_clients:3\r\n\
# Memory\r\nused_memory_human:1.25M\r\nmaxmemory_human:64.00M\r\n\
# Keyspace\r\ndb0:keys=12,expires=2,avg_ttl=5000\r\ndb2:keys=4,expires=0,avg_ttl=0\r\n";
        let (kv, ks) = parse_redis_info(raw);
        assert_eq!(kv.get("redis_version").map(String::as_str), Some("7.2.4"));
        assert_eq!(ks.len(), 2);
        assert_eq!(ks[0].db, 0);
        assert_eq!(ks[0].keys, 12);
        assert_eq!(ks[1].db, 2);
    }

    #[test]
    fn resp_client_speaks_auth_ping_and_bulk_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut read_cmd = || -> Vec<String> {
                let mut header = String::new();
                reader.read_line(&mut header).unwrap();
                let n: usize = header.trim().trim_start_matches('*').parse().unwrap();
                let mut args = Vec::with_capacity(n);
                for _ in 0..n {
                    let mut len_line = String::new();
                    reader.read_line(&mut len_line).unwrap();
                    let len: usize = len_line.trim().trim_start_matches('$').parse().unwrap();
                    let mut data = vec![0u8; len + 2];
                    reader.read_exact(&mut data).unwrap();
                    data.truncate(len);
                    args.push(String::from_utf8(data).unwrap());
                }
                args
            };
            assert_eq!(read_cmd(), vec!["AUTH", "Secret!123"]);
            writer.write_all(b"+OK\r\n").unwrap();
            assert_eq!(read_cmd(), vec!["PING"]);
            writer.write_all(b"+PONG\r\n").unwrap();
            assert_eq!(read_cmd(), vec!["GET", "hello"]);
            writer.write_all(b"$5\r\nworld\r\n").unwrap();
        });
        let mut client = RespClient::connect("127.0.0.1", port, Some("Secret!123")).unwrap();
        assert_eq!(
            client.cmd_ok(&["PING"]).unwrap(),
            RespValue::Simple("PONG".into())
        );
        assert_eq!(
            client.cmd_ok(&["GET", "hello"]).unwrap().as_string_lossy().as_deref(),
            Some("world")
        );
        handle.join().unwrap();
    }
}
