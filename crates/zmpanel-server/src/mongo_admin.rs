//! Native MongoDB administration via `mongosh`/`mongo`, `mongodump`, and atomic `mongod.conf` editing.
//! Zero shell interpolation; credentials are stored in a `0600` file and passed via `0600` temp JS/YAML
//! scripts (never on command-line arguments or audit logs).
#[cfg(target_os = "linux")]
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
#[cfg(target_os = "linux")]
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};
use zmpanel_core::AppError;

pub use crate::db_common::DbBackupFile as MongoBackupFile;

const MONGOD_CONF_CANDIDATES: &[&str] = &["/etc/mongod.conf", "/etc/mongodb.conf"];
const MONGO_SERVICE_CANDIDATES: &[&str] = &["mongod", "mongodb"];
#[cfg(target_os = "linux")]
const MONGO_SHELL_CANDIDATES: &[&str] = &["mongosh", "/usr/bin/mongosh", "/usr/local/bin/mongosh", "mongo", "/usr/bin/mongo"];
#[cfg(target_os = "linux")]
const MONGODUMP_CANDIDATES: &[&str] = &["mongodump", "/usr/bin/mongodump", "/usr/local/bin/mongodump"];
const RESERVED_DBS: &[&str] = &["admin", "config", "local"];
const ALLOWED_ROLES: &[&str] = &[
    "read",
    "readWrite",
    "dbAdmin",
    "dbOwner",
    "userAdmin",
    "readWriteAnyDatabase",
    "userAdminAnyDatabase",
    "root",
];
#[cfg(target_os = "linux")]
const JSON_MARKER: &str = "__ZMPANEL_JSON__:";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredMongoAuth {
    username: String,
    password: String,
    #[serde(default = "default_admin_db")]
    auth_source: String,
}

fn default_admin_db() -> String {
    "admin".to_string()
}

#[derive(Debug, Clone, Default)]
pub struct ParsedMongodConf {
    pub bind_ip: String,
    pub port: u16,
    pub auth_enabled: bool,
    pub cache_size_gb: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MongoDatabaseInfo {
    pub name: String,
    pub size_bytes: u64,
    pub size_pretty: String,
    pub empty: bool,
    pub collections: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MongoUserInfo {
    pub user: String,
    pub db: String,
    pub roles: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MongoOverview {
    pub installed: bool,
    pub running: bool,
    pub can_manage: bool,
    pub version: String,
    pub config_path: String,
    pub bind_ip: String,
    pub port: u16,
    pub auth_enabled: bool,
    pub cache_size_gb: f64,
    pub auth_configured: bool,
    pub auth_username: String,
    pub auth_source: String,
    pub databases: Vec<MongoDatabaseInfo>,
    pub users: Vec<MongoUserInfo>,
    pub backups: Vec<MongoBackupFile>,
    pub error: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct MongoAuthRequest {
    pub username: String,
    pub password: String,
    #[serde(default = "default_admin_db")]
    pub auth_source: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateMongoDbRequest {
    pub name: String,
    #[serde(default)]
    pub init_collection: String,
    #[serde(default)]
    pub create_user: bool,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct CreateMongoDbResponse {
    pub name: String,
    pub username: String,
    pub uri_hint: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateMongoUserRequest {
    pub db: String,
    pub username: String,
    pub password: String,
    pub role: String,
}

#[derive(Debug, Deserialize)]
pub struct ResetMongoPasswordRequest {
    pub db: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct MongoSettingsRequest {
    pub bind_ip: String,
    pub port: u16,
    pub cache_size_gb: f64,
    pub auth_enabled: bool,
}

pub fn mongo_backup_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("backups").join("mongo")
}

fn mongo_auth_file(data_dir: &Path) -> PathBuf {
    data_dir.join("store").join("mongodb").join("admin_auth.json")
}

pub fn validate_backup_filename(name: &str) -> Result<String, AppError> {
    crate::db_common::validate_backup_filename(name, ".archive.gz")
}

pub fn list_backups(data_dir: &Path) -> Vec<MongoBackupFile> {
    crate::db_common::list_backup_files(&mongo_backup_dir(data_dir), ".archive.gz")
}

pub fn validate_mongo_db_name(raw: &str) -> Result<String, AppError> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 63 {
        return Err(AppError::BadRequest("数据库名长度需在 1~63 字符之间".to_string()));
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        return Err(AppError::BadRequest(
            "数据库名仅允许英文字母、数字、下划线和短横线".to_string(),
        ));
    }
    Ok(s.to_string())
}

pub fn validate_mongo_ident(raw: &str, kind: &str) -> Result<String, AppError> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 64 {
        return Err(AppError::BadRequest(format!("{kind}长度需在 1~64 字符之间")));
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err(AppError::BadRequest(format!(
            "{kind}仅允许英文字母、数字、下划线、短横线和点"
        )));
    }
    Ok(s.to_string())
}

pub fn validate_mongo_password(raw: &str) -> Result<String, AppError> {
    if raw.len() < 8 {
        return Err(AppError::BadRequest("MongoDB 密码至少 8 个字符".to_string()));
    }
    if raw.len() > 128 || raw.contains('\0') {
        return Err(AppError::BadRequest("MongoDB 密码格式无效".to_string()));
    }
    Ok(raw.to_string())
}

pub fn validate_mongo_role(raw: &str) -> Result<String, AppError> {
    let role = raw.trim();
    if ALLOWED_ROLES.contains(&role) {
        Ok(role.to_string())
    } else {
        Err(AppError::BadRequest(format!("不支持的 MongoDB 角色: {role}")))
    }
}

pub fn find_mongod_conf() -> Option<PathBuf> {
    crate::db_common::find_existing_path(MONGOD_CONF_CANDIDATES)
}

fn strip_yaml_inline_comment(val: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in val.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => {
                if idx == 0 || val.as_bytes()[idx - 1].is_ascii_whitespace() {
                    return val[..idx].trim();
                }
            }
            _ => {}
        }
    }
    val.trim()
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let s = strip_yaml_inline_comment(raw).trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

/// Indentation-aware parser focused on the four `mongod.conf` keys managed by zmpanel.
pub fn parse_mongod_conf(content: &str) -> ParsedMongodConf {
    let mut cfg = ParsedMongodConf {
        bind_ip: "127.0.0.1".to_string(),
        port: 27017,
        auth_enabled: false,
        cache_size_gb: 0.25,
    };
    let mut stack: Vec<(usize, String)> = Vec::new();
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed == "---" || trimmed == "..." {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start_matches(' ').len();
        if raw_line.starts_with('\t') {
            continue;
        }
        let Some((k, rest)) = trimmed.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = strip_yaml_inline_comment(rest);
        while let Some((top_indent, _)) = stack.last() {
            if *top_indent >= indent {
                stack.pop();
            } else {
                break;
            }
        }
        if val.is_empty() {
            stack.push((indent, key.to_string()));
            continue;
        }
        let mut path: Vec<&str> = stack.iter().map(|(_, s)| s.as_str()).collect();
        path.push(key);
        let scalar = unquote_yaml_scalar(val);
        match path.as_slice() {
            ["net", "bindIp"] => cfg.bind_ip = scalar,
            ["net", "port"] => {
                if let Ok(p) = scalar.parse::<u16>() {
                    cfg.port = p;
                }
            }
            ["security", "authorization"] => {
                cfg.auth_enabled = scalar.eq_ignore_ascii_case("enabled");
            }
            ["storage", "wiredTiger", "engineConfig", "cacheSizeGB"] => {
                if let Ok(v) = scalar.parse::<f64>() {
                    cfg.cache_size_gb = v;
                }
            }
            _ => {}
        }
    }
    cfg
}

/// Set one nested YAML key in place while preserving unrelated comments and sections.
fn set_yaml_path(lines: &mut Vec<String>, path: &[&str], value: &str) {
    debug_assert!(path.len() >= 2);
    // Walk existing lines and find the deepest matching section prefix.
    let mut stack: Vec<(usize, String)> = Vec::new();
    let mut section_end: Option<(usize, usize, usize)> = None; // (matched_depth, parent_indent, insert_idx)
    let mut matched_line: Option<(usize, usize)> = None; // (line_idx, key_indent)

    for (idx, raw_line) in lines.iter().enumerate() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed == "---" || trimmed == "..." {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start_matches(' ').len();
        let Some((k, rest)) = trimmed.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = strip_yaml_inline_comment(rest);
        while let Some((top_indent, _)) = stack.last() {
            if *top_indent >= indent {
                stack.pop();
            } else {
                break;
            }
        }
        let mut cur_path: Vec<&str> = stack.iter().map(|(_, s)| s.as_str()).collect();
        cur_path.push(key);
        if cur_path.as_slice() == path {
            matched_line = Some((idx, indent));
            break;
        }
        // Track deepest matching parent section and the last line belonging to it.
        if cur_path.len() < path.len() && path.starts_with(cur_path.as_slice()) {
            section_end = Some((cur_path.len(), indent, idx + 1));
        } else if let Some((depth, parent_indent, _)) = section_end
            && indent > parent_indent
            && stack.len() >= depth
            && path.starts_with(&stack.iter().take(depth).map(|(_, s)| s.as_str()).collect::<Vec<_>>())
        {
            section_end = Some((depth, parent_indent, idx + 1));
        }
        if val.is_empty() {
            stack.push((indent, key.to_string()));
        }
    }

    if let Some((idx, indent)) = matched_line {
        let leaf = path[path.len() - 1];
        lines[idx] = format!("{}{leaf}: {value}", " ".repeat(indent));
        return;
    }

    let (start_depth, mut base_indent, mut insert_idx) = match section_end {
        Some((depth, parent_indent, idx)) => (depth, parent_indent + 2, idx),
        None => {
            if lines.last().is_some_and(|l| !l.trim().is_empty()) {
                lines.push(String::new());
            }
            (0, 0, lines.len())
        }
    };
    let mut to_insert = Vec::new();
    for (offset, seg) in path[start_depth..].iter().enumerate() {
        let pad = " ".repeat(base_indent);
        if start_depth + offset == path.len() - 1 {
            to_insert.push(format!("{pad}{seg}: {value}"));
        } else {
            to_insert.push(format!("{pad}{seg}:"));
        }
        base_indent += 2;
    }
    for new_line in to_insert {
        lines.insert(insert_idx, new_line);
        insert_idx += 1;
    }
}

pub fn update_mongod_conf(content: &str, req: &MongoSettingsRequest) -> String {
    let mut lines: Vec<String> = content.lines().map(|l| l.to_string()).collect();
    let cache = req.cache_size_gb.clamp(0.1, 64.0);
    set_yaml_path(&mut lines, &["net", "bindIp"], &req.bind_ip);
    set_yaml_path(&mut lines, &["net", "port"], &req.port.to_string());
    set_yaml_path(
        &mut lines,
        &["storage", "wiredTiger", "engineConfig", "cacheSizeGB"],
        &format!("{cache:.2}"),
    );
    set_yaml_path(
        &mut lines,
        &["security", "authorization"],
        if req.auth_enabled {
            "enabled"
        } else {
            "disabled"
        },
    );
    let mut joined = lines.join("\n");
    joined.push('\n');
    joined
}

fn load_admin_auth(data_dir: &Path) -> Option<StoredMongoAuth> {
    let path = mongo_auth_file(data_dir);
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn save_admin_auth(data_dir: &Path, req: &MongoAuthRequest) -> Result<(), AppError> {
    let username = validate_mongo_ident(&req.username, "管理员用户名")?;
    let password = validate_mongo_password(&req.password)?;
    let auth_source = validate_mongo_db_name(if req.auth_source.trim().is_empty() {
        "admin"
    } else {
        &req.auth_source
    })?;
    let stored = StoredMongoAuth {
        username,
        password,
        auth_source,
    };
    let path = mongo_auth_file(data_dir);
    let parent = path
        .parent()
        .ok_or_else(|| AppError::Internal("无法确定凭据目录".to_string()))?;
    fs::create_dir_all(parent)
        .map_err(|e| AppError::Internal(format!("创建 MongoDB 配置目录失败: {e}")))?;
    let payload = serde_json::to_string_pretty(&stored)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|e| AppError::Internal(format!("创建临时凭据文件失败: {e}")))?;
    use std::io::Write;
    tmp.write_all(payload.as_bytes())
        .map_err(|e| AppError::Internal(format!("写入凭据文件失败: {e}")))?;
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| AppError::Internal(e.to_string()))?;
    }
    tmp.persist(&path)
        .map_err(|e| AppError::Internal(format!("保存凭据文件失败: {e}")))?;
    Ok(())
}

pub fn clear_admin_auth(data_dir: &Path) -> Result<(), AppError> {
    let path = mongo_auth_file(data_dir);
    if path.is_file() {
        fs::remove_file(path)
            .map_err(|e| AppError::Internal(format!("删除凭据文件失败: {e}")))?;
    }
    Ok(())
}

fn read_local_conf() -> (Option<PathBuf>, ParsedMongodConf) {
    let Some(path) = find_mongod_conf() else {
        return (None, parse_mongod_conf(""));
    };
    let raw = fs::read_to_string(&path).unwrap_or_default();
    (Some(path), parse_mongod_conf(&raw))
}

#[cfg(target_os = "linux")]
fn run_mongo_js(
    cfg: &ParsedMongodConf,
    auth: Option<&StoredMongoAuth>,
    body_js: &str,
) -> Result<String, AppError> {
    let Some(shell_bin) = crate::db_common::find_executable(MONGO_SHELL_CANDIDATES) else {
        return Err(AppError::BadRequest(
            "未检测到 mongosh 或 mongo 客户端，请先安装 mongodb-mongosh".to_string(),
        ));
    };
    let mut script = String::new();
    if let Some(a) = auth {
        let src_q = serde_json::to_string(&a.auth_source).unwrap_or_else(|_| "\"admin\"".into());
        let user_q = serde_json::to_string(&a.username).unwrap_or_else(|_| "\"\"".into());
        let pass_q = serde_json::to_string(&a.password).unwrap_or_else(|_| "\"\"".into());
        script.push_str(&format!(
            "if (!db.getSiblingDB({src_q}).auth({user_q}, {pass_q})) {{ print(\"{JSON_MARKER}\" + JSON.stringify({{error: \"认证失败\"}})); quit(2); }}\n"
        ));
    }
    script.push_str(body_js);

    let mut tmp = tempfile::Builder::new()
        .suffix(".js")
        .tempfile()
        .map_err(|e| AppError::Internal(format!("创建临时脚本失败: {e}")))?;
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| AppError::Internal(e.to_string()))?;
    }
    tmp.write_all(script.as_bytes())
        .map_err(|e| AppError::Internal(format!("写入临时脚本失败: {e}")))?;
    tmp.flush()
        .map_err(|e| AppError::Internal(format!("刷新临时脚本失败: {e}")))?;

    let host = crate::db_common::pick_local_connect_ip(&cfg.bind_ip);
    let port_s = cfg.port.to_string();
    let out = Command::new(shell_bin)
        .args([
            "--host",
            &host,
            "--port",
            &port_s,
            "--quiet",
            "--file",
            &tmp.path().to_string_lossy(),
        ])
        .output()
        .map_err(|e| AppError::BadRequest(format!("执行 mongosh 失败: {e}")))?;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        let msg = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(AppError::BadRequest(if msg.is_empty() {
            "MongoDB 命令执行失败".to_string()
        } else {
            msg.to_string()
        }));
    }
    for line in stdout.lines().rev() {
        if let Some(json_str) = line.trim().strip_prefix(JSON_MARKER) {
            return Ok(json_str.to_string());
        }
    }
    Ok(stdout.trim().to_string())
}

#[cfg(not(target_os = "linux"))]
fn run_mongo_js(
    _cfg: &ParsedMongodConf,
    _auth: Option<&StoredMongoAuth>,
    _body_js: &str,
) -> Result<String, AppError> {
    Err(AppError::BadRequest(
        "原生 MongoDB 管理仅支持 Linux 服务器".to_string(),
    ))
}

#[cfg(target_os = "linux")]
fn percent_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub fn get_overview(data_dir: &Path) -> MongoOverview {
    let store_dir = data_dir.join("store");
    let app = crate::store::list_store_apps(&store_dir)
        .into_iter()
        .find(|a| a.id == "mongodb");
    let installed = app.as_ref().is_some_and(|a| a.installed);
    let running = app.as_ref().is_some_and(|a| a.running);
    let version = app.map(|a| a.version).unwrap_or_default();
    let (conf_path, cfg) = read_local_conf();
    let auth = load_admin_auth(data_dir);
    let backups = list_backups(data_dir);

    let mut overview = MongoOverview {
        installed,
        running,
        can_manage: false,
        version,
        config_path: conf_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default(),
        bind_ip: cfg.bind_ip.clone(),
        port: cfg.port,
        auth_enabled: cfg.auth_enabled,
        cache_size_gb: cfg.cache_size_gb,
        auth_configured: auth.is_some(),
        auth_username: auth.as_ref().map(|a| a.username.clone()).unwrap_or_default(),
        auth_source: auth
            .as_ref()
            .map(|a| a.auth_source.clone())
            .unwrap_or_else(|| "admin".to_string()),
        databases: Vec::new(),
        users: Vec::new(),
        backups,
        error: None,
    };

    if !installed {
        return overview;
    }
    if !running {
        overview.error = Some("MongoDB 服务当前未运行，请先点击「启动」后再管理数据库".to_string());
        return overview;
    }

    #[cfg(not(target_os = "linux"))]
    {
        overview.error = Some("原生 MongoDB 管理仅支持 Linux 服务器".to_string());
        return overview;
    }

    #[cfg(target_os = "linux")]
    {
        let script = format!(
            r#"
const res = db.adminCommand({{ listDatabases: 1 }});
const dbs = (res.databases || []).map(function(d) {{
  let cols = 0;
  try {{ cols = db.getSiblingDB(d.name).getCollectionNames().length; }} catch (_e) {{}}
  return {{ name: d.name, sizeBytes: Number(d.sizeOnDisk || 0), empty: Boolean(d.empty), collections: cols }};
}});
let users = [];
try {{
  const ures = db.getSiblingDB("admin").system.users.find({{}}, {{ user: 1, db: 1, roles: 1 }}).toArray();
  users = ures.map(function(u) {{
    return {{ user: u.user, db: u.db, roles: (u.roles || []).map(function(r) {{ return r.role + "@" + r.db; }}) }};
  }});
}} catch (_e) {{}}
print("{JSON_MARKER}" + JSON.stringify({{ version: db.version(), databases: dbs, users: users }}));
"#
        );
        match run_mongo_js(&cfg, auth.as_ref(), &script) {
            Ok(json_str) => {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(&json_str) {
                    overview.can_manage = true;
                    if let Some(v) = val.get("version").and_then(|x| x.as_str()) {
                        overview.version = format!("MongoDB {v}");
                    }
                    if let Some(arr) = val.get("databases").and_then(|x| x.as_array()) {
                        for d in arr {
                            let size_bytes = d.get("sizeBytes").and_then(|x| x.as_u64()).unwrap_or(0);
                            overview.databases.push(MongoDatabaseInfo {
                                name: d.get("name").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                                size_bytes,
                                size_pretty: crate::db_common::format_bytes_human(size_bytes),
                                empty: d.get("empty").and_then(|x| x.as_bool()).unwrap_or(false),
                                collections: d.get("collections").and_then(|x| x.as_u64()).unwrap_or(0),
                            });
                        }
                    }
                    if let Some(arr) = val.get("users").and_then(|x| x.as_array()) {
                        for u in arr {
                            let roles = u
                                .get("roles")
                                .and_then(|x| x.as_array())
                                .map(|rs| {
                                    rs.iter()
                                        .filter_map(|r| r.as_str().map(|s| s.to_string()))
                                        .collect()
                                })
                                .unwrap_or_default();
                            overview.users.push(MongoUserInfo {
                                user: u.get("user").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                                db: u.get("db").and_then(|x| x.as_str()).unwrap_or("").to_string(),
                                roles,
                            });
                        }
                    }
                } else {
                    overview.error = Some("解析 MongoDB 返回数据失败".to_string());
                }
            }
            Err(e) => {
                let hint = if cfg.auth_enabled && auth.is_none() {
                    "当前 MongoDB 已开启鉴权，请先在下方填写管理员连接凭据"
                } else {
                    "无法连接本机 MongoDB"
                };
                overview.error = Some(format!("{hint}：{e}"));
            }
        }
        overview
    }
}

pub fn create_database(
    data_dir: &Path,
    req: &CreateMongoDbRequest,
) -> Result<CreateMongoDbResponse, AppError> {
    let db_name = validate_mongo_db_name(&req.name)?;
    if RESERVED_DBS.contains(&db_name.as_str()) {
        return Err(AppError::Forbidden("禁止使用系统保留数据库名".to_string()));
    }
    let coll = if req.init_collection.trim().is_empty() {
        "_init".to_string()
    } else {
        validate_mongo_ident(&req.init_collection, "初始集合名")?
    };

    let mut username = String::new();
    let user_js = if req.create_user {
        let u = if req.username.trim().is_empty() {
            format!("{db_name}_user")
        } else {
            validate_mongo_ident(&req.username, "用户名")?
        };
        let pw = validate_mongo_password(&req.password)?;
        let uq = serde_json::to_string(&u).unwrap();
        let pq = serde_json::to_string(&pw).unwrap();
        let dq = serde_json::to_string(&db_name).unwrap();
        username = u;
        format!(
            "targetDb.createUser({{ user: {uq}, pwd: {pq}, roles: [{{ role: \"readWrite\", db: {dq} }}] }});\n"
        )
    } else {
        String::new()
    };

    let dq = serde_json::to_string(&db_name).unwrap();
    let cq = serde_json::to_string(&coll).unwrap();
    let script = format!(
        "const targetDb = db.getSiblingDB({dq});\ntargetDb.createCollection({cq});\n{user_js}print(\"__ZMPANEL_JSON__:\" + JSON.stringify({{ok: true}}));\n"
    );
    let (_, cfg) = read_local_conf();
    let auth = load_admin_auth(data_dir);
    run_mongo_js(&cfg, auth.as_ref(), &script)?;

    let uri_hint = if !username.is_empty() {
        format!(
            "mongodb://{username}:<密码>@127.0.0.1:{}/{db_name}?authSource={db_name}",
            cfg.port
        )
    } else {
        format!("mongodb://127.0.0.1:{}/{db_name}", cfg.port)
    };
    Ok(CreateMongoDbResponse {
        name: db_name,
        username,
        uri_hint,
    })
}

pub fn drop_database(data_dir: &Path, name: &str) -> Result<(), AppError> {
    let db_name = validate_mongo_db_name(name)?;
    if RESERVED_DBS.contains(&db_name.as_str()) {
        return Err(AppError::Forbidden(
            "安全保护：禁止删除系统内置数据库".to_string(),
        ));
    }
    let dq = serde_json::to_string(&db_name).unwrap();
    let script = format!(
        "db.getSiblingDB({dq}).dropDatabase();\nprint(\"__ZMPANEL_JSON__:\" + JSON.stringify({{ok: true}}));\n"
    );
    let (_, cfg) = read_local_conf();
    let auth = load_admin_auth(data_dir);
    run_mongo_js(&cfg, auth.as_ref(), &script)?;
    Ok(())
}

pub fn create_user(data_dir: &Path, req: &CreateMongoUserRequest) -> Result<String, AppError> {
    let db_name = validate_mongo_db_name(&req.db)?;
    let user = validate_mongo_ident(&req.username, "用户名")?;
    let pw = validate_mongo_password(&req.password)?;
    let role = validate_mongo_role(&req.role)?;

    let dq = serde_json::to_string(&db_name).unwrap();
    let uq = serde_json::to_string(&user).unwrap();
    let pq = serde_json::to_string(&pw).unwrap();
    let rq = serde_json::to_string(&role).unwrap();
    let script = format!(
        "db.getSiblingDB({dq}).createUser({{ user: {uq}, pwd: {pq}, roles: [{{ role: {rq}, db: {dq} }}] }});\nprint(\"__ZMPANEL_JSON__:\" + JSON.stringify({{ok: true}}));\n"
    );
    let (_, cfg) = read_local_conf();
    let auth = load_admin_auth(data_dir);
    run_mongo_js(&cfg, auth.as_ref(), &script)?;
    Ok(user)
}

pub fn reset_user_password(
    data_dir: &Path,
    username: &str,
    req: &ResetMongoPasswordRequest,
) -> Result<(), AppError> {
    let user = validate_mongo_ident(username, "用户名")?;
    let db_name = validate_mongo_db_name(&req.db)?;
    let pw = validate_mongo_password(&req.password)?;
    let dq = serde_json::to_string(&db_name).unwrap();
    let uq = serde_json::to_string(&user).unwrap();
    let pq = serde_json::to_string(&pw).unwrap();
    let script = format!(
        "db.getSiblingDB({dq}).changeUserPassword({uq}, {pq});\nprint(\"__ZMPANEL_JSON__:\" + JSON.stringify({{ok: true}}));\n"
    );
    let (_, cfg) = read_local_conf();
    let auth = load_admin_auth(data_dir);
    run_mongo_js(&cfg, auth.as_ref(), &script)?;
    Ok(())
}

pub fn drop_user(data_dir: &Path, db: &str, username: &str) -> Result<(), AppError> {
    let db_name = validate_mongo_db_name(db)?;
    let user = validate_mongo_ident(username, "用户名")?;
    let dq = serde_json::to_string(&db_name).unwrap();
    let uq = serde_json::to_string(&user).unwrap();
    let script = format!(
        "db.getSiblingDB({dq}).dropUser({uq});\nprint(\"__ZMPANEL_JSON__:\" + JSON.stringify({{ok: true}}));\n"
    );
    let (_, cfg) = read_local_conf();
    let auth = load_admin_auth(data_dir);
    run_mongo_js(&cfg, auth.as_ref(), &script)?;
    Ok(())
}

pub fn apply_native_settings(req: &MongoSettingsRequest) -> Result<String, AppError> {
    let bind_ip = crate::db_common::validate_ip_list(&req.bind_ip, ',', false, false)?;
    if req.port == 0 {
        return Err(AppError::BadRequest("端口需在 1~65535 之间".to_string()));
    }
    let clean = MongoSettingsRequest {
        bind_ip,
        port: req.port,
        cache_size_gb: req.cache_size_gb.clamp(0.1, 64.0),
        auth_enabled: req.auth_enabled,
    };
    let Some(conf_path) = find_mongod_conf() else {
        return Err(AppError::NotFound(
            "未找到宿主机 MongoDB 配置文件（/etc/mongod.conf 或 /etc/mongodb.conf）".to_string(),
        ));
    };
    let old_content = fs::read_to_string(&conf_path)
        .map_err(|e| AppError::Forbidden(format!("读取 mongod.conf 失败: {e}")))?;
    let new_content = update_mongod_conf(&old_content, &clean);
    crate::db_common::atomic_write_config(&conf_path, &new_content)?;
    Ok(format!(
        "已安全写入 {}（原配置已备份为 .zmpanel.bak），请点击「重启」使参数生效",
        conf_path.to_string_lossy()
    ))
}

pub fn control_service(action: &str) -> Result<String, AppError> {
    crate::db_common::control_native_service(
        MONGO_SERVICE_CANDIDATES,
        action,
        "MongoDB",
        &["start", "stop", "restart"],
    )
}

pub fn backup_database(data_dir: &Path, name: &str) -> Result<MongoBackupFile, AppError> {
    let db_name = validate_mongo_db_name(name)?;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (data_dir, db_name);
        return Err(AppError::BadRequest(
            "原生 MongoDB 备份仅支持 Linux 服务器".to_string(),
        ));
    }
    #[cfg(target_os = "linux")]
    {
        let Some(dump_bin) = crate::db_common::find_executable(MONGODUMP_CANDIDATES) else {
            return Err(AppError::BadRequest(
                "未检测到 mongodump 工具，请先安装 mongodb-database-tools".to_string(),
            ));
        };
        let (_, cfg) = read_local_conf();
        let auth = load_admin_auth(data_dir);
        let dir = mongo_backup_dir(data_dir);
        fs::create_dir_all(&dir)
            .map_err(|e| AppError::Internal(format!("创建 MongoDB 备份目录失败: {e}")))?;
        let ts = Utc::now().format("%Y%m%d-%H%M%S");
        let filename = format!("{db_name}-{ts}.archive.gz");
        let out_path = dir.join(&filename);

        let host = crate::db_common::pick_local_connect_host(&cfg.bind_ip);
        let mut cmd = Command::new(dump_bin);
        let _auth_cfg_guard = if let Some(a) = auth {
            let mut tmp_cfg = tempfile::Builder::new()
                .suffix(".yaml")
                .tempfile()
                .map_err(|e| AppError::Internal(format!("创建临时备份配置失败: {e}")))?;
            {
                use std::os::unix::fs::PermissionsExt;
                tmp_cfg
                    .as_file()
                    .set_permissions(fs::Permissions::from_mode(0o600))
                    .map_err(|e| AppError::Internal(e.to_string()))?;
            }
            let uri = format!(
                "mongodb://{}:{}@{host}:{}/{db_name}?authSource={}",
                percent_encode(&a.username),
                percent_encode(&a.password),
                cfg.port,
                percent_encode(&a.auth_source),
            );
            let yaml = format!("uri: {}\n", serde_json::to_string(&uri).unwrap());
            tmp_cfg
                .write_all(yaml.as_bytes())
                .map_err(|e| AppError::Internal(format!("写入临时备份配置失败: {e}")))?;
            tmp_cfg
                .flush()
                .map_err(|e| AppError::Internal(format!("刷新临时备份配置失败: {e}")))?;
            cmd.args(["--config", &tmp_cfg.path().to_string_lossy()]);
            Some(tmp_cfg)
        } else {
            let ip = crate::db_common::pick_local_connect_ip(&cfg.bind_ip);
            cmd.args(["--host", &ip, "--port", &cfg.port.to_string(), "--db", &db_name]);
            None
        };
        cmd.args(["--archive", "--gzip"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| AppError::BadRequest(format!("无法启动 mongodump: {e}")))?;
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| AppError::Internal("无法读取 mongodump 输出".to_string()))?;
        let mut tmp = tempfile::NamedTempFile::new_in(&dir)
            .map_err(|e| AppError::Internal(format!("创建临时归档文件失败: {e}")))?;
        std::io::copy(&mut stdout, &mut tmp)
            .map_err(|e| AppError::Internal(format!("写入归档备份失败: {e}")))?;
        let out = child
            .wait_with_output()
            .map_err(|e| AppError::Internal(format!("等待 mongodump 结束失败: {e}")))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(AppError::BadRequest(format!("mongodump 备份失败: {err}")));
        }

        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let persisted = tmp
            .persist(&out_path)
            .map_err(|e| AppError::Internal(format!("保存归档备份失败: {e}")))?;
        let size_bytes = persisted.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(MongoBackupFile {
            filename,
            size_bytes,
            created_at: Utc::now().timestamp(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_updates_mongod_yaml_preserving_comments() {
        let orig = "\
# mongod.conf
storage:
  dbPath: /var/lib/mongodb
  wiredTiger:
    engineConfig:
      cacheSizeGB: 0.50

net:
  port: 27017
  bindIp: 127.0.0.1 # local only

#security:
";
        let parsed = parse_mongod_conf(orig);
        assert_eq!(parsed.port, 27017);
        assert_eq!(parsed.bind_ip, "127.0.0.1");
        assert!(!parsed.auth_enabled);
        assert!((parsed.cache_size_gb - 0.5).abs() < 1e-6);

        let updated = update_mongod_conf(
            orig,
            &MongoSettingsRequest {
                bind_ip: "127.0.0.1,192.0.2.10".to_string(),
                port: 27018,
                cache_size_gb: 0.25,
                auth_enabled: true,
            },
        );
        assert!(updated.contains("# mongod.conf"));
        assert!(updated.contains("dbPath: /var/lib/mongodb"));
        let reparsed = parse_mongod_conf(&updated);
        assert_eq!(reparsed.port, 27018);
        assert_eq!(reparsed.bind_ip, "127.0.0.1,192.0.2.10");
        assert!(reparsed.auth_enabled);
        assert!((reparsed.cache_size_gb - 0.25).abs() < 1e-6);

        let disabled = update_mongod_conf(
            &updated,
            &MongoSettingsRequest {
                bind_ip: "127.0.0.1".to_string(),
                port: 27017,
                cache_size_gb: 0.25,
                auth_enabled: false,
            },
        );
        assert!(!parse_mongod_conf(&disabled).auth_enabled);
    }

    #[test]
    fn validates_mongo_identifiers_roles_and_passwords() {
        assert_eq!(validate_mongo_db_name("app_db-1").unwrap(), "app_db-1");
        assert!(validate_mongo_db_name("bad db").is_err());
        assert!(validate_mongo_db_name("bad.name").is_err());
        assert!(validate_mongo_db_name("../etc").is_err());
        assert!(validate_mongo_role("readWrite").is_ok());
        assert!(validate_mongo_role("dropEverything").is_err());
        assert!(validate_mongo_password("short").is_err());
        assert!(validate_mongo_password("StrongPass!123").is_ok());
        assert!(validate_backup_filename("app-20261224-120000.archive.gz").is_ok());
        assert!(validate_backup_filename("../secret.archive.gz").is_err());
    }
}
