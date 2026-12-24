//! Native PostgreSQL administration (Zero-shell, zero-dependency, peer auth via `psql`/`pg_dump`).
//! Passwords are always sent over stdin to `psql` and never passed in command-line arguments.
#[cfg(target_os = "linux")]
use chrono::Utc;
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};
use zmpanel_core::AppError;

pub use crate::db_common::DbBackupFile as PgBackupFile;

#[derive(Debug, Clone, Serialize)]
pub struct PgDatabaseInfo {
    pub name: String,
    pub owner: String,
    pub encoding: String,
    pub size_bytes: u64,
    pub size_pretty: String,
    pub connections: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct PgRoleInfo {
    pub name: String,
    pub is_superuser: bool,
    pub can_login: bool,
    pub conn_limit: i32,
    pub is_system: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PgOverview {
    pub installed: bool,
    pub running: bool,
    pub can_manage: bool,
    pub version: String,
    pub port: u16,
    pub listen_addresses: String,
    pub shared_buffers: String,
    pub max_connections: u32,
    pub work_mem: String,
    pub config_file: String,
    pub hba_file: String,
    pub error: Option<String>,
    pub databases: Vec<PgDatabaseInfo>,
    pub roles: Vec<PgRoleInfo>,
    pub backups: Vec<PgBackupFile>,
}

#[derive(Debug, Deserialize)]
pub struct CreatePgDatabaseRequest {
    pub name: String,
    #[serde(default)]
    pub owner: String,
    #[serde(default)]
    pub create_owner: bool,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub encoding: String,
}

#[derive(Debug, Deserialize)]
pub struct CreatePgRoleRequest {
    pub name: String,
    pub password: String,
    pub conn_limit: Option<i32>,
}

#[derive(Debug, Deserialize)]
pub struct ResetPgPasswordRequest {
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct PgGrantRequest {
    pub database: String,
    pub role: String,
    pub action: String, // grant / revoke
}

#[derive(Debug, Deserialize)]
pub struct PgSettingsRequest {
    pub listen_addresses: String,
    pub shared_buffers_mb: u32,
    pub max_connections: u32,
    pub work_mem_mb: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct CreatePgDatabaseResponse {
    pub name: String,
    pub owner: String,
    pub dsn_hint: String,
}

const RESERVED_DBS: &[&str] = &["postgres", "template0", "template1"];
const RESERVED_ROLES: &[&str] = &["postgres"];

pub fn validate_pg_ident(raw: &str, kind: &str) -> Result<String, AppError> {
    let s = raw.trim();
    if s.is_empty() || s.len() > 63 {
        return Err(AppError::BadRequest(format!(
            "{kind}长度需在 1~63 字符之间"
        )));
    }
    let mut chars = s.chars();
    let first = chars.next().unwrap();
    if !(first.is_ascii_alphabetic() || first == '_') {
        return Err(AppError::BadRequest(format!(
            "{kind}必须以英文字母或下划线开头"
        )));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-')) {
        return Err(AppError::BadRequest(format!(
            "{kind}仅允许英文字母、数字、下划线和短横线"
        )));
    }
    Ok(s.to_string())
}

pub fn validate_pg_password(raw: &str) -> Result<String, AppError> {
    if raw.len() < 8 {
        return Err(AppError::BadRequest("数据库密码至少 8 个字符".to_string()));
    }
    if raw.len() > 128 || raw.contains('\0') {
        return Err(AppError::BadRequest("数据库密码格式无效".to_string()));
    }
    Ok(raw.to_string())
}

pub fn validate_pg_encoding(raw: &str) -> Result<String, AppError> {
    let enc = if raw.trim().is_empty() {
        "UTF8"
    } else {
        raw.trim()
    };
    let upper = enc.to_ascii_uppercase();
    if matches!(upper.as_str(), "UTF8" | "SQL_ASCII" | "LATIN1") {
        Ok(upper)
    } else {
        Err(AppError::BadRequest(
            "字符编码仅支持 UTF8 / SQL_ASCII / LATIN1".to_string(),
        ))
    }
}

pub fn validate_pg_listen_addresses(raw: &str) -> Result<String, AppError> {
    if raw.trim().is_empty() {
        return Ok("localhost".to_string());
    }
    crate::db_common::validate_ip_list(raw, ',', true, false)
}

pub fn validate_backup_filename(name: &str) -> Result<String, AppError> {
    crate::db_common::validate_backup_filename(name, ".sql")
}

pub fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

pub fn quote_literal(val: &str) -> String {
    format!("'{}'", val.replace('\'', "''"))
}

pub fn pg_backup_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("backups").join("pg")
}

#[cfg(target_os = "linux")]
fn lookup_postgres_user() -> Option<(u32, u32, String)> {
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    for line in passwd.lines() {
        let mut parts = line.split(':');
        let name = parts.next()?;
        let _pw = parts.next();
        let uid = parts.next()?.parse::<u32>().ok()?;
        let gid = parts.next()?.parse::<u32>().ok()?;
        let _gecos = parts.next();
        let home = parts.next().unwrap_or("/tmp").to_string();
        if name == "postgres" {
            return Some((uid, gid, home));
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn prepare_pg_command(bin: &str, args: &[&str]) -> Command {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .current_dir("/tmp")
        .env("LC_ALL", "C")
        .env("LANG", "C");
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        // Drop privileges directly to postgres when running as root (no shell, no `su`/`runuser` dependency).
        if unsafe { libc::geteuid() } == 0
            && let Some((uid, gid, home)) = lookup_postgres_user()
        {
            cmd.uid(uid)
                .gid(gid)
                .env("USER", "postgres")
                .env("LOGNAME", "postgres")
                .env("HOME", home);
        }
    }
    cmd
}

fn run_psql_sql(sql: &str, database: &str, tuples_only: bool) -> Result<String, AppError> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (sql, database, tuples_only);
        return Err(AppError::BadRequest(
            "原生 PostgreSQL 管理仅支持 Linux 服务器".to_string(),
        ));
    }
    #[cfg(target_os = "linux")]
    {
        let mut args = vec!["-X", "-q", "-v", "ON_ERROR_STOP=1", "-d", database, "-f", "-"];
        if tuples_only {
            args.insert(0, "-At");
            args.insert(1, "-F");
            args.insert(2, "\t");
        }
        let mut child = prepare_pg_command("psql", &args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| AppError::BadRequest(format!("无法调用 psql: {e}")))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(sql.as_bytes())
                .map_err(|e| AppError::Internal(format!("写入 SQL 至 psql 失败: {e}")))?;
        }
        let out = child
            .wait_with_output()
            .map_err(|e| AppError::Internal(format!("等待 psql 执行失败: {e}")))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
        } else {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(AppError::BadRequest(if err.is_empty() {
                "PostgreSQL 执行失败".to_string()
            } else {
                err
            }))
        }
    }
}

pub fn list_backups(data_dir: &Path) -> Vec<PgBackupFile> {
    crate::db_common::list_backup_files(&pg_backup_dir(data_dir), ".sql")
}

pub fn get_overview(data_dir: &Path) -> PgOverview {
    let store_dir = data_dir.join("store");
    let app = crate::store::list_store_apps(&store_dir)
        .into_iter()
        .find(|a| a.id == "postgresql");
    let installed = app.as_ref().is_some_and(|a| a.installed);
    let running = app.as_ref().is_some_and(|a| a.running);
    let version = app.map(|a| a.version).unwrap_or_default();
    let backups = list_backups(data_dir);

    let mut overview = PgOverview {
        installed,
        running,
        can_manage: false,
        version,
        port: 5432,
        listen_addresses: String::new(),
        shared_buffers: String::new(),
        max_connections: 100,
        work_mem: String::new(),
        config_file: String::new(),
        hba_file: String::new(),
        error: None,
        databases: Vec::new(),
        roles: Vec::new(),
        backups,
    };

    if !installed {
        return overview;
    }
    if !running {
        overview.error = Some("PostgreSQL 服务当前未运行，请先点击「启动」后再管理数据库".to_string());
        return overview;
    }

    match run_psql_sql(
        "SELECT name, setting, unit FROM pg_settings WHERE name IN ('listen_addresses','port','shared_buffers','max_connections','work_mem','config_file','hba_file');",
        "postgres",
        true,
    ) {
        Ok(raw) => {
            overview.can_manage = true;
            for line in raw.lines() {
                let mut cols = line.split('\t');
                let Some(name) = cols.next() else { continue };
                let val = cols.next().unwrap_or("");
                let unit = cols.next().unwrap_or("");
                match name {
                    "listen_addresses" => overview.listen_addresses = val.to_string(),
                    "port" => overview.port = val.parse().unwrap_or(5432),
                    "max_connections" => overview.max_connections = val.parse().unwrap_or(100),
                    "config_file" => overview.config_file = val.to_string(),
                    "hba_file" => overview.hba_file = val.to_string(),
                    "shared_buffers" => {
                        if unit == "8kB"
                            && let Ok(pages) = val.parse::<u64>()
                        {
                            overview.shared_buffers = format!("{}MB", (pages * 8) / 1024);
                        } else {
                            overview.shared_buffers = format!("{val}{unit}");
                        }
                    }
                    "work_mem" => {
                        if unit == "kB"
                            && let Ok(kb) = val.parse::<u64>()
                        {
                            overview.work_mem = if kb >= 1024 && kb % 1024 == 0 {
                                format!("{}MB", kb / 1024)
                            } else {
                                format!("{kb}kB")
                            };
                        } else {
                            overview.work_mem = format!("{val}{unit}");
                        }
                    }
                    _ => {}
                }
            }
        }
        Err(e) => {
            overview.error = Some(format!("无法通过本地 peer 认证连接 PostgreSQL：{e}"));
            return overview;
        }
    }

    if let Ok(raw) = run_psql_sql(
        "SELECT d.datname, pg_get_userbyid(d.datdba), pg_encoding_to_char(d.encoding), pg_database_size(d.datname), pg_size_pretty(pg_database_size(d.datname)), (SELECT count(*) FROM pg_stat_activity a WHERE a.datname = d.datname) FROM pg_database d WHERE d.datistemplate = false ORDER BY d.datname;",
        "postgres",
        true,
    ) {
        for line in raw.lines() {
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() >= 6 {
                overview.databases.push(PgDatabaseInfo {
                    name: cols[0].to_string(),
                    owner: cols[1].to_string(),
                    encoding: cols[2].to_string(),
                    size_bytes: cols[3].parse().unwrap_or(0),
                    size_pretty: cols[4].to_string(),
                    connections: cols[5].parse().unwrap_or(0),
                });
            }
        }
    }

    if let Ok(raw) = run_psql_sql(
        "SELECT rolname, rolsuper, rolcanlogin, rolconnlimit FROM pg_roles WHERE rolname NOT LIKE 'pg_%' ORDER BY rolname;",
        "postgres",
        true,
    ) {
        for line in raw.lines() {
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() >= 4 {
                let name = cols[0].to_string();
                let is_system = RESERVED_ROLES.contains(&name.as_str());
                overview.roles.push(PgRoleInfo {
                    name,
                    is_superuser: cols[1] == "t",
                    can_login: cols[2] == "t",
                    conn_limit: cols[3].parse().unwrap_or(-1),
                    is_system,
                });
            }
        }
    }

    overview
}

pub fn create_database(req: &CreatePgDatabaseRequest) -> Result<CreatePgDatabaseResponse, AppError> {
    let db_name = validate_pg_ident(&req.name, "数据库名")?;
    if RESERVED_DBS.contains(&db_name.to_ascii_lowercase().as_str()) {
        return Err(AppError::Forbidden("禁止使用系统保留数据库名".to_string()));
    }
    let encoding = validate_pg_encoding(&req.encoding)?;
    let owner = if req.owner.trim().is_empty() {
        if req.create_owner {
            db_name.clone()
        } else {
            "postgres".to_string()
        }
    } else {
        validate_pg_ident(&req.owner, "属主用户名")?
    };

    if req.create_owner {
        if RESERVED_ROLES.contains(&owner.to_ascii_lowercase().as_str()) {
            return Err(AppError::BadRequest(
                "postgres 为系统管理员，如需修改其密码请在用户列表操作".to_string(),
            ));
        }
        let pw = validate_pg_password(&req.password)?;
        let role_sql = format!(
            "CREATE ROLE {} WITH LOGIN PASSWORD {};",
            quote_ident(&owner),
            quote_literal(&pw)
        );
        run_psql_sql(&role_sql, "postgres", false)?;
    }

    let db_sql = format!(
        "CREATE DATABASE {} WITH OWNER {} ENCODING {};",
        quote_ident(&db_name),
        quote_ident(&owner),
        quote_literal(&encoding)
    );
    if let Err(err) = run_psql_sql(&db_sql, "postgres", false) {
        if req.create_owner {
            let _ = run_psql_sql(
                &format!("DROP ROLE IF EXISTS {};", quote_ident(&owner)),
                "postgres",
                false,
            );
        }
        return Err(err);
    }

    // Restrict PUBLIC connect access and ensure owner has full database privileges.
    let grant_sql = format!(
        "REVOKE ALL ON DATABASE {} FROM PUBLIC;\nGRANT ALL PRIVILEGES ON DATABASE {} TO {};",
        quote_ident(&db_name),
        quote_ident(&db_name),
        quote_ident(&owner)
    );
    let _ = run_psql_sql(&grant_sql, "postgres", false);

    let dsn_hint = format!(
        "postgresql://{}:<密码>@127.0.0.1:5432/{}",
        owner, db_name
    );
    Ok(CreatePgDatabaseResponse {
        name: db_name,
        owner,
        dsn_hint,
    })
}

pub fn drop_database(name: &str, force: bool) -> Result<(), AppError> {
    let db_name = validate_pg_ident(name, "数据库名")?;
    if RESERVED_DBS.contains(&db_name.to_ascii_lowercase().as_str()) {
        return Err(AppError::Forbidden(
            "安全保护：禁止删除系统内置数据库".to_string(),
        ));
    }
    if force {
        let kill_sql = format!(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = {} AND pid <> pg_backend_pid();",
            quote_literal(&db_name)
        );
        let _ = run_psql_sql(&kill_sql, "postgres", false);
    }
    let drop_sql = format!("DROP DATABASE {};", quote_ident(&db_name));
    run_psql_sql(&drop_sql, "postgres", false)?;
    Ok(())
}

pub fn create_role(req: &CreatePgRoleRequest) -> Result<String, AppError> {
    let role = validate_pg_ident(&req.name, "用户名")?;
    if RESERVED_ROLES.contains(&role.to_ascii_lowercase().as_str())
        || role.to_ascii_lowercase().starts_with("pg_")
    {
        return Err(AppError::Forbidden("禁止创建系统保留角色名".to_string()));
    }
    let pw = validate_pg_password(&req.password)?;
    let limit = req.conn_limit.unwrap_or(-1).clamp(-1, 2000);
    let sql = format!(
        "CREATE ROLE {} WITH LOGIN PASSWORD {} CONNECTION LIMIT {};",
        quote_ident(&role),
        quote_literal(&pw),
        limit
    );
    run_psql_sql(&sql, "postgres", false)?;
    Ok(role)
}

pub fn reset_role_password(name: &str, password: &str) -> Result<(), AppError> {
    let role = validate_pg_ident(name, "用户名")?;
    if role.to_ascii_lowercase().starts_with("pg_") {
        return Err(AppError::Forbidden("禁止修改内置角色密码".to_string()));
    }
    let pw = validate_pg_password(password)?;
    let sql = format!(
        "ALTER ROLE {} WITH LOGIN PASSWORD {};",
        quote_ident(&role),
        quote_literal(&pw)
    );
    run_psql_sql(&sql, "postgres", false)?;
    Ok(())
}

pub fn drop_role(name: &str) -> Result<(), AppError> {
    let role = validate_pg_ident(name, "用户名")?;
    if RESERVED_ROLES.contains(&role.to_ascii_lowercase().as_str())
        || role.to_ascii_lowercase().starts_with("pg_")
    {
        return Err(AppError::Forbidden("禁止删除系统内置角色".to_string()));
    }
    let sql = format!("DROP ROLE {};", quote_ident(&role));
    run_psql_sql(&sql, "postgres", false)?;
    Ok(())
}

pub fn set_database_privilege(req: &PgGrantRequest) -> Result<(), AppError> {
    let db = validate_pg_ident(&req.database, "数据库名")?;
    let role = validate_pg_ident(&req.role, "用户名")?;
    if role.to_ascii_lowercase().starts_with("pg_") {
        return Err(AppError::Forbidden("禁止对内置角色执行授权".to_string()));
    }
    let sql = match req.action.to_ascii_lowercase().as_str() {
        "grant" => format!(
            "GRANT ALL PRIVILEGES ON DATABASE {} TO {};",
            quote_ident(&db),
            quote_ident(&role)
        ),
        "revoke" => format!(
            "REVOKE ALL PRIVILEGES ON DATABASE {} FROM {};",
            quote_ident(&db),
            quote_ident(&role)
        ),
        _ => return Err(AppError::BadRequest("action 仅支持 grant / revoke".to_string())),
    };
    run_psql_sql(&sql, "postgres", false)?;
    Ok(())
}

pub fn apply_native_settings(req: &PgSettingsRequest) -> Result<String, AppError> {
    let listen = validate_pg_listen_addresses(&req.listen_addresses)?;
    let sb_mb = req.shared_buffers_mb.clamp(16, 16384);
    let max_conn = req.max_connections.clamp(10, 2000);
    let work_mb = req.work_mem_mb.unwrap_or(4).clamp(1, 512);

    // Each ALTER SYSTEM must run outside a transaction block.
    run_psql_sql(
        &format!("ALTER SYSTEM SET listen_addresses = {};", quote_literal(&listen)),
        "postgres",
        false,
    )?;
    run_psql_sql(
        &format!(
            "ALTER SYSTEM SET shared_buffers = {};",
            quote_literal(&format!("{sb_mb}MB"))
        ),
        "postgres",
        false,
    )?;
    run_psql_sql(
        &format!("ALTER SYSTEM SET max_connections = {max_conn};"),
        "postgres",
        false,
    )?;
    run_psql_sql(
        &format!(
            "ALTER SYSTEM SET work_mem = {};",
            quote_literal(&format!("{work_mb}MB"))
        ),
        "postgres",
        false,
    )?;
    let _ = run_psql_sql("SELECT pg_reload_conf();", "postgres", false);

    Ok("参数已通过 ALTER SYSTEM 写入 postgresql.auto.conf（work_mem 已热重载；listen_addresses / shared_buffers / max_connections 需重启 PostgreSQL 服务生效）".to_string())
}

pub fn control_service(action: &str) -> Result<String, AppError> {
    crate::db_common::control_native_service(
        &["postgresql"],
        action,
        "PostgreSQL",
        &["start", "stop", "restart", "reload"],
    )
}

pub fn backup_database(data_dir: &Path, name: &str) -> Result<PgBackupFile, AppError> {
    let db = validate_pg_ident(name, "数据库名")?;
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (data_dir, db);
        return Err(AppError::BadRequest(
            "原生 PostgreSQL 备份仅支持 Linux 服务器".to_string(),
        ));
    }
    #[cfg(target_os = "linux")]
    {
        let dir = pg_backup_dir(data_dir);
        fs::create_dir_all(&dir)
            .map_err(|e| AppError::Internal(format!("创建 PG 备份目录失败: {e}")))?;
        let ts = Utc::now().format("%Y%m%d-%H%M%S");
        let filename = format!("{db}-{ts}.sql");
        let out_path = dir.join(&filename);

        let mut child = prepare_pg_command(
            "pg_dump",
            &["--clean", "--if-exists", "--no-owner", "-d", &db],
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| AppError::BadRequest(format!("无法调用 pg_dump: {e}")))?;

        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| AppError::Internal("无法读取 pg_dump 输出".to_string()))?;
        let mut tmp = tempfile::NamedTempFile::new_in(&dir)
            .map_err(|e| AppError::Internal(format!("创建临时备份文件失败: {e}")))?;
        std::io::copy(&mut stdout, &mut tmp)
            .map_err(|e| AppError::Internal(format!("写入 SQL 备份失败: {e}")))?;
        let out = child
            .wait_with_output()
            .map_err(|e| AppError::Internal(format!("等待 pg_dump 结束失败: {e}")))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(AppError::BadRequest(format!("pg_dump 备份失败: {err}")));
        }

        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let persisted = tmp
            .persist(&out_path)
            .map_err(|e| AppError::Internal(format!("保存备份文件失败: {e}")))?;
        let size_bytes = persisted.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(PgBackupFile {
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
    fn validates_pg_identifiers_passwords_and_listen_addresses() {
        assert_eq!(validate_pg_ident("app_db-1", "数据库名").unwrap(), "app_db-1");
        assert!(validate_pg_ident("1bad", "数据库名").is_err());
        assert!(validate_pg_ident("bad;drop", "数据库名").is_err());
        assert!(validate_pg_ident("bad\"quote", "数据库名").is_err());
        assert!(validate_pg_ident("", "数据库名").is_err());

        assert!(validate_pg_password("short").is_err());
        assert!(validate_pg_password("StrongPass123!").is_ok());

        assert_eq!(quote_ident("my\"db"), "\"my\"\"db\"");
        assert_eq!(quote_literal("pa'ss"), "'pa''ss'");

        assert_eq!(validate_pg_listen_addresses("*").unwrap(), "*");
        assert_eq!(
            validate_pg_listen_addresses("127.0.0.1, localhost").unwrap(),
            "127.0.0.1,localhost"
        );
        assert!(validate_pg_listen_addresses("127.0.0.1; rm -rf /").is_err());

        assert!(validate_backup_filename("appdb-20261224-120000.sql").is_ok());
        assert!(validate_backup_filename("../secret.sql").is_err());
        assert!(validate_backup_filename("bad.txt").is_err());
    }
}
