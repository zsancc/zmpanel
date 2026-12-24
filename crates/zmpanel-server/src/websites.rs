use chrono::Utc;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use zmpanel_core::{AppError, NginxSecurityConfig, SslCertificate, WebsiteKind, WebsiteRecord};

use crate::docker::split_command_args;
use crate::files;
use crate::state::AppState;
use crate::store;

fn site_command(site: &WebsiteRecord, logs_dir: &Path) -> Result<Command, AppError> {
    let tokens = split_command_args(&site.start_cmd)?;
    if tokens.is_empty() {
        return Err(AppError::BadRequest("请先填写启动命令".to_string()));
    }

    let work_dir = files::resolve_safe_path(&site.root_dir)?;
    if !work_dir.is_dir() {
        return Err(AppError::NotFound(format!(
            "项目根目录不存在: {}",
            site.root_dir
        )));
    }

    let site_logs_dir = logs_dir.join("sites");
    fs::create_dir_all(&site_logs_dir)
        .map_err(|e| AppError::Internal(format!("创建日志目录失败: {}", e)))?;
    let log_path = site_logs_dir.join(format!("{}.log", site.id));
    let stdout_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)
        .map_err(|e| AppError::Internal(format!("打开项目日志文件失败: {}", e)))?;
    let stderr_file = stdout_file
        .try_clone()
        .map_err(|e| AppError::Internal(format!("克隆日志句柄失败: {}", e)))?;

    let mut program = tokens[0].clone();
    let args = &tokens[1..];

    // Resolve Python virtual environment executable / PATH when kind == Python
    let mut extra_path_prefix: Option<PathBuf> = None;
    if site.kind == WebsiteKind::Python
        && let Some(ref venv) = site.python_venv
        && !venv.trim().is_empty()
    {
        let venv_path = PathBuf::from(venv.trim());
        #[cfg(windows)]
        let bin_dir = venv_path.join("Scripts");
        #[cfg(not(windows))]
        let bin_dir = venv_path.join("bin");

        if bin_dir.is_dir() {
            let candidate = bin_dir.join(&program);
            if candidate.is_file() {
                program = candidate.to_string_lossy().to_string();
            } else {
                #[cfg(windows)]
                {
                    let exe_cand = bin_dir.join(format!("{}.exe", program));
                    if exe_cand.is_file() {
                        program = exe_cand.to_string_lossy().to_string();
                    }
                }
            }
            extra_path_prefix = Some(bin_dir);
        }
    }

    let mut cmd = Command::new(&program);
    cmd.args(args)
        .current_dir(&work_dir)
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));

    if let Some(bin_dir) = extra_path_prefix {
        let cur_path = std::env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![bin_dir];
        paths.extend(std::env::split_paths(&cur_path));
        if let Ok(joined) = std::env::join_paths(paths) {
            cmd.env("PATH", joined);
        }
        if let Some(ref venv) = site.python_venv {
            cmd.env("VIRTUAL_ENV", venv);
        }
    }

    for line in site.env_vars.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            if !key.is_empty() {
                cmd.env(key, v.trim());
            }
        }
    }
    cmd.env("PORT", site.listen_port.to_string());

    Ok(cmd)
}

#[cfg(target_os = "linux")]
pub fn exec_site(site: &WebsiteRecord, data_dir: &Path) -> Result<(), AppError> {
    use std::os::unix::process::CommandExt;
    if matches!(site.kind, WebsiteKind::Proxy | WebsiteKind::Static) || !site.desired_running {
        return Err(AppError::Conflict("站点未启用进程托管".into()));
    }
    let mut cmd = site_command(site, &data_dir.join("logs"))?;
    Err(AppError::Internal(format!(
        "执行站点进程失败: {}",
        cmd.exec()
    )))
}

#[cfg(target_os = "linux")]
mod units {
    use super::*;
    fn error(e: impl std::fmt::Display) -> AppError {
        AppError::Internal(format!("站点 systemd 服务操作失败: {e}"))
    }

    pub(super) fn enabled() -> bool {
        std::env::var("ZMPANEL_SYSTEMD_SITES").as_deref() == Ok("1")
    }

    pub(super) fn name(id: &str) -> String {
        format!("zmpanel-site-{}.service", crate::auth::sha256_hex(id))
    }
    fn pid(unit: &str) -> Result<Option<u32>, AppError> {
        let out = Command::new("systemctl")
            .args(["show", "-p", "MainPID", "--value", unit])
            .output()
            .map_err(error)?;
        if out.status.code() == Some(4) {
            return Ok(None);
        }
        if !out.status.success() {
            return Err(error(String::from_utf8_lossy(&out.stderr)));
        }
        let pid = String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse::<u32>()
            .map_err(error)?;
        Ok((pid > 1).then_some(pid))
    }
    pub(super) fn stop(unit: &str) -> Result<(), AppError> {
        if pid(unit)?.is_none() {
            return Ok(());
        }
        let out = Command::new("systemctl")
            .args(["stop", unit])
            .output()
            .map_err(error)?;
        if !out.status.success() {
            return Err(error(String::from_utf8_lossy(&out.stderr)));
        }
        Ok(())
    }
    pub(super) fn start(
        site: &WebsiteRecord,
        logs: &Path,
        boot: bool,
    ) -> Result<(u32, OptionalChild), AppError> {
        let unit = name(&site.id);
        let current = pid(&unit)?;
        let id = if let Some(id) = current.filter(|_| boot) {
            id
        } else {
            if current.is_some() {
                stop(&unit)?;
            }
            let root = logs
                .parent()
                .ok_or_else(|| error("缺少数据目录"))?
                .canonicalize()
                .map_err(error)?;
            let exe = std::env::current_exe().map_err(error)?;
            // Only pass the site ID. The helper reads its own command and environment
            // from SQLite, so credentials never become systemd unit properties.
            let out = Command::new("systemd-run")
                .args([
                    "--quiet",
                    "--collect",
                    "--service-type=exec",
                    "--property=TimeoutStopSec=5s",
                    "--unit",
                    &unit,
                    "--",
                ])
                .arg(exe)
                .arg("--data-dir")
                .arg(root)
                .args(["run-site", &site.id])
                .output()
                .map_err(error)?;
            if !out.status.success() {
                return Err(error(String::from_utf8_lossy(&out.stderr)));
            }
            pid(&unit)?.ok_or_else(|| error("站点启动后立即退出，请检查日志"))?
        };
        let identity = leader_identity(id).map_err(error)?;
        Ok((id, OptionalChild::Service { unit, identity }))
    }
}

struct ManagedProc {
    child: OptionalChild,
    pid: Option<u32>,
    pid_file: Option<PathBuf>,
    restart_count: u32,
    recent_crashes: Vec<i64>,
    cooldown_until: i64,
    backoff_notice_pending: bool,
}

impl ManagedProc {
    fn stop(&mut self) -> Result<(), AppError> {
        #[cfg(target_os = "linux")]
        if let OptionalChild::Service { unit, .. } = &self.child {
            units::stop(unit)?;
        }
        if let OptionalChild::Running(ch) = &mut self.child {
            terminate_process_tree(ch.id(), Some(ch));
        }
        if let Some(path) = self.pid_file.take() {
            let _ = fs::remove_file(path);
        }
        Ok(())
    }

    /// Unified exit transition shared by `get_status()` and `reconcile()` so polling the
    /// websites page NEVER swallows crash counts or disables crash-loop backoff protection.
    fn poll_exit(&mut self, now: i64) -> bool {
        #[cfg(target_os = "linux")]
        if let OptionalChild::Service { identity, .. } = &self.child {
            if self.pid.and_then(|pid| leader_identity(pid).ok()).as_ref() == Some(identity) {
                return false;
            }
            self.mark_exited(now);
            return true;
        }
        let OptionalChild::Running(ch) = &mut self.child else {
            return true;
        };
        match child_exited(ch) {
            Ok(false) => return false,
            Err(err) => {
                tracing::warn!("检查站点进程状态失败: {err}");
                return false;
            }
            Ok(true) => {}
        }
        #[cfg(target_os = "linux")]
        {
            // WNOWAIT keeps the leader PID reserved until the group is cleared.
            signal_group(ch.id(), libc::SIGKILL);
            if let Err(err) = ch.wait() {
                tracing::warn!("回收站点进程失败: {err}");
                return false;
            }
        }
        self.mark_exited(now);
        true
    }

    fn mark_exited(&mut self, now: i64) {
        self.child = OptionalChild::Exited;
        self.pid = None;
        if let Some(ref pf) = self.pid_file {
            let _ = fs::remove_file(pf);
        }
        self.recent_crashes.retain(|&ts| now - ts <= 30);
        self.recent_crashes.push(now);
        if self.recent_crashes.len() >= 5 {
            self.cooldown_until = now + 60;
            self.recent_crashes.clear();
            self.backoff_notice_pending = true;
        }
    }
}

enum OptionalChild {
    Running(Child),
    #[cfg(target_os = "linux")]
    Service {
        unit: String,
        identity: String,
    },
    Exited,
}

#[cfg(target_os = "linux")]
pub(crate) fn child_exited(ch: &mut Child) -> std::io::Result<bool> {
    // Inspect only our own child. Never reap before signalling its process group.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::waitid(
            libc::P_PID,
            ch.id(),
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    if rc == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { info.si_pid() } != 0)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn child_exited(ch: &mut Child) -> std::io::Result<bool> {
    ch.try_wait().map(|status| status.is_some())
}

#[cfg(unix)]
fn signal_group(pid: u32, signal: libc::c_int) -> bool {
    pid > 1 && pid <= i32::MAX as u32 && unsafe { libc::kill(-(pid as i32), signal) == 0 }
}

pub(crate) fn terminate_process_tree(pid: u32, mut child: Option<&mut Child>) {
    #[cfg(unix)]
    {
        if signal_group(pid, libc::SIGTERM) {
            let deadline = std::time::Instant::now() + Duration::from_millis(2500);
            while std::time::Instant::now() < deadline {
                if let Some(ch) = child.as_deref_mut() {
                    if matches!(child_exited(ch), Ok(true)) {
                        break;
                    }
                } else if !signal_group(pid, 0) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            signal_group(pid, libc::SIGKILL);
        }
        if let Some(ch) = child {
            let _ = ch.kill();
            let _ = ch.wait();
        }
    }
    #[cfg(windows)]
    {
        if pid > 0 {
            let _ = Command::new("taskkill")
                .args(["/PID", &pid.to_string(), "/T", "/F"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        if let Some(ref mut ch) = child {
            let _ = ch.kill();
            let _ = ch.wait();
        }
    }
}

fn site_pid_file_path(logs_dir: &Path, site_id: &str) -> PathBuf {
    let base = logs_dir.parent().unwrap_or(logs_dir).join("run");
    base.join(format!("site-{}.pid", site_id))
}

#[cfg(target_os = "linux")]
fn leader_identity(pid: u32) -> std::io::Result<String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    // comm (field 2) may itself contain spaces and closing parentheses.
    let start = stat
        .rsplit_once(')')
        .and_then(|(_, fields)| fields.split_whitespace().nth(19))
        .and_then(|v| v.parse::<u64>().ok())
        .ok_or(std::io::ErrorKind::InvalidData)?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    Ok(format!("{}:{start}", boot.trim()))
}

fn record_launch(path: &Path, pid: u32, launch: uuid::Uuid) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    let identity = leader_identity(pid)?;
    #[cfg(not(target_os = "linux"))]
    let identity = "";
    fs::write(path, format!("{pid}\n{launch}\n{identity}\n"))
}

// An inherited launch identifier also identifies workers when the leader has
// already exited. A program name or numeric PID alone never proves ownership.
#[cfg(target_os = "linux")]
fn owns_group(pid: u32, launch: uuid::Uuid, identity: &str) -> bool {
    if pid <= 1 || pid > i32::MAX as u32 || pid as i32 == unsafe { libc::getpgrp() } {
        return false;
    }
    if let Ok(current) = leader_identity(pid) {
        return current == identity && unsafe { libc::getpgid(pid as i32) == pid as i32 };
    }
    let marker = format!("ZMPANEL_SITE_LAUNCH={launch}");
    let matches = |member: i32| {
        (unsafe { libc::getpgid(member) == pid as i32 })
            && fs::read(format!("/proc/{member}/environ")).is_ok_and(|bytes| {
                bytes
                    .split(|b| *b == 0)
                    .any(|item| item == marker.as_bytes())
            })
    };
    if !signal_group(pid, 0) {
        return false;
    }
    fs::read_dir("/proc").is_ok_and(|entries| {
        entries
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().to_str()?.parse::<i32>().ok())
            .any(matches)
    })
}

fn cleanup_stale_site_pid(path: &Path) -> Result<(), AppError> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(AppError::Internal(format!("读取站点进程记录失败: {e}"))),
    };
    #[cfg(target_os = "linux")]
    if let [pid, launch, identity] = raw.lines().collect::<Vec<_>>().as_slice()
        && let (Ok(pid), Ok(launch)) = (pid.parse(), launch.parse())
        && owns_group(pid, launch, identity)
    {
        terminate_process_tree(pid, None);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = raw;
    fs::remove_file(path).map_err(|e| AppError::Internal(format!("删除旧站点进程记录失败: {e}")))
}

/// Built-in cross-platform lightweight process supervisor for Rust / Go / Python web apps.
/// Works seamlessly on Debian (systemd), Alpine (OpenRC), LXC/OpenVZ NAT VPS without systemd, and Windows.
#[derive(Default)]
pub struct ProcessSupervisor {
    procs: Mutex<HashMap<String, ManagedProc>>,
}

impl Drop for ProcessSupervisor {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.procs.lock() {
            for (_, mut info) in guard.drain() {
                if matches!(info.child, OptionalChild::Running(_)) {
                    let _ = info.stop();
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct RuntimeStatus {
    pub status: String,
    pub pid: Option<u32>,
    pub restart_count: u32,
}

#[derive(PartialEq, Eq)]
enum StartReason {
    Manual,
    Boot,
    Restart,
}

impl ProcessSupervisor {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn get_status(&self, site_id: &str, kind: &WebsiteKind) -> RuntimeStatus {
        if matches!(kind, WebsiteKind::Proxy | WebsiteKind::Static) {
            return RuntimeStatus {
                status: "nginx".to_string(),
                pid: None,
                restart_count: 0,
            };
        }
        let mut guard = self.procs.lock().expect("supervisor poisoned");
        let now = Utc::now().timestamp();
        if let Some(proc_info) = guard.get_mut(site_id) {
            if !proc_info.poll_exit(now) {
                return RuntimeStatus {
                    status: "running".to_string(),
                    pid: proc_info.pid,
                    restart_count: proc_info.restart_count,
                };
            }
            let status = if proc_info.cooldown_until > now {
                "backoff".to_string()
            } else {
                "exited".to_string()
            };
            return RuntimeStatus {
                status,
                pid: None,
                restart_count: proc_info.restart_count,
            };
        }
        RuntimeStatus {
            status: "stopped".to_string(),
            pid: None,
            restart_count: 0,
        }
    }

    pub fn start_site(&self, site: &WebsiteRecord, logs_dir: &Path) -> Result<u32, AppError> {
        self.start_site_internal(site, logs_dir, StartReason::Manual)
    }

    fn start_site_internal(
        &self,
        site: &WebsiteRecord,
        logs_dir: &Path,
        reason: StartReason,
    ) -> Result<u32, AppError> {
        if matches!(site.kind, WebsiteKind::Proxy | WebsiteKind::Static) {
            return Err(AppError::BadRequest(
                "静态站点和纯反向代理站点由 Nginx 托管，无需启动独立后端进程".to_string(),
            ));
        }

        let pid_file = site_pid_file_path(logs_dir, &site.id);
        if let Some(parent) = pid_file.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| AppError::Internal(format!("创建站点运行目录失败: {e}")))?;
        }

        let mut cmd = site_command(site, logs_dir)?;
        // The Tokio thread that calls spawn may retire while the panel is still running.
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let launch = uuid::Uuid::new_v4();
        cmd.env("ZMPANEL_SITE_LAUNCH", launch.to_string());

        // Serialize replacement through publication to avoid losing track of concurrent starts.
        let mut guard = self.procs.lock().expect("supervisor poisoned");
        let is_auto_heal = reason == StartReason::Restart;
        if reason == StartReason::Boot && guard.contains_key(&site.id) {
            return Err(AppError::Conflict("站点已启动".into()));
        }
        if is_auto_heal
            && !guard
                .get(&site.id)
                .is_some_and(|p| matches!(p.child, OptionalChild::Exited))
        {
            return Err(AppError::Conflict("站点状态已改变".into()));
        }
        if let Some(info) = guard.get_mut(&site.id) {
            info.stop()?;
        }
        let old = guard.remove(&site.id);
        cleanup_stale_site_pid(&pid_file)?;
        let prev_restarts = old.as_ref().map_or(0, |p| p.restart_count);
        let recent_crashes = if is_auto_heal {
            old.map(|p| p.recent_crashes).unwrap_or_default()
        } else {
            Vec::new()
        };

        let mut spawn_local = || -> Result<(u32, OptionalChild), AppError> {
            let mut child = cmd
                .spawn()
                .map_err(|e| AppError::BadRequest(format!("启动项目进程失败: {e}")))?;
            let pid = child.id();

            if let Err(e) = record_launch(&pid_file, pid, launch) {
                terminate_process_tree(pid, Some(&mut child));
                return Err(AppError::Internal(format!("保存站点进程记录失败: {e}")));
            }

            Ok((pid, OptionalChild::Running(child)))
        };
        #[cfg(target_os = "linux")]
        let (pid, child) = if units::enabled() {
            units::start(site, logs_dir, reason == StartReason::Boot)?
        } else {
            spawn_local()?
        };
        #[cfg(not(target_os = "linux"))]
        let (pid, child) = spawn_local()?;
        guard.insert(
            site.id.clone(),
            ManagedProc {
                child,
                pid: Some(pid),
                pid_file: Some(pid_file),
                restart_count: if is_auto_heal { prev_restarts + 1 } else { 0 },
                recent_crashes,
                cooldown_until: 0,
                backoff_notice_pending: false,
            },
        );
        Ok(pid)
    }

    pub fn stop_site(&self, site_id: &str) -> Result<(), AppError> {
        let mut guard = self.procs.lock().expect("supervisor poisoned");
        if let Some(proc_info) = guard.get_mut(site_id) {
            proc_info.stop()?;
            guard.remove(site_id);
        } else {
            #[cfg(target_os = "linux")]
            if units::enabled() {
                units::stop(&units::name(site_id))?;
            }
        }
        Ok(())
    }

    /// Reconcile running children against desired DB state:
    /// - Bootstraps sites with `desired_running == true` on panel startup;
    /// - Automatically restarts crashed processes when `auto_restart == true`, with crash-loop backoff.
    pub fn reconcile(&self, sites: &[WebsiteRecord], logs_dir: &Path) -> Vec<(String, String)> {
        let mut crashes = Vec::new();
        let now = Utc::now().timestamp();
        for site in sites {
            if matches!(site.kind, WebsiteKind::Proxy | WebsiteKind::Static) {
                continue;
            }
            if !site.desired_running || site.start_cmd.trim().is_empty() {
                continue;
            }

            let mut should_spawn = false;
            let mut is_heal = false;
            let mut entered_backoff = false;

            {
                let mut guard = self.procs.lock().expect("supervisor poisoned");
                match guard.get_mut(&site.id) {
                    None => {
                        // Initial boot recovery
                        should_spawn = true;
                        is_heal = false;
                    }
                    Some(info) => {
                        let exited = info.poll_exit(now);
                        if info.backoff_notice_pending {
                            entered_backoff = true;
                            info.backoff_notice_pending = false;
                        }
                        if exited && site.auto_restart && now >= info.cooldown_until {
                            should_spawn = true;
                            is_heal = true;
                        }
                    }
                }
            }

            if entered_backoff {
                crashes.push((site.id.clone(), site.name.clone()));
                let log_path = logs_dir.join("sites").join(format!("{}.log", site.id));
                if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(log_path) {
                    let _ = writeln!(
                        f,
                        "[zmpanel supervisor] 进程在 30 秒内连续异常退出 5 次，进入 60 秒冷却退避保护..."
                    );
                }
            }

            if should_spawn {
                if let Err(e) = self.start_site_internal(
                    site,
                    logs_dir,
                    if is_heal {
                        StartReason::Restart
                    } else {
                        StartReason::Boot
                    },
                ) {
                    tracing::warn!("启动站点 {} 失败: {e}", site.id);
                }
            }
        }
        crashes
    }
}

pub fn spawn_website_supervisor(state: AppState) {
    tokio::spawn(async move {
        // Ensure Nginx global http_security.conf, server_waf.conf, managed site configs,
        // and /etc/nginx/.../00-zmpanel.conf bridge are reconciled immediately on startup/upgrade.
        {
            let st_ng = state.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if let Err(err) = reconcile_all_nginx_configs(&st_ng) {
                    tracing::warn!("Startup Nginx config reconciliation warning: {}", err);
                }
            })
            .await;
        }

        // Bootstrap desired running websites shortly after startup, then monitor every 5s
        tokio::time::sleep(Duration::from_millis(500)).await;
        loop {
            let st = state.clone();
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(sites) = st.db.list_websites() {
                    let logs_dir = st.config_snapshot().logs_dir();
                    for (id, name) in st.supervisor.reconcile(&sites, &logs_dir) {
                        let state = st.clone();
                        tokio::task::spawn_blocking(move || {
                            crate::notify::notify_throttled(
                                &state,
                                crate::notify::NotifyEvent::Website,
                                &format!("site_crash_{id}"),
                                3600,
                                "网站连续崩溃",
                                &format!("网站「{name}」30 秒内异常退出 5 次，已暂停重启 60 秒"),
                            )
                        });
                    }
                }
            })
            .await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });
}

pub fn read_site_logs(
    logs_dir: &Path,
    site_id: &str,
    max_lines: usize,
) -> Result<String, AppError> {
    let cap = max_lines.clamp(20, 2000);
    let mut sections = Vec::new();

    let proc_log = logs_dir.join("sites").join(format!("{}.log", site_id));
    if proc_log.is_file() {
        let lines = files::read_file_tail_lines(&proc_log, 512 * 1024, cap);
        if !lines.is_empty() {
            sections.push(format!(
                "=== 进程守护输出 ({}) ===\n{}",
                files::normalize_display_path(&proc_log),
                lines.join("\n")
            ));
        }
    }

    let ng_err = logs_dir
        .join("nginx")
        .join(format!("{}.error.log", site_id));
    if ng_err.is_file() {
        let lines = files::read_file_tail_lines(&ng_err, 256 * 1024, cap.min(300));
        if !lines.is_empty() {
            sections.push(format!("=== Nginx 站点错误日志 ===\n{}", lines.join("\n")));
        }
    }

    let ng_acc = logs_dir
        .join("nginx")
        .join(format!("{}.access.log", site_id));
    if ng_acc.is_file() {
        let lines = files::read_file_tail_lines(&ng_acc, 256 * 1024, cap.min(300));
        if !lines.is_empty() {
            sections.push(format!("=== Nginx 最近访问日志 ===\n{}", lines.join("\n")));
        }
    }

    if sections.is_empty() {
        Ok("暂无运行或访问日志输出（若外部浏览器无法打开，请检查域名 DNS 解析、国内机房未备案 SNI 拦截、安全组端口或 SSL 证书绑定状态）".to_string())
    } else {
        Ok(sections.join("\n\n"))
    }
}

pub fn parse_nginx_version(version_text: &str) -> Option<(u32, u32, u32)> {
    let idx = version_text.find('/')?;
    let ver_part = &version_text[idx + 1..];
    let clean: String = ver_part
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let mut nums = clean.split('.').filter_map(|s| s.parse::<u32>().ok());
    let major = nums.next()?;
    let minor = nums.next().unwrap_or(0);
    let patch = nums.next().unwrap_or(0);
    Some((major, minor, patch))
}

pub fn system_nginx_supports_http2_directive() -> bool {
    #[cfg(target_os = "linux")]
    {
        if let Ok(out) = Command::new("nginx").arg("-v").output() {
            let txt = format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            if let Some(ver) = parse_nginx_version(&txt) {
                return ver >= (1, 25, 1);
            }
        }
    }
    // Default to universally compatible `listen 443 ssl http2;` when Nginx version is unknown
    // (because `http2 on;` is a fatal `[emerg]` on Debian 11/12 & Ubuntu 22.04 Nginx < 1.25.1,
    // and `reconcile_all_nginx_configs` upgrades to `http2 on;` once Nginx >= 1.25.1 is detected).
    false
}

/// Validate a single Nginx `server_name` token (domain, wildcard `*.example.com`, IP, or `_`),
/// rejecting whitespace, control chars, and Nginx directive injection tokens (`;`, `{`, `}`, `"`, `'`, `#`).
pub fn validate_website_domain(raw: &str) -> Result<String, AppError> {
    let d = raw.trim();
    if d.is_empty() || d.len() > 253 {
        return Err(AppError::BadRequest(
            "域名长度无效（1~253 字符）".to_string(),
        ));
    }
    if d == "_" {
        return Ok("_".to_string());
    }
    if d.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(c, ';' | '{' | '}' | '"' | '\'' | '#' | '\\' | '/')
    }) {
        return Err(AppError::BadRequest(format!(
            "域名包含非法字符或 Nginx 控制符: {}",
            d
        )));
    }
    let host_part = d.strip_prefix("*.").unwrap_or(d);
    if host_part.is_empty()
        || host_part.contains('*')
        || !host_part
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
    {
        return Err(AppError::BadRequest(format!(
            "域名格式不合法（支持普通域名、*.泛域名或 IP）: {}",
            d
        )));
    }
    Ok(d.to_string())
}

/// Validate a filesystem path interpolated into Nginx directives (allows spaces, rejects injection chars).
pub fn validate_nginx_path(raw: &str) -> Result<(), AppError> {
    if raw
        .chars()
        .any(|c| c.is_control() || matches!(c, ';' | '{' | '}' | '"' | '\''))
    {
        return Err(AppError::BadRequest(format!(
            "路径包含非法 Nginx 语法字符（如分号、引号、花括号或换行）: {}",
            raw
        )));
    }
    Ok(())
}

/// Validate an HTTP/HTTPS reverse proxy upstream target URL for `proxy_pass`.
pub fn validate_proxy_target(raw: &str) -> Result<String, AppError> {
    let u = raw.trim();
    if !u.starts_with("http://") && !u.starts_with("https://") {
        return Err(AppError::BadRequest(
            "反向代理目标地址必须以 http:// 或 https:// 开头".to_string(),
        ));
    }
    if u.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(c, ';' | '{' | '}' | '"' | '\'' | '#' | '\\')
    }) {
        return Err(AppError::BadRequest(format!(
            "反向代理目标地址包含非法字符: {}",
            u
        )));
    }
    Ok(u.to_string())
}

/// Quote a path for Nginx directives so directories containing spaces pass `nginx -t` reliably.
pub fn quote_nginx_path(raw: &str) -> String {
    let cleaned = raw
        .replace(['\r', '\n', '\0'], "")
        .replace('\\', "/")
        .replace('"', "\\\"");
    format!("\"{}\"", cleaned)
}

pub fn generate_nginx_config(site: &WebsiteRecord, ssl_cert: Option<&SslCertificate>) -> String {
    generate_nginx_config_with_dirs(site, ssl_cert, None)
}

pub fn generate_nginx_config_with_dirs(
    site: &WebsiteRecord,
    ssl_cert: Option<&SslCertificate>,
    data_dir: Option<&Path>,
) -> String {
    generate_nginx_config_full(
        site,
        ssl_cert,
        data_dir,
        system_nginx_supports_http2_directive(),
    )
}

pub fn generate_nginx_config_full(
    site: &WebsiteRecord,
    ssl_cert: Option<&SslCertificate>,
    data_dir: Option<&Path>,
    modern_http2_directive: bool,
) -> String {
    if let Some(ref custom) = site.custom_nginx
        && !custom.trim().is_empty()
    {
        return custom.clone();
    }

    let safe_domains: Vec<String> = site
        .domains
        .iter()
        .filter_map(|d| validate_website_domain(d).ok())
        .collect();
    let server_names = if safe_domains.is_empty() {
        "_".to_string()
    } else {
        safe_domains.join(" ")
    };

    let mut common_snippets = String::new();
    if let Some(mb) = site.client_max_body_mb.filter(|&v| v > 0) {
        common_snippets.push_str(&format!(
            "    client_max_body_size {}m;\n\n",
            mb.clamp(1, 4096)
        ));
    }

    if let Some(dd) = data_dir {
        let ng_log_dir = dd.join("logs").join("nginx");
        let _ = fs::create_dir_all(&ng_log_dir);
        let acc_path = quote_nginx_path(&files::normalize_display_path(
            &ng_log_dir.join(format!("{}.access.log", site.id)),
        ));
        let err_path = quote_nginx_path(&files::normalize_display_path(
            &ng_log_dir.join(format!("{}.error.log", site.id)),
        ));
        common_snippets.push_str(&format!(
            "    access_log {};\n    error_log  {} warn;\n\n",
            acc_path, err_path
        ));
        let acme_root = quote_nginx_path(&files::normalize_display_path(&dd.join("acme-webroot")));
        common_snippets.push_str(&format!(
            "    location ^~ /.well-known/acme-challenge/ {{\n        root {};\n        default_type \"text/plain\";\n        allow all;\n    }}\n\n",
            acme_root
        ));
        let nginx_dir = dd.join("nginx");
        let _ = fs::create_dir_all(&nginx_dir);
        let waf_file = nginx_dir.join("server_waf.conf");
        if !waf_file.is_file() {
            let _ = fs::write(
                &waf_file,
                store::render_nginx_server_waf_conf(&NginxSecurityConfig::default()),
            );
        }
        common_snippets.push_str(&format!(
            "    include {};\n\n",
            quote_nginx_path(&files::normalize_display_path(&waf_file))
        ));
    }

    let location_block = match site.kind {
        WebsiteKind::Static => {
            let try_line = if site.spa_fallback {
                "        try_files $uri $uri/ /index.html;"
            } else {
                "        try_files $uri $uri/ =404;"
            };
            format!(
                "    root {};\n    index index.html index.htm;\n\n{}    location / {{\n{}\n    }}",
                quote_nginx_path(&site.root_dir),
                common_snippets,
                try_line
            )
        }
        WebsiteKind::Proxy | WebsiteKind::Rust | WebsiteKind::Go | WebsiteKind::Python => {
            let upstream = match site.kind {
                WebsiteKind::Proxy => site
                    .proxy_target
                    .clone()
                    .and_then(|s| validate_proxy_target(&s).ok())
                    .unwrap_or_else(|| format!("http://127.0.0.1:{}", site.listen_port)),
                _ => format!("http://127.0.0.1:{}", site.listen_port),
            };
            let ws_lines = if site.websocket_enabled {
                "\n        proxy_http_version 1.1;\n        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection \"upgrade\";"
            } else {
                ""
            };
            format!(
                "{}    location / {{\n        proxy_pass {upstream};{ws}\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto $scheme;\n        proxy_read_timeout 120s;\n    }}",
                common_snippets,
                upstream = upstream,
                ws = ws_lines
            )
        }
    };

    let header = format!(
        "# Managed by zmpanel ({} site: {})\n",
        site.kind.as_str(),
        site.name.replace(['\r', '\n'], " ")
    );
    let http_server = |body: &str| {
        format!(
            "server {{\n    listen 80;\n    listen [::]:80;\n    server_name {server_names};\n\n{body}\n}}\n"
        )
    };
    let Some(cert) = ssl_cert else {
        return format!("{}{}", header, http_server(&location_block));
    };

    // 绑定证书后 80 端口始终保留：强制 HTTPS 时只放行 ACME 验证并跳转，否则照常提供 HTTP 访问。
    // 缺少这个 server 块会导致 HTTP 访问落到默认站点，HTTP-01 续期也会失败。
    let http_body = if !site.force_https {
        location_block.clone()
    } else if let Some(dd) = data_dir {
        let acme_root = quote_nginx_path(&files::normalize_display_path(&dd.join("acme-webroot")));
        format!(
            "    location ^~ /.well-known/acme-challenge/ {{\n        root {};\n        default_type \"text/plain\";\n        allow all;\n    }}\n    location / {{\n        return 301 https://$host$request_uri;\n    }}",
            acme_root
        )
    } else {
        "    return 301 https://$host$request_uri;".to_string()
    };
    let listen_https = if modern_http2_directive {
        "    listen 443 ssl;\n    listen [::]:443 ssl;\n    http2 on;"
    } else {
        "    listen 443 ssl http2;\n    listen [::]:443 ssl http2;"
    };
    format!(
        "{header}{http}\nserver {{\n{listen_https}\n    server_name {server_names};\n\n    ssl_certificate {cert_path};\n    ssl_certificate_key {key_path};\n    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_ciphers HIGH:!aNULL:!MD5;\n\n{location_block}\n}}\n",
        http = http_server(&http_body),
        cert_path = quote_nginx_path(&cert.cert_path),
        key_path = quote_nginx_path(&cert.key_path),
    )
}

/// Inspect `/etc/nginx/nginx.conf`, neutralize conflicting `http`-level `client_max_body_size` (e.g. Alpine `1m`),
/// ensure an active drop-in include (`conf.d/*.conf` or `http.d/*.conf`) exists in `http {}`, and return that drop-in directory.
pub fn ensure_system_nginx_main_prepared() -> Result<Option<PathBuf>, AppError> {
    #[cfg(not(target_os = "linux"))]
    {
        Ok(None)
    }
    #[cfg(target_os = "linux")]
    {
        let main_conf = Path::new("/etc/nginx/nginx.conf");
        if !main_conf.is_file() {
            return Ok(None);
        }
        let raw = fs::read_to_string(main_conf)
            .map_err(|e| AppError::Forbidden(format!("读取 /etc/nginx/nginx.conf 失败: {}", e)))?;

        let preferred_fallback = if Path::new("/etc/nginx/http.d").is_dir()
            && !Path::new("/etc/nginx/conf.d").is_dir()
        {
            "/etc/nginx/http.d"
        } else {
            "/etc/nginx/conf.d"
        };

        let analysis = store::analyze_and_prepare_nginx_conf(&raw, preferred_fallback);
        if analysis.modified {
            let bak = Path::new("/etc/nginx/nginx.conf.zmpanel.bak");
            if !bak.exists() {
                let _ = fs::write(bak, &raw);
            }
            fs::write(main_conf, &analysis.normalized_content).map_err(|e| {
                AppError::Forbidden(format!("更新 /etc/nginx/nginx.conf 挂载配置失败: {}", e))
            })?;
        }

        let (active_dir, stale_dir) = if analysis.includes_conf_d {
            (
                Path::new("/etc/nginx/conf.d"),
                Path::new("/etc/nginx/http.d"),
            )
        } else if analysis.includes_http_d {
            (
                Path::new("/etc/nginx/http.d"),
                Path::new("/etc/nginx/conf.d"),
            )
        } else {
            (Path::new(preferred_fallback), Path::new(""))
        };

        if !stale_dir.as_os_str().is_empty() {
            let stale_bridge = stale_dir.join("00-zmpanel.conf");
            if stale_bridge.exists() {
                let _ = fs::remove_file(stale_bridge);
            }
        }

        fs::create_dir_all(active_dir).map_err(|e| {
            AppError::Forbidden(format!(
                "创建 Nginx 挂载目录 {} 失败: {}",
                active_dir.display(),
                e
            ))
        })?;
        Ok(Some(active_dir.to_path_buf()))
    }
}

/// Inspect whether `http_security.conf` exists on disk and whether `/etc/nginx/.../00-zmpanel.conf`
/// is actually mounted and referencing it.
pub fn inspect_nginx_bridge_status(nginx_dir: &Path) -> (bool, bool, String) {
    let http_sec = nginx_dir.join("http_security.conf");
    let conf_exists = http_sec.is_file();
    let expected_inc = files::normalize_display_path(&http_sec);

    #[cfg(target_os = "linux")]
    {
        let main_conf = Path::new("/etc/nginx/nginx.conf");
        if main_conf.is_file()
            && let Ok(raw) = fs::read_to_string(main_conf)
        {
            let analysis = store::analyze_and_prepare_nginx_conf(&raw, "/etc/nginx/conf.d");
            let dropin = if analysis.includes_conf_d {
                Path::new("/etc/nginx/conf.d")
            } else if analysis.includes_http_d {
                Path::new("/etc/nginx/http.d")
            } else {
                Path::new("/etc/nginx/conf.d")
            };
            let bridge = dropin.join("00-zmpanel.conf");
            let bridge_path = files::normalize_display_path(&bridge);
            let mounted = conf_exists
                && (analysis.includes_conf_d
                    || analysis.includes_http_d
                    || analysis.includes_zmpanel_directly)
                && fs::read_to_string(&bridge)
                    .map(|c| c.contains(&expected_inc))
                    .unwrap_or(false);
            return (conf_exists, mounted, bridge_path);
        }
        (
            conf_exists,
            false,
            "/etc/nginx/conf.d/00-zmpanel.conf".to_string(),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = expected_inc;
        (
            conf_exists,
            conf_exists,
            files::normalize_display_path(&nginx_dir.join("00-zmpanel.conf")),
        )
    }
}

/// Ensure `http_security.conf`, `server_waf.conf`, and `/etc/nginx/{conf.d,http.d}/00-zmpanel.conf` are written
/// and aligned with files on disk (without reloading Nginx yet).
pub fn refresh_system_nginx_bridge_only(nginx_dir: &Path) -> Result<(), AppError> {
    let sites_dir = nginx_dir.join("sites");
    fs::create_dir_all(&sites_dir)
        .map_err(|e| AppError::Internal(format!("创建 Nginx 站点配置目录失败: {}", e)))?;
    if let Some(data_dir) = nginx_dir.parent() {
        let _ = fs::create_dir_all(
            data_dir
                .join("acme-webroot")
                .join(".well-known")
                .join("acme-challenge"),
        );
        let _ = fs::create_dir_all(data_dir.join("logs").join("nginx"));
    }

    #[cfg(target_os = "linux")]
    let target_dropin = {
        let has_nginx = Command::new("nginx").arg("-v").output().is_ok();
        if has_nginx {
            ensure_system_nginx_main_prepared()?
        } else {
            None
        }
    };

    // Guarantee http_security.conf and server_waf.conf always exist on disk and never duplicate
    // top-level directives present in a newly installed `/etc/nginx/nginx.conf` (e.g. Ubuntu `gzip on;`).
    let http_sec = nginx_dir.join("http_security.conf");
    if !http_sec.is_file() {
        fs::write(
            &http_sec,
            store::render_nginx_http_conf(&NginxSecurityConfig::default()),
        )
        .map_err(|e| AppError::Forbidden(format!("写入默认 http_security.conf 失败: {}", e)))?;
    } else if let Ok(current) = fs::read_to_string(&http_sec) {
        let existing_dirs = store::collect_system_top_http_directives();
        if !existing_dirs.is_empty() {
            let (deduped, changed) =
                store::deduplicate_http_conf_against_existing(&current, &existing_dirs);
            if changed {
                fs::write(&http_sec, deduped).map_err(|e| {
                    AppError::Forbidden(format!("更新去重 http_security.conf 失败: {}", e))
                })?;
            }
        }
    }
    let waf_sec = nginx_dir.join("server_waf.conf");
    if !waf_sec.is_file() {
        fs::write(
            &waf_sec,
            store::render_nginx_server_waf_conf(&NginxSecurityConfig::default()),
        )
        .map_err(|e| AppError::Forbidden(format!("写入默认 server_waf.conf 失败: {}", e)))?;
    }

    #[cfg(target_os = "linux")]
    if let Some(dropin) = target_dropin {
        let bridge_file = dropin.join("00-zmpanel.conf");
        let mut bridge_content = String::from("# Managed by zmpanel - DO NOT EDIT MANUALLY\n");
        if http_sec.is_file() {
            bridge_content.push_str(&format!(
                "include {};\n",
                files::normalize_display_path(&http_sec)
            ));
        }
        bridge_content.push_str(&format!(
            "include {}/*.conf;\n",
            files::normalize_display_path(&sites_dir)
        ));
        fs::write(&bridge_file, bridge_content).map_err(|e| {
            AppError::Forbidden(format!(
                "写入 Nginx 全局挂载文件 {} 失败（需 root 权限）: {}",
                bridge_file.display(),
                e
            ))
        })?;
    }

    Ok(())
}

/// Ensure `/etc/nginx/conf.d/00-zmpanel.conf` (Debian/Ubuntu) or `/etc/nginx/http.d/00-zmpanel.conf` (Alpine)
/// includes our managed `http_security.conf` and `sites/*.conf`, validate via `nginx -t`, and reload Nginx.
pub fn sync_and_reload_system_nginx(nginx_dir: &Path) -> Result<(), AppError> {
    refresh_system_nginx_bridge_only(nginx_dir)?;

    #[cfg(target_os = "linux")]
    {
        let has_nginx = Command::new("nginx").arg("-v").output().is_ok();
        if !has_nginx {
            return Ok(());
        }

        let test_out = Command::new("nginx")
            .arg("-t")
            .output()
            .map_err(|e| AppError::Internal(format!("执行 nginx -t 失败: {}", e)))?;
        if !test_out.status.success() {
            let err_txt = format!(
                "{}\n{}",
                String::from_utf8_lossy(&test_out.stdout),
                String::from_utf8_lossy(&test_out.stderr)
            )
            .trim()
            .to_string();
            return Err(AppError::BadRequest(format!(
                "Nginx 配置语法校验失败（已自动回滚变更）：\n{}",
                err_txt
            )));
        }

        // Reload running Nginx or start it if currently inactive
        let reload = Command::new("nginx").args(["-s", "reload"]).output();
        if !matches!(reload, Ok(ref o) if o.status.success()) {
            let started_systemd = Command::new("systemctl")
                .args(["start", "nginx"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !started_systemd {
                let started_openrc = Command::new("rc-service")
                    .args(["nginx", "start"])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if !started_openrc {
                    let _ = Command::new("nginx").status();
                }
            }
        }
    }

    Ok(())
}

/// Full reconciliation of `http_security.conf`, `server_waf.conf`, all managed websites, and system Nginx bridge.
/// Safe to invoke at panel startup, after Nginx installation, after saving Nginx security settings, or after SSL renewal.
pub fn reconcile_all_nginx_configs(state: &AppState) -> Result<(), AppError> {
    let cfg_snap = state.config_snapshot();
    let data_dir = cfg_snap.data_dir.clone();
    let nginx_dir = cfg_snap.nginx_dir();
    let sites_dir = cfg_snap.nginx_sites_dir();
    fs::create_dir_all(&sites_dir)
        .map_err(|e| AppError::Internal(format!("创建 Nginx 站点目录失败: {}", e)))?;

    let _ = ensure_system_nginx_main_prepared();

    let sec_cfg = store::load_nginx_security_config(&state.db);
    fs::write(
        nginx_dir.join("http_security.conf"),
        store::render_nginx_http_conf(&sec_cfg),
    )
    .map_err(|e| AppError::Forbidden(format!("同步 http_security.conf 失败: {}", e)))?;
    fs::write(
        nginx_dir.join("server_waf.conf"),
        store::render_nginx_server_waf_conf(&sec_cfg),
    )
    .map_err(|e| AppError::Forbidden(format!("同步 server_waf.conf 失败: {}", e)))?;

    if let Ok(sites) = state.db.list_websites() {
        let modern_http2 = system_nginx_supports_http2_directive();
        for site in sites {
            let site_conf_path = sites_dir.join(format!("{}.conf", site.id));
            let has_custom = site
                .custom_nginx
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            if has_custom {
                if !site_conf_path.is_file()
                    && let Some(ref custom) = site.custom_nginx
                {
                    let _ = fs::write(&site_conf_path, custom);
                }
                continue;
            }
            let cert = site
                .ssl_cert_id
                .as_deref()
                .and_then(|cid| state.db.get_ssl_cert(cid).ok().flatten())
                .filter(|c| Path::new(&c.cert_path).is_file() && Path::new(&c.key_path).is_file());
            let content =
                generate_nginx_config_full(&site, cert.as_ref(), Some(&data_dir), modern_http2);
            let _ = fs::write(&site_conf_path, content);
        }
    }

    sync_and_reload_system_nginx(&nginx_dir)
}

pub fn write_site_nginx_conf(
    nginx_sites_dir: &Path,
    site: &WebsiteRecord,
    ssl_cert: Option<&SslCertificate>,
) -> Result<PathBuf, AppError> {
    fs::create_dir_all(nginx_sites_dir)
        .map_err(|e| AppError::Internal(format!("创建 Nginx 站点目录失败: {}", e)))?;
    let nginx_dir = nginx_sites_dir.parent().unwrap_or(nginx_sites_dir);
    let data_dir = nginx_dir.parent();
    let path = nginx_sites_dir.join(format!("{}.conf", site.id));
    let prev = fs::read_to_string(&path).ok();
    let content = generate_nginx_config_with_dirs(site, ssl_cert, data_dir);
    fs::write(&path, content)
        .map_err(|e| AppError::Forbidden(format!("写入 Nginx 站点配置失败: {}", e)))?;

    if let Err(err) = sync_and_reload_system_nginx(nginx_dir) {
        match prev {
            Some(old) => {
                let _ = fs::write(&path, old);
            }
            None => {
                let _ = fs::remove_file(&path);
            }
        }
        let _ = refresh_system_nginx_bridge_only(nginx_dir);
        return Err(err);
    }
    Ok(path)
}

pub fn remove_site_nginx_conf(nginx_sites_dir: &Path, site_id: &str) {
    let conf = nginx_sites_dir.join(format!("{}.conf", site_id));
    if conf.exists() {
        let _ = fs::remove_file(&conf);
    }
    if let Some(nginx_dir) = nginx_sites_dir.parent() {
        let _ = sync_and_reload_system_nginx(nginx_dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_nginx_version_and_adapts_http2_syntax() {
        assert_eq!(
            parse_nginx_version("nginx version: nginx/1.26.3"),
            Some((1, 26, 3))
        );
        assert_eq!(
            parse_nginx_version("nginx version: nginx/1.22.1 (Debian)"),
            Some((1, 22, 1))
        );
        assert!(parse_nginx_version("nginx version: nginx/1.26.3").unwrap() >= (1, 25, 1));
        assert!(parse_nginx_version("nginx version: nginx/1.22.1").unwrap() < (1, 25, 1));

        let dir = tempfile::tempdir().unwrap();
        let cert = crate::ssl::generate_self_signed_certificate(
            &dir.path().join("ssl"),
            "demo",
            &["demo.test".to_string()],
            30,
            "",
        )
        .unwrap();
        let site = WebsiteRecord {
            id: "s1".into(),
            name: "demo".into(),
            kind: WebsiteKind::Proxy,
            domains: vec!["demo.test".into()],
            listen_port: 8080,
            root_dir: "/tmp/demo".into(),
            start_cmd: String::new(),
            env_vars: String::new(),
            python_venv: None,
            proxy_target: Some("http://127.0.0.1:8080".into()),
            websocket_enabled: true,
            spa_fallback: false,
            ssl_cert_id: Some(cert.id.clone()),
            force_https: true,
            auto_restart: true,
            desired_running: true,
            client_max_body_mb: Some(128),
            custom_nginx: None,
            remark: String::new(),
            created_at: 0,
            updated_at: 0,
        };

        let modern = generate_nginx_config_full(&site, Some(&cert), Some(dir.path()), true);
        assert!(modern.contains("listen 443 ssl;\n    listen [::]:443 ssl;\n    http2 on;"));
        assert!(!modern.contains("listen 443 ssl http2;"));
        assert!(modern.contains("client_max_body_size 128m;"));
        assert!(modern.contains("server_waf.conf"));

        let legacy = generate_nginx_config_full(&site, Some(&cert), Some(dir.path()), false);
        assert!(legacy.contains("listen 443 ssl http2;"));
        assert!(!legacy.contains("http2 on;"));

        // 强制 HTTPS：80 端口只放行 ACME 验证并跳转
        assert!(modern.contains("return 301 https://$host$request_uri;"));
        assert_eq!(
            modern.matches("proxy_pass http://127.0.0.1:8080;").count(),
            1
        );
        assert!(modern.contains("/.well-known/acme-challenge/"));

        // 绑定证书但不强制 HTTPS：80 与 443 都完整提供服务（HTTP-01 续期也走 80 端口）
        let mut plain = site.clone();
        plain.force_https = false;
        let both = generate_nginx_config_full(&plain, Some(&cert), Some(dir.path()), true);
        assert!(both.contains("listen 80;"));
        assert!(both.contains("listen 443 ssl;"));
        assert!(!both.contains("return 301"));
        assert_eq!(both.matches("proxy_pass http://127.0.0.1:8080;").count(), 2);
        assert_eq!(both.matches("/.well-known/acme-challenge/").count(), 2);
    }

    #[test]
    fn validates_nginx_domains_paths_and_quotes_paths_with_spaces() {
        assert!(validate_website_domain("example.com").is_ok());
        assert!(validate_website_domain("*.example.com").is_ok());
        assert!(validate_website_domain("_").is_ok());
        assert!(validate_website_domain("evil.com; root /etc;").is_err());
        assert!(validate_website_domain("bad domain.com").is_err());
        assert!(validate_website_domain("evil.com\nlisten 80;").is_err());

        assert!(validate_nginx_path("/var/www/my site").is_ok());
        assert!(validate_nginx_path("/var/www/bad;path").is_err());
        assert!(validate_nginx_path("/var/www/bad\npath").is_err());

        assert!(validate_proxy_target("http://127.0.0.1:8080").is_ok());
        assert!(validate_proxy_target("http://127.0.0.1:8080; return 200;").is_err());
        assert!(validate_proxy_target("ftp://127.0.0.1").is_err());

        let dir = tempfile::tempdir().unwrap();
        let site = WebsiteRecord {
            id: "s-space".into(),
            name: "space-site".into(),
            kind: WebsiteKind::Static,
            domains: vec!["space.test".into()],
            listen_port: 80,
            root_dir: "/var/www/my static site".into(),
            start_cmd: String::new(),
            env_vars: String::new(),
            python_venv: None,
            proxy_target: None,
            websocket_enabled: false,
            spa_fallback: true,
            ssl_cert_id: None,
            force_https: false,
            auto_restart: false,
            desired_running: true,
            client_max_body_mb: None,
            custom_nginx: None,
            remark: String::new(),
            created_at: 0,
            updated_at: 0,
        };
        let conf = generate_nginx_config_full(&site, None, Some(dir.path()), false);
        assert!(conf.contains("root \"/var/www/my static site\";"));
    }

    #[test]
    fn get_status_polling_does_not_swallow_crash_backoff_count() {
        let sup = ProcessSupervisor::new();
        let now = Utc::now().timestamp();
        {
            let mut guard = sup.procs.lock().unwrap();
            guard.insert(
                "crash-site".to_string(),
                ManagedProc {
                    child: OptionalChild::Exited,
                    pid: None,
                    pid_file: None,
                    restart_count: 0,
                    recent_crashes: Vec::new(),
                    cooldown_until: 0,
                    backoff_notice_pending: false,
                },
            );
            let proc_info = guard.get_mut("crash-site").unwrap();
            for i in 0..5 {
                proc_info.mark_exited(now + i);
            }
        }
        let st = sup.get_status("crash-site", &WebsiteKind::Python);
        assert_eq!(st.status, "backoff");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn site_survives_spawning_thread_and_reaps_group_after_leader_crash() {
        use std::os::unix::process::CommandExt;
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        let site = WebsiteRecord {
            id: "worker-test".into(),
            name: "worker-test".into(),
            kind: WebsiteKind::Go,
            domains: vec![],
            listen_port: 8080,
            root_dir: dir.path().display().to_string(),
            start_cmd: "sleep 60".into(),
            env_vars: String::new(),
            python_venv: None,
            proxy_target: None,
            websocket_enabled: false,
            spa_fallback: false,
            ssl_cert_id: None,
            force_https: false,
            auto_restart: false,
            desired_running: true,
            client_max_body_mb: None,
            custom_nginx: None,
            remark: String::new(),
            created_at: 0,
            updated_at: 0,
        };
        let sup = ProcessSupervisor::new();
        let pid = std::thread::scope(|scope| {
            scope
                .spawn(|| sup.start_site(&site, &logs))
                .join()
                .unwrap()
                .unwrap()
        });
        let record = site_pid_file_path(&logs, &site.id);
        let raw = fs::read_to_string(&record).unwrap();
        let launch = raw.lines().nth(1).unwrap().parse().unwrap();
        assert!(owns_group(pid, launch, raw.lines().nth(2).unwrap()));
        assert!(!owns_group(pid, launch, "different-boot:0"));
        let stale = dir.path().join("stale.pid");
        fs::write(&stale, format!("{pid}\nsleep\n")).unwrap();
        cleanup_stale_site_pid(&stale).unwrap();
        assert_eq!(sup.get_status(&site.id, &site.kind).status, "running");
        let mut worker = Command::new("sleep")
            .arg("30")
            .process_group(pid as i32)
            .spawn()
            .unwrap();
        assert_eq!(unsafe { libc::kill(pid as i32, libc::SIGKILL) }, 0);
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while sup.get_status(&site.id, &site.kind).status == "running"
            || worker.try_wait().unwrap().is_none()
        {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!record.exists());
        assert_eq!(sup.get_status(&site.id, &site.kind).status, "exited");
    }
}
