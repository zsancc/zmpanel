use chrono::{Datelike, Local, Timelike, Utc};
use std::collections::HashMap;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use zmpanel_core::{AppError, CronJobItem};

use crate::backup::{self, CreateBackupRequest};
use crate::files;
use crate::state::AppState;

/// Pure Rust 5-field standard cron expression validator & matcher:
/// `minute(0-59) hour(0-23) day_of_month(1-31) month(1-12) day_of_week(0-7, 0/7=Sun)`
pub fn validate_cron_expr(expr: &str) -> Result<(), AppError> {
    let parts: Vec<&str> = expr.split_whitespace().collect();
    if parts.len() != 5 {
        return Err(AppError::BadRequest(
            "Cron 表达式必须包含 5 段：分 时 日 月 周（例如 0 3 * * * 表示每天凌晨 3 点）"
                .to_string(),
        ));
    }
    let bounds = [(0u32, 59u32), (0, 23), (1, 31), (1, 12), (0, 7)];
    for (part, (min_v, max_v)) in parts.iter().zip(bounds.iter()) {
        validate_field(part, *min_v, *max_v)?;
    }
    Ok(())
}

fn validate_field(field: &str, min_v: u32, max_v: u32) -> Result<(), AppError> {
    for segment in field.split(',') {
        let seg = segment.trim();
        if seg.is_empty() {
            return Err(AppError::BadRequest(format!("无效 Cron 字段: {}", field)));
        }
        let (base, step_opt) = match seg.split_once('/') {
            Some((b, s)) => {
                let step: u32 = s
                    .parse()
                    .map_err(|_| AppError::BadRequest(format!("无效步长: {}", seg)))?;
                if step == 0 {
                    return Err(AppError::BadRequest("Cron 步长不能为 0".to_string()));
                }
                (b, Some(step))
            }
            None => (seg, None),
        };
        if base == "*" {
            let _ = step_opt;
            continue;
        }
        if let Some((a, b)) = base.split_once('-') {
            let start: u32 = a
                .parse()
                .map_err(|_| AppError::BadRequest(format!("无效范围起点: {}", seg)))?;
            let end: u32 = b
                .parse()
                .map_err(|_| AppError::BadRequest(format!("无效范围终点: {}", seg)))?;
            if start < min_v || end > max_v || start > end {
                return Err(AppError::BadRequest(format!("Cron 范围越界: {}", seg)));
            }
        } else {
            let val: u32 = base
                .parse()
                .map_err(|_| AppError::BadRequest(format!("无效数值: {}", seg)))?;
            if val < min_v || val > max_v {
                return Err(AppError::BadRequest(format!("Cron 数值越界: {}", seg)));
            }
        }
    }
    Ok(())
}

pub fn cron_matches_now(
    expr: &str,
    minute: u32,
    hour: u32,
    dom: u32,
    month: u32,
    dow: u32,
) -> bool {
    let parts: Vec<&str> = expr.split_whitespace().collect();
    if parts.len() != 5 {
        return false;
    }
    let day = field_matches(parts[2], dom, 1);
    let weekday =
        field_matches(parts[4], dow % 7, 0) || (dow % 7 == 0 && field_matches(parts[4], 7, 0));
    let date_matches = if parts[2].starts_with('*') || parts[4].starts_with('*') {
        day && weekday
    } else {
        day || weekday
    };
    field_matches(parts[0], minute, 0)
        && field_matches(parts[1], hour, 0)
        && date_matches
        && field_matches(parts[3], month, 1)
}

fn field_matches(field: &str, value: u32, min_v: u32) -> bool {
    for segment in field.split(',') {
        let seg = segment.trim();
        let (base, step) = match seg.split_once('/') {
            Some((b, s)) => (b, s.parse::<u32>().unwrap_or(1).max(1)),
            None => (seg, 1),
        };
        if base == "*" {
            if value >= min_v && (value - min_v) % step == 0 {
                return true;
            }
        } else if let Some((a, b)) = base.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.parse::<u32>(), b.parse::<u32>())
                && value >= start
                && value <= end
                && (value - start) % step == 0
            {
                return true;
            }
        } else if let Ok(v) = base.parse::<u32>()
            && value == v
        {
            return true;
        }
    }
    false
}

pub fn spawn_cron_scheduler(state: AppState) {
    let housekeeping = state.clone();
    tokio::spawn(async move {
        let mut timer = tokio::time::interval(Duration::from_secs(300));
        let mut next_prune = 0;
        loop {
            timer.tick().await;
            let st = housekeeping.clone();
            let now = Utc::now().timestamp();
            let prune = now >= next_prune;
            if prune {
                next_prune = now + 86400;
            }
            if let Err(e) = tokio::task::spawn_blocking(move || {
                if prune && let Err(e) = st.db.prune_history(now) {
                    eprintln!("清理历史失败: {e}");
                }
                if let Err(e) = rotate_logs(&st) {
                    eprintln!("日志轮转失败: {e}");
                }
            })
            .await
            {
                eprintln!("后台维护失败: {e}");
            }
        }
    });
    let last_fired: Mutex<HashMap<String, i64>> = Mutex::new(HashMap::new());
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(20)).await;
            let now_local = Local::now();
            let minute_bucket = now_local.timestamp() / 60;
            let jobs = state.db.list_cron_jobs().unwrap_or_default();

            for job in jobs.into_iter().filter(|j| j.enabled) {
                let dow = now_local.weekday().num_days_from_sunday();
                if !cron_matches_now(
                    &job.schedule,
                    now_local.minute(),
                    now_local.hour(),
                    now_local.day(),
                    now_local.month(),
                    dow,
                ) {
                    continue;
                }
                {
                    let mut guard = last_fired.lock().expect("cron lock poisoned");
                    if guard.get(&job.id).copied() == Some(minute_bucket) {
                        continue;
                    }
                    guard.insert(job.id.clone(), minute_bucket);
                }
                let st = state.clone();
                tokio::spawn(async move {
                    let _ = execute_cron_job(st, job).await;
                });
            }
        }
    });
}

struct JobReservation {
    state: AppState,
    id: String,
}
impl Drop for JobReservation {
    fn drop(&mut self) {
        self.state
            .running_jobs
            .lock()
            .expect("cron lock poisoned")
            .remove(&self.id);
    }
}

pub async fn execute_cron_job(
    state: AppState,
    job: CronJobItem,
) -> Result<(bool, String), AppError> {
    let started_at = Utc::now().timestamp();
    let t0 = Instant::now();

    {
        let mut jobs = state.running_jobs.lock().expect("cron lock poisoned");
        if !jobs.insert(job.id.clone()) {
            return Err(AppError::Conflict("该任务仍在执行".into()));
        }
    }
    let reservation = JobReservation {
        state: state.clone(),
        id: job.id.clone(),
    };
    static SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let permit = SLOTS.acquire().await.map_err(internal)?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    let worker = state.clone();
    let task = job.clone();
    // Keep long scripts out of the small Tokio blocking pool. The worker owns
    // the reservation even if the client disconnects.
    std::thread::Builder::new()
        .name("cron".into())
        .spawn(move || {
            let _reservation = reservation;
            let _permit = permit;
            let result = run_job_sync(&worker, &task);
            let _ = tx.send(result);
        })
        .map_err(internal)?;
    let res = rx.await.map_err(|e| AppError::Internal(e.to_string()))?;

    let duration_ms = t0.elapsed().as_millis() as i64;
    let (success, output) = match res {
        Ok(out) => (true, out),
        Err(err) => (false, err.to_string()),
    };
    let status_label = if success { "成功" } else { "失败" };
    state
        .db
        .update_cron_job_run_state(&job.id, started_at, status_label)
        .map_err(internal)?;
    state
        .db
        .insert_cron_run(
            &job.id,
            &job.name,
            started_at,
            duration_ms,
            success,
            &output,
        )
        .map_err(internal)?;
    if !success {
        let _ = tokio::task::spawn_blocking(move || {
            crate::notify::notify_event(
                &state,
                crate::notify::NotifyEvent::Cron,
                "计划任务执行失败",
                &job.name,
            )
        })
        .await;
    }
    Ok((success, output))
}

fn run_job_sync(state: &AppState, job: &CronJobItem) -> Result<String, AppError> {
    match job.kind.as_str() {
        "shell" => run_shell_job(&job.target),
        "http" => run_http_job(&job.target),
        "backup" => run_backup_job(state, job),
        "cleanup" => run_cleanup_job(state),
        "site_restart" => run_site_restart_job(state, &job.target),
        other => Err(AppError::BadRequest(format!("未知计划任务类型: {}", other))),
    }
}

fn run_shell_job(script: &str) -> Result<String, AppError> {
    if script.trim().is_empty() {
        return Err(AppError::BadRequest("脚本内容不能为空".to_string()));
    }
    #[cfg(windows)]
    let mut cmd = Command::new("powershell");
    #[cfg(windows)]
    cmd.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        script,
    ]);
    #[cfg(unix)]
    let mut cmd = Command::new("/bin/sh");
    #[cfg(unix)]
    cmd.args(["-c", script]);
    run_bounded(&mut cmd, Duration::from_secs(900))
}

fn internal(e: impl std::fmt::Display) -> AppError {
    AppError::Internal(e.to_string())
}

fn drain(mut stream: impl std::io::Read) -> std::io::Result<String> {
    const LIMIT: usize = 32 * 1024;
    let mut bytes = Vec::new();
    let mut buf = [0; 8192];
    let mut truncated = false;
    loop {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            break;
        }
        let take = n.min(LIMIT - bytes.len());
        bytes.extend_from_slice(&buf[..take]);
        truncated |= n > take;
    }
    let mut text = String::from_utf8_lossy(&bytes).into_owned();
    if truncated {
        text.push_str("\n…输出已截断");
    }
    Ok(text)
}

fn run_bounded(cmd: &mut Command, limit: Duration) -> Result<String, AppError> {
    use std::process::Stdio;
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(cmd, 0);
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(internal)?;
    let pid = child.id();
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let start = Instant::now();
    let (tx, rx) = std::sync::mpsc::channel();
    let err_tx = tx.clone();
    std::thread::spawn(move || {
        let _ = tx.send((0, drain(stdout)));
    });
    std::thread::spawn(move || {
        let _ = err_tx.send((1, drain(stderr)));
    });
    loop {
        match crate::websites::child_exited(&mut child) {
            Ok(true) => break,
            Ok(false) if start.elapsed() < limit => std::thread::sleep(Duration::from_millis(50)),
            other => {
                crate::websites::terminate_process_tree(pid, Some(&mut child));
                other.map_err(internal)?;
                return Err(AppError::BadRequest(format!(
                    "执行超时（{} 秒）",
                    limit.as_secs()
                )));
            }
        }
    }
    #[cfg(target_os = "linux")]
    crate::websites::terminate_process_tree(pid, Some(&mut child));
    let status = child.wait().map_err(internal)?;
    let mut output = [String::new(), String::new()];
    for _ in 0..2 {
        let (idx, data) = rx.recv_timeout(Duration::from_secs(2)).map_err(internal)?;
        output[idx] = data.map_err(internal)?;
    }
    let combined = output.join("\n").trim().to_string();
    if !status.success() {
        return Err(AppError::BadRequest(format!(
            "退出状态 {status}:\n{combined}"
        )));
    }
    Ok(if combined.is_empty() {
        "执行完成（无输出）".into()
    } else {
        combined
    })
}

fn run_http_job(url: &str) -> Result<String, AppError> {
    let url = url.trim();
    if !url.starts_with("http://") && !url.starts_with("https://") {
        return Err(AppError::BadRequest(
            "URL 必须以 http:// 或 https:// 开头".into(),
        ));
    }
    run_bounded(
        Command::new("curl").args([
            "-q",
            "-fsSL",
            "--max-time",
            "20",
            "-w",
            "\nHTTP %{http_code} (%{time_total}s)",
            url,
        ]),
        Duration::from_secs(25),
    )
}

fn run_backup_job(state: &AppState, job: &CronJobItem) -> Result<String, AppError> {
    let cfg = state.config_snapshot();
    // Parse custom CreateBackupRequest JSON from job.target, or fallback to backing up all websites + docker + ssl + panel db
    let req: CreateBackupRequest = if !job.target.trim().is_empty() {
        serde_json::from_str(&job.target)
            .map_err(|e| AppError::BadRequest(format!("无效备份范围: {e}")))?
    } else {
        let website_ids = state
            .db
            .list_websites()
            .map_err(internal)?
            .into_iter()
            .map(|w| w.id)
            .collect();
        let docker_project_ids = state
            .db
            .list_docker_projects()
            .map_err(internal)?
            .into_iter()
            .map(|d| d.id)
            .collect();
        let ssl_cert_ids = state
            .db
            .list_ssl_certs()
            .map_err(internal)?
            .into_iter()
            .map(|c| c.id)
            .collect();
        CreateBackupRequest {
            name: Some(format!("cron-{}", job.name)),
            website_ids,
            docker_project_ids,
            ssl_cert_ids,
            custom_dirs: vec![],
            include_panel_db: true,
            target_repo: Some("local".to_string()),
        }
    };
    let created = backup::create_archive(&cfg.data_dir, &state.db, &req, Some(&job.id))?;
    let expired = state
        .db
        .expired_backup_paths(&job.id, job.keep_count.max(1))
        .map_err(internal)?;
    let pruned = expired.len();
    for (id, path) in expired {
        if let Err(err) = std::fs::remove_file(path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(internal(err));
        }
        state.db.delete_backup(&id).map_err(internal)?;
    }
    Ok(format!(
        "定时备份成功：{} ({} bytes, SHA256 {}...)，轮转清理旧备份 {} 份",
        created.name,
        created.size_bytes,
        &created.sha256[..12],
        pruned
    ))
}

fn run_cleanup_job(state: &AppState) -> Result<String, AppError> {
    let cfg = state.config_snapshot();
    files::empty_trash(&cfg.trash_dir(), &state.db)?;
    let count = rotate_logs(state)?;
    Ok(format!("清理完成，已轮转日志 {count} 个"))
}

fn rotate_logs(state: &AppState) -> Result<usize, AppError> {
    use std::fs;
    static LOCK: Mutex<()> = Mutex::new(());
    let _guard = LOCK.lock().expect("rotate lock poisoned");
    let root = state.config_snapshot().logs_dir();
    let mut count = 0;
    for path in [
        root.join("sites"),
        root.join("nginx"),
        root.join("acme"),
        root.clone(),
    ] {
        if !path.try_exists().map_err(internal)? {
            continue;
        }
        for entry in fs::read_dir(&path).map_err(internal)? {
            let entry = entry.map_err(internal)?;
            let file = entry.path();
            if !entry.file_type().map_err(internal)?.is_file()
                || file.extension().is_none_or(|x| x != "log")
                || entry.metadata().map_err(internal)?.len() < 10 * 1024 * 1024
            {
                continue;
            }
            let mut input = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&file)
                .map_err(internal)?;
            let mut tmp = tempfile::NamedTempFile::new_in(&path).map_err(internal)?;
            std::io::copy(&mut input, &mut tmp).map_err(internal)?;
            tmp.persist(file.with_extension("log.1"))
                .map_err(internal)?;
            input.set_len(0).map_err(internal)?;
            count += 1;
        }
    }
    Ok(count)
}

fn run_site_restart_job(state: &AppState, site_id: &str) -> Result<String, AppError> {
    let site = state
        .db
        .get_website(site_id.trim())
        .map_err(|e| AppError::Internal(e.to_string()))?
        .ok_or_else(|| AppError::NotFound(format!("未找到网站 ID: {}", site_id)))?;
    let logs_dir = state.config_snapshot().logs_dir();
    let pid = state.supervisor.start_site(&site, &logs_dir)?;
    Ok(format!("定时重启网站「{}」成功 (PID {})", site.name, pid))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dates_use_cron_or_with_sunday_alias() {
        assert!(validate_cron_expr("0 3 1 * 7").is_ok());
        assert!(cron_matches_now("0 3 1 * 7", 0, 3, 2, 4, 0));
        assert!(cron_matches_now("0 3 1 * 7", 0, 3, 1, 4, 2));
        assert!(!cron_matches_now("0 3 * * 7", 0, 3, 1, 4, 2));
    }
    #[test]
    fn output_is_bounded_but_drained() {
        let mut data = &[b'a'; 100000][..];
        let text = drain(&mut data).unwrap();
        assert!(text.len() < 33000 && text.ends_with("已截断") && data.is_empty());
    }
    #[cfg(unix)]
    #[test]
    fn kills_script_group_on_timeout() {
        assert!(
            run_bounded(
                Command::new("sh").args(["-c", "sleep 30 & wait"]),
                Duration::from_millis(100)
            )
            .unwrap_err()
            .to_string()
            .contains("超时")
        );
        assert_eq!(run_shell_job("printf ok").unwrap(), "ok");
    }
}
