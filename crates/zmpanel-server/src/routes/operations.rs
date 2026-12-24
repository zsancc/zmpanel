//! Optional asynchronous execution for long JSON operations with live streaming logs.
//! Preserves the original HTTP status and API envelope for both local and tunneled calls.
use crate::{auth::AuthUser, error::ServerResult, state::AppState};
use axum::{
    Json,
    body::{Bytes, to_bytes},
    extract::{Path, Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use chrono::Utc;
use serde::Serialize;
use std::{
    collections::HashMap,
    io::Read,
    process::{Command, Output, Stdio},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use uuid::Uuid;
use zmpanel_core::{ApiResponse, AppError};

const MAX_RUNNING_OPS: usize = 4;
const MAX_STORED_OPS: usize = 16;
const FINISHED_TTL_SECS: u64 = 900;
const MAX_LOG_BYTES: usize = 192 * 1024;
const MAX_RESULT_BYTES: usize = 512 * 1024;

#[derive(Default)]
pub struct Operations(Mutex<HashMap<Uuid, Operation>>);

struct Operation {
    owner: (i64, String),
    label: String,
    step: String,
    logs: String,
    truncated: bool,
    started_at: i64,
    finished_at: Option<i64>,
    started: Instant,
    error: Option<String>,
    result: Option<(Instant, StatusCode, Bytes)>,
}

/// Request extension injected by `submit` so long-running handlers can stream live progress.
#[derive(Clone)]
pub struct OpSink {
    id: Uuid,
    ops: Arc<Operations>,
}

#[derive(Debug, Serialize)]
pub struct OperationSummary {
    pub id: Uuid,
    pub label: String,
    pub status: &'static str,
    pub step: String,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub elapsed: u64,
    pub error: Option<String>,
    pub log_bytes: usize,
    pub truncated: bool,
}

#[derive(Debug, Serialize)]
pub struct OperationDetail {
    pub id: Uuid,
    pub label: String,
    pub status: &'static str,
    pub step: String,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub elapsed: u64,
    pub error: Option<String>,
    pub logs: String,
    pub truncated: bool,
}

impl OpSink {
    pub fn step(&self, text: impl Into<String>) {
        let msg = text.into();
        let mut all = self.ops.0.lock().expect("operation lock poisoned");
        if let Some(op) = all.get_mut(&self.id) {
            op.step = msg.clone();
            append_log_line(&mut op.logs, &mut op.truncated, &format!("[阶段] {msg}"));
        }
    }

    pub fn log(&self, line: impl AsRef<str>) {
        let text = line.as_ref();
        if text.is_empty() {
            return;
        }
        let mut all = self.ops.0.lock().expect("operation lock poisoned");
        if let Some(op) = all.get_mut(&self.id) {
            append_log_line(&mut op.logs, &mut op.truncated, text);
        }
    }

    pub fn append_raw(&self, chunk: &str) {
        if chunk.is_empty() {
            return;
        }
        let normalized = chunk.replace("\r\n", "\n").replace('\r', "\n");
        let mut all = self.ops.0.lock().expect("operation lock poisoned");
        if let Some(op) = all.get_mut(&self.id) {
            append_log_raw(&mut op.logs, &mut op.truncated, &normalized);
        }
    }
}

/// Execute `cmd` while streaming both stdout and stderr live into `sink` (when present).
/// Falls back directly to `cmd.output()` for synchronous calls where `sink` is `None`.
pub fn run_command(sink: Option<&OpSink>, cmd: &mut Command) -> std::io::Result<Output> {
    let Some(sink) = sink else {
        return cmd.output();
    };
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let s_out = sink.clone();
    let out_handle = std::thread::spawn(move || read_pipe_streaming(stdout, s_out));
    let s_err = sink.clone();
    let err_handle = std::thread::spawn(move || read_pipe_streaming(stderr, s_err));

    let status = child.wait()?;
    let stdout_bytes = out_handle.join().unwrap_or_default();
    let stderr_bytes = err_handle.join().unwrap_or_default();
    Ok(Output {
        status,
        stdout: stdout_bytes,
        stderr: stderr_bytes,
    })
}

fn read_pipe_streaming(pipe: Option<impl Read>, sink: OpSink) -> Vec<u8> {
    let Some(mut reader) = pipe else {
        return Vec::new();
    };
    let mut collected = Vec::new();
    let mut pending = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let chunk = &buf[..n];
                // Keep final collected output bounded to avoid OOM on verbose installers.
                if collected.len() < MAX_LOG_BYTES * 2 {
                    let take = chunk.len().min(MAX_LOG_BYTES * 2 - collected.len());
                    collected.extend_from_slice(&chunk[..take]);
                }
                pending.extend_from_slice(chunk);
                if let Some(pos) = pending.iter().rposition(|&b| b == b'\n' || b == b'\r') {
                    let text = String::from_utf8_lossy(&pending[..=pos]).into_owned();
                    sink.append_raw(&text);
                    pending.drain(..=pos);
                } else if pending.len() >= 1024 {
                    let flush_len = utf8_prefix_len(&pending);
                    if flush_len > 0 {
                        let text = String::from_utf8_lossy(&pending[..flush_len]).into_owned();
                        sink.append_raw(&text);
                        pending.drain(..flush_len);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    if !pending.is_empty() {
        sink.append_raw(&String::from_utf8_lossy(&pending));
    }
    collected
}

fn utf8_prefix_len(bytes: &[u8]) -> usize {
    match std::str::from_utf8(bytes) {
        Ok(_) => bytes.len(),
        Err(e) => e.valid_up_to(),
    }
}

fn append_log_line(buf: &mut String, truncated: &mut bool, line: &str) {
    let clean = line.trim_end_matches(['\r', '\n']);
    if !buf.is_empty() && !buf.ends_with('\n') {
        buf.push('\n');
    }
    buf.push_str(clean);
    buf.push('\n');
    trim_log_buf(buf, truncated);
}

fn append_log_raw(buf: &mut String, truncated: &mut bool, text: &str) {
    buf.push_str(text);
    trim_log_buf(buf, truncated);
}

fn trim_log_buf(buf: &mut String, truncated: &mut bool) {
    if buf.len() <= MAX_LOG_BYTES {
        return;
    }
    let mut cut = buf.len() - MAX_LOG_BYTES;
    while cut < buf.len() && !buf.is_char_boundary(cut) {
        cut += 1;
    }
    // Prefer trimming at a newline so the first visible line stays intact.
    if let Some(rel) = buf[cut..].find('\n') {
        cut += rel + 1;
    }
    buf.drain(..cut);
    *truncated = true;
}

fn label_from_path(path: &str) -> String {
    let p = path.trim_end_matches('/');
    if p == "/docker/install" {
        return "安装 Docker 引擎".to_string();
    }
    if p.starts_with("/docker/projects/") && p.ends_with("/action") {
        return "Docker 项目部署/操作".to_string();
    }
    if let Some(rest) = p.strip_prefix("/store/apps/")
        && let Some(app_id) = rest.strip_suffix("/install")
    {
        let pretty = match app_id {
            "python-uv" => "Python (uv)",
            "postgresql" => "PostgreSQL",
            "mongodb" => "MongoDB",
            "redis" => "Redis",
            "nginx" => "Nginx",
            "docker" => "Docker 引擎",
            other => other,
        };
        return format!("安装软件 · {pretty}");
    }
    if p == "/store/uv/python/install" {
        return "uv 安装 Python".to_string();
    }
    if p == "/store/uv/venvs" {
        return "uv 创建虚拟环境".to_string();
    }
    if p == "/store/uv/pip/install" {
        return "uv 安装依赖包".to_string();
    }
    if p.starts_with("/store/pg/databases/") && p.ends_with("/backup") {
        return "备份 PostgreSQL 数据库".to_string();
    }
    if p == "/store/redis/backup" {
        return "备份 Redis RDB 快照".to_string();
    }
    if p.starts_with("/store/mongo/databases/") && p.ends_with("/backup") {
        return "备份 MongoDB 数据库".to_string();
    }
    if p == "/security/vuln/fix" {
        return "系统漏洞补丁修复".to_string();
    }
    if p == "/backups" {
        return "创建系统备份".to_string();
    }
    if p.starts_with("/backups/") && p.ends_with("/restore") {
        return "恢复系统备份".to_string();
    }
    if p.starts_with("/cron/jobs/") && p.ends_with("/run") {
        return "手动执行计划任务".to_string();
    }
    if p.starts_with("/ssl/certs/") && p.ends_with("/manual/prepare") {
        return "准备手动 DNS 证书验证".to_string();
    }
    if p.starts_with("/ssl/certs/") && p.ends_with("/manual/check") {
        return "检测 DNS TXT 记录".to_string();
    }
    "后台操作".to_string()
}

fn prune(all: &mut HashMap<Uuid, Operation>) {
    all.retain(|_, op| {
        op.result
            .as_ref()
            .is_none_or(|(ts, _, _)| ts.elapsed() < Duration::from_secs(FINISHED_TTL_SECS))
    });
}

fn op_status(op: &Operation) -> &'static str {
    match &op.result {
        None => "running",
        Some((_, status, _)) if status.is_success() && op.error.is_none() => "success",
        Some(_) => "failed",
    }
}

fn op_elapsed(op: &Operation) -> u64 {
    match op.finished_at {
        Some(fin) => fin.saturating_sub(op.started_at).max(0) as u64,
        None => op.started.elapsed().as_secs(),
    }
}

fn pending(id: Uuid, op: &Operation) -> Response {
    (
        StatusCode::ACCEPTED,
        Json(ApiResponse::success(serde_json::json!({
            "operation": id,
            "label": op.label,
            "status": "running",
            "step": op.step,
            "started_at": op.started_at,
            "elapsed": op.started.elapsed().as_secs(),
            "logs": op.logs,
            "truncated": op.truncated,
        }))),
    )
        .into_response()
}

fn summarize_result(status: StatusCode, body: &[u8]) -> (Option<String>, Option<String>) {
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) else {
        return (None, (!status.is_success()).then(|| format!("HTTP {}", status.as_u16())));
    };
    let ok = val.get("ok").and_then(|v| v.as_bool()).unwrap_or(status.is_success());
    if ok && status.is_success() {
        let data_str = val
            .get("data")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        (data_str, None)
    } else {
        let err = val
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(|m| m.as_str())
            .map(|s| s.to_string())
            .unwrap_or_else(|| format!("操作失败 (HTTP {})", status.as_u16()));
        (None, Some(err))
    }
}

pub async fn submit(
    State(state): State<AppState>,
    auth: AuthUser,
    mut req: Request,
    next: Next,
) -> ServerResult<Response> {
    if !req
        .headers()
        .get("prefer")
        .is_some_and(|v| v == "respond-async")
    {
        return Ok(next.run(req).await);
    }
    let id = Uuid::new_v4();
    let started = Instant::now();
    let started_at = Utc::now().timestamp();
    let label = label_from_path(req.uri().path());
    let ops = state.operations.clone();
    let sink = OpSink {
        id,
        ops: ops.clone(),
    };
    req.extensions_mut().insert(sink.clone());

    let pending_resp = {
        let mut all = ops.0.lock().expect("operation lock poisoned");
        prune(&mut all);
        if all.values().filter(|op| op.result.is_none()).count() >= MAX_RUNNING_OPS {
            return Err(
                AppError::TooManyRequests("已有四个后台操作在运行，请稍后重试".into()).into(),
            );
        }
        if all.len() >= MAX_STORED_OPS
            && let Some(old) = all
                .iter()
                .filter_map(|(id, op)| op.result.as_ref().map(|(ts, _, _)| (*ts, *id)))
                .min()
        {
            all.remove(&old.1);
        }
        let op = Operation {
            owner: (auth.user.id, auth.user.username),
            label: label.clone(),
            step: "已加入后台队列，准备执行...".to_string(),
            logs: format!("[任务] 开始执行：{label}\n"),
            truncated: false,
            started_at,
            finished_at: None,
            started,
            error: None,
            result: None,
        };
        let resp = pending(id, &op);
        all.insert(id, op);
        resp
    };

    tokio::spawn(async move {
        let job = tokio::spawn(async move {
            let resp = next.run(req).await;
            let status = resp.status();
            to_bytes(resp.into_body(), MAX_RESULT_BYTES)
                .await
                .map(|bytes| (status, bytes))
        });
        let result = match job.await {
            Ok(Ok(v)) => v,
            other => {
                tracing::error!("后台操作 {id} 无法返回结果: {other:?}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Bytes::from(
                        serde_json::to_vec(&ApiResponse::<()>::fail(
                            500,
                            "操作已结束，结果超限或不可读取，请检查运行状态",
                        ))
                        .expect("API error JSON"),
                    ),
                )
            }
        };
        let (ok_text, err_msg) = summarize_result(result.0, &result.1);
        let finished_at = Utc::now().timestamp();
        if let Some(op) = ops.0.lock().expect("operation lock poisoned").get_mut(&id) {
            op.finished_at = Some(finished_at);
            op.error = err_msg.clone();
            if let Some(err) = err_msg {
                op.step = "执行失败".to_string();
                if !op.logs.contains(&err) {
                    append_log_line(&mut op.logs, &mut op.truncated, &format!("[错误] {err}"));
                }
            } else {
                op.step = "执行完成".to_string();
                // Backfill final output for handlers that do not stream incrementally yet (e.g. backup/cron).
                if let Some(text) = ok_text
                    && !text.trim().is_empty()
                    && op.logs.lines().count() <= 3
                {
                    append_log_line(&mut op.logs, &mut op.truncated, text.trim());
                }
                append_log_line(
                    &mut op.logs,
                    &mut op.truncated,
                    &format!("[完成] 总耗时 {} 秒", finished_at.saturating_sub(op.started_at)),
                );
            }
            op.result = Some((Instant::now(), result.0, result.1));
        }
    });
    Ok(pending_resp)
}

pub async fn list(
    State(state): State<AppState>,
    auth: AuthUser,
) -> ServerResult<Json<ApiResponse<Vec<OperationSummary>>>> {
    let mut all = state.operations.0.lock().expect("operation lock poisoned");
    prune(&mut all);
    let owner = (auth.user.id, auth.user.username);
    let mut items: Vec<OperationSummary> = all
        .iter()
        .filter(|(_, op)| op.owner == owner)
        .map(|(id, op)| OperationSummary {
            id: *id,
            label: op.label.clone(),
            status: op_status(op),
            step: op.step.clone(),
            started_at: op.started_at,
            finished_at: op.finished_at,
            elapsed: op_elapsed(op),
            error: op.error.clone(),
            log_bytes: op.logs.len(),
            truncated: op.truncated,
        })
        .collect();
    items.sort_by(|a, b| b.started_at.cmp(&a.started_at));
    Ok(Json(ApiResponse::success(items)))
}

pub async fn detail(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
) -> ServerResult<Json<ApiResponse<OperationDetail>>> {
    let mut all = state.operations.0.lock().expect("operation lock poisoned");
    prune(&mut all);
    let owner = (auth.user.id, auth.user.username);
    let op = all
        .get(&id)
        .filter(|op| op.owner == owner)
        .ok_or_else(|| AppError::NotFound("后台操作不存在或已过期".into()))?;
    Ok(Json(ApiResponse::success(OperationDetail {
        id,
        label: op.label.clone(),
        status: op_status(op),
        step: op.step.clone(),
        started_at: op.started_at,
        finished_at: op.finished_at,
        elapsed: op_elapsed(op),
        error: op.error.clone(),
        logs: op.logs.clone(),
        truncated: op.truncated,
    })))
}

pub async fn poll(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
) -> ServerResult<Response> {
    let mut all = state.operations.0.lock().expect("operation lock poisoned");
    prune(&mut all);
    let owner = (auth.user.id, auth.user.username);
    let op = all
        .get(&id)
        .filter(|op| op.owner == owner)
        .ok_or_else(|| AppError::NotFound("后台操作不存在或已过期，请检查目标状态".into()))?;
    match &op.result {
        Some((_, status, body)) => Ok((
            *status,
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            body.clone(),
        )
            .into_response()),
        None => Ok(pending(id, op)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_routes_to_readable_labels() {
        assert_eq!(
            label_from_path("/store/apps/postgresql/install"),
            "安装软件 · PostgreSQL"
        );
        assert_eq!(
            label_from_path("/store/apps/python-uv/install"),
            "安装软件 · Python (uv)"
        );
        assert_eq!(label_from_path("/docker/install"), "安装 Docker 引擎");
        assert_eq!(label_from_path("/security/vuln/fix"), "系统漏洞补丁修复");
        assert_eq!(
            label_from_path("/store/pg/databases/app/backup"),
            "备份 PostgreSQL 数据库"
        );
        assert_eq!(label_from_path("/store/redis/backup"), "备份 Redis RDB 快照");
        assert_eq!(
            label_from_path("/store/mongo/databases/app/backup"),
            "备份 MongoDB 数据库"
        );
    }

    #[test]
    fn trims_multibyte_utf8_logs_without_panicking() {
        let mut buf = String::new();
        let mut truncated = false;
        let line = "正在安装 PostgreSQL 软件包，下载进度 50%...\n";
        for _ in 0..((MAX_LOG_BYTES / line.len()) + 50) {
            append_log_line(&mut buf, &mut truncated, line);
        }
        assert!(truncated);
        assert!(buf.len() <= MAX_LOG_BYTES);
        assert!(buf.contains("正在安装 PostgreSQL"));
    }

    #[test]
    fn streams_command_output_into_operation_sink() {
        let ops = Arc::new(Operations::default());
        let id = Uuid::new_v4();
        ops.0.lock().unwrap().insert(
            id,
            Operation {
                owner: (1, "admin".into()),
                label: "test".into(),
                step: "run".into(),
                logs: String::new(),
                truncated: false,
                started_at: 0,
                finished_at: None,
                started: Instant::now(),
                error: None,
                result: None,
            },
        );
        let sink = OpSink {
            id,
            ops: ops.clone(),
        };
        let mut cmd = if cfg!(windows) {
            let mut c = Command::new("cmd");
            c.args(["/C", "echo hello_stream"]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", "echo hello_stream"]);
            c
        };
        let out = run_command(Some(&sink), &mut cmd).unwrap();
        assert!(out.status.success());
        let guard = ops.0.lock().unwrap();
        let op = guard.get(&id).unwrap();
        assert!(op.logs.contains("hello_stream"));
    }
}
