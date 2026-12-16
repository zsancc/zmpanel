use axum::{
    Router,
    body::Body,
    extract::ws::{Message, WebSocket},
    http::{HeaderName, HeaderValue, Method, Request, StatusCode, Uri},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use sysinfo::{Pid, ProcessesToUpdate, System};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tower::ServiceExt;
use tracing::{info, warn};
use uuid::Uuid;
use zmpanel_core::{
    AgentToMasterMsg, AppError, BackupItem, ClusterJobResult, ClusterLinkConfig, ClusterLinkStatus,
    MasterBackupRecord, MasterToAgentMsg, PanelConfig,
};

use crate::auth::TunnelTrustedAuth;
use crate::backup::{self, CreateBackupRequest};
use crate::db::Database;
use crate::files;
use crate::notify;
use crate::panel_tls;
use crate::routes;
use crate::state::AppState;
use crate::terminal::{
    self, ClientMsg as TermClientMsg, PtyEvent, PtySessionHandle, ServerMsg as TermServerMsg,
};
use crate::updater;

pub const SETTING_CLUSTER_LINK: &str = "cluster_link_config";
pub const MAX_TUNNEL_HTTP_BYTES: usize = 32 * 1024 * 1024; // 32 MiB bounded cap for 256MB NAT VPS safety
/// 经隧道转发的 API 请求最长等待时间。节点掉线由连接层空闲检测（`AGENT_IDLE_TIMEOUT`）发现并立即
/// 让等待中的请求失败，这里只兜底「节点在线但处理卡死」；部署 Docker、装软件、打包备份等本地同样
/// 要跑几分钟的操作不能被它提前截断。
pub const TUNNEL_HTTP_TIMEOUT_SECS: u64 = 30 * 60;

#[derive(Debug, Clone)]
pub struct PendingResult {
    pub success: bool,
    pub output: String,
    pub archive_b64: Option<String>,
    pub archive_sha256: Option<String>,
    pub archive_name: Option<String>,
    pub archive_summary: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ProxiedHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct RemoteTerminalEvent {
    pub event_type: String,
    pub data: String,
}

const STREAM_CHUNK_BYTES: usize = 256 * 1024; // 256 KiB per WS frame (<1MB peak RAM)

struct AgentConnEntry {
    conn_id: u64,
    tx: mpsc::Sender<MasterToAgentMsg>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

/// Master-side connection hub for outbound-connected Agent & dual-role full panel nodes.
#[derive(Default)]
pub struct ClusterHub {
    next_conn_id: AtomicU64,
    agents: Mutex<HashMap<String, AgentConnEntry>>,
    pending: Mutex<HashMap<String, oneshot::Sender<PendingResult>>>,
    http_pending: Mutex<HashMap<String, (String, oneshot::Sender<ProxiedHttpResponse>)>>,
    terminal_sessions: Mutex<HashMap<String, (String, mpsc::Sender<RemoteTerminalEvent>)>>,
    chunk_sinks: Mutex<HashMap<String, PathBuf>>,
    /// 已推送过离线告警、尚未恢复的节点（恢复上线时补发一条恢复通知，同一次离线不重复告警）
    offline_alerted: Mutex<HashSet<String>>,
}

impl ClusterHub {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// 标记节点进入「已告警离线」状态；已经标记过返回 false（避免同一次离线重复推送）。
    fn begin_offline_alert(&self, node_id: &str) -> bool {
        self.offline_alerted
            .lock()
            .expect("offline_alerted poisoned")
            .insert(node_id.to_string())
    }

    /// 清除离线告警标记，返回此前是否推送过离线告警。
    fn clear_offline_alert(&self, node_id: &str) -> bool {
        self.offline_alerted
            .lock()
            .expect("offline_alerted poisoned")
            .remove(node_id)
    }

    /// Register a new Agent WebSocket connection with a monotonic generation ID.
    /// If an older connection exists for the same `node_id` (e.g. half-open TCP socket after
    /// network blip), signal it to close immediately so it can never evict the new connection.
    pub fn register(
        &self,
        node_id: &str,
        tx: mpsc::Sender<MasterToAgentMsg>,
    ) -> (u64, oneshot::Receiver<()>) {
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let prev = self.agents.lock().expect("hub lock poisoned").insert(
            node_id.to_string(),
            AgentConnEntry {
                conn_id,
                tx,
                shutdown_tx: Some(shutdown_tx),
            },
        );
        if let Some(mut old) = prev
            && let Some(sig) = old.shutdown_tx.take()
        {
            let _ = sig.send(());
        }
        (conn_id, shutdown_rx)
    }

    /// Unregister ONLY if the currently active connection for `node_id` matches `conn_id`.
    /// Returns `true` if this connection was the active one and was removed; `false` if a newer
    /// reconnection already replaced it (preventing stale disconnect from marking node offline).
    pub fn unregister_if_match(&self, node_id: &str, conn_id: u64) -> bool {
        let removed = {
            let mut map = self.agents.lock().expect("hub lock poisoned");
            if map.get(node_id).is_some_and(|e| e.conn_id == conn_id) {
                map.remove(node_id);
                true
            } else {
                false
            }
        };
        if removed {
            self.cleanup_node_sessions(node_id);
        }
        removed
    }

    /// Forcefully remove a node and actively terminate its live WebSocket (used on node deletion).
    pub fn disconnect(&self, node_id: &str) {
        self.clear_offline_alert(node_id);
        let prev = self
            .agents
            .lock()
            .expect("hub lock poisoned")
            .remove(node_id);
        if let Some(mut old) = prev
            && let Some(sig) = old.shutdown_tx.take()
        {
            let _ = sig.send(());
        }
        self.cleanup_node_sessions(node_id);
    }

    pub fn unregister(&self, node_id: &str) {
        self.disconnect(node_id);
    }

    fn cleanup_node_sessions(&self, node_id: &str) {
        // Immediately fail in-flight tunneled HTTP requests targeting the disconnected node
        {
            let mut hp = self.http_pending.lock().expect("http_pending poisoned");
            hp.retain(|_, (nid, _)| nid != node_id);
        }

        // Notify and clean up all active remote terminal sessions on the disconnected node
        let stale_terms: Vec<mpsc::Sender<RemoteTerminalEvent>> = {
            let mut ts = self
                .terminal_sessions
                .lock()
                .expect("terminal_sessions poisoned");
            let mut removed = Vec::new();
            let keys: Vec<String> = ts
                .iter()
                .filter(|(_, (nid, _))| nid == node_id)
                .map(|(k, _)| k.clone())
                .collect();
            for k in keys {
                if let Some((_, tx)) = ts.remove(&k) {
                    removed.push(tx);
                }
            }
            removed
        };
        for tx in stale_terms {
            let _ = tx.try_send(RemoteTerminalEvent {
                event_type: "exit".to_string(),
                data: "与目标节点的隧道连接已断开".to_string(),
            });
        }
    }

    pub fn complete_http_proxy(&self, req_id: &str, resp: ProxiedHttpResponse) {
        if let Some((_, tx)) = self
            .http_pending
            .lock()
            .expect("http_pending poisoned")
            .remove(req_id)
        {
            let _ = tx.send(resp);
        }
    }

    pub async fn proxy_http_request(
        &self,
        node_id: &str,
        method: String,
        path_and_query: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        actor: String,
        client_ip: String,
        timeout_secs: u64,
    ) -> Result<ProxiedHttpResponse, AppError> {
        if body.len() > MAX_TUNNEL_HTTP_BYTES {
            return Err(AppError::BadRequest(format!(
                "单次隧道请求体超过 {} MB 上限，请点击节点「独立直连 ↗」直传大文件",
                MAX_TUNNEL_HTTP_BYTES / (1024 * 1024)
            )));
        }
        let tx = self
            .agents
            .lock()
            .expect("hub lock poisoned")
            .get(node_id)
            .map(|e| e.tx.clone())
            .ok_or_else(|| {
                AppError::NotFound(format!("节点 {} 当前离线，无法远程管理", node_id))
            })?;

        let req_id = Uuid::new_v4().to_string();
        let (resp_tx, resp_rx) = oneshot::channel();
        self.http_pending
            .lock()
            .expect("http_pending poisoned")
            .insert(req_id.clone(), (node_id.to_string(), resp_tx));
        // 无论超时、发送失败，还是浏览器中途取消导致本 future 被丢弃，都要移除等待项
        struct PendingGuard<'a>(&'a ClusterHub, &'a str);
        impl Drop for PendingGuard<'_> {
            fn drop(&mut self) {
                self.0
                    .http_pending
                    .lock()
                    .expect("http_pending poisoned")
                    .remove(self.1);
            }
        }
        let _pending = PendingGuard(self, &req_id);

        let msg = MasterToAgentMsg::ProxyHttpReq {
            request_id: req_id.clone(),
            method,
            path_and_query,
            headers,
            body_b64: if body.is_empty() {
                String::new()
            } else {
                B64.encode(&body)
            },
            actor,
            client_ip,
        };

        if tx.send(msg).await.is_err() {
            return Err(AppError::Internal(format!(
                "向节点 {} 转发请求失败（通道已关闭）",
                node_id
            )));
        }

        match tokio::time::timeout(Duration::from_secs(timeout_secs), resp_rx).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(_)) => Err(AppError::Internal(format!(
                "节点 {} 在请求处理期间断开了连接",
                node_id
            ))),
            Err(_) => Err(AppError::Internal(format!(
                "等待节点 {} 响应超时 ({}s)",
                node_id, timeout_secs
            ))),
        }
    }

    pub fn register_terminal_session(
        &self,
        session_id: &str,
        node_id: &str,
        tx: mpsc::Sender<RemoteTerminalEvent>,
    ) {
        self.terminal_sessions
            .lock()
            .expect("terminal_sessions poisoned")
            .insert(session_id.to_string(), (node_id.to_string(), tx));
    }

    pub fn unregister_terminal_session(&self, session_id: &str) {
        self.terminal_sessions
            .lock()
            .expect("terminal_sessions poisoned")
            .remove(session_id);
    }

    pub fn push_terminal_event(&self, session_id: &str, event: RemoteTerminalEvent) {
        let target = self
            .terminal_sessions
            .lock()
            .expect("terminal_sessions poisoned")
            .get(session_id)
            .map(|(_, tx)| tx.clone());
        if let Some(tx) = target {
            let _ = tx.try_send(event);
        }
    }

    pub fn is_online(&self, node_id: &str) -> bool {
        self.agents
            .lock()
            .expect("hub lock poisoned")
            .contains_key(node_id)
    }

    pub fn register_chunk_sink(&self, req_id: &str, part_path: PathBuf) {
        self.chunk_sinks
            .lock()
            .expect("chunk_sinks poisoned")
            .insert(req_id.to_string(), part_path);
    }

    pub fn take_chunk_sink(&self, req_id: &str) -> Option<PathBuf> {
        self.chunk_sinks
            .lock()
            .expect("chunk_sinks poisoned")
            .remove(req_id)
    }

    pub fn append_backup_chunk(&self, req_id: &str, data_b64: &str) {
        let target = self
            .chunk_sinks
            .lock()
            .expect("chunk_sinks poisoned")
            .get(req_id)
            .cloned();
        if let Some(path) = target
            && let Ok(bytes) = B64.decode(data_b64.as_bytes())
            && let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path)
        {
            let _ = f.write_all(&bytes);
        }
    }

    pub async fn send_msg(&self, node_id: &str, msg: MasterToAgentMsg) -> Result<(), AppError> {
        let tx = self
            .agents
            .lock()
            .expect("hub lock poisoned")
            .get(node_id)
            .map(|e| e.tx.clone())
            .ok_or_else(|| AppError::NotFound(format!("节点 {} 当前离线", node_id)))?;
        tx.send(msg)
            .await
            .map_err(|_| AppError::Internal(format!("向节点 {} 发送数据帧失败", node_id)))
    }

    pub fn complete_pending(&self, req_id: &str, res: PendingResult) {
        if let Some(tx) = self
            .pending
            .lock()
            .expect("pending lock poisoned")
            .remove(req_id)
        {
            let _ = tx.send(res);
        }
    }

    pub async fn dispatch_rpc(
        &self,
        node_id: &str,
        request_id: String,
        msg: MasterToAgentMsg,
        timeout_secs: u64,
    ) -> Result<PendingResult, AppError> {
        let tx = self
            .agents
            .lock()
            .expect("hub lock poisoned")
            .get(node_id)
            .map(|e| e.tx.clone())
            .ok_or_else(|| AppError::NotFound(format!("节点 {} 当前离线", node_id)))?;

        let (resp_tx, resp_rx) = oneshot::channel();
        self.pending
            .lock()
            .expect("pending lock poisoned")
            .insert(request_id.clone(), resp_tx);

        if tx.send(msg).await.is_err() {
            self.pending
                .lock()
                .expect("pending lock poisoned")
                .remove(&request_id);
            return Err(AppError::Internal(format!(
                "向节点 {} 发送指令失败",
                node_id
            )));
        }

        match tokio::time::timeout(Duration::from_secs(timeout_secs), resp_rx).await {
            Ok(Ok(res)) => Ok(res),
            Ok(Err(_)) => Err(AppError::Internal("节点响应通道已关闭".to_string())),
            Err(_) => {
                self.pending
                    .lock()
                    .expect("pending lock poisoned")
                    .remove(&request_id);
                Err(AppError::Internal(format!(
                    "等待节点 {} 响应超时 ({}s)",
                    node_id, timeout_secs
                )))
            }
        }
    }
}

/// 节点心跳间隔 10 秒、Agent 侧 Ping 间隔 15 秒；任一端超过该时长收不到任何帧即视为连接失效。
const AGENT_IDLE_TIMEOUT: Duration = Duration::from_secs(45);
const AGENT_PING_INTERVAL: Duration = Duration::from_secs(15);
/// 断线后等待重连的宽限期：节点自更新重启、短暂网络抖动通常在此期间内恢复，不告警。
const OFFLINE_ALERT_GRACE: Duration = Duration::from_secs(90);

#[derive(Debug, Clone, Copy)]
enum NodeAlert {
    Offline,
    Recovered,
}

fn spawn_node_alert(state: AppState, node_id: String, kind: NodeAlert) {
    tokio::spawn(async move {
        if let NodeAlert::Offline = kind {
            tokio::time::sleep(OFFLINE_ALERT_GRACE).await;
            if state.cluster.is_online(&node_id) || !state.cluster.begin_offline_alert(&node_id) {
                return;
            }
            // 标记与上线登记之间可能恰好重连：再确认一次，避免误报且残留标记
            if state.cluster.is_online(&node_id) {
                state.cluster.clear_offline_alert(&node_id);
                return;
            }
        }
        let st = state.clone();
        let _ = tokio::task::spawn_blocking(move || send_node_alert(&st, &node_id, kind)).await;
    });
}

fn send_node_alert(state: &AppState, node_id: &str, kind: NodeAlert) {
    // 宽限期内节点被删除：不告警
    let Ok(Some(node)) = state.db.get_cluster_node(node_id) else {
        state.cluster.clear_offline_alert(node_id);
        return;
    };
    let label = if node.hostname.is_empty() || node.hostname == node.name {
        node.name.clone()
    } else {
        format!("{}（{}）", node.name, node.hostname)
    };
    let (title, body) = match kind {
        NodeAlert::Offline => {
            let last_seen = chrono::DateTime::from_timestamp(node.last_seen, 0)
                .map(|t| {
                    t.with_timezone(&chrono::Local)
                        .format("%Y-%m-%d %H:%M:%S")
                        .to_string()
                })
                .unwrap_or_else(|| "未知".to_string());
            (
                format!("节点离线：{}", node.name),
                format!(
                    "{} 与主控断开连接已超过 {} 秒，最后一次心跳：{}",
                    label,
                    OFFLINE_ALERT_GRACE.as_secs(),
                    last_seen
                ),
            )
        }
        NodeAlert::Recovered => (
            format!("节点恢复在线：{}", node.name),
            format!("{} 已重新连接主控。", label),
        ),
    };
    let sent = notify::notify_event(state, notify::NotifyEvent::NodeOffline, &title, &body);
    if let NodeAlert::Offline = kind
        && !matches!(sent, Ok(Some(_)))
    {
        // 未实际推送出离线告警时，恢复上线也不该补发「恢复」通知
        state.cluster.clear_offline_alert(node_id);
    }
    if let Err(e) = sent {
        warn!("节点告警推送失败: {}", e);
    }
}

/// Master-side handler for an authenticated Agent WebSocket connection.
pub async fn handle_agent_socket(state: AppState, node_id: String, socket: WebSocket) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<MasterToAgentMsg>(64);

    let (conn_id, mut shutdown_rx) = state.cluster.register(&node_id, cmd_tx);
    info!("Cluster agent connected: {} (conn #{})", node_id, conn_id);
    if state.cluster.clear_offline_alert(&node_id) {
        spawn_node_alert(state.clone(), node_id.clone(), NodeAlert::Recovered);
    }

    let send_task = tokio::spawn(async move {
        while let Some(msg) = cmd_rx.recv().await {
            if let Ok(txt) = serde_json::to_string(&msg)
                && ws_tx.send(Message::Text(txt.into())).await.is_err()
            {
                break;
            }
        }
        let _ = ws_tx.send(Message::Close(None)).await;
    });

    loop {
        let next_frame = tokio::select! {
            _ = &mut shutdown_rx => {
                info!("Cluster agent socket closed (replaced or deleted): {} (conn #{})", node_id, conn_id);
                break;
            }
            frame = tokio::time::timeout(AGENT_IDLE_TIMEOUT, ws_rx.next()) => frame,
        };
        // 节点每 10 秒发一次心跳；长时间收不到任何帧说明连接已半开（对端断网/宕机但没有 FIN），
        // 不主动断开的话该节点会一直显示在线、离线告警也永远不会触发。
        let Ok(next_frame) = next_frame else {
            warn!(
                "Cluster agent idle for {}s, closing half-open socket: {} (conn #{})",
                AGENT_IDLE_TIMEOUT.as_secs(),
                node_id,
                conn_id
            );
            break;
        };
        let Some(Ok(frame)) = next_frame else {
            break;
        };
        match frame {
            Message::Text(txt) => {
                if let Ok(msg) = serde_json::from_str::<AgentToMasterMsg>(&txt) {
                    match msg {
                        AgentToMasterMsg::Hello {
                            hostname,
                            os_name,
                            arch,
                            version,
                            mem_total_bytes,
                            panel_url,
                            access_scope,
                            ..
                        } => {
                            let _ = state.db.update_cluster_node_hello(
                                &node_id,
                                &hostname,
                                &os_name,
                                &arch,
                                &version,
                                mem_total_bytes,
                                &panel_url,
                                &access_scope,
                            );
                        }
                        AgentToMasterMsg::Heartbeat {
                            cpu_usage,
                            mem_used_pct,
                            mem_total_bytes,
                            agent_rss_bytes,
                            net_rx_month,
                            net_tx_month,
                            ..
                        } => {
                            let _ = state.db.update_cluster_node_heartbeat(
                                &node_id,
                                cpu_usage,
                                mem_used_pct,
                                mem_total_bytes,
                                agent_rss_bytes,
                                net_rx_month,
                                net_tx_month,
                            );
                        }
                        AgentToMasterMsg::BackupChunk {
                            request_id,
                            data_b64,
                            ..
                        } => {
                            let cluster = state.cluster.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                cluster.append_backup_chunk(&request_id, &data_b64);
                            })
                            .await;
                        }
                        AgentToMasterMsg::TaskResult {
                            request_id,
                            success,
                            output,
                            archive_b64,
                            archive_sha256,
                            archive_name,
                            archive_summary,
                        } => {
                            state.cluster.complete_pending(
                                &request_id,
                                PendingResult {
                                    success,
                                    output,
                                    archive_b64,
                                    archive_sha256,
                                    archive_name,
                                    archive_summary,
                                },
                            );
                        }
                        AgentToMasterMsg::ProxyHttpResp {
                            request_id,
                            status,
                            headers,
                            body_b64,
                        } => {
                            let body = if body_b64.is_empty() {
                                Vec::new()
                            } else {
                                B64.decode(body_b64.as_bytes()).unwrap_or_default()
                            };
                            state.cluster.complete_http_proxy(
                                &request_id,
                                ProxiedHttpResponse {
                                    status,
                                    headers,
                                    body,
                                },
                            );
                        }
                        AgentToMasterMsg::TerminalEvent {
                            session_id,
                            event_type,
                            data,
                        } => {
                            state.cluster.push_terminal_event(
                                &session_id,
                                RemoteTerminalEvent { event_type, data },
                            );
                        }
                    }
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    if state.cluster.unregister_if_match(&node_id, conn_id) {
        let _ = state.db.set_cluster_node_offline(&node_id);
        info!(
            "Cluster agent disconnected: {} (conn #{})",
            node_id, conn_id
        );
        spawn_node_alert(state.clone(), node_id.clone(), NodeAlert::Offline);
    } else {
        info!(
            "Stale cluster agent socket exited without affecting newer connection: {} (conn #{})",
            node_id, conn_id
        );
    }
    send_task.abort();
}

/// Dispatch batch command / software update / self-update concurrently to multiple nodes.
pub async fn dispatch_batch(
    state: &AppState,
    node_ids: Vec<String>,
    build_msg: impl Fn(String) -> MasterToAgentMsg + Send + Sync + 'static,
    timeout_secs: u64,
) -> Vec<ClusterJobResult> {
    let builder = Arc::new(build_msg);
    dispatch_batch_per_node(
        state,
        node_ids,
        move |_nid, req_id| Ok(builder(req_id)),
        timeout_secs,
    )
    .await
}

/// Dispatch per-node customized batch RPCs concurrently (e.g. arch-matched self-update payloads).
pub async fn dispatch_batch_per_node(
    state: &AppState,
    node_ids: Vec<String>,
    build_msg: impl Fn(&str, String) -> Result<MasterToAgentMsg, String> + Send + Sync + 'static,
    timeout_secs: u64,
) -> Vec<ClusterJobResult> {
    let builder = Arc::new(build_msg);
    let mut handles = Vec::new();

    for nid in node_ids {
        let st = state.clone();
        let b = builder.clone();
        handles.push(tokio::spawn(async move {
            let t0 = Instant::now();
            let node_name = st
                .db
                .get_cluster_node(&nid)
                .ok()
                .flatten()
                .map(|n| n.name)
                .unwrap_or_else(|| nid.clone());
            let req_id = Uuid::new_v4().to_string();
            let msg = match b(&nid, req_id.clone()) {
                Ok(m) => m,
                Err(err) => {
                    return ClusterJobResult {
                        node_id: nid,
                        node_name,
                        success: false,
                        duration_ms: t0.elapsed().as_millis() as i64,
                        output: err,
                    };
                }
            };
            match st
                .cluster
                .dispatch_rpc(&nid, req_id, msg, timeout_secs)
                .await
            {
                Ok(res) => ClusterJobResult {
                    node_id: nid,
                    node_name,
                    success: res.success,
                    duration_ms: t0.elapsed().as_millis() as i64,
                    output: res.output,
                },
                Err(e) => ClusterJobResult {
                    node_id: nid,
                    node_name,
                    success: false,
                    duration_ms: t0.elapsed().as_millis() as i64,
                    output: e.to_string(),
                },
            }
        }));
    }

    let mut results = Vec::new();
    for h in handles {
        if let Ok(r) = h.await {
            results.push(r);
        }
    }
    results
}

/// Pull a backup archive directly from a NAT Agent over reverse WS and store in Master central repository.
pub async fn pull_backup_from_agent_rpc(
    state: &AppState,
    node_id: &str,
    name: Option<String>,
    include_websites: bool,
    include_docker: bool,
    include_ssl: bool,
    include_panel_db: bool,
    custom_dirs: Vec<String>,
) -> Result<MasterBackupRecord, AppError> {
    let node = state
        .db
        .get_cluster_node(node_id)
        .map_err(|e| AppError::Internal(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("节点不存在".to_string()))?;

    let repo_dir = state.config_snapshot().master_backups_dir().join(node_id);
    fs::create_dir_all(&repo_dir)
        .map_err(|e| AppError::Internal(format!("创建主控备份仓库目录失败: {}", e)))?;

    let req_id = Uuid::new_v4().to_string();
    let part_path = repo_dir.join(format!("part-{}.tmp", &req_id[..8]));
    let _ = fs::remove_file(&part_path);
    state
        .cluster
        .register_chunk_sink(&req_id, part_path.clone());

    let rpc_res = state
        .cluster
        .dispatch_rpc(
            node_id,
            req_id.clone(),
            MasterToAgentMsg::PullBackup {
                request_id: req_id.clone(),
                name,
                include_websites,
                include_docker,
                include_ssl,
                include_panel_db,
                custom_dirs,
            },
            180,
        )
        .await;

    let _ = state.cluster.take_chunk_sink(&req_id);
    let res = match rpc_res {
        Ok(r) => r,
        Err(e) => {
            let _ = fs::remove_file(&part_path);
            return Err(e);
        }
    };

    if !res.success {
        let _ = fs::remove_file(&part_path);
        return Err(AppError::BadRequest(format!(
            "节点打包备份失败: {}",
            res.output
        )));
    }

    let bk_id = Uuid::new_v4().to_string();
    let bk_name = res
        .archive_name
        .unwrap_or_else(|| format!("{}-{}", node.name, Utc::now().format("%Y%m%d-%H%M%S")));
    let file_path = repo_dir.join(format!(
        "{}-{}.tar.gz",
        &bk_id[..8],
        Utc::now().format("%Y%m%d%H%M%S")
    ));

    // Support both streamed BackupChunk file and legacy inline archive_b64 fallback
    if let Some(b64) = res.archive_b64.filter(|s| !s.is_empty()) {
        let bytes = B64
            .decode(b64.as_bytes())
            .map_err(|e| AppError::Internal(format!("解码节点备份数据失败: {}", e)))?;
        fs::write(&file_path, &bytes)
            .map_err(|e| AppError::Forbidden(format!("写入主控备份仓库失败: {}", e)))?;
        let _ = fs::remove_file(&part_path);
    } else if part_path.is_file() {
        fs::rename(&part_path, &file_path)
            .map_err(|e| AppError::Forbidden(format!("保存流式备份文件失败: {}", e)))?;
    } else {
        return Err(AppError::Internal("节点未回传备份归档数据".to_string()));
    }

    let size_bytes = fs::metadata(&file_path).map(|m| m.len()).unwrap_or(0);
    let actual_sha = updater::sha256_file(&file_path)?;
    if let Some(expected_sha) = res.archive_sha256
        && !expected_sha.is_empty()
        && actual_sha != expected_sha
    {
        let _ = fs::remove_file(&file_path);
        return Err(AppError::Forbidden(
            "传输校验失败：主控接收到的备份包 SHA256 与节点计算不一致".to_string(),
        ));
    }

    let record = MasterBackupRecord {
        id: bk_id,
        node_id: node.id,
        node_name: node.name,
        name: bk_name,
        file_path: files::normalize_display_path(&file_path),
        size_bytes,
        sha256: actual_sha,
        summary: res.archive_summary.unwrap_or_else(|| res.output),
        created_at: Utc::now().timestamp(),
    };
    state
        .db
        .insert_master_backup(&record)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(record)
}

/// Push a stored central backup from Master to any target Agent node via bounded 256KiB streaming chunks!
pub async fn push_restore_to_agent(
    state: &AppState,
    backup_id: &str,
    target_node_id: &str,
    restore_dir: Option<String>,
) -> Result<String, AppError> {
    let bk = state
        .db
        .get_master_backup(backup_id)
        .map_err(|e| AppError::Internal(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("主控仓库中未找到该备份".to_string()))?;

    let req_id = Uuid::new_v4().to_string();
    let mut file = File::open(&bk.file_path)
        .map_err(|e| AppError::NotFound(format!("读取主控备份文件失败: {}", e)))?;
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut seq = 0u32;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| AppError::Internal(format!("读取备份分块失败: {}", e)))?;
        if n == 0 {
            break;
        }
        state
            .cluster
            .send_msg(
                target_node_id,
                MasterToAgentMsg::PushRestoreChunk {
                    request_id: req_id.clone(),
                    seq,
                    data_b64: B64.encode(&buf[..n]),
                },
            )
            .await?;
        seq += 1;
    }

    let res = state
        .cluster
        .dispatch_rpc(
            target_node_id,
            req_id.clone(),
            MasterToAgentMsg::PushRestore {
                request_id: req_id,
                archive_name: bk.name,
                archive_sha256: bk.sha256,
                archive_b64: String::new(),
                restore_dir,
            },
            180,
        )
        .await?;

    if res.success {
        Ok(res.output)
    } else {
        Err(AppError::BadRequest(format!(
            "目标节点恢复失败: {}",
            res.output
        )))
    }
}

/// Bridge an authenticated Master browser WebSocket to a remote node's PTY over the reverse tunnel.
pub async fn bridge_remote_terminal_socket(
    state: AppState,
    node_id: String,
    socket: WebSocket,
    cwd: Option<String>,
    cols: u16,
    rows: u16,
    actor: String,
    client_ip: String,
) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let session_id = Uuid::new_v4().to_string();
    let (ev_tx, mut ev_rx) = mpsc::channel::<RemoteTerminalEvent>(128);

    state
        .cluster
        .register_terminal_session(&session_id, &node_id, ev_tx);

    if let Err(err) = state
        .cluster
        .send_msg(
            &node_id,
            MasterToAgentMsg::TerminalOpen {
                session_id: session_id.clone(),
                cwd,
                cols,
                rows,
                actor,
                client_ip,
            },
        )
        .await
    {
        state.cluster.unregister_terminal_session(&session_id);
        let _ = terminal::send_json(
            &mut ws_tx,
            &TermServerMsg::Error {
                message: err.to_string(),
            },
        )
        .await;
        return;
    }

    let (out_tx, mut out_rx) = mpsc::channel::<TermServerMsg>(128);
    let out_tx_ev = out_tx.clone();
    let forward_ev = tokio::spawn(async move {
        while let Some(ev) = ev_rx.recv().await {
            let msg = match ev.event_type.as_str() {
                "output" => TermServerMsg::Output { data: ev.data },
                "error" => TermServerMsg::Error { message: ev.data },
                _ => TermServerMsg::Exit { message: ev.data },
            };
            let is_exit = matches!(msg, TermServerMsg::Exit { .. });
            if out_tx_ev.send(msg).await.is_err() || is_exit {
                break;
            }
        }
    });

    let write_task = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if terminal::send_json(&mut ws_tx, &msg).await.is_err() {
                break;
            }
        }
    });

    while let Some(Ok(frame)) = ws_rx.next().await {
        match frame {
            Message::Text(txt) => {
                if let Ok(parsed) = serde_json::from_str::<TermClientMsg>(&txt) {
                    match parsed {
                        TermClientMsg::Input { data } => {
                            if state
                                .cluster
                                .send_msg(
                                    &node_id,
                                    MasterToAgentMsg::TerminalInput {
                                        session_id: session_id.clone(),
                                        data,
                                    },
                                )
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        TermClientMsg::Resize { cols, rows } => {
                            let _ = state
                                .cluster
                                .send_msg(
                                    &node_id,
                                    MasterToAgentMsg::TerminalResize {
                                        session_id: session_id.clone(),
                                        cols,
                                        rows,
                                    },
                                )
                                .await;
                        }
                        TermClientMsg::Ping => {
                            let _ = out_tx.send(TermServerMsg::Pong).await;
                        }
                    }
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    let _ = state
        .cluster
        .send_msg(
            &node_id,
            MasterToAgentMsg::TerminalClose {
                session_id: session_id.clone(),
            },
        )
        .await;
    state.cluster.unregister_terminal_session(&session_id);
    forward_ev.abort();
    write_task.abort();
}

// =========================================================================
// Dual-Role Outbound Cluster Link Manager (Full Panel + Managed Node)
// =========================================================================

#[derive(Default)]
struct ClusterLinkRuntime {
    handle: Option<JoinHandle<()>>,
    connected: bool,
    active_master_url: String,
    last_error: String,
}

#[derive(Default)]
pub struct ClusterLinkManager {
    inner: Mutex<ClusterLinkRuntime>,
}

impl ClusterLinkManager {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn set_connected(&self, master_url: &str) {
        let mut rt = self.inner.lock().expect("link lock poisoned");
        rt.connected = true;
        rt.active_master_url = master_url.to_string();
        rt.last_error.clear();
    }

    pub fn set_disconnected(&self, err: String) {
        let mut rt = self.inner.lock().expect("link lock poisoned");
        rt.connected = false;
        rt.last_error = err;
    }

    pub fn status(&self, db: &Database) -> ClusterLinkStatus {
        let cfg = load_cluster_link_config(db);
        let rt = self.inner.lock().expect("link lock poisoned");
        ClusterLinkStatus {
            config: cfg,
            connected: rt.connected,
            active_master_url: rt.active_master_url.clone(),
            last_error: rt.last_error.clone(),
        }
    }

    /// Hot-start, restart, or stop the outbound link task based on persisted SQLite config.
    pub fn reload(&self, state: AppState) {
        let cfg = load_cluster_link_config(&state.db);
        let mut rt = self.inner.lock().expect("link lock poisoned");
        if let Some(old) = rt.handle.take() {
            old.abort();
        }
        rt.connected = false;
        rt.active_master_url.clear();
        rt.last_error.clear();

        if !cfg.enabled || cfg.master_url.trim().is_empty() || cfg.node_token.trim().is_empty() {
            return;
        }
        let st = state.clone();
        rt.handle = Some(tokio::spawn(async move {
            run_dual_role_link_loop(st, cfg).await;
        }));
    }
}

pub fn load_cluster_link_config(db: &Database) -> ClusterLinkConfig {
    if let Ok(Some(raw)) = db.get_setting(SETTING_CLUSTER_LINK)
        && let Ok(parsed) = serde_json::from_str::<ClusterLinkConfig>(&raw)
    {
        return parsed;
    }
    ClusterLinkConfig::default()
}

pub fn normalize_cluster_link_config(
    mut cfg: ClusterLinkConfig,
) -> Result<ClusterLinkConfig, AppError> {
    cfg.master_url = cfg.master_url.trim().to_string();
    cfg.backup_master_url = cfg.backup_master_url.trim().to_string();
    cfg.node_id = cfg.node_id.trim().to_string();
    cfg.node_token = cfg.node_token.trim().to_string();
    cfg.public_panel_url = cfg
        .public_panel_url
        .trim()
        .trim_end_matches('/')
        .to_string();
    cfg.access_scope = match cfg.access_scope.trim().to_lowercase().as_str() {
        "monitor_only" => "monitor_only".to_string(),
        _ => "full".to_string(),
    };

    if cfg.enabled {
        if !cfg.master_url.starts_with("ws://") && !cfg.master_url.starts_with("wss://") {
            return Err(AppError::BadRequest(
                "主控 WebSocket 地址必须以 ws:// 或 wss:// 开头".to_string(),
            ));
        }
        if !cfg.backup_master_url.is_empty()
            && !cfg.backup_master_url.starts_with("ws://")
            && !cfg.backup_master_url.starts_with("wss://")
        {
            return Err(AppError::BadRequest(
                "备用主控地址必须以 ws:// 或 wss:// 开头".to_string(),
            ));
        }
        if cfg.node_id.is_empty() || cfg.node_token.is_empty() {
            return Err(AppError::BadRequest(
                "启用接入主控时，节点 ID 与节点令牌 (Token) 不能为空".to_string(),
            ));
        }
    }
    if !cfg.public_panel_url.is_empty()
        && !cfg.public_panel_url.starts_with("http://")
        && !cfg.public_panel_url.starts_with("https://")
    {
        return Err(AppError::BadRequest(
            "本机独立面板访问地址需以 http:// 或 https:// 开头".to_string(),
        ));
    }
    Ok(cfg)
}

pub fn save_cluster_link_config(
    db: &Database,
    input: ClusterLinkConfig,
) -> Result<ClusterLinkConfig, AppError> {
    let cfg = normalize_cluster_link_config(input)?;
    let raw = serde_json::to_string(&cfg).map_err(|e| AppError::Internal(e.to_string()))?;
    db.set_setting(SETTING_CLUSTER_LINK, &raw)
        .map_err(|e| AppError::Internal(format!("保存主控接入配置失败: {}", e)))?;
    Ok(cfg)
}

/// Optional TLS verifier used ONLY when user explicitly opts in (`allow_insecure_tls = true`)
/// to connect to a Master running a self-signed pure-IP HTTPS certificate.
#[derive(Debug)]
struct SelfSignedMasterCertVerifier;

impl rustls::client::danger::ServerCertVerifier for SelfSignedMasterCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

async fn connect_ws_to_master(
    full_url: &str,
    allow_insecure_tls: bool,
) -> Result<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    tokio_tungstenite::tungstenite::Error,
> {
    panel_tls::ensure_crypto_provider();
    if allow_insecure_tls && full_url.starts_with("wss://") {
        let client_cfg = rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SelfSignedMasterCertVerifier))
            .with_no_client_auth();
        let connector = tokio_tungstenite::Connector::Rustls(Arc::new(client_cfg));
        let (ws, _) = tokio_tungstenite::connect_async_tls_with_config(
            full_url,
            None,
            false,
            Some(connector),
        )
        .await?;
        Ok(ws)
    } else {
        let (ws, _) = tokio_tungstenite::connect_async(full_url).await?;
        Ok(ws)
    }
}

async fn run_dual_role_link_loop(state: AppState, link_cfg: ClusterLinkConfig) {
    let mut urls = vec![link_cfg.master_url.clone()];
    if !link_cfg.backup_master_url.trim().is_empty() {
        urls.push(link_cfg.backup_master_url.clone());
    }

    let mut url_idx = 0usize;
    let mut backoff_secs = 2u64;
    loop {
        let target_base = &urls[url_idx % urls.len()];
        let sep = if target_base.contains('?') { "&" } else { "?" };
        let full_url = format!(
            "{}{}node_id={}&token={}",
            target_base.trim_end_matches('/'),
            sep,
            link_cfg.node_id,
            link_cfg.node_token
        );

        match connect_ws_to_master(&full_url, link_cfg.allow_insecure_tls).await {
            Ok(ws_stream) => {
                info!(
                    "Dual-role panel node ({}) connected to Master {}",
                    link_cfg.node_id, target_base
                );
                state.link.set_connected(target_base);
                backoff_secs = 2;
                run_agent_session_with_state(
                    &state,
                    &link_cfg.node_id,
                    &link_cfg.public_panel_url,
                    &link_cfg.access_scope,
                    ws_stream,
                )
                .await;
                state
                    .link
                    .set_disconnected(format!("与主控 {} 连接已断开，正在重连...", target_base));
            }
            Err(e) => {
                let err_msg = format!("连接主控 {} 失败: {}", target_base, e);
                warn!("{} ({}s 后重试)", err_msg, backoff_secs);
                state.link.set_disconnected(err_msg);
            }
        }

        if urls.len() > 1 {
            url_idx = (url_idx + 1) % urls.len();
        }
        tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
        backoff_secs = (backoff_secs * 2).min(30);
    }
}

// =========================================================================
// Agent-side Outbound Reverse WebSocket Client (Zero inbound ports, NAT safe)
// =========================================================================

pub async fn run_agent_loop(state: AppState) {
    let config = state.config_snapshot();
    let Some(master_url) = config.master_url.clone() else {
        warn!("Agent 模式缺少 --master-url 参数");
        return;
    };
    let Some(node_token) = config.node_token.clone() else {
        warn!("Agent 模式缺少 --node-token 参数");
        return;
    };

    let allow_insecure = std::env::var("ZMPANEL_INSECURE_TLS")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    let access_scope = std::env::var("ZMPANEL_ACCESS_SCOPE")
        .ok()
        .filter(|s| s.eq_ignore_ascii_case("monitor_only"))
        .map(|_| "monitor_only".to_string())
        .unwrap_or_else(|| "full".to_string());

    let node_id = std::env::var("ZMPANEL_NODE_ID")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| state.db.get_setting("agent_node_id").ok().flatten())
        .unwrap_or_else(|| {
            let id = System::host_name().unwrap_or_else(|| Uuid::new_v4().to_string());
            let _ = state.db.set_setting("agent_node_id", &id);
            id
        });

    let mut urls = vec![master_url];
    if let Ok(backup) = std::env::var("ZMPANEL_BACKUP_MASTER_URL")
        && !backup.trim().is_empty()
    {
        urls.push(backup.trim().to_string());
    }

    let mut url_idx = 0usize;
    let mut backoff_secs = 2u64;
    loop {
        let base = &urls[url_idx % urls.len()];
        let sep = if base.contains('?') { "&" } else { "?" };
        let full_url = format!(
            "{}{}node_id={}&token={}",
            base.trim_end_matches('/'),
            sep,
            node_id,
            node_token
        );

        match connect_ws_to_master(&full_url, allow_insecure).await {
            Ok(ws_stream) => {
                info!("Agent ({}) connected to Master successfully", node_id);
                backoff_secs = 2;
                run_agent_session_with_state(&state, &node_id, "", &access_scope, ws_stream).await;
                warn!("Agent disconnected from Master, will reconnect...");
            }
            Err(e) => {
                warn!(
                    "Agent failed to connect to Master ({}), retry in {}s",
                    e, backoff_secs
                );
            }
        }
        if urls.len() > 1 {
            url_idx = (url_idx + 1) % urls.len();
        }
        tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
        backoff_secs = (backoff_secs * 2).min(30);
    }
}

pub async fn run_agent_once(
    config: PanelConfig,
    db: Arc<Database>,
    node_id: String,
    full_ws_url: String,
) -> anyhow::Result<()> {
    let state = AppState::from_shared(config, db);
    run_agent_once_with_state(
        state,
        node_id,
        full_ws_url,
        String::new(),
        "full".to_string(),
        false,
    )
    .await
}

pub async fn run_agent_once_with_state(
    state: AppState,
    node_id: String,
    full_ws_url: String,
    panel_url: String,
    access_scope: String,
    allow_insecure_tls: bool,
) -> anyhow::Result<()> {
    let ws_stream = connect_ws_to_master(&full_ws_url, allow_insecure_tls).await?;
    run_agent_session_with_state(&state, &node_id, &panel_url, &access_scope, ws_stream).await;
    Ok(())
}

/// Strictly enforce which local API routes may be accessed over the Master reverse tunnel.
/// Enforced locally on the target node using an explicit allowlist in `monitor_only` mode so
/// even a compromised Master can NEVER read arbitrary files, logs, secrets, or execute mutations.
pub fn check_tunnel_route_allowed(
    method: &str,
    path_and_query: &str,
    access_scope: &str,
) -> Result<(), String> {
    let raw_path = path_and_query.split('?').next().unwrap_or(path_and_query);
    let lower_path = raw_path.to_ascii_lowercase();
    if !raw_path.starts_with("/api/")
        || raw_path.contains("..")
        || raw_path.contains("//")
        || raw_path.contains('\\')
        || lower_path.contains("%2e")
        || lower_path.contains("%2f")
        || lower_path.contains("%5c")
    {
        return Err("仅允许转发规范化的 /api/* 节点运维接口".to_string());
    }
    let path = raw_path.trim_end_matches('/');

    // Always block authentication, panel identity/TLS, and recursive cluster routes from remote tunneling
    let forbidden_prefixes = [
        "/api/auth",
        "/api/nodes",
        "/api/cluster",
        "/api/agent",
        "/api/settings/security",
        "/api/settings/tls",
        "/api/terminal/ws",
    ];
    if forbidden_prefixes
        .iter()
        .any(|p| path == *p || path.starts_with(&format!("{}/", p)))
    {
        return Err(format!("安全策略禁止通过主控隧道远程调用 {}", path));
    }

    if access_scope.eq_ignore_ascii_case("monitor_only") {
        if !method.eq_ignore_ascii_case("GET") {
            return Err("该节点本地已设为「仅监控与批量更新」权限，已拒绝主控远程修改操作；如需完整操控请点击独立面板直连或调整节点权限".to_string());
        }
        if !routes::readonly::allowed(path) {
            return Err(format!(
                "该节点本地已设为「仅监控与批量更新」权限，已禁止远程访问非监控接口 {}",
                path
            ));
        }
    }

    Ok(())
}

async fn execute_proxied_http(
    inner_router: Router,
    access_scope: &str,
    request_id: String,
    method_str: String,
    path_and_query: String,
    headers: Vec<(String, String)>,
    body_b64: String,
    actor: String,
    client_ip: String,
) -> AgentToMasterMsg {
    let make_err = |status: StatusCode, msg: String| {
        let env = zmpanel_core::ApiResponse::<()>::fail(status.as_u16(), msg);
        let bytes = serde_json::to_vec(&env).unwrap_or_default();
        AgentToMasterMsg::ProxyHttpResp {
            request_id: request_id.clone(),
            status: status.as_u16(),
            headers: vec![("content-type".to_string(), "application/json".to_string())],
            body_b64: B64.encode(bytes),
        }
    };

    if let Err(reason) = check_tunnel_route_allowed(&method_str, &path_and_query, access_scope) {
        return make_err(StatusCode::FORBIDDEN, reason);
    }

    let Ok(method) = Method::from_bytes(method_str.as_bytes()) else {
        return make_err(StatusCode::BAD_REQUEST, "无效的 HTTP 方法".to_string());
    };
    let Ok(uri) = path_and_query.parse::<Uri>() else {
        return make_err(StatusCode::BAD_REQUEST, "无效的请求路径".to_string());
    };

    let body_bytes = if body_b64.is_empty() {
        Vec::new()
    } else {
        match B64.decode(body_b64.as_bytes()) {
            Ok(b) => b,
            Err(e) => return make_err(StatusCode::BAD_REQUEST, format!("请求体解码失败: {}", e)),
        }
    };

    let mut req_builder = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "content-type" | "accept" | "range" | "user-agent" | "prefer"
        ) && let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(lower.as_bytes()),
            HeaderValue::from_str(&v),
        ) {
            req_builder = req_builder.header(hn, hv);
        }
    }

    let Ok(mut req) = req_builder.body(Body::from(body_bytes)) else {
        return make_err(
            StatusCode::INTERNAL_SERVER_ERROR,
            "构造内部请求失败".to_string(),
        );
    };
    req.extensions_mut().insert(TunnelTrustedAuth {
        actor: if actor.trim().is_empty() {
            "master".to_string()
        } else {
            format!("master:{}", actor.trim())
        },
        client_ip: if client_ip.trim().is_empty() {
            "127.0.0.1".to_string()
        } else {
            client_ip
        },
    });

    let resp = match inner_router.oneshot(req).await {
        Ok(r) => r,
        Err(_) => {
            return make_err(
                StatusCode::INTERNAL_SERVER_ERROR,
                "内部路由执行异常".to_string(),
            );
        }
    };

    let status = resp.status().as_u16();
    let mut out_headers = Vec::new();
    for (k, v) in resp.headers() {
        let name = k.as_str().to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "content-type" | "content-disposition" | "cache-control"
        ) && let Ok(val) = v.to_str()
        {
            out_headers.push((name, val.to_string()));
        }
    }

    match axum::body::to_bytes(resp.into_body(), MAX_TUNNEL_HTTP_BYTES).await {
        Ok(bytes) => AgentToMasterMsg::ProxyHttpResp {
            request_id,
            status,
            headers: out_headers,
            body_b64: if bytes.is_empty() {
                String::new()
            } else {
                B64.encode(&bytes)
            },
        },
        Err(_) => make_err(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "响应体超过隧道单次 {} MB 上限，请通过目标节点「独立直连 ↗」直接下载大文件",
                MAX_TUNNEL_HTTP_BYTES / (1024 * 1024)
            ),
        ),
    }
}

async fn run_agent_session_with_state<S>(
    state: &AppState,
    node_id: &str,
    panel_url: &str,
    access_scope: &str,
    ws_stream: tokio_tungstenite::WebSocketStream<S>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let config = state.config_snapshot();
    let db = state.db.clone();
    let inner_router = if access_scope.eq_ignore_ascii_case("monitor_only") {
        routes::readonly::router(state.clone())
    } else {
        routes::build_inner_router(state.clone())
    };
    let (mut ws_tx, mut ws_rx) = ws_stream.split();
    let (out_tx, mut out_rx) = mpsc::channel::<AgentToMasterMsg>(128);
    let active_ptys: Arc<Mutex<HashMap<String, Arc<PtySessionHandle>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    // Send Hello immediately (including optional panel_url & local access_scope)
    let mut sys = System::new();
    sys.refresh_memory();
    let hello = AgentToMasterMsg::Hello {
        node_id: node_id.to_string(),
        hostname: System::host_name().unwrap_or_else(|| "agent".to_string()),
        os_name: format!(
            "{} {}",
            System::name().unwrap_or_else(|| std::env::consts::OS.to_string()),
            System::os_version().unwrap_or_default()
        )
        .trim()
        .to_string(),
        arch: std::env::consts::ARCH.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        mem_total_bytes: sys.total_memory(),
        panel_url: panel_url.trim().to_string(),
        access_scope: access_scope.to_string(),
    };
    let _ = out_tx.send(hello).await;

    // Lightweight heartbeat task (every 10s).
    // Reuses `monitor::spawn_monitor_task`'s `latest_snapshot` as the single source of truth so
    // `monthly_traffic` is NEVER double-counted by two concurrent network samplers.
    let hb_tx = out_tx.clone();
    let hb_node = node_id.to_string();
    let hb_db = db.clone();
    let hb_state = state.clone();
    let hb_snapshot = state.latest_snapshot.clone();
    let hb_task = tokio::spawn(async move {
        let mut fallback_sys: Option<System> = None;
        let self_pid = Pid::from_u32(std::process::id());
        tokio::time::sleep(Duration::from_millis(200)).await;
        loop {
            let snap_opt = hb_snapshot.read().ok().and_then(|g| g.clone());
            let (
                cpu_usage,
                mem_used_pct,
                mem_total_bytes,
                agent_rss_bytes,
                net_rx_month,
                net_tx_month,
            ) = if let Some(snap) = snap_opt {
                let mem_pct = if snap.mem_total > 0 {
                    (snap.mem_used as f64 / snap.mem_total as f64 * 100.0) as f32
                } else {
                    0.0
                };
                (
                    snap.cpu_usage,
                    mem_pct,
                    snap.mem_total,
                    snap.panel_rss_bytes,
                    snap.net_rx_month,
                    snap.net_tx_month,
                )
            } else {
                // Fallback when monitor loop is not spawned (e.g. unit tests calling run_agent_once):
                // read monthly traffic strictly read-only without mutating SQLite counters.
                let s = fallback_sys.get_or_insert_with(System::new);
                s.refresh_cpu_usage();
                s.refresh_memory();
                s.refresh_processes(ProcessesToUpdate::Some(&[self_pid]), true);
                let total = s.total_memory();
                let used = s.used_memory();
                let mem_pct = if total > 0 {
                    (used as f64 / total as f64 * 100.0) as f32
                } else {
                    0.0
                };
                let rss = s.process(self_pid).map(|p| p.memory()).unwrap_or(0);
                let month_key = crate::monitor::billing_key(
                    Utc::now().date_naive(),
                    crate::notify::load_notify_config(&hb_state).traffic_reset_day,
                );
                let (rx_m, tx_m) = hb_db.get_monthly_traffic(&month_key).unwrap_or((0, 0));
                (s.global_cpu_usage(), mem_pct, total, rss, rx_m, tx_m)
            };

            let hb = AgentToMasterMsg::Heartbeat {
                node_id: hb_node.clone(),
                cpu_usage,
                mem_used_pct,
                mem_total_bytes,
                agent_rss_bytes,
                net_rx_month,
                net_tx_month,
            };
            if hb_tx.send(hb).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
    });

    let write_task = tokio::spawn(async move {
        use tokio_tungstenite::tungstenite::Message as WsMsg;
        // 主控平时不主动发消息：定期 Ping（主控的 WebSocket 栈会自动回 Pong），
        // 让下面的读循环能用空闲超时识别主控已静默断开的半开连接。
        let mut ping = tokio::time::interval(AGENT_PING_INTERVAL);
        ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let frame = tokio::select! {
                msg = out_rx.recv() => match msg {
                    Some(msg) => match serde_json::to_string(&msg) {
                        Ok(txt) => WsMsg::Text(txt.into()),
                        Err(_) => continue,
                    },
                    None => break,
                },
                _ = ping.tick() => WsMsg::Ping(Default::default()),
            };
            if ws_tx.send(frame).await.is_err() {
                break;
            }
        }
    });

    loop {
        let frame = match tokio::time::timeout(AGENT_IDLE_TIMEOUT, ws_rx.next()).await {
            Ok(Some(Ok(frame))) => frame,
            Ok(_) => break,
            Err(_) => {
                warn!(
                    "主控连接 {} 秒内没有任何数据（含 Pong），判定连接已失效，准备重连",
                    AGENT_IDLE_TIMEOUT.as_secs()
                );
                break;
            }
        };
        if let tokio_tungstenite::tungstenite::Message::Text(txt) = frame
            && let Ok(cmd) = serde_json::from_str::<MasterToAgentMsg>(&txt)
        {
            match cmd {
                // Write streamed restore chunks strictly in arrival order before spawning PushRestore!
                MasterToAgentMsg::PushRestoreChunk {
                    request_id,
                    data_b64,
                    ..
                } => {
                    if access_scope.eq_ignore_ascii_case("monitor_only") {
                        continue;
                    }
                    let recv_dir = config.data_dir.join("backups");
                    let _ = fs::create_dir_all(&recv_dir);
                    let part_file = recv_dir.join(format!("pushed-part-{}.tmp", request_id));
                    let _ = tokio::task::spawn_blocking(move || {
                        if let Ok(bytes) = B64.decode(data_b64.as_bytes())
                            && let Ok(mut f) =
                                OpenOptions::new().create(true).append(true).open(part_file)
                        {
                            let _ = f.write_all(&bytes);
                        }
                    })
                    .await;
                }
                MasterToAgentMsg::ProxyHttpReq {
                    request_id,
                    method,
                    path_and_query,
                    headers,
                    body_b64,
                    actor,
                    client_ip,
                } => {
                    let router_c = inner_router.clone();
                    let scope_c = access_scope.to_string();
                    let tx_c = out_tx.clone();
                    tokio::spawn(async move {
                        let resp = execute_proxied_http(
                            router_c,
                            &scope_c,
                            request_id,
                            method,
                            path_and_query,
                            headers,
                            body_b64,
                            actor,
                            client_ip,
                        )
                        .await;
                        let _ = tx_c.send(resp).await;
                    });
                }
                MasterToAgentMsg::TerminalOpen {
                    session_id,
                    cwd,
                    cols,
                    rows,
                    actor,
                    client_ip,
                } => {
                    if access_scope.eq_ignore_ascii_case("monitor_only") {
                        let _ = out_tx
                            .send(AgentToMasterMsg::TerminalEvent {
                                session_id,
                                event_type: "error".to_string(),
                                data: "该节点本地已设为「仅监控」权限，已禁止主控打开远程终端"
                                    .to_string(),
                            })
                            .await;
                        continue;
                    }
                    let _ = db.write_audit(
                        &format!("master:{}", if actor.is_empty() { "admin" } else { &actor }),
                        if client_ip.is_empty() {
                            "127.0.0.1"
                        } else {
                            &client_ip
                        },
                        "terminal.remote_open",
                        cwd.as_deref().unwrap_or("default"),
                        "主控通过加密隧道打开远程 Web 终端",
                    );
                    let (ev_tx, mut ev_rx) = mpsc::channel::<PtyEvent>(128);
                    match terminal::spawn_pty_session(cwd, cols, rows, ev_tx) {
                        Ok(handle) => {
                            let handle = Arc::new(handle);
                            active_ptys
                                .lock()
                                .expect("ptys lock poisoned")
                                .insert(session_id.clone(), handle);
                            let sid = session_id.clone();
                            let tx_c = out_tx.clone();
                            let ptys_c = active_ptys.clone();
                            tokio::spawn(async move {
                                while let Some(ev) = ev_rx.recv().await {
                                    let (et, data, done) = match ev {
                                        PtyEvent::Output(d) => ("output".to_string(), d, false),
                                        PtyEvent::Exit(m) => ("exit".to_string(), m, true),
                                    };
                                    let send_err = tx_c
                                        .send(AgentToMasterMsg::TerminalEvent {
                                            session_id: sid.clone(),
                                            event_type: et,
                                            data,
                                        })
                                        .await
                                        .is_err();
                                    if send_err || done {
                                        break;
                                    }
                                }
                                ptys_c.lock().expect("ptys lock poisoned").remove(&sid);
                            });
                        }
                        Err(err) => {
                            let _ = out_tx
                                .send(AgentToMasterMsg::TerminalEvent {
                                    session_id,
                                    event_type: "error".to_string(),
                                    data: err,
                                })
                                .await;
                        }
                    }
                }
                MasterToAgentMsg::TerminalInput { session_id, data } => {
                    let handle = active_ptys
                        .lock()
                        .expect("ptys lock poisoned")
                        .get(&session_id)
                        .cloned();
                    if let Some(h) = handle
                        && let Err(e) = h.write_input(&data)
                    {
                        warn!("Remote PTY write failed ({}): {}", session_id, e);
                        active_ptys
                            .lock()
                            .expect("ptys lock poisoned")
                            .remove(&session_id);
                    }
                }
                MasterToAgentMsg::TerminalResize {
                    session_id,
                    cols,
                    rows,
                } => {
                    let handle = active_ptys
                        .lock()
                        .expect("ptys lock poisoned")
                        .get(&session_id)
                        .cloned();
                    if let Some(h) = handle {
                        h.resize(cols, rows);
                    }
                }
                MasterToAgentMsg::TerminalClose { session_id } => {
                    if let Some(h) = active_ptys
                        .lock()
                        .expect("ptys lock poisoned")
                        .remove(&session_id)
                    {
                        h.kill();
                    }
                }
                other => {
                    let cfg_c = config.clone();
                    let db_c = db.clone();
                    let tx_c = out_tx.clone();
                    let scope_c = access_scope.to_string();
                    tokio::spawn(async move {
                        if let Some(reply) =
                            handle_master_command(&cfg_c, &db_c, &tx_c, &scope_c, other).await
                        {
                            let _ = tx_c.send(reply).await;
                        }
                    });
                }
            }
        }
    }

    // Kill and drop every active remote PTY immediately when tunnel disconnects (no zombie shells)
    let drained: Vec<Arc<PtySessionHandle>> = {
        let mut map = active_ptys.lock().expect("ptys lock poisoned");
        map.drain().map(|(_, h)| h).collect()
    };
    for h in drained {
        h.kill();
    }

    hb_task.abort();
    write_task.abort();
}

async fn handle_master_command(
    config: &PanelConfig,
    db: &Arc<Database>,
    out_tx: &mpsc::Sender<AgentToMasterMsg>,
    access_scope: &str,
    cmd: MasterToAgentMsg,
) -> Option<AgentToMasterMsg> {
    match cmd {
        MasterToAgentMsg::Ping
        | MasterToAgentMsg::PushRestoreChunk { .. }
        | MasterToAgentMsg::ProxyHttpReq { .. }
        | MasterToAgentMsg::TerminalOpen { .. }
        | MasterToAgentMsg::TerminalInput { .. }
        | MasterToAgentMsg::TerminalResize { .. }
        | MasterToAgentMsg::TerminalClose { .. } => None,
        MasterToAgentMsg::ExecCommand {
            request_id,
            command,
        } => {
            if access_scope.eq_ignore_ascii_case("monitor_only") {
                return Some(AgentToMasterMsg::TaskResult {
                    request_id,
                    success: false,
                    output: "该节点已设为「仅监控与批量更新」权限，已拒绝主控远程执行自定义命令"
                        .to_string(),
                    archive_b64: None,
                    archive_sha256: None,
                    archive_name: None,
                    archive_summary: None,
                });
            }
            let res = tokio::task::spawn_blocking(move || exec_agent_command(&command)).await;
            let (success, output) = match res {
                Ok(Ok(o)) => (true, o),
                Ok(Err(e)) => (false, e),
                Err(e) => (false, e.to_string()),
            };
            Some(AgentToMasterMsg::TaskResult {
                request_id,
                success,
                output,
                archive_b64: None,
                archive_sha256: None,
                archive_name: None,
                archive_summary: None,
            })
        }
        MasterToAgentMsg::UpdateSoftware {
            request_id,
            package,
        } => {
            let res = tokio::task::spawn_blocking(move || agent_update_software(&package)).await;
            let (success, output) = match res {
                Ok(Ok(o)) => (true, o),
                Ok(Err(e)) => (false, e),
                Err(e) => (false, e.to_string()),
            };
            Some(AgentToMasterMsg::TaskResult {
                request_id,
                success,
                output,
                archive_b64: None,
                archive_sha256: None,
                archive_name: None,
                archive_summary: None,
            })
        }
        MasterToAgentMsg::PullBackup {
            request_id,
            name,
            include_websites,
            include_docker,
            include_ssl,
            include_panel_db,
            custom_dirs,
        } => {
            if access_scope.eq_ignore_ascii_case("monitor_only") {
                return Some(AgentToMasterMsg::TaskResult {
                    request_id,
                    success: false,
                    output: "该节点本地已设为「仅监控与批量更新」权限，已拒绝主控打包拉取节点文件与数据库备份".to_string(),
                    archive_b64: None,
                    archive_sha256: None,
                    archive_name: None,
                    archive_summary: None,
                });
            }
            let data_dir = config.data_dir.clone();
            let db_c = db.clone();
            let create_res =
                tokio::task::spawn_blocking(move || -> Result<BackupItem, AppError> {
                    let website_ids = if include_websites {
                        db_c.list_websites()
                            .unwrap_or_default()
                            .into_iter()
                            .map(|w| w.id)
                            .collect()
                    } else {
                        vec![]
                    };
                    let docker_project_ids = if include_docker {
                        db_c.list_docker_projects()
                            .unwrap_or_default()
                            .into_iter()
                            .map(|d| d.id)
                            .collect()
                    } else {
                        vec![]
                    };
                    let ssl_cert_ids = if include_ssl {
                        db_c.list_ssl_certs()
                            .unwrap_or_default()
                            .into_iter()
                            .map(|c| c.id)
                            .collect()
                    } else {
                        vec![]
                    };
                    let req = CreateBackupRequest {
                        name,
                        website_ids,
                        docker_project_ids,
                        ssl_cert_ids,
                        custom_dirs,
                        include_panel_db,
                        target_repo: Some("master".to_string()),
                    };
                    backup::create_backup_archive(&data_dir, &db_c, &req)
                })
                .await;

            let item = match create_res {
                Ok(Ok(it)) => it,
                Ok(Err(e)) => {
                    return Some(AgentToMasterMsg::TaskResult {
                        request_id,
                        success: false,
                        output: e.to_string(),
                        archive_b64: None,
                        archive_sha256: None,
                        archive_name: None,
                        archive_summary: None,
                    });
                }
                Err(e) => {
                    return Some(AgentToMasterMsg::TaskResult {
                        request_id,
                        success: false,
                        output: e.to_string(),
                        archive_b64: None,
                        archive_sha256: None,
                        archive_name: None,
                        archive_summary: None,
                    });
                }
            };

            // Stream archive file in 256KiB chunks over WS without loading whole archive into RAM!
            let mut stream_err = None;
            match File::open(&item.file_path) {
                Ok(mut f) => {
                    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
                    let mut seq = 0u32;
                    loop {
                        match f.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                let chunk_msg = AgentToMasterMsg::BackupChunk {
                                    request_id: request_id.clone(),
                                    seq,
                                    data_b64: B64.encode(&buf[..n]),
                                };
                                if out_tx.send(chunk_msg).await.is_err() {
                                    stream_err = Some("回传备份分块时连接中断".to_string());
                                    break;
                                }
                                seq += 1;
                            }
                            Err(e) => {
                                stream_err = Some(format!("读取备份分块失败: {}", e));
                                break;
                            }
                        }
                    }
                }
                Err(e) => {
                    stream_err = Some(format!("打开打包文件失败: {}", e));
                }
            }

            // Clean up temporary staging archive on low-disk NAT VPS after streaming to Master
            let _ = fs::remove_file(&item.file_path);
            let _ = db.delete_backup(&item.id);

            if let Some(err) = stream_err {
                Some(AgentToMasterMsg::TaskResult {
                    request_id,
                    success: false,
                    output: err,
                    archive_b64: None,
                    archive_sha256: None,
                    archive_name: None,
                    archive_summary: None,
                })
            } else {
                Some(AgentToMasterMsg::TaskResult {
                    request_id,
                    success: true,
                    output: format!("已流式传输 {} ({} bytes)", item.name, item.size_bytes),
                    archive_b64: None,
                    archive_sha256: Some(item.sha256),
                    archive_name: Some(item.name),
                    archive_summary: Some(item.summary),
                })
            }
        }
        MasterToAgentMsg::PushRestore {
            request_id,
            archive_name,
            archive_sha256,
            archive_b64,
            restore_dir,
        } => {
            if access_scope.eq_ignore_ascii_case("monitor_only") {
                return Some(AgentToMasterMsg::TaskResult {
                    request_id,
                    success: false,
                    output: "该节点已设为「仅监控与批量更新」权限，已拒绝主控覆盖恢复".to_string(),
                    archive_b64: None,
                    archive_sha256: None,
                    archive_name: None,
                    archive_summary: None,
                });
            }
            let data_dir = config.data_dir.clone();
            let db_c = db.clone();
            let req_id_for_part = request_id.clone();
            let res = tokio::task::spawn_blocking(move || -> Result<String, AppError> {
                let recv_dir = data_dir.join("backups");
                fs::create_dir_all(&recv_dir).map_err(|e| AppError::Internal(e.to_string()))?;
                let id = Uuid::new_v4().to_string();
                let archive_path = recv_dir.join(format!("pushed-{}.tar.gz", &id[..8]));
                let part_file = recv_dir.join(format!("pushed-part-{}.tmp", req_id_for_part));

                if !archive_b64.is_empty() {
                    let bytes = B64
                        .decode(archive_b64.as_bytes())
                        .map_err(|e| AppError::BadRequest(format!("解码推送备份失败: {}", e)))?;
                    fs::write(&archive_path, &bytes)
                        .map_err(|e| AppError::Internal(e.to_string()))?;
                    let _ = fs::remove_file(&part_file);
                } else if part_file.is_file() {
                    fs::rename(&part_file, &archive_path)
                        .map_err(|e| AppError::Internal(format!("落地流式备份失败: {}", e)))?;
                } else {
                    return Err(AppError::BadRequest("未接收到备份分块数据".to_string()));
                }

                let size_bytes = fs::metadata(&archive_path).map(|m| m.len()).unwrap_or(0);
                let bk = BackupItem {
                    id,
                    name: archive_name,
                    file_path: files::normalize_display_path(&archive_path),
                    size_bytes,
                    sha256: archive_sha256,
                    target_repo: "master-push".to_string(),
                    scopes: vec!["主控下发恢复".to_string()],
                    summary: "主控跨机恢复".to_string(),
                    created_at: Utc::now().timestamp(),
                };
                let restore_res =
                    backup::restore_backup_archive(&bk, &data_dir, &db_c, restore_dir.as_deref());
                let _ = fs::remove_file(&archive_path);
                restore_res
            })
            .await;

            let (success, output) = match res {
                Ok(Ok(o)) => (true, o),
                Ok(Err(e)) => (false, e.to_string()),
                Err(e) => (false, e.to_string()),
            };
            Some(AgentToMasterMsg::TaskResult {
                request_id,
                success,
                output,
                archive_b64: None,
                archive_sha256: None,
                archive_name: None,
                archive_summary: None,
            })
        }
        MasterToAgentMsg::SelfUpdate {
            request_id,
            download_url,
            sha256,
            target_version,
            ..
        } => {
            let updates_dir = config.updates_dir();
            let db_c = db.clone();
            let scope_owned = access_scope.to_string();
            let res = tokio::task::spawn_blocking(move || -> Result<String, AppError> {
                let proxy = updater::load_proxy_config(&db_c);
                let (eff_url, eff_sha, eff_ver) = updater::resolve_node_self_update_params(
                    &scope_owned,
                    std::env::consts::ARCH,
                    &download_url,
                    &sha256,
                    &target_version,
                    &proxy,
                )?;
                updater::perform_self_update_with_proxy(
                    &updates_dir,
                    &eff_url,
                    &eff_sha,
                    &eff_ver,
                    &proxy,
                )
            })
            .await;
            let (success, output) = match res {
                Ok(Ok(o)) => (true, o),
                Ok(Err(e)) => (false, e.to_string()),
                Err(e) => (false, e.to_string()),
            };
            if success {
                #[cfg(unix)]
                {
                    updater::schedule_service_restart(900);
                }
            }
            Some(AgentToMasterMsg::TaskResult {
                request_id,
                success,
                output,
                archive_b64: None,
                archive_sha256: None,
                archive_name: None,
                archive_summary: None,
            })
        }
    }
}

fn exec_agent_command(cmd_str: &str) -> Result<String, String> {
    #[cfg(windows)]
    let out = Command::new("pwsh")
        .args(["-NoLogo", "-NoProfile", "-Command", cmd_str])
        .output()
        .or_else(|_| {
            Command::new("powershell")
                .args(["-NoLogo", "-NoProfile", "-Command", cmd_str])
                .output()
        })
        .map_err(|e| format!("执行命令失败: {}", e))?;

    #[cfg(not(windows))]
    let out = Command::new("/bin/sh")
        .args(["-c", cmd_str])
        .output()
        .map_err(|e| format!("执行命令失败: {}", e))?;

    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .trim()
    .to_string();
    if out.status.success() {
        Ok(if combined.is_empty() {
            "执行成功".to_string()
        } else {
            combined
        })
    } else {
        Err(format!(
            "退出码 {}:\n{}",
            out.status.code().unwrap_or(-1),
            combined
        ))
    }
}

/// Safe cross-distro package upgrade (e.g. batch upgrading Nginx for CVE patching across Debian/Ubuntu/Alpine).
fn agent_update_software(package: &str) -> Result<String, String> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = package;
        return Err("批量软件更新仅支持 Debian / Ubuntu / Alpine Linux 节点".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        let os = crate::store::detect_os_family();
        let pkg = match package {
            "nginx" => "nginx",
            "redis" => {
                if os == "alpine" {
                    "redis"
                } else {
                    "redis-server"
                }
            }
            "postgresql" => "postgresql",
            "system-security" => "",
            _ => return Err(format!("不支持的批量更新目标: {}", package)),
        };

        let out = if os == "alpine" {
            let _ = Command::new("apk").arg("update").output();
            if pkg.is_empty() {
                Command::new("apk").arg("upgrade").output()
            } else {
                Command::new("apk").args(["upgrade", pkg]).output()
            }
        } else {
            let _ = Command::new("apt-get").arg("update").output();
            if pkg.is_empty() {
                Command::new("apt-get")
                    .args(["upgrade", "-y"])
                    .env("DEBIAN_FRONTEND", "noninteractive")
                    .output()
            } else {
                Command::new("apt-get")
                    .args(["install", "--only-upgrade", "-y", pkg])
                    .env("DEBIAN_FRONTEND", "noninteractive")
                    .output()
            }
        }
        .map_err(|e| format!("执行包管理器升级失败: {}", e))?;

        let mut combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .trim()
        .to_string();

        if out.status.success() {
            if package == "nginx" {
                let test = Command::new("nginx").arg("-t").output();
                if matches!(test, Ok(o) if o.status.success()) {
                    let _ = Command::new("nginx").args(["-s", "reload"]).output();
                    combined.push_str("\n[zmpanel] nginx -t 校验通过并已热重载");
                }
            }
            Ok(combined)
        } else {
            Err(format!("升级失败:\n{}", combined))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monitor_only_allowlist_blocks_logs_tail_secrets_and_traversal() {
        // Full configuration and audit endpoints must stay private.
        for path in [
            "/api/settings/proxy",
            "/api/cron/runs",
            "/api/cron/jobs",
            "/api/ssl/certs",
            "/api/docker/projects",
            "/api/system/audit",
        ] {
            assert!(check_tunnel_route_allowed("GET", path, "monitor_only").is_err());
        }
        assert!(check_tunnel_route_allowed("GET", "/api/system/snapshot", "monitor_only").is_ok());
        assert!(check_tunnel_route_allowed("GET", "/api/websites", "monitor_only").is_ok());
        assert!(
            check_tunnel_route_allowed("GET", "/api/firewall/overview", "monitor_only").is_ok()
        );

        // Blocked sensitive GETs that previously bypassed blacklist
        assert!(
            check_tunnel_route_allowed("GET", "/api/logs/tail?path=/etc/shadow", "monitor_only")
                .is_err()
        );
        assert!(
            check_tunnel_route_allowed("GET", "/api/files/list?path=/root", "monitor_only")
                .is_err()
        );
        assert!(
            check_tunnel_route_allowed(
                "GET",
                "/api/files/content?path=/etc/passwd",
                "monitor_only"
            )
            .is_err()
        );
        assert!(check_tunnel_route_allowed("GET", "/api/notify/config", "monitor_only").is_err());
        assert!(
            check_tunnel_route_allowed("GET", "/api/store/services/redis", "monitor_only").is_err()
        );
        assert!(
            check_tunnel_route_allowed("GET", "/api/ssl/certs/c1/export", "monitor_only").is_err()
        );
        assert!(
            check_tunnel_route_allowed("GET", "/api/backups/b1/download", "monitor_only").is_err()
        );
        assert!(
            check_tunnel_route_allowed("GET", "/api/websites/s1/logs", "monitor_only").is_err()
        );
        // Blocked path normalization bypass & write methods
        assert!(
            check_tunnel_route_allowed("GET", "/api/websites/../files/content", "full").is_err()
        );
        assert!(check_tunnel_route_allowed("POST", "/api/websites", "monitor_only").is_err());
    }

    #[tokio::test]
    async fn cluster_hub_generation_prevents_stale_disconnect_evicting_reconnected_node() {
        let hub = ClusterHub::new();
        let (tx1, _rx1) = mpsc::channel(4);
        let (tx2, _rx2) = mpsc::channel(4);

        let (conn1, mut shutdown1) = hub.register("node_1", tx1);
        assert!(hub.is_online("node_1"));

        // Reconnect before stale socket #1 finishes closing: conn #2 replaces conn #1 and signals shutdown1
        let (conn2, mut shutdown2) = hub.register("node_1", tx2);
        assert_ne!(conn1, conn2);
        assert!(
            shutdown1.try_recv().is_ok(),
            "older connection must receive immediate close signal"
        );

        // Stale conn #1 finally exits: must NOT unregister conn #2!
        assert!(!hub.unregister_if_match("node_1", conn1));
        assert!(hub.is_online("node_1"));

        // Explicit disconnect (node delete) MUST signal live conn #2 and mark offline
        hub.disconnect("node_1");
        assert!(
            shutdown2.try_recv().is_ok(),
            "deleted node must actively close its WebSocket"
        );
        assert!(!hub.is_online("node_1"));
    }
}
