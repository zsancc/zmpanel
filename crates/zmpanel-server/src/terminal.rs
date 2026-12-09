use axum::extract::ws::{Message, WebSocket};
use futures_util::{SinkExt, StreamExt};
use portable_pty::{Child, CommandBuilder, MasterPty, PtySize, native_pty_system};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Mutex;
use tokio::sync::mpsc;
use tracing::warn;

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ClientMsg {
    Input { data: String },
    Resize { cols: u16, rows: u16 },
    Ping,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ServerMsg {
    Output { data: String },
    Error { message: String },
    Exit { message: String },
    Pong,
}

#[derive(Debug, Clone)]
pub enum PtyEvent {
    Output(String),
    Exit(String),
}

/// Reusable PTY session handle shared by local WebSocket terminal and tunneled remote Master terminal.
pub struct PtySessionHandle {
    writer: Mutex<Box<dyn Write + Send>>,
    master: Mutex<Box<dyn MasterPty + Send>>,
    child: Mutex<Box<dyn Child + Send>>,
}

impl PtySessionHandle {
    pub fn write_input(&self, data: &str) -> Result<(), String> {
        let mut w = self.writer.lock().map_err(|_| "PTY 写入锁异常".to_string())?;
        w.write_all(data.as_bytes())
            .map_err(|e| format!("PTY 写入失败: {}", e))?;
        let _ = w.flush();
        Ok(())
    }

    pub fn resize(&self, cols: u16, rows: u16) {
        if let Ok(m) = self.master.lock() {
            let _ = m.resize(PtySize {
                rows: rows.clamp(5, 200),
                cols: cols.clamp(10, 400),
                pixel_width: 0,
                pixel_height: 0,
            });
        }
    }

    pub fn kill(&self) {
        if let Ok(mut c) = self.child.lock() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for PtySessionHandle {
    fn drop(&mut self) {
        self.kill();
    }
}

fn pick_default_shell() -> (String, Vec<String>) {
    #[cfg(windows)]
    {
        if let Some(full) = resolve_windows_bin("pwsh.exe") {
            return (full, vec!["-NoLogo".to_string()]);
        }
        if let Some(full) = resolve_windows_bin("powershell.exe") {
            return (full, vec!["-NoLogo".to_string()]);
        }
        if let Some(full) = resolve_windows_bin("cmd.exe") {
            return (full, vec![]);
        }
        ("cmd.exe".to_string(), vec![])
    }
    #[cfg(not(windows))]
    {
        for candidate in ["/bin/bash", "/usr/bin/bash", "/bin/ash", "/bin/sh"] {
            if Path::new(candidate).exists() {
                return (candidate.to_string(), vec![]);
            }
        }
        ("sh".to_string(), vec![])
    }
}

#[cfg(windows)]
fn resolve_windows_bin(bin: &str) -> Option<String> {
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let full = dir.join(bin);
            if full.is_file() {
                return Some(full.to_string_lossy().to_string());
            }
        }
    }
    None
}

/// Spawn a shell attached to a native PTY and stream stdout/stderr chunks to `event_tx`.
pub fn spawn_pty_session(
    initial_cwd: Option<String>,
    cols: u16,
    rows: u16,
    event_tx: mpsc::Sender<PtyEvent>,
) -> Result<PtySessionHandle, String> {
    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(PtySize {
            rows: rows.clamp(10, 200),
            cols: cols.clamp(20, 400),
            pixel_width: 0,
            pixel_height: 0,
        })
        .map_err(|e| format!("创建 PTY 失败: {}", e))?;

    let (shell, args) = pick_default_shell();
    let mut cmd = CommandBuilder::new(&shell);
    for a in args {
        cmd.arg(a);
    }
    cmd.env("TERM", "xterm-256color");
    cmd.env("COLORTERM", "truecolor");

    if let Some(cwd) = initial_cwd
        && !cwd.trim().is_empty()
        && Path::new(&cwd).is_dir()
    {
        cmd.cwd(cwd);
    }

    let mut child = pair
        .slave
        .spawn_command(cmd)
        .map_err(|e| format!("启动终端进程失败 ({}): {}", shell, e))?;
    drop(pair.slave);

    let mut reader = match pair.master.try_clone_reader() {
        Ok(r) => r,
        Err(e) => {
            let _ = child.kill();
            return Err(format!("绑定 PTY 读取流失败: {}", e));
        }
    };

    let writer = match pair.master.take_writer() {
        Ok(w) => w,
        Err(e) => {
            let _ = child.kill();
            return Err(format!("绑定 PTY 写入流失败: {}", e));
        }
    };

    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => {
                    let _ = event_tx.blocking_send(PtyEvent::Exit("终端会话已结束".to_string()));
                    break;
                }
                Ok(n) => {
                    let chunk = String::from_utf8_lossy(&buf[..n]).to_string();
                    if event_tx.blocking_send(PtyEvent::Output(chunk)).is_err() {
                        break;
                    }
                }
                Err(_) => {
                    let _ = event_tx.blocking_send(PtyEvent::Exit("终端连接已关闭".to_string()));
                    break;
                }
            }
        }
    });

    Ok(PtySessionHandle {
        writer: Mutex::new(writer),
        master: Mutex::new(pair.master),
        child: Mutex::new(child),
    })
}

pub async fn handle_terminal_socket(
    socket: WebSocket,
    initial_cwd: Option<String>,
    cols: u16,
    rows: u16,
) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (ev_tx, mut ev_rx) = mpsc::channel::<PtyEvent>(128);

    let pty = match spawn_pty_session(initial_cwd, cols, rows, ev_tx) {
        Ok(h) => h,
        Err(msg) => {
            let _ = send_json(&mut ws_tx, &ServerMsg::Error { message: msg }).await;
            return;
        }
    };

    let (out_tx, mut out_rx) = mpsc::channel::<ServerMsg>(128);
    let out_tx_ev = out_tx.clone();
    let forward_ev = tokio::spawn(async move {
        while let Some(ev) = ev_rx.recv().await {
            let msg = match ev {
                PtyEvent::Output(data) => ServerMsg::Output { data },
                PtyEvent::Exit(message) => ServerMsg::Exit { message },
            };
            if out_tx_ev.send(msg).await.is_err() {
                break;
            }
        }
    });

    let write_task = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if send_json(&mut ws_tx, &msg).await.is_err() {
                break;
            }
        }
    });

    while let Some(Ok(frame)) = ws_rx.next().await {
        match frame {
            Message::Text(txt) => {
                if let Ok(parsed) = serde_json::from_str::<ClientMsg>(&txt) {
                    match parsed {
                        ClientMsg::Input { data } => {
                            if let Err(e) = pty.write_input(&data) {
                                warn!("{}", e);
                                break;
                            }
                        }
                        ClientMsg::Resize { cols, rows } => {
                            pty.resize(cols, rows);
                        }
                        ClientMsg::Ping => {
                            let _ = out_tx.send(ServerMsg::Pong).await;
                        }
                    }
                }
            }
            Message::Close(_) => break,
            _ => {}
        }
    }

    pty.kill();
    forward_ev.abort();
    write_task.abort();
}

pub async fn send_json(
    ws_tx: &mut futures_util::stream::SplitSink<WebSocket, Message>,
    msg: &ServerMsg,
) -> Result<(), axum::Error> {
    let payload = serde_json::to_string(msg).unwrap_or_default();
    ws_tx.send(Message::Text(payload.into())).await
}
