//! Webhook / Telegram 告警推送。请求经 `httpc` 发送：令牌不出现在进程参数里，
//! Telegram 走「系统设置 → 出站代理」（国内机器直连 api.telegram.org 通常不通）。

use zmpanel_core::{AppError, NotifyConfig};

use crate::httpc::{self, RequestOptions};
use crate::state::AppState;

/// 告警事件类型，对应通知设置里的各个开关。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotifyEvent {
    Ban,
    NodeOffline,
    Ssl,
    Traffic,
    Cron,
    Disk,
    Website,
    /// 漏洞告警的开关在「漏洞监测」配置里，这里只看总开关
    Vuln,
}

pub fn load_notify_config(state: &AppState) -> NotifyConfig {
    state
        .db
        .get_setting("notify_config")
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn event_enabled(cfg: &NotifyConfig, event: NotifyEvent) -> bool {
    cfg.enabled
        && match event {
            NotifyEvent::Ban => cfg.notify_on_ban,
            NotifyEvent::NodeOffline => cfg.notify_on_node_offline,
            NotifyEvent::Ssl => cfg.notify_on_ssl,
            NotifyEvent::Traffic => cfg.notify_on_traffic,
            NotifyEvent::Cron => cfg.notify_on_cron,
            NotifyEvent::Disk => cfg.notify_on_disk,
            NotifyEvent::Website => cfg.notify_on_website,
            NotifyEvent::Vuln => true,
        }
}

/// 按通知设置推送一条事件告警。返回 `Ok(None)` 表示该类告警未开启（未发送）。
pub fn notify_event(
    state: &AppState,
    event: NotifyEvent,
    title: &str,
    body: &str,
) -> Result<Option<String>, AppError> {
    let cfg = load_notify_config(state);
    if !event_enabled(&cfg, event) {
        return Ok(None);
    }
    let proxy = crate::updater::load_proxy_config(&state.db).http_proxy;
    send_notification(&cfg, Some(&proxy), title, body).map(Some)
}

pub fn send_notification(
    cfg: &NotifyConfig,
    proxy: Option<&str>,
    title: &str,
    body: &str,
) -> Result<String, AppError> {
    if !cfg.enabled {
        return Err(AppError::BadRequest("告警通知开关未启用".to_string()));
    }
    let mut sent_channels = Vec::new();
    let mut errors = Vec::new();

    if !cfg.webhook_url.trim().is_empty() {
        let url = cfg.webhook_url.trim();
        if !url.starts_with("http://") && !url.starts_with("https://") {
            return Err(AppError::BadRequest(
                "Webhook URL 必须以 http:// 或 https:// 开头".to_string(),
            ));
        }
        let payload = serde_json::json!({
            "source": "zmpanel",
            "title": title,
            "message": body,
        })
        .to_string();
        // Webhook 常是内网地址，不走出站代理
        match post_json(url, &payload, None) {
            Ok(()) => sent_channels.push("Webhook"),
            Err(e) => errors.push(format!("Webhook: {}", e)),
        }
    }

    if !cfg.telegram_bot_token.trim().is_empty() && !cfg.telegram_chat_id.trim().is_empty() {
        let api_url = format!(
            "https://api.telegram.org/bot{}/sendMessage",
            cfg.telegram_bot_token.trim()
        );
        let payload = serde_json::json!({
            "chat_id": cfg.telegram_chat_id.trim(),
            "text": format!("[zmpanel] {}\n{}", title, body),
        })
        .to_string();
        match post_json(&api_url, &payload, proxy) {
            Ok(()) => sent_channels.push("Telegram"),
            Err(e) => errors.push(format!("Telegram: {}", e)),
        }
    }

    if sent_channels.is_empty() && errors.is_empty() {
        return Err(AppError::BadRequest(
            "请至少配置 Webhook URL 或 Telegram Bot Token + Chat ID".to_string(),
        ));
    }
    if sent_channels.is_empty() {
        return Err(AppError::BadRequest(format!(
            "推送失败：{}",
            errors.join("；")
        )));
    }
    let mut msg = format!("已推送至: {}", sent_channels.join(", "));
    if !errors.is_empty() {
        msg.push_str(&format!("（部分失败：{}）", errors.join("；")));
    }
    Ok(msg)
}

fn post_json(url: &str, payload: &str, proxy: Option<&str>) -> Result<(), AppError> {
    let resp = httpc::request(
        "POST",
        url,
        &[("Content-Type", "application/json")],
        Some(payload),
        &RequestOptions {
            proxy,
            connect_timeout_secs: Some(8),
            max_time_secs: Some(15),
        },
    )?;
    if resp.status >= 400 {
        return Err(AppError::BadRequest(format!(
            "HTTP {}: {}",
            resp.status,
            resp.body.chars().take(200).collect::<String>()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_switches_follow_config() {
        let mut cfg = NotifyConfig {
            enabled: true,
            ..Default::default()
        };
        assert!(event_enabled(&cfg, NotifyEvent::Ssl));
        cfg.notify_on_ban = false;
        assert!(!event_enabled(&cfg, NotifyEvent::Ban));
        assert!(event_enabled(&cfg, NotifyEvent::Vuln));
        cfg.enabled = false;
        assert!(!event_enabled(&cfg, NotifyEvent::Vuln));
    }
}
/// 同一提醒在 `interval_secs` 内最多推送一次。
pub fn notify_throttled(
    state: &AppState,
    event: NotifyEvent,
    key: &str,
    interval_secs: i64,
    title: &str,
    body: &str,
) {
    let now = chrono::Utc::now().timestamp();
    let last: i64 = state
        .db
        .get_setting(key)
        .ok()
        .flatten()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if now - last < interval_secs {
        return;
    }
    match notify_event(state, event, title, body) {
        Ok(Some(_)) => {
            let _ = state.db.set_setting(key, &now.to_string());
        }
        Ok(None) => {}
        Err(e) => tracing::warn!("告警推送失败: {}", e),
    }
}
