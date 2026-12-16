//! 基于系统 `curl` 的极简 HTTP 客户端（参数数组调用，不经过 Shell）。
//! 供 ACME、DNS 服务商 API 与告警推送共用。URL、请求头、请求体和代理都写进 curl 配置并经
//! stdin（`-K -`）传入，令牌和签名不会出现在 `ps` 可见的进程参数里。

use std::collections::HashMap;
use std::io::Write;
use std::process::{Command, Stdio};

use zmpanel_core::AppError;

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: HashMap<String, String>,
    pub body: String,
}

#[derive(Debug, Clone, Default)]
pub struct RequestOptions<'a> {
    /// 可选出站代理（`curl -x`），如 `http://127.0.0.1:7890` 或 `socks5h://127.0.0.1:1080`
    pub proxy: Option<&'a str>,
    pub connect_timeout_secs: Option<u32>,
    pub max_time_secs: Option<u32>,
}

/// 发送请求并返回状态码、响应头与正文。只有网络层失败（DNS、连接、超时）才返回 `Err`，
/// HTTP 4xx/5xx 由调用方按业务语义处理。
pub fn request(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
    opts: &RequestOptions<'_>,
) -> Result<HttpResponse, AppError> {
    let args: Vec<String> = vec![
        "-q".into(),
        "--globoff".into(),
        "--proto".into(),
        "=http,https".into(),
        "-sS".into(),
        "-i".into(),
        "--connect-timeout".into(),
        opts.connect_timeout_secs.unwrap_or(15).to_string(),
        "--max-time".into(),
        opts.max_time_secs.unwrap_or(45).to_string(),
        "-X".into(),
        method.into(),
        "-K".into(),
        "-".into(),
    ];
    let config = build_curl_config(url, headers, body, opts.proxy);

    let mut child = Command::new("curl")
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| AppError::Internal(format!("调用 curl 失败（需要系统安装 curl）: {}", e)))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(config.as_bytes())
            .map_err(|e| AppError::Internal(format!("写入请求参数失败: {}", e)))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| AppError::Internal(format!("等待网络请求失败: {}", e)))?;
    if !out.status.success() {
        return Err(AppError::BadRequest(format!(
            "请求 {} 失败: {}",
            redact_url(url),
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    parse_raw_http_response(&String::from_utf8_lossy(&out.stdout))
}

/// 生成 curl 配置文本。`data-raw` 不会把以 `@` 开头的内容当成文件名。
fn build_curl_config(
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
    proxy: Option<&str>,
) -> String {
    let mut cfg = format!("url = \"{}\"\n", escape_curl_config(url));
    if let Some(p) = proxy.map(str::trim).filter(|p| !p.is_empty()) {
        cfg.push_str(&format!("proxy = \"{}\"\n", escape_curl_config(p)));
    }
    for (k, v) in headers {
        cfg.push_str(&format!(
            "header = \"{}\"\n",
            escape_curl_config(&format!("{}: {}", k, v))
        ));
    }
    if let Some(b) = body {
        cfg.push_str(&format!("data-raw = \"{}\"\n", escape_curl_config(b)));
    }
    cfg
}

fn escape_curl_config(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    out
}

/// 隐藏 URL 中可能包含的令牌（如 Telegram `bot<token>`），避免写进日志或错误信息。
pub fn redact_url(url: &str) -> String {
    match url.find("/bot") {
        Some(i) => {
            let rest = &url[i + 4..];
            let tail = rest.find('/').map(|j| &rest[j..]).unwrap_or("");
            format!("{}/bot***{}", &url[..i], tail)
        }
        None => url.to_string(),
    }
}

/// 解析 `curl -i` 输出：跳过 `100 Continue` 与代理 `CONNECT` 的中间响应块，返回最后一个响应。
pub fn parse_raw_http_response(raw: &str) -> Result<HttpResponse, AppError> {
    let mut rest = raw;
    loop {
        let (sep_idx, sep_len) = if let Some(idx) = rest.find("\r\n\r\n") {
            (idx, 4)
        } else if let Some(idx) = rest.find("\n\n") {
            (idx, 2)
        } else {
            return Err(AppError::Internal("无法解析 HTTP 响应头".to_string()));
        };
        let head = &rest[..sep_idx];
        let after = &rest[sep_idx + sep_len..];
        let first_line = head.lines().next().unwrap_or("");
        let status = first_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let interim = status == 100
            || (status == 200
                && first_line
                    .to_ascii_lowercase()
                    .contains("connection established"));
        if interim && after.starts_with("HTTP/") {
            rest = after;
            continue;
        }
        let mut map = HashMap::new();
        for line in head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                map.insert(k.trim().to_lowercase(), v.trim().to_string());
            }
        }
        return Ok(HttpResponse {
            status,
            headers: map,
            body: after.to_string(),
        });
    }
}

/// RFC 3986 百分号编码（仅保留非保留字符）。
pub fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_final_response_after_interim_blocks() {
        let raw = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 Connection established\r\n\r\nHTTP/2 201\r\nReplay-Nonce: abc\r\nLocation: https://x/acct/1\r\n\r\n{\"ok\":true}";
        let r = parse_raw_http_response(raw).unwrap();
        assert_eq!(r.status, 201);
        assert_eq!(r.headers.get("replay-nonce").unwrap(), "abc");
        assert_eq!(r.body, "{\"ok\":true}");
    }

    #[test]
    fn redacts_telegram_token() {
        assert_eq!(
            redact_url("https://api.telegram.org/bot123:ABC/sendMessage"),
            "https://api.telegram.org/bot***/sendMessage"
        );
        assert_eq!(redact_url("https://example.com/a"), "https://example.com/a");
    }

    #[test]
    fn curl_config_escapes_quotes_and_newlines() {
        let cfg = build_curl_config(
            "https://a/b",
            &[("Authorization", "Bearer x\"y")],
            Some("{\"k\":\"v\\n\"}\nline2"),
            Some("http://127.0.0.1:7890"),
        );
        assert!(cfg.contains("url = \"https://a/b\"\n"));
        assert!(cfg.contains("proxy = \"http://127.0.0.1:7890\"\n"));
        assert!(cfg.contains("header = \"Authorization: Bearer x\\\"y\"\n"));
        assert!(cfg.contains("data-raw = \"{\\\"k\\\":\\\"v\\\\n\\\"}\\nline2\"\n"));
    }

    #[test]
    fn url_encode_keeps_unreserved() {
        assert_eq!(url_encode("a b/默"), "a%20b%2F%E9%BB%98");
    }
}
