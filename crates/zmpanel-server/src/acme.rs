//! Pure-Rust RFC 8555 ACME v2 client (ES256 JWS via `ring`, CSR via `rcgen`)
//! Supports HTTP-01 (managed webroot + standalone port 80 fallback) and DNS-01 (Cloudflare / DNSPod / Aliyun),
//! plus automatic background renewal 30 days prior to expiration.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use chrono::Utc;
use hmac::{Hmac, Mac};
use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as RingKeyPair};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::Duration;
use tracing::{info, warn};
use zmpanel_core::{AppError, SslCertificate};

use crate::ssl;
use crate::state::AppState;

const LETSENCRYPT_PROD_DIR: &str = "https://acme-v02.api.letsencrypt.org/directory";
const LETSENCRYPT_STAGING_DIR: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

#[derive(Debug, Deserialize)]
struct AcmeDirectory {
    #[serde(rename = "newNonce")]
    new_nonce: String,
    #[serde(rename = "newAccount")]
    new_account: String,
    #[serde(rename = "newOrder")]
    new_order: String,
}

struct AcmeAccountKey {
    pair: EcdsaKeyPair,
    x_b64: String,
    y_b64: String,
    thumbprint: String,
}

impl AcmeAccountKey {
    fn load_or_create(ssl_dir: &Path) -> Result<Self, AppError> {
        fs::create_dir_all(ssl_dir)
            .map_err(|e| AppError::Internal(format!("创建 SSL 目录失败: {}", e)))?;
        let key_file = ssl_dir.join("acme_account_p256.pk8");
        let rng = SystemRandom::new();
        let pkcs8_bytes = if key_file.is_file() {
            fs::read(&key_file)
                .map_err(|e| AppError::Internal(format!("读取 ACME 账户密钥失败: {}", e)))?
        } else {
            let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .map_err(|_| AppError::Internal("生成 ACME P-256 账户密钥失败".to_string()))?;
            let bytes = doc.as_ref().to_vec();
            fs::write(&key_file, &bytes)
                .map_err(|e| AppError::Forbidden(format!("保存 ACME 账户密钥失败: {}", e)))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600));
            }
            bytes
        };

        Self::from_pkcs8(&pkcs8_bytes)
    }

    fn from_pkcs8(pkcs8_bytes: &[u8]) -> Result<Self, AppError> {
        let rng = SystemRandom::new();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8_bytes, &rng)
            .map_err(|_| AppError::Internal("解析 ACME P-256 PKCS#8 密钥失败".to_string()))?;
        let pub_bytes = pair.public_key().as_ref();
        if pub_bytes.len() != 65 || pub_bytes[0] != 0x04 {
            return Err(AppError::Internal("意外的 ECDSA 公钥编码长度".to_string()));
        }
        let x_b64 = B64URL.encode(&pub_bytes[1..33]);
        let y_b64 = B64URL.encode(&pub_bytes[33..65]);
        // RFC 7638 canonical lexicographic JSON keys: crv, kty, x, y
        let canonical_jwk = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            x_b64, y_b64
        );
        let thumbprint = B64URL.encode(Sha256::digest(canonical_jwk.as_bytes()));
        Ok(Self {
            pair,
            x_b64,
            y_b64,
            thumbprint,
        })
    }

    fn jwk_value(&self) -> Value {
        json!({
            "kty": "EC",
            "crv": "P-256",
            "x": self.x_b64,
            "y": self.y_b64,
        })
    }

    fn key_authorization(&self, token: &str) -> String {
        format!("{}.{}", token, self.thumbprint)
    }

    fn dns01_txt_value(&self, token: &str) -> String {
        let ka = self.key_authorization(token);
        B64URL.encode(Sha256::digest(ka.as_bytes()))
    }

    fn sign_jws(
        &self,
        url: &str,
        nonce: &str,
        kid: Option<&str>,
        payload: Option<&Value>,
    ) -> Result<String, AppError> {
        let protected = match kid {
            Some(account_url) => json!({
                "alg": "ES256",
                "kid": account_url,
                "nonce": nonce,
                "url": url,
            }),
            None => json!({
                "alg": "ES256",
                "jwk": self.jwk_value(),
                "nonce": nonce,
                "url": url,
            }),
        };
        let protected_b64 = B64URL.encode(protected.to_string().as_bytes());
        let payload_b64 = match payload {
            Some(v) => B64URL.encode(v.to_string().as_bytes()),
            None => String::new(), // POST-as-GET
        };
        let signing_input = format!("{}.{}", protected_b64, payload_b64);
        let rng = SystemRandom::new();
        let sig = self
            .pair
            .sign(&rng, signing_input.as_bytes())
            .map_err(|_| AppError::Internal("ACME ES256 JWS 签名失败".to_string()))?;
        let sig_b64 = B64URL.encode(sig.as_ref());

        Ok(json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": sig_b64,
        })
        .to_string())
    }
}

struct HttpResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: String,
}

fn curl_request(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<HttpResponse, AppError> {
    let mut args: Vec<String> = vec![
        "-sS".to_string(),
        "-i".to_string(),
        "--connect-timeout".to_string(),
        "15".to_string(),
        "--max-time".to_string(),
        "45".to_string(),
        "-X".to_string(),
        method.to_string(),
    ];
    for (k, v) in headers {
        args.push("-H".to_string());
        args.push(format!("{}: {}", k, v));
    }
    if body.is_some() {
        args.push("--data-binary".to_string());
        args.push("@-".to_string());
    }
    args.push(url.to_string());

    let mut child = Command::new("curl")
        .args(&args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .map_err(|e| AppError::Internal(format!("调用 curl 失败（ACME 签发需要系统安装 curl）: {}", e)))?;

    if let Some(b) = body
        && let Some(mut stdin) = child.stdin.take()
    {
        let _ = stdin.write_all(b.as_bytes());
    }

    let out = child
        .wait_with_output()
        .map_err(|e| AppError::Internal(format!("等待网络请求失败: {}", e)))?;
    if !out.status.success() {
        return Err(AppError::BadRequest(format!(
            "请求 {} 失败: {}",
            url,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }

    parse_raw_http_response(&String::from_utf8_lossy(&out.stdout))
}

fn parse_raw_http_response(raw: &str) -> Result<HttpResponse, AppError> {
    // Handle HTTP/1.1 100 Continue or redirects if any; locate last HTTP status block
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

        if status == 100 && after.starts_with("HTTP/") {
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

struct AcmeSession {
    acct_key: AcmeAccountKey,
    dir: AcmeDirectory,
    nonce: String,
    account_url: String,
}

impl AcmeSession {
    fn init(ssl_dir: &Path, directory_url: &str) -> Result<Self, AppError> {
        let acct_key = AcmeAccountKey::load_or_create(ssl_dir)?;
        let dir_resp = curl_request("GET", directory_url, &[], None)?;
        if dir_resp.status >= 400 {
            return Err(AppError::BadRequest(format!(
                "无法读取 ACME 目录 ({}): HTTP {}",
                directory_url, dir_resp.status
            )));
        }
        let dir: AcmeDirectory = serde_json::from_str(&dir_resp.body)
            .map_err(|e| AppError::Internal(format!("解析 ACME Directory 失败: {}", e)))?;

        let nonce_resp = curl_request("HEAD", &dir.new_nonce, &[], None)?;
        let nonce = nonce_resp
            .headers
            .get("replay-nonce")
            .cloned()
            .ok_or_else(|| AppError::Internal("ACME 服务器未返回 Replay-Nonce".to_string()))?;

        let mut sess = Self {
            acct_key,
            dir,
            nonce,
            account_url: String::new(),
        };

        // Register or lookup existing account
        let new_acct_url = sess.dir.new_account.clone();
        let resp = sess.signed_post(
            &new_acct_url,
            true,
            Some(&json!({ "termsOfServiceAgreed": true })),
        )?;
        let loc = resp
            .headers
            .get("location")
            .cloned()
            .ok_or_else(|| AppError::BadRequest(format!("注册 ACME 账户失败: {}", resp.body)))?;
        sess.account_url = loc;
        Ok(sess)
    }

    fn refresh_nonce(&mut self) -> Result<(), AppError> {
        let resp = curl_request("HEAD", &self.dir.new_nonce, &[], None)?;
        if let Some(n) = resp.headers.get("replay-nonce") {
            self.nonce = n.clone();
        }
        Ok(())
    }

    fn signed_post(
        &mut self,
        url: &str,
        use_jwk: bool,
        payload: Option<&Value>,
    ) -> Result<HttpResponse, AppError> {
        for attempt in 0..2 {
            let kid = if use_jwk {
                None
            } else {
                Some(self.account_url.as_str())
            };
            let jws = self.acct_key.sign_jws(url, &self.nonce, kid, payload)?;
            let resp = curl_request(
                "POST",
                url,
                &[("Content-Type", "application/jose+json")],
                Some(&jws),
            )?;
            if let Some(next_nonce) = resp.headers.get("replay-nonce") {
                self.nonce = next_nonce.clone();
            }
            if resp.status == 400
                && resp.body.contains("badNonce")
                && attempt == 0
            {
                let _ = self.refresh_nonce();
                continue;
            }
            if resp.status >= 400 {
                return Err(AppError::BadRequest(format!(
                    "ACME 接口返回错误 (HTTP {}): {}",
                    resp.status,
                    resp.body.trim()
                )));
            }
            return Ok(resp);
        }
        Err(AppError::Internal("ACME 请求重试次数耗尽".to_string()))
    }
}

struct AcmeLogger {
    global_log: std::path::PathBuf,
    cert_log: std::path::PathBuf,
    label: String,
}

impl AcmeLogger {
    fn new(data_dir: &Path, cert_id: &str, label: &str) -> Self {
        let logs_dir = data_dir.join("logs");
        let acme_dir = logs_dir.join("acme");
        let _ = fs::create_dir_all(&acme_dir);
        Self {
            global_log: logs_dir.join("acme.log"),
            cert_log: acme_dir.join(format!("{}.log", cert_id)),
            label: label.to_string(),
        }
    }

    fn log(&self, msg: &str) {
        let ts = Utc::now().format("%Y-%m-%d %H:%M:%S");
        let line = format!("[{}] [{}] {}\n", ts, self.label, msg);
        for p in [&self.global_log, &self.cert_log] {
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(p) {
                let _ = f.write_all(line.as_bytes());
            }
        }
    }
}

pub fn read_acme_logs(
    data_dir: &Path,
    cert_id: Option<&str>,
    max_lines: usize,
) -> String {
    let logs_dir = data_dir.join("logs");
    let path = match cert_id.filter(|s| !s.trim().is_empty()) {
        Some(id) => logs_dir.join("acme").join(format!("{}.log", id)),
        None => logs_dir.join("acme.log"),
    };
    if !path.is_file() {
        return "暂无 ACME 证书签发/续期日志记录".to_string();
    }
    let lines = crate::files::read_file_tail_lines(&path, 512 * 1024, max_lines.clamp(20, 2000));
    if lines.is_empty() {
        "暂无 ACME 证书签发/续期日志记录".to_string()
    } else {
        lines.join("\n")
    }
}

/// Issue or renew an ACME certificate in-place, updating PEM files on disk and metadata.
pub fn issue_or_renew_acme_cert(
    data_dir: &Path,
    cert: &mut SslCertificate,
    dns_credentials_json: Option<&str>,
) -> Result<String, AppError> {
    let label = if cert.name.trim().is_empty() {
        cert.domains.first().cloned().unwrap_or_else(|| cert.id.clone())
    } else {
        cert.name.clone()
    };
    let logger = AcmeLogger::new(data_dir, &cert.id, &label);
    logger.log(&format!(
        "========== 开始签发/续期: 域名=[{}] 验证=[{}] CA=[{}] ==========",
        cert.domains.join(", "),
        cert.challenge_type,
        cert.provider
    ));

    let res = issue_or_renew_inner(data_dir, cert, dns_credentials_json, &logger);
    match &res {
        Ok(msg) => logger.log(&format!("[成功] {}", msg)),
        Err(err) => logger.log(&format!("[失败] {}", err)),
    }
    res
}

fn issue_or_renew_inner(
    data_dir: &Path,
    cert: &mut SslCertificate,
    dns_credentials_json: Option<&str>,
    logger: &AcmeLogger,
) -> Result<String, AppError> {
    if cert.domains.is_empty() {
        return Err(AppError::BadRequest("证书未配置任何域名".to_string()));
    }
    let has_wildcard = cert.domains.iter().any(|d| d.starts_with("*."));
    if has_wildcard && cert.challenge_type != "dns01" {
        return Err(AppError::BadRequest(
            "通配符域名（*.example.com）按 CA 规定必须使用 DNS-01 验证方式".to_string(),
        ));
    }

    // If user chose ZeroSSL without EAB, attempt local acme.sh fallback first if present; otherwise explain or use LE
    let dir_url = match cert.provider.as_str() {
        "letsencrypt_staging" => LETSENCRYPT_STAGING_DIR,
        "zerossl" => {
            logger.log("[1/6] 检查本机 acme.sh (ZeroSSL) 环境...");
            if let Some(msg) = try_local_acme_sh_fallback(data_dir, cert)? {
                return Ok(msg);
            }
            return Err(AppError::BadRequest(
                "ZeroSSL 强制要求 EAB 外部账号密钥绑定；建议选择 Let's Encrypt（内置纯 Rust 免注册直签），或在服务器安装 acme.sh".to_string(),
            ));
        }
        _ => LETSENCRYPT_PROD_DIR,
    };

    let ssl_dir = data_dir.join("ssl");
    logger.log(&format!("[1/6] 连接 ACME Directory ({}) 并初始化账户...", dir_url));
    let mut sess = AcmeSession::init(&ssl_dir, dir_url)?;
    logger.log(&format!("[2/6] ACME 账户就绪 ({})，正在创建证书订单...", sess.account_url));

    // 1. Create ACME Order
    let identifiers: Vec<Value> = cert
        .domains
        .iter()
        .map(|d| json!({ "type": "dns", "value": d }))
        .collect();
    let new_order_url = sess.dir.new_order.clone();
    let order_resp = sess.signed_post(
        &new_order_url,
        false,
        Some(&json!({ "identifiers": identifiers })),
    )?;
    let order_url = order_resp.headers.get("location").cloned().unwrap_or_default();
    let order_json: Value = serde_json::from_str(&order_resp.body)
        .map_err(|e| AppError::Internal(format!("解析 ACME Order 失败: {}", e)))?;

    let authz_urls: Vec<String> = order_json["authorizations"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let finalize_url = order_json["finalize"]
        .as_str()
        .ok_or_else(|| AppError::Internal("ACME Order 缺少 finalize 地址".to_string()))?
        .to_string();

    let acme_challenge_dir = data_dir
        .join("acme-webroot")
        .join(".well-known")
        .join("acme-challenge");
    fs::create_dir_all(&acme_challenge_dir)
        .map_err(|e| AppError::Internal(format!("创建 HTTP-01 验证目录失败: {}", e)))?;

    let mut cleanup_files: Vec<std::path::PathBuf> = Vec::new();
    let mut cleanup_dns: Vec<DnsCleanupHandle> = Vec::new();
    let standalone_tokens: Arc<std::sync::Mutex<HashMap<String, String>>> =
        Arc::new(std::sync::Mutex::new(HashMap::new()));
    let stop_http = Arc::new(AtomicBool::new(false));
    let mut standalone_handle = None;

    if cert.challenge_type == "http01" {
        // If port 80 is free (Nginx not running), spin up a temporary built-in HTTP-01 responder on :80
        if let Ok(listener) = TcpListener::bind("0.0.0.0:80") {
            let _ = listener.set_nonblocking(true);
            let map_clone = standalone_tokens.clone();
            let stop_clone = stop_http.clone();
            standalone_handle = Some(thread::spawn(move || {
                run_temp_http01_responder(listener, map_clone, stop_clone);
            }));
        }
    }

    let flow_result = (|| -> Result<String, AppError> {
        // 2. Fulfill all authorizations
        for authz_url in &authz_urls {
            let authz_resp = sess.signed_post(authz_url, false, None)?;
            let authz: Value = serde_json::from_str(&authz_resp.body)
                .map_err(|e| AppError::Internal(e.to_string()))?;
            if authz["status"].as_str() == Some("valid") {
                logger.log("[3/6] 域名授权已处于 valid 状态，跳过重复验证");
                continue;
            }
            let domain = authz["identifier"]["value"]
                .as_str()
                .unwrap_or("")
                .to_string();
            let want_type = if cert.challenge_type == "dns01" {
                "dns-01"
            } else {
                "http-01"
            };
            logger.log(&format!("[3/6] 准备验证域名 {} (方式: {})...", domain, want_type));
            let chall = authz["challenges"]
                .as_array()
                .and_then(|arr| arr.iter().find(|c| c["type"].as_str() == Some(want_type)))
                .ok_or_else(|| {
                    AppError::BadRequest(format!(
                        "CA 未对域名 {} 提供 {} 验证选项",
                        domain, want_type
                    ))
                })?;

            let token = chall["token"]
                .as_str()
                .ok_or_else(|| AppError::Internal("Challenge 缺少 token".to_string()))?;
            let chall_url = chall["url"]
                .as_str()
                .ok_or_else(|| AppError::Internal("Challenge 缺少 url".to_string()))?;

            if cert.challenge_type == "dns01" {
                let txt_val = sess.acct_key.dns01_txt_value(token);
                let provider_name = cert.dns_provider.as_deref().unwrap_or("cloudflare");
                let creds = extract_dns_token(dns_credentials_json)?;
                let fqdn = normalize_acme_fqdn(&domain);
                logger.log(&format!(
                    "[4/6] 调用 DNS 服务商 [{}] 添加 TXT 记录 {} ...",
                    provider_name, fqdn
                ));
                let handle = create_dns_txt_record(provider_name, &creds, &domain, &txt_val)?;
                cleanup_dns.push(handle);
                logger.log("[4/6] DNS TXT 记录写入成功，等待 8 秒让权威 DNS 节点同步...");
                thread::sleep(Duration::from_secs(8));
            } else {
                let key_auth = sess.acct_key.key_authorization(token);
                let token_file = acme_challenge_dir.join(token);
                fs::write(&token_file, &key_auth)
                    .map_err(|e| AppError::Internal(format!("写入验证文件失败: {}", e)))?;
                logger.log(&format!(
                    "[4/6] 已写入 HTTP-01 验证文件 /.well-known/acme-challenge/{}",
                    token
                ));
                cleanup_files.push(token_file);
                if let Ok(mut guard) = standalone_tokens.lock() {
                    guard.insert(token.to_string(), key_auth);
                }
            }

            // Trigger CA validation
            logger.log(&format!("[5/6] 已通知 CA 开始核验域名 {}，轮询验证结果...", domain));
            sess.signed_post(chall_url, false, Some(&json!({})))?;

            // Poll authorization status
            let mut verified = false;
            for round in 1..=20 {
                thread::sleep(Duration::from_secs(2));
                let poll = sess.signed_post(authz_url, false, None)?;
                let pjson: Value = serde_json::from_str(&poll.body).unwrap_or_default();
                match pjson["status"].as_str() {
                    Some("valid") => {
                        logger.log(&format!("[5/6] 域名 {} 验证通过 (第 {} 次查询)", domain, round));
                        verified = true;
                        break;
                    }
                    Some("invalid") => {
                        return Err(AppError::BadRequest(format!(
                            "域名 {} 验证未通过: {}",
                            domain, pjson
                        )));
                    }
                    st => {
                        logger.log(&format!(
                            "[5/6] 等待 CA 验证 {} 中 (第 {}/20 次, 状态: {})...",
                            domain,
                            round,
                            st.unwrap_or("pending")
                        ));
                    }
                }
            }
            if !verified {
                return Err(AppError::BadRequest(format!(
                    "等待域名 {} 验证结果超时",
                    domain
                )));
            }
        }

        // 3. Generate domain private key & CSR via `rcgen` and finalize order
        logger.log("[6/6] 生成域名私钥与 CSR，向 CA 请求签发正式证书链...");
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, cert.domains[0].clone());
        for d in &cert.domains {
            let ia5: rcgen::Ia5String = d
                .clone()
                .try_into()
                .map_err(|_| AppError::BadRequest(format!("非法域名格式: {}", d)))?;
            params.subject_alt_names.push(SanType::DnsName(ia5));
        }
        let domain_key = KeyPair::generate()
            .map_err(|e| AppError::Internal(format!("生成域名私钥失败: {}", e)))?;
        let csr = params
            .serialize_request(&domain_key)
            .map_err(|e| AppError::Internal(format!("生成 CSR 失败: {}", e)))?;
        let csr_b64 = B64URL.encode(csr.der());

        let fin_resp = sess.signed_post(&finalize_url, false, Some(&json!({ "csr": csr_b64 })))?;
        let mut order_state: Value = serde_json::from_str(&fin_resp.body).unwrap_or_default();

        if order_state["certificate"].as_str().is_none() && !order_url.is_empty() {
            for _ in 0..15 {
                thread::sleep(Duration::from_secs(2));
                let poll = sess.signed_post(&order_url, false, None)?;
                order_state = serde_json::from_str(&poll.body).unwrap_or_default();
                if order_state["certificate"].as_str().is_some() {
                    break;
                }
                if order_state["status"].as_str() == Some("invalid") {
                    return Err(AppError::BadRequest(format!(
                        "订单签发失败: {}",
                        order_state
                    )));
                }
            }
        }

        let cert_url = order_state["certificate"]
            .as_str()
            .ok_or_else(|| AppError::BadRequest("ACME 订单未返回证书下载链接".to_string()))?;

        // 4. Download fullchain PEM
        let cert_dl = sess.signed_post(cert_url, false, None)?;
        let fullchain_pem = cert_dl.body.trim().to_string();
        let privkey_pem = domain_key.serialize_pem();
        let meta = ssl::parse_pem_certificate(&fullchain_pem)?;

        let cert_folder = ssl_dir.join(&cert.id);
        fs::create_dir_all(&cert_folder)
            .map_err(|e| AppError::Internal(format!("创建证书存储目录失败: {}", e)))?;
        let cert_path = cert_folder.join("fullchain.pem");
        let key_path = cert_folder.join("privkey.pem");
        fs::write(&cert_path, &fullchain_pem)
            .map_err(|e| AppError::Forbidden(format!("写入证书文件失败: {}", e)))?;
        fs::write(&key_path, &privkey_pem)
            .map_err(|e| AppError::Forbidden(format!("写入私钥文件失败: {}", e)))?;
        ssl::restrict_key_permissions_pub(&key_path);

        let now = Utc::now().timestamp();
        cert.issuer = meta.issuer;
        cert.not_before = meta.not_before;
        cert.not_after = meta.not_after;
        cert.cert_path = crate::files::normalize_display_path(&cert_path);
        cert.key_path = crate::files::normalize_display_path(&key_path);
        cert.updated_at = now;

        let mut status_msg = format!(
            "ACME 签发成功（有效期至 {}）",
            chrono::DateTime::from_timestamp(meta.not_after, 0)
                .map(|dt| dt.format("%Y-%m-%d").to_string())
                .unwrap_or_default()
        );
        if !cert.renew_hook.trim().is_empty() {
            let hook_res = run_renew_hook(&cert.renew_hook);
            status_msg.push_str(&format!(" · {}", hook_res));
        }
        cert.last_renew_status = status_msg.clone();
        Ok(status_msg)
    })();

    // Always clean up temporary HTTP-01 files, standalone listener, and DNS TXT records
    stop_http.store(true, Ordering::Relaxed);
    if let Some(h) = standalone_handle {
        let _ = h.join();
    }
    for f in cleanup_files {
        let _ = fs::remove_file(f);
    }
    for d in cleanup_dns {
        remove_dns_txt_record(d);
    }

    flow_result
}

fn run_temp_http01_responder(
    listener: TcpListener,
    tokens: Arc<std::sync::Mutex<HashMap<String, String>>>,
    stop: Arc<AtomicBool>,
) {
    while !stop.load(Ordering::Relaxed) {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
            let mut buf = [0u8; 2048];
            if let Ok(n) = stream.read(&mut buf) {
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                if let Some(tok) = path.strip_prefix("/.well-known/acme-challenge/")
                    && let Ok(guard) = tokens.lock()
                    && let Some(body) = guard.get(tok)
                {
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    continue;
                }
                let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found");
            }
        } else {
            thread::sleep(Duration::from_millis(50));
        }
    }
}

fn run_renew_hook(hook: &str) -> String {
    let trimmed = hook.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    #[cfg(not(windows))]
    let out = Command::new("/bin/sh").args(["-c", trimmed]).output();
    #[cfg(windows)]
    let out = Command::new("cmd").args(["/C", trimmed]).output();

    match out {
        Ok(o) if o.status.success() => "已执行续期 Hook".to_string(),
        Ok(o) => format!(
            "续期 Hook 退出码 {}",
            o.status.code().unwrap_or(-1)
        ),
        Err(_) => "续期 Hook 执行跳过".to_string(),
    }
}

fn try_local_acme_sh_fallback(
    data_dir: &Path,
    cert: &mut SslCertificate,
) -> Result<Option<String>, AppError> {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
    let acme_sh = Path::new(&home).join(".acme.sh").join("acme.sh");
    if !acme_sh.is_file() {
        return Ok(None);
    }
    let webroot = data_dir.join("acme-webroot");
    let _ = fs::create_dir_all(&webroot);
    let mut args = vec!["--issue".to_string(), "--server".to_string(), "zerossl".to_string()];
    for d in &cert.domains {
        args.push("-d".to_string());
        args.push(d.clone());
    }
    args.push("-w".to_string());
    args.push(webroot.to_string_lossy().to_string());

    let out = Command::new(&acme_sh)
        .args(&args)
        .output()
        .map_err(|e| AppError::Internal(e.to_string()))?;
    if !out.status.success() {
        return Err(AppError::BadRequest(format!(
            "调用 acme.sh 失败: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }

    let cert_folder = data_dir.join("ssl").join(&cert.id);
    let _ = fs::create_dir_all(&cert_folder);
    let cert_path = cert_folder.join("fullchain.pem");
    let key_path = cert_folder.join("privkey.pem");
    let _ = Command::new(&acme_sh)
        .args([
            "--install-cert",
            "-d",
            &cert.domains[0],
            "--key-file",
            &key_path.to_string_lossy(),
            "--fullchain-file",
            &cert_path.to_string_lossy(),
        ])
        .output();

    if let Ok(pem_str) = fs::read_to_string(&cert_path)
        && let Ok(meta) = ssl::parse_pem_certificate(&pem_str)
    {
        cert.issuer = meta.issuer;
        cert.not_before = meta.not_before;
        cert.not_after = meta.not_after;
        cert.cert_path = crate::files::normalize_display_path(&cert_path);
        cert.key_path = crate::files::normalize_display_path(&key_path);
        cert.updated_at = Utc::now().timestamp();
        cert.last_renew_status = "通过 acme.sh (ZeroSSL) 签发成功".to_string();
        return Ok(Some(cert.last_renew_status.clone()));
    }
    Ok(None)
}

// ---------- DNS-01 Providers (Cloudflare / DNSPod / Aliyun) ----------

enum DnsCleanupHandle {
    Cloudflare {
        token: String,
        zone_id: String,
        record_id: String,
    },
    Dnspod {
        login_token: String,
        root_domain: String,
        record_id: String,
    },
    TencentCloud {
        secret_id: String,
        secret_key: String,
        root_domain: String,
        record_id: u64,
    },
    Aliyun {
        ak_id: String,
        ak_secret: String,
        record_id: String,
    },
}

fn extract_dns_token(dns_credentials_json: Option<&str>) -> Result<String, AppError> {
    let raw = dns_credentials_json
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AppError::BadRequest("DNS-01 验证需要填写 DNS API Token / 密钥".to_string()))?;
    if let Ok(v) = serde_json::from_str::<Value>(raw)
        && let Some(t) = v["token"].as_str()
        && !t.trim().is_empty()
    {
        return Ok(t.trim().to_string());
    }
    Ok(raw.to_string())
}

fn normalize_acme_fqdn(domain: &str) -> String {
    let base = domain.trim().trim_start_matches("*.").trim_end_matches('.');
    format!("_acme-challenge.{}", base)
}

fn split_root_domain(fqdn: &str) -> (String, String) {
    let parts: Vec<&str> = fqdn.split('.').collect();
    if parts.len() >= 2 {
        let root = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
        let sub = parts[..parts.len() - 2].join(".");
        (sub, root)
    } else {
        ("@".to_string(), fqdn.to_string())
    }
}

fn create_dns_txt_record(
    provider: &str,
    creds: &str,
    domain: &str,
    txt_val: &str,
) -> Result<DnsCleanupHandle, AppError> {
    let fqdn = normalize_acme_fqdn(domain);
    match provider {
        "cloudflare" => {
            let auth_hdr = format!("Bearer {}", creds.trim());
            let zones_resp = curl_request(
                "GET",
                "https://api.cloudflare.com/client/v4/zones?status=active&per_page=50",
                &[("Authorization", &auth_hdr)],
                None,
            )?;
            let zjson: Value = serde_json::from_str(&zones_resp.body)
                .map_err(|_| AppError::BadRequest("解析 Cloudflare Zones 响应失败".to_string()))?;
            let zone_id = zjson["result"]
                .as_array()
                .and_then(|arr| {
                    arr.iter()
                        .filter_map(|z| {
                            let zname = z["name"].as_str()?;
                            let zid = z["id"].as_str()?;
                            if fqdn == zname || fqdn.ends_with(&format!(".{}", zname)) {
                                Some((zname.len(), zid.to_string()))
                            } else {
                                None
                            }
                        })
                        .max_by_key(|(len, _)| *len)
                        .map(|(_, id)| id)
                })
                .ok_or_else(|| {
                    AppError::BadRequest(format!(
                        "Cloudflare 账户下未找到匹配 {} 的活动域名区域（请确认 Token 具备 Zone:Read 与 DNS:Edit 权限）",
                        domain
                    ))
                })?;

            let create_url = format!(
                "https://api.cloudflare.com/client/v4/zones/{}/dns_records",
                zone_id
            );
            let payload = json!({
                "type": "TXT",
                "name": fqdn,
                "content": txt_val,
                "ttl": 120,
            })
            .to_string();
            let rec_resp = curl_request(
                "POST",
                &create_url,
                &[
                    ("Authorization", &auth_hdr),
                    ("Content-Type", "application/json"),
                ],
                Some(&payload),
            )?;
            let rjson: Value = serde_json::from_str(&rec_resp.body).unwrap_or_default();
            if rjson["success"].as_bool() != Some(true) {
                return Err(AppError::BadRequest(format!(
                    "添加 Cloudflare TXT 记录失败: {}",
                    rec_resp.body
                )));
            }
            let record_id = rjson["result"]["id"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            Ok(DnsCleanupHandle::Cloudflare {
                token: creds.trim().to_string(),
                zone_id,
                record_id,
            })
        }
        "dnspod" | "tencent" => {
            let (id_part, key_part) = creds
                .trim()
                .split_once(',')
                .or_else(|| creds.trim().split_once(':'))
                .ok_or_else(|| {
                    AppError::BadRequest(
                        "腾讯云 / DNSPod 密钥请按 ID,Token 或 SecretId,SecretKey 格式填写".to_string(),
                    )
                })?;
            let id_trim = id_part.trim();
            let key_trim = key_part.trim();
            let (sub, root) = split_root_domain(&fqdn);

            // Auto-detect: numeric ID -> classic DNSPod Token (`dnsapi.cn`); alphanumeric (`AKID...`) -> Tencent Cloud API v3 (`TC3-HMAC-SHA256`)
            if !id_trim.is_empty() && id_trim.bytes().all(|b| b.is_ascii_digit()) {
                let login_tok = format!("{},{}", id_trim, key_trim);
                let form = format!(
                    "login_token={}&format=json&domain={}&sub_domain={}&record_type=TXT&record_line=%E9%BB%98%E8%AE%A4&value={}",
                    url_encode(&login_tok),
                    url_encode(&root),
                    url_encode(&sub),
                    url_encode(txt_val),
                );
                let resp = curl_request(
                    "POST",
                    "https://dnsapi.cn/Record.Create",
                    &[("Content-Type", "application/x-www-form-urlencoded")],
                    Some(&form),
                )?;
                let rjson: Value = serde_json::from_str(&resp.body).unwrap_or_default();
                if rjson["status"]["code"].as_str() != Some("1") {
                    return Err(AppError::BadRequest(format!(
                        "添加 DNSPod TXT 记录失败: {}",
                        resp.body
                    )));
                }
                let record_id = rjson["record"]["id"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                Ok(DnsCleanupHandle::Dnspod {
                    login_token: login_tok,
                    root_domain: root,
                    record_id,
                })
            } else {
                let payload = json!({
                    "Domain": root,
                    "SubDomain": sub,
                    "RecordType": "TXT",
                    "RecordLine": "默认",
                    "Value": txt_val,
                })
                .to_string();
                let resp = tencent_tc3_request(id_trim, key_trim, "CreateRecord", &payload)?;
                let rjson: Value = serde_json::from_str(&resp.body).unwrap_or_default();
                if !rjson["Response"]["Error"].is_null() {
                    return Err(AppError::BadRequest(format!(
                        "腾讯云 DNSPod APIv3 添加 TXT 记录失败: {}",
                        rjson["Response"]["Error"]
                    )));
                }
                let record_id = rjson["Response"]["RecordId"]
                    .as_u64()
                    .ok_or_else(|| {
                        AppError::BadRequest(format!(
                            "腾讯云 DNSPod APIv3 响应异常: {}",
                            resp.body
                        ))
                    })?;
                Ok(DnsCleanupHandle::TencentCloud {
                    secret_id: id_trim.to_string(),
                    secret_key: key_trim.to_string(),
                    root_domain: root,
                    record_id,
                })
            }
        }
        "aliyun" => {
            let (ak_id, ak_secret) = creds.split_once(',').or_else(|| creds.split_once(':')).ok_or_else(|| {
                AppError::BadRequest("阿里云 DNS 密钥请按 AccessKeyId,AccessKeySecret 格式填写".to_string())
            })?;
            let (sub, root) = split_root_domain(&fqdn);
            let resp = aliyun_rpc_request(
                ak_id.trim(),
                ak_secret.trim(),
                &[
                    ("Action", "AddDomainRecord"),
                    ("DomainName", &root),
                    ("RR", &sub),
                    ("Type", "TXT"),
                    ("Value", txt_val),
                ],
            )?;
            let rjson: Value = serde_json::from_str(&resp.body).unwrap_or_default();
            let Some(record_id) = rjson["RecordId"].as_str() else {
                return Err(AppError::BadRequest(format!(
                    "添加阿里云 DNS TXT 记录失败: {}",
                    resp.body
                )));
            };
            Ok(DnsCleanupHandle::Aliyun {
                ak_id: ak_id.trim().to_string(),
                ak_secret: ak_secret.trim().to_string(),
                record_id: record_id.to_string(),
            })
        }
        other => Err(AppError::BadRequest(format!(
            "暂不支持的 DNS 服务商: {}",
            other
        ))),
    }
}

fn remove_dns_txt_record(handle: DnsCleanupHandle) {
    match handle {
        DnsCleanupHandle::Cloudflare {
            token,
            zone_id,
            record_id,
        } => {
            if !record_id.is_empty() {
                let url = format!(
                    "https://api.cloudflare.com/client/v4/zones/{}/dns_records/{}",
                    zone_id, record_id
                );
                let auth = format!("Bearer {}", token);
                let _ = curl_request("DELETE", &url, &[("Authorization", &auth)], None);
            }
        }
        DnsCleanupHandle::Dnspod {
            login_token,
            root_domain,
            record_id,
        } => {
            if !record_id.is_empty() {
                let form = format!(
                    "login_token={}&format=json&domain={}&record_id={}",
                    url_encode(&login_token),
                    url_encode(&root_domain),
                    url_encode(&record_id)
                );
                let _ = curl_request(
                    "POST",
                    "https://dnsapi.cn/Record.Remove",
                    &[("Content-Type", "application/x-www-form-urlencoded")],
                    Some(&form),
                );
            }
        }
        DnsCleanupHandle::TencentCloud {
            secret_id,
            secret_key,
            root_domain,
            record_id,
        } => {
            if record_id > 0 {
                let payload = json!({
                    "Domain": root_domain,
                    "RecordId": record_id,
                })
                .to_string();
                let _ = tencent_tc3_request(&secret_id, &secret_key, "DeleteRecord", &payload);
            }
        }
        DnsCleanupHandle::Aliyun {
            ak_id,
            ak_secret,
            record_id,
        } => {
            if !record_id.is_empty() {
                let _ = aliyun_rpc_request(
                    &ak_id,
                    &ak_secret,
                    &[("Action", "DeleteDomainRecord"), ("RecordId", &record_id)],
                );
            }
        }
    }
}

/// Tencent Cloud API v3 (`TC3-HMAC-SHA256`) helper for `dnspod.tencentcloudapi.com`.
fn tencent_tc3_request(
    secret_id: &str,
    secret_key: &str,
    action: &str,
    payload: &str,
) -> Result<HttpResponse, AppError> {
    type HmacSha256 = Hmac<Sha256>;
    fn hmac_sha256(key: &[u8], msg: &[u8]) -> Result<Vec<u8>, AppError> {
        let mut mac = HmacSha256::new_from_slice(key)
            .map_err(|_| AppError::Internal("HMAC 初始化失败".to_string()))?;
        mac.update(msg);
        Ok(mac.finalize().into_bytes().to_vec())
    }

    let host = "dnspod.tencentcloudapi.com";
    let service = "dnspod";
    let now = Utc::now();
    let timestamp = now.timestamp().to_string();
    let date = now.format("%Y-%m-%d").to_string();
    let content_type = "application/json; charset=utf-8";

    let hashed_payload = hex::encode(Sha256::digest(payload.as_bytes()));
    let canonical_headers = format!(
        "content-type:{}\nhost:{}\nx-tc-action:{}\n",
        content_type,
        host,
        action.to_lowercase()
    );
    let signed_headers = "content-type;host;x-tc-action";
    let canonical_request = format!(
        "POST\n/\n\n{}\n{}\n{}",
        canonical_headers, signed_headers, hashed_payload
    );

    let credential_scope = format!("{}/{}/tc3_request", date, service);
    let hashed_canonical_req = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!(
        "TC3-HMAC-SHA256\n{}\n{}\n{}",
        timestamp, credential_scope, hashed_canonical_req
    );

    let secret_date = hmac_sha256(format!("TC3{}", secret_key).as_bytes(), date.as_bytes())?;
    let secret_service = hmac_sha256(&secret_date, service.as_bytes())?;
    let secret_signing = hmac_sha256(&secret_service, b"tc3_request")?;
    let signature = hex::encode(hmac_sha256(&secret_signing, string_to_sign.as_bytes())?);

    let authorization = format!(
        "TC3-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        secret_id, credential_scope, signed_headers, signature
    );

    curl_request(
        "POST",
        "https://dnspod.tencentcloudapi.com/",
        &[
            ("Authorization", &authorization),
            ("Content-Type", content_type),
            ("Host", host),
            ("X-TC-Action", action),
            ("X-TC-Timestamp", &timestamp),
            ("X-TC-Version", "2021-03-23"),
        ],
        Some(payload),
    )
}

/// Aliyun OpenAPI V3 (`ACS3-HMAC-SHA256`) request helper — zero SHA-1 dependency!
fn aliyun_rpc_request(
    ak_id: &str,
    ak_secret: &str,
    action_params: &[(&str, &str)],
) -> Result<HttpResponse, AppError> {
    type HmacSha256 = Hmac<Sha256>;

    let host = "alidns.aliyuncs.com";
    let mut action = "";
    let mut query_pairs: Vec<(String, String)> = Vec::new();
    for &(k, v) in action_params {
        if k == "Action" {
            action = v;
        } else {
            query_pairs.push((url_encode(k), url_encode(v)));
        }
    }
    query_pairs.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let canonical_query = query_pairs
        .iter()
        .map(|(k, v)| format!("{}={}", k, v))
        .collect::<Vec<_>>()
        .join("&");

    let date_iso = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    let nonce = uuid::Uuid::new_v4().to_string();
    let empty_payload_hash = hex::encode(Sha256::digest(b""));

    let canonical_headers = format!(
        "host:{}\nx-acs-action:{}\nx-acs-content-sha256:{}\nx-acs-date:{}\nx-acs-signature-nonce:{}\nx-acs-version:2015-01-09\n",
        host, action, empty_payload_hash, date_iso, nonce
    );
    let signed_headers =
        "host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version";
    let canonical_req = format!(
        "POST\n/\n{}\n{}\n{}\n{}",
        canonical_query, canonical_headers, signed_headers, empty_payload_hash
    );
    let hashed_req = hex::encode(Sha256::digest(canonical_req.as_bytes()));
    let string_to_sign = format!("ACS3-HMAC-SHA256\n{}", hashed_req);

    let mut mac = HmacSha256::new_from_slice(ak_secret.as_bytes())
        .map_err(|_| AppError::Internal("HMAC 初始化失败".to_string()))?;
    mac.update(string_to_sign.as_bytes());
    let signature = hex::encode(mac.finalize().into_bytes());

    let auth_header = format!(
        "ACS3-HMAC-SHA256 Credential={},SignedHeaders={},Signature={}",
        ak_id, signed_headers, signature
    );
    let url = if canonical_query.is_empty() {
        format!("https://{}/", host)
    } else {
        format!("https://{}/?{}", host, canonical_query)
    };

    curl_request(
        "POST",
        &url,
        &[
            ("x-acs-action", action),
            ("x-acs-version", "2015-01-09"),
            ("x-acs-date", &date_iso),
            ("x-acs-signature-nonce", &nonce),
            ("x-acs-content-sha256", &empty_payload_hash),
            ("Authorization", &auth_header),
        ],
        Some(""),
    )
}

fn url_encode(input: &str) -> String {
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

/// Background ACME auto-renewal loop: checks every 6 hours and renews certificates expiring within 30 days.
pub fn spawn_acme_renewer(state: AppState) {
    tokio::spawn(async move {
        // Wait 90s after boot before initial check
        tokio::time::sleep(Duration::from_secs(90)).await;
        loop {
            let st = state.clone();
            let _ = tokio::task::spawn_blocking(move || run_auto_renew_cycle(&st)).await;
            tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
        }
    });
}

pub fn run_auto_renew_cycle(state: &AppState) {
    let Ok(certs) = state.db.list_ssl_certs() else {
        return;
    };
    let now = Utc::now().timestamp();
    let data_dir = state.config_snapshot().data_dir;
    let mut any_renewed = false;

    for mut cert in certs {
        if !cert.auto_renew {
            continue;
        }
        if cert.provider == "manual" || cert.provider == "self_signed" {
            continue;
        }
        // Renew if unissued (not_after <= not_before) OR remaining validity < 30 days
        let remain_secs = cert.not_after - now;
        if cert.not_after > cert.not_before && remain_secs > 30 * 86400 {
            continue;
        }
        let creds = state.db.get_ssl_cert_credentials(&cert.id).ok().flatten();
        match issue_or_renew_acme_cert(&data_dir, &mut cert, creds.as_deref()) {
            Ok(msg) => {
                any_renewed = true;
                let _ = state.db.upsert_ssl_cert(&cert, None);
                let _ = state.db.write_audit(
                    "acme_renewer",
                    "127.0.0.1",
                    "ssl.auto_renew",
                    &cert.name,
                    &msg,
                );
                info!("ACME auto-renewed certificate {}: {}", cert.name, msg);
            }
            Err(err) => {
                cert.last_renew_status = format!("自动续期失败: {}", err);
                cert.updated_at = Utc::now().timestamp();
                let _ = state.db.upsert_ssl_cert(&cert, None);
                warn!("ACME auto-renew failed for {}: {}", cert.name, err);
            }
        }
    }

    if any_renewed {
        let _ = crate::websites::reconcile_all_nginx_configs(state);
        let _ = state
            .tls
            .reload_from_db(&state.db, &state.config_snapshot().data_dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acme_p256_jwk_thumbprint_and_jws_signature_are_valid() {
        let dir = tempfile::tempdir().expect("tempdir");
        let k1 = AcmeAccountKey::load_or_create(dir.path()).expect("create key");
        let k2 = AcmeAccountKey::load_or_create(dir.path()).expect("reload key");
        // Persistent account key must reload deterministically
        assert_eq!(k1.thumbprint, k2.thumbprint);
        assert_eq!(k1.thumbprint.len(), 43); // 256-bit base64url without padding

        let ka = k1.key_authorization("testToken123");
        assert_eq!(ka, format!("testToken123.{}", k1.thumbprint));
        let dns_txt = k1.dns01_txt_value("testToken123");
        assert_eq!(dns_txt.len(), 43);

        let jws_str = k1
            .sign_jws(
                "https://acme-v02.api.letsencrypt.org/acme/new-acct",
                "nonce_abc",
                None,
                Some(&json!({"termsOfServiceAgreed": true})),
            )
            .expect("sign jws");
        let parsed: Value = serde_json::from_str(&jws_str).unwrap();
        let sig_bytes = B64URL
            .decode(parsed["signature"].as_str().unwrap())
            .expect("decode sig");
        // ES256 JWS signature must be fixed 64-byte (R || S), never ASN.1 DER
        assert_eq!(sig_bytes.len(), 64);
    }

    #[test]
    fn fqdn_and_http_response_parser_work() {
        assert_eq!(
            normalize_acme_fqdn("*.sub.example.com"),
            "_acme-challenge.sub.example.com"
        );
        assert_eq!(
            split_root_domain("_acme-challenge.sub.example.com"),
            ("_acme-challenge.sub".to_string(), "example.com".to_string())
        );

        let raw = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nReplay-Nonce: n123\r\nLocation: https://ca/acct/1\r\n\r\n{\"status\":\"valid\"}";
        let resp = parse_raw_http_response(raw).expect("parse http");
        assert_eq!(resp.status, 201);
        assert_eq!(resp.headers.get("replay-nonce").unwrap(), "n123");
        assert_eq!(resp.headers.get("location").unwrap(), "https://ca/acct/1");
        assert_eq!(resp.body, "{\"status\":\"valid\"}");

        let log_dir = tempfile::tempdir().expect("tempdir");
        let logger = AcmeLogger::new(log_dir.path(), "cert_1", "zsproxy.zsan.top");
        logger.log("[1/6] 初始化测试日志");
        let per_cert = read_acme_logs(log_dir.path(), Some("cert_1"), 50);
        let global = read_acme_logs(log_dir.path(), None, 50);
        assert!(per_cert.contains("[zsproxy.zsan.top] [1/6] 初始化测试日志"));
        assert!(global.contains("[zsproxy.zsan.top] [1/6] 初始化测试日志"));
    }
}
