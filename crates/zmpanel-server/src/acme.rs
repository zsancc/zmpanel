//! 纯 Rust RFC 8555 ACME v2 客户端（ES256 JWS 由 `ring` 签名，CSR 由 `rcgen` 生成）。
//!
//! - CA：Let's Encrypt（正式 / 测试）、ZeroSSL（EAB 按邮箱自动获取）、Google Trust Services（EAB）、
//!   任意自定义 ACME 目录（可选 EAB）。账户先用 `onlyReturnExisting` 查找，找不到才注册，
//!   一次性 EAB（Google）不会被重复消耗。
//! - HTTP-01：80 端口空闲时启动临时应答服务；被 Nginx 占用时写入验证目录，未建站的域名临时
//!   生成一个只放行验证路径的 server 块。触发验证前先在本机自检，避免白白消耗 CA 的失败次数。
//! - DNS-01：DNS API 账号自动添加/清理 TXT，全部记录写好并在权威 DNS 上生效后再统一触发验证；
//!   也支持手动添加 TXT（准备 → 检测 → 完成 三步）。
//! - 签发在后台任务里执行（`AcmeJobs` 防止同一证书并发签发），成功后可自动绑定到网站。

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use chrono::Utc;
use hmac::{Hmac, Mac};
use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as RingKeyPair};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tracing::{info, warn};
use zmpanel_core::{
    AcmeSettings, AppError, DnsAccount, EabCredential, ManualDnsCheck, ManualDnsRecord,
    SslCertificate,
};

use crate::dns_probe::{self, TxtProbe};
use crate::dns_providers::{self, DnsClient, TxtRecordHandle};
use crate::httpc::{self, HttpResponse, RequestOptions};
use crate::notify::{self, NotifyEvent};
use crate::ssl;
use crate::state::AppState;

pub const LETSENCRYPT_PROD_DIR: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETSENCRYPT_STAGING_DIR: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
pub const ZEROSSL_DIR: &str = "https://acme.zerossl.com/v2/DV90";
pub const GOOGLE_DIR: &str = "https://dv.acme-v02.api.pki.goog/directory";

const SETTING_ACME: &str = "acme_settings";
const MANUAL_PENDING_PREFIX: &str = "acme_manual_pending_";
const AUTHZ_TIMEOUT: Duration = Duration::from_secs(300);
const ORDER_TIMEOUT: Duration = Duration::from_secs(300);
const DNS_PROPAGATION_TIMEOUT: Duration = Duration::from_secs(240);

// ---------- ACME 账户设置（邮箱 / EAB / 代理） ----------

pub fn load_acme_settings(db: &crate::db::Database) -> AcmeSettings {
    db.get_setting(SETTING_ACME)
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_acme_settings(db: &crate::db::Database, s: &AcmeSettings) -> Result<(), AppError> {
    let raw = serde_json::to_string(s).map_err(|e| AppError::Internal(e.to_string()))?;
    db.set_setting(SETTING_ACME, &raw)
        .map_err(|e| AppError::Internal(format!("保存 ACME 设置失败: {}", e)))
}

fn outbound_proxy(state: &AppState) -> Option<String> {
    if !load_acme_settings(&state.db).use_proxy {
        return None;
    }
    Some(crate::updater::load_proxy_config(&state.db).http_proxy).filter(|p| !p.trim().is_empty())
}

/// EAB 在设置里的键：内置 CA 用其标识，自定义 CA 用目录地址。
pub fn eab_key_for(provider: &str, acme_directory: &str) -> String {
    if provider == "custom" {
        acme_directory.trim().to_string()
    } else {
        provider.to_string()
    }
}

// ---------- 账户密钥 ----------

struct AcmeAccountKey {
    pair: EcdsaKeyPair,
    x_b64: String,
    y_b64: String,
    thumbprint: String,
}

impl AcmeAccountKey {
    fn load_or_create(ssl_dir: &Path) -> Result<Self, AppError> {
        static INIT: Mutex<()> = Mutex::new(());
        let _lock = INIT.lock().expect("account key lock poisoned");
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
            let mut tmp = tempfile::NamedTempFile::new_in(ssl_dir)
                .map_err(|e| AppError::Internal(e.to_string()))?;
            tmp.write_all(&bytes)
                .map_err(|e| AppError::Internal(e.to_string()))?;
            tmp.persist_noclobber(&key_file)
                .map_err(|e| AppError::Forbidden(format!("保存 ACME 账户密钥失败: {e}")))?;
            ssl::restrict_key_permissions_pub(&key_file);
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
        // RFC 7638：按字典序排列的 crv, kty, x, y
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
        json!({ "kty": "EC", "crv": "P-256", "x": self.x_b64, "y": self.y_b64 })
    }

    fn key_authorization(&self, token: &str) -> String {
        format!("{}.{}", token, self.thumbprint)
    }

    fn dns01_txt_value(&self, token: &str) -> String {
        B64URL.encode(Sha256::digest(self.key_authorization(token).as_bytes()))
    }

    fn sign_jws(
        &self,
        url: &str,
        nonce: &str,
        kid: Option<&str>,
        payload: Option<&Value>,
    ) -> Result<String, AppError> {
        let protected = match kid {
            Some(account_url) => {
                json!({ "alg": "ES256", "kid": account_url, "nonce": nonce, "url": url })
            }
            None => json!({ "alg": "ES256", "jwk": self.jwk_value(), "nonce": nonce, "url": url }),
        };
        let protected_b64 = B64URL.encode(protected.to_string().as_bytes());
        let payload_b64 = match payload {
            Some(v) => B64URL.encode(v.to_string().as_bytes()),
            None => String::new(), // POST-as-GET
        };
        let signing_input = format!("{}.{}", protected_b64, payload_b64);
        let sig = self
            .pair
            .sign(&SystemRandom::new(), signing_input.as_bytes())
            .map_err(|_| AppError::Internal("ACME ES256 JWS 签名失败".to_string()))?;
        Ok(json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": B64URL.encode(sig.as_ref()),
        })
        .to_string())
    }
}

/// RFC 8555 §7.3.4 外部账户绑定：用 CA 下发的 HMAC 密钥对账户公钥做 HS256 签名。
fn eab_jws(eab: &EabCredential, jwk: &Value, url: &str) -> Result<Value, AppError> {
    let protected = json!({ "alg": "HS256", "kid": eab.kid.trim(), "url": url });
    let protected_b64 = B64URL.encode(protected.to_string().as_bytes());
    let payload_b64 = B64URL.encode(jwk.to_string().as_bytes());
    let normalized: String = eab
        .hmac_key
        .trim()
        .trim_end_matches('=')
        .chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            other => other,
        })
        .collect();
    let key = B64URL
        .decode(normalized.as_bytes())
        .map_err(|_| AppError::BadRequest("EAB HMAC Key 不是有效的 Base64 编码".to_string()))?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&key)
        .map_err(|_| AppError::Internal("HMAC 初始化失败".to_string()))?;
    mac.update(format!("{}.{}", protected_b64, payload_b64).as_bytes());
    Ok(json!({
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": B64URL.encode(mac.finalize().into_bytes()),
    }))
}

// ---------- CA 选择 ----------

struct CaEndpoint {
    directory: String,
    eab: Option<EabCredential>,
    email: String,
    label: &'static str,
}

fn fetch_zerossl_eab(email: &str, proxy: Option<&str>) -> Result<EabCredential, AppError> {
    let resp = httpc::request(
        "POST",
        "https://api.zerossl.com/acme/eab-credentials-email",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        Some(&format!("email={}", httpc::url_encode(email))),
        &RequestOptions {
            proxy,
            connect_timeout_secs: Some(15),
            max_time_secs: Some(30),
        },
    )?;
    let v: Value = serde_json::from_str(&resp.body).unwrap_or_default();
    match (
        v["success"].as_bool(),
        v["eab_kid"].as_str(),
        v["eab_hmac_key"].as_str(),
    ) {
        (Some(true), Some(kid), Some(key)) => Ok(EabCredential {
            kid: kid.to_string(),
            hmac_key: key.to_string(),
        }),
        _ => Err(AppError::BadRequest(format!(
            "自动获取 ZeroSSL EAB 失败 (HTTP {}): {}。可在 ZeroSSL 控制台 Developer 页面生成 EAB 后手动填写",
            resp.status,
            resp.body.chars().take(300).collect::<String>()
        ))),
    }
}

fn resolve_ca(
    state: &AppState,
    cert: &SslCertificate,
    proxy: Option<&str>,
    logger: &AcmeLogger,
) -> Result<CaEndpoint, AppError> {
    let mut settings = load_acme_settings(&state.db);
    let email = settings.email.trim().to_string();
    let directory = match cert.provider.as_str() {
        "letsencrypt" => LETSENCRYPT_PROD_DIR.to_string(),
        "letsencrypt_staging" => LETSENCRYPT_STAGING_DIR.to_string(),
        "zerossl" => ZEROSSL_DIR.to_string(),
        "google" => GOOGLE_DIR.to_string(),
        "custom" if cert.acme_directory.starts_with("https://") => cert.acme_directory.clone(),
        "custom" => {
            return Err(AppError::BadRequest(
                "自定义 CA 未填写有效的 ACME 目录地址".to_string(),
            ));
        }
        other => {
            return Err(AppError::BadRequest(format!(
                "不支持的证书颁发机构: {}",
                other
            )));
        }
    };
    let key = eab_key_for(&cert.provider, &cert.acme_directory);
    let mut eab = settings
        .eab
        .get(&key)
        .filter(|e| !e.kid.trim().is_empty() && !e.hmac_key.trim().is_empty())
        .cloned();
    if cert.provider == "zerossl" && eab.is_none() {
        if email.is_empty() {
            return Err(AppError::BadRequest(
                "ZeroSSL 需要外部账户绑定（EAB）：请在「ACME 账户设置」填写邮箱（面板会自动获取 EAB），或直接填写 ZeroSSL 控制台生成的 EAB".to_string(),
            ));
        }
        logger.log("正在用账户邮箱向 ZeroSSL 自动获取 EAB 凭据...");
        let cred = fetch_zerossl_eab(&email, proxy)?;
        settings.eab.insert(key.clone(), cred.clone());
        save_acme_settings(&state.db, &settings)?;
        logger.log("已获取并保存 ZeroSSL EAB 凭据");
        eab = Some(cred);
    }
    if cert.provider == "google" && eab.is_none() {
        return Err(AppError::BadRequest(
            "Google Trust Services 需要 EAB：在 Google Cloud 执行 `gcloud publicca external-account-keys create` 得到 keyId 与 b64MacKey，填入「ACME 账户设置 → Google」".to_string(),
        ));
    }
    Ok(CaEndpoint {
        directory,
        eab,
        email,
        label: ssl::acme_provider_label(&cert.provider),
    })
}

// ---------- ACME 会话 ----------

#[derive(Debug, Deserialize)]
struct AcmeDirectory {
    #[serde(rename = "newNonce")]
    new_nonce: String,
    #[serde(rename = "newAccount")]
    new_account: String,
    #[serde(rename = "newOrder")]
    new_order: String,
    #[serde(default)]
    meta: Option<AcmeDirectoryMeta>,
}

#[derive(Debug, Default, Deserialize)]
struct AcmeDirectoryMeta {
    #[serde(rename = "externalAccountRequired", default)]
    external_account_required: bool,
}

struct AcmeSession {
    acct_key: AcmeAccountKey,
    dir: AcmeDirectory,
    nonce: String,
    account_url: String,
    proxy: Option<String>,
}

/// 把 ACME problem document 转成可读的错误信息。
fn problem_message(resp: &HttpResponse) -> String {
    match serde_json::from_str::<Value>(&resp.body) {
        Ok(v) if v["type"].is_string() || v["detail"].is_string() => {
            let t = v["type"]
                .as_str()
                .unwrap_or("")
                .trim_start_matches("urn:ietf:params:acme:error:");
            let mut s = format!("[{}] {}", t, v["detail"].as_str().unwrap_or(""));
            for sp in v["subproblems"].as_array().into_iter().flatten() {
                s.push_str(&format!(
                    "；{}: {}",
                    sp["identifier"]["value"].as_str().unwrap_or(""),
                    sp["detail"].as_str().unwrap_or("")
                ));
            }
            s
        }
        _ => format!(
            "HTTP {}: {}",
            resp.status,
            resp.body.trim().chars().take(300).collect::<String>()
        ),
    }
}

fn is_problem(resp: &HttpResponse, kind: &str) -> bool {
    serde_json::from_str::<Value>(&resp.body)
        .ok()
        .and_then(|v| v["type"].as_str().map(|t| t.ends_with(kind)))
        .unwrap_or(false)
}

fn retry_after(resp: &HttpResponse, default_secs: u64) -> Duration {
    let secs = resp
        .headers
        .get("retry-after")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(default_secs);
    Duration::from_secs(secs.clamp(1, 30))
}

impl AcmeSession {
    fn open(ssl_dir: &Path, ca: &CaEndpoint, proxy: Option<&str>) -> Result<Self, AppError> {
        let acct_key = AcmeAccountKey::load_or_create(ssl_dir)?;
        let proxy = proxy.map(String::from);
        let opts = RequestOptions {
            proxy: proxy.as_deref(),
            ..Default::default()
        };
        let dir_resp = httpc::request("GET", &ca.directory, &[], None, &opts)?;
        if dir_resp.status >= 400 {
            return Err(AppError::BadRequest(format!(
                "无法读取 ACME 目录 {}: HTTP {}",
                ca.directory, dir_resp.status
            )));
        }
        let dir: AcmeDirectory = serde_json::from_str(&dir_resp.body).map_err(|e| {
            AppError::BadRequest(format!("{} 不是有效的 ACME 目录: {}", ca.directory, e))
        })?;
        let mut sess = Self {
            acct_key,
            dir,
            nonce: String::new(),
            account_url: String::new(),
            proxy,
        };
        sess.refresh_nonce()?;

        // 先查找已有账户；找不到再注册，避免重复消耗一次性 EAB
        let new_account = sess.dir.new_account.clone();
        let lookup = sess.post_raw(
            &new_account,
            Some(&json!({ "onlyReturnExisting": true })),
            true,
        )?;
        if lookup.status < 400
            && let Some(loc) = lookup.headers.get("location")
        {
            sess.account_url = loc.clone();
            return Ok(sess);
        }

        let mut payload = json!({ "termsOfServiceAgreed": true });
        if !ca.email.is_empty() {
            payload["contact"] = json!([format!("mailto:{}", ca.email)]);
        }
        let eab_required = sess
            .dir
            .meta
            .as_ref()
            .is_some_and(|m| m.external_account_required);
        match &ca.eab {
            Some(eab) => {
                payload["externalAccountBinding"] =
                    eab_jws(eab, &sess.acct_key.jwk_value(), &new_account)?;
            }
            None if eab_required => {
                return Err(AppError::BadRequest(format!(
                    "{} 要求外部账户绑定（EAB），请先在「ACME 账户设置」填写 EAB Key ID 与 HMAC Key",
                    ca.label
                )));
            }
            None => {}
        }
        let resp = sess.post_raw(&new_account, Some(&payload), true)?;
        if resp.status >= 400 {
            return Err(AppError::BadRequest(format!(
                "注册 {} 账户失败: {}",
                ca.label,
                problem_message(&resp)
            )));
        }
        sess.account_url = resp
            .headers
            .get("location")
            .cloned()
            .ok_or_else(|| AppError::BadRequest("ACME 服务器未返回账户地址".to_string()))?;
        Ok(sess)
    }

    fn opts(&self) -> RequestOptions<'_> {
        RequestOptions {
            proxy: self.proxy.as_deref(),
            ..Default::default()
        }
    }

    fn refresh_nonce(&mut self) -> Result<(), AppError> {
        // newNonce 同时支持 HEAD 与 GET；用 GET（204 无正文），避免 curl 对 HEAD 等待正文
        let resp = httpc::request("GET", &self.dir.new_nonce, &[], None, &self.opts())?;
        self.nonce =
            resp.headers.get("replay-nonce").cloned().ok_or_else(|| {
                AppError::BadRequest("ACME 服务器未返回 Replay-Nonce".to_string())
            })?;
        Ok(())
    }

    /// 发送签名请求并返回原始响应（自动处理 badNonce 重试），HTTP 错误由调用方判断。
    fn post_raw(
        &mut self,
        url: &str,
        payload: Option<&Value>,
        use_jwk: bool,
    ) -> Result<HttpResponse, AppError> {
        let mut attempt = 0;
        loop {
            let kid = (!use_jwk).then_some(self.account_url.as_str());
            let jws = self.acct_key.sign_jws(url, &self.nonce, kid, payload)?;
            let resp = httpc::request(
                "POST",
                url,
                &[("Content-Type", "application/jose+json")],
                Some(&jws),
                &self.opts(),
            )?;
            match resp.headers.get("replay-nonce") {
                Some(n) => self.nonce = n.clone(),
                None => self.refresh_nonce()?,
            }
            attempt += 1;
            if resp.status == 400 && is_problem(&resp, "badNonce") && attempt < 3 {
                continue;
            }
            return Ok(resp);
        }
    }

    fn post(
        &mut self,
        url: &str,
        payload: Option<&Value>,
    ) -> Result<(HttpResponse, Value), AppError> {
        let resp = self.post_raw(url, payload, false)?;
        if resp.status >= 400 {
            return Err(AppError::BadRequest(format!(
                "ACME 请求失败: {}",
                problem_message(&resp)
            )));
        }
        let v = serde_json::from_str(&resp.body).unwrap_or(Value::Null);
        Ok((resp, v))
    }
}

// ---------- 日志 ----------

#[derive(Clone)]
struct AcmeLogger {
    global_log: PathBuf,
    cert_log: PathBuf,
    label: String,
}

impl AcmeLogger {
    fn new(data_dir: &Path, cert: &SslCertificate) -> Self {
        let logs_dir = data_dir.join("logs");
        let acme_dir = logs_dir.join("acme");
        let _ = fs::create_dir_all(&acme_dir);
        let label = if cert.name.trim().is_empty() {
            cert.domains
                .first()
                .cloned()
                .unwrap_or_else(|| cert.id.clone())
        } else {
            cert.name.clone()
        };
        Self {
            global_log: logs_dir.join("acme.log"),
            cert_log: acme_dir.join(format!("{}.log", cert.id)),
            label,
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

pub fn read_acme_logs(data_dir: &Path, cert_id: Option<&str>, max_lines: usize) -> String {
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

// ---------- 订单与授权 ----------

struct OrderInfo {
    order_url: String,
    finalize_url: String,
    authz_urls: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingAuthz {
    authz_url: String,
    chall_url: String,
    /// 证书中的域名（通配符保留 `*.`）
    domain: String,
    token: String,
}

impl PendingAuthz {
    fn dns_fqdn(&self) -> String {
        format!("_acme-challenge.{}", self.domain.trim_start_matches("*."))
    }
}

fn create_order(sess: &mut AcmeSession, domains: &[String]) -> Result<OrderInfo, AppError> {
    let identifiers: Vec<Value> = domains
        .iter()
        .map(|d| json!({ "type": "dns", "value": d }))
        .collect();
    let url = sess.dir.new_order.clone();
    let (resp, order) = sess.post(&url, Some(&json!({ "identifiers": identifiers })))?;
    let order_url = resp
        .headers
        .get("location")
        .cloned()
        .ok_or_else(|| AppError::BadRequest("ACME 订单缺少 Location 地址".to_string()))?;
    order_from_json(order_url, &order)
}

fn order_from_json(order_url: String, order: &Value) -> Result<OrderInfo, AppError> {
    let finalize_url = order["finalize"]
        .as_str()
        .ok_or_else(|| AppError::BadRequest(format!("ACME 订单缺少 finalize 地址: {}", order)))?
        .to_string();
    let authz_urls = order["authorizations"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    Ok(OrderInfo {
        order_url,
        finalize_url,
        authz_urls,
    })
}

/// 读取订单的全部授权，返回仍需验证的条目（已 valid 的授权可复用，直接跳过）。
fn collect_pending_authz(
    sess: &mut AcmeSession,
    order: &OrderInfo,
    want: &str,
    requested: &[String],
    logger: &AcmeLogger,
) -> Result<Vec<PendingAuthz>, AppError> {
    let mut out = Vec::new();
    for url in &order.authz_urls {
        let (_, authz) = sess.post(url, None)?;
        let base = authz["identifier"]["value"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let domain = if authz["wildcard"].as_bool() == Some(true) {
            format!("*.{}", base)
        } else {
            base
        };
        if !requested.iter().any(|d| d.eq_ignore_ascii_case(&domain)) {
            return Err(AppError::BadRequest("CA 返回了未申请的授权域名".into()));
        }
        match authz["status"].as_str() {
            Some("valid") => {
                logger.log(&format!("域名 {} 近期已验证过，复用授权", domain));
                continue;
            }
            Some("pending") => {}
            other => {
                return Err(AppError::BadRequest(format!(
                    "域名 {} 的授权状态异常: {}，请重新申请",
                    domain,
                    other.unwrap_or("unknown")
                )));
            }
        }
        let chall = authz["challenges"]
            .as_array()
            .and_then(|a| a.iter().find(|c| c["type"].as_str() == Some(want)))
            .ok_or_else(|| {
                AppError::BadRequest(format!("CA 没有为 {} 提供 {} 验证方式", domain, want))
            })?;
        out.push(PendingAuthz {
            authz_url: url.clone(),
            chall_url: chall["url"].as_str().unwrap_or_default().to_string(),
            token: chall["token"].as_str().unwrap_or_default().to_string(),
            domain,
        });
    }
    if out.iter().any(|a| {
        !a.chall_url.starts_with("https://")
            || a.token.is_empty()
            || !a
                .token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    }) {
        return Err(AppError::BadRequest(
            "CA 返回的验证信息缺少 url 或 token".to_string(),
        ));
    }
    Ok(out)
}

/// 给常见失败原因附上处理建议。
fn challenge_hint(detail: &str) -> &'static str {
    let d = detail.to_ascii_lowercase();
    if d.contains("timeout during connect") || d.contains("connection refused") {
        "（CA 连不上本机 80 端口：检查防火墙/安全组；NAT 机器请改用 DNS 验证）"
    } else if d.contains("no txt record") || d.contains("incorrect txt record") {
        "（CA 没查到正确的 TXT 记录：确认记录名与值无误，等 DNS 生效后再试）"
    } else if d.contains("nxdomain") || d.contains("no valid ip addresses") {
        "（域名没有解析到本机，请先添加 A/AAAA 记录）"
    } else if d.contains("caa") {
        "（域名的 CAA 记录不允许该 CA 签发）"
    } else {
        ""
    }
}

/// 一次性触发所有挑战，然后并行轮询授权结果。
fn validate_authorizations(
    sess: &mut AcmeSession,
    authzs: &[PendingAuthz],
    logger: &AcmeLogger,
) -> Result<(), AppError> {
    for a in authzs {
        sess.post(&a.chall_url, Some(&json!({})))?;
    }
    logger.log(&format!(
        "已通知 CA 验证 {} 个域名，等待结果...",
        authzs.len()
    ));
    let deadline = Instant::now() + AUTHZ_TIMEOUT;
    let mut pending: Vec<&PendingAuthz> = authzs.iter().collect();
    let mut delay = Duration::from_secs(3);
    while !pending.is_empty() {
        if Instant::now() > deadline {
            let names: Vec<&str> = pending.iter().map(|a| a.domain.as_str()).collect();
            return Err(AppError::BadRequest(format!(
                "等待 CA 验证超时：{}",
                names.join(", ")
            )));
        }
        thread::sleep(delay);
        let mut still = Vec::new();
        for a in pending {
            let (resp, authz) = sess.post(&a.authz_url, None)?;
            delay = retry_after(&resp, 3);
            match authz["status"].as_str() {
                Some("valid") => logger.log(&format!("域名 {} 验证通过", a.domain)),
                Some("pending") | Some("processing") => still.push(a),
                other => {
                    let detail = authz["challenges"]
                        .as_array()
                        .and_then(|cs| cs.iter().find_map(|c| c["error"]["detail"].as_str()))
                        .unwrap_or("CA 未给出原因")
                        .to_string();
                    return Err(AppError::BadRequest(format!(
                        "域名 {} 验证失败（{}）: {}{}",
                        a.domain,
                        other.unwrap_or("unknown"),
                        detail,
                        challenge_hint(&detail)
                    )));
                }
            }
        }
        pending = still;
    }
    Ok(())
}

/// 生成私钥与 CSR、提交订单、下载证书链并原子写入，更新证书元数据。
fn finalize_and_store(
    sess: &mut AcmeSession,
    order: &OrderInfo,
    cert: &mut SslCertificate,
    ca_label: &str,
    logger: &AcmeLogger,
) -> Result<String, AppError> {
    logger.log("全部域名验证通过，生成私钥与 CSR 并提交签发...");
    let mut params = CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    if cert.domains[0].len() <= 64 {
        params
            .distinguished_name
            .push(DnType::CommonName, cert.domains[0].clone());
    }
    for d in &cert.domains {
        let ia5: rcgen::Ia5String = d
            .clone()
            .try_into()
            .map_err(|_| AppError::BadRequest(format!("非法域名格式: {}", d)))?;
        params.subject_alt_names.push(SanType::DnsName(ia5));
    }
    let domain_key =
        KeyPair::generate().map_err(|e| AppError::Internal(format!("生成域名私钥失败: {}", e)))?;
    let csr = params
        .serialize_request(&domain_key)
        .map_err(|e| AppError::Internal(format!("生成 CSR 失败: {}", e)))?;
    let (mut resp, mut state_json) = sess.post(
        &order.finalize_url,
        Some(&json!({ "csr": B64URL.encode(csr.der()) })),
    )?;

    let deadline = Instant::now() + ORDER_TIMEOUT;
    let cert_url = loop {
        match state_json["status"].as_str() {
            Some("valid") => {
                if let Some(u) = state_json["certificate"].as_str() {
                    break u.to_string();
                }
            }
            Some("invalid") => {
                return Err(AppError::BadRequest(format!(
                    "CA 拒绝签发: {}",
                    state_json["error"]["detail"]
                        .as_str()
                        .unwrap_or("订单状态为 invalid")
                )));
            }
            _ => {}
        }
        if Instant::now() > deadline {
            return Err(AppError::BadRequest("等待 CA 签发证书超时".to_string()));
        }
        thread::sleep(retry_after(&resp, 3));
        (resp, state_json) = sess.post(&order.order_url, None)?;
    };

    let (dl, _) = sess.post(&cert_url, None)?;
    let fullchain_pem = dl.body.trim().to_string();
    let meta = ssl::parse_pem_certificate(&fullchain_pem)?;
    if !cert
        .domains
        .iter()
        .all(|domain| meta.domains.iter().any(|d| domain.eq_ignore_ascii_case(d)))
    {
        return Err(AppError::BadRequest(
            "返回的证书未覆盖全部申请域名，保留原证书".into(),
        ));
    }
    ssl::write_cert_files_atomic(
        Path::new(&cert.cert_path),
        Path::new(&cert.key_path),
        &fullchain_pem,
        &domain_key.serialize_pem(),
    )?;

    cert.issuer = meta.issuer;
    cert.not_before = meta.not_before;
    cert.not_after = meta.not_after;
    cert.updated_at = Utc::now().timestamp();
    let mut status = format!(
        "{} 签发成功，有效期至 {}",
        ca_label,
        chrono::DateTime::from_timestamp(meta.not_after, 0)
            .map(|dt| dt.format("%Y-%m-%d").to_string())
            .unwrap_or_default()
    );
    if !cert.renew_hook.trim().is_empty() {
        status.push_str(&format!(" · {}", run_renew_hook(&cert.renew_hook)));
    }
    cert.last_renew_status = status.clone();
    Ok(status)
}

fn run_renew_hook(hook: &str) -> String {
    #[cfg(not(windows))]
    let out = Command::new("/bin/sh").args(["-c", hook.trim()]).output();
    #[cfg(windows)]
    let out = Command::new("cmd").args(["/C", hook.trim()]).output();
    match out {
        Ok(o) if o.status.success() => "已执行续期 Hook".to_string(),
        Ok(o) => format!("续期 Hook 退出码 {}", o.status.code().unwrap_or(-1)),
        Err(e) => format!("续期 Hook 无法执行: {}", e),
    }
}

// ---------- HTTP-01 ----------

/// HTTP-01 验证资源：验证文件、临时应答服务或临时 Nginx 验证块。Drop 时全部清理。
struct Http01Responder {
    files: Vec<PathBuf>,
    temp_conf: Option<PathBuf>,
    nginx_dir: PathBuf,
    stop: Arc<AtomicBool>,
    threads: Vec<thread::JoinHandle<()>>,
    logger: AcmeLogger,
}

impl Http01Responder {
    fn start(
        state: &AppState,
        cert: &SslCertificate,
        challenges: &[(String, String, String)], // (domain, token, key_auth)
        logger: &AcmeLogger,
    ) -> Result<Self, AppError> {
        let cfg = state.config_snapshot();
        let webroot = cfg
            .data_dir
            .join("acme-webroot")
            .join(".well-known")
            .join("acme-challenge");
        fs::create_dir_all(&webroot)
            .map_err(|e| AppError::Internal(format!("创建 HTTP-01 验证目录失败: {}", e)))?;
        let mut me = Self {
            files: Vec::new(),
            temp_conf: None,
            nginx_dir: cfg.nginx_dir(),
            stop: Arc::new(AtomicBool::new(false)),
            threads: Vec::new(),
            logger: logger.clone(),
        };
        let mut tokens = HashMap::new();
        for (_, token, key_auth) in challenges {
            let f = webroot.join(token);
            fs::write(&f, key_auth)
                .map_err(|e| AppError::Internal(format!("写入验证文件失败: {}", e)))?;
            me.files.push(f);
            tokens.insert(token.clone(), key_auth.clone());
        }

        let listeners = bind_port_80();
        if !listeners.is_empty() {
            logger.log("80 端口空闲，启动面板内置的临时验证服务");
            let tokens = Arc::new(tokens);
            for l in listeners {
                let (t, s) = (tokens.clone(), me.stop.clone());
                me.threads
                    .push(thread::spawn(move || run_temp_http01_responder(l, t, s)));
            }
            return Ok(me);
        }

        if Command::new("nginx").arg("-v").output().is_err() {
            logger.log("80 端口已被占用且未检测到 Nginx，验证文件已写入面板验证目录");
            return Ok(me);
        }
        let covered = domains_served_by_sites(state);
        let uncovered: Vec<&str> = challenges
            .iter()
            .map(|(d, _, _)| d.as_str())
            .filter(|d| !covered.iter().any(|c| c == d))
            .collect();
        if uncovered.is_empty() {
            logger.log("80 端口由 Nginx 提供，域名所在网站已包含验证路径");
            return Ok(me);
        }
        let conf = cfg
            .nginx_sites_dir()
            .join(format!("zz-acme-{}.conf", cert.id));
        let root = websites_quote(&cfg.data_dir.join("acme-webroot"));
        let body = format!(
            "# zmpanel 临时 ACME HTTP-01 验证，签发结束后自动删除\nserver {{\n    listen 80;\n    listen [::]:80;\n    server_name {};\n    location ^~ /.well-known/acme-challenge/ {{\n        root {};\n        default_type \"text/plain\";\n        allow all;\n    }}\n    location / {{\n        return 404;\n    }}\n}}\n",
            uncovered.join(" "),
            root
        );
        fs::write(&conf, body)
            .map_err(|e| AppError::Forbidden(format!("写入临时 Nginx 验证配置失败: {}", e)))?;
        me.temp_conf = Some(conf);
        logger.log(&format!(
            "为未建站的域名 {} 生成临时 Nginx 验证配置并重载",
            uncovered.join(", ")
        ));
        crate::websites::sync_and_reload_system_nginx(&me.nginx_dir)?;
        Ok(me)
    }
}

impl Drop for Http01Responder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
        for f in &self.files {
            let _ = fs::remove_file(f);
        }
        if let Some(conf) = self.temp_conf.take() {
            let _ = fs::remove_file(&conf);
            if let Err(e) = crate::websites::sync_and_reload_system_nginx(&self.nginx_dir) {
                self.logger
                    .log(&format!("移除临时 Nginx 验证配置后重载失败: {}", e));
            }
        }
    }
}

fn websites_quote(p: &Path) -> String {
    crate::websites::quote_nginx_path(&crate::files::normalize_display_path(p))
}

/// 面板网站中已经包含 HTTP-01 验证路径的域名。
fn domains_served_by_sites(state: &AppState) -> Vec<String> {
    state
        .db
        .list_websites()
        .unwrap_or_default()
        .into_iter()
        .filter(|s| {
            s.custom_nginx
                .as_deref()
                .is_none_or(|c| c.trim().is_empty() || c.contains("acme-challenge"))
        })
        .flat_map(|s| s.domains)
        .map(|d| d.to_ascii_lowercase())
        .collect()
}

/// Bind IPv4 and IPv6 separately so a free IPv6 socket cannot hide an
/// existing IPv4 Nginx listener, or prevent a reload of its configuration.
fn bind_port_80() -> Vec<TcpListener> {
    use socket2::{Domain, Socket, Type};
    let Ok(v4) = TcpListener::bind("0.0.0.0:80") else {
        return Vec::new();
    };
    if v4.set_nonblocking(true).is_err() {
        return Vec::new();
    }
    let mut out = vec![v4];
    if let Ok(s) = Socket::new(Domain::IPV6, Type::STREAM, None)
        && s.set_only_v6(true).is_ok()
        && s.bind(&std::net::SocketAddr::from(([0u16; 8], 80)).into())
            .is_ok()
        && s.listen(32).is_ok()
        && s.set_nonblocking(true).is_ok()
    {
        out.push(s.into());
    }
    out
}

fn run_temp_http01_responder(
    listener: TcpListener,
    tokens: Arc<HashMap<String, String>>,
    stop: Arc<AtomicBool>,
) {
    while !stop.load(Ordering::Relaxed) {
        let Ok((mut stream, _)) = listener.accept() else {
            thread::sleep(Duration::from_millis(50));
            continue;
        };
        let _ = stream.set_nonblocking(false);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
        let mut buf = [0u8; 2048];
        let Ok(n) = stream.read(&mut buf) else {
            continue;
        };
        let req = String::from_utf8_lossy(&buf[..n]);
        let path = req
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap_or("");
        let resp = match path
            .strip_prefix("/.well-known/acme-challenge/")
            .and_then(|tok| tokens.get(tok))
        {
            Some(body) => format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            ),
            None => {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nNot Found"
                    .to_string()
            }
        };
        let _ = stream.write_all(resp.as_bytes());
    }
}

/// 触发验证前在本机按域名请求一次验证文件，确认 80 端口确实能返回正确内容。
fn http01_self_check(
    challenges: &[(String, String, String)],
    logger: &AcmeLogger,
) -> Result<(), AppError> {
    let local = RequestOptions {
        proxy: None,
        connect_timeout_secs: Some(5),
        max_time_secs: Some(10),
    };
    for (domain, token, key_auth) in challenges {
        let path = format!("/.well-known/acme-challenge/{}", token);
        let fetch = || {
            httpc::request(
                "GET",
                &format!("http://127.0.0.1{}", path),
                &[("Host", domain)],
                None,
                &local,
            )
        };
        let served = |r: &Result<HttpResponse, AppError>| matches!(r, Ok(r) if r.status == 200 && r.body.trim() == key_auth);
        // Nginx reload 是异步的，旧 worker 退出前可能仍按旧配置响应，短暂重试几次
        let mut resp = fetch();
        for _ in 0..4 {
            if served(&resp) {
                break;
            }
            thread::sleep(Duration::from_secs(1));
            resp = fetch();
        }
        match resp {
            Ok(r) if r.status == 200 && r.body.trim() == key_auth => {}
            Ok(r) => {
                return Err(AppError::BadRequest(format!(
                    "本机自检失败：http://{}{} 返回 HTTP {}，内容不是验证值。80 端口可能被其他程序或配置接管；NAT 机器请改用 DNS 验证",
                    domain, path, r.status
                )));
            }
            Err(e) => {
                return Err(AppError::BadRequest(format!(
                    "本机自检失败：无法访问本机 80 端口（{}）。请确认 Nginx 正在运行，或改用 DNS 验证",
                    e
                )));
            }
        }
        // 公网自检只做提示：NAT 回环、DNS 未生效等都可能导致本机访问不到自己的公网地址
        let public = httpc::request(
            "GET",
            &format!("http://{}{}", domain, path),
            &[],
            None,
            &local,
        );
        match public {
            Ok(r) if r.status == 200 && r.body.trim() == key_auth => {
                logger.log(&format!("{} 公网访问验证文件正常", domain));
            }
            Ok(r) => logger.log(&format!(
                "提示：从本机按域名访问 {} 得到 HTTP {}，请确认域名已解析到本机",
                domain, r.status
            )),
            Err(_) => logger.log(&format!(
                "提示：从本机按域名访问 {} 失败（可能是 NAT 不支持回环或解析未生效），继续交给 CA 验证",
                domain
            )),
        }
    }
    logger.log("本机自检通过：80 端口能正确返回验证文件");
    Ok(())
}

// ---------- DNS-01（API） ----------

/// 已添加的 TXT 记录，Drop 时自动删除。
struct DnsRecordsGuard<'a> {
    client: DnsClient<'a>,
    handles: Vec<TxtRecordHandle>,
    logger: AcmeLogger,
}

impl Drop for DnsRecordsGuard<'_> {
    fn drop(&mut self) {
        for h in self.handles.drain(..) {
            match self.client.delete_txt(&h) {
                Ok(()) => self.logger.log(&format!("已清理 TXT 记录 {}", h.fqdn)),
                Err(e) => self.logger.log(&format!(
                    "清理 TXT 记录 {} 失败（可到 DNS 控制台手动删除）: {}",
                    h.fqdn, e
                )),
            }
        }
    }
}

/// 等待所有 TXT 记录在权威 DNS 上生效；超时或无法判断时交给 CA 决定。
fn wait_for_txt(records: &[(String, String)], logger: &AcmeLogger) {
    let deadline = Instant::now() + DNS_PROPAGATION_TIMEOUT;
    let mut round = 0;
    loop {
        round += 1;
        let results: Vec<(&String, TxtProbe)> = records
            .iter()
            .map(|(fqdn, value)| (fqdn, dns_probe::probe_txt(fqdn, value)))
            .collect();
        if results.iter().all(|(_, r)| r.is_visible()) {
            logger.log("所有 TXT 记录已在权威 DNS 生效");
            return;
        }
        if results
            .iter()
            .all(|(_, r)| !matches!(r, TxtProbe::NotVisible(_)))
        {
            logger.log(&format!(
                "无法检测 DNS 生效情况（{}），等待 30 秒后继续",
                results
                    .iter()
                    .map(|(_, r)| r.detail())
                    .find(|d| !d.is_empty())
                    .unwrap_or("")
            ));
            thread::sleep(Duration::from_secs(30));
            return;
        }
        for (fqdn, r) in &results {
            if !r.is_visible() {
                logger.log(&format!(
                    "第 {} 次检测：{} 尚未生效（{}）",
                    round,
                    fqdn,
                    r.detail()
                ));
            }
        }
        if Instant::now() > deadline {
            logger.log("等待 DNS 生效超时，仍继续提交 CA 验证");
            return;
        }
        thread::sleep(Duration::from_secs(10));
    }
}

// ---------- 自动签发（HTTP-01 / DNS API） ----------

fn load_dns_account(state: &AppState, cert: &SslCertificate) -> Result<DnsAccount, AppError> {
    let id = cert.dns_account_id.as_deref().ok_or_else(|| {
        AppError::BadRequest("该证书未关联 DNS API 账号，请在证书设置里选择 DNS 账号".to_string())
    })?;
    state
        .db
        .get_dns_account(id)
        .map_err(|e| AppError::Internal(e.to_string()))?
        .ok_or_else(|| {
            AppError::BadRequest("关联的 DNS API 账号已被删除，请重新选择 DNS 账号".to_string())
        })
}

pub fn is_manual_dns(cert: &SslCertificate) -> bool {
    cert.challenge_type == "dns01" && cert.dns_provider.as_deref() == Some(dns_providers::MANUAL)
}

/// 自动签发或续期（HTTP-01、DNS API）。成功时更新 `cert` 的证书文件与有效期。
pub fn issue_certificate(state: &AppState, cert: &mut SslCertificate) -> Result<String, AppError> {
    let logger = AcmeLogger::new(&state.config_snapshot().data_dir, cert);
    logger.log(&format!(
        "========== 开始签发: 域名=[{}] 验证=[{}] CA=[{}] ==========",
        cert.domains.join(", "),
        cert.challenge_type,
        cert.provider
    ));
    let res = issue_inner(state, cert, &logger);
    match &res {
        Ok(msg) => logger.log(&format!("[成功] {}", msg)),
        Err(err) => logger.log(&format!("[失败] {}", err)),
    }
    res
}

fn issue_inner(
    state: &AppState,
    cert: &mut SslCertificate,
    logger: &AcmeLogger,
) -> Result<String, AppError> {
    if cert.domains.is_empty() {
        return Err(AppError::BadRequest("证书未配置任何域名".to_string()));
    }
    if is_manual_dns(cert) {
        return Err(AppError::BadRequest(
            "手动 DNS 验证需要在证书中心获取 TXT 记录、添加后再完成签发".to_string(),
        ));
    }
    let want = match cert.challenge_type.as_str() {
        "http01" => "http-01",
        "dns01" => "dns-01",
        other => return Err(AppError::BadRequest(format!("不支持的验证方式: {}", other))),
    };
    let dns_account = if want == "dns-01" {
        Some(load_dns_account(state, cert)?)
    } else {
        None
    };
    let proxy = outbound_proxy(state);
    let ca = resolve_ca(state, cert, proxy.as_deref(), logger)?;
    let ssl_dir = state.config_snapshot().ssl_dir();
    logger.log(&format!("连接 {} ({})...", ca.label, ca.directory));
    let mut sess = AcmeSession::open(&ssl_dir, &ca, proxy.as_deref())?;
    logger.log("ACME 账户就绪，创建证书订单...");
    let order = create_order(&mut sess, &cert.domains)?;
    let authzs = collect_pending_authz(&mut sess, &order, want, &cert.domains, logger)?;

    if !authzs.is_empty() {
        match &dns_account {
            None => {
                let challenges: Vec<(String, String, String)> = authzs
                    .iter()
                    .map(|a| {
                        (
                            a.domain.clone(),
                            a.token.clone(),
                            sess.acct_key.key_authorization(&a.token),
                        )
                    })
                    .collect();
                let _responder = Http01Responder::start(state, cert, &challenges, logger)?;
                http01_self_check(&challenges, logger)?;
                validate_authorizations(&mut sess, &authzs, logger)?;
            }
            Some(account) => {
                let mut guard = DnsRecordsGuard {
                    client: DnsClient::new(account, proxy.as_deref())?,
                    handles: Vec::new(),
                    logger: logger.clone(),
                };
                let mut records = Vec::new();
                for a in &authzs {
                    let (fqdn, value) = (a.dns_fqdn(), sess.acct_key.dns01_txt_value(&a.token));
                    logger.log(&format!(
                        "通过 DNS 账号「{}」添加 TXT 记录 {}",
                        account.name, fqdn
                    ));
                    guard.handles.push(guard.client.create_txt(&fqdn, &value)?);
                    records.push((fqdn, value));
                }
                wait_for_txt(&records, logger);
                validate_authorizations(&mut sess, &authzs, logger)?;
            }
        }
    }
    finalize_and_store(&mut sess, &order, cert, ca.label, logger)
}

// ---------- 手动 DNS（准备 → 检测 → 完成） ----------

#[derive(Debug, Serialize, Deserialize)]
struct ManualPending {
    directory: String,
    order_url: String,
    finalize_url: String,
    authz: Vec<PendingAuthz>,
    values: Vec<String>,
    /// 每条记录所在的托管区域（用于提示「主机记录」怎么填），未识别为空
    #[serde(default)]
    zones: Vec<String>,
    created_at: i64,
}

fn manual_key(cert_id: &str) -> String {
    format!("{}{}", MANUAL_PENDING_PREFIX, cert_id)
}

fn load_manual_pending(state: &AppState, cert_id: &str) -> Option<ManualPending> {
    state
        .db
        .get_setting(&manual_key(cert_id))
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
}

fn manual_records_of(p: &ManualPending) -> Vec<ManualDnsRecord> {
    p.authz
        .iter()
        .zip(&p.values)
        .enumerate()
        .map(|(i, (a, v))| ManualDnsRecord {
            domain: a.domain.clone(),
            fqdn: a.dns_fqdn(),
            value: v.clone(),
            zone: p.zones.get(i).cloned().unwrap_or_default(),
        })
        .collect()
}

pub fn has_manual_pending(state: &AppState, cert_id: &str) -> bool {
    load_manual_pending(state, cert_id).is_some()
}

/// 证书列表里展示用：尚未完成的手动 TXT 记录。
pub fn manual_pending_records(state: &AppState, cert_id: &str) -> Vec<ManualDnsRecord> {
    load_manual_pending(state, cert_id)
        .map(|p| manual_records_of(&p))
        .unwrap_or_default()
}

pub fn manual_cancel(state: &AppState, cert_id: &str) -> Result<(), AppError> {
    state
        .db
        .delete_setting(&manual_key(cert_id))
        .map_err(|e| AppError::Internal(e.to_string()))
}

/// 第一步：创建订单并返回需要手动添加的 TXT 记录。
pub fn manual_prepare(
    state: &AppState,
    cert: &SslCertificate,
) -> Result<Vec<ManualDnsRecord>, AppError> {
    if !is_manual_dns(cert) {
        return Err(AppError::BadRequest(
            "该证书不是手动 DNS 验证方式".to_string(),
        ));
    }
    let logger = AcmeLogger::new(&state.config_snapshot().data_dir, cert);
    logger.log(&format!(
        "========== 手动 DNS 验证：为 [{}] 创建订单 ==========",
        cert.domains.join(", ")
    ));
    let res = (|| -> Result<Vec<ManualDnsRecord>, AppError> {
        let proxy = outbound_proxy(state);
        let ca = resolve_ca(state, cert, proxy.as_deref(), &logger)?;
        let mut sess =
            AcmeSession::open(&state.config_snapshot().ssl_dir(), &ca, proxy.as_deref())?;
        let order = create_order(&mut sess, &cert.domains)?;
        let authz = collect_pending_authz(&mut sess, &order, "dns-01", &cert.domains, &logger)?;
        let values = authz
            .iter()
            .map(|a| sess.acct_key.dns01_txt_value(&a.token))
            .collect();
        let zones = authz
            .iter()
            .map(|a| dns_probe::find_zone(&a.dns_fqdn()).unwrap_or_default())
            .collect();
        let pending = ManualPending {
            directory: ca.directory,
            order_url: order.order_url,
            finalize_url: order.finalize_url,
            authz,
            values,
            zones,
            created_at: Utc::now().timestamp(),
        };
        let raw = serde_json::to_string(&pending).map_err(|e| AppError::Internal(e.to_string()))?;
        state
            .db
            .set_setting(&manual_key(&cert.id), &raw)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        Ok(manual_records_of(&pending))
    })();
    match &res {
        Ok(records) if records.is_empty() => {
            logger.log("所有域名近期已验证过，无需添加 TXT，可直接完成签发")
        }
        Ok(records) => {
            for r in records {
                logger.log(&format!("请添加 TXT 记录：{} = {}", r.fqdn, r.value));
            }
        }
        Err(e) => logger.log(&format!("[失败] {}", e)),
    }
    res
}

/// 第二步：检测每条 TXT 记录是否已在权威 DNS 生效。
pub fn manual_check(state: &AppState, cert_id: &str) -> Result<Vec<ManualDnsCheck>, AppError> {
    let pending = load_manual_pending(state, cert_id)
        .ok_or_else(|| AppError::BadRequest("请先获取需要添加的 TXT 记录".to_string()))?;
    Ok(manual_records_of(&pending)
        .into_iter()
        .map(|r| {
            let probe = dns_probe::probe_txt(&r.fqdn, &r.value);
            ManualDnsCheck {
                visible: probe.is_visible(),
                detail: probe.detail().to_string(),
                fqdn: r.fqdn,
                value: r.value,
            }
        })
        .collect())
}

/// 第三步：通知 CA 验证并完成签发（在后台任务中执行）。`force` 跳过本地生效检测。
fn manual_complete(
    state: &AppState,
    cert: &mut SslCertificate,
    force: bool,
) -> Result<String, AppError> {
    let logger = AcmeLogger::new(&state.config_snapshot().data_dir, cert);
    logger.log("========== 手动 DNS 验证：提交 CA 验证并签发 ==========");
    let res = (|| -> Result<String, AppError> {
        let pending = load_manual_pending(state, &cert.id)
            .ok_or_else(|| AppError::BadRequest("请先获取需要添加的 TXT 记录".to_string()))?;
        if !force {
            let not_ready: Vec<String> = manual_records_of(&pending)
                .into_iter()
                .filter_map(|r| {
                    let p = dns_probe::probe_txt(&r.fqdn, &r.value);
                    (!p.is_visible()).then(|| format!("{}（{}）", r.fqdn, p.detail()))
                })
                .collect();
            if !not_ready.is_empty() {
                return Err(AppError::BadRequest(format!(
                    "以下 TXT 记录尚未生效：{}。可稍后重试，确认无误也可选择「跳过检测直接提交」",
                    not_ready.join("；")
                )));
            }
        }
        let proxy = outbound_proxy(state);
        let ca = resolve_ca(state, cert, proxy.as_deref(), &logger)?;
        if ca.directory != pending.directory {
            return Err(AppError::BadRequest(
                "证书颁发机构已更改，请重新获取 TXT 记录".to_string(),
            ));
        }
        let mut sess =
            AcmeSession::open(&state.config_snapshot().ssl_dir(), &ca, proxy.as_deref())?;
        let (_, order_json) = sess.post(&pending.order_url, None)?;
        if order_json["status"].as_str() == Some("invalid") {
            let _ = manual_cancel(state, &cert.id);
            return Err(AppError::BadRequest(
                "该订单已失效（验证失败或已过期），请重新获取 TXT 记录".to_string(),
            ));
        }
        let order = OrderInfo {
            order_url: pending.order_url.clone(),
            finalize_url: pending.finalize_url.clone(),
            authz_urls: Vec::new(),
        };
        if !pending.authz.is_empty() {
            validate_authorizations(&mut sess, &pending.authz, &logger)?;
        }
        let msg = finalize_and_store(&mut sess, &order, cert, ca.label, &logger)?;
        let _ = manual_cancel(state, &cert.id);
        Ok(msg)
    })();
    match &res {
        Ok(msg) => logger.log(&format!("[成功] {}", msg)),
        Err(err) => logger.log(&format!("[失败] {}", err)),
    }
    res
}

// ---------- 后台签发任务 ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SiteBinding {
    pub previous_cert: Option<String>,
    pub site_id: String,
    pub force_https: bool,
}

/// 正在进行的签发任务（证书 ID → 成功后要绑定的网站）。
#[derive(Default)]
pub struct AcmeJobs {
    inner: Mutex<HashMap<String, Option<SiteBinding>>>,
}

pub struct AcmeJobGuard {
    jobs: Arc<AcmeJobs>,
    cert_id: String,
}

impl Drop for AcmeJobGuard {
    fn drop(&mut self) {
        self.jobs.lock().remove(&self.cert_id);
    }
}

impl AcmeJobs {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Option<SiteBinding>>> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn is_running(&self, cert_id: &str) -> bool {
        self.lock().contains_key(cert_id)
    }

    /// 正在为其签发证书的网站 ID。
    pub fn binding_site_ids(&self) -> Vec<String> {
        self.lock()
            .values()
            .filter_map(|b| b.as_ref().map(|b| b.site_id.clone()))
            .collect()
    }

    pub fn try_begin(
        self: &Arc<Self>,
        cert_id: &str,
        binding: Option<SiteBinding>,
    ) -> Option<AcmeJobGuard> {
        let mut map = self.lock();
        if map.contains_key(cert_id)
            || binding.as_ref().is_some_and(|b| {
                map.values()
                    .flatten()
                    .any(|other| other.site_id == b.site_id)
            })
        {
            return None;
        }
        map.insert(cert_id.to_string(), binding);
        Some(AcmeJobGuard {
            jobs: self.clone(),
            cert_id: cert_id.to_string(),
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub enum IssueMode {
    Auto,
    ManualComplete { force: bool },
}

/// 启动后台签发任务，立即返回。同一证书同时只能有一个任务。
pub fn start_issue_job(
    state: &AppState,
    cert_id: &str,
    mode: IssueMode,
    binding: Option<SiteBinding>,
    actor: (String, String),
) -> Result<(), AppError> {
    let binding = match state
        .db
        .get_setting(&format!("acme_site_{cert_id}"))
        .map_err(|e| AppError::Internal(e.to_string()))?
    {
        Some(raw) => Some(
            serde_json::from_str::<SiteBinding>(&raw)
                .map_err(|e| AppError::Internal(e.to_string()))?,
        ),
        None => binding,
    };
    let guard = state
        .acme_jobs
        .try_begin(cert_id, binding.clone())
        .ok_or_else(|| AppError::BadRequest("该证书正在签发中，请稍候".to_string()))?;
    let st = state.clone();
    let id = cert_id.to_string();
    tokio::task::spawn_blocking(move || {
        let _guard = guard;
        run_issue_job(&st, &id, mode, binding, &actor);
    });
    Ok(())
}

fn run_issue_job(
    state: &AppState,
    cert_id: &str,
    mode: IssueMode,
    binding: Option<SiteBinding>,
    actor: &(String, String),
) {
    let Ok(Some(mut cert)) = state.db.get_ssl_cert(cert_id) else {
        warn!("ACME job: certificate {} not found", cert_id);
        return;
    };
    let result = match mode {
        IssueMode::Auto => issue_certificate(state, &mut cert),
        IssueMode::ManualComplete { force } => manual_complete(state, &mut cert, force),
    };
    match result {
        Ok(msg) => {
            let mut detail = msg.clone();
            if let Err(e) = state.db.upsert_ssl_cert(&cert) {
                warn!("保存证书 {} 失败: {}", cert.name, e);
                AcmeLogger::new(&state.config_snapshot().data_dir, &cert)
                    .log(&format!("保存签发结果失败: {e}"));
                return;
            }
            if binding.is_some()
                && let Err(e) = state.db.delete_setting(&format!("acme_site_{cert_id}"))
            {
                warn!("清理证书绑定记录失败: {e}");
            }
            match &binding {
                Some(b) => match bind_cert_to_site(state, b, &cert) {
                    Ok(site_name) => {
                        detail.push_str(&format!(" · 已绑定网站「{}」", site_name));
                    }
                    Err(e) => detail.push_str(&format!(" · 绑定网站失败: {}", e)),
                },
                None => {
                    if let Err(e) = crate::websites::reconcile_all_nginx_configs(state) {
                        detail.push_str(&format!(" · 重载 Nginx 失败: {}", e));
                    }
                }
            }
            if let Err(e) = state
                .tls
                .reload_from_db(&state.db, &state.config_snapshot().data_dir)
            {
                warn!("刷新面板 TLS 证书失败: {}", e);
            }
            if detail != msg {
                cert.last_renew_status = detail.clone();
                let _ = state.db.upsert_ssl_cert(&cert);
            }
            let _ = state
                .db
                .write_audit(&actor.0, &actor.1, "ssl.acme_issue", &cert.name, &detail);
        }
        Err(err) => {
            cert.last_renew_status = format!("签发失败: {}", err);
            cert.updated_at = Utc::now().timestamp();
            let _ = state.db.upsert_ssl_cert(&cert);
            let _ = state.db.write_audit(
                &actor.0,
                &actor.1,
                "ssl.acme_issue",
                &cert.name,
                &cert.last_renew_status,
            );
        }
    }
}

/// 签发成功后把证书绑定到网站并重写其 Nginx 配置（`nginx -t` 失败会回滚）。
fn bind_cert_to_site(
    state: &AppState,
    binding: &SiteBinding,
    cert: &SslCertificate,
) -> Result<String, AppError> {
    let mut site = state
        .db
        .get_website(&binding.site_id)
        .map_err(|e| AppError::Internal(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("要绑定的网站已不存在".to_string()))?;
    if site.ssl_cert_id != binding.previous_cert {
        return Err(AppError::Conflict("站点证书已被修改，取消自动换绑".into()));
    }
    if site.custom_nginx.is_some() {
        return Err(AppError::Conflict(
            "站点使用自定义 Nginx 配置，请手动绑定或重置配置".into(),
        ));
    }
    if !site
        .domains
        .iter()
        .filter(|d| d.as_str() != "_" && d.parse::<std::net::IpAddr>().is_err())
        .all(|d| cert.domains.iter().any(|name| name.eq_ignore_ascii_case(d)))
    {
        return Err(AppError::Conflict("站点域名已变化，未自动更换证书".into()));
    }
    site.ssl_cert_id = Some(cert.id.clone());
    site.force_https = binding.force_https;
    site.updated_at = Utc::now().timestamp();
    let cfg = state.config_snapshot();
    let _ = crate::store::ensure_nginx_security_files(&cfg.nginx_dir(), &state.db);
    crate::websites::write_site_nginx_conf(&cfg.nginx_sites_dir(), &site, Some(cert))?;
    state
        .db
        .upsert_website(&site)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(site.name)
}

// ---------- 自动续期 ----------

/// 后台续期：每 6 小时检查一次，到期前 30 天内自动续期。
pub fn spawn_acme_renewer(state: AppState) {
    tokio::spawn(async move {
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
    let mut any_renewed = false;

    for mut cert in certs {
        if !cert.auto_renew || cert.provider == "manual" || cert.provider == "self_signed" {
            continue;
        }
        let issued = cert.not_after > cert.not_before;
        let remain_days = (cert.not_after - now) / 86400;
        if !issued || remain_days > 30 {
            continue;
        }
        if is_manual_dns(&cert) {
            if issued {
                notify::notify_throttled(
                    state,
                    NotifyEvent::Ssl,
                    &format!("acme_manual_reminded_{}", cert.id),
                    3 * 86400,
                    "证书即将到期，需要手动续期",
                    &format!(
                        "证书「{}」({}) 还剩 {} 天到期。它使用手动 DNS 验证，无法自动续期，请到 SSL 证书中心重新获取 TXT 记录完成续期。",
                        cert.name,
                        cert.domains.join(", "),
                        remain_days
                    ),
                );
            }
            continue;
        }
        let Some(_guard) = state.acme_jobs.try_begin(&cert.id, None) else {
            continue;
        };
        match issue_certificate(state, &mut cert) {
            Ok(msg) => {
                any_renewed = true;
                let _ = state.db.upsert_ssl_cert(&cert);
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
                let _ = state.db.upsert_ssl_cert(&cert);
                warn!("ACME auto-renew failed for {}: {}", cert.name, err);
                notify::notify_throttled(
                    state,
                    NotifyEvent::Ssl,
                    &format!("acme_renew_fail_notified_{}", cert.id),
                    86400,
                    "证书自动续期失败",
                    &format!(
                        "证书「{}」({}) 自动续期失败，剩余 {} 天。\n原因：{}",
                        cert.name,
                        cert.domains.join(", "),
                        remain_days.max(0),
                        err
                    ),
                );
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

/// 把旧版保存在证书上的「逗号拼接」DNS 凭据迁移为独立的 DNS 账号（启动时执行一次）。
pub fn migrate_legacy_dns_credentials(db: &crate::db::Database) {
    let rows = match db.list_legacy_dns_credentials() {
        Ok(r) => r,
        Err(e) => {
            warn!("读取旧版 DNS 凭据失败: {}", e);
            return;
        }
    };
    for (cert_id, cert_name, dns_provider, raw) in rows {
        let Some((provider, fields)) =
            dns_providers::legacy_credentials_to_fields(&dns_provider, &raw)
        else {
            warn!(
                "证书 {} 的旧版 DNS 凭据格式无法识别，请在证书设置中重新选择 DNS 账号",
                cert_name
            );
            continue;
        };
        let now = Utc::now().timestamp();
        let account = DnsAccount {
            id: uuid::Uuid::new_v4().to_string(),
            name: format!("{}（自动迁移）", cert_name),
            provider,
            fields,
            configured: Vec::new(),
            created_at: now,
            updated_at: now,
        };
        match db.attach_migrated_dns_account(&cert_id, &account) {
            Ok(()) => info!("已把证书 {} 的 DNS 凭据迁移为 DNS 账号", cert_name),
            Err(e) => warn!("迁移证书 {} 的 DNS 凭据失败: {}", cert_name, e),
        }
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
        assert_eq!(k1.thumbprint, k2.thumbprint);
        assert_eq!(k1.thumbprint.len(), 43);
        assert_eq!(
            k1.key_authorization("tok"),
            format!("tok.{}", k1.thumbprint)
        );
        assert_eq!(k1.dns01_txt_value("tok").len(), 43);

        let jws_str = k1
            .sign_jws(
                "https://acme.example.com/new-acct",
                "nonce_abc",
                None,
                Some(&json!({"termsOfServiceAgreed": true})),
            )
            .expect("sign jws");
        let parsed: Value = serde_json::from_str(&jws_str).unwrap();
        let sig = B64URL
            .decode(parsed["signature"].as_str().unwrap())
            .unwrap();
        assert_eq!(sig.len(), 64); // ES256 固定 64 字节 R||S
    }

    #[test]
    fn eab_binding_is_hs256_over_account_jwk() {
        let dir = tempfile::tempdir().unwrap();
        let key = AcmeAccountKey::load_or_create(dir.path()).unwrap();
        let raw_key = b"0123456789abcdef0123456789abcdef";
        // 标准 Base64（带 + / =）也应被接受
        let std_b64 = base64::engine::general_purpose::STANDARD.encode(raw_key);
        let eab = EabCredential {
            kid: "kid-1".into(),
            hmac_key: std_b64,
        };
        let jws = eab_jws(&eab, &key.jwk_value(), "https://acme.example.com/new-acct").unwrap();
        let protected: Value =
            serde_json::from_slice(&B64URL.decode(jws["protected"].as_str().unwrap()).unwrap())
                .unwrap();
        assert_eq!(protected["alg"], "HS256");
        assert_eq!(protected["kid"], "kid-1");
        assert!(protected.get("nonce").is_none());
        let payload: Value =
            serde_json::from_slice(&B64URL.decode(jws["payload"].as_str().unwrap()).unwrap())
                .unwrap();
        assert_eq!(payload, key.jwk_value());

        let mut mac = Hmac::<Sha256>::new_from_slice(raw_key).unwrap();
        mac.update(
            format!(
                "{}.{}",
                jws["protected"].as_str().unwrap(),
                jws["payload"].as_str().unwrap()
            )
            .as_bytes(),
        );
        assert_eq!(
            jws["signature"].as_str().unwrap(),
            B64URL.encode(mac.finalize().into_bytes())
        );
    }

    #[test]
    fn problem_documents_and_hints_are_readable() {
        let resp = HttpResponse {
            status: 400,
            headers: HashMap::new(),
            body: r#"{"type":"urn:ietf:params:acme:error:rejectedIdentifier","detail":"bad","subproblems":[{"identifier":{"value":"a.example.com"},"detail":"nope"}]}"#.into(),
        };
        assert_eq!(
            problem_message(&resp),
            "[rejectedIdentifier] bad；a.example.com: nope"
        );
        assert!(is_problem(&resp, "rejectedIdentifier"));
        assert!(challenge_hint("Timeout during connect (likely firewall problem)").contains("80"));
        let mut h = HashMap::new();
        h.insert("retry-after".to_string(), "120".to_string());
        let r = HttpResponse {
            status: 200,
            headers: h,
            body: String::new(),
        };
        assert_eq!(retry_after(&r, 3), Duration::from_secs(30));
    }

    #[test]
    fn acme_logs_are_written_per_certificate() {
        let log_dir = tempfile::tempdir().expect("tempdir");
        let cert = SslCertificate {
            id: "cert_1".into(),
            name: "demo.example.com".into(),
            domains: vec!["demo.example.com".into()],
            issuer: String::new(),
            provider: "letsencrypt".into(),
            challenge_type: "http01".into(),
            dns_provider: None,
            auto_renew: true,
            renew_hook: String::new(),
            not_before: 0,
            not_after: 0,
            cert_path: String::new(),
            key_path: String::new(),
            last_renew_status: String::new(),
            created_at: 0,
            updated_at: 0,
            dns_account_id: None,
            acme_directory: String::new(),
            issuing: false,
            manual_records: Vec::new(),
        };
        let logger = AcmeLogger::new(log_dir.path(), &cert);
        logger.log("初始化测试日志");
        assert!(
            read_acme_logs(log_dir.path(), Some("cert_1"), 50)
                .contains("[demo.example.com] 初始化测试日志")
        );
        assert!(read_acme_logs(log_dir.path(), None, 50).contains("初始化测试日志"));
    }

    #[test]
    fn temp_http01_responder_serves_only_known_tokens() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut map = HashMap::new();
        map.insert("tok1".to_string(), "tok1.thumb".to_string());
        let stop = Arc::new(AtomicBool::new(false));
        let (t, s) = (Arc::new(map), stop.clone());
        let h = thread::spawn(move || run_temp_http01_responder(listener, t, s));
        let opts = RequestOptions::default();
        let ok = httpc::request(
            "GET",
            &format!("http://127.0.0.1:{}/.well-known/acme-challenge/tok1", port),
            &[("Host", "a.example.com")],
            None,
            &opts,
        )
        .unwrap();
        assert_eq!(ok.status, 200);
        assert_eq!(ok.body, "tok1.thumb");
        let miss = httpc::request(
            "GET",
            &format!("http://127.0.0.1:{}/.well-known/acme-challenge/other", port),
            &[],
            None,
            &opts,
        )
        .unwrap();
        assert_eq!(miss.status, 404);
        stop.store(true, Ordering::Relaxed);
        h.join().unwrap();
    }

    /// 需要外网：在 Let's Encrypt 测试环境注册账户、再用 onlyReturnExisting 找回同一账户。
    /// `cargo test -p zmpanel-server staging_account -- --ignored`
    #[test]
    #[ignore]
    fn letsencrypt_staging_account_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let ca = CaEndpoint {
            directory: LETSENCRYPT_STAGING_DIR.to_string(),
            eab: None,
            email: String::new(),
            label: "Let's Encrypt 测试环境",
        };
        let first = AcmeSession::open(dir.path(), &ca, None).expect("register");
        let second = AcmeSession::open(dir.path(), &ca, None).expect("lookup");
        assert!(first.account_url.starts_with("https://"));
        assert_eq!(first.account_url, second.account_url);
    }

    #[test]
    fn jobs_prevent_concurrent_issuance() {
        let jobs = AcmeJobs::new();
        let g = jobs
            .try_begin(
                "c1",
                Some(SiteBinding {
                    site_id: "s1".into(),
                    previous_cert: None,
                    force_https: true,
                }),
            )
            .unwrap();
        assert!(jobs.try_begin("c1", None).is_none());
        assert!(jobs.is_running("c1"));
        assert_eq!(jobs.binding_site_ids(), vec!["s1".to_string()]);
        drop(g);
        assert!(!jobs.is_running("c1"));
        assert!(jobs.try_begin("c1", None).is_some());
    }
}
