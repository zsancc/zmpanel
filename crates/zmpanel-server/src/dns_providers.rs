//! DNS 服务商 API（DNS-01 自动验证用）：服务商目录、分字段凭据校验、托管区域识别、
//! TXT 记录增删与账号连通性测试。
//!
//! 托管区域从完整记录名逐级向上尝试，`example.com.cn`、子域名单独托管等情况都能找到
//! 正确的区域，不再假设「最后两段就是主域名」。

use std::collections::BTreeMap;

use chrono::Utc;
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zmpanel_core::{AppError, DnsAccount, DnsProviderField, DnsProviderInfo};

use crate::httpc::{self, HttpResponse, RequestOptions};

/// 手动 DNS 验证（用户自行添加 TXT 记录）的标识
pub const MANUAL: &str = "manual";

fn field(key: &str, label: &str, secret: bool, placeholder: &str) -> DnsProviderField {
    DnsProviderField {
        key: key.to_string(),
        label: label.to_string(),
        secret,
        required: true,
        placeholder: placeholder.to_string(),
    }
}

/// 支持的 DNS 服务商及其凭据字段。
pub fn catalog() -> Vec<DnsProviderInfo> {
    vec![
        DnsProviderInfo {
            id: "cloudflare".into(),
            name: "Cloudflare（API Token）".into(),
            fields: vec![field(
                "api_token",
                "API Token",
                true,
                "在 Cloudflare 个人资料 → API 令牌中创建",
            )],
            help:
                "推荐。创建令牌时选择「编辑区域 DNS」模板，或手动授予 Zone:Read 与 DNS:Edit 权限。"
                    .into(),
        },
        DnsProviderInfo {
            id: "cloudflare_global".into(),
            name: "Cloudflare（Global API Key）".into(),
            fields: vec![
                field("email", "账户邮箱", false, "user@example.com"),
                field(
                    "api_key",
                    "Global API Key",
                    true,
                    "个人资料 → API 令牌 → Global API Key",
                ),
            ],
            help: "Global Key 权限过大，能用 API Token 时优先用 Token。".into(),
        },
        DnsProviderInfo {
            id: "tencentcloud".into(),
            name: "腾讯云 / DNSPod（API 3.0 密钥）".into(),
            fields: vec![
                field("secret_id", "SecretId", false, "AKID..."),
                field("secret_key", "SecretKey", true, ""),
            ],
            help: "腾讯云访问管理 → API 密钥。建议使用子账号，仅授权 QcloudDNSPodFullAccess。"
                .into(),
        },
        DnsProviderInfo {
            id: "dnspod".into(),
            name: "DNSPod（旧版 DNSPod Token）".into(),
            fields: vec![
                field("id", "ID", false, "纯数字 ID"),
                field("token", "Token", true, ""),
            ],
            help: "DNSPod 控制台 → 我的账号 → API 密钥 → DNSPod Token，ID 与 Token 分开填写。"
                .into(),
        },
        DnsProviderInfo {
            id: "aliyun".into(),
            name: "阿里云 DNS".into(),
            fields: vec![
                field("access_key_id", "AccessKey ID", false, "LTAI..."),
                field("access_key_secret", "AccessKey Secret", true, ""),
            ],
            help: "RAM 访问控制创建 AccessKey。建议使用子账号，仅授权 AliyunDNSFullAccess。".into(),
        },
    ]
}

pub fn find_provider(id: &str) -> Option<DnsProviderInfo> {
    catalog().into_iter().find(|p| p.id == id)
}

/// 合并并校验账号字段：去掉首尾空白，丢弃目录外的字段；编辑时密钥字段留空表示沿用旧值。
pub fn merge_fields(
    provider: &str,
    incoming: &BTreeMap<String, String>,
    existing: Option<&BTreeMap<String, String>>,
) -> Result<BTreeMap<String, String>, AppError> {
    let info = find_provider(provider)
        .ok_or_else(|| AppError::BadRequest(format!("不支持的 DNS 服务商: {}", provider)))?;
    let mut out = BTreeMap::new();
    for f in &info.fields {
        let mut val = incoming
            .get(&f.key)
            .map(|v| v.trim().to_string())
            .unwrap_or_default();
        if val.is_empty()
            && f.secret
            && let Some(old) = existing.and_then(|m| m.get(&f.key))
        {
            val = old.clone();
        }
        if val.chars().any(|c| c.is_control()) {
            return Err(AppError::BadRequest(format!("「{}」包含非法字符", f.label)));
        }
        if f.required && val.is_empty() {
            return Err(AppError::BadRequest(format!("请填写「{}」", f.label)));
        }
        out.insert(f.key.clone(), val);
    }
    Ok(out)
}

/// 返回去掉密钥值的副本，`configured` 列出已填写的字段。
pub fn redact(account: &DnsAccount) -> DnsAccount {
    let public_keys: Vec<String> = find_provider(&account.provider)
        .map(|p| {
            p.fields
                .into_iter()
                .filter(|f| !f.secret)
                .map(|f| f.key)
                .collect()
        })
        .unwrap_or_default();
    let mut out = account.clone();
    out.configured = account
        .fields
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, _)| k.clone())
        .collect();
    for (k, v) in out.fields.iter_mut() {
        if !public_keys.contains(k) {
            v.clear();
        }
    }
    out
}

/// 把旧版「逗号拼接」凭据转换成分字段格式。无法识别时返回 `None`。
pub fn legacy_credentials_to_fields(
    dns_provider: &str,
    raw: &str,
) -> Option<(String, BTreeMap<String, String>)> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let secret = serde_json::from_str::<Value>(raw)
        .ok()
        .and_then(|v| v["token"].as_str().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| raw.to_string());
    let pair = || {
        secret
            .split_once(',')
            .or_else(|| secret.split_once(':'))
            .map(|(a, b)| (a.trim().to_string(), b.trim().to_string()))
            .filter(|(a, b)| !a.is_empty() && !b.is_empty())
    };
    let mut m = BTreeMap::new();
    let provider = match dns_provider {
        "cloudflare" => {
            m.insert("api_token".to_string(), secret.clone());
            "cloudflare"
        }
        "dnspod" | "tencent" => {
            let (id, key) = pair()?;
            if id.bytes().all(|b| b.is_ascii_digit()) {
                m.insert("id".to_string(), id);
                m.insert("token".to_string(), key);
                "dnspod"
            } else {
                m.insert("secret_id".to_string(), id);
                m.insert("secret_key".to_string(), key);
                "tencentcloud"
            }
        }
        "aliyun" => {
            let (id, key) = pair()?;
            m.insert("access_key_id".to_string(), id);
            m.insert("access_key_secret".to_string(), key);
            "aliyun"
        }
        _ => return None,
    };
    Some((provider.to_string(), m))
}

/// `_acme-challenge.a.example.com.cn` → `["a.example.com.cn", "example.com.cn", "com.cn"]`
pub fn zone_candidates(fqdn: &str) -> Vec<String> {
    let base = fqdn
        .trim()
        .trim_end_matches('.')
        .trim_start_matches("_acme-challenge.")
        .to_ascii_lowercase();
    let labels: Vec<&str> = base.split('.').filter(|s| !s.is_empty()).collect();
    (0..labels.len().saturating_sub(1))
        .map(|i| labels[i..].join("."))
        .collect()
}

/// 记录名相对托管区域的主机记录（`_acme-challenge.www` 或 `@`）。
pub fn relative_name(fqdn: &str, zone: &str) -> String {
    let f = fqdn.trim_end_matches('.').to_ascii_lowercase();
    let z = zone.trim_end_matches('.').to_ascii_lowercase();
    if f == z {
        "@".to_string()
    } else {
        f.strip_suffix(&format!(".{}", z)).unwrap_or(&f).to_string()
    }
}

/// 已创建的 TXT 记录，用于事后清理。
#[derive(Debug, Clone)]
pub struct TxtRecordHandle {
    pub fqdn: String,
    zone: String,
    zone_id: String,
    record_id: String,
}

#[derive(Debug, Clone)]
struct Zone {
    name: String,
    id: String,
}

/// 区域查询的单次结果：找到 / 该候选不是托管区域 / 凭据或权限错误（立即终止）。
enum ZoneLookup {
    Found(Zone),
    NotHere(String),
}

pub struct DnsClient<'a> {
    account: &'a DnsAccount,
    proxy: Option<String>,
}

type HmacSha256 = Hmac<Sha256>;

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Result<Vec<u8>, AppError> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|_| AppError::Internal("HMAC 初始化失败".to_string()))?;
    mac.update(msg);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn parse_json(resp: &HttpResponse, what: &str) -> Result<Value, AppError> {
    serde_json::from_str(&resp.body).map_err(|_| {
        AppError::BadRequest(format!(
            "{} 返回了无法解析的响应 (HTTP {}): {}",
            what,
            resp.status,
            resp.body.chars().take(300).collect::<String>()
        ))
    })
}

impl<'a> DnsClient<'a> {
    pub fn new(account: &'a DnsAccount, proxy: Option<&str>) -> Result<Self, AppError> {
        if find_provider(&account.provider).is_none() {
            return Err(AppError::BadRequest(format!(
                "不支持的 DNS 服务商: {}",
                account.provider
            )));
        }
        Ok(Self {
            account,
            proxy: proxy
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from),
        })
    }

    fn f(&self, key: &str) -> &str {
        self.account
            .fields
            .get(key)
            .map(String::as_str)
            .unwrap_or("")
    }

    fn http(
        &self,
        method: &str,
        url: &str,
        headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> Result<HttpResponse, AppError> {
        httpc::request(
            method,
            url,
            headers,
            body,
            &RequestOptions {
                proxy: self.proxy.as_deref(),
                connect_timeout_secs: Some(15),
                max_time_secs: Some(30),
            },
        )
    }

    /// 测试凭据，返回可管理的域名概况。
    pub fn verify(&self) -> Result<String, AppError> {
        let names = match self.account.provider.as_str() {
            "cloudflare" | "cloudflare_global" => {
                let v = self.cf("GET", "/zones?per_page=50", None)?;
                v["result"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|z| z["name"].as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default()
            }
            "tencentcloud" => {
                let v = self.tc3("DescribeDomainList", &json!({ "Limit": 50 }))?;
                v["DomainList"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|d| d["Name"].as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default()
            }
            "dnspod" => {
                let v = self.dnspod("Domain.List", &[("length", "50")])?;
                v["domains"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|d| d["name"].as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default()
            }
            "aliyun" => {
                let v = self.aliyun(&[("Action", "DescribeDomains"), ("PageSize", "50")])?;
                v["Domains"]["Domain"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|d| d["DomainName"].as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default()
            }
            other => {
                return Err(AppError::BadRequest(format!(
                    "不支持的 DNS 服务商: {}",
                    other
                )));
            }
        };
        let names: Vec<String> = names;
        if names.is_empty() {
            return Ok("凭据有效，但账号下还没有可管理的域名".to_string());
        }
        let shown: Vec<&str> = names.iter().take(8).map(String::as_str).collect();
        Ok(format!(
            "凭据有效，可管理 {} 个域名：{}{}",
            names.len(),
            shown.join("、"),
            if names.len() > shown.len() {
                " 等"
            } else {
                ""
            }
        ))
    }

    fn find_zone(&self, fqdn: &str) -> Result<Zone, AppError> {
        let mut last = String::new();
        for cand in zone_candidates(fqdn) {
            match self.lookup_zone(&cand)? {
                ZoneLookup::Found(z) => return Ok(z),
                ZoneLookup::NotHere(why) => last = why,
            }
        }
        Err(AppError::BadRequest(format!(
            "DNS 账号「{}」下没有找到 {} 所属的域名（请确认域名托管在该账号下）{}",
            self.account.name,
            fqdn.trim_start_matches("_acme-challenge."),
            if last.is_empty() {
                String::new()
            } else {
                format!("，最后一次返回: {}", last)
            }
        )))
    }

    fn lookup_zone(&self, cand: &str) -> Result<ZoneLookup, AppError> {
        match self.account.provider.as_str() {
            "cloudflare" | "cloudflare_global" => {
                let v = self.cf(
                    "GET",
                    &format!("/zones?name={}", httpc::url_encode(cand)),
                    None,
                )?;
                Ok(match v["result"].as_array().and_then(|a| a.first()) {
                    Some(z) => ZoneLookup::Found(Zone {
                        name: z["name"].as_str().unwrap_or(cand).to_string(),
                        id: z["id"].as_str().unwrap_or_default().to_string(),
                    }),
                    None => ZoneLookup::NotHere(format!("{} 不在该账号", cand)),
                })
            }
            "tencentcloud" => match self.tc3_raw("DescribeDomain", &json!({ "Domain": cand }))? {
                Ok(v) => Ok(ZoneLookup::Found(Zone {
                    name: v["DomainInfo"]["Domain"]
                        .as_str()
                        .unwrap_or(cand)
                        .to_string(),
                    id: String::new(),
                })),
                Err((code, msg)) if is_auth_error(&code) => Err(AppError::BadRequest(format!(
                    "腾讯云凭据无效或无权限 [{}]: {}",
                    code, msg
                ))),
                Err((code, msg)) => Ok(ZoneLookup::NotHere(format!("[{}] {}", code, msg))),
            },
            "dnspod" => match self.dnspod_raw("Domain.Info", &[("domain", cand)])? {
                Ok(v) => Ok(ZoneLookup::Found(Zone {
                    name: v["domain"]["name"].as_str().unwrap_or(cand).to_string(),
                    id: String::new(),
                })),
                Err((code, msg)) if code.starts_with('-') => Err(AppError::BadRequest(format!(
                    "DNSPod 凭据无效或无权限 [{}]: {}",
                    code, msg
                ))),
                Err((code, msg)) => Ok(ZoneLookup::NotHere(format!("[{}] {}", code, msg))),
            },
            "aliyun" => {
                match self.aliyun_raw(&[("Action", "DescribeDomainInfo"), ("DomainName", cand)])? {
                    Ok(v) => Ok(ZoneLookup::Found(Zone {
                        name: v["DomainName"].as_str().unwrap_or(cand).to_string(),
                        id: String::new(),
                    })),
                    Err((code, msg)) if is_auth_error(&code) => Err(AppError::BadRequest(format!(
                        "阿里云凭据无效或无权限 [{}]: {}",
                        code, msg
                    ))),
                    Err((code, msg)) => Ok(ZoneLookup::NotHere(format!("[{}] {}", code, msg))),
                }
            }
            other => Err(AppError::BadRequest(format!(
                "不支持的 DNS 服务商: {}",
                other
            ))),
        }
    }

    /// 添加 TXT 记录（同名多值共存，通配符与主域名的两条记录互不覆盖）。
    pub fn create_txt(&self, fqdn: &str, value: &str) -> Result<TxtRecordHandle, AppError> {
        let zone = self.find_zone(fqdn)?;
        let sub = relative_name(fqdn, &zone.name);
        let record_id = match self.account.provider.as_str() {
            "cloudflare" | "cloudflare_global" => {
                let body = json!({ "type": "TXT", "name": fqdn, "content": value, "ttl": 120 })
                    .to_string();
                let v = self.cf(
                    "POST",
                    &format!("/zones/{}/dns_records", zone.id),
                    Some(&body),
                )?;
                v["result"]["id"].as_str().unwrap_or_default().to_string()
            }
            "tencentcloud" => {
                let v = self.tc3(
                    "CreateRecord",
                    &json!({
                        "Domain": zone.name,
                        "SubDomain": sub,
                        "RecordType": "TXT",
                        "RecordLine": "默认",
                        "Value": value,
                        "TTL": 600,
                    }),
                )?;
                v["RecordId"]
                    .as_u64()
                    .map(|n| n.to_string())
                    .unwrap_or_default()
            }
            "dnspod" => {
                let v = self.dnspod(
                    "Record.Create",
                    &[
                        ("domain", &zone.name),
                        ("sub_domain", &sub),
                        ("record_type", "TXT"),
                        ("record_line", "默认"),
                        ("value", value),
                        ("ttl", "600"),
                    ],
                )?;
                v["record"]["id"]
                    .as_str()
                    .map(String::from)
                    .or_else(|| v["record"]["id"].as_u64().map(|n| n.to_string()))
                    .unwrap_or_default()
            }
            "aliyun" => {
                let v = self.aliyun(&[
                    ("Action", "AddDomainRecord"),
                    ("DomainName", &zone.name),
                    ("RR", &sub),
                    ("Type", "TXT"),
                    ("Value", value),
                    ("TTL", "600"),
                ])?;
                v["RecordId"].as_str().unwrap_or_default().to_string()
            }
            other => {
                return Err(AppError::BadRequest(format!(
                    "不支持的 DNS 服务商: {}",
                    other
                )));
            }
        };
        if record_id.is_empty() {
            return Err(AppError::BadRequest(format!(
                "DNS 服务商未返回新记录的 ID（{}）",
                fqdn
            )));
        }
        Ok(TxtRecordHandle {
            fqdn: fqdn.to_string(),
            zone: zone.name,
            zone_id: zone.id,
            record_id,
        })
    }

    pub fn delete_txt(&self, h: &TxtRecordHandle) -> Result<(), AppError> {
        match self.account.provider.as_str() {
            "cloudflare" | "cloudflare_global" => {
                self.cf(
                    "DELETE",
                    &format!("/zones/{}/dns_records/{}", h.zone_id, h.record_id),
                    None,
                )?;
            }
            "tencentcloud" => {
                let rid: u64 = h.record_id.parse().unwrap_or_default();
                self.tc3(
                    "DeleteRecord",
                    &json!({ "Domain": h.zone, "RecordId": rid }),
                )?;
            }
            "dnspod" => {
                self.dnspod(
                    "Record.Remove",
                    &[("domain", &h.zone), ("record_id", &h.record_id)],
                )?;
            }
            "aliyun" => {
                self.aliyun(&[("Action", "DeleteDomainRecord"), ("RecordId", &h.record_id)])?;
            }
            other => {
                return Err(AppError::BadRequest(format!(
                    "不支持的 DNS 服务商: {}",
                    other
                )));
            }
        }
        Ok(())
    }

    // ---------- Cloudflare ----------

    fn cf(&self, method: &str, path: &str, body: Option<&str>) -> Result<Value, AppError> {
        let url = format!("https://api.cloudflare.com/client/v4{}", path);
        let bearer;
        let mut headers: Vec<(&str, &str)> = vec![("Content-Type", "application/json")];
        if self.account.provider == "cloudflare" {
            bearer = format!("Bearer {}", self.f("api_token"));
            headers.push(("Authorization", &bearer));
        } else {
            headers.push(("X-Auth-Email", self.f("email")));
            headers.push(("X-Auth-Key", self.f("api_key")));
        }
        let resp = self.http(method, &url, &headers, body)?;
        let v = parse_json(&resp, "Cloudflare API")?;
        if v["success"].as_bool() != Some(true) {
            let errs = v["errors"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|e| format!("[{}] {}", e["code"], e["message"].as_str().unwrap_or("")))
                        .collect::<Vec<_>>()
                        .join("; ")
                })
                .unwrap_or_else(|| resp.body.chars().take(300).collect());
            return Err(AppError::BadRequest(format!(
                "Cloudflare API 返回错误 (HTTP {}): {}",
                resp.status, errs
            )));
        }
        Ok(v)
    }

    // ---------- 腾讯云 API 3.0（TC3-HMAC-SHA256） ----------

    fn tc3(&self, action: &str, payload: &Value) -> Result<Value, AppError> {
        self.tc3_raw(action, payload)?.map_err(|(code, msg)| {
            AppError::BadRequest(format!("腾讯云 DNSPod {} 失败 [{}]: {}", action, code, msg))
        })
    }

    fn tc3_raw(
        &self,
        action: &str,
        payload: &Value,
    ) -> Result<Result<Value, (String, String)>, AppError> {
        let body = payload.to_string();
        let host = "dnspod.tencentcloudapi.com";
        let service = "dnspod";
        let now = Utc::now();
        let timestamp = now.timestamp().to_string();
        let date = now.format("%Y-%m-%d").to_string();
        let content_type = "application/json; charset=utf-8";
        let canonical_request = format!(
            "POST\n/\n\ncontent-type:{}\nhost:{}\nx-tc-action:{}\n\ncontent-type;host;x-tc-action\n{}",
            content_type,
            host,
            action.to_lowercase(),
            hex::encode(Sha256::digest(body.as_bytes()))
        );
        let scope = format!("{}/{}/tc3_request", date, service);
        let string_to_sign = format!(
            "TC3-HMAC-SHA256\n{}\n{}\n{}",
            timestamp,
            scope,
            hex::encode(Sha256::digest(canonical_request.as_bytes()))
        );
        let k_date = hmac_sha256(
            format!("TC3{}", self.f("secret_key")).as_bytes(),
            date.as_bytes(),
        )?;
        let k_service = hmac_sha256(&k_date, service.as_bytes())?;
        let k_signing = hmac_sha256(&k_service, b"tc3_request")?;
        let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);
        let authorization = format!(
            "TC3-HMAC-SHA256 Credential={}/{}, SignedHeaders=content-type;host;x-tc-action, Signature={}",
            self.f("secret_id"),
            scope,
            signature
        );
        let resp = self.http(
            "POST",
            &format!("https://{}/", host),
            &[
                ("Authorization", &authorization),
                ("Content-Type", content_type),
                ("X-TC-Action", action),
                ("X-TC-Timestamp", &timestamp),
                ("X-TC-Version", "2021-03-23"),
            ],
            Some(&body),
        )?;
        let v = parse_json(&resp, "腾讯云 API")?;
        let r = &v["Response"];
        if r["Error"].is_object() {
            return Ok(Err((
                r["Error"]["Code"].as_str().unwrap_or("Unknown").to_string(),
                r["Error"]["Message"].as_str().unwrap_or("").to_string(),
            )));
        }
        Ok(Ok(r.clone()))
    }

    // ---------- DNSPod 旧版 API（dnsapi.cn） ----------

    fn dnspod(&self, action: &str, params: &[(&str, &str)]) -> Result<Value, AppError> {
        self.dnspod_raw(action, params)?.map_err(|(code, msg)| {
            AppError::BadRequest(format!("DNSPod {} 失败 [{}]: {}", action, code, msg))
        })
    }

    fn dnspod_raw(
        &self,
        action: &str,
        params: &[(&str, &str)],
    ) -> Result<Result<Value, (String, String)>, AppError> {
        let login_token = format!("{},{}", self.f("id"), self.f("token"));
        let mut form = format!(
            "login_token={}&format=json",
            httpc::url_encode(&login_token)
        );
        for (k, v) in params {
            form.push_str(&format!("&{}={}", k, httpc::url_encode(v)));
        }
        let resp = self.http(
            "POST",
            &format!("https://dnsapi.cn/{}", action),
            &[
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("User-Agent", "zmpanel/1.0 (acme dns-01)"),
            ],
            Some(&form),
        )?;
        let v = parse_json(&resp, "DNSPod API")?;
        let code = match &v["status"]["code"] {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        if code != "1" {
            return Ok(Err((
                code,
                v["status"]["message"].as_str().unwrap_or("").to_string(),
            )));
        }
        Ok(Ok(v))
    }

    // ---------- 阿里云 OpenAPI V3（ACS3-HMAC-SHA256） ----------

    fn aliyun(&self, params: &[(&str, &str)]) -> Result<Value, AppError> {
        let action = params
            .iter()
            .find(|(k, _)| *k == "Action")
            .map(|(_, v)| *v)
            .unwrap_or("");
        self.aliyun_raw(params)?.map_err(|(code, msg)| {
            AppError::BadRequest(format!("阿里云 DNS {} 失败 [{}]: {}", action, code, msg))
        })
    }

    fn aliyun_raw(
        &self,
        params: &[(&str, &str)],
    ) -> Result<Result<Value, (String, String)>, AppError> {
        let host = "alidns.aliyuncs.com";
        let mut action = "";
        let mut query: Vec<(String, String)> = Vec::new();
        for &(k, v) in params {
            if k == "Action" {
                action = v;
            } else {
                query.push((httpc::url_encode(k), httpc::url_encode(v)));
            }
        }
        query.sort();
        let canonical_query = query
            .iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect::<Vec<_>>()
            .join("&");
        let date = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let nonce = uuid::Uuid::new_v4().to_string();
        let empty_hash = hex::encode(Sha256::digest(b""));
        let signed_headers =
            "host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version";
        let canonical_request = format!(
            "POST\n/\n{}\nhost:{}\nx-acs-action:{}\nx-acs-content-sha256:{}\nx-acs-date:{}\nx-acs-signature-nonce:{}\nx-acs-version:2015-01-09\n\n{}\n{}",
            canonical_query, host, action, empty_hash, date, nonce, signed_headers, empty_hash
        );
        let string_to_sign = format!(
            "ACS3-HMAC-SHA256\n{}",
            hex::encode(Sha256::digest(canonical_request.as_bytes()))
        );
        let signature = hex::encode(hmac_sha256(
            self.f("access_key_secret").as_bytes(),
            string_to_sign.as_bytes(),
        )?);
        let authorization = format!(
            "ACS3-HMAC-SHA256 Credential={},SignedHeaders={},Signature={}",
            self.f("access_key_id"),
            signed_headers,
            signature
        );
        let url = if canonical_query.is_empty() {
            format!("https://{}/", host)
        } else {
            format!("https://{}/?{}", host, canonical_query)
        };
        let resp = self.http(
            "POST",
            &url,
            &[
                ("x-acs-action", action),
                ("x-acs-version", "2015-01-09"),
                ("x-acs-date", &date),
                ("x-acs-signature-nonce", &nonce),
                ("x-acs-content-sha256", &empty_hash),
                ("Authorization", &authorization),
            ],
            Some(""),
        )?;
        let v = parse_json(&resp, "阿里云 API")?;
        if resp.status >= 400 || v["Code"].is_string() {
            return Ok(Err((
                v["Code"].as_str().unwrap_or("Unknown").to_string(),
                v["Message"].as_str().unwrap_or("").to_string(),
            )));
        }
        Ok(Ok(v))
    }
}

/// 凭据或权限类错误：继续尝试其他候选区域没有意义，直接报给用户。
fn is_auth_error(code: &str) -> bool {
    let c = code.to_ascii_lowercase();
    c.starts_with("authfailure")
        || c.starts_with("unauthorized")
        || c.contains("accesskey")
        || c.contains("signature")
        || c.contains("forbidden")
        || c.starts_with("requestlimitexceeded")
        || c.starts_with("throttling")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zone_candidates_cover_multi_label_suffixes() {
        assert_eq!(
            zone_candidates("_acme-challenge.a.example.com.cn"),
            vec!["a.example.com.cn", "example.com.cn", "com.cn"]
        );
        assert_eq!(
            zone_candidates("_acme-challenge.example.com"),
            vec!["example.com"]
        );
        assert_eq!(
            relative_name("_acme-challenge.a.example.com.cn", "example.com.cn"),
            "_acme-challenge.a"
        );
        assert_eq!(relative_name("example.com", "example.com"), "@");
    }

    #[test]
    fn legacy_credentials_are_split_into_fields() {
        let (p, m) = legacy_credentials_to_fields("dnspod", "{\"token\":\"12345, abc\"}").unwrap();
        assert_eq!(p, "dnspod");
        assert_eq!(m["id"], "12345");
        assert_eq!(m["token"], "abc");

        let (p, m) = legacy_credentials_to_fields("tencent", "AKIDxx:secret").unwrap();
        assert_eq!(p, "tencentcloud");
        assert_eq!(m["secret_id"], "AKIDxx");

        let (p, m) =
            legacy_credentials_to_fields("cloudflare", "{\"token\":\"cf-token\"}").unwrap();
        assert_eq!(p, "cloudflare");
        assert_eq!(m["api_token"], "cf-token");

        assert!(legacy_credentials_to_fields("aliyun", "only-one-part").is_none());
        assert!(legacy_credentials_to_fields("unknown", "a,b").is_none());
    }

    #[test]
    fn merge_keeps_old_secret_and_redact_hides_it() {
        let mut old = BTreeMap::new();
        old.insert("secret_id".to_string(), "AKID1".to_string());
        old.insert("secret_key".to_string(), "s3cret".to_string());
        let mut incoming = BTreeMap::new();
        incoming.insert("secret_id".to_string(), " AKID2 ".to_string());
        incoming.insert("secret_key".to_string(), String::new());
        let merged = merge_fields("tencentcloud", &incoming, Some(&old)).unwrap();
        assert_eq!(merged["secret_id"], "AKID2");
        assert_eq!(merged["secret_key"], "s3cret");
        assert!(merge_fields("tencentcloud", &incoming, None).is_err());

        let acc = DnsAccount {
            id: "a".into(),
            name: "n".into(),
            provider: "tencentcloud".into(),
            fields: merged,
            configured: vec![],
            created_at: 0,
            updated_at: 0,
        };
        let r = redact(&acc);
        assert_eq!(r.fields["secret_key"], "");
        assert_eq!(r.fields["secret_id"], "AKID2");
        assert_eq!(r.configured, vec!["secret_id", "secret_key"]);
    }
}
