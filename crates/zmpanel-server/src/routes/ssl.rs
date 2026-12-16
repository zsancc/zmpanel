use axum::{
    Json,
    extract::{Path, Query, State},
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zmpanel_core::{
    AcmeSettings, ApiResponse, AppError, DnsAccount, DnsProviderInfo, EabCredential,
    ManualDnsCheck, ManualDnsRecord, SslCertificate,
};

use crate::acme::{self, IssueMode, SiteBinding};
use crate::auth::AuthUser;
use crate::dns_providers::{self, DnsClient};
use crate::error::ServerResult;
use crate::ssl::{self, AcmeCertSpec};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct ImportCertRequest {
    pub name: Option<String>,
    pub cert_pem: String,
    pub key_pem: String,
    pub renew_hook: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SelfSignedRequest {
    pub name: Option<String>,
    pub domains: Vec<String>,
    pub valid_days: Option<u32>,
    pub renew_hook: Option<String>,
}

/// 新建 / 修改 ACME 证书。DNS 验证二选一：`dns_provider = "manual"`（手动 TXT）或 `dns_account_id`。
#[derive(Debug, Deserialize)]
pub struct AcmeCertRequest {
    pub name: Option<String>,
    pub domains: Vec<String>,
    /// letsencrypt / letsencrypt_staging / zerossl / google / custom
    pub provider: Option<String>,
    pub acme_directory: Option<String>,
    /// http01 / dns01
    pub challenge_type: Option<String>,
    pub dns_provider: Option<String>,
    pub dns_account_id: Option<String>,
    pub auto_renew: Option<bool>,
    pub renew_hook: Option<String>,
    /// 保存后立即在后台签发（手动 DNS 方式忽略此项）
    pub issue_now: Option<bool>,
    /// 签发成功后自动绑定到该网站
    pub bind_site_id: Option<String>,
    pub bind_force_https: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ManualCompleteRequest {
    #[serde(default)]
    pub force: bool,
    pub bind_site_id: Option<String>,
    pub bind_force_https: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct DnsAccountRequest {
    pub id: Option<String>,
    pub name: String,
    pub provider: String,
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EabEntryView {
    /// zerossl / google / 自定义目录地址
    pub key: String,
    pub kid: String,
    /// 读取时恒为空；保存时留空表示沿用已保存的值
    #[serde(default)]
    pub hmac_key: String,
    #[serde(default)]
    pub has_hmac: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AcmeSettingsView {
    pub email: String,
    #[serde(default)]
    pub use_proxy: bool,
    #[serde(default)]
    pub eab: Vec<EabEntryView>,
}

#[derive(Debug, Serialize)]
pub struct CertPemExport {
    pub cert_pem: String,
    pub key_pem: String,
}

#[derive(Debug, Deserialize)]
pub struct AcmeLogsQuery {
    pub lines: Option<usize>,
}

fn internal<E: std::fmt::Display>(e: E) -> AppError {
    AppError::Internal(e.to_string())
}

/// 填充运行时字段：是否正在签发、待添加的手动 TXT 记录。
fn decorate(state: &AppState, mut cert: SslCertificate) -> SslCertificate {
    cert.issuing = state.acme_jobs.is_running(&cert.id);
    if acme::is_manual_dns(&cert) {
        cert.manual_records = acme::manual_pending_records(state, &cert.id);
    }
    cert
}

fn load_cert(state: &AppState, id: &str) -> Result<SslCertificate, AppError> {
    state
        .db
        .get_ssl_cert(id)
        .map_err(internal)?
        .ok_or_else(|| AppError::NotFound("证书不存在".to_string()))
}

fn load_acme_cert(state: &AppState, id: &str) -> Result<SslCertificate, AppError> {
    let cert = load_cert(state, id)?;
    if cert.provider == "manual" || cert.provider == "self_signed" {
        return Err(AppError::BadRequest(
            "手动导入的证书或自签名证书不支持 ACME 签发".to_string(),
        ));
    }
    Ok(cert)
}

fn site_binding(
    state: &AppState,
    site_id: Option<String>,
    force_https: Option<bool>,
) -> Result<Option<SiteBinding>, AppError> {
    let Some(site_id) = site_id.filter(|s| !s.trim().is_empty()) else {
        return Ok(None);
    };
    let site = state
        .db
        .get_website(&site_id)
        .map_err(internal)?
        .ok_or_else(|| AppError::BadRequest("要绑定的网站不存在".into()))?;
    if site.custom_nginx.is_some() {
        return Err(AppError::Conflict(
            "站点使用自定义 Nginx 配置，请手动绑定或重置后申请".into(),
        ));
    }
    Ok(Some(SiteBinding {
        previous_cert: site.ssl_cert_id,
        site_id,
        force_https: force_https.unwrap_or(true),
    }))
}

/// 把请求转成经过校验的申请参数；DNS 账号方式会确认账号存在并记录其服务商。
fn build_spec(state: &AppState, p: &AcmeCertRequest) -> Result<AcmeCertSpec, AppError> {
    let challenge_type = p
        .challenge_type
        .clone()
        .unwrap_or_else(|| "http01".to_string());
    let manual = p.dns_provider.as_deref() == Some(dns_providers::MANUAL);
    let mut dns_provider = None;
    let mut dns_account_id = None;
    if challenge_type == "dns01" {
        if manual {
            dns_provider = Some(dns_providers::MANUAL.to_string());
        } else if let Some(id) = p.dns_account_id.as_deref().filter(|s| !s.trim().is_empty()) {
            let account = state
                .db
                .get_dns_account(id)
                .map_err(internal)?
                .ok_or_else(|| AppError::BadRequest("所选 DNS 账号不存在".to_string()))?;
            dns_provider = Some(account.provider);
            dns_account_id = Some(account.id);
        }
    }
    AcmeCertSpec {
        name: p.name.clone().unwrap_or_default(),
        domains: p.domains.clone(),
        provider: p
            .provider
            .clone()
            .unwrap_or_else(|| "letsencrypt".to_string()),
        acme_directory: p.acme_directory.clone().unwrap_or_default(),
        challenge_type,
        dns_provider,
        dns_account_id,
        auto_renew: p.auto_renew.unwrap_or(true),
        renew_hook: p.renew_hook.clone().unwrap_or_default(),
    }
    .validated()
}

pub async fn get_acme_logs(
    State(state): State<AppState>,
    _auth: AuthUser,
    Query(q): Query<AcmeLogsQuery>,
) -> ServerResult<Json<ApiResponse<String>>> {
    let data_dir = state.config_snapshot().data_dir;
    let lines = q.lines.unwrap_or(200);
    let txt = tokio::task::spawn_blocking(move || acme::read_acme_logs(&data_dir, None, lines))
        .await
        .map_err(internal)?;
    Ok(Json(ApiResponse::success(txt)))
}

pub async fn get_cert_logs(
    State(state): State<AppState>,
    _auth: AuthUser,
    Path(id): Path<String>,
    Query(q): Query<AcmeLogsQuery>,
) -> ServerResult<Json<ApiResponse<String>>> {
    let data_dir = state.config_snapshot().data_dir;
    let lines = q.lines.unwrap_or(200);
    let txt =
        tokio::task::spawn_blocking(move || acme::read_acme_logs(&data_dir, Some(&id), lines))
            .await
            .map_err(internal)?;
    Ok(Json(ApiResponse::success(txt)))
}

pub async fn list_certs(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> ServerResult<Json<ApiResponse<Vec<SslCertificate>>>> {
    let certs = state
        .db
        .list_ssl_certs()?
        .into_iter()
        .map(|c| decorate(&state, c))
        .collect();
    Ok(Json(ApiResponse::success(certs)))
}

pub async fn import_cert(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<ImportCertRequest>,
) -> ServerResult<Json<ApiResponse<SslCertificate>>> {
    let ssl_dir = state.config_snapshot().ssl_dir();
    let name = payload.name.unwrap_or_default();
    let hook = payload.renew_hook.unwrap_or_default();
    let cert = tokio::task::spawn_blocking(move || {
        ssl::import_manual_certificate(&ssl_dir, &name, &payload.cert_pem, &payload.key_pem, &hook)
    })
    .await
    .map_err(internal)??;

    state.db.upsert_ssl_cert(&cert)?;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "ssl.import",
        &cert.name,
        &format!("域名: {}", cert.domains.join(", ")),
    );
    Ok(Json(ApiResponse::success(cert)))
}

pub async fn generate_self_signed(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<SelfSignedRequest>,
) -> ServerResult<Json<ApiResponse<SslCertificate>>> {
    let ssl_dir = state.config_snapshot().ssl_dir();
    let name = payload.name.unwrap_or_default();
    let days = payload.valid_days.unwrap_or(365);
    let hook = payload.renew_hook.unwrap_or_default();
    let cert = tokio::task::spawn_blocking(move || {
        ssl::generate_self_signed_certificate(&ssl_dir, &name, &payload.domains, days, &hook)
    })
    .await
    .map_err(internal)??;

    state.db.upsert_ssl_cert(&cert)?;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "ssl.self_signed",
        &cert.name,
        &format!("签发自签名证书 ({} 天)", days),
    );
    Ok(Json(ApiResponse::success(cert)))
}

pub async fn create_acme_cert(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<AcmeCertRequest>,
) -> ServerResult<Json<ApiResponse<SslCertificate>>> {
    let spec = build_spec(&state, &payload)?;
    let binding = site_binding(
        &state,
        payload.bind_site_id.clone(),
        payload.bind_force_https,
    )?;
    let cert = ssl::new_acme_certificate(&state.config_snapshot().ssl_dir(), spec);
    state.db.upsert_ssl_cert(&cert)?;
    if let Some(target) = &binding {
        state.db.set_setting(
            &format!("acme_site_{}", cert.id),
            &serde_json::to_string(target).map_err(internal)?,
        )?;
    }
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "ssl.acme_create",
        &cert.name,
        &format!(
            "{} / {} / {}",
            cert.provider,
            cert.challenge_type,
            cert.domains.join(", ")
        ),
    );
    if payload.issue_now.unwrap_or(false) && !acme::is_manual_dns(&cert) {
        acme::start_issue_job(
            &state,
            &cert.id,
            IssueMode::Auto,
            binding,
            (auth.user.username.clone(), auth.client_ip.clone()),
        )?;
    }
    Ok(Json(ApiResponse::success(decorate(&state, cert))))
}

pub async fn update_acme_cert(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    Json(payload): Json<AcmeCertRequest>,
) -> ServerResult<Json<ApiResponse<SslCertificate>>> {
    let mut cert = load_acme_cert(&state, &id)?;
    if state.acme_jobs.is_running(&id) {
        return Err(AppError::BadRequest("证书正在签发中，请等待完成后再修改".to_string()).into());
    }
    let spec = build_spec(&state, &payload)?;
    let order_changed = spec.domains != cert.domains
        || spec.provider != cert.provider
        || spec.acme_directory != cert.acme_directory
        || spec.challenge_type != cert.challenge_type
        || spec.dns_provider != cert.dns_provider;
    spec.apply_to(&mut cert);
    if order_changed {
        acme::manual_cancel(&state, &cert.id)?;
    }
    state.db.upsert_ssl_cert(&cert)?;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "ssl.acme_update",
        &cert.name,
        &format!(
            "{} / {} / {}",
            cert.provider,
            cert.challenge_type,
            cert.domains.join(", ")
        ),
    );
    if payload.issue_now.unwrap_or(false) && !acme::is_manual_dns(&cert) {
        let binding = site_binding(
            &state,
            payload.bind_site_id.clone(),
            payload.bind_force_https,
        )?;
        acme::start_issue_job(
            &state,
            &cert.id,
            IssueMode::Auto,
            binding,
            (auth.user.username.clone(), auth.client_ip.clone()),
        )?;
    }
    Ok(Json(ApiResponse::success(decorate(&state, cert))))
}

/// 后台签发 / 续期（HTTP-01 与 DNS API 方式）。立即返回，前端轮询证书列表与日志。
pub async fn renew_cert(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ServerResult<Json<ApiResponse<SslCertificate>>> {
    let cert = load_acme_cert(&state, &id)?;
    if acme::is_manual_dns(&cert) {
        return Err(AppError::BadRequest(
            "手动 DNS 验证的证书请点「获取 TXT 记录」按步骤完成签发".to_string(),
        )
        .into());
    }
    acme::start_issue_job(
        &state,
        &id,
        IssueMode::Auto,
        None,
        (auth.user.username.clone(), auth.client_ip.clone()),
    )?;
    Ok(Json(ApiResponse::success(decorate(&state, cert))))
}

pub async fn manual_prepare(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ServerResult<Json<ApiResponse<Vec<ManualDnsRecord>>>> {
    let cert = load_acme_cert(&state, &id)?;
    let guard = state
        .acme_jobs
        .try_begin(&id, None)
        .ok_or_else(|| AppError::Conflict("正在准备或签发该证书，请稍候".into()))?;
    let st = state.clone();
    let records = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        acme::manual_prepare(&st, &cert)
    })
    .await
    .map_err(internal)??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "ssl.manual_prepare",
        &id,
        &format!("生成 {} 条待添加的 TXT 记录", records.len()),
    );
    Ok(Json(ApiResponse::success(records)))
}

pub async fn manual_check(
    State(state): State<AppState>,
    _auth: AuthUser,
    Path(id): Path<String>,
) -> ServerResult<Json<ApiResponse<Vec<ManualDnsCheck>>>> {
    let st = state.clone();
    let checks = tokio::task::spawn_blocking(move || acme::manual_check(&st, &id))
        .await
        .map_err(internal)??;
    Ok(Json(ApiResponse::success(checks)))
}

pub async fn manual_complete(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
    Json(payload): Json<ManualCompleteRequest>,
) -> ServerResult<Json<ApiResponse<SslCertificate>>> {
    let cert = load_acme_cert(&state, &id)?;
    if !acme::is_manual_dns(&cert) {
        return Err(AppError::BadRequest("该证书不是手动 DNS 验证方式".to_string()).into());
    }
    if !acme::has_manual_pending(&state, &id) {
        return Err(AppError::BadRequest("请先获取需要添加的 TXT 记录".to_string()).into());
    }
    let binding = site_binding(&state, payload.bind_site_id, payload.bind_force_https)?;
    acme::start_issue_job(
        &state,
        &id,
        IssueMode::ManualComplete {
            force: payload.force,
        },
        binding,
        (auth.user.username.clone(), auth.client_ip.clone()),
    )?;
    Ok(Json(ApiResponse::success(decorate(&state, cert))))
}

pub async fn manual_cancel(
    State(state): State<AppState>,
    _auth: AuthUser,
    Path(id): Path<String>,
) -> ServerResult<Json<ApiResponse<bool>>> {
    acme::manual_cancel(&state, &id)?;
    Ok(Json(ApiResponse::success(true)))
}

pub async fn export_cert(
    State(state): State<AppState>,
    _auth: AuthUser,
    Path(id): Path<String>,
) -> ServerResult<Json<ApiResponse<CertPemExport>>> {
    let cert = load_cert(&state, &id)?;
    let (cert_pem, key_pem) = ssl::read_cert_files(&cert)?;
    Ok(Json(ApiResponse::success(CertPemExport {
        cert_pem,
        key_pem,
    })))
}

pub async fn delete_cert(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ServerResult<Json<ApiResponse<bool>>> {
    if state.acme_jobs.is_running(&id) {
        return Err(AppError::BadRequest("证书正在签发中，请等待完成后再删除".to_string()).into());
    }
    load_cert(&state, &id)?;
    let bound_sites: Vec<String> = state
        .db
        .list_websites()?
        .into_iter()
        .filter(|s| s.ssl_cert_id.as_deref() == Some(id.as_str()))
        .map(|s| s.name)
        .collect();
    if !bound_sites.is_empty() {
        return Err(AppError::BadRequest(format!(
            "无法删除证书：正被网站「{}」绑定使用，请先在网站管理中解绑或更换证书",
            bound_sites.join("、")
        ))
        .into());
    }
    let panel_tls_cfg = crate::panel_tls::load_tls_config(&state.db);
    if panel_tls_cfg.enabled
        && panel_tls_cfg.mode == "ssl_cert"
        && panel_tls_cfg.ssl_cert_id.as_deref() == Some(id.as_str())
    {
        return Err(AppError::BadRequest(
            "无法删除证书：正被「面板原生 HTTPS」绑定使用，请先前往系统设置更换证书或关闭面板 HTTPS"
                .to_string(),
        )
        .into());
    }

    let folder = state.config_snapshot().ssl_dir().join(&id);
    if folder.is_dir() {
        std::fs::remove_dir_all(&folder)
            .map_err(|e| AppError::Forbidden(format!("删除证书文件失败: {}", e)))?;
    }
    acme::manual_cancel(&state, &id)?;
    state.db.delete_setting(&format!("acme_site_{id}"))?;
    state.db.delete_ssl_cert(&id)?;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "ssl.delete",
        &id,
        "删除 SSL 证书及密钥文件",
    );
    Ok(Json(ApiResponse::success(true)))
}

// ---------- DNS API 账号 ----------

pub async fn list_dns_providers(
    _auth: AuthUser,
) -> ServerResult<Json<ApiResponse<Vec<DnsProviderInfo>>>> {
    Ok(Json(ApiResponse::success(dns_providers::catalog())))
}

pub async fn list_dns_accounts(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> ServerResult<Json<ApiResponse<Vec<DnsAccount>>>> {
    let list = state
        .db
        .list_dns_accounts()?
        .iter()
        .map(dns_providers::redact)
        .collect();
    Ok(Json(ApiResponse::success(list)))
}

/// 把请求合并成完整账号：编辑时密钥字段留空表示沿用已保存的值。
fn account_from_request(state: &AppState, p: DnsAccountRequest) -> Result<DnsAccount, AppError> {
    let existing = match p.id.as_deref().filter(|s| !s.is_empty()) {
        Some(id) => Some(
            state
                .db
                .get_dns_account(id)
                .map_err(internal)?
                .ok_or_else(|| AppError::NotFound("DNS 账号不存在".to_string()))?,
        ),
        None => None,
    };
    let reuse = existing.as_ref().filter(|e| e.provider == p.provider);
    let fields = dns_providers::merge_fields(&p.provider, &p.fields, reuse.map(|e| &e.fields))?;
    let now = Utc::now().timestamp();
    let name = p.name.trim().to_string();
    let info = dns_providers::find_provider(&p.provider)
        .ok_or_else(|| AppError::BadRequest(format!("不支持的 DNS 服务商: {}", p.provider)))?;
    Ok(DnsAccount {
        id: existing
            .as_ref()
            .map(|e| e.id.clone())
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
        name: if name.is_empty() { info.name } else { name },
        provider: p.provider,
        fields,
        configured: Vec::new(),
        created_at: existing.as_ref().map(|e| e.created_at).unwrap_or(now),
        updated_at: now,
    })
}

pub async fn upsert_dns_account(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<DnsAccountRequest>,
) -> ServerResult<Json<ApiResponse<DnsAccount>>> {
    let account = account_from_request(&state, payload)?;
    state.db.upsert_dns_account(&account)?;
    // 已关联该账号的证书同步更新服务商标识（账号切换了服务商时）
    for mut c in state.db.list_ssl_certs()? {
        if c.dns_account_id.as_deref() == Some(account.id.as_str())
            && c.dns_provider.as_deref() != Some(account.provider.as_str())
        {
            c.dns_provider = Some(account.provider.clone());
            state.db.upsert_ssl_cert(&c)?;
        }
    }
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "ssl.dns_account_save",
        &account.name,
        &account.provider,
    );
    Ok(Json(ApiResponse::success(dns_providers::redact(&account))))
}

pub async fn delete_dns_account(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ServerResult<Json<ApiResponse<bool>>> {
    let users: Vec<String> = state
        .db
        .list_ssl_certs()?
        .into_iter()
        .filter(|c| c.dns_account_id.as_deref() == Some(id.as_str()))
        .map(|c| c.name)
        .collect();
    if !users.is_empty() {
        return Err(AppError::BadRequest(format!(
            "该 DNS 账号正被证书「{}」使用，请先修改这些证书的验证方式",
            users.join("、")
        ))
        .into());
    }
    state.db.delete_dns_account(&id)?;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "ssl.dns_account_delete",
        &id,
        "删除 DNS API 账号",
    );
    Ok(Json(ApiResponse::success(true)))
}

/// 测试账号凭据（可以是尚未保存的表单内容）。
pub async fn test_dns_account(
    State(state): State<AppState>,
    _auth: AuthUser,
    Json(payload): Json<DnsAccountRequest>,
) -> ServerResult<Json<ApiResponse<String>>> {
    let account = account_from_request(&state, payload)?;
    let settings = acme::load_acme_settings(&state.db);
    let proxy = settings
        .use_proxy
        .then(|| crate::updater::load_proxy_config(&state.db).http_proxy);
    let msg =
        tokio::task::spawn_blocking(move || DnsClient::new(&account, proxy.as_deref())?.verify())
            .await
            .map_err(internal)??;
    Ok(Json(ApiResponse::success(msg)))
}

// ---------- ACME 账户设置 ----------

fn settings_view(s: &AcmeSettings) -> AcmeSettingsView {
    AcmeSettingsView {
        email: s.email.clone(),
        use_proxy: s.use_proxy,
        eab: s
            .eab
            .iter()
            .map(|(k, v)| EabEntryView {
                key: k.clone(),
                kid: v.kid.clone(),
                hmac_key: String::new(),
                has_hmac: !v.hmac_key.is_empty(),
            })
            .collect(),
    }
}

pub async fn get_acme_settings(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> ServerResult<Json<ApiResponse<AcmeSettingsView>>> {
    Ok(Json(ApiResponse::success(settings_view(
        &acme::load_acme_settings(&state.db),
    ))))
}

pub async fn save_acme_settings(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<AcmeSettingsView>,
) -> ServerResult<Json<ApiResponse<AcmeSettingsView>>> {
    let email = payload.email.trim().to_string();
    if !email.is_empty()
        && (!email.contains('@') || email.chars().any(|c| c.is_whitespace() || c.is_control()))
    {
        return Err(AppError::BadRequest("邮箱格式不正确".to_string()).into());
    }
    let old = acme::load_acme_settings(&state.db);
    let mut eab = BTreeMap::new();
    for e in payload.eab {
        let key = e.key.trim().to_string();
        let kid = e.kid.trim().to_string();
        if key.is_empty() || kid.is_empty() {
            continue; // Key ID 留空即删除该条
        }
        let hmac_key = match e.hmac_key.trim() {
            "" => old
                .eab
                .get(&key)
                .filter(|o| o.kid == kid)
                .map(|o| o.hmac_key.clone())
                .ok_or_else(|| AppError::BadRequest(format!("请填写 {} 的 EAB HMAC Key", key)))?,
            v => v.to_string(),
        };
        eab.insert(key, EabCredential { kid, hmac_key });
    }
    let settings = AcmeSettings {
        email,
        eab,
        use_proxy: payload.use_proxy,
    };
    acme::save_acme_settings(&state.db, &settings)?;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "ssl.acme_settings",
        "acme",
        &format!("EAB {} 条, 代理 {}", settings.eab.len(), settings.use_proxy),
    );
    Ok(Json(ApiResponse::success(settings_view(&settings))))
}
