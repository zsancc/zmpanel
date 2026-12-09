use axum::{
    Json,
    extract::{Path, Query, State},
};
use serde::{Deserialize, Serialize};
use zmpanel_core::{ApiResponse, AppError, SslCertificate};

use crate::acme;
use crate::auth::AuthUser;
use crate::error::ServerResult;
use crate::ssl;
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

#[derive(Debug, Deserialize)]
pub struct AcmeCreateRequest {
    pub name: Option<String>,
    pub domains: Vec<String>,
    pub provider: Option<String>,       // letsencrypt / letsencrypt_staging / zerossl
    pub challenge_type: Option<String>, // http01 / dns01
    pub dns_provider: Option<String>,
    pub dns_credentials_json: Option<String>,
    pub auto_renew: Option<bool>,
    pub renew_hook: Option<String>,
    pub issue_now: Option<bool>,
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

pub async fn get_acme_logs(
    State(state): State<AppState>,
    _auth: AuthUser,
    Query(q): Query<AcmeLogsQuery>,
) -> ServerResult<Json<ApiResponse<String>>> {
    let data_dir = state.config_snapshot().data_dir;
    let lines = q.lines.unwrap_or(200);
    let txt = tokio::task::spawn_blocking(move || acme::read_acme_logs(&data_dir, None, lines))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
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
    let txt = tokio::task::spawn_blocking(move || acme::read_acme_logs(&data_dir, Some(&id), lines))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(Json(ApiResponse::success(txt)))
}

pub async fn list_certs(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> ServerResult<Json<ApiResponse<Vec<SslCertificate>>>> {
    let certs = state.db.list_ssl_certs()?;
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
    .map_err(|e| AppError::Internal(e.to_string()))??;

    state.db.upsert_ssl_cert(&cert, None)?;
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
    .map_err(|e| AppError::Internal(e.to_string()))??;

    state.db.upsert_ssl_cert(&cert, None)?;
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
    Json(payload): Json<AcmeCreateRequest>,
) -> ServerResult<Json<ApiResponse<SslCertificate>>> {
    let cfg_snap = state.config_snapshot();
    let ssl_dir = cfg_snap.ssl_dir();
    let data_dir = cfg_snap.data_dir;
    let name = payload.name.unwrap_or_default();
    let provider = payload
        .provider
        .unwrap_or_else(|| "letsencrypt".to_string());
    let challenge = payload
        .challenge_type
        .unwrap_or_else(|| "dns01".to_string());
    let auto_renew = payload.auto_renew.unwrap_or(true);
    let hook = payload.renew_hook.unwrap_or_default();
    let dns_provider = payload.dns_provider.clone();
    let issue_now = payload.issue_now.unwrap_or(false);
    let creds_clone = payload.dns_credentials_json.clone();

    let cert = tokio::task::spawn_blocking(move || -> Result<SslCertificate, AppError> {
        let mut c = ssl::create_acme_certificate_record(
            &ssl_dir,
            &name,
            &payload.domains,
            &provider,
            &challenge,
            dns_provider,
            auto_renew,
            &hook,
        )?;
        if issue_now {
            match acme::issue_or_renew_acme_cert(&data_dir, &mut c, creds_clone.as_deref()) {
                Ok(msg) => c.last_renew_status = msg,
                Err(err) => {
                    c.last_renew_status = format!("首次签发未通过（配置已保存，可点「立即签发」重试）: {}", err);
                }
            }
        }
        Ok(c)
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;

    state
        .db
        .upsert_ssl_cert(&cert, payload.dns_credentials_json.as_deref())?;
    if issue_now && std::path::Path::new(&cert.cert_path).is_file() {
        let st = state.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let _ = crate::websites::reconcile_all_nginx_configs(&st);
            let _ = st.tls.reload_from_db(&st.db, &st.config_snapshot().data_dir);
        })
        .await;
    }
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "ssl.acme_create",
        &cert.name,
        &format!("{} / {} ({})", cert.provider, cert.challenge_type, cert.last_renew_status),
    );
    Ok(Json(ApiResponse::success(cert)))
}

pub async fn renew_cert(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<String>,
) -> ServerResult<Json<ApiResponse<SslCertificate>>> {
    let mut cert = state
        .db
        .get_ssl_cert(&id)?
        .ok_or_else(|| AppError::NotFound("证书不存在".to_string()))?;
    if cert.provider == "manual" || cert.provider == "self_signed" {
        return Err(AppError::BadRequest(
            "手动导入证书或自签名证书不支持 ACME 在线续期".to_string(),
        )
        .into());
    }
    let creds = state.db.get_ssl_cert_credentials(&id)?;
    let data_dir = state.config_snapshot().data_dir;

    let res = tokio::task::spawn_blocking(move || {
        let outcome = acme::issue_or_renew_acme_cert(&data_dir, &mut cert, creds.as_deref());
        (cert, outcome)
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))?;

    let (mut updated_cert, outcome) = res;
    match outcome {
        Ok(msg) => {
            state.db.upsert_ssl_cert(&updated_cert, None)?;
            let st = state.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = crate::websites::reconcile_all_nginx_configs(&st);
                let _ = st.tls.reload_from_db(&st.db, &st.config_snapshot().data_dir);
            })
            .await;
            let _ = state.db.write_audit(
                &auth.user.username,
                &auth.client_ip,
                "ssl.acme_renew",
                &updated_cert.name,
                &msg,
            );
            Ok(Json(ApiResponse::success(updated_cert)))
        }
        Err(err) => {
            updated_cert.last_renew_status = format!("签发/续期失败: {}", err);
            updated_cert.updated_at = chrono::Utc::now().timestamp();
            let _ = state.db.upsert_ssl_cert(&updated_cert, None);
            Err(err.into())
        }
    }
}

pub async fn export_cert(
    State(state): State<AppState>,
    _auth: AuthUser,
    Path(id): Path<String>,
) -> ServerResult<Json<ApiResponse<CertPemExport>>> {
    let cert = state
        .db
        .get_ssl_cert(&id)?
        .ok_or_else(|| AppError::NotFound("证书不存在".to_string()))?;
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
        let _ = std::fs::remove_dir_all(folder);
    }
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
