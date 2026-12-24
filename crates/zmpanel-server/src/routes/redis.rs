use axum::{
    Json,
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderValue, StatusCode, header},
    response::Response,
};
use serde::Deserialize;
use tokio_util::io::ReaderStream;
use zmpanel_core::{ApiResponse, AppError};

use crate::auth::AuthUser;
use crate::error::ServerResult;
use crate::redis_admin::{
    self, RedisBackupFile, RedisKeyDetail, RedisOverview, RedisScanResult, RedisSetKeyRequest,
    RedisSettingsRequest,
};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct ControlRequest {
    pub action: String,
}

#[derive(Debug, Deserialize)]
pub struct ScanQuery {
    #[serde(default)]
    pub db: u8,
    #[serde(default)]
    pub pattern: String,
    #[serde(default)]
    pub cursor: String,
    #[serde(default = "default_count")]
    pub count: usize,
}

fn default_count() -> usize {
    50
}

#[derive(Debug, Deserialize)]
pub struct KeyQuery {
    #[serde(default)]
    pub db: u8,
    pub key: String,
}

#[derive(Debug, Deserialize)]
pub struct FlushDbRequest {
    pub db: u8,
}

pub async fn overview(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> ServerResult<Json<ApiResponse<RedisOverview>>> {
    let data_dir = state.config_snapshot().data_dir.clone();
    let info = tokio::task::spawn_blocking(move || redis_admin::get_overview(&data_dir))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(Json(ApiResponse::success(info)))
}

pub async fn update_settings(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<RedisSettingsRequest>,
) -> ServerResult<Json<ApiResponse<String>>> {
    // Never log passwords in audit logs.
    let summary = format!(
        "bind={}, port={}, maxmemory={}MB, policy={}, appendonly={}, pw_mode={}",
        payload.bind,
        payload.port,
        payload.maxmemory_mb,
        payload.maxmemory_policy,
        payload.appendonly,
        payload.password_mode
    );
    let msg = tokio::task::spawn_blocking(move || redis_admin::apply_native_settings(&payload))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.redis_settings",
        "redis.conf",
        &summary,
    );
    Ok(Json(ApiResponse::success(msg)))
}

pub async fn control(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<ControlRequest>,
) -> ServerResult<Json<ApiResponse<String>>> {
    let act = payload.action.clone();
    let msg = tokio::task::spawn_blocking(move || redis_admin::control_service(&act))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.redis_control",
        "redis",
        &payload.action,
    );
    Ok(Json(ApiResponse::success(msg)))
}

pub async fn scan_keys(
    _auth: AuthUser,
    Query(q): Query<ScanQuery>,
) -> ServerResult<Json<ApiResponse<RedisScanResult>>> {
    let res = tokio::task::spawn_blocking(move || {
        redis_admin::scan_keys(q.db, &q.pattern, &q.cursor, q.count)
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;
    Ok(Json(ApiResponse::success(res)))
}

pub async fn get_key(
    _auth: AuthUser,
    Query(q): Query<KeyQuery>,
) -> ServerResult<Json<ApiResponse<RedisKeyDetail>>> {
    let res = tokio::task::spawn_blocking(move || redis_admin::get_key_detail(q.db, &q.key))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    Ok(Json(ApiResponse::success(res)))
}

pub async fn set_key(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<RedisSetKeyRequest>,
) -> ServerResult<Json<ApiResponse<bool>>> {
    let target = format!("db{}:{}", payload.db, payload.key);
    tokio::task::spawn_blocking(move || redis_admin::set_string_key(&payload))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.redis_key_set",
        &target,
        "写入 Redis 字符串键",
    );
    Ok(Json(ApiResponse::success(true)))
}

pub async fn delete_key(
    State(state): State<AppState>,
    auth: AuthUser,
    Query(q): Query<KeyQuery>,
) -> ServerResult<Json<ApiResponse<bool>>> {
    let target = format!("db{}:{}", q.db, q.key);
    let removed = tokio::task::spawn_blocking(move || redis_admin::delete_key(q.db, &q.key))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.redis_key_del",
        &target,
        "删除 Redis 键",
    );
    Ok(Json(ApiResponse::success(removed)))
}

pub async fn flush_db(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<FlushDbRequest>,
) -> ServerResult<Json<ApiResponse<bool>>> {
    let db = payload.db;
    tokio::task::spawn_blocking(move || redis_admin::flush_db(db))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.redis_flushdb",
        &format!("db{db}"),
        "清空 Redis 逻辑库",
    );
    Ok(Json(ApiResponse::success(true)))
}

pub async fn bgsave(
    State(state): State<AppState>,
    auth: AuthUser,
) -> ServerResult<Json<ApiResponse<String>>> {
    let msg = tokio::task::spawn_blocking(redis_admin::trigger_bgsave)
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.redis_bgsave",
        "redis",
        "触发后台 RDB 持久化",
    );
    Ok(Json(ApiResponse::success(msg)))
}

pub async fn backup_rdb(
    State(state): State<AppState>,
    auth: AuthUser,
) -> ServerResult<Json<ApiResponse<RedisBackupFile>>> {
    let data_dir = state.config_snapshot().data_dir.clone();
    let file = tokio::task::spawn_blocking(move || redis_admin::backup_rdb(&data_dir))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.redis_backup",
        "redis",
        &file.filename,
    );
    Ok(Json(ApiResponse::success(file)))
}

pub async fn download_backup(
    State(state): State<AppState>,
    _auth: AuthUser,
    Path(filename): Path<String>,
) -> ServerResult<Response> {
    let safe_name = redis_admin::validate_backup_filename(&filename)?;
    let path = redis_admin::redis_backup_dir(&state.config_snapshot().data_dir).join(&safe_name);
    if !path.is_file() {
        return Err(AppError::NotFound("备份文件不存在".to_string()).into());
    }
    let file = tokio::fs::File::open(&path)
        .await
        .map_err(|e| AppError::Internal(format!("打开备份文件失败: {e}")))?;
    let stream = ReaderStream::new(file);
    let mut resp = Response::new(Body::from_stream(stream));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(cd) = HeaderValue::from_str(&format!("attachment; filename=\"{safe_name}\"")) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, cd);
    }
    Ok(resp)
}

pub async fn delete_backup(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(filename): Path<String>,
) -> ServerResult<Json<ApiResponse<bool>>> {
    let safe_name = redis_admin::validate_backup_filename(&filename)?;
    let path = redis_admin::redis_backup_dir(&state.config_snapshot().data_dir).join(&safe_name);
    if path.is_file() {
        std::fs::remove_file(&path)
            .map_err(|e| AppError::Internal(format!("删除备份文件失败: {e}")))?;
    }
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.redis_backup_delete",
        &safe_name,
        "删除 Redis RDB 备份",
    );
    Ok(Json(ApiResponse::success(true)))
}
