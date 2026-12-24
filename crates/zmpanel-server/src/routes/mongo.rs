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
use crate::mongo_admin::{
    self, CreateMongoDbRequest, CreateMongoDbResponse, CreateMongoUserRequest, MongoAuthRequest,
    MongoBackupFile, MongoOverview, MongoSettingsRequest, ResetMongoPasswordRequest,
};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct ControlRequest {
    pub action: String,
}

#[derive(Debug, Deserialize)]
pub struct UserDbQuery {
    pub db: String,
}

pub async fn overview(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> ServerResult<Json<ApiResponse<MongoOverview>>> {
    let data_dir = state.config_snapshot().data_dir.clone();
    let info = tokio::task::spawn_blocking(move || mongo_admin::get_overview(&data_dir))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(Json(ApiResponse::success(info)))
}

pub async fn save_auth(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<MongoAuthRequest>,
) -> ServerResult<Json<ApiResponse<bool>>> {
    let data_dir = state.config_snapshot().data_dir.clone();
    let user = payload.username.clone();
    let src = payload.auth_source.clone();
    tokio::task::spawn_blocking(move || mongo_admin::save_admin_auth(&data_dir, &payload))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    // Never log passwords in audit logs.
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.mongo_auth_save",
        &user,
        &format!("auth_source={src}"),
    );
    Ok(Json(ApiResponse::success(true)))
}

pub async fn clear_auth(
    State(state): State<AppState>,
    auth: AuthUser,
) -> ServerResult<Json<ApiResponse<bool>>> {
    let data_dir = state.config_snapshot().data_dir.clone();
    tokio::task::spawn_blocking(move || mongo_admin::clear_admin_auth(&data_dir))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.mongo_auth_clear",
        "mongodb",
        "清除 MongoDB 管理员连接凭据",
    );
    Ok(Json(ApiResponse::success(true)))
}

pub async fn create_database(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<CreateMongoDbRequest>,
) -> ServerResult<Json<ApiResponse<CreateMongoDbResponse>>> {
    let data_dir = state.config_snapshot().data_dir.clone();
    let db_name = payload.name.clone();
    let res = tokio::task::spawn_blocking(move || mongo_admin::create_database(&data_dir, &payload))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.mongo_db_create",
        &db_name,
        &format!("user={}", res.username),
    );
    Ok(Json(ApiResponse::success(res)))
}

pub async fn drop_database(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(name): Path<String>,
) -> ServerResult<Json<ApiResponse<bool>>> {
    let data_dir = state.config_snapshot().data_dir.clone();
    let db_name = name.clone();
    tokio::task::spawn_blocking(move || mongo_admin::drop_database(&data_dir, &db_name))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.mongo_db_drop",
        &name,
        "删除 MongoDB 数据库",
    );
    Ok(Json(ApiResponse::success(true)))
}

pub async fn create_user(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<CreateMongoUserRequest>,
) -> ServerResult<Json<ApiResponse<String>>> {
    let data_dir = state.config_snapshot().data_dir.clone();
    let target = format!("{}@{}", payload.username, payload.db);
    let role = payload.role.clone();
    let username = tokio::task::spawn_blocking(move || mongo_admin::create_user(&data_dir, &payload))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.mongo_user_create",
        &target,
        &format!("role={role}"),
    );
    Ok(Json(ApiResponse::success(username)))
}

pub async fn reset_password(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(name): Path<String>,
    Json(payload): Json<ResetMongoPasswordRequest>,
) -> ServerResult<Json<ApiResponse<bool>>> {
    let data_dir = state.config_snapshot().data_dir.clone();
    let target = format!("{name}@{}", payload.db);
    let username = name.clone();
    tokio::task::spawn_blocking(move || {
        mongo_admin::reset_user_password(&data_dir, &username, &payload)
    })
    .await
    .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.mongo_user_password",
        &target,
        "重置 MongoDB 用户密码",
    );
    Ok(Json(ApiResponse::success(true)))
}

pub async fn drop_user(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(name): Path<String>,
    Query(q): Query<UserDbQuery>,
) -> ServerResult<Json<ApiResponse<bool>>> {
    let data_dir = state.config_snapshot().data_dir.clone();
    let target = format!("{name}@{}", q.db);
    let username = name.clone();
    let db = q.db.clone();
    tokio::task::spawn_blocking(move || mongo_admin::drop_user(&data_dir, &db, &username))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.mongo_user_drop",
        &target,
        "删除 MongoDB 用户",
    );
    Ok(Json(ApiResponse::success(true)))
}

pub async fn update_settings(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<MongoSettingsRequest>,
) -> ServerResult<Json<ApiResponse<String>>> {
    let summary = format!(
        "bindIp={}, port={}, cacheSizeGB={:.2}, auth={}",
        payload.bind_ip, payload.port, payload.cache_size_gb, payload.auth_enabled
    );
    let msg = tokio::task::spawn_blocking(move || mongo_admin::apply_native_settings(&payload))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.mongo_settings",
        "mongod.conf",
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
    let msg = tokio::task::spawn_blocking(move || mongo_admin::control_service(&act))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.mongo_control",
        "mongod",
        &payload.action,
    );
    Ok(Json(ApiResponse::success(msg)))
}

pub async fn backup_database(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(name): Path<String>,
) -> ServerResult<Json<ApiResponse<MongoBackupFile>>> {
    let data_dir = state.config_snapshot().data_dir.clone();
    let db_name = name.clone();
    let file = tokio::task::spawn_blocking(move || mongo_admin::backup_database(&data_dir, &db_name))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.mongo_backup",
        &name,
        &file.filename,
    );
    Ok(Json(ApiResponse::success(file)))
}

pub async fn download_backup(
    State(state): State<AppState>,
    _auth: AuthUser,
    Path(filename): Path<String>,
) -> ServerResult<Response> {
    let safe_name = mongo_admin::validate_backup_filename(&filename)?;
    let path = mongo_admin::mongo_backup_dir(&state.config_snapshot().data_dir).join(&safe_name);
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
        HeaderValue::from_static("application/gzip"),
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
    let safe_name = mongo_admin::validate_backup_filename(&filename)?;
    let path = mongo_admin::mongo_backup_dir(&state.config_snapshot().data_dir).join(&safe_name);
    if path.is_file() {
        std::fs::remove_file(&path)
            .map_err(|e| AppError::Internal(format!("删除备份文件失败: {e}")))?;
    }
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.mongo_backup_delete",
        &safe_name,
        "删除 MongoDB 归档备份",
    );
    Ok(Json(ApiResponse::success(true)))
}
