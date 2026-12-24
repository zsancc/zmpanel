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
use crate::pg_admin::{
    self, CreatePgDatabaseRequest, CreatePgDatabaseResponse, CreatePgRoleRequest, PgBackupFile,
    PgGrantRequest, PgOverview, PgSettingsRequest, ResetPgPasswordRequest,
};
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct DropDbQuery {
    #[serde(default)]
    pub force: bool,
}

#[derive(Debug, Deserialize)]
pub struct ControlRequest {
    pub action: String,
}

pub async fn overview(
    State(state): State<AppState>,
    _auth: AuthUser,
) -> ServerResult<Json<ApiResponse<PgOverview>>> {
    let data_dir = state.config_snapshot().data_dir.clone();
    let info = tokio::task::spawn_blocking(move || pg_admin::get_overview(&data_dir))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(Json(ApiResponse::success(info)))
}

pub async fn create_database(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<CreatePgDatabaseRequest>,
) -> ServerResult<Json<ApiResponse<CreatePgDatabaseResponse>>> {
    let db_name = payload.name.clone();
    let res = tokio::task::spawn_blocking(move || pg_admin::create_database(&payload))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    // Never log passwords in audit logs.
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.pg_db_create",
        &db_name,
        &format!("owner={}", res.owner),
    );
    Ok(Json(ApiResponse::success(res)))
}

pub async fn drop_database(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(name): Path<String>,
    Query(q): Query<DropDbQuery>,
) -> ServerResult<Json<ApiResponse<bool>>> {
    let db_name = name.clone();
    let force = q.force;
    tokio::task::spawn_blocking(move || pg_admin::drop_database(&db_name, force))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.pg_db_drop",
        &name,
        &format!("force={force}"),
    );
    Ok(Json(ApiResponse::success(true)))
}

pub async fn create_role(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<CreatePgRoleRequest>,
) -> ServerResult<Json<ApiResponse<String>>> {
    let role_name = tokio::task::spawn_blocking(move || pg_admin::create_role(&payload))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.pg_role_create",
        &role_name,
        "创建 PostgreSQL 登录角色",
    );
    Ok(Json(ApiResponse::success(role_name)))
}

pub async fn reset_password(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(name): Path<String>,
    Json(payload): Json<ResetPgPasswordRequest>,
) -> ServerResult<Json<ApiResponse<bool>>> {
    let role_name = name.clone();
    tokio::task::spawn_blocking(move || pg_admin::reset_role_password(&role_name, &payload.password))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.pg_role_password",
        &name,
        "重置 PostgreSQL 角色密码",
    );
    Ok(Json(ApiResponse::success(true)))
}

pub async fn drop_role(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(name): Path<String>,
) -> ServerResult<Json<ApiResponse<bool>>> {
    let role_name = name.clone();
    tokio::task::spawn_blocking(move || pg_admin::drop_role(&role_name))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.pg_role_drop",
        &name,
        "删除 PostgreSQL 角色",
    );
    Ok(Json(ApiResponse::success(true)))
}

pub async fn grant_privilege(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<PgGrantRequest>,
) -> ServerResult<Json<ApiResponse<bool>>> {
    let target = format!("{}:{}", payload.database, payload.role);
    let action = payload.action.clone();
    tokio::task::spawn_blocking(move || pg_admin::set_database_privilege(&payload))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.pg_privilege",
        &target,
        &action,
    );
    Ok(Json(ApiResponse::success(true)))
}

pub async fn update_settings(
    State(state): State<AppState>,
    auth: AuthUser,
    Json(payload): Json<PgSettingsRequest>,
) -> ServerResult<Json<ApiResponse<String>>> {
    let summary = format!(
        "listen={}, shared_buffers={}MB, max_connections={}",
        payload.listen_addresses, payload.shared_buffers_mb, payload.max_connections
    );
    let msg = tokio::task::spawn_blocking(move || pg_admin::apply_native_settings(&payload))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.pg_settings",
        "postgresql.auto.conf",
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
    let msg = tokio::task::spawn_blocking(move || pg_admin::control_service(&act))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.pg_control",
        "postgresql",
        &payload.action,
    );
    Ok(Json(ApiResponse::success(msg)))
}

pub async fn backup_database(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(name): Path<String>,
) -> ServerResult<Json<ApiResponse<PgBackupFile>>> {
    let data_dir = state.config_snapshot().data_dir.clone();
    let db_name = name.clone();
    let file = tokio::task::spawn_blocking(move || pg_admin::backup_database(&data_dir, &db_name))
        .await
        .map_err(|e| AppError::Internal(e.to_string()))??;
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.pg_backup",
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
    let safe_name = pg_admin::validate_backup_filename(&filename)?;
    let path = pg_admin::pg_backup_dir(&state.config_snapshot().data_dir).join(&safe_name);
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
        HeaderValue::from_static("application/sql; charset=utf-8"),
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
    let safe_name = pg_admin::validate_backup_filename(&filename)?;
    let path = pg_admin::pg_backup_dir(&state.config_snapshot().data_dir).join(&safe_name);
    if path.is_file() {
        std::fs::remove_file(&path)
            .map_err(|e| AppError::Internal(format!("删除备份文件失败: {e}")))?;
    }
    let _ = state.db.write_audit(
        &auth.user.username,
        &auth.client_ip,
        "store.pg_backup_delete",
        &safe_name,
        "删除 PostgreSQL SQL 备份",
    );
    Ok(Json(ApiResponse::success(true)))
}
