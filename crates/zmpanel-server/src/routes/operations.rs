//! Optional asynchronous execution for long JSON operations. Preserve the
//! original HTTP status and API envelope for both local and tunneled calls.
use crate::{auth::AuthUser, error::ServerResult, state::AppState};
use axum::{
    Json,
    body::{Bytes, to_bytes},
    extract::{Path, Request, State},
    http::{StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
use uuid::Uuid;
use zmpanel_core::{ApiResponse, AppError};

#[derive(Default)]
pub struct Operations(Mutex<HashMap<Uuid, Operation>>);
struct Operation {
    owner: (i64, String),
    started: Instant,
    result: Option<(Instant, StatusCode, Bytes)>,
}

fn prune(all: &mut HashMap<Uuid, Operation>) {
    all.retain(|_, op| {
        op.result
            .as_ref()
            .is_none_or(|(ts, _, _)| ts.elapsed() < Duration::from_secs(300))
    });
}
fn pending(id: Uuid, started: Instant) -> Response {
    (
        StatusCode::ACCEPTED,
        Json(ApiResponse::success(
            serde_json::json!({"operation":id,"elapsed":started.elapsed().as_secs()}),
        )),
    )
        .into_response()
}

pub async fn submit(
    State(state): State<AppState>,
    auth: AuthUser,
    req: Request,
    next: Next,
) -> ServerResult<Response> {
    if !req
        .headers()
        .get("prefer")
        .is_some_and(|v| v == "respond-async")
    {
        return Ok(next.run(req).await);
    }
    let id = Uuid::new_v4();
    let started = Instant::now();
    let ops = state.operations.clone();
    {
        let mut all = ops.0.lock().expect("operation lock poisoned");
        prune(&mut all);
        if all.values().filter(|op| op.result.is_none()).count() >= 4 {
            return Err(
                AppError::TooManyRequests("已有四个后台操作在运行，请稍后重试".into()).into(),
            );
        }
        if all.len() >= 12
            && let Some(old) = all
                .iter()
                .filter_map(|(id, op)| op.result.as_ref().map(|(ts, _, _)| (*ts, *id)))
                .min()
        {
            all.remove(&old.1);
        }
        all.insert(
            id,
            Operation {
                owner: (auth.user.id, auth.user.username),
                started,
                result: None,
            },
        );
    }
    tokio::spawn(async move {
        let job = tokio::spawn(async move {
            let resp = next.run(req).await;
            let status = resp.status();
            to_bytes(resp.into_body(), 512 * 1024)
                .await
                .map(|bytes| (status, bytes))
        });
        let result = match job.await {
            Ok(Ok(v)) => v,
            other => {
                tracing::error!("后台操作 {id} 无法返回结果: {other:?}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Bytes::from(
                        serde_json::to_vec(&ApiResponse::<()>::fail(
                            500,
                            "操作已结束，结果超限或不可读取，请检查运行状态",
                        ))
                        .expect("API error JSON"),
                    ),
                )
            }
        };
        if let Some(op) = ops.0.lock().expect("operation lock poisoned").get_mut(&id) {
            op.result = Some((Instant::now(), result.0, result.1));
        }
    });
    Ok(pending(id, started))
}

pub async fn poll(
    State(state): State<AppState>,
    auth: AuthUser,
    Path(id): Path<Uuid>,
) -> ServerResult<Response> {
    let mut all = state.operations.0.lock().expect("operation lock poisoned");
    prune(&mut all);
    let owner = (auth.user.id, auth.user.username);
    let op = all
        .get(&id)
        .filter(|op| op.owner == owner)
        .ok_or_else(|| AppError::NotFound("后台操作不存在或已过期，请检查目标状态".into()))?;
    match &op.result {
        Some((_, status, body)) => Ok((
            *status,
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::CACHE_CONTROL, "no-store"),
            ],
            body.clone(),
        )
            .into_response()),
        None => Ok(pending(id, op.started)),
    }
}
