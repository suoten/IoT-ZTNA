//! 告警 API

use axum::{
    extract::{Path, State},
    Json,
};
use iot_ztna_common::{Alert, ApiResponse, PagedResponse, PaginationQuery};

use crate::auth::AuthUser;
use crate::error::AppResult;
use crate::state::AppState;

/// 列出告警
pub async fn list_alerts(
    State(state): State<AppState>,
    axum::extract::Query(pagination): axum::extract::Query<PaginationQuery>,
) -> AppResult<PagedResponse<Alert>> {
    let (page, page_size, offset) = pagination.normalized();

    let alerts = state.db.list_alerts(page_size, offset)?;
    let total = state.db.count_alerts()?;

    Ok(Json(ApiResponse::ok(PagedResponse {
        items: alerts,
        total,
        page,
        page_size,
    })))
}

/// 确认告警（SEC-02: 写权限）
pub async fn acknowledge_alert(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<()> {
    user.require_write()?;

    state.db.acknowledge_alert(&id)?;

    let _ = state.db.audit(
        user.username(),
        "acknowledge_alert",
        &id,
        "success",
        serde_json::json!({}),
        "",
    );

    Ok(Json(ApiResponse::ok(())))
}
