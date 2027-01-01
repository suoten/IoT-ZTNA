//! 集成对接 API（IoT 平台适配、Webhook 同步）

use axum::{
    extract::State,
    Json,
};
use iot_ztna_common::{ApiResponse, DeviceStatus, SpiffeId};
use serde::Deserialize;

use crate::error::AppResult;
use crate::state::AppState;

/// 接收 IoT 平台侧设备变更通知（Webhook）
///
/// GAP-09 整改: SPIFFE ID 无效或事件体非法时返回 400，让上游平台
/// 能通过 HTTP 状态码触发重试，而不是伪装 received: true。
pub async fn receive_device_event(
    State(state): State<AppState>,
    Json(event): Json<DeviceEvent>,
) -> AppResult<serde_json::Value> {
    tracing::info!(
        "收到平台设备事件: device={}, event_type={}",
        event.spiffe_id,
        event.event_type
    );

    let status = match event.event_type.as_str() {
        "online" => DeviceStatus::Online,
        "offline" => DeviceStatus::Offline,
        "revoked" => DeviceStatus::Revoked,
        _ => {
            return Err(iot_ztna_common::Error::Config(format!(
                "未知设备事件类型: {}",
                event.event_type
            )).into());
        }
    };

    let spiffe_id = SpiffeId::parse(&event.spiffe_id).map_err(|e| {
        iot_ztna_common::Error::SpiffeIdFormat(format!("SPIFFE ID 无效: {}", e))
    })?;

    state.db.update_device_status(&spiffe_id, &status)?;
    state.db.audit(
        "platform-webhook",
        "device_event",
        &event.spiffe_id,
        &event.event_type,
        serde_json::json!({"event_type": event.event_type, "reported_at": event.timestamp}),
        "",
    )?;

    Ok(Json(ApiResponse::ok(serde_json::json!({
        "received": true,
        "spiffe_id": event.spiffe_id,
        "event_type": event.event_type,
    }))))
}

/// 向 IoT 平台同步设备列表
///
/// GAP-09 说明: 本接口返回本地设备快照供上游拉取（pull 模式）；
/// 推送模式（push）需要配置外部平台 Webhook URL，见 README 集成章节。
pub async fn sync_devices(
    State(state): State<AppState>,
    axum::extract::Query(pagination): axum::extract::Query<iot_ztna_common::PaginationQuery>,
) -> AppResult<serde_json::Value> {
    // GAP-09: 分页拉取，避免一次性返回 10000 台设备
    let (page, page_size, offset) = pagination.normalized();
    let devices = state.db.list_devices(page_size, offset)?;
    let total = state.db.count_devices()?;
    let synced: Vec<serde_json::Value> = devices
        .iter()
        .map(|d| {
            serde_json::json!({
                "spiffe_id": d.spiffe_id.to_string(),
                "status": d.status.to_string(),
                "trust_level": d.trust_level.to_string(),
                "last_seen": d.last_seen.map(|t| t.to_rfc3339()).unwrap_or_default(),
            })
        })
        .collect();

    tracing::info!("同步 {} 台设备到 IoT 平台", synced.len());

    Ok(Json(ApiResponse::ok(serde_json::json!({
        "synced_count": synced.len(),
        "page": page,
        "page_size": page_size,
        "total": total,
        "devices": synced,
    }))))
}

#[derive(Debug, Deserialize)]
pub struct DeviceEvent {
    pub spiffe_id: String,
    pub event_type: String,
    pub timestamp: Option<String>,
}
