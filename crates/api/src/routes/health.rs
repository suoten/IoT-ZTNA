//! 健康检查 API
//!
//! DEP-05 整改:
//! - 数据库不可用时返回 503 Service Unavailable（Docker/K8s 探针可正确触发自愈）
//! - 真实检查策略引擎与 SVID 组件（而非硬编码 "up"）

use axum::{extract::State, Json};
use iot_ztna_common::ApiResponse;
use serde::Serialize;

use axum::response::{IntoResponse, Response};

use crate::state::AppState;

#[derive(Debug, Serialize)]
pub struct HealthStatus {
    pub status: String,
    pub gateway_id: String,
    pub components: ComponentHealth,
}

#[derive(Debug, Serialize)]
pub struct ComponentHealth {
    pub database: String,
    pub policy_engine: String,
    pub svid_manager: String,
}

/// 健康检查（DEP-05: 异常时返回 503）
pub async fn health_check(State(state): State<AppState>) -> Response {
    let db_ok = state.db.count_devices().is_ok();

    // 真实检查策略引擎（可读取内存规则数）
    let policy_ok = state.policy_manager.engine().rule_count().is_ok();

    // 真实检查 SVID 管理器（可查询证书过期清理接口）
    let svid_ok = state.svid_manager.certificate_expiry_days(
        &iot_ztna_common::SpiffeId::for_device(&state.config.trust_domain, &state.config.gateway_id),
    )
    .is_ok();

    let all_ok = db_ok && policy_ok && svid_ok;

    let health = HealthStatus {
        status: if all_ok {
            "healthy".to_string()
        } else {
            "degraded".to_string()
        },
        gateway_id: state.config.gateway_id.clone(),
        components: ComponentHealth {
            database: if db_ok { "up".to_string() } else { "down".to_string() },
            policy_engine: if policy_ok { "up".to_string() } else { "down".to_string() },
            svid_manager: if svid_ok { "up".to_string() } else { "down".to_string() },
        },
    };

    if all_ok {
        (axum::http::StatusCode::OK, Json(ApiResponse::ok(health))).into_response()
    } else {
        (
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            Json(ApiResponse::ok(health)),
        )
            .into_response()
    }
}
