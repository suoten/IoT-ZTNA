//! 证书 API

use axum::{
    extract::{Path, State},
    Json,
};
use iot_ztna_common::{ApiResponse, Certificate, PagedResponse, PaginationQuery};

use crate::auth::AuthUser;
use crate::error::AppResult;
use crate::state::AppState;

/// 获取证书吊销列表 (CRL)
pub async fn get_crl(
    State(state): State<AppState>,
) -> AppResult<serde_json::Value> {
    let crl = state.revocation.generate_crl()?;
    Ok(Json(ApiResponse::ok(crl)))
}

/// 检查证书是否已被吊销 (OCSP-like 本地检查)
pub async fn check_revocation(
    State(state): State<AppState>,
    axum::extract::Query(params): axum::extract::Query<CheckRevocationQuery>,
) -> AppResult<serde_json::Value> {
    let revoked = state.revocation.is_cert_revoked(&params.serial_number)?;
    Ok(Json(ApiResponse::ok(serde_json::json!({
        "serial_number": params.serial_number,
        "revoked": revoked,
        "checked_at": chrono::Utc::now().to_rfc3339(),
    }))))
}

#[derive(Debug, serde::Deserialize)]
pub struct CheckRevocationQuery {
    pub serial_number: String,
}

/// 列出证书
pub async fn list_certificates(
    State(state): State<AppState>,
    axum::extract::Query(pagination): axum::extract::Query<PaginationQuery>,
) -> AppResult<PagedResponse<Certificate>> {
    let (page, page_size, offset) = pagination.normalized();

    let certs = state.db.list_certificates(page_size, offset)?;

    // BUG-05: 返回数据库真实总数而非当前页长度
    let total = state.db.count_certificates()?;

    Ok(Json(ApiResponse::ok(PagedResponse {
        items: certs,
        total,
        page,
        page_size,
    })))
}

/// 获取证书详情（PERF-03: 主键查询，替代全量加载后内存 find）
pub async fn get_certificate(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Option<Certificate>> {
    let cert = state.db.get_certificate_by_id(&id)?;
    Ok(Json(ApiResponse::ok(cert)))
}

/// 续期证书（PERF-03: 主键查询；SEC-02: 写权限）
pub async fn renew_certificate(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<serde_json::Value> {
    user.require_write()?;

    // 按主键查找该证书
    let cert = state
        .db
        .get_certificate_by_id(&id)?
        .ok_or_else(|| iot_ztna_common::Error::Certificate(format!("证书 {} 不存在", id)))?;

    let svid = state.svid_manager.renew_svid(&cert.spiffe_id)?;

    let _ = state.db.audit(
        user.username(),
        "renew_certificate",
        &id,
        "success",
        serde_json::json!({"spiffe_id": cert.spiffe_id.to_string()}),
        "",
    );

    Ok(Json(ApiResponse::ok(serde_json::json!({
        "spiffe_id": svid.spiffe_id.to_string(),
        "expires_at": svid.expires_at,
    }))))
}

/// 吊销证书（SEC-02: 写权限；SEC-11: 操作者取自 JWT）
pub async fn revoke_certificate(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<()> {
    user.require_write()?;

    state.db.revoke_certificate(&id)?;

    let _ = state.db.audit(
        user.username(),
        "revoke_certificate",
        &id,
        "success",
        serde_json::json!({}),
        "",
    );

    Ok(Json(ApiResponse::ok(())))
}
