//! 策略 API

use axum::{
    extract::{Path, State},
    Json,
};
use iot_ztna_common::{ApiResponse, PagedResponse, PaginationQuery, Policy, PolicyRequest};
use iot_ztna_policy::engine::PolicyRule;
use serde::Deserialize;

use crate::auth::AuthUser;
use crate::error::AppResult;
use crate::state::AppState;

/// 列出策略
pub async fn list_policies(
    State(state): State<AppState>,
    axum::extract::Query(pagination): axum::extract::Query<PaginationQuery>,
) -> AppResult<PagedResponse<Policy>> {
    let (page, page_size, offset) = pagination.normalized();

    let policies = state.policy_manager.list_policies(page_size, offset)?;
    let total = state.db.count_policies()?;

    Ok(Json(ApiResponse::ok(PagedResponse {
        items: policies,
        total,
        page,
        page_size,
    })))
}

/// 获取策略
pub async fn get_policy(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Option<Policy>> {
    let policy = state.policy_manager.get_policy(&id)?;
    Ok(Json(ApiResponse::ok(policy)))
}

/// 创建策略（SEC-11: 操作者取自 JWT Claims；写权限校验 SEC-02）
pub async fn create_policy(
    State(state): State<AppState>,
    user: AuthUser,
    Json(req): Json<CreatePolicyRequest>,
) -> AppResult<String> {
    user.require_write()?;
    let id = state
        .policy_manager
        .create_policy(&req.name, req.rules, user.username())?;
    Ok(Json(ApiResponse::ok(id)))
}

/// 更新策略（版本管理：保存旧版本到历史表，更新当前版本）
pub async fn update_policy(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
    Json(req): Json<UpdatePolicyRequest>,
) -> AppResult<()> {
    user.require_write()?;

    let policy = state
        .policy_manager
        .get_policy(&id)?
        .ok_or_else(|| iot_ztna_common::Error::Policy(format!("策略不存在: {}", id)))?;

    // 保存当前版本到历史表（SEC-11: 操作者取自 JWT）
    state.db.save_policy_version(
        &id,
        &policy.version,
        &policy.rego_content,
        user.username(),
    )?;

    // 更新策略内容
    let new_rego = serde_json::to_string_pretty(&req.rules)
        .map_err(|e| iot_ztna_common::Error::Serde(e))?;
    state.db.update_policy_content(&id, &new_rego, user.username())?;

    // 重新加载策略
    state.policy_manager.init()?;

    // 审计
    state.db.audit(
        user.username(),
        "update_policy",
        &id,
        "success",
        serde_json::json!({"version": policy.version}),
        "",
    )?;

    Ok(Json(ApiResponse::ok(())))
}

#[derive(Debug, Deserialize)]
pub struct CreatePolicyRequest {
    pub name: String,
    pub rules: Vec<PolicyRule>,
}

#[derive(Debug, Deserialize)]
pub struct UpdatePolicyRequest {
    pub rules: Vec<PolicyRule>,
}

/// 删除策略（仅管理员；BUG-12: 删除后刷新内存引擎）
pub async fn delete_policy(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<()> {
    user.require_admin()?;

    state.policy_manager.delete_policy(&id)?;
    // BUG-12: 删除已发布策略后重载内存引擎，避免内存规则继续生效
    state.policy_manager.init()?;

    let _ = state.db.audit(
        user.username(),
        "delete_policy",
        &id,
        "success",
        serde_json::json!({}),
        "",
    );

    Ok(Json(ApiResponse::ok(())))
}

/// 发布策略
pub async fn publish_policy(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<String>,
) -> AppResult<()> {
    user.require_write()?;

    state.policy_manager.publish_policy(&id)?;

    // 保存发布版本快照
    if let Some(policy) = state.policy_manager.get_policy(&id)? {
        state.db.save_policy_version(
            &id,
            &policy.version,
            &policy.rego_content,
            user.username(),
        )?;
    }

    let _ = state.db.audit(
        user.username(),
        "publish_policy",
        &id,
        "success",
        serde_json::json!({}),
        "",
    );

    Ok(Json(ApiResponse::ok(())))
}

/// 模拟策略（BUG-12: 根据路径 :id 加载对应策略内容参与模拟，
/// 模拟结果与用户正在编辑/查看的策略相关）
pub async fn simulate_policy(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(request): Json<PolicyRequest>,
) -> AppResult<serde_json::Value> {
    // 加载指定策略的规则做 dry-run：临时借用 Rego 引擎评估
    let policy = state
        .policy_manager
        .get_policy(&id)?
        .ok_or_else(|| iot_ztna_common::Error::Policy(format!("策略不存在: {}", id)))?;

    // 解析策略内容为规则并评估
    let rules: Result<Vec<PolicyRule>, _> = serde_json::from_str(&policy.rego_content);
    match rules {
        Ok(rules) => {
            let response = state.policy_manager.engine().evaluate_with_rules(&rules, &request)?;
            Ok(Json(ApiResponse::ok(serde_json::json!({
                "policy_id": id,
                "decision": response.decision.to_string(),
                "reason": response.reason,
                "matched_rules": response.matched_rules,
                "timestamp": response.timestamp,
            }))))
        }
        Err(_) => {
            // 旧格式（Rego 文本）回退为全局模拟
            let response = state.policy_manager.simulate(&request)?;
            Ok(Json(ApiResponse::ok(serde_json::json!({
                "policy_id": id,
                "decision": response.decision.to_string(),
                "reason": response.reason,
                "matched_rules": response.matched_rules,
                "timestamp": response.timestamp,
            }))))
        }
    }
}

/// 获取默认规则模板
pub async fn default_rules() -> AppResult<Vec<PolicyRule>> {
    Ok(Json(ApiResponse::ok(
        iot_ztna_policy::engine::PolicyEngine::default_rules(),
    )))
}

/// 获取策略模板库
pub async fn policy_templates() -> AppResult<Vec<iot_ztna_policy::engine::PolicyTemplate>> {
    Ok(Json(ApiResponse::ok(
        iot_ztna_policy::engine::PolicyEngine::policy_templates(),
    )))
}

/// 列出策略版本历史
pub async fn list_policy_versions(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Vec<iot_ztna_storage::PolicyVersion>> {
    let versions = state.db.list_policy_versions(&id)?;
    Ok(Json(ApiResponse::ok(versions)))
}

/// 回滚策略到指定版本（SEC-11: 操作者取自 JWT）
pub async fn rollback_policy(
    State(state): State<AppState>,
    user: AuthUser,
    Path((id, version_id)): Path<(String, String)>,
) -> AppResult<()> {
    user.require_write()?;

    state.db.rollback_policy(&id, &version_id)?;

    // 重新加载策略
    state.policy_manager.init()?;

    // 审计
    state.db.audit(
        user.username(),
        "rollback_policy",
        &id,
        "success",
        serde_json::json!({"version_id": version_id}),
        "",
    )?;

    Ok(Json(ApiResponse::ok(())))
}
