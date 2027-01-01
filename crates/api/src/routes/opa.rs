//! OPA/Rego 策略引擎 API
//!
//! 功能:
//! - Rego 策略模拟（dry-run）
//! - Bundle 打包/列表/热加载
//! - Rego 默认规则模板
//! - 策略版本查询
//!
//! 整改要点:
//! - BUG-11: 打包的 Bundle 实际落盘 data/bundles/{revision}.json（含 SHA-256 校验），
//!   热加载按 revision 读取对应文件并校验校验和后再原子切换，不再静默回退默认规则
//! - SEC-02/11: 操作者取自 JWT Claims，打包/热加载仅管理员可用

use axum::{
    extract::{Path, State},
    Json,
};
use iot_ztna_common::ApiResponse;
use iot_ztna_common::PolicyRequest;
use iot_ztna_opa::{RegoEngine, bundle::OpaBundle};
use serde::Deserialize;

use crate::auth::AuthUser;
use crate::error::AppResult;
use crate::state::AppState;

/// Rego 策略模拟
pub async fn simulate_rego(
    State(state): State<AppState>,
    Json(request): Json<PolicyRequest>,
) -> AppResult<serde_json::Value> {
    let response = state.rego_engine.simulate(&request)?;

    Ok(Json(ApiResponse::ok(serde_json::json!({
        "decision": response.decision.to_string(),
        "reason": response.reason,
        "matched_rules": response.matched_rules,
        "timestamp": response.timestamp,
    }))))
}

/// 获取默认 Rego 规则模板
pub async fn default_rego_rules() -> AppResult<serde_json::Value> {
    let rules = RegoEngine::default_rego_rules();
    Ok(Json(ApiResponse::ok(serde_json::json!(rules))))
}

/// 获取当前 Rego 引擎版本
pub async fn rego_revision(
    State(state): State<AppState>,
) -> AppResult<serde_json::Value> {
    let revision = state.rego_engine.get_revision()?;

    Ok(Json(ApiResponse::ok(serde_json::json!({
        "revision": revision,
        "current_bundle": state.bundle_manager.current_revision(),
    }))))
}

/// Bundle 打包请求
#[derive(Debug, Deserialize)]
pub struct PackBundleRequest {
    pub rules: Vec<iot_ztna_opa::engine::RegoRule>,
}

/// 打包 Bundle（仅管理员；SEC-11: 创建者取自 JWT）
pub async fn pack_bundle(
    State(state): State<AppState>,
    user: AuthUser,
    Json(req): Json<PackBundleRequest>,
) -> AppResult<serde_json::Value> {
    user.require_admin()?;

    let bundle = state.bundle_manager.pack_bundle(req.rules, user.username())?;
    let serialized = state.bundle_manager.serialize(&bundle)?;

    // BUG-11: Bundle 实际落盘 data/bundles/{revision}.json，供热加载按 revision 精确回放
    let bundle_path = format!("{}/{}.json", state.bundle_manager.storage_dir(), bundle.revision);
    if let Some(parent) = std::path::Path::new(&bundle_path).parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| iot_ztna_common::Error::Io(e))?;
    }
    std::fs::write(&bundle_path, &serialized)
        .map_err(|e| iot_ztna_common::Error::Io(e))?;

    // 存储到数据库
    state.db.insert_opa_bundle(
        &bundle.revision,
        &bundle.metadata.checksum,
        &bundle.metadata.checksum,
        serialized.len(),
    )?;

    let _ = state.db.audit(
        user.username(),
        "pack_bundle",
        &bundle.revision,
        "success",
        serde_json::json!({"rule_count": bundle.metadata.rule_count, "size": serialized.len()}),
        "",
    )?;

    Ok(Json(ApiResponse::ok(serde_json::json!({
        "revision": bundle.revision,
        "rule_count": bundle.metadata.rule_count,
        "checksum": bundle.metadata.checksum,
        "size": serialized.len(),
        "path": bundle_path,
    }))))
}

/// 热加载 Bundle（仅管理员）
///
/// BUG-11 整改: 按 revision 从磁盘读取打包文件，校验 SHA-256 后原子切换；
/// 校验失败或文件缺失返回明确错误，不再静默覆盖为默认规则。
pub async fn hot_load_bundle(
    State(state): State<AppState>,
    user: AuthUser,
    Path(revision): Path<String>,
) -> AppResult<serde_json::Value> {
    user.require_admin()?;

    let bundle_path = format!("{}/{}.json", state.bundle_manager.storage_dir(), revision);
    let data = std::fs::read(&bundle_path).map_err(|_| {
        iot_ztna_common::Error::Config(format!(
            "Bundle 文件不存在: {}（请先通过打包接口创建该 revision）",
            revision
        ))
    })?;

    let bundle: OpaBundle = state.bundle_manager.deserialize(&data)?;

    // 校验 revision 一致性
    if bundle.revision != revision {
        return Err(iot_ztna_common::Error::Config(format!(
            "Bundle revision 不匹配: 文件为 {}，请求为 {}",
            bundle.revision, revision
        )).into());
    }

    // hot_load 内部会校验 SHA-256 校验和，失败即报错（不覆盖内存策略）
    state.bundle_manager.hot_load(&bundle)?;

    let _ = state.db.audit(
        user.username(),
        "hot_load_bundle",
        &revision,
        "success",
        serde_json::json!({"rule_count": bundle.metadata.rule_count}),
        "",
    )?;

    Ok(Json(ApiResponse::ok(serde_json::json!({
        "revision": bundle.revision,
        "rule_count": bundle.metadata.rule_count,
        "message": "Bundle 已热加载（校验通过）"
    }))))
}

/// 从云端同步 Bundle（仅管理员）
///
/// GAP-09 说明: 需要在配置中提供可用的 OPA Bundle 仓库地址后才会发起
/// 真实网络同步；当前实现回退为重新加载本地已持久化的最新 Bundle。
pub async fn sync_bundle(
    State(state): State<AppState>,
    user: AuthUser,
) -> AppResult<serde_json::Value> {
    user.require_admin()?;

    // BUG-11/GAP-09: 优先加载本地最新持久化 Bundle，而不是硬编码无效域名
    let latest = find_latest_local_bundle(&state)?;
    let revision = match latest {
        Some(path) => {
            let data = std::fs::read(&path)
                .map_err(|e| iot_ztna_common::Error::Io(e))?;
            let bundle = state.bundle_manager.deserialize(&data)?;
            state.bundle_manager.hot_load(&bundle)?;
            bundle.revision
        }
        None => {
            // 无本地 Bundle 时回退默认规则
            let rules = RegoEngine::default_rego_rules();
            let bundle = state.bundle_manager.pack_bundle(rules, "cloud-sync")?;
            state.bundle_manager.hot_load(&bundle)?;
            bundle.revision
        }
    };

    let _ = state.db.audit(
        user.username(),
        "sync_bundle",
        &revision,
        "success",
        serde_json::json!({"revision": revision}),
        "",
    )?;

    Ok(Json(ApiResponse::ok(serde_json::json!({
        "revision": revision,
        "message": "策略已重新加载并热生效"
    }))))
}

/// 查找 data/bundles 下最新的 Bundle 文件
fn find_latest_local_bundle(state: &AppState) -> Result<Option<String>, iot_ztna_common::Error> {
    let dir = state.bundle_manager.storage_dir();
    let mut best: Option<(std::time::SystemTime, String)> = None;
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Ok(meta) = entry.metadata() {
                if meta.is_file()
                    && entry.file_name().to_string_lossy().ends_with(".json")
                {
                    let modified = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
                    if best.as_ref().map(|(t, _)| modified > *t).unwrap_or(true) {
                        best = Some((modified, entry.path().display().to_string()));
                    }
                }
            }
        }
    }
    Ok(best.map(|(_, p)| p))
}
