//! CA 管理 API
//!
//! 整改要点:
//! - DEP-04: 统一以 state.config 为唯一配置真源（不再读取未声明的 ZTNA_* 环境变量）
//! - BUG-04: 备份统一走安全在线备份（参数化路径的 VACUUM INTO）
//! - PERF-07: 备份下载改为流式响应 + 严格文件名白名单

use axum::{
    extract::State,
    response::{IntoResponse, Response},
    Json,
};
use iot_ztna_common::ApiResponse;

use crate::auth::AuthUser;
use crate::error::AppResult;
use crate::state::AppState;

/// CA 证书目录（以配置为准；DEP-04 整改）
fn cert_dir(state: &AppState) -> String {
    config::cert_dir_of(&state.config)
}

mod config {
    pub fn cert_dir_of(config: &iot_ztna_common::GatewayConfig) -> String {
        // 证书目录与 CA 证书路径保持同目录
        std::path::Path::new(&config.tls.ca_cert_path)
            .parent()
            .map(|p| p.display().to_string())
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| "data/certs".to_string())
    }
}

/// 下载 CA 证书 (PEM 格式)
pub async fn download_ca_cert(State(state): State<AppState>) -> Response {
    let cert_path = format!("{}/ca.crt", cert_dir(&state));
    let pem = match std::fs::read_to_string(&cert_path) {
        Ok(content) => content,
        Err(e) => {
            return (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiResponse::<()>::err("CA_CERT_READ_ERROR", &format!("读取 CA 证书失败: {}", e))),
            )
                .into_response()
        }
    };
    (
        axum::http::StatusCode::OK,
        [
            (axum::http::header::CONTENT_TYPE, "application/x-pem-file"),
            (
                axum::http::header::CONTENT_DISPOSITION,
                "attachment; filename=\"ca.crt\"",
            ),
        ],
        pem,
    )
        .into_response()
}

/// 重新生成 Root CA（仅管理员，SEC-02）
pub async fn regenerate_ca(State(state): State<AppState>, user: AuthUser) -> AppResult<()> {
    user.require_admin()?;

    // DEP-04: 信任域与证书目录取自 state.config
    let trust_domain = state.config.trust_domain.clone();
    let dir = cert_dir(&state);

    let new_ca = iot_ztna_identity::CertificateAuthority::generate(&trust_domain)
        .map_err(|e| iot_ztna_common::Error::Certificate(format!("重新生成 CA 失败: {}", e)))?;

    new_ca
        .save_to_dir(std::path::Path::new(&dir))
        .map_err(|e| iot_ztna_common::Error::Certificate(format!("保存 CA 失败: {}", e)))?;

    // SEC-11: 操作者取自 JWT Claims
    let _ = state.db.audit(
        user.username(),
        "regenerate_ca",
        "root-ca",
        "success",
        serde_json::json!({"trust_domain": trust_domain}),
        "",
    );

    tracing::warn!("Root CA 已重新生成（SEC-10: 私钥 0600），需要重启服务以应用更改；所有已签发证书将失效");

    Ok(Json(ApiResponse::ok(())))
}

/// 备份数据库（仅管理员）
pub async fn backup_database(
    State(state): State<AppState>,
    user: AuthUser,
) -> AppResult<serde_json::Value> {
    user.require_admin()?;

    // DEP-04: 数据库路径取自 state.config
    let timestamp = chrono::Utc::now().format("%Y%m%d-%H%M%S").to_string();
    let filename = format!("ztna-backup-{}.db", timestamp);
    let backup_path = format!("data/backups/{}", filename);

    // 确保备份目录存在
    if let Some(parent) = std::path::Path::new(&backup_path).parent() {
        std::fs::create_dir_all(parent).map_err(iot_ztna_common::Error::Io)?;
    }

    // BUG-04: 使用 storage 层安全在线备份（VACUUM INTO，路径单引号已转义）
    state.db.backup(std::path::Path::new(&backup_path))?;

    // BUG-04: 返回备份完成后文件的真实大小
    let backup_size = std::fs::metadata(&backup_path)
        .map(|m| m.len())
        .unwrap_or(0);

    let _ = state.db.audit(
        user.username(),
        "backup_database",
        &filename,
        "success",
        serde_json::json!({"size": backup_size}),
        "",
    );

    tracing::info!("数据库已备份到 {}（{} 字节）", backup_path, backup_size);

    Ok(Json(ApiResponse::ok(serde_json::json!({
        "path": backup_path,
        "filename": filename,
        "size": backup_size,
        "timestamp": chrono::Utc::now().to_rfc3339(),
    }))))
}

/// 列出所有备份文件
pub async fn list_backups(State(_state): State<AppState>, user: AuthUser) -> AppResult<Vec<serde_json::Value>> {
    user.require_admin()?;
    let backup_dir = "data/backups";
    let mut backups: Vec<serde_json::Value> = vec![];

    if let Ok(entries) = std::fs::read_dir(backup_dir) {
        for entry in entries.flatten() {
            if let Ok(metadata) = entry.metadata() {
                if metadata.is_file() {
                    let filename = entry.file_name().to_string_lossy().to_string();
                    let size = metadata.len();
                    let modified = metadata.modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| chrono::DateTime::from_timestamp(d.as_secs() as i64, 0))
                        .flatten()
                        .map(|dt| dt.to_rfc3339())
                        .unwrap_or_default();
                    backups.push(serde_json::json!({
                        "filename": filename,
                        "size": size,
                        "modified": modified,
                    }));
                }
            }
        }
    }

    // 按修改时间倒序
    backups.sort_by(|a, b| {
        let a_time = a["modified"].as_str().unwrap_or("");
        let b_time = b["modified"].as_str().unwrap_or("");
        b_time.cmp(a_time)
    });

    Ok(Json(ApiResponse::ok(backups)))
}

/// 下载备份文件（PERF-07: 严格文件名白名单 + 流式响应）
pub async fn download_backup(
    State(_state): State<AppState>,
    user: AuthUser,
    axum::extract::Path(filename): axum::extract::Path<String>,
) -> Response {
    if user.require_admin().is_err() {
        return (
            axum::http::StatusCode::FORBIDDEN,
            Json(ApiResponse::<()>::err("FORBIDDEN", "需要管理员权限")),
        )
            .into_response();
    }

    // PERF-07: 严格白名单 ^[A-Za-z0-9._-]+\.db$，且不含路径穿越
    let valid = {
        let bytes = filename.as_bytes();
        bytes.len() <= 128
            && filename.ends_with(".db")
            && bytes
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || *c == b'.' || *c == b'_' || *c == b'-')
            && !filename.contains("..")
    };
    if !valid {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            Json(ApiResponse::<()>::err("INVALID_FILENAME", "无效的文件名")),
        )
            .into_response();
    }

    let backup_path = format!("data/backups/{}", filename);

    // PERF-07: 流式响应，避免整个文件读入内存（边缘设备 OOM 风险）
    match tokio::fs::File::open(&backup_path).await {
        Ok(file) => {
            let stream = tokio_util::io::ReaderStream::new(file);
            let body = axum::body::Body::from_stream(stream);
            (
                axum::http::StatusCode::OK,
                [
                    (axum::http::header::CONTENT_TYPE, "application/octet-stream".to_string()),
                    (
                        axum::http::header::CONTENT_DISPOSITION,
                        format!("attachment; filename=\"{}\"", filename),
                    ),
                ],
                body,
            )
                .into_response()
        }
        Err(_) => (
            axum::http::StatusCode::NOT_FOUND,
            Json(ApiResponse::<()>::err("BACKUP_NOT_FOUND", "备份文件不存在")),
        )
            .into_response(),
    }
}
