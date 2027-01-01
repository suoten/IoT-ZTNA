//! API 路由定义

mod device;
mod certificate;
mod policy;
mod alert;
mod audit;
mod health;
mod metrics;
mod behavior;
mod integration;
mod ca;
pub mod user;
mod approval;
mod model;
mod dataplane;
mod opa;

// Re-export error types for route handlers
pub use crate::error::AppResult;

use axum::{
    Router,
    response::Response,
    routing::{get, post},
    extract::State,
    http::{header::HeaderValue, Request},
    middleware::Next,
    Json,
};
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;
use tower_http::services::{ServeDir, ServeFile};
use tower_http::limit::RequestBodyLimitLayer;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::auth::{AuthUser, LoginRequest, LoginResponse};
use crate::state::AppState;
use iot_ztna_common::ApiResponse;

/// 登录暴力破解防护（SEC-09）
///
/// 以客户端 IP 为键统计最近失败次数：
/// - 10 分钟内连续失败 >= 5 次 → 锁定 15 分钟
/// - 采用滑动窗口的简化实现（固定窗口清理）
const LOGIN_MAX_FAILURES: usize = 5;
const LOGIN_WINDOW_SECS: u64 = 600;
const LOGIN_LOCKOUT_SECS: u64 = 900;

type LoginAttemptMap = Arc<Mutex<HashMap<String, Vec<Instant>>>>;

static LOGIN_ATTEMPTS: std::sync::OnceLock<LoginAttemptMap> = std::sync::OnceLock::new();

fn login_attempts() -> LoginAttemptMap {
    LOGIN_ATTEMPTS
        .get_or_init(|| Arc::new(Mutex::new(HashMap::new())))
        .clone()
}

/// 检查客户端是否处于登录锁定状态
fn check_login_lock(key: &str) -> Result<(), iot_ztna_common::Error> {
    let attempts = login_attempts();
    let mut map = attempts.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    let window = Duration::from_secs(LOGIN_WINDOW_SECS + LOGIN_LOCKOUT_SECS);

    if let Some(attempts) = map.get_mut(key) {
        attempts.retain(|t| now.duration_since(*t) < window);
        // 判定锁定：最近窗口内的失败次数达到上限，且最早一次仍在锁定期内
        if attempts.len() >= LOGIN_MAX_FAILURES {
            let earliest = attempts.iter().min().copied().unwrap_or(now);
            if now.duration_since(earliest) < Duration::from_secs(LOGIN_LOCKOUT_SECS) {
                return Err(iot_ztna_common::Error::Auth(format!(
                    "登录失败次数过多，请 {} 分钟后重试",
                    LOGIN_LOCKOUT_SECS / 60
                )).into());
            } else {
                attempts.clear();
            }
        }
    }
    Ok(())
}

/// 记录一次登录失败
fn record_login_failure(key: &str) {
    let attempts = login_attempts();
    let mut map = attempts.lock().unwrap_or_else(|e| e.into_inner());
    let attempts = map.entry(key.to_string()).or_default();
    attempts.push(Instant::now());
    attempts.retain(|t| t.elapsed() < Duration::from_secs(LOGIN_WINDOW_SECS));
}

/// 清除客户端失败记录（登录成功后）
fn clear_login_failures(key: &str) {
    let attempts = login_attempts();
    let mut map = attempts.lock().unwrap_or_else(|e| e.into_inner());
    map.remove(key);
}

/// 提取客户端标识（IP）：优先 X-Forwarded-For / X-Real-IP
fn client_key(headers: &axum::http::HeaderMap) -> String {
    headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|s| s.trim().to_string())
        .or_else(|| {
            headers
                .get("x-real-ip")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| "unknown".to_string())
}

/// 登录接口
async fn login(
    State(state): State<AppState>,
    axum::extract::ConnectInfo(_addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    headers: axum::http::HeaderMap,
    Json(req): Json<LoginRequest>,
) -> AppResult<LoginResponse> {
    let key = client_key(&headers);
    check_login_lock(&key)?;

    let db = state.db.clone();
    let username = req.username.clone();
    let password = req.password.clone();

    // 在阻塞线程中执行数据库查询 + 密码验证
    let result = tokio::task::spawn_blocking(move || -> Result<(String, String, Option<String>), iot_ztna_common::Error> {
        let conn = db.conn()?;

        let row = conn.query_row(
            "SELECT id, password_hash, role, status FROM users WHERE username = ?1",
            rusqlite::params![username],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            },
        );

        let (user_id, stored_hash, role, status) = match row {
            Ok(v) => v,
            Err(rusqlite::Error::QueryReturnedNoRows) => {
                return Err(iot_ztna_common::Error::Auth("用户名或密码错误".to_string()).into());
            }
            Err(e) => {
                return Err(iot_ztna_common::Error::Database(format!("查询用户失败: {}", e)).into());
            }
        };

        if status != "active" {
            return Err(iot_ztna_common::Error::Auth("账户已禁用，请联系管理员".to_string()).into());
        }

        if !crate::routes::user::verify_password_pub(&password, &stored_hash) {
            return Err(iot_ztna_common::Error::Auth("用户名或密码错误".to_string()).into());
        }

        // SEC-06: 旧格式（sha256$/弱 pbkdf2）哈希在登录成功后自动无感升级为 PBKDF2-310k
        let upgraded_hash = if crate::routes::user::needs_hash_upgrade(&stored_hash) {
            let new_hash = crate::routes::user::hash_password_pub(&password)
                .map_err(|e| iot_ztna_common::Error::Internal(format!("密码哈希失败: {}", e)))?;
            let _ = conn.execute(
                "UPDATE users SET password_hash = ?1 WHERE id = ?2",
                rusqlite::params![new_hash, user_id],
            );
            Some(new_hash)
        } else {
            None
        };

        // 更新最后登录时间
        let now = chrono::Utc::now().to_rfc3339();
        let _ = conn.execute(
            "UPDATE users SET last_login = ?1 WHERE id = ?2",
            rusqlite::params![now, user_id],
        );

        Ok((user_id, role, upgraded_hash))
    }).await.map_err(|e| iot_ztna_common::Error::Internal(format!("登录任务失败: {}", e)))?;

    let (_user_id, role, _upgraded) = match result {
        Ok(v) => {
            clear_login_failures(&key);
            v
        }
        Err(e) => {
            // 密码错误类失败计入限流
            if matches!(e, iot_ztna_common::Error::Auth(_)) {
                record_login_failure(&key);
            }
            return Err(e.into());
        }
    };

    let token = state.auth_config
        .sign_token(&req.username, &role, 24)
        .map_err(|e| iot_ztna_common::Error::Internal(format!("JWT 签发失败: {}", e)))?;
    Ok(Json(ApiResponse::ok(LoginResponse {
        token,
        expires_in: 86400,
        role,
    })))
}

/// 获取当前登录用户信息（FE-02）
async fn auth_me(user: AuthUser) -> AppResult<serde_json::Value> {
    Ok(Json(ApiResponse::ok(serde_json::json!({
        "username": user.username(),
        "role": user.0.role,
        "exp": user.0.exp,
    }))))
}

/// 修改自己的密码（FE-02：无需遍历用户列表，直接从 JWT 获取身份）
async fn change_own_password(
    State(state): State<AppState>,
    user: AuthUser,
    Json(req): Json<crate::routes::user::ChangePasswordRequest>,
) -> AppResult<()> {
    crate::routes::user::do_change_password(&state, user.username(), &req.old_password, &req.new_password).await?;
    Ok(Json(ApiResponse::ok(())))
}

/// 创建 API 路由
pub fn create_router(state: AppState) -> Router {
    // SEC-09: CORS 白名单来自环境变量 ZTNA_CORS_ORIGINS（逗号分隔）；
    // 未配置时默认仅同源（不注入 CORS 头），杜绝 allow_origin(Any)
    let cors = {
        let origins: Vec<axum::http::HeaderValue> = std::env::var("ZTNA_CORS_ORIGINS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .filter_map(|s| s.parse().ok())
            .collect();

        let base = CorsLayer::new().allow_methods([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::PUT,
            axum::http::Method::DELETE,
            axum::http::Method::OPTIONS,
        ]);
        if origins.is_empty() {
            // 同源部署：不启用跨域
            base
        } else {
            base.allow_headers([
                axum::http::header::AUTHORIZATION,
                axum::http::header::CONTENT_TYPE,
                axum::http::header::ACCEPT,
            ])
            .allow_origin(origins)
        }
    };

    let api_v1 = Router::new()
        // 认证
        .route("/auth/login", post(login))
        .route("/auth/me", get(auth_me))
        .route("/auth/me/password", post(change_own_password))
        // 设备管理
        .route("/devices", get(device::list_devices).post(device::register_device))
        .route("/devices/:id", get(device::get_device).delete(device::delete_device))
        .route("/devices/:id/revoke", axum::routing::post(device::revoke_device))
        .route("/devices/:id/reactivate", axum::routing::post(device::reactivate_device))
        .route("/devices/:id/maintenance", axum::routing::post(device::set_maintenance))
        // 证书管理
        .route("/certificates", get(certificate::list_certificates))
        .route("/certificates/crl", get(certificate::get_crl))
        .route("/certificates/revocation-check", get(certificate::check_revocation))
        .route("/certificates/:id", get(certificate::get_certificate))
        .route("/certificates/:id/renew", axum::routing::post(certificate::renew_certificate))
        .route("/certificates/:id/revoke", axum::routing::post(certificate::revoke_certificate))
        // 策略管理 - 注意: 静态路由必须在动态路由之前
        .route("/policies", get(policy::list_policies).post(policy::create_policy))
        .route("/policies/default-rules", get(policy::default_rules))
        .route("/policies/templates", get(policy::policy_templates))
        .route("/policies/:id", get(policy::get_policy).put(policy::update_policy).delete(policy::delete_policy))
        .route("/policies/:id/publish", axum::routing::post(policy::publish_policy))
        .route("/policies/:id/simulate", axum::routing::post(policy::simulate_policy))
        .route("/policies/:id/versions", get(policy::list_policy_versions))
        .route("/policies/:id/rollback/:version_id", axum::routing::post(policy::rollback_policy))
        // 策略审批流程
        .route("/approvals", get(approval::list_approvals).post(approval::submit_approval))
        .route("/approvals/pending", get(approval::list_pending))
        .route("/approvals/:id", get(approval::get_approval))
        .route("/approvals/:id/review", axum::routing::post(approval::review_approval))
        // 告警
        .route("/alerts", get(alert::list_alerts))
        .route("/alerts/:id/ack", axum::routing::post(alert::acknowledge_alert))
        // 审计
        .route("/audit/logs", get(audit::list_audit_logs))
        .route("/audit/compliance-report", get(audit::compliance_report))
        .route("/audit/verify", get(audit::verify_audit_integrity))
        // 健康 & 指标
        .route("/health", get(health::health_check))
        .route("/metrics", get(metrics::prometheus_metrics))
        // 行为检测 - 注意: 静态路由必须在动态路由之前
        .route("/behavior/stats", get(behavior::behavior_stats))
        .route("/behavior/:spiffe_id/assess", get(behavior::assess_behavior))
        .route("/behavior/:spiffe_id/baseline", get(behavior::get_baseline))
        .route("/behavior/:spiffe_id/update-baseline", axum::routing::post(behavior::update_baseline))
        // 数据面统计
        .route("/dataplane/stats", get(dataplane::dataplane_stats))
        .route("/dataplane/clear", axum::routing::post(dataplane::clear_all_rules))
        // 模型管理
        .route("/models/info", get(model::get_model_info))
        .route("/models/versions", get(model::list_model_versions))
        .route("/models/train", axum::routing::post(model::train_model))
        .route("/models/fine-tune", axum::routing::post(model::fine_tune_model))
        .route("/models/:id/activate", axum::routing::post(model::activate_model_version))
        .route("/models/:id/rollback", axum::routing::post(model::rollback_model_version))
        .route("/models/:id", axum::routing::delete(model::delete_model_version))
        .route("/models/:id/export", get(model::export_model))
        // OPA/Rego 策略引擎
        .route("/opa/simulate", axum::routing::post(opa::simulate_rego))
        .route("/opa/default-rules", get(opa::default_rego_rules))
        .route("/opa/revision", get(opa::rego_revision))
        .route("/opa/bundle/pack", axum::routing::post(opa::pack_bundle))
        .route("/opa/bundle/hot-load/:revision", axum::routing::post(opa::hot_load_bundle))
        .route("/opa/bundle/sync", axum::routing::post(opa::sync_bundle))
        // 集成对接
        .route("/integrations/device-events", axum::routing::post(integration::receive_device_event))
        .route("/integrations/sync-devices", axum::routing::post(integration::sync_devices))
        // CA 管理
        .route("/ca/cert", get(ca::download_ca_cert))
        .route("/ca/regenerate", axum::routing::post(ca::regenerate_ca))
        .route("/ca/backup", axum::routing::post(ca::backup_database))
        .route("/ca/backups", get(ca::list_backups))
        .route("/ca/backups/:filename", get(ca::download_backup))
        // 用户管理
        .route("/users", get(user::list_users).post(user::create_user))
        .route("/users/:id", axum::routing::put(user::update_user).delete(user::delete_user))
        .route("/users/:id/password", axum::routing::post(user::change_password))
        .route("/users/:id/reset-password", axum::routing::post(user::reset_password))
        // SEC-09: 限制请求体大小，防止超大 JSON 导致 OOM
        .layer(RequestBodyLimitLayer::new(2 * 1024 * 1024));

    // 前端静态文件服务（SPA fallback: 找不到文件时返回 index.html）
    let static_dir = std::env::var("ZTNA_STATIC_DIR").unwrap_or_else(|_| "console/dist".to_string());
    let index_file = format!("{}/index.html", &static_dir);
    let serve_dir = ServeDir::new(&static_dir)
        .append_index_html_on_directories(true)
        .fallback(ServeFile::new(index_file));

    // SEC-09: 基础安全响应头（from_fn 形式，避免 map_response 的泛型推断问题）
    async fn security_headers_middleware(req: Request<axum::body::Body>, next: Next) -> Response {
        let mut res = next.run(req).await;
        let h = res.headers_mut();
        h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
        h.insert("x-frame-options", HeaderValue::from_static("DENY"));
        h.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
        res
    }

    Router::new()
        .route("/ws", get(crate::ws::ws_handler))
        .nest("/api/v1", api_v1)
        .fallback_service(serve_dir)
        .layer(axum::middleware::from_fn(security_headers_middleware))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .layer(axum::middleware::from_fn_with_state(
            state.auth_config.clone(),
            crate::auth::jwt_auth_middleware,
        ))
        .with_state(state)
}
