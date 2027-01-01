//! 用户管理路由
//!
//! 提供用户 CRUD、密码修改、角色管理 API。
//! 密码使用 PBKDF2-HMAC-SHA256（310,000 轮，ring 实现）进行哈希存储（SEC-06）。
//! 全部操作者身份取自 JWT Claims，杜绝客户端自报（SEC-11）。

use crate::auth::AuthUser;
use crate::error::{AppError, AppResult};
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::Json;
use iot_ztna_common::ApiResponse;
use serde::{Deserialize, Serialize};
use sha2::Digest;

/// PBKDF2 迭代次数（OWASP 2024 推荐 SHA-256 >= 600k，边缘设备取 310k 平衡值）
pub const PBKDF2_ITERATIONS: u32 = 310_000;

// === 数据结构 ===

#[derive(Debug, Clone, Serialize)]
pub struct User {
    pub id: String,
    pub username: String,
    pub role: String,
    pub status: String,
    pub created_at: String,
    pub last_login: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateUserRequest {
    pub username: String,
    pub password: String,
    pub role: String,
}

#[derive(Debug, Deserialize)]
pub struct UpdateUserRequest {
    pub role: Option<String>,
    pub status: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ChangePasswordRequest {
    pub old_password: String,
    pub new_password: String,
}

#[derive(Debug, Deserialize)]
pub struct ResetPasswordRequest {
    pub new_password: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserListResponse {
    pub users: Vec<User>,
    pub total: usize,
}

// === 密码哈希（SEC-06: ring::pbkdf2，310k 迭代）===

/// 使用 PBKDF2-HMAC-SHA256 哈希密码
///
/// 存储格式: pbkdf2-sha256$<iterations>$<salt_hex>$<hash_hex>
pub fn hash_password(password: &str) -> Result<String, String> {
    use ring::pbkdf2;
    use rand::RngCore;

    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);

    let mut out = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        std::num::NonZeroU32::new(PBKDF2_ITERATIONS).expect("PBKDF2 迭代次数必须大于 0"),
        &salt,
        password.as_bytes(),
        &mut out,
    );

    Ok(format!(
        "pbkdf2-sha256${}${}${}",
        PBKDF2_ITERATIONS,
        hex::encode(salt),
        hex::encode(out)
    ))
}

/// 公共密码哈希函数（供登录哈希自动升级调用）
pub fn hash_password_pub(password: &str) -> Result<String, String> {
    hash_password(password)
}

/// 判断存量哈希是否为弱格式（需要自动升级）
pub fn needs_hash_upgrade(stored: &str) -> bool {
    !stored.starts_with(&format!("pbkdf2-sha256${}$", PBKDF2_ITERATIONS))
}

/// 验证密码（兼容旧格式：pbkdf2-sha256 / pbkdf2 / sha256）
pub fn verify_password(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    match parts.first().copied() {
        Some("pbkdf2-sha256") => verify_ring_pbkdf2(password, stored),
        Some("pbkdf2") if parts.len() == 4 => verify_pbkdf2(password, stored),
        Some("sha256") if parts.len() == 3 => verify_legacy_sha256(password, stored),
        _ => false,
    }
}

/// 公共密码验证函数（供外部模块调用）
pub fn verify_password_pub(password: &str, stored: &str) -> bool {
    verify_password(password, stored)
}

/// ring PBKDF2 验证（常量时间）
fn verify_ring_pbkdf2(password: &str, stored: &str) -> bool {
    use ring::pbkdf2;
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 4 {
        return false;
    }
    let iterations: u32 = match parts[1].parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let salt = match hex::decode(parts[2]) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let expected = match hex::decode(parts[3]) {
        Ok(v) => v,
        Err(_) => return false,
    };

    let mut out = [0u8; 32];
    match pbkdf2::verify(
        pbkdf2::PBKDF2_HMAC_SHA256,
        std::num::NonZeroU32::new(iterations).unwrap_or_else(|| {
            std::num::NonZeroU32::new(PBKDF2_ITERATIONS).expect("PBKDF2 迭代次数必须大于 0")
        }),
        &salt,
        password.as_bytes(),
        &expected,
    ) {
        Ok(()) => true,
        Err(_) => false,
    }
}

/// 兼容旧的手写 PBKDF2 格式验证
fn verify_pbkdf2(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 4 {
        return false;
    }
    let iterations: usize = match parts[1].parse() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let salt = match hex::decode(parts[2]) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let expected = match hex::decode(parts[3]) {
        Ok(v) => v,
        Err(_) => return false,
    };

    let mut derived = vec![0u8; expected.len()];
    pbkdf2_hmac_sha256(password.as_bytes(), &salt, iterations, &mut derived);

    if derived.len() != expected.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in derived.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// 兼容旧的弱 SHA-256 加盐迭代格式验证（仅用于无感升级，不再新增）
fn verify_legacy_sha256(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 3 {
        return false;
    }
    let salt = match hex::decode(parts[1]) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let expected = match hex::decode(parts[2]) {
        Ok(v) => v,
        Err(_) => return false,
    };

    let mut hasher = sha2::Sha256::new();
    sha2::Digest::update(&mut hasher, &salt);
    sha2::Digest::update(&mut hasher, password.as_bytes());
    let mut hash = sha2::Digest::finalize(hasher).to_vec();
    for _ in 0..100 {
        let mut h = sha2::Sha256::new();
        sha2::Digest::update(&mut h, &hash);
        hash = sha2::Digest::finalize(h).to_vec();
    }

    if hash.len() != expected.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in hash.iter().zip(expected.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// PBKDF2-HMAC-SHA256 手动实现（仅用于旧格式兼容验证）
fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: usize, output: &mut [u8]) {
    let block_size = 32; // SHA256 输出大小
    let mut block_index = 1u32;

    for chunk in output.chunks_mut(block_size) {
        // U1 = HMAC-SHA256(password, salt || INT(block_index))
        let mut msg = salt.to_vec();
        msg.extend_from_slice(&block_index.to_be_bytes());

        let mut u = hmac_sha256(password, &msg);
        let mut result = u.clone();

        for _ in 1..iterations {
            u = hmac_sha256(password, &u);
            for (r, u_byte) in result.iter_mut().zip(u.iter()) {
                *r ^= u_byte;
            }
        }

        let copy_len = chunk.len().min(result.len());
        chunk[..copy_len].copy_from_slice(&result[..copy_len]);
        block_index += 1;
    }
}

/// HMAC-SHA256（仅用于旧格式兼容验证）
fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    let block_size = 64; // SHA256 块大小

    let key = if key.len() > block_size {
        let mut hasher = sha2::Sha256::new();
        hasher.update(key);
        hasher.finalize().to_vec()
    } else {
        key.to_vec()
    };

    let mut padded_key = vec![0u8; block_size];
    padded_key[..key.len()].copy_from_slice(&key);

    let ipad: Vec<u8> = padded_key.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = padded_key.iter().map(|b| b ^ 0x5c).collect();

    let mut inner = sha2::Sha256::new();
    inner.update(&ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = sha2::Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize().to_vec()
}

// === 路由处理函数 ===

/// 列出所有用户（仅管理员，SEC-02）
pub async fn list_users(
    State(state): State<AppState>,
    user: AuthUser,
) -> AppResult<UserListResponse> {
    user.require_admin()?;
    let conn = state.db.conn()?;
    let mut stmt = conn
        .prepare("SELECT id, username, role, status, created_at, last_login FROM users ORDER BY created_at")
        .map_err(|e| AppError::from(iot_ztna_common::Error::Database(format!("查询用户列表失败: {}", e))))?;

    let users = stmt
        .query_map([], |row| {
            Ok(User {
                id: row.get(0)?,
                username: row.get(1)?,
                role: row.get(2)?,
                status: row.get(3)?,
                created_at: row.get(4)?,
                last_login: row.get(5).ok(),
            })
        })
        .map_err(|e| AppError::from(iot_ztna_common::Error::Database(format!("查询用户列表失败: {}", e))))?
        .filter_map(|r| r.ok())
        .collect::<Vec<_>>();

    let total = users.len();
    Ok(Json(ApiResponse::ok(UserListResponse { users, total })))
}

/// 创建用户（仅管理员，SEC-02）
pub async fn create_user(
    State(state): State<AppState>,
    user: AuthUser,
    Json(req): Json<CreateUserRequest>,
) -> AppResult<User> {
    user.require_admin()?;

    // 验证角色
    if !["admin", "operator", "auditor"].contains(&req.role.as_str()) {
        return Err(AppError::from(iot_ztna_common::Error::Config(
            "角色必须是 admin、operator 或 auditor".to_string(),
        )));
    }

    // 验证用户名长度
    if req.username.len() < 3 || req.username.len() > 32 {
        return Err(AppError::from(iot_ztna_common::Error::Config(
            "用户名长度必须在 3-32 个字符之间".to_string(),
        )));
    }

    // 验证密码强度
    if req.password.len() < 6 {
        return Err(AppError::from(iot_ztna_common::Error::Config(
            "密码长度至少 6 个字符".to_string(),
        )));
    }

    let password_hash = hash_password(&req.password)
        .map_err(|e| AppError::from(iot_ztna_common::Error::Internal(format!("密码哈希失败: {}", e))))?;

    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();

    let conn = state.db.conn()?;
    conn.execute(
        "INSERT INTO users (id, username, password_hash, role, status, created_at) VALUES (?1, ?2, ?3, ?4, 'active', ?5)",
        rusqlite::params![id, req.username, password_hash, req.role, now],
    )
    .map_err(|e| {
        if e.to_string().contains("UNIQUE") {
            AppError::from(iot_ztna_common::Error::Config(
                "用户名已存在".to_string(),
            ))
        } else {
            AppError::from(iot_ztna_common::Error::Database(format!("创建用户失败: {}", e)))
        }
    })?;
    drop(conn); // 释放锁，避免审计写入死锁

    // SEC-11: 操作者取自 JWT Claims
    let _ = state.db.audit(
        user.username(),
        "create_user",
        &format!("user:{}", req.username),
        "success",
        serde_json::json!({"role": req.role}),
        "",
    );

    Ok(Json(ApiResponse::ok(User {
        id,
        username: req.username,
        role: req.role,
        status: "active".to_string(),
        created_at: now,
        last_login: None,
    })))
}

/// 更新用户角色/状态（仅管理员；BUG-09: 最后一个管理员保护在事务内执行）
pub async fn update_user(
    State(state): State<AppState>,
    user: AuthUser,
    Path(user_id): Path<String>,
    Json(req): Json<UpdateUserRequest>,
) -> AppResult<()> {
    user.require_admin()?;

    let mut updates = Vec::new();
    let mut params: Vec<rusqlite::types::Value> = Vec::new();

    if let Some(role) = &req.role {
        if !["admin", "operator", "auditor"].contains(&role.as_str()) {
            return Err(AppError::from(iot_ztna_common::Error::Config(
                "角色必须是 admin、operator 或 auditor".to_string(),
            )));
        }
        updates.push("role = ?");
        params.push(rusqlite::types::Value::Text(role.clone()));
    }

    if let Some(status) = &req.status {
        if !["active", "disabled"].contains(&status.as_str()) {
            return Err(AppError::from(iot_ztna_common::Error::Config(
                "状态必须是 active 或 disabled".to_string(),
            )));
        }
        updates.push("status = ?");
        params.push(rusqlite::types::Value::Text(status.clone()));
    }

    if updates.is_empty() {
        return Ok(Json(ApiResponse::ok(())));
    }

    updates.push("updated_at = ?");
    params.push(rusqlite::types::Value::Text(chrono::Utc::now().to_rfc3339()));

    let state_db = state.db.clone();
    let user_id_clone = user_id.clone();
    let has_role_change = req.role.is_some();
    let has_status_change = req.status.as_deref() == Some("disabled");
    let audit_role = req.role.clone();
    let audit_status = req.status.clone();

    // BUG-09: 校验 + 更新放进 IMMEDIATE 事务，防止竞态
    let result = tokio::task::spawn_blocking(move || -> Result<(), iot_ztna_common::Error> {
        let mut conn = state_db.conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| iot_ztna_common::Error::Database(format!("开启事务失败: {}", e)))?;

        if has_role_change || has_status_change {
            // 目标用户当前是否为活跃管理员
            let target_is_admin: i64 = tx.query_row(
                "SELECT COUNT(*) FROM users WHERE id = ?1 AND role = 'admin' AND status = 'active'",
                rusqlite::params![user_id_clone],
                |row| row.get(0),
            )
            .map_err(|e| iot_ztna_common::Error::Database(format!("查询用户失败: {}", e)))?;

            if target_is_admin > 0 {
                // 变更后仍保持 admin 且 active 则无需检查数量
                let still_admin = req.role.as_deref().map(|r| r == "admin").unwrap_or(true)
                    && req.status.as_deref().map(|s| s == "active").unwrap_or(true);
                if !still_admin {
                    let admin_count: i64 = tx.query_row(
                        "SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active' AND id != ?1",
                        rusqlite::params![user_id_clone],
                        |row| row.get(0),
                    )
                    .map_err(|e| iot_ztna_common::Error::Database(format!("查询管理员数量失败: {}", e)))?;
                    if admin_count == 0 {
                        return Err(iot_ztna_common::Error::Config(
                            "不能降级或禁用最后一个管理员账户".to_string(),
                        ).into());
                    }
                }
            }
        }

        let set_clause = updates.join(", ");
        let sql = format!("UPDATE users SET {} WHERE id = ?", set_clause);
        tx.execute(&sql, rusqlite::params_from_iter(params))
            .map_err(|e| iot_ztna_common::Error::Database(format!("更新用户失败: {}", e)))?;
        tx.commit()
            .map_err(|e| iot_ztna_common::Error::Database(format!("提交事务失败: {}", e)))?;
        Ok(())
    })
    .await
    .map_err(|e| AppError::from(iot_ztna_common::Error::Internal(format!("更新用户任务失败: {}", e))))?;

    result?;

    // SEC-11: 审计日志（原实现缺失）
    let _ = state.db.audit(
        user.username(),
        "update_user",
        &format!("user:{}", user_id),
        "success",
        serde_json::json!({"role": audit_role, "status": audit_status}),
        "",
    );

    Ok(Json(ApiResponse::ok(())))
}

/// 删除用户（仅管理员；BUG-09: 计数与删除放进事务，并补齐审计）
pub async fn delete_user(
    State(state): State<AppState>,
    user: AuthUser,
    Path(user_id): Path<String>,
) -> AppResult<()> {
    user.require_admin()?;

    let state_db = state.db.clone();
    let user_id_clone = user_id.clone();

    let result = tokio::task::spawn_blocking(move || -> Result<(), iot_ztna_common::Error> {
        let mut conn = state_db.conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| iot_ztna_common::Error::Database(format!("开启事务失败: {}", e)))?;

        let user_role: String = tx
            .query_row(
                "SELECT role FROM users WHERE id = ?1",
                rusqlite::params![user_id_clone],
                |row| row.get(0),
            )
            .map_err(|e| iot_ztna_common::Error::Database(format!("查询用户失败: {}", e)))?;

        if user_role == "admin" {
            let admin_count: i64 = tx
                .query_row(
                    "SELECT COUNT(*) FROM users WHERE role = 'admin' AND status = 'active' AND id != ?1",
                    rusqlite::params![user_id_clone],
                    |row| row.get(0),
                )
                .map_err(|e| iot_ztna_common::Error::Database(format!("查询管理员数量失败: {}", e)))?;
            if admin_count == 0 {
                return Err(iot_ztna_common::Error::Config(
                    "不能删除最后一个管理员账户".to_string(),
                ).into());
            }
        }

        tx.execute("DELETE FROM users WHERE id = ?1", rusqlite::params![user_id_clone])
            .map_err(|e| iot_ztna_common::Error::Database(format!("删除用户失败: {}", e)))?;
        tx.commit()
            .map_err(|e| iot_ztna_common::Error::Database(format!("提交事务失败: {}", e)))?;
        Ok(())
    })
    .await
    .map_err(|e| AppError::from(iot_ztna_common::Error::Internal(format!("删除用户任务失败: {}", e))))?;

    result?;

    // SEC-11: 补齐审计日志
    let _ = state.db.audit(
        user.username(),
        "delete_user",
        &format!("user:{}", user_id),
        "success",
        serde_json::json!({}),
        "",
    );

    Ok(Json(ApiResponse::ok(())))
}

/// 修改指定用户密码（管理员或本人）
pub async fn change_password(
    State(state): State<AppState>,
    user: AuthUser,
    Path(user_id): Path<String>,
    Json(req): Json<ChangePasswordRequest>,
) -> AppResult<()> {
    // FE-02: 按用户名（id 路径兼容旧前端传用户名/id 两种情况）查库后校验归属
    let target_username = lookup_username(&state, &user_id)?;
    user.require_admin_or_self(&target_username)?;

    do_change_password(&state, &target_username, &req.old_password, &req.new_password).await?;

    let _ = state.db.audit(
        user.username(),
        "change_password",
        &format!("user:{}", target_username),
        "success",
        serde_json::json!({}),
        "",
    );

    Ok(Json(ApiResponse::ok(())))
}

/// 修改密码的实际实现（供 /users/:id/password 与 /auth/me/password 复用）
pub async fn do_change_password(
    state: &AppState,
    username: &str,
    old_password: &str,
    new_password: &str,
) -> Result<(), AppError> {
    if new_password.len() < 6 {
        return Err(AppError::from(iot_ztna_common::Error::Config(
            "新密码长度至少 6 个字符".to_string(),
        )));
    }

    let db = state.db.clone();
    let username = username.to_string();
    let old_password = old_password.to_string();
    let new_password = new_password.to_string();

    tokio::task::spawn_blocking(move || -> Result<(), iot_ztna_common::Error> {
        let conn = db.conn()?;

        let stored_hash: String = conn
            .query_row(
                "SELECT password_hash FROM users WHERE username = ?1",
                rusqlite::params![username],
                |row| row.get(0),
            )
            .map_err(|_| iot_ztna_common::Error::Auth("用户不存在".to_string()))?;

        if !verify_password(&old_password, &stored_hash) {
            return Err(iot_ztna_common::Error::Auth("旧密码不正确".to_string()).into());
        }

        let new_hash = hash_password(&new_password)
            .map_err(|e| iot_ztna_common::Error::Internal(format!("密码哈希失败: {}", e)))?;

        let now = chrono::Utc::now().to_rfc3339();
        conn.execute(
            "UPDATE users SET password_hash = ?1, updated_at = ?2 WHERE username = ?3",
            rusqlite::params![new_hash, now, username],
        )
        .map_err(|e| iot_ztna_common::Error::Database(format!("更新密码失败: {}", e)))?;
        Ok(())
    })
    .await
    .map_err(|e| AppError::from(iot_ztna_common::Error::Internal(format!("修改密码任务失败: {}", e))))?
    .map_err(AppError::from)
}

/// 按路径参数解析用户名（兼容传 id 或 username）
fn lookup_username(state: &AppState, id_or_name: &str) -> Result<String, AppError> {
    let conn = state.db.conn()?;
    let row: Option<String> = conn
        .query_row(
            "SELECT username FROM users WHERE id = ?1",
            rusqlite::params![id_or_name],
            |row| row.get(0),
        )
        .ok();
    Ok(row.or_else(|| {
        conn.query_row(
            "SELECT username FROM users WHERE username = ?1",
            rusqlite::params![id_or_name],
            |row| row.get(0),
        )
        .ok()
    })
    .ok_or_else(|| AppError::from(iot_ztna_common::Error::Config(format!("用户不存在: {}", id_or_name))))?)
}

/// 管理员重置用户密码（仅管理员，SEC-02/11）
pub async fn reset_password(
    State(state): State<AppState>,
    user: AuthUser,
    Path(user_id): Path<String>,
    Json(req): Json<ResetPasswordRequest>,
) -> AppResult<()> {
    user.require_admin()?;

    if req.new_password.len() < 6 {
        return Err(AppError::from(iot_ztna_common::Error::Config(
            "新密码长度至少 6 个字符".to_string(),
        )));
    }

    let new_hash = hash_password(&req.new_password)
        .map_err(|e| AppError::from(iot_ztna_common::Error::Internal(format!("密码哈希失败: {}", e))))?;

    let conn = state.db.conn()?;
    let updated = conn
        .execute(
            "UPDATE users SET password_hash = ?1, updated_at = ?2 WHERE id = ?3 OR username = ?3",
            rusqlite::params![new_hash, chrono::Utc::now().to_rfc3339(), user_id],
        )
        .map_err(|e| AppError::from(iot_ztna_common::Error::Database(format!("重置密码失败: {}", e))))?;

    if updated == 0 {
        return Err(AppError::from(iot_ztna_common::Error::Config(format!("用户不存在: {}", user_id))));
    }
    drop(conn);

    // SEC-11: 补齐审计日志
    let _ = state.db.audit(
        user.username(),
        "reset_password",
        &format!("user:{}", user_id),
        "success",
        serde_json::json!({}),
        "",
    );

    Ok(Json(ApiResponse::ok(())))
}

/// 初始化默认管理员（如果 users 表为空）
///
/// SEC-07: 不再默认 admin123。未设置 ZTNA_ADMIN_PASS 时生成 CSPRNG 随机口令
/// 并仅在首次启动时打印到控制台，要求管理员立即修改。
pub fn init_default_users(db: &iot_ztna_storage::Database) -> Result<(), iot_ztna_common::Error> {
    let conn = db.conn()?;

    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM users", [], |row| row.get(0))
        .map_err(|e| iot_ztna_common::Error::Database(format!("查询用户数量失败: {}", e)))?;

    if count > 0 {
        tracing::info!("用户表已有 {} 个用户，跳过初始化", count);
        return Ok(());
    }

    // 从环境变量读取管理员凭据
    let admin_user = std::env::var("ZTNA_ADMIN_USER").unwrap_or_else(|_| "admin".to_string());
    let admin_role = std::env::var("ZTNA_ADMIN_ROLE").unwrap_or_else(|_| "admin".to_string());

    let admin_pass = match std::env::var("ZTNA_ADMIN_PASS") {
        Ok(p) if !p.is_empty() && p != "admin123" => p,
        _ => {
            // SEC-07: 禁止默认弱口令，生成一次性随机初始口令
            let generated = generate_random_password();
            eprintln!();
            eprintln!("=============================================================");
            eprintln!("  [安全提示] 首次启动已生成一次性管理员初始口令：");
            eprintln!();
            eprintln!("      用户名: {}", admin_user);
            eprintln!("      初始口令: {}", generated);
            eprintln!();
            eprintln!("  请立即登录控制台并修改该口令！");
            eprintln!("  也可通过环境变量 ZTNA_ADMIN_PASS 预先指定初始口令。");
            eprintln!("=============================================================");
            eprintln!();
            generated
        }
    };

    let password_hash = hash_password(&admin_pass)
        .map_err(|e| iot_ztna_common::Error::Internal(format!("密码哈希失败: {}", e)))?;

    let id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().to_rfc3339();

    conn.execute(
        "INSERT INTO users (id, username, password_hash, role, status, created_at) VALUES (?1, ?2, ?3, ?4, 'active', ?5)",
        rusqlite::params![id, admin_user, password_hash, admin_role, now],
    )
    .map_err(|e| iot_ztna_common::Error::Database(format!("创建默认管理员失败: {}", e)))?;

    tracing::info!(username = %admin_user, "默认管理员已创建");

    Ok(())
}

/// 生成 CSPRNG 随机口令（16 字节 → 32 hex 字符）
fn generate_random_password() -> String {
    use ring::rand::{SecureRandom, SystemRandom};
    let rng = SystemRandom::new();
    let mut buf = [0u8; 16];
    rng.fill(&mut buf)
        .unwrap_or_else(|_| panic!("系统 CSPRNG 不可用，无法生成初始口令"));
    hex::encode(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SEC-06: 新哈希必须是 310k 轮 PBKDF2，且旧弱格式可验证并可升级
    #[test]
    fn pbkdf2_hash_verify_roundtrip() {
        let stored = hash_password("s3cret-pass").unwrap();
        assert!(stored.starts_with("pbkdf2-sha256$310000$"));
        assert!(verify_password("s3cret-pass", &stored));
        assert!(!verify_password("wrong-pass", &stored));
        assert!(needs_hash_upgrade(&stored) == false);
    }

    #[test]
    fn legacy_sha256_still_verifiable() {
        // 旧格式（100 轮 SHA-256）：admin/admin123 风格样例
        let mut salt_bytes = [0u8; 16];
        salt_bytes.copy_from_slice(&[1u8; 16]);
        let mut hasher = sha2::Sha256::new();
        sha2::Digest::update(&mut hasher, &salt_bytes);
        sha2::Digest::update(&mut hasher, b"test123");
        let mut hash = sha2::Digest::finalize(hasher).to_vec();
        for _ in 0..100 {
            let mut h = sha2::Sha256::new();
            sha2::Digest::update(&mut h, &hash);
            hash = sha2::Digest::finalize(h).to_vec();
        }
        let stored = format!("sha256${}${}", hex::encode(salt_bytes), hex::encode(hash));
        assert!(verify_password("test123", &stored));
        assert!(needs_hash_upgrade(&stored));
    }
}
