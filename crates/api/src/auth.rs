//! 管理面 JWT + RBAC 认证中间件
//!
//! 使用 HMAC-SHA256 实现 JWT 签发与验证，不依赖外部 JWT crate。
//!
//! 安全特性（SEC-01/02/08 整改）:
//! - 白名单基于精确路径匹配，杜绝子串绕过
//! - /ws 不再匿名豁免，需要 token 查询参数认证
//! - 验签使用常量时间比较，且校验 JWT header alg == HS256
//! - Claims 注入 request extensions，路由通过 AuthUser 提取器做 RBAC

use axum::{
    extract::Request,
    http::{header, request::Parts, StatusCode},
    middleware::Next,
    response::Response,
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::sync::Arc;

type HmacSha256 = Hmac<Sha256>;

/// JWT Claims
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: String, // 用户名
    pub role: String, // 角色: admin / operator / auditor
    pub exp: usize,   // 过期时间（unix timestamp）
    pub iat: usize,   // 签发时间
}

impl Claims {
    /// 认证关闭时注入的匿名管理员身份（仅用于本地开发调试）
    pub fn anonymous_admin() -> Self {
        Self {
            sub: "anonymous".to_string(),
            role: "admin".to_string(),
            exp: 0,
            iat: 0,
        }
    }
}

/// 用户角色枚举
#[derive(Debug, Clone, PartialEq)]
pub enum Role {
    Admin,    // 管理员：全部权限
    Operator, // 操作员：设备/策略/证书管理
    Auditor,  // 审计员：只读
}

impl Role {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "admin" => Some(Self::Admin),
            "operator" => Some(Self::Operator),
            "auditor" => Some(Self::Auditor),
            _ => None,
        }
    }

    pub fn can_write(&self) -> bool {
        matches!(self, Self::Admin | Self::Operator)
    }

    pub fn can_delete(&self) -> bool {
        matches!(self, Self::Admin)
    }

    pub fn can_read(&self) -> bool {
        true
    }
}

/// 已认证用户（从 JWT Claims 提取，用于路由级 RBAC）
///
/// 用法：在处理函数签名中添加 `user: AuthUser` 参数，
/// 然后调用 `user.require_admin()?` / `user.require_write()?`。
#[derive(Debug, Clone)]
pub struct AuthUser(pub Claims);

impl AuthUser {
    /// 解析角色（未知角色按 auditor 处理）
    pub fn role(&self) -> Role {
        Role::from_str(&self.0.role).unwrap_or(Role::Auditor)
    }

    pub fn username(&self) -> &str {
        &self.0.sub
    }

    /// 要求管理员权限
    pub fn require_admin(&self) -> Result<(), iot_ztna_common::Error> {
        if self.role() == Role::Admin {
            Ok(())
        } else {
            Err(iot_ztna_common::Error::Auth(
                "权限不足：此操作需要管理员角色 (admin)".to_string(),
            ))
        }
    }

    /// 要求写权限（管理员或操作员）
    pub fn require_write(&self) -> Result<(), iot_ztna_common::Error> {
        if self.role().can_write() {
            Ok(())
        } else {
            Err(iot_ztna_common::Error::Auth(
                "权限不足：审计员 (auditor) 为只读角色".to_string(),
            ))
        }
    }

    /// 要求管理员或指定用户本人（用于修改自己的密码等场景）
    pub fn require_admin_or_self(&self, username: &str) -> Result<(), iot_ztna_common::Error> {
        if self.role() == Role::Admin || self.0.sub == username {
            Ok(())
        } else {
            Err(iot_ztna_common::Error::Auth(
                "权限不足：仅能修改自己的信息，或需要管理员角色".to_string(),
            ))
        }
    }
}

#[axum::async_trait]
impl<S> axum::extract::FromRequestParts<S> for AuthUser {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Claims>()
            .cloned()
            .map(AuthUser)
            .ok_or(StatusCode::UNAUTHORIZED)
    }
}

/// JWT 认证配置
#[derive(Clone)]
pub struct AuthConfig {
    pub secret: Vec<u8>,
    pub enabled: bool,
}

impl AuthConfig {
    pub fn new(secret: &str, enabled: bool) -> Self {
        Self {
            secret: secret.as_bytes().to_vec(),
            enabled,
        }
    }

    /// 签发 JWT token（HS256）
    pub fn sign_token(&self, username: &str, role: &str, hours: i64) -> Result<String, String> {
        let now = chrono::Utc::now().timestamp() as usize;
        let claims = Claims {
            sub: username.to_string(),
            role: role.to_string(),
            exp: now + (hours * 3600) as usize,
            iat: now,
        };

        let header = serde_json::json!({"alg": "HS256", "typ": "JWT"});
        let header_b64 = base64_url_encode(serde_json::to_string(&header).unwrap().as_bytes());
        let claims_b64 = base64_url_encode(serde_json::to_string(&claims).unwrap().as_bytes());
        let signing_input = format!("{}.{}", header_b64, claims_b64);

        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.secret).map_err(|e| format!("HMAC 密钥错误: {}", e))?;
        mac.update(signing_input.as_bytes());
        let signature = mac.finalize().into_bytes();
        let sig_b64 = base64_url_encode(&signature);

        Ok(format!("{}.{}", signing_input, sig_b64))
    }

    /// 验证 JWT token
    pub fn verify_token(&self, token: &str) -> Result<Claims, String> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err("JWT 格式无效".to_string());
        }

        // SEC-08: 校验 header alg 白名单，拒绝 alg 混淆攻击
        let header_json = base64_url_decode(parts[0]).map_err(|e| format!("Header 解码失败: {}", e))?;
        let header: serde_json::Value = serde_json::from_slice(&header_json)
            .map_err(|e| format!("Header 解析失败: {}", e))?;
        let alg = header.get("alg").and_then(|v| v.as_str()).unwrap_or("");
        if alg != "HS256" {
            return Err(format!("不支持的 JWT 算法: {}（仅允许 HS256）", alg));
        }

        let signing_input = format!("{}.{}", parts[0], parts[1]);

        // 验证签名
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.secret)
            .map_err(|e| format!("HMAC 密钥错误: {}", e))?;
        mac.update(signing_input.as_bytes());
        let expected_sig = mac.finalize().into_bytes();

        let provided_sig = base64_url_decode(parts[2]).map_err(|e| format!("签名解码失败: {}", e))?;

        // SEC-08: 常量时间比较，防止时序侧信道
        if !constant_time_eq(&expected_sig, &provided_sig) {
            return Err("JWT 签名不匹配".to_string());
        }

        // 解析 Claims
        let claims_json = base64_url_decode(parts[1])
            .map_err(|e| format!("Claims 解码失败: {}", e))?;
        let claims: Claims = serde_json::from_slice(&claims_json)
            .map_err(|e| format!("Claims 解析失败: {}", e))?;

        // 检查过期
        let now = chrono::Utc::now().timestamp() as usize;
        if claims.exp < now {
            return Err("JWT 已过期".to_string());
        }

        // 校验角色合法（防止伪造未知角色）
        if Role::from_str(&claims.role).is_none() {
            return Err("JWT 角色无效".to_string());
        }

        Ok(claims)
    }
}

/// 常量时间字节数组比较
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// API 免认证路径白名单（SEC-01: 精确匹配，禁止子串豁免）
const PUBLIC_API_PATHS: &[&str] = &["/api/v1/health", "/api/v1/metrics", "/api/v1/auth/login"];

/// JWT 认证中间件
pub async fn jwt_auth_middleware(
    axum::extract::State(auth): axum::extract::State<Arc<AuthConfig>>,
    mut req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    // 非 API 与非 WS 请求（前端静态文件）不需要认证
    let path = req.uri().path().to_string();
    if !path.starts_with("/api/") && path != "/ws" {
        return Ok(next.run(req).await);
    }

    // 认证关闭：注入匿名管理员身份（仅限本地开发模式）
    if !auth.enabled {
        req.extensions_mut().insert(Claims::anonymous_admin());
        return Ok(next.run(req).await);
    }

    // 精确路径白名单（SEC-01: 不再使用 contains 子串匹配）
    if PUBLIC_API_PATHS.contains(&path.as_str()) {
        return Ok(next.run(req).await);
    }

    // /ws 认证：优先查询参数 token（浏览器 WebSocket 无法自定义 Header）
    let token = if path == "/ws" {
        req.uri()
            .query()
            .and_then(|q| {
                q.split('&').find_map(|kv| {
                    let (k, v) = kv.split_once('=')?;
                    if k == "token" { Some(v.to_string()) } else { None }
                })
            })
            .map(|t| urldecode(&t))
    } else {
        None
    };

    let token = match token {
        Some(t) if !t.is_empty() => t,
        _ => {
            // 回退到 Authorization Header
            let auth_header = req
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .ok_or(StatusCode::UNAUTHORIZED)?;
            auth_header
                .strip_prefix("Bearer ")
                .ok_or(StatusCode::UNAUTHORIZED)?
                .to_string()
        }
    };

    let claims = auth
        .verify_token(&token)
        .map_err(|_| StatusCode::UNAUTHORIZED)?;

    // 将 claims 注入到 request extensions 中
    req.extensions_mut().insert(claims);

    Ok(next.run(req).await)
}

/// 极简 URL 解码（用于 WS token 查询参数）
fn urldecode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex_str = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                if let Ok(v) = u8::from_str_radix(hex_str, 16) {
                    out.push(v);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 登录请求
#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

/// 登录响应
#[derive(Debug, Serialize)]
pub struct LoginResponse {
    pub token: String,
    pub expires_in: i64,
    pub role: String,
}

/// Base64 URL-safe 编码（无填充）
fn base64_url_encode(data: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut result = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        result.push(CHARS[((n >> 18) & 0x3F) as usize] as char);
        result.push(CHARS[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            result.push(CHARS[((n >> 6) & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
        if chunk.len() > 2 {
            result.push(CHARS[(n & 0x3F) as usize] as char);
        } else {
            result.push('=');
        }
    }
    result.trim_end_matches('=').to_string()
}

/// Base64 URL-safe 解码
fn base64_url_decode(s: &str) -> Result<Vec<u8>, String> {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let s = s.trim_matches('=');
    let mut result = Vec::with_capacity(s.len() * 3 / 4);
    let bytes = s.as_bytes();

    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        let mut valid = 0;
        for &c in chunk {
            if let Some(idx) = CHARS.iter().position(|&x| x == c) {
                n = (n << 6) | idx as u32;
                valid += 1;
            } else {
                return Err(format!("无效 Base64 字符: {}", c as char));
            }
        }
        n <<= (4 - valid) * 6;
        if valid >= 2 {
            result.push((n >> 16) as u8);
        }
        if valid >= 3 {
            result.push((n >> 8) as u8);
        }
        if valid >= 4 {
            result.push(n as u8);
        }
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_sign_verify_roundtrip() {
        let config = AuthConfig::new("test-secret", true);
        let token = config.sign_token("admin", "admin", 1).unwrap();
        let claims = config.verify_token(&token).unwrap();
        assert_eq!(claims.sub, "admin");
        assert_eq!(claims.role, "admin");
    }

    #[test]
    fn jwt_invalid_token_rejected() {
        let config = AuthConfig::new("test-secret", true);
        assert!(config.verify_token("invalid.token.here").is_err());
    }

    #[test]
    fn jwt_wrong_secret_rejected() {
        let config1 = AuthConfig::new("secret1", true);
        let config2 = AuthConfig::new("secret2", true);
        let token = config1.sign_token("admin", "admin", 1).unwrap();
        assert!(config2.verify_token(&token).is_err());
    }

    /// SEC-08: alg 混淆攻击（none / HS512）必须被拒绝
    #[test]
    fn jwt_alg_confusion_rejected() {
        let config = AuthConfig::new("test-secret", true);

        // 手工构造 alg=none 的 token
        let header = serde_json::json!({"alg": "none", "typ": "JWT"});
        let h = base64_url_encode(serde_json::to_string(&header).unwrap().as_bytes());
        let c = base64_url_encode(
            serde_json::json!({
                "sub": "admin", "role": "admin",
                "exp": chrono::Utc::now().timestamp() as usize + 3600,
                "iat": chrono::Utc::now().timestamp() as usize,
            })
            .to_string()
            .as_bytes(),
        );
        let forged = format!("{}.{}.", h, c);
        assert!(config.verify_token(&forged).is_err());

        // alg=HS512 也必须被拒绝
        let header2 = serde_json::json!({"alg": "HS512", "typ": "JWT"});
        let h2 = base64_url_encode(serde_json::to_string(&header2).unwrap().as_bytes());
        let forged2 = format!("{}.{}.{}", h2, c, "AAAA");
        assert!(config.verify_token(&forged2).is_err());
    }
}
