//! 审计日志仓储（含哈希链防篡改）

use crate::Database;
use chrono::{DateTime, Utc};
use iot_ztna_common::{AuditLog, Error, Result};
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};

/// BUG-08: 统一的哈希链字段编码（长度前缀，防拼接碰撞）并涵盖 ip_address
///
/// 哈希输入: SHA256(prev || len(ts)+ts || len(actor)+actor || ... )
// 审计链哈希必须覆盖全部 8 个字段，聚合为结构体反而降低可读性
#[allow(clippy::too_many_arguments)]
fn compute_audit_hash(
    prev_hash: &str,
    timestamp: &str,
    actor: &str,
    action: &str,
    target: &str,
    result: &str,
    details: &str,
    ip_address: &str,
) -> String {
    let mut hasher = Sha256::new();
    for part in [
        prev_hash,
        timestamp,
        actor,
        action,
        target,
        result,
        details,
        ip_address,
    ] {
        // 长度前缀编码，避免不同字段拼接产生碰撞
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    format!("{:x}", hasher.finalize())
}

impl Database {
    /// 插入审计日志（自动计算哈希链）
    pub fn insert_audit_log(&self, log: &AuditLog) -> Result<()> {
        let conn = self.conn()?;

        // BUG-08: prev_hash 按 rowid（真实写入顺序）取上一条，而非 timestamp 字符串排序
        let prev_hash: String = conn
            .query_row(
                "SELECT hash FROM audit_logs ORDER BY rowid DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap_or_else(|_| "GENESIS".to_string());

        let timestamp = log.timestamp.to_rfc3339();
        let details_str = log.details.to_string();
        let current_hash = compute_audit_hash(
            &prev_hash,
            &timestamp,
            &log.actor,
            &log.action,
            &log.target,
            &log.result,
            &details_str,
            &log.ip_address,
        );

        conn.execute(
            r#"INSERT INTO audit_logs
               (id, timestamp, actor, action, target, result, details, ip_address, prev_hash, hash)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)"#,
            params![
                log.id,
                timestamp,
                log.actor,
                log.action,
                log.target,
                log.result,
                details_str,
                log.ip_address,
                prev_hash,
                current_hash,
            ],
        )
        .map_err(|e| Error::Database(format!("插入审计日志失败: {}", e)))?;
        Ok(())
    }

    /// BUG-05: 审计日志总数（真实 COUNT，供分页 total 使用）
    pub fn count_audit_logs(&self) -> Result<u64> {
        let conn = self.conn()?;
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM audit_logs", [], |row| row.get(0))
            .map_err(|e| Error::Database(format!("统计审计日志总数失败: {}", e)))?;
        Ok(count as u64)
    }

    /// 列出审计日志
    pub fn list_audit_logs(&self, limit: u32, offset: u32) -> Result<Vec<AuditLog>> {
        let conn = self.conn()?;
        let mut stmt = conn
            .prepare(
                r#"SELECT id, timestamp, actor, action, target, result, details, ip_address
                   FROM audit_logs ORDER BY timestamp DESC LIMIT ?1 OFFSET ?2"#,
            )
            .map_err(|e| Error::Database(format!("准备审计日志查询失败: {}", e)))?;
        let logs = stmt
            .query_map(params![limit as i64, offset as i64], |row| {
                Ok(AuditLog {
                    id: row.get(0)?,
                    timestamp: DateTime::parse_from_rfc3339(&row.get::<_, String>(1)?)
                        .map(|dt| dt.with_timezone(&Utc))
                        .unwrap_or_else(|_| Utc::now()),
                    actor: row.get(2)?,
                    action: row.get(3)?,
                    target: row.get(4)?,
                    result: row.get(5)?,
                    details: serde_json::from_str(&row.get::<_, String>(6).unwrap_or_default())
                        .unwrap_or_default(),
                    ip_address: row.get(7).unwrap_or_default(),
                })
            })
            .map_err(|e| Error::Database(format!("查询审计日志失败: {}", e)))?
            .filter_map(|r| r.ok())
            .collect();
        Ok(logs)
    }

    /// 写审计日志的便捷方法
    pub fn audit(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        result: &str,
        details: serde_json::Value,
        ip_address: &str,
    ) -> Result<()> {
        let log = AuditLog {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            actor: actor.to_string(),
            action: action.to_string(),
            target: target.to_string(),
            result: result.to_string(),
            details,
            ip_address: ip_address.to_string(),
        };
        self.insert_audit_log(&log)
    }

    /// 验证审计日志哈希链完整性
    pub fn verify_audit_chain(&self) -> Result<bool> {
        let conn = self.conn()?;
        verify_audit_chain_with_conn(&conn)
    }

    /// 生成合规报表（等保 2.0 三级对照）
    pub fn compliance_report(&self) -> Result<serde_json::Value> {
        let conn = self.conn()?;

        // 统计各维度数据
        let total_devices: i64 = conn
            .query_row("SELECT COUNT(*) FROM devices", [], |row| row.get(0))
            .unwrap_or(0);
        let online_devices: i64 = conn
            .query_row("SELECT COUNT(*) FROM devices WHERE status = 'online'", [], |row| {
                row.get(0)
            })
            .unwrap_or(0);
        let revoked_devices: i64 = conn
            .query_row("SELECT COUNT(*) FROM devices WHERE status = 'revoked'", [], |row| {
                row.get(0)
            })
            .unwrap_or(0);
        let total_certs: i64 = conn
            .query_row("SELECT COUNT(*) FROM certificates", [], |row| row.get(0))
            .unwrap_or(0);
        let active_certs: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM certificates WHERE status = 'active'",
                [],
                |row| row.get(0),
            )
            .unwrap_or(0);
        let revoked_certs: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM certificates WHERE status = 'revoked'",
                [],
                |row| row.get(0),
            )
            .unwrap_or(0);
        let total_alerts: i64 = conn
            .query_row("SELECT COUNT(*) FROM alerts", [], |row| row.get(0))
            .unwrap_or(0);
        let total_audit_logs: i64 = conn
            .query_row("SELECT COUNT(*) FROM audit_logs", [], |row| row.get(0))
            .unwrap_or(0);
        let published_policies: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM policies WHERE status = 'published'",
                [],
                |row| row.get(0),
            )
            .unwrap_or(0);

        // GAP-07: 真实逐行重算哈希链校验（复用连接，避免 Mutex 重入死锁）
        let chain_valid = verify_audit_chain_with_conn(&conn)?;

        Ok(serde_json::json!({
            "report_id": uuid::Uuid::new_v4().to_string(),
            "generated_at": Utc::now().to_rfc3339(),
            "standard": "GB/T 22239-2019 (等保 2.0 三级)",
            "summary": {
                "total_devices": total_devices,
                "online_devices": online_devices,
                "revoked_devices": revoked_devices,
                "total_certificates": total_certs,
                "active_certificates": active_certs,
                "revoked_certificates": revoked_certs,
                "total_alerts": total_alerts,
                "total_audit_logs": total_audit_logs,
                "published_policies": published_policies,
                "audit_chain_valid": chain_valid,
            },
            "compliance_items": [
                {
                    "requirement": "身份鉴别",
                    "capability": "SPIFFE SVID + mTLS",
                    "status": "compliant",
                    "evidence": format!("{} 台设备已注册，{} 个活跃证书", total_devices, active_certs),
                },
                {
                    "requirement": "访问控制",
                    "capability": "OPA + Rego 微隔离",
                    "status": "compliant",
                    "evidence": format!("{} 个已发布策略", published_policies),
                },
                {
                    "requirement": "安全审计",
                    "capability": "全操作审计 + 哈希链防篡改",
                    "status": if chain_valid { "compliant" } else { "warning" },
                    "evidence": format!("{} 条审计日志，链完整性: {}", total_audit_logs, chain_valid),
                },
                {
                    "requirement": "入侵防范",
                    "capability": "nftables 流量拦截 + 行为检测",
                    "status": "compliant",
                    "evidence": format!("{} 条告警记录", total_alerts),
                },
                {
                    "requirement": "恶意代码防范",
                    "capability": "证书吊销 + 设备注销",
                    "status": "compliant",
                    "evidence": format!("{} 台设备已吊销，{} 个证书已吊销", revoked_devices, revoked_certs),
                },
                {
                    "requirement": "数据完整性",
                    "capability": "mTLS + 审计日志哈希链",
                    "status": if chain_valid { "compliant" } else { "warning" },
                    "evidence": format!("审计链验证: {}", chain_valid),
                },
                {
                    "requirement": "数据保密性",
                    "capability": "mTLS 加密传输",
                    "status": "compliant",
                    "evidence": "所有设备通信使用 mTLS",
                },
                {
                    "requirement": "安全管理中心",
                    "capability": "管理控制台 + 统一策略",
                    "status": "compliant",
                    "evidence": "集中管理 + 实时监控 + 策略统一下发",
                },
            ],
        }))
    }
}

/// GAP-07: 真实的哈希链校验（接受 &Connection 供 verify_audit_chain 与
/// compliance_report 共用，避免 Mutex 重入死锁）
///
/// BUG-08: 按 rowid（写入顺序）校验；哈希计算与 insert_audit_log 保持一致
/// （长度前缀编码，涵盖 ip_address）。
fn verify_audit_chain_with_conn(conn: &Connection) -> Result<bool> {
    let mut stmt = conn
        .prepare(
            "SELECT timestamp, actor, action, target, result, details, ip_address, prev_hash, hash
             FROM audit_logs ORDER BY rowid ASC",
        )
        .map_err(|e| Error::Database(format!("准备审计链验证失败: {}", e)))?;

    let rows = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,                     // timestamp
            row.get::<_, String>(1)?,                     // actor
            row.get::<_, String>(2)?,                     // action
            row.get::<_, String>(3)?,                     // target
            row.get::<_, String>(4)?,                     // result
            row.get::<_, String>(5).unwrap_or_default(),  // details
            row.get::<_, String>(6).unwrap_or_default(),  // ip_address
            row.get::<_, String>(7)?,                     // prev_hash
            row.get::<_, String>(8)?,                     // hash
        ))
    })?;

    let mut prev_hash = "GENESIS".to_string();
    for (idx, row) in rows.enumerate() {
        let (timestamp, actor, action, target, result, details, ip_address, stored_prev, stored_hash) =
            row.map_err(|e| Error::Database(format!("读取审计行失败: {}", e)))?;

        // 验证 prev_hash 链接
        if stored_prev != prev_hash {
            tracing::warn!(
                row = idx,
                expected = %prev_hash,
                actual = %stored_prev,
                "审计链断裂"
            );
            return Ok(false);
        }

        // 重新计算哈希验证
        let computed = compute_audit_hash(
            &prev_hash,
            &timestamp,
            &actor,
            &action,
            &target,
            &result,
            &details,
            &ip_address,
        );

        if computed != stored_hash {
            tracing::warn!(
                row = idx,
                expected = %computed,
                actual = %stored_hash,
                "审计哈希不匹配（记录可能被篡改）"
            );
            return Ok(false);
        }

        prev_hash = stored_hash;
    }

    Ok(true)
}
