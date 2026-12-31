//! 策略执行器 trait 与内存降级实现
//!
//! ARCH-01: 删除与 dataplane crate 重复的 NftablesExecutor 实现。
//! 生产环境由 gateway 将统一的数据面（DataPlaneManager）通过
//! `DataplaneExecutorAdapter` 适配为 PolicyExecutor 注入 PolicyManager；
//! 本文件仅保留 trait 与纯内存降级实现（测试/无权限环境使用）。

use async_trait::async_trait;
use iot_ztna_common::{PolicyDecision, Result};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

/// 策略执行器 trait
#[async_trait]
pub trait PolicyExecutor: Send + Sync {
    /// 应用允许规则
    async fn allow(&self, device_ip: IpAddr, target_port: u16) -> Result<()>;

    /// 应用拒绝规则
    async fn deny(&self, device_ip: IpAddr) -> Result<()>;

    /// 清除设备所有规则
    async fn clear(&self, device_ip: IpAddr) -> Result<()>;

    /// 清除所有规则
    async fn clear_all(&self) -> Result<()>;

    /// 获取规则数
    async fn rule_count(&self) -> Result<usize>;
}

/// 内存执行器（降级模式：无 nftables 权限或测试环境）
pub struct MemoryExecutor {
    rules: Arc<RwLock<HashMap<IpAddr, Vec<MemoryRule>>>>,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
struct MemoryRule {
    source_ip: IpAddr,
    target_port: u16,
    action: PolicyDecision,
}

impl MemoryExecutor {
    pub fn new() -> Self {
        Self {
            rules: Arc::new(RwLock::new(HashMap::new())),
        }
    }
}

impl Default for MemoryExecutor {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl PolicyExecutor for MemoryExecutor {
    async fn allow(&self, device_ip: IpAddr, target_port: u16) -> Result<()> {
        let mut rules = self.rules.write().map_err(|e| {
            iot_ztna_common::Error::Internal(format!("获取规则写锁失败: {}", e))
        })?;
        rules
            .entry(device_ip)
            .or_default()
            .push(MemoryRule {
                source_ip: device_ip,
                target_port,
                action: PolicyDecision::Allow,
            });
        Ok(())
    }

    async fn deny(&self, device_ip: IpAddr) -> Result<()> {
        let mut rules = self.rules.write().map_err(|e| {
            iot_ztna_common::Error::Internal(format!("获取规则写锁失败: {}", e))
        })?;
        rules.insert(
            device_ip,
            vec![MemoryRule {
                source_ip: device_ip,
                target_port: 0,
                action: PolicyDecision::Deny,
            }],
        );
        Ok(())
    }

    async fn clear(&self, device_ip: IpAddr) -> Result<()> {
        let mut rules = self.rules.write().map_err(|e| {
            iot_ztna_common::Error::Internal(format!("获取规则写锁失败: {}", e))
        })?;
        rules.remove(&device_ip);
        Ok(())
    }

    async fn clear_all(&self) -> Result<()> {
        let mut rules = self.rules.write().map_err(|e| {
            iot_ztna_common::Error::Internal(format!("获取规则写锁失败: {}", e))
        })?;
        rules.clear();
        Ok(())
    }

    async fn rule_count(&self) -> Result<usize> {
        let rules = self.rules.read().map_err(|e| {
            iot_ztna_common::Error::Internal(format!("获取规则读锁失败: {}", e))
        })?;
        Ok(rules.values().map(|v| v.len()).sum())
    }
}
