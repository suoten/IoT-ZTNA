//! nftables 数据面执行器（V2 — 实现生产级接口）
//!
//! 当 eBPF 不可用时（老内核 / 容器限制 / 非 Linux），降级到 nftables。
//! nftables 同样是内核态执行，性能高（≥ 3.13）。
//!
//! 在非 root 或 Windows 上，进一步降级为内存规则模式。

use crate::{DataPlaneExecutor, DataPlaneStats};
use async_trait::async_trait;
use iot_ztna_common::{Error, Result};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

/// nftables 执行器
pub struct NftablesExecutorV2 {
    table_name: String,
    /// 内存中的规则缓存（在非 root 环境或 Windows 上作为降级方案）
    rules: RwLock<HashMap<IpAddr, Vec<NftRule>>>,
    /// 统计计数器
    packets_passed: AtomicU64,
    packets_dropped: AtomicU64,
    bytes_passed: AtomicU64,
    /// 是否真正执行 nft 命令
    use_real_nft: bool,
}

/// nft 规则
#[derive(Debug, Clone)]
#[allow(dead_code)]
struct NftRule {
    source_ip: IpAddr,
    target_port: u16,
    action: NftAction,
}

#[derive(Debug, Clone, Copy)]
enum NftAction {
    Accept,
    Drop,
}

impl NftablesExecutorV2 {
    pub fn new(table_name: &str) -> Self {
        let use_real_nft = cfg!(target_os = "linux") && std::process::Command::new("nft")
            .arg("--version")
            .output()
            .is_ok();

        let exec = Self {
            table_name: table_name.to_string(),
            rules: RwLock::new(HashMap::new()),
            packets_passed: AtomicU64::new(0),
            packets_dropped: AtomicU64::new(0),
            bytes_passed: AtomicU64::new(0),
            use_real_nft,
        };

        if use_real_nft {
            exec.init_table();
            tracing::info!("nftables 执行器已初始化（内核态）");
        } else {
            tracing::info!("nft 不可用，使用内存规则降级模式");
        }

        exec
    }

    /// 初始化 nftables 表
    ///
    /// BUG-03: 绝不默认对全局 input/forward 链下发 policy drop（会瞬间切断
    /// SSH 与管理端口导致自锁）。采用「黑名单模式」：base chain 保持 policy accept，
    /// 仅对显式 deny 的源 IP 下发 drop 规则；放行 loopback 与 ESTABLISHED。
    fn init_table(&self) {
        let table = &self.table_name;
        let commands = vec![
            format!("add table inet {}", table),
            // 基础链保持默认接受，避免锁死宿主机
            format!("add chain inet {} input {{ type filter hook input priority 0; policy accept; }}", table),
            format!("add chain inet {} forward {{ type filter hook forward priority 0; policy accept; }}", table),
            // 黑名单集合：源 IP → drop
            format!("add set inet {} blacklist {{ type ipv4_addr; }}", table),
            format!("add set inet {} blacklist6 {{ type ipv6_addr; }}", table),
            format!("add rule inet {} input ip saddr @blacklist drop", table),
            format!("add rule inet {} input ip6 saddr @blacklist6 drop", table),
            format!("add rule inet {} forward ip saddr @blacklist drop", table),
            format!("add rule inet {} forward ip6 saddr @blacklist6 drop", table),
            // 保障基础连通：loopback 与已建立连接
            format!("add rule inet {} input iifname \"lo\" accept", table),
            format!("add rule inet {} input ct state established,related accept", table),
        ];

        for cmd in commands {
            if let Err(e) = self.run_nft(&cmd) {
                tracing::warn!(command = cmd, error = %e, "nft 初始化命令执行失败");
            }
        }

        tracing::info!(table = table, "nftables 表已初始化（黑名单模式，默认放行）");
    }

    fn run_nft(&self, command: &str) -> std::io::Result<std::process::Output> {
        std::process::Command::new("nft")
            .args(command.split_whitespace())
            .output()
    }

    fn ip_to_string(ip: &IpAddr) -> String {
        match ip {
            IpAddr::V4(v4) => v4.to_string(),
            IpAddr::V6(v6) => v6.to_string(),
        }
    }
}

#[async_trait]
impl DataPlaneExecutor for NftablesExecutorV2 {
    async fn allow(&self, device_ip: IpAddr, target_port: u16) -> Result<()> {
        let rule = NftRule {
            source_ip: device_ip,
            target_port,
            action: NftAction::Accept,
        };

        if self.use_real_nft {
            let ip_str = Self::ip_to_string(&device_ip);
            let cmd = format!(
                "add rule inet {} forward ip saddr {} tcp dport {} accept",
                self.table_name, ip_str, target_port
            );
            if let Err(e) = self.run_nft(&cmd) {
                tracing::warn!(error = %e, "nft 命令执行失败");
            }
        }

        self.packets_passed.fetch_add(1, Ordering::Relaxed);

        let mut rules = self.rules.write().map_err(|e| {
            Error::Internal(format!("获取规则写锁失败: {}", e))
        })?;
        rules.entry(device_ip).or_default().push(rule);
        Ok(())
    }

    async fn deny(&self, device_ip: IpAddr) -> Result<()> {
        if self.use_real_nft {
            // BUG-03: 区分 IPv4/IPv6 (ip vs ip6)
            let (family, set_name) = match device_ip {
                IpAddr::V4(_) => ("ip", "blacklist"),
                IpAddr::V6(_) => ("ip6", "blacklist6"),
            };
            let ip_str = Self::ip_to_string(&device_ip);
            let add_element = format!(
                "add element inet {} {} {{ {} }}",
                self.table_name, set_name, ip_str
            );
            let _ = self.run_nft(&add_element);
            let cmd = format!(
                "add rule inet {} forward {} saddr {} drop",
                self.table_name, family, ip_str
            );
            let _ = self.run_nft(&cmd);
        }

        self.packets_dropped.fetch_add(1, Ordering::Relaxed);

        let mut rules = self.rules.write().map_err(|e| {
            Error::Internal(format!("获取规则写锁失败: {}", e))
        })?;
        rules.insert(
            device_ip,
            vec![NftRule {
                source_ip: device_ip,
                target_port: 0,
                action: NftAction::Drop,
            }],
        );
        Ok(())
    }

    async fn clear(&self, device_ip: IpAddr) -> Result<()> {
        if self.use_real_nft {
            // BUG-03: clear 时同步删除内核态黑名单元素
            let set_name = match device_ip {
                IpAddr::V4(_) => "blacklist",
                IpAddr::V6(_) => "blacklist6",
            };
            let ip_str = Self::ip_to_string(&device_ip);
            let cmd = format!(
                "delete element inet {} {} {{ {} }}",
                self.table_name, set_name, ip_str
            );
            let _ = self.run_nft(&cmd);
        }
        let mut rules = self.rules.write().map_err(|e| {
            Error::Internal(format!("获取规则写锁失败: {}", e))
        })?;
        rules.remove(&device_ip);
        Ok(())
    }

    async fn clear_all(&self) -> Result<()> {
        if self.use_real_nft {
            let cmd = format!("flush table inet {}", self.table_name);
            let _ = self.run_nft(&cmd);
        }
        let mut rules = self.rules.write().map_err(|e| {
            Error::Internal(format!("获取规则写锁失败: {}", e))
        })?;
        rules.clear();
        Ok(())
    }

    async fn rule_count(&self) -> Result<usize> {
        let rules = self.rules.read().map_err(|e| {
            Error::Internal(format!("获取规则读锁失败: {}", e))
        })?;
        Ok(rules.values().map(|v| v.len()).sum())
    }

    async fn stats(&self) -> Result<DataPlaneStats> {
        let rules = self.rules.read().map_err(|e| {
            Error::Internal(format!("获取规则读锁失败: {}", e))
        })?;
        let active_rules = rules.values().map(|v| v.len()).sum();

        Ok(DataPlaneStats {
            mode: if self.use_real_nft { "nftables" } else { "memory" }.to_string(),
            active_rules,
            packets_passed: self.packets_passed.load(Ordering::Relaxed),
            packets_dropped: self.packets_dropped.load(Ordering::Relaxed),
            bytes_passed: self.bytes_passed.load(Ordering::Relaxed),
        })
    }

    fn mode(&self) -> &str {
        if self.use_real_nft { "nftables" } else { "memory" }
    }
}
