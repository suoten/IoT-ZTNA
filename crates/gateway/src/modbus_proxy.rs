//! Modbus TCP 代理转发模块
//!
//! BUG-01 整改：
//! - 按 MBAP 长度字段严格分帧（处理 TCP 粘包/拆包），不再依赖 8KB 块猜测
//! - 构造标准 9 字节异常响应帧（MBAP length = 3），杜绝数组越界 Panic
//! - 寄存器区间校验覆盖读数量上界与线圈功能码 (FC 1/2/5/15)
//! - max_connections 并发上限 + connection_timeout 空闲超时
//! - GAP-06/GAP-04: 每次建连调用策略引擎评估，请求上报行为事件

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use iot_ztna_common::{BehaviorEngine, BehaviorEvent, SpiffeId};
use iot_ztna_policy::PolicyManager;

/// Modbus 代理配置
#[derive(Clone)]
pub struct ModbusProxyConfig {
    pub listen_addr: String,
    pub listen_port: u16,
    pub backend_host: String,
    pub backend_port: u16,
    pub max_connections: usize,
    pub allowed_function_codes: Vec<u8>,
    pub allowed_register_range: Option<(u16, u16)>,
    pub connection_timeout: u64,
}

impl Default for ModbusProxyConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0".to_string(),
            listen_port: 5020,
            backend_host: "127.0.0.1".to_string(),
            backend_port: 502,
            max_connections: 100,
            allowed_function_codes: vec![1, 2, 3, 4, 5, 6, 15, 16],
            allowed_register_range: None,
            connection_timeout: 30,
        }
    }
}

/// Modbus 代理服务
pub struct ModbusProxy {
    config: ModbusProxyConfig,
    policy_manager: Arc<PolicyManager>,
    behavior_engine: Arc<BehaviorEngine>,
    trust_domain: String,
}

impl ModbusProxy {
    pub fn new(
        config: ModbusProxyConfig,
        policy_manager: Arc<PolicyManager>,
        behavior_engine: Arc<BehaviorEngine>,
        trust_domain: &str,
    ) -> Self {
        Self {
            config,
            policy_manager,
            behavior_engine,
            trust_domain: trust_domain.to_string(),
        }
    }

    pub async fn run(&self) -> anyhow::Result<()> {
        let addr = format!("{}:{}", self.config.listen_addr, self.config.listen_port);
        let listener = TcpListener::bind(&addr).await?;
        tracing::info!(
            addr = %addr,
            backend = format!("{}:{}", self.config.backend_host, self.config.backend_port),
            "Modbus TCP 代理监听中"
        );

        // BUG-01 整改: max_connections 并发上限（信号量）
        let semaphore = Arc::new(tokio::sync::Semaphore::new(self.config.max_connections));
        let active = Arc::new(AtomicUsize::new(0));

        loop {
            match listener.accept().await {
                Ok((stream, peer_addr)) => {
                    let permit = match semaphore.clone().try_acquire_owned() {
                        Ok(p) => p,
                        Err(_) => {
                            tracing::warn!(peer = %peer_addr, "Modbus 并发连接数达到上限，拒绝连接");
                            continue;
                        }
                    };
                    active.fetch_add(1, Ordering::Relaxed);
                    tracing::debug!(peer = %peer_addr, active = active.load(Ordering::Relaxed), "Modbus 客户端连接");
                    let config = self.config.clone();
                    let pm = self.policy_manager.clone();
                    let behavior = self.behavior_engine.clone();
                    let trust_domain = self.trust_domain.clone();
                    let active_clone = active.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(e) = handle_modbus_connection(stream, &config, &pm, &behavior, &trust_domain, peer_addr).await {
                            tracing::warn!(peer = %peer_addr, error = %e, "Modbus 连接处理错误");
                        }
                        active_clone.fetch_sub(1, Ordering::Relaxed);
                    });
                }
                Err(e) => {
                    tracing::error!(error = %e, "Modbus 接受连接失败");
                }
            }
        }
    }
}

/// 读取完整 MBAP 帧。返回 (帧头7字节, PDU 字节)。
async fn read_mbap_frame(
    rx: &mut (dyn tokio::io::AsyncRead + Unpin + Send),
) -> anyhow::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut header = [0u8; 7];
    match rx.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let length = u16::from_be_bytes([header[4], header[5]]) as usize;
    // PDU = length - 1 (unit id 已计入 length)
    if !(2..=260).contains(&length) {
        anyhow::bail!("MBAP 长度字段非法: {}", length);
    }
    let mut pdu = vec![0u8; length - 1];
    rx.read_exact(&mut pdu).await?;
    Ok(Some((header.to_vec(), pdu)))
}

/// 构造标准 Modbus 异常响应（9 字节：7 字节 MBAP + 2 字节异常 PDU）
fn build_exception(header: &[u8], function_code: u8, exception_code: u8) -> Vec<u8> {
    let mut resp = Vec::with_capacity(9);
    resp.extend_from_slice(&header[0..4]); // transaction id + protocol id
    resp.extend_from_slice(&3u16.to_be_bytes()); // MBAP length = 3 (unit + fc + code)
    resp.push(header[6]); // unit id
    resp.push(function_code | 0x80);
    resp.push(exception_code);
    resp
}

/// 检查寄存器/线圈区间（BUG-01 整改: 校验 addr + quantity - 1 上界并覆盖线圈 FC）
fn check_register_range(pdu: &[u8], function_code: u8, range: (u16, u16)) -> bool {
    if pdu.len() < 4 {
        return false;
    }
    let addr = u16::from_be_bytes([pdu[0], pdu[1]]);
    // 数量字段：读功能码与写多寄存器在 bytes 2..4；单写(5/6)无数量
    let quantity = match function_code {
        1 | 2 | 3 | 4 | 15 => {
            if pdu.len() < 4 {
                return false;
            }
            u16::from_be_bytes([pdu[2], pdu[3]])
        }
        5 | 6 | 16 => 1, // FC16 的数量在 bytes 2..4，但其寄存器数据长度也需校验；此处保守按 1 检查起始地址
        _ => return true,
    };
    if function_code == 16 && pdu.len() >= 4 {
        let qty16 = u16::from_be_bytes([pdu[2], pdu[3]]);
        let last = match addr.checked_add(qty16.saturating_sub(1)) {
            Some(v) => v,
            None => return false,
        };
        return addr >= range.0 && last <= range.1;
    }
    let last = match addr.checked_add(quantity.saturating_sub(1)) {
        Some(v) => v,
        None => return false,
    };
    addr >= range.0 && last <= range.1
}

/// 处理单个 Modbus TCP 连接
async fn handle_modbus_connection(
    client_stream: tokio::net::TcpStream,
    config: &ModbusProxyConfig,
    policy_manager: &PolicyManager,
    behavior_engine: &BehaviorEngine,
    trust_domain: &str,
    peer_addr: std::net::SocketAddr,
) -> anyhow::Result<()> {
    // GAP-06: 建连时调用策略引擎评估
    let spiffe = SpiffeId::for_device(trust_domain, &peer_addr.ip().to_string());
    let request = iot_ztna_common::PolicyRequest {
        device_spiffe_id: spiffe.clone(),
        protocol: "modbus".to_string(),
        operation: "connect".to_string(),
        target: format!("{}:{}", config.backend_host, config.backend_port),
        function_code: None,
        topic: None,
        behavior_score: Some(0.0),
        maintenance_mode: false,
    };
    match policy_manager.evaluate_and_execute(&request, Some(peer_addr.ip()), Some(config.backend_port)).await {
        Ok(resp) => {
            if matches!(resp.decision, iot_ztna_common::PolicyDecision::Deny) {
                tracing::warn!(peer = %peer_addr, reason = %resp.reason, "Modbus 建连被策略拒绝");
                anyhow::bail!("连接被策略拒绝");
            }
        }
        Err(e) => {
            tracing::warn!(peer = %peer_addr, error = %e, "策略评估失败，按 fail-closed 拒绝");
            anyhow::bail!("策略评估失败");
        }
    }

    let backend_stream = tokio::net::TcpStream::connect(format!(
        "{}:{}", config.backend_host, config.backend_port
    ))
    .await?;

    let (mut client_rx, client_tx) = client_stream.into_split();
    let (mut backend_rx, mut backend_tx) = backend_stream.into_split();
    let client_tx = Arc::new(Mutex::new(client_tx));

    let allowed_fc = config.allowed_function_codes.clone();
    let allowed_range = config.allowed_register_range;
    let idle_timeout = std::time::Duration::from_secs(config.connection_timeout.max(1));

    // 客户端 → 后端（请求方向，按 MBAP 分帧检查）
    let client_tx_c2b = client_tx.clone();
    let client_to_backend = async {
        loop {
            let frame = match tokio::time::timeout(idle_timeout, read_mbap_frame(&mut client_rx)).await {
                Ok(Ok(Some(frame))) => frame,
                Ok(Ok(None)) => break, // 对端关闭
                Ok(Err(e)) => {
                    tracing::debug!(peer = %peer_addr, error = %e, "读取 Modbus 帧失败");
                    break;
                }
                Err(_) => {
                    tracing::debug!(peer = %peer_addr, "Modbus 连接空闲超时");
                    break;
                }
            };
            let (header, pdu) = frame;
            if pdu.is_empty() {
                continue;
            }
            let function_code = pdu[0];

            // 上报行为事件（GAP-04: 接入真实流量）
            let _ = behavior_engine.record_event(BehaviorEvent {
                spiffe_id: spiffe.clone(),
                protocol: "modbus".to_string(),
                operation: if matches!(function_code, 5 | 6 | 15 | 16) { "write".to_string() } else { "read".to_string() },
                target: format!("{}:{}", config.backend_host, config.backend_port),
                function_code: Some(function_code),
                data_size: Some((header.len() + pdu.len()) as u32),
                timestamp: chrono::Utc::now(),
            });

            // 检查功能码
            if !allowed_fc.is_empty() && !allowed_fc.contains(&function_code) {
                tracing::warn!(peer = %peer_addr, fc = function_code, "Modbus 功能码被拒绝");
                let resp = build_exception(&header, function_code, 0x01);
                let _ = client_tx_c2b.lock().await.write_all(&resp).await;
                continue;
            }

            // 检查寄存器地址范围（含数量上界与线圈 FC）
            if let Some(range) = allowed_range {
                if !check_register_range(&pdu, function_code, range) {
                    tracing::warn!(peer = %peer_addr, fc = function_code, "Modbus 寄存器/线圈区间超出允许范围");
                    let resp = build_exception(&header, function_code, 0x02);
                    let _ = client_tx_c2b.lock().await.write_all(&resp).await;
                    continue;
                }
            }

            // 转发完整帧
            let mut full = header.clone();
            full.extend_from_slice(&pdu);
            if backend_tx.write_all(&full).await.is_err() {
                break;
            }
        }
    };

    // 后端 → 客户端（响应方向，按 MBAP 分帧透传）
    let backend_to_client = async {
        loop {
            let frame = match tokio::time::timeout(idle_timeout, read_mbap_frame(&mut backend_rx)).await {
                Ok(Ok(Some(frame))) => frame,
                Ok(Ok(None)) => break,
                Ok(Err(e)) => {
                    tracing::debug!(error = %e, "读取后端 Modbus 响应失败");
                    break;
                }
                Err(_) => break,
            };
            let (mut header, pdu) = frame;
            // MBAP length = 1 (unit id) + pdu.len()
            let length = (pdu.len() + 1) as u16;
            header[4] = (length >> 8) as u8;
            header[5] = (length & 0xff) as u8;
            let mut full = header;
            full.extend_from_slice(&pdu);
            if client_tx.lock().await.write_all(&full).await.is_err() {
                break;
            }
        }
    };

    tokio::select! {
        _ = client_to_backend => {}
        _ = backend_to_client => {}
    }

    tracing::debug!(peer = %peer_addr, "Modbus 连接关闭");
    Ok(())
}
