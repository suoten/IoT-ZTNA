//! MQTT 代理转发模块
//!
//! GAP-02 整改（协议级过滤，替代裸 TCP 透传）:
//! - 按固定头 + Remaining Length 变长编码严格分帧
//! - PUBLISH/SUBSCRIBE 的 Topic 白名单过滤
//! - QoS 上限检查（超过 max_qos 断开）
//! - 按 Remaining Length 校验消息大小限制（原 4KB 缓冲导致 256KB 上限永不触发的死代码已移除）
//! - 每次建连调用策略引擎评估（GAP-06），PUBLISH 上报行为事件（GAP-04）
//!
//! 注意: 当前为 TCP 明文代理（TLS 终止由管理面 TLS/前端证书体系演进提供），
//! README 已如实标注为实验性能力。

use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use iot_ztna_common::{BehaviorEngine, BehaviorEvent, SpiffeId};
use iot_ztna_policy::PolicyManager;

/// MQTT 代理配置
#[derive(Clone)]
pub struct MqttProxyConfig {
    /// 监听地址
    pub listen_addr: String,
    /// 监听端口
    pub listen_port: u16,
    /// 后端 MQTT Broker 地址
    pub backend_host: String,
    /// 后端 MQTT Broker 端口
    pub backend_port: u16,
    /// 最大消息大小（字节，按 Remaining Length 校验）
    pub max_message_size: usize,
    /// 允许的 Topic 前缀白名单
    pub allowed_topic_prefixes: Vec<String>,
    /// 最大 QoS
    pub max_qos: u8,
    /// 最大并发连接数
    pub max_connections: usize,
}

impl Default for MqttProxyConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0".to_string(),
            listen_port: 8883,
            backend_host: "127.0.0.1".to_string(),
            backend_port: 1883,
            max_message_size: 256 * 1024, // 256KB
            allowed_topic_prefixes: vec!["device/".to_string(), "telemetry/".to_string()],
            max_qos: 1,
            max_connections: 200,
        }
    }
}

/// MQTT 控制包类型
#[derive(Debug, Clone, Copy, PartialEq)]
enum MqttPacketType {
    Connect = 1,
    Publish = 3,
    Subscribe = 8,
    Other = 0,
}

impl MqttPacketType {
    fn from_byte(b: u8) -> Self {
        match b >> 4 {
            1 => Self::Connect,
            3 => Self::Publish,
            8 => Self::Subscribe,
            _ => Self::Other,
        }
    }
}

/// MQTT 代理服务
pub struct MqttProxy {
    config: MqttProxyConfig,
    policy_manager: Arc<PolicyManager>,
    behavior_engine: Arc<BehaviorEngine>,
    trust_domain: String,
}

impl MqttProxy {
    pub fn new(
        config: MqttProxyConfig,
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

    /// 启动 MQTT 代理服务
    pub async fn run(&self) -> anyhow::Result<()> {
        let addr = format!("{}:{}", self.config.listen_addr, self.config.listen_port);
        let listener = TcpListener::bind(&addr).await?;
        tracing::info!(
            "MQTT 代理监听: {}（实验性：协议级 Topic/QoS 过滤已启用）",
            addr
        );

        let semaphore = Arc::new(tokio::sync::Semaphore::new(self.config.max_connections));

        loop {
            match listener.accept().await {
                Ok((stream, peer_addr)) => {
                    let permit = match semaphore.clone().try_acquire_owned() {
                        Ok(p) => p,
                        Err(_) => {
                            tracing::warn!(peer = %peer_addr, "MQTT 并发连接数达到上限，拒绝连接");
                            continue;
                        }
                    };
                    tracing::debug!(peer = %peer_addr, "MQTT 客户端连接");
                    let config = self.config.clone();
                    let pm = self.policy_manager.clone();
                    let behavior = self.behavior_engine.clone();
                    let trust_domain = self.trust_domain.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(e) = handle_mqtt_connection(stream, &config, &pm, &behavior, &trust_domain, peer_addr).await {
                            tracing::warn!(peer = %peer_addr, error = %e, "MQTT 连接处理错误");
                        }
                    });
                }
                Err(e) => {
                    tracing::error!(error = %e, "MQTT 接受连接失败");
                }
            }
        }
    }
}

/// 从流中读取一个完整 MQTT 控制包。返回 (固定头首字节, 变长头+载荷)。
async fn read_mqtt_packet(
    rx: &mut (dyn tokio::io::AsyncRead + Unpin + Send),
    max_size: usize,
) -> anyhow::Result<Option<(u8, Vec<u8>)>> {
    let mut first = [0u8; 1];
    match rx.read_exact(&mut first).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }

    // 解码 Remaining Length（MQTT 变长编码，最多 4 字节）
    let mut multiplier = 1u32;
    let mut remaining: u32 = 0;
    loop {
        let mut byte = [0u8; 1];
        rx.read_exact(&mut byte).await?;
        remaining += ((byte[0] & 0x7f) as u32) * multiplier;
        if byte[0] & 0x80 == 0 {
            break;
        }
        multiplier *= 128;
        if multiplier > 128 * 128 * 128 {
            anyhow::bail!("MQTT Remaining Length 编码非法");
        }
    }

    let remaining_usize = remaining as usize;
    if remaining_usize > max_size {
        anyhow::bail!("MQTT 报文超过大小限制: {} > {}", remaining_usize, max_size);
    }

    let mut body = vec![0u8; remaining_usize];
    rx.read_exact(&mut body).await?;
    Ok(Some((first[0], body)))
}

/// 解析 PUBLISH/SUBSCRIBE 包中的 Topic（QoS > 0 时 PUBLISH 需跳过 Packet ID）
fn extract_topic(packet_type: MqttPacketType, flags: u8, body: &[u8]) -> Option<(String, u8)> {
    match packet_type {
        MqttPacketType::Publish => {
            let qos = (flags >> 1) & 0x03;
            if body.len() < 2 {
                return None;
            }
            let topic_len = u16::from_be_bytes([body[0], body[1]]) as usize;
            if body.len() < 2 + topic_len {
                return None;
            }
            let topic = String::from_utf8_lossy(&body[2..2 + topic_len]).into_owned();
            Some((topic, qos))
        }
        MqttPacketType::Subscribe => {
            // Subscribe 无 flags QoS；body: [packet id 2B][topic len 2B][topic...]
            if body.len() < 4 {
                return None;
            }
            let topic_len = u16::from_be_bytes([body[2], body[3]]) as usize;
            if body.len() < 4 + topic_len {
                return None;
            }
            let topic = String::from_utf8_lossy(&body[4..4 + topic_len]).into_owned();
            Some((topic, 0))
        }
        _ => None,
    }
}

/// 处理单个 MQTT 连接（协议级过滤 + 转发）
async fn handle_mqtt_connection(
    client_stream: tokio::net::TcpStream,
    config: &MqttProxyConfig,
    policy_manager: &PolicyManager,
    behavior_engine: &BehaviorEngine,
    trust_domain: &str,
    peer_addr: std::net::SocketAddr,
) -> anyhow::Result<()> {
    // GAP-06: 建连时调用策略引擎评估
    let spiffe = SpiffeId::for_device(trust_domain, &peer_addr.ip().to_string());
    let request = iot_ztna_common::PolicyRequest {
        device_spiffe_id: spiffe.clone(),
        protocol: "mqtt".to_string(),
        operation: "connect".to_string(),
        target: format!("{}:{}", config.backend_host, config.backend_port),
        function_code: None,
        topic: None,
        behavior_score: Some(0.0),
        maintenance_mode: false,
    };
    match policy_manager
        .evaluate_and_execute(&request, Some(peer_addr.ip()), Some(config.backend_port))
        .await
    {
        Ok(resp) => {
            if matches!(resp.decision, iot_ztna_common::PolicyDecision::Deny) {
                tracing::warn!(peer = %peer_addr, reason = %resp.reason, "MQTT 建连被策略拒绝");
                anyhow::bail!("连接被策略拒绝");
            }
        }
        Err(e) => {
            tracing::warn!(peer = %peer_addr, error = %e, "策略评估失败，按 fail-closed 拒绝");
            anyhow::bail!("策略评估失败");
        }
    }

    let backend_stream = tokio::net::TcpStream::connect(format!(
        "{}:{}",
        config.backend_host, config.backend_port
    ))
    .await?;

    let (mut client_rx, mut client_tx) = client_stream.into_split();
    let (mut backend_rx, mut backend_tx) = backend_stream.into_split();

    // 客户端 → 后端（协议级检查）
    let c2b = async {
        loop {
            let packet = match read_mqtt_packet(&mut client_rx, config.max_message_size).await {
                Ok(Some(p)) => p,
                Ok(None) => break,
                Err(e) => {
                    tracing::warn!(peer = %peer_addr, error = %e, "MQTT 报文违规，断开连接");
                    break;
                }
            };
            let (first_byte, body) = packet;
            let packet_type = MqttPacketType::from_byte(first_byte);
            let flags = first_byte & 0x0f;

            if let Some((topic, qos)) = extract_topic(packet_type, flags, &body) {
                // Topic 白名单检查
                if !config.allowed_topic_prefixes.is_empty()
                    && !config
                        .allowed_topic_prefixes
                        .iter()
                        .any(|prefix| topic.starts_with(prefix.as_str()))
                {
                    tracing::warn!(peer = %peer_addr, topic = %topic, "MQTT Topic 不在白名单内，断开连接");
                    break;
                }
                // QoS 上限检查
                if qos > config.max_qos {
                    tracing::warn!(peer = %peer_addr, topic = %topic, qos, max = config.max_qos, "MQTT QoS 超过上限，断开连接");
                    break;
                }
                // 上报行为事件（GAP-04）
                let _ = behavior_engine.record_event(BehaviorEvent {
                    spiffe_id: spiffe.clone(),
                    protocol: "mqtt".to_string(),
                    operation: if packet_type == MqttPacketType::Publish { "publish".to_string() } else { "subscribe".to_string() },
                    target: format!("{}:{}", config.backend_host, config.backend_port),
                    function_code: None,
                    data_size: Some(body.len() as u32),
                    timestamp: chrono::Utc::now(),
                });
            }

            // 转发完整报文
            let mut full = vec![first_byte];
            // 重新编码 Remaining Length
            let mut rem = body.len() as u32;
            loop {
                let mut byte = (rem % 128) as u8;
                rem /= 128;
                if rem > 0 {
                    byte |= 0x80;
                }
                full.push(byte);
                if rem == 0 {
                    break;
                }
            }
            full.extend_from_slice(&body);
            if backend_tx.write_all(&full).await.is_err() {
                break;
            }
        }
    };

    // 后端 → 客户端（透传，同样按协议分帧以检测异常流量）
    let b2c = async {
        loop {
            let packet = match read_mqtt_packet(&mut backend_rx, config.max_message_size).await {
                Ok(Some(p)) => p,
                Ok(None) => break,
                Err(e) => {
                    tracing::warn!(error = %e, "后端 MQTT 报文异常，断开连接");
                    break;
                }
            };
            let (first_byte, body) = packet;
            let mut full = vec![first_byte];
            let mut rem = body.len() as u32;
            loop {
                let mut byte = (rem % 128) as u8;
                rem /= 128;
                if rem > 0 {
                    byte |= 0x80;
                }
                full.push(byte);
                if rem == 0 {
                    break;
                }
            }
            full.extend_from_slice(&body);
            if client_tx.write_all(&full).await.is_err() {
                break;
            }
        }
    };

    tokio::select! {
        _ = c2b => {}
        _ = b2c => {}
    }

    tracing::debug!(peer = %peer_addr, "MQTT 连接关闭");
    Ok(())
}
