//! IoT-ZTNA 网关主程序
//!
//! 零信任网络访问网关 - 边缘端核心入口
//! 负责初始化所有组件并启动 HTTP 服务
//!
//! 整改要点:
//! - SEC-05: 管理面默认启用 TLS（rustls），网关证书由内部 Root CA 自动签发
//! - SEC-07: ZTNA_JWT_SECRET 未设置时自动生成 CSPRNG 随机密钥并持久化（0600）
//! - DEP-06: 监听 SIGTERM 实现优雅停机
//! - BUG-02: 后台清理任务使用独立 interval 定时器（不再被 metrics 分支饿死）
//! - ARCH-01/GAP-06: 单一数据面执行器，策略决策真正下发数据面

mod mqtt_proxy;
mod modbus_proxy;

use clap::{Arg, Command};
use iot_ztna_api::{auth::AuthConfig, create_router, AppState};
use iot_ztna_common::{BehaviorEngine, GatewayConfig};
use iot_ztna_identity::{
    ca::CertificateAuthority, registration::RegistrationService,
    revocation::RevocationService, svid::SvidManager,
};
use iot_ztna_policy::{manager::PolicyManager, PolicyExecutor};
use iot_ztna_storage::Database;
use iot_ztna_dataplane::DataPlaneManager;
use iot_ztna_ai::{AutoencoderEngine, ModelManager};
use iot_ztna_opa::{RegoEngine, BundleManager};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::broadcast;
use tracing_subscriber::{fmt, EnvFilter};

/// ARCH-01: 将统一数据面（DataPlaneManager）适配为策略执行器，
/// 全系统只保留一份 nftables/eBPF 实现。
struct DataplaneExecutorAdapter {
    dataplane: Arc<DataPlaneManager>,
}

#[async_trait::async_trait]
impl PolicyExecutor for DataplaneExecutorAdapter {
    async fn allow(&self, device_ip: IpAddr, target_port: u16) -> iot_ztna_common::Result<()> {
        self.dataplane.executor().allow(device_ip, target_port).await
    }

    async fn deny(&self, device_ip: IpAddr) -> iot_ztna_common::Result<()> {
        self.dataplane.executor().deny(device_ip).await
    }

    async fn clear(&self, device_ip: IpAddr) -> iot_ztna_common::Result<()> {
        self.dataplane.executor().clear(device_ip).await
    }

    async fn clear_all(&self) -> iot_ztna_common::Result<()> {
        self.dataplane.executor().clear_all().await
    }

    async fn rule_count(&self) -> iot_ztna_common::Result<usize> {
        self.dataplane.executor().rule_count().await
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // CLI 参数解析
    let matches = Command::new("IoT-ZTNA Gateway")
        .version("1.0.0")
        .about("零信任网络访问网关 - IoT 设备身份与策略前置层")
        .arg(
            Arg::new("config")
                .short('c')
                .long("config")
                .value_name("FILE")
                .help("配置文件路径 (TOML)")
                .default_value("config/ztna.toml"),
        )
        .arg(
            Arg::new("init-ca")
                .long("init-ca")
                .action(clap::ArgAction::SetTrue)
                .help("初始化 Root CA 并退出"),
        )
        .arg(
            Arg::new("init-policy")
                .long("init-policy")
                .action(clap::ArgAction::SetTrue)
                .help("初始化默认策略并退出"),
        )
        .arg(
            Arg::new("train-model")
                .long("train-model")
                .action(clap::ArgAction::SetTrue)
                .help("训练 Autoencoder 模型并退出"),
        )
        .get_matches();

    let config_path = matches.get_one::<String>("config").map(PathBuf::from).unwrap();

    // 加载配置
    let mut config = if config_path.exists() {
        tracing::info!("从 {} 加载配置", config_path.display());
        GatewayConfig::from_file(&config_path)?
    } else {
        tracing::warn!("配置文件 {} 不存在，使用默认配置", config_path.display());
        let config = GatewayConfig::default();
        // 保存默认配置
        if let Err(e) = config.save_to_file(&config_path) {
            tracing::warn!("保存默认配置失败: {}", e);
        }
        config
    };

    // DEP-01: 环境变量覆盖（ZTNA_PORT 等启动期覆盖，运行期以配置文件为唯一真源）
    if let Ok(port) = std::env::var("ZTNA_PORT") {
        if let Ok(p) = port.parse::<u16>() {
            config.listen_port = p;
        }
    }
    if let Ok(addr) = std::env::var("ZTNA_LISTEN_ADDR") {
        config.listen_addr = addr;
    }
    if let Ok(db) = std::env::var("ZTNA_DB_PATH") {
        config.db_path = db;
    }

    // 初始化日志
    let log_level = config.log_level.clone();
    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(&log_level));
    fmt()
        .with_env_filter(env_filter)
        .with_target(true)
        .with_thread_ids(true)
        .with_file(true)
        .with_line_number(true)
        .init();

    tracing::info!(
        gateway_id = %config.gateway_id,
        trust_domain = %config.trust_domain,
        listen_addr = %config.listen_addr,
        listen_port = config.listen_port,
        "IoT-ZTNA 网关启动中..."
    );

    // 初始化数据库
    let db_path = PathBuf::from(&config.db_path);
    let db = Database::open(&db_path)?;
    tracing::info!(db_path = %db_path.display(), "数据库已初始化");

    // 初始化默认管理员用户
    iot_ztna_api::routes::user::init_default_users(&db)?;

    // 初始化 CA（SEC-10: 私钥文件 0600）
    let ca_dir = PathBuf::from("data/certs");
    let ca = CertificateAuthority::load_or_generate(&ca_dir, &config.trust_domain)?;
    tracing::info!("证书签发机构 (CA) 已就绪");

    // 初始化 SVID 管理器
    let svid_manager = Arc::new(SvidManager::new(
        db.clone(),
        ca.clone(),
        config.svid_ttl_days,
        config.renewal_trigger_hours,
    ));

    // 初始化注册服务
    let registration = Arc::new(RegistrationService::new(
        db.clone(),
        &config.trust_domain,
    ));

    // 初始化吊销服务
    let revocation = Arc::new(RevocationService::new(db.clone()));

    // ARCH-01: 单一数据面管理器（eBPF/nftables/内存 自动选择）
    let dataplane = Arc::new(DataPlaneManager::new(&config.nft_table));
    tracing::info!(
        mode = dataplane.mode(),
        is_ebpf = dataplane.is_ebpf(),
        "数据面已初始化"
    );

    // 初始化策略管理器（注入数据面适配器，策略决策真正下发执行）
    let executor = Arc::new(DataplaneExecutorAdapter {
        dataplane: dataplane.clone(),
    });
    let policy_manager = Arc::new(PolicyManager::new(
        db.clone(),
        executor.clone() as Arc<dyn PolicyExecutor>,
    ));
    policy_manager.init()?;
    tracing::info!("策略引擎已加载");

    // 初始化 Autoencoder 引擎
    let ae_engine = Arc::new(AutoencoderEngine::new());
    tracing::info!("Autoencoder 行为基线引擎已初始化");

    // 初始化模型管理器（版本记录持久化到 data/models/models.db）
    let model_manager = Arc::new(ModelManager::new(ae_engine.clone(), "data/models")?);
    tracing::info!("模型管理器已初始化");

    // 初始化 Rego 引擎
    let rego_engine = Arc::new(RegoEngine::new());
    // 加载默认 Rego 规则
    let default_rego_rules = iot_ztna_opa::RegoEngine::default_rego_rules();
    rego_engine.load_rules(default_rego_rules)?;
    tracing::info!("OPA/Rego 策略引擎已初始化");

    // 初始化 Bundle 管理器
    let bundle_manager = Arc::new(BundleManager::new(rego_engine.clone(), "data/bundles"));
    tracing::info!("OPA Bundle 管理器已初始化");

    // 如果是初始化模式，创建默认策略后退出
    if matches.get_flag("init-ca") {
        tracing::info!("Root CA 初始化完成，退出");
        return Ok(());
    }

    if matches.get_flag("init-policy") {
        let default_rules = iot_ztna_policy::engine::PolicyEngine::default_rules();
        let policy_id = policy_manager.create_policy(
            "默认策略",
            default_rules,
            "system",
        )?;
        policy_manager.publish_policy(&policy_id)?;
        tracing::info!(policy_id = %policy_id, "默认策略已创建并发布");
        return Ok(());
    }

    if matches.get_flag("train-model") {
        tracing::info!("开始训练 Autoencoder 模型...");
        let trainer = iot_ztna_ai::ModelTrainer::new(ae_engine.clone());
        let train_config = iot_ztna_ai::training::TrainingConfig::default();

        // 生成模拟训练数据（GAP-05: 如实标注为演示数据）
        tracing::warn!("--train-model 当前使用内置模拟数据训练，仅供演示；生产训练数据应来自持久化行为历史");
        let training_data = generate_training_data();
        let result = trainer.train(&training_data, &train_config)?;

        // 注册模型版本
        let version_id = model_manager.register_version(
            "1.0.0",
            result.epochs,
            result.training_samples,
            result.validation_loss,
            "system",
            "初始训练模型（模拟演示数据）",
            result.calibration,
        )?;
        model_manager.activate_version(&version_id)?;

        tracing::info!(
            version_id = %version_id,
            final_loss = format!("{:.6}", result.final_loss),
            "模型训练完成并激活"
        );
        return Ok(());
    }

    // 创建广播通道
    let (alert_tx, _) = broadcast::channel::<String>(100);
    let (device_tx, _) = broadcast::channel::<String>(100);
    let (metrics_tx, _) = broadcast::channel::<String>(100);

    // SEC-07: JWT 密钥 — 未设置环境变量时自动生成 CSPRNG 随机密钥并持久化（0600）
    let jwt_secret = load_or_create_jwt_secret()?;
    let auth_enabled = std::env::var("ZTNA_AUTH_ENABLED")
        .map(|v| v != "false" && v != "0")
        .unwrap_or(true);
    let auth_config = Arc::new(AuthConfig::new(&jwt_secret, auth_enabled));
    tracing::info!(auth_enabled, "JWT 认证已初始化");

    // 创建应用状态
    let state = AppState {
        config: Arc::new(config.clone()),
        db: db.clone(),
        svid_manager,
        registration,
        revocation,
        policy_manager,
        alert_tx,
        device_tx,
        metrics_tx: metrics_tx.clone(),
        behavior_engine: Arc::new(BehaviorEngine::new()),
        ae_engine,
        model_manager,
        dataplane,
        rego_engine,
        bundle_manager,
        auth_config,
    };

    // 启动后台任务
    let bg_state = state.clone();
    tokio::spawn(async move {
        background_tasks(bg_state).await;
    });

    // 启动 MQTT 代理（后台运行）
    let mqtt_config = mqtt_proxy::MqttProxyConfig::default();
    let mqtt_proxy = mqtt_proxy::MqttProxy::new(
        mqtt_config,
        state.policy_manager.clone(),
        state.behavior_engine.clone(),
        &config.trust_domain,
    );
    tokio::spawn(async move {
        if let Err(e) = mqtt_proxy.run().await {
            tracing::error!(error = %e, "MQTT 代理服务错误");
        }
    });

    // 启动 Modbus TCP 代理（后台运行）
    let modbus_config = modbus_proxy::ModbusProxyConfig::default();
    let modbus_proxy = modbus_proxy::ModbusProxy::new(
        modbus_config,
        state.policy_manager.clone(),
        state.behavior_engine.clone(),
        &config.trust_domain,
    );
    tokio::spawn(async move {
        if let Err(e) = modbus_proxy.run().await {
            tracing::error!(error = %e, "Modbus TCP 代理服务错误");
        }
    });

    let addr = format!("{}:{}", config.listen_addr, config.listen_port);

    // SEC-05: 管理 TLS 服务
    let tls_ready = prepare_gateway_tls(&ca, &config).await;

    if let Some(tls) = tls_ready {
        tracing::info!("HTTPS(TLS) 服务监听: https://{}", addr);
        let tls_config = axum_server::tls_rustls::RustlsConfig::from_pem_file(tls.cert, tls.key)
            .await
            .map_err(|e| anyhow::anyhow!("加载 TLS 证书失败: {}", e))?;
        let sock_addr: SocketAddr = addr.parse().expect("监听地址非法");
        // DEP-06: axum-server 通过 Handle 实现优雅停机
        let handle = axum_server::Handle::new();
        let shutdown_handle = handle.clone();
        tokio::spawn(async move {
            graceful_shutdown().await;
            shutdown_handle.graceful_shutdown(None);
        });
        axum_server::bind_rustls(sock_addr, tls_config)
            .handle(handle)
            .serve(create_router(state.clone()).into_make_service_with_connect_info::<SocketAddr>())
            .await
            .map_err(|e| anyhow::anyhow!("HTTPS 服务错误: {}", e))?;
    } else {
        // SEC-05: 显式降级为明文 HTTP 时给出强警示
        tracing::warn!("==============================================================");
        tracing::warn!("  [安全警告] TLS 证书不可用，管理面将以明文 HTTP 运行！");
        tracing::warn!("  登录口令、JWT、设备证书均将明文传输。仅限本地调试使用，");
        tracing::warn!("  生产环境必须启用 TLS（在 data/certs 下提供 gateway.crt/gateway.key）。");
        tracing::warn!("==============================================================");
        tracing::info!("HTTP 服务监听: http://{}", addr);
        let listener = tokio::net::TcpListener::bind(&addr).await?;
        axum::serve(
            listener,
            create_router(state.clone()).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(graceful_shutdown())
        .await
        .map_err(|e| anyhow::anyhow!("HTTP 服务错误: {}", e))?;
    }

    tracing::info!("网关已停止");
    Ok(())
}

/// TLS 证书信息
struct TlsPaths {
    cert: PathBuf,
    key: PathBuf,
}

/// SEC-05: 准备网关 TLS 证书
///
/// 若 data/certs 下没有 gateway.crt/gateway.key，则用内部 Root CA 为网关签发一张
/// SVID 证书（SAN 为网关 SPIFFE ID）。证书文件缺失且无法签发时返回 None（明文降级）。
async fn prepare_gateway_tls(
    ca: &CertificateAuthority,
    config: &GatewayConfig,
) -> Option<TlsPaths> {
    // 支持显式关闭 TLS（本地调试）
    if std::env::var("ZTNA_TLS_ENABLED")
        .map(|v| v == "false" || v == "0")
        .unwrap_or(false)
    {
        return None;
    }

    let cert_path = PathBuf::from(&config.tls.cert_path);
    let key_path = PathBuf::from(&config.tls.key_path);

    if cert_path.exists() && key_path.exists() {
        tracing::info!(cert = %cert_path.display(), "使用已有网关 TLS 证书");
        return Some(TlsPaths { cert: cert_path, key: key_path });
    }

    // 用内部 CA 签发网关证书
    let spiffe = iot_ztna_common::SpiffeId::for_device(
        &config.trust_domain,
        &config.gateway_id,
    );
    match ca.issue_svid(&spiffe, 365) {
        Ok((cert_pem, key_pem, _expires)) => {
            if let Some(dir) = cert_path.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                let _ = std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&key_path)
                    .and_then(|mut f| std::io::Write::write_all(&mut f, key_pem.as_bytes()));
            }
            #[cfg(not(unix))]
            {
                let _ = std::fs::write(&key_path, &key_pem);
            }
            let _ = std::fs::write(&cert_path, &cert_pem);
            tracing::info!(
                cert = %cert_path.display(),
                "已用内部 Root CA 为网关自动签发 TLS 证书"
            );
            Some(TlsPaths { cert: cert_path, key: key_path })
        }
        Err(e) => {
            tracing::warn!(error = %e, "自动签发网关 TLS 证书失败，将降级为明文 HTTP");
            None
        }
    }
}

/// DEP-06: 优雅停机 — 同时监听 Ctrl+C 与 SIGTERM
async fn graceful_shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).expect("无法安装 SIGTERM 处理器");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
    tracing::info!("收到关闭信号，开始优雅停机...");
}

/// SEC-07: 加载或创建 JWT 签名密钥
///
/// 优先级: 环境变量 ZTNA_JWT_SECRET > data/jwt_secret 持久化文件 > 自动生成
fn load_or_create_jwt_secret() -> anyhow::Result<String> {
    if let Ok(secret) = std::env::var("ZTNA_JWT_SECRET") {
        if !secret.is_empty() {
            return Ok(secret);
        }
    }

    let secret_path = PathBuf::from("data/jwt_secret");
    if let Ok(existing) = std::fs::read_to_string(&secret_path) {
        let trimmed = existing.trim();
        if trimmed.len() >= 32 {
            return Ok(trimmed.to_string());
        }
    }

    // CSPRNG 生成 32 字节随机密钥（64 hex 字符）
    use ring::rand::{SecureRandom, SystemRandom};
    let rng = SystemRandom::new();
    let mut buf = [0u8; 32];
    rng.fill(&mut buf)
        .map_err(|_| anyhow::anyhow!("系统 CSPRNG 不可用，无法生成 JWT 密钥"))?;
    let secret = hex::encode(buf);

    if let Some(parent) = secret_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&secret_path)
            .and_then(|mut f| std::io::Write::write_all(&mut f, secret.as_bytes()))
            .map_err(|e| anyhow::anyhow!("持久化 JWT 密钥失败: {}", e))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&secret_path, &secret)?;
    }

    tracing::info!(
        path = %secret_path.display(),
        "ZTNA_JWT_SECRET 未设置，已自动生成随机密钥并持久化（0600）"
    );
    Ok(secret)
}

/// 生成训练数据（用于 --train-model 命令，GAP-05: 明确标注为演示数据）
fn generate_training_data() -> Vec<iot_ztna_common::BehaviorEvent> {
    use chrono::Utc;
    use iot_ztna_common::{BehaviorEvent, SpiffeId};

    let mut events = Vec::new();
    let spiffe = SpiffeId::parse("spiffe://iot-ztna.local/device/sensor-001").unwrap();

    for i in 0..500 {
        let event = BehaviorEvent {
            spiffe_id: spiffe.clone(),
            protocol: if i % 3 == 0 { "modbus".to_string() } else { "mqtt".to_string() },
            operation: if i % 5 == 0 { "write".to_string() } else { "read".to_string() },
            target: format!("10.0.0.{}:502", (i % 10) + 1),
            function_code: Some(((i % 4) + 1) as u8),
            data_size: Some(256 + (i % 100) * 10),
            timestamp: Utc::now() - chrono::Duration::seconds(i as i64),
        };
        events.push(event);
    }

    events
}

/// 后台任务：证书自动续期 + 过期清理 + 指标推送 + 行为清理
///
/// BUG-02: 所有定时器使用 tokio::time::interval 并在 loop 外创建，
/// 不再被高频分支取消饿死。
async fn background_tasks(state: AppState) {
    let mut renewal_timer = tokio::time::interval(std::time::Duration::from_secs(3600)); // 1 小时
    let mut cleanup_timer = tokio::time::interval(std::time::Duration::from_secs(300)); // 5 分钟
    let mut metrics_timer = tokio::time::interval(std::time::Duration::from_secs(5));
    let mut behavior_cleanup_timer = tokio::time::interval(std::time::Duration::from_secs(600)); // 10 分钟

    // 跳过第一次立即触发
    renewal_timer.tick().await;
    cleanup_timer.tick().await;
    metrics_timer.tick().await;
    behavior_cleanup_timer.tick().await;

    loop {
        tokio::select! {
            _ = renewal_timer.tick() => {
                tracing::debug!("执行证书自动续期检查...");
                match state.svid_manager.auto_renew() {
                    Ok(renewed) => {
                        if !renewed.is_empty() {
                            tracing::info!(count = renewed.len(), "证书自动续期完成");
                            for svid in &renewed {
                                let _ = state.alert_tx.send(serde_json::json!({
                                    "event": "certificate_renewed",
                                    "spiffe_id": svid.spiffe_id.to_string(),
                                    "expires_at": svid.expires_at.to_rfc3339(),
                                }).to_string());
                            }
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "证书续期任务失败");
                    }
                }
            }
            _ = cleanup_timer.tick() => {
                match state.svid_manager.cleanup_expired() {
                    Ok(count) => {
                        if count > 0 {
                            tracing::info!(count = count, "清理过期证书");
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "清理过期证书失败");
                    }
                }
            }
            _ = metrics_timer.tick() => {
                let online = state.db.count_online_devices().unwrap_or(0);
                let total = state.db.count_devices().unwrap_or(0);
                let alerts = state.db.count_unacknowledged_alerts().unwrap_or(0);
                let metrics_msg = serde_json::json!({
                    "devices_total": total,
                    "devices_online": online,
                    "alerts_unack": alerts,
                    "timestamp": chrono::Utc::now().to_rfc3339(),
                });
                let _ = state.metrics_tx.send(metrics_msg.to_string());
            }
            _ = behavior_cleanup_timer.tick() => {
                // 行为历史清理（BUG-02: 独立 interval，不再被 metrics 分支饿死）
                match state.behavior_engine.cleanup() {
                    Ok(n) if n > 0 => {
                        tracing::debug!(removed = n, "清理过期行为历史");
                    }
                    _ => {}
                }
                // Autoencoder 行为历史清理
                match state.ae_engine.cleanup() {
                    Ok(n) if n > 0 => {
                        tracing::debug!(removed = n, "清理过期 AE 行为历史");
                    }
                    _ => {}
                }
            }
        }
    }
}
