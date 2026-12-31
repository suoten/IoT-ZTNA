#!/bin/bash
# IoT-ZTNA 网关安装脚本（源码编译后部署）
# 用法：sudo ./deploy/install.sh （需先完成 cargo build --release 和前端构建）
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

INSTALL_DIR="/opt/iot-ztna"
SERVICE_FILE="iot-ztna-gateway.service"
ZTNA_USER="ztna"

echo ""
echo "  ════════════════════════════════════════════"
echo "  IoT-ZTNA 网关安装"
echo "  ════════════════════════════════════════════"
echo ""

# 前置检查
if [ ! -f "${PROJECT_DIR}/target/release/iot-ztna-gateway" ]; then
    echo "❌ 未找到二进制 target/release/iot-ztna-gateway"
    echo "   请先执行：cargo build --release"
    exit 1
fi

# 创建系统用户
if ! id "$ZTNA_USER" &>/dev/null; then
    echo "✅ 创建系统用户: $ZTNA_USER"
    useradd --system --no-create-home --shell /sbin/nologin "$ZTNA_USER"
fi

# 创建目录
echo "✅ 创建安装目录: $INSTALL_DIR"
mkdir -p "$INSTALL_DIR"/{config,data,data/certs,console/dist}

# 复制二进制
echo "✅ 复制二进制..."
cp "${PROJECT_DIR}/target/release/iot-ztna-gateway" "$INSTALL_DIR/"

# 复制配置文件
echo "✅ 复制配置文件..."
cp "${PROJECT_DIR}/config/ztna.toml" "$INSTALL_DIR/config/"

# 复制前端文件
echo "✅ 复制前端文件..."
if [ -d "${PROJECT_DIR}/console/dist" ]; then
    cp -r "${PROJECT_DIR}/console/dist/." "$INSTALL_DIR/console/dist/"
else
    echo "⚠️  未找到 console/dist，控制台将不可用（后端 API 不受影响）"
    echo "   可后续执行：cd console && npm install && npm run build"
fi

# 安装 systemd 服务
echo "✅ 安装 systemd 服务..."
cp "${SCRIPT_DIR}/$SERVICE_FILE" /etc/systemd/system/

# 设置权限
chown -R "$ZTNA_USER":"$ZTNA_USER" "$INSTALL_DIR"

# 启用服务
systemctl daemon-reload
systemctl enable iot-ztna-gateway

# 以服务用户身份初始化 CA 与默认策略（避免以 root 生成 CA 私钥导致权限问题）
echo "🔐 初始化根 CA..."
if sudo -u "$ZTNA_USER" -- sh -c "cd '$INSTALL_DIR' && ./iot-ztna-gateway --init-ca" >/dev/null 2>&1; then
    echo "✅ 根 CA 初始化完成"
else
    echo "ℹ️  CA 可能已存在或初始化失败，可手动执行："
    echo "   sudo -u $ZTNA_USER $INSTALL_DIR/iot-ztna-gateway --init-ca"
fi

echo "📋 初始化默认策略..."
if sudo -u "$ZTNA_USER" -- sh -c "cd '$INSTALL_DIR' && ./iot-ztna-gateway --init-policy" >/dev/null 2>&1; then
    echo "✅ 默认策略初始化完成"
else
    echo "ℹ️  策略可能已存在或初始化失败，可手动执行："
    echo "   sudo -u $ZTNA_USER $INSTALL_DIR/iot-ztna-gateway --init-policy"
fi

echo ""
echo "  ════════════════════════════════════════════"
echo "  ✅ 安装完成！"
echo "  ════════════════════════════════════════════"
echo ""
echo "  下一步："
echo "    1. 修改密码（二选一）："
echo "       a) 编辑 /etc/systemd/system/$SERVICE_FILE 设置 ZTNA_ADMIN_PASS"
echo "       b) 不设置则首次启动自动生成随机密码（见启动日志）"
echo "       注意：JWT 密钥未设置时会自动生成并持久化，也可手动指定 ZTNA_JWT_SECRET"
echo ""
echo "    2. 启动服务："
echo "       systemctl start iot-ztna-gateway"
echo ""
echo "    3. 访问控制台：https://<服务器IP>:9443"
echo "       登录用户：admin（密码见上一步说明）"
echo ""
echo "    4. 查看状态：systemctl status iot-ztna-gateway"
echo "       查看日志：journalctl -u iot-ztna-gateway -f"
echo ""
