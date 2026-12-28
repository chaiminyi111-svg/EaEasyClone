#!/usr/bin/env bash
# ============================================================
#  EaEasy License Server 一键部署脚本（避开已有 80/443 服务）
#
#  用法: sudo bash deploy.sh [端口] [域名]
#        例: sudo bash deploy.sh 8010 lic.example.com
#             sudo bash deploy.sh            # 默认端口 8010，自签证书
#
#  特点:
#   - 不碰 nginx、不碰 80/443，自带 TLS 直出 HTTPS（自签或指定域名）
#   - 独立目录 /opt/eaeasy，独立 systemd 单元 eaeasy.service
#   - 只监听 0.0.0.0:<端口>，其它端口上的服务不受影响
# ============================================================
set -euo pipefail

PORT="${1:-8010}"
DOMAIN="${2:-}"
APP_DIR="/opt/eaeasy"
ENV_FILE="/etc/eaeasy.env"
SVC="/etc/systemd/system/eaeasy.service"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

say() { printf '\033[1;36m[deploy]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[error]\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "请用 root 运行: sudo bash deploy.sh $PORT ${DOMAIN}"
command -v python3 >/dev/null || die "缺 python3，先 apt install -y python3"
python3 -c 'import sqlite3,ssl,http.server' || die "python3 标准库不全"
command -v openssl >/dev/null || die "缺 openssl，先 apt install -y openssl"

# ---------- 0. 端口占用检查 ----------
if command -v ss >/dev/null && ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${PORT}$"; then
  die "端口 ${PORT} 已被占用，换一个：sudo bash deploy.sh 8011"
fi
[ "$PORT" = "80" ] || [ "$PORT" = "443" ] && die "80/443 是已有服务的，换一个端口（推荐 8010）"

# ---------- 1. 拷贝文件 ----------
say "安装到 $APP_DIR"
mkdir -p "$APP_DIR" "$APP_DIR/data" "$APP_DIR/tls"
cp -r "$SRC/server" "$APP_DIR/"
cp -r "$SRC/mql5"  "$APP_DIR/" 2>/dev/null || true
cp -r "$SRC/docs"  "$APP_DIR/" 2>/dev/null || true
cp "$SRC/README.md" "$APP_DIR/" 2>/dev/null || true

rm -f "$APP_DIR/server/eaeasy.db" "$APP_DIR/server/eaeasy.db-wal" "$APP_DIR/server/eaeasy.db-shm"
rm -f "$APP_DIR/server/out.log" "$APP_DIR/server/err.log" "$APP_DIR/server/secret.key"
rm -rf "$APP_DIR/server/__pycache__"
chown -R root:root "$APP_DIR"
chmod 700 "$APP_DIR/data" "$APP_DIR/tls"

# ---------- 2. 自签证书 ----------
CN="${DOMAIN:-eaeasy-$(hostname -s)}"
if [ ! -f "$APP_DIR/tls/cert.pem" ]; then
  say "生成自签证书 CN=$CN"
  openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
    -subj "/CN=${CN}" \
    -keyout "$APP_DIR/tls/key.pem" -out "$APP_DIR/tls/cert.pem" >/dev/null 2>&1
  chmod 600 "$APP_DIR/tls/key.pem"
fi

# ---------- 3. 环境变量 ----------
if [ -f "$ENV_FILE" ]; then
  say "$ENV_FILE 已存在，保留原配置（只改端口）"
  sed -i "s/^EAEASY_PORT=.*/EAEASY_PORT=${PORT}/" "$ENV_FILE"
else
  SECRET="$(python3 -c 'import secrets;print(secrets.token_hex(24))')"
  ADMIN_USER="${EAEASY_ADMIN_USER:-boss}"
  ADMIN_PASS="${EAEASY_ADMIN_PASS:-$(python3 -c 'import secrets,string;a=string.ascii_letters+string.digits+"@#%";print("".join(secrets.choice(a) for _ in range(16)))')}"
  cat > "$ENV_FILE" <<EOF
# EaEasy 授权服务（独立实例，避开已有 80/443）
EAEASY_HOST=0.0.0.0
EAEASY_PORT=${PORT}
EAEASY_SECRET=${SECRET}
EAEASY_ADMIN_USER=${ADMIN_USER}
EAEASY_ADMIN_PASS=${ADMIN_PASS}
EAEASY_DB=${APP_DIR}/data/eaeasy.db
EAEASY_TLS_CERT=${APP_DIR}/tls/cert.pem
EAEASY_TLS_KEY=${APP_DIR}/tls/key.pem
EAEASY_COOKIE_SECURE=1
# 易支付（不接就留空，后台可手动发卡）
#EPAY_PID=
#EPAY_KEY=
#EPAY_URL=
#EPAY_NOTIFY_URL=https://${DOMAIN:-IP}:${PORT}/api/pay/notify
#EPAY_RETURN_URL=https://${DOMAIN:-IP}:${PORT}/order
EOF
  chmod 600 "$ENV_FILE"
  say "已生成 $ENV_FILE"
fi
ADMIN_USER="$(grep -E '^EAEASY_ADMIN_USER=' "$ENV_FILE" | cut -d= -f2-)"
ADMIN_PASS="$(grep -E '^EAEASY_ADMIN_PASS=' "$ENV_FILE" | cut -d= -f2-)"

# ---------- 4. systemd ----------
say "写 systemd 单元 $SVC"
cat > "$SVC" <<EOF
[Unit]
Description=EaEasy License Server (port ${PORT})
After=network.target

[Service]
EnvironmentFile=$ENV_FILE
WorkingDirectory=$APP_DIR/server
ExecStart=/usr/bin/python3 $APP_DIR/server/app.py
Restart=always
RestartSec=3
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now eaeasy
sleep 2
systemctl is-active --quiet eaeasy || { journalctl -u eaeasy -n 40 --no-pager; die "服务没起来"; }

# ---------- 5. 自检 ----------
say "自检 https://127.0.0.1:${PORT}/api/v1/ping"
OK=0
for i in 1 2 3 4 5 6; do
  if curl -fsSk "https://127.0.0.1:${PORT}/api/v1/ping" >/dev/null 2>&1; then OK=1; break; fi
  sleep 1
done
if [ "$OK" = "1" ]; then
  curl -fsSk "https://127.0.0.1:${PORT}/api/v1/ping"; echo
else
  journalctl -u eaeasy -n 40 --no-pager; die "自检失败"
fi

# ---------- 6. 放行端口（有 ufw 才做） ----------
if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
  say "ufw 放行 ${PORT}/tcp"
  ufw allow "${PORT}/tcp" >/dev/null || true
fi

# ---------- 7. 输出 ----------
cat <<EOF

============================================================
  EaEasy 授权服务已部署（独立实例，未动 nginx / 80 / 443）
------------------------------------------------------------
  后台地址   https://${DOMAIN:-<服务器IP>}:${PORT}/admin
  购买页     https://${DOMAIN:-<服务器IP>}:${PORT}/buy
  管理员     ${ADMIN_USER}
  管理员密码 ${ADMIN_PASS}
  环境变量   ${ENV_FILE}  (chmod 600)
  数据库     ${APP_DIR}/data/eaeasy.db
  证书       ${APP_DIR}/tls/cert.pem  （自签，浏览器会提示不安全 → 点「继续」）
  日志       journalctl -u eaeasy -f
------------------------------------------------------------
  客户端 InpServer 填:  https://${DOMAIN:-<服务器IP>}:${PORT}
  （EA 的 WebRequest 不校验证书链，自签证书可以直接用）
  首次登录后请立刻在后台「改密码」。
============================================================
EOF
