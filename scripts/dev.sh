#!/usr/bin/env bash
# cim 一键开发环境: MariaDB + 后端 + 前端, 一个终端搞定。
#   make dev           启动全部, 跟随日志
#   Ctrl+C             停止前端/后端并停掉数据库容器 (数据保留在卷中)
#
# 覆盖方式 (与 Makefile 同名变量): make dev SERVER_PORT=31050 DB_PORT=13306
set -euo pipefail

# ---- 配置 (默认值同 Makefile) ----
DB_IMAGE=${DB_IMAGE:-mariadb:11}
DB_CONTAINER=${DB_CONTAINER:-cim-mariadb}
DB_VOLUME=${DB_VOLUME:-cim-mariadb-data}
DB_PORT=${DB_PORT:-3306}
DB_NAME=${DB_NAME:-cim}
DB_USER=${DB_USER:-cim}
DB_PASSWORD=${DB_PASSWORD:-cim}
DB_ROOT_PASSWORD=${DB_ROOT_PASSWORD:-root}
SERVER_PORT=${SERVER_PORT:-30050}
WEB_PORT=${WEB_PORT:-3000}
# vite 绑定地址: `::` 双栈 (IPv4+IPv6) — WSL2 里 Windows 浏览器把
# localhost 解析成 ::1 时, 只绑 0.0.0.0 会连接重置 (ERR_CONNECTION_RESET)。
WEB_HOST=${WEB_HOST:-::}
# 开发模式跨域全放通 (`*` = 任意来源; 具体来源则为严格模式: 精确匹配 + credentials)
CORS_ORIGIN=${CORS_ORIGIN:-*}
# 首次启动自动创建的初始管理员 (符合密码策略: 字母开头, ≥15 位, 含数字/字母/特殊字符)
ADMIN_PASSWORD=${ADMIN_PASSWORD:-Administrator1_xyz}
ADMIN_EMAIL=${ADMIN_EMAIL:-admin@cim.local}
ADMIN_NAME=${ADMIN_NAME:-Platform Admin}
DATABASE_URL=${DATABASE_URL:-mysql://${DB_USER}:${DB_PASSWORD}@127.0.0.1:${DB_PORT}/${DB_NAME}}

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG_DIR="${ROOT}/.dev"
mkdir -p "${LOG_DIR}"
cd "${ROOT}"

SERVER_PID=""
WEB_PID=""
INTERRUPTED=0
CLEANED=0

# 终止一个服务: 对其独立进程组发 SIGTERM (setsid 启动, pgid=pid)。
# 后台任务在非交互 shell 里会继承 SIGINT=IGN, 所以不能依赖 Ctrl+C 的
# SIGINT 传递; 组信号确保 cargo -> server / npm -> vite 整条链都被停掉。
stop_service() {
    local pid=$1
    [[ -n "${pid}" ]] || return 0
    if kill -0 "${pid}" 2>/dev/null; then
        kill -TERM -- "-${pid}" 2>/dev/null || kill -TERM "${pid}" 2>/dev/null || true
        local i
        for i in $(seq 1 10); do
            kill -0 "${pid}" 2>/dev/null || break
            sleep 0.5
        done
        if kill -0 "${pid}" 2>/dev/null; then
            kill -KILL -- "-${pid}" 2>/dev/null || kill -KILL "${pid}" 2>/dev/null || true
        fi
    fi
}

cleanup() {
    [[ ${CLEANED} -eq 1 ]] && return
    CLEANED=1
    echo
    echo "== 清理: 停止前端 / 后端 / 数据库 =="
    stop_service "${SERVER_PID}"
    stop_service "${WEB_PID}"
    wait 2>/dev/null || true
    docker stop "${DB_CONTAINER}" >/dev/null 2>&1 || true
    echo "== 已清理 (数据保留在卷 ${DB_VOLUME}; 彻底清空: make db-reset) =="
}
on_interrupt() {
    INTERRUPTED=1
    cleanup
}
trap on_interrupt INT TERM
trap cleanup EXIT

# ---- 1. 数据库 ----
echo "== 启动 MariaDB 容器 ${DB_CONTAINER} =="
if docker ps -a --format '{{.Names}}' | grep -qx "${DB_CONTAINER}"; then
    docker start "${DB_CONTAINER}" >/dev/null
else
    docker run -d --name "${DB_CONTAINER}" \
        -e MARIADB_ROOT_PASSWORD="${DB_ROOT_PASSWORD}" \
        -e MARIADB_DATABASE="${DB_NAME}" \
        -e MARIADB_USER="${DB_USER}" \
        -e MARIADB_PASSWORD="${DB_PASSWORD}" \
        -p "${DB_PORT}":3306 \
        -v "${DB_VOLUME}":/var/lib/mysql \
        "${DB_IMAGE}" >/dev/null
fi
printf '等待 MariaDB 就绪 (127.0.0.1:%s)...' "${DB_PORT}"
until docker exec "${DB_CONTAINER}" mariadb -uroot -p"${DB_ROOT_PASSWORD}" -e 'SELECT 1' >/dev/null 2>&1; do
    printf '.'; sleep 1
done
echo " ready"

wait_port() {
    local host=$1 port=$2 name=$3 timeout=${4:-60}
    local i=0
    until (echo >"/dev/tcp/${host}/${port}") 2>/dev/null; do
        i=$((i + 1))
        if [[ ${i} -ge ${timeout} ]]; then
            echo "!! ${name} 未在 ${timeout}s 内就绪 (端口 ${port} 可能被占用?)" >&2
            tail -30 "${LOG_DIR}/${name}.log" >&2 2>/dev/null || true
            exit 1
        fi
        sleep 1
    done
}

# ---- 2. 后端 ----
echo "== 启动后端 (cargo run -p cim-server, 端口 ${SERVER_PORT}) =="
# 非交互 shell 的后台任务继承 SIGINT=IGN, 所以每个服务用 setsid 开独立
# 进程组 (pgid=pid), 清理时对组发 SIGTERM; env 前缀把配置传给子进程
# (bash -c 不继承未导出的 shell 变量)。
setsid env \
    DATABASE_URL="${DATABASE_URL}" \
    RUN_MIGRATIONS=true \
    CORS_ORIGIN="${CORS_ORIGIN}" \
    PORT="${SERVER_PORT}" \
    cargo run -p cim-server >"${LOG_DIR}/server.log" 2>&1 &
SERVER_PID=$!
wait_port 127.0.0.1 "${SERVER_PORT}" server
echo "   后端就绪: http://localhost:${SERVER_PORT}  (/livez /readyz /metrics)"

# ---- 2.5 初始管理员 (首次启动自动引导) ----
# 无账号 POST /apis/v1/users 即平台引导: 创建平台账号 + 管理员 + OAuth client,
# 响应返回 {id, client_id, client_secret}。已有账号时返回无 `id` 的错误 → 跳过。
echo "== 检查平台初始化 =="
BOOTSTRAP_RESP=$(curl -s -X POST "http://127.0.0.1:${SERVER_PORT}/apis/v1/users" \
    -H 'Content-Type: application/json' \
    -d "{\"desc\":\"platform admin\",\"password\":\"${ADMIN_PASSWORD}\",\"email\":\"${ADMIN_EMAIL}\",\"name\":\"${ADMIN_NAME}\"}")
ADMIN_ID=$(printf '%s' "${BOOTSTRAP_RESP}" | jq -r '.id // empty' 2>/dev/null)
if [[ -n "${ADMIN_ID}" ]]; then
    ADMIN_CLIENT_ID=$(printf '%s' "${BOOTSTRAP_RESP}" | jq -r '.client_id // empty')
    ADMIN_CLIENT_SECRET=$(printf '%s' "${BOOTSTRAP_RESP}" | jq -r '.client_secret // empty')
    cat >"${LOG_DIR}/admin.txt" <<EOF
cim 初始管理员凭据 (控制台登录用)
  账号 (user id):  ${ADMIN_ID}
  密码:            ${ADMIN_PASSWORD}
  OAuth client id:     ${ADMIN_CLIENT_ID}
  OAuth client secret: ${ADMIN_CLIENT_SECRET}
EOF
    echo "   已创建初始管理员, 凭据已保存到 ${LOG_DIR}/admin.txt"
else
    ADMIN_ID=""
    echo "   平台已初始化, 跳过创建 (想要全新平台: 先 make db-reset 再 make dev)"
fi

# ---- 3. 前端 ----
echo "== 启动前端 (Vite, 端口 ${WEB_PORT}, 代理 /apis,/token 到后端) =="
setsid env \
    CIM_BACKEND_PORT="${SERVER_PORT}" \
    npm --prefix "${ROOT}/frontend" run dev --workspace cim-web -- --port "${WEB_PORT}" --host "${WEB_HOST}" \
    >"${LOG_DIR}/web.log" 2>&1 &
WEB_PID=$!
wait_port 127.0.0.1 "${WEB_PORT}" web
echo "   前端就绪: http://localhost:${WEB_PORT}"

# WSL2 下 Windows 浏览器可直接用虚拟机 IP 访问 (localhost 转发失效时的兜底)
LAN_IP=$(ip -4 -o addr show eth0 2>/dev/null | awk '{print $4}' | cut -d/ -f1)

cat <<EOF

==============================================
  cim 开发环境已就绪
    控制台   http://localhost:${WEB_PORT}
    后端     http://localhost:${SERVER_PORT}
    数据库   ${DATABASE_URL}
  日志:     ${LOG_DIR}/server.log  ${LOG_DIR}/web.log
  按 Ctrl+C 停止全部并清理
EOF
if [[ -n "${LAN_IP}" ]]; then
    cat <<EOF
  WSL 直连: http://${LAN_IP}:${WEB_PORT}   (localhost 打不开时用这个)
EOF
fi
if [[ -n "${ADMIN_ID}" ]]; then
    cat <<EOF

  ── 初始管理员 (登录控制台用) ──
     账号 (user id):  ${ADMIN_ID}
     密码:            ${ADMIN_PASSWORD}
     OAuth client id:     ${ADMIN_CLIENT_ID}
     OAuth client secret: ${ADMIN_CLIENT_SECRET}
     已保存: ${LOG_DIR}/admin.txt
EOF
fi
cat <<EOF
==============================================
EOF

# ---- 4. 跟随日志; 后端进程退出时 tail 自动结束 (GNU tail --pid) ----
tail -f --pid="${SERVER_PID}" "${LOG_DIR}/server.log" "${LOG_DIR}/web.log" 2>/dev/null || true

# Ctrl+C 时后端同样收到 SIGINT 并退出 — 属预期, 不算崩溃。
if [[ ${INTERRUPTED} -eq 0 ]] && ! kill -0 "${SERVER_PID}" 2>/dev/null; then
    echo "!! 后端已退出, 最近日志:" >&2
    tail -30 "${LOG_DIR}/server.log" >&2 || true
    exit 1
fi
