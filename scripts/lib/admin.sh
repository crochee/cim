#!/usr/bin/env bash
# cim 平台初始管理员引导 (同 scripts/k8s-deploy.sh 第 8 步中的 POST /apis/v1/users
# 段落, 以及 scripts/dev.sh 第 2.5 段 — 语义完全一致)。
#
# 公开函数:
#   cim::admin::bootstrap   通过 port-forward 调 POST /apis/v1/users,
#                            已初始化则跳过; 凭据落地 ${LOG_DIR}/k8s-admin.txt,
#                            同时把摘要打到 stdout。
#
# 需要的共享变量 (由 lib/common.sh 设置):
#   NS, SERVER_PORT, ADMIN_PASSWORD, ADMIN_EMAIL, ADMIN_NAME,
#   LOG_DIR, CLUSTER_NAME
set -euo pipefail

_CIM_ADMIN_LIB_SOURCED=1

# 把后台 port-forward 的 pid 记到全局数组 PF_PIDS (lib/common.sh 定义);
# 调用方通过 trap cleanup_pf EXIT 统一回收。
cim::admin::bootstrap() {
    need kubectl
    need curl
    need jq
    mkdir -p "${LOG_DIR}"

    # 无账号时 POST /apis/v1/users 即平台引导, 响应含 {id, client_id, client_secret};
    # 已初始化时返回无 `id` 的错误, 我们走幂等路径: 重复调不会重复创建。
    local resp admin_id
    resp=$(curl -s -X POST "http://127.0.0.1:${SERVER_PORT}/apis/v1/users" \
        -H 'Content-Type: application/json' \
        -d "{\"desc\":\"platform admin\",\"password\":\"${ADMIN_PASSWORD}\",\"email\":\"${ADMIN_EMAIL}\",\"name\":\"${ADMIN_NAME}\"}")
    admin_id=$(printf '%s' "${resp}" | jq -r '.id // empty' 2>/dev/null || true)

    if [[ -n ${admin_id} ]]; then
        local client_id client_secret
        client_id=$(printf '%s' "${resp}" | jq -r '.client_id // empty')
        client_secret=$(printf '%s' "${resp}" | jq -r '.client_secret // empty')
        cat >"${LOG_DIR}/k8s-admin.txt" <<EOF
cim 初始管理员凭据 (控制台登录用, kind:${CLUSTER_NAME})
  账号 (user id):      ${admin_id}
  密码:                ${ADMIN_PASSWORD}
  OAuth client id:     ${client_id}
  OAuth client secret: ${client_secret}
EOF
        cat <<EOF
── 初始管理员 ──
   账号 (user id):      ${admin_id}
   密码:                ${ADMIN_PASSWORD}
   已保存: ${LOG_DIR}/k8s-admin.txt
EOF
    else
        echo "平台已初始化, 跳过管理员创建 (凭据见上次引导输出 ${LOG_DIR}/k8s-admin.txt)"
    fi
}
