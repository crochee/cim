#!/usr/bin/env bash
# cim 平台初始管理员引导动作入口 — 通过 port-forward 调 POST /apis/v1/users,
# 等价于 scripts/k8s-deploy.sh up 第 8 步中的引导段 (同 scripts/dev.sh 2.5)。
#
# 适用场景: 集群/CR 已经跑起来, 但想:
#   - 重新打印当前凭据 (新一次引导不会重复创建, 会提示已初始化)
#   - 用不同的 ADMIN_PASSWORD 强制重新初始化 (需要先清库)
#
#   scripts/cim-admin.sh
#
# 覆盖方式:
#   ADMIN_PASSWORD=NewPass_xyz scripts/cim-admin.sh
#   SERVER_PORT=31050 scripts/cim-admin.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
. "${SCRIPT_DIR}/lib/common.sh"
# shellcheck source=lib/admin.sh
. "${SCRIPT_DIR}/lib/admin.sh"

need kubectl

echo "== port-forward cim-server -> 127.0.0.1:${SERVER_PORT} =="
pf_start cim-server "${SERVER_PORT}" 30050
trap cleanup_pf EXIT

echo "== 引导平台初始管理员 =="
cim::admin::bootstrap
