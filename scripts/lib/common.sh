#!/usr/bin/env bash
# cim 部署脚本的共享辅助函数 (供 scripts/k8s-deploy.sh,
# scripts/cim-images.sh, scripts/cim-admin.sh 共同 source 使用)。
#
# 不直接执行; 通过 `. "$(dirname "${BASH_SOURCE[0]}")/lib/common.sh"` 引入。
# 这里只放真正跨脚本共享的常量与工具函数, 镜像/管理员各自的逻辑
# 留在 lib/images.sh 与 lib/admin.sh。
set -euo pipefail

# ---- 共享配置 (与 scripts/k8s-deploy.sh 行为一致) ----
: "${CLUSTER_NAME:=cim}"
: "${TAG:=0.1.0}"
: "${REGISTRY_NAME:=cim-registry}"
: "${REGISTRY_PORT:=5000}"
: "${NS:=cim-system}"
: "${CR_NAME:=cim}"
: "${WAIT_TIMEOUT:=900}"
: "${SKIP_BUILD:=0}"
: "${SERVER_PORT:=30050}"
: "${WEB_PORT:=30002}"

# 平台初始管理员 (同 scripts/dev.sh / Makefile dev 目标)
: "${ADMIN_PASSWORD:=Administrator1_xyz}"
: "${ADMIN_EMAIL:=admin@cim.local}"
: "${ADMIN_NAME:=Platform Admin}"

# 解析到仓库根 (lib/ 在 scripts/lib/, 上溯两级)
ROOT_DEFAULT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
: "${ROOT:=${ROOT_DEFAULT}}"
: "${LOG_DIR:=${ROOT}/.dev}"

# 四个本地镜像的 name + Dockerfile 映射。dev/{03,04} 显式引用 cim-operator /
# cim-server / cim-web; cim-ops 不在 CR spec 里直接出现, 但 operator 的
# migration / key-rotation Job 会从 cim-server 派生 cim-ops (共享 tag),
# 因此也要 build + load, 否则 operator 会卡在 ImagePullBackOff。
# 格式: "name:Dockerfile" — 镜像名不带 registry 前缀。
CIM_IMAGES=(
    "cim-operator:Dockerfile.operator"
    "cim-server:Dockerfile.server"
    "cim-web:Dockerfile.web"
    "cim-ops:Dockerfile.ops"
)

# 后台 port-forward 的 pid 由调用方在 EXIT 时清理; 全局数组便于聚合。
PF_PIDS=()

die() {
    echo "!! $*" >&2
    exit 1
}

need() { command -v "$1" >/dev/null 2>&1 || die "缺少依赖: $1 (请先安装)"; }

# 后台 port-forward svc/$1 到 127.0.0.1:$2 (远端 $3), 等端口可连;
# pid 记入 PF_PIDS, 由调用方在 EXIT 时统一回收。
# 本地端口已被其他进程占用时直接报错 (例如 dev stack 的 server 占着 30050,
# kubectl port-forward 会 bind 失败, 而 /dev/tcp 探针会误连到占用者, 造成
# 冒烟打到错误实例), 提示用 SERVER_PORT / WEB_PORT 换端口。
pf_start() {
    local svc=$1 local_port=$2 remote_port=$3
    if ss -tln | awk '{print $4}' | grep -qE "[:.]${local_port}\$"; then
        die "本地端口 ${local_port} 已被占用 (可能是 dev stack 或其他进程); " \
            "请用 SERVER_PORT / WEB_PORT 换成空闲端口后重试"
    fi
    kubectl -n "${NS}" port-forward "svc/${svc}" "${local_port}:${remote_port}" \
        >/dev/null 2>&1 &
    PF_PIDS+=("$!")
    local i
    for i in $(seq 1 30); do
        (echo >"/dev/tcp/127.0.0.1/${local_port}") 2>/dev/null && return 0
        kill -0 "${PF_PIDS[-1]}" 2>/dev/null || die "port-forward svc/${svc} 已退出 (svc 不存在?)"
        sleep 1
    done
    die "port-forward svc/${svc} -> ${local_port} 30s 内未就绪"
}

cleanup_pf() {
    local p
    for p in "${PF_PIDS[@]+"${PF_PIDS[@]}"}"; do
        kill "${p}" 2>/dev/null || true
    done
}
