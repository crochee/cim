#!/usr/bin/env bash
# cim 部署到本地 kind (operator 驱动)。kind 集群需手动创建:
#
#   kind create cluster --config dev/kind-config.yaml
#
# 此后 `up` 自动接管: registry + 镜像 + operator + Cim CR,
# 等待 Ready 后冒烟 (/livez /readyz / SPA) 并引导平台初始管理员。
# 访问一律通过 kubectl port-forward, 不依赖 hostPort / NodePort。
#
#   scripts/k8s-deploy.sh up        # operator + CR + 冒烟 + 引导 (默认动作, 可省略)
#   scripts/k8s-deploy.sh expose    # 后台 port-forward: 30050→cim-server, 30002→cim-web
#   scripts/k8s-deploy.sh status    # 概览: pods / Cim phase / conditions / lease
#   scripts/k8s-deploy.sh down      # 删除 kind 集群 (registry 容器保留)
#
# 镜像 / 管理员引导两个环节也作为独立动作暴露:
#   scripts/cim-images.sh build|load|both   # 仅镜像 (build+kind load)
#   scripts/cim-admin.sh                     # 仅引导平台初始管理员
# make k8s-images / make k8s-admin 是它们的 Makefile 入口。
#
# 常用覆盖:
#   SKIP_BUILD=1 scripts/k8s-deploy.sh up      # 复用本地镜像, 跳过 docker build
#   TAG=dev scripts/k8s-deploy.sh up           # 自定义 tag (manifest 固定 0.1.0, 非 0.1.0 自动 patch)
#   WAIT_TIMEOUT=1800 scripts/k8s-deploy.sh up # 等待 Cim Ready 的超时 (秒)
#   CLUSTER_NAME=cim2 scripts/k8s-deploy.sh up # 切换 kubectl context 到指定集群
#
# 镜像一律通过 `kind load docker-image` 直接送入节点 (不走 registry 拉取);
# cim-registry 容器仅为与 dev/kind-config.yaml 的 localhost:5000 镜像命名约定保持一致。
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
. "${SCRIPT_DIR}/lib/common.sh"
# shellcheck source=lib/images.sh
. "${SCRIPT_DIR}/lib/images.sh"
# shellcheck source=lib/admin.sh
. "${SCRIPT_DIR}/lib/admin.sh"

trap cleanup_pf EXIT

# Cim 终态判定: 接受 phase=Ready, 或 phase=Degraded 且所有关键条件 True。
# operator 终态时 Progressing=False (已不再进展), 按 aggregate_phase 会被算成
# Degraded, 但所有真正的资源条件都是 True — 视为 Ready 等价。
# 关键条件见 crates/cim-operator/src/{status,conditions}.rs (server/web/db/migration/keyRotation)。
cim_is_terminally_ready() {
    local phase="$1"
    if [[ ${phase} == "Ready" ]]; then return 0; fi
    if [[ ${phase} != "Degraded" ]]; then return 1; fi
    # Degraded: 抽取关键条件; 任一非 True 即未就绪
    local must_types=(
        ServerReady
        WebReady
        DatabaseReady
        MigrationReady
        KeyRotationConfigured
        CertificateReady
        Reconciled
    )
    local conds got_status
    conds=$(kubectl -n "${NS}" get cim "${CR_NAME}" \
        -o jsonpath='{range .status.conditions[*]}{.type}={.status}|' 2>/dev/null || true)
    local t
    for t in "${must_types[@]}"; do
        got_status=$(printf '%s' "${conds}" | tr '|' '\n' | grep -E "^${t}=" || true)
        if [[ ${got_status} != "${t}=True" ]]; then return 1; fi
    done
    return 0
}

action_up() {
    echo "== 1/6 预检 (假设 kind 集群已手动创建) =="
    need docker
    need kubectl
    need jq
    need curl
    docker info >/dev/null 2>&1 || die "docker daemon 未运行"
    # kubectl 当前 context 必须指向目标集群 (脚本不再自动 kind create)
    kubectl cluster-info >/dev/null 2>&1 || die "kubectl 连不上任何集群; 请先: kind create cluster --config dev/kind-config.yaml"

    echo "== 2/6 本地 registry ${REGISTRY_NAME}:${REGISTRY_PORT} =="
    if ! docker ps --format '{{.Names}}' | grep -qx "${REGISTRY_NAME}"; then
        if docker ps -a --format '{{.Names}}' | grep -qx "${REGISTRY_NAME}"; then
            docker start "${REGISTRY_NAME}" >/dev/null
        else
            docker run -d --name "${REGISTRY_NAME}" --network kind \
                -p "${REGISTRY_PORT}:5000" registry:2 >/dev/null
        fi
    fi
    if ! docker network inspect kind \
        --format '{{range $k, $v := .Containers}}{{$v.Name}} {{end}}' |
        grep -qw "${REGISTRY_NAME}"; then
        docker network connect kind "${REGISTRY_NAME}"
    fi

    echo "== 3/6 构建镜像 (cim-operator / cim-server / cim-web / cim-ops:${TAG}) =="
    cim::images::build

    echo "== 4/6 kind load 镜像入节点 =="
    cim::images::load

    echo "== 5/6 部署 operator (crates/cim-operator/dist/operator.yaml) =="
    kubectl apply -f "${ROOT}/crates/cim-operator/dist/operator.yaml"
    # manifest 固定引用 :0.1.0; 自定义 TAG 时同步镜像引用
    if [[ ${TAG} != 0.1.0 ]]; then
        kubectl -n "${NS}" set image deployment/cim-operator \
            "cim-operator=cim-operator:${TAG}"
    fi
    kubectl -n "${NS}" rollout status deployment/cim-operator --timeout=300s
    # CRD 由 operator 启动时注册 (runtime::ensure_crd), 等它 Established 再 apply CR
    kubectl wait --for=condition=Established crd/cims.cloud.crochee.io --timeout=120s

    echo "== 6/6 创建 Cim CR (dev/04-cim-cr.yaml), 等待 Ready =="
    kubectl apply -f "${ROOT}/dev/04-cim-cr.yaml"
    if [[ ${TAG} != 0.1.0 ]]; then
        kubectl -n "${NS}" patch cim "${CR_NAME}" --type merge \
            -p "{\"spec\":{\"server\":{\"tag\":\"${TAG}\"},\"web\":{\"tag\":\"${TAG}\"}}}"
    fi
    local deadline=$((SECONDS + WAIT_TIMEOUT)) phase last=""
    while :; do
        phase=$(kubectl -n "${NS}" get cim "${CR_NAME}" -o jsonpath='{.status.phase}' 2>/dev/null || true)
        if cim_is_terminally_ready "${phase}"; then
            echo "   phase: ${phase} (终态, 关键条件全 True)"
            break
        fi
        if [[ ${phase} != "${last}" ]]; then
            echo "   phase: ${phase:-<pending>}"
            last="${phase}"
        fi
        if ((SECONDS >= deadline)); then
            echo "!! Cim 未在 ${WAIT_TIMEOUT}s 内 Ready, 诊断信息:" >&2
            kubectl -n "${NS}" get pods -o wide >&2 || true
            kubectl -n "${NS}" describe cim "${CR_NAME}" >&2 | tail -40 >&2 || true
            kubectl -n "${NS}" logs deployment/cim-operator --tail=50 >&2 || true
            exit 1
        fi
        sleep 5
    done

    echo "== 冒烟 + 平台管理员引导 =="
    pf_start cim-server "${SERVER_PORT}" 30050
    local livez readyz
    livez=$(curl -sf -m 5 "http://127.0.0.1:${SERVER_PORT}/livez") || die "/livez 失败"
    readyz=$(curl -sf -m 5 "http://127.0.0.1:${SERVER_PORT}/readyz") || die "/readyz 失败"
    echo "   cim-server /livez=${livez} /readyz=${readyz}"

    # 平台初始管理员引导 (POST /apis/v1/users); 幂等, 已初始化自动跳过
    cim::admin::bootstrap

    pf_start cim-web "${WEB_PORT}" 80
    local web_code
    web_code=$(curl -s -m 5 -o /dev/null -w '%{http_code}' "http://127.0.0.1:${WEB_PORT}/")
    [[ ${web_code} == 200 ]] || die "cim-web SPA 返回 ${web_code}"
    echo "   cim-web SPA HTTP ${web_code}"

    echo
    echo "=============================================="
    echo "  cim 已就绪 (Cim:${CR_NAME} phase=${phase})"
    kubectl -n "${NS}" get cim "${CR_NAME}" \
        -o jsonpath='{range .status.conditions[*]}  {.type}={.status}{"\n"}{end}' | grep '=True' ||
        kubectl -n "${NS}" get cim "${CR_NAME}" -o jsonpath='{range .status.conditions[*]}  {.type}={.status}{"\n"}{end}'
    echo
    echo "  访问 (先执行 scripts/k8s-deploy.sh expose 建立 port-forward):"
    echo "    控制台   http://localhost:${WEB_PORT}"
    echo "    后端     http://localhost:${SERVER_PORT}  (/livez /readyz /metrics /apis/v1 /token)"
    echo "=============================================="
}

action_expose() {
    need kubectl
    mkdir -p "${LOG_DIR}"
    local f
    for f in "${LOG_DIR}"/k8s-pf-*.pid; do
        [[ -f ${f} ]] || continue
        kill "$(cat "${f}")" 2>/dev/null || true
        rm -f "${f}"
    done
    nohup kubectl -n "${NS}" port-forward svc/cim-server "${SERVER_PORT}:30050" \
        >"${LOG_DIR}/pf-server.log" 2>&1 &
    echo $! >"${LOG_DIR}/k8s-pf-server.pid"
    nohup kubectl -n "${NS}" port-forward svc/cim-web "${WEB_PORT}:80" \
        >"${LOG_DIR}/pf-web.log" 2>&1 &
    echo $! >"${LOG_DIR}/k8s-pf-web.pid"
    local i
    for i in $(seq 1 15); do
        (echo >"/dev/tcp/127.0.0.1/${SERVER_PORT}") 2>/dev/null && break
        sleep 1
    done
    curl -sf -m 5 "http://127.0.0.1:${SERVER_PORT}/livez" >/dev/null ||
        die "port-forward 建立但 /livez 失败, 查看 ${LOG_DIR}/pf-server.log"
    echo "port-forward 已就绪:"
    echo "  控制台 http://localhost:${WEB_PORT}   (pid $(cat "${LOG_DIR}/k8s-pf-web.pid"))"
    echo "  后端   http://localhost:${SERVER_PORT}  (pid $(cat "${LOG_DIR}/k8s-pf-server.pid"))"
    echo "停止: kill \$(cat ${LOG_DIR}/k8s-pf-*.pid)"
}

action_status() {
    need kubectl
    kubectl -n "${NS}" get pods -o wide
    echo
    echo "Cim phase: $(kubectl -n "${NS}" get cim "${CR_NAME}" -o jsonpath='{.status.phase}')"
    kubectl -n "${NS}" get cim "${CR_NAME}" \
        -o jsonpath='{range .status.conditions[*]}  {.type}={.status} {.reason}{"\n"}{end}'
    echo
    echo "operator lease holder: $(kubectl -n "${NS}" get lease cim-operator -o jsonpath='{.spec.holderIdentity}')"
}

action_down() {
    need kind
    kind delete cluster --name "${CLUSTER_NAME}"
    echo "已删除集群 ${CLUSTER_NAME} (registry 容器 ${REGISTRY_NAME} 保留)"
}

case "${1:-up}" in
up) action_up ;;
expose) action_expose ;;
status) action_status ;;
down) action_down ;;
*)
    sed -n '2,32p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
