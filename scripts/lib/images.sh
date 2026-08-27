#!/usr/bin/env bash
# cim 本地镜像的 build + kind load 逻辑 (与 scripts/k8s-deploy.sh 第 4/5 步同语义)。
# 同时被 scripts/k8s-deploy.sh (嵌入 up 流程) 和 scripts/cim-images.sh
# (独立动作入口) 使用。
#
# 公开函数:
#   cim::images::build       构建三个本地镜像 (cim-operator / cim-server / cim-web)
#   cim::images::load        把已构建镜像通过 kind load docker-image 送入节点
#
# 需要的共享变量 (由 lib/common.sh 设置):
#   ROOT, TAG, SKIP_BUILD, CLUSTER_NAME, REGISTRY_NAME
#
# 镜像一律通过 `kind load docker-image` 直接送入节点 (不走 registry 拉取);
# cim-registry 容器仅与 dev/kind-config.yaml 的 localhost:5000 镜像命名约定
# 保持一致, 这里不再用 localhost:5000 前缀, 直接使用短名。
set -euo pipefail

# 避免被直接 source 多次时重复执行; 但允许被 source (本文件设计上只 source)。
_CIM_IMAGES_LIB_SOURCED=1

# 构建三个本地镜像到 host docker。
# SKIP_BUILD=1 时跳过构建, 仅校验本地已存在同名:tag 的镜像。
cim::images::build() {
    local images=("${CIM_IMAGES[@]}")
    if [[ ${SKIP_BUILD} != 1 ]]; then
        # Dockerfile.server 的 build.rs 消费 commit 元数据 (同 Makefile BUILD_ARGS)
        local commit_hash commit_short commit_date
        commit_hash=$(git rev-parse HEAD 2>/dev/null || echo "")
        commit_short=$(git rev-parse --short HEAD 2>/dev/null || echo "")
        commit_date=$(git log -1 --date=short --format=%cd 2>/dev/null || echo "")
        local build
        if docker buildx version >/dev/null 2>&1; then
            build=(docker buildx build --load)
        else
            build=(env DOCKER_BUILDKIT=1 docker build)
        fi
        local entry name file
        for entry in "${images[@]}"; do
            name="${entry%%:*}"
            file="${entry#*:}"
            echo "   docker build ${file} -> ${name}:${TAG}"
            if [[ ${name} == cim-server ]]; then
                "${build[@]}" -f "${file}" \
                    --build-arg BUILD_COMMIT_HASH="${commit_hash}" \
                    --build-arg BUILD_COMMIT_SHORT_HASH="${commit_short}" \
                    --build-arg BUILD_COMMIT_DATE="${commit_date}" \
                    -t "${name}:${TAG}" "${ROOT}" >/dev/null
            else
                "${build[@]}" -f "${file}" \
                    -t "${name}:${TAG}" "${ROOT}" >/dev/null
            fi
        done
    else
        echo "   SKIP_BUILD=1, 复用本地镜像"
        local entry name
        for entry in "${images[@]}"; do
            name="${entry%%:*}"
            docker image inspect "${name}:${TAG}" >/dev/null 2>&1 ||
                die "本地无 ${name}:${TAG}, 去掉 SKIP_BUILD 重新构建"
        done
    fi
}

# 把三个本地镜像送入 kind 节点, 并尝试把 mariadb:11 也送入节点 (失败不致命)。
cim::images::load() {
    local images=("${CIM_IMAGES[@]}")
    local entry name
    for entry in "${images[@]}"; do
        name="${entry%%:*}"
        kind load docker-image "${name}:${TAG}" --name "${CLUSTER_NAME}"
    done
    # 数据库镜像一并送入节点可省一次外网拉取; 但 docker hub 拉下来的多架构
    # index 缺其他平台 blob 时 kind load 会报 "content digest not found"
    # (kind#3946), 失败不致命 — kubelet 会自行从 docker.io 拉取。
    if docker image inspect mariadb:11 >/dev/null 2>&1; then
        kind load docker-image mariadb:11 --name "${CLUSTER_NAME}" ||
            echo "   (mariadb:11 kind load 失败, 交由 kubelet 从 docker.io 拉取)"
    fi
}
