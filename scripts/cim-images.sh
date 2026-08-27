#!/usr/bin/env bash
# cim 本地镜像动作入口 — 仅做 build 和/或 kind load, 不涉及集群/operator/CR。
# 等价于 scripts/k8s-deploy.sh up 的第 4/5 步。
#
#   scripts/cim-images.sh build   # docker build 三个镜像
#   scripts/cim-images.sh load    # 把已构建镜像送入 kind 节点
#   scripts/cim-images.sh both    # build + load (默认动作, 可省略)
#
# 覆盖方式 (与 scripts/k8s-deploy.sh 同名变量):
#   SKIP_BUILD=1 scripts/cim-images.sh build   # 复用本地镜像
#   TAG=dev scripts/cim-images.sh build        # 自定义 tag
#   CLUSTER_NAME=cim2 scripts/cim-images.sh load
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
. "${SCRIPT_DIR}/lib/common.sh"
# shellcheck source=lib/images.sh
. "${SCRIPT_DIR}/lib/images.sh"

die() {
    echo "!! $*" >&2
    exit 1
}

usage() {
    sed -n '2,15p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

case "${1:-both}" in
build)
    need docker
    echo "== build cim-operator / cim-server / cim-web:${TAG} =="
    cim::images::build
    echo "OK"
    ;;
load)
    need docker
    need kind
    echo "== kind load 镜像入 ${CLUSTER_NAME} =="
    cim::images::load
    echo "OK"
    ;;
both)
    need docker
    need kind
    echo "== build =="
    cim::images::build
    echo "== load =="
    cim::images::load
    echo "OK"
    ;;
-h | --help | help)
    usage
    ;;
*)
    usage >&2
    exit 2
    ;;
esac
