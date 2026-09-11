# cim 开发工作流 Makefile
#
# 一键开发 (推荐):
#   make dev           # 启动 MariaDB + 后端 + 前端, 跟随日志
#   Ctrl+C             # 停止全部并停掉数据库容器 (数据保留)
#
# 首次启动会自动创建初始管理员并在横幅中打印登录凭据
# (账号=user id, 密码默认 Administrator1_xyz, 可覆盖 ADMIN_PASSWORD),
# 同时保存到 .dev/admin.txt。想要全新平台: make db-reset 后再 make dev。
#
# 手动分步 (调试时想要独立终端):
#   make db-up         # 启动 MariaDB 容器并等待就绪
#   make server        # 前台运行后端 (默认 :30050, 自动跑迁移)
#   make web-dev       # 前台运行 Vite 控制台 (默认 :3000, 代理到后端)
#
# 常用变量可在命令行覆盖, 例如:
#   make dev SERVER_PORT=31050 ADMIN_PASSWORD=MyPass1_abcd
#   make db-up DB_PORT=13306

# ---- 可覆盖配置 -----------------------------------------------------------

# 仓库根目录 (默认当前目录; 从子目录调用 make 时指向仓库根)
ROOT            ?= $(abspath .)

# MariaDB 容器
DB_IMAGE        ?= mariadb:11
DB_CONTAINER    ?= cim-mariadb
DB_VOLUME       ?= cim-mariadb-data
DB_PORT         ?= 3306
DB_NAME         ?= cim
DB_USER         ?= cim
DB_PASSWORD     ?= cim
DB_ROOT_PASSWORD ?= root

# 后端 / 前端
SERVER_PORT     ?= 30050
WEB_PORT        ?= 3000
# vite 绑定地址: `::` 双栈 (IPv4+IPv6); WSL2 下 Windows 浏览器 localhost→::1 时
# 只绑 0.0.0.0 会 ERR_CONNECTION_RESET
WEB_HOST        ?= ::
# 开发模式跨域全放通: `*` = 任意来源 (生产请指定具体来源)
CORS_ORIGIN     ?= *

# 首次启动自动创建的初始管理员密码 (可覆盖: make dev ADMIN_PASSWORD=xxx)
ADMIN_PASSWORD  ?= Administrator1_xyz
ADMIN_EMAIL     ?= admin@cim.local
ADMIN_NAME      ?= Platform Admin

DATABASE_URL    ?= mysql://$(DB_USER):$(DB_PASSWORD)@127.0.0.1:$(DB_PORT)/$(DB_NAME)

##@ 本地开发 (Local dev)

.PHONY: dev
dev: ## 一键启动 (数据库 + 后端 + 前端), Ctrl+C 全部清理
	@DB_IMAGE='$(DB_IMAGE)' \
	 DB_CONTAINER='$(DB_CONTAINER)' \
	 DB_VOLUME='$(DB_VOLUME)' \
	 DB_PORT='$(DB_PORT)' \
	 DB_NAME='$(DB_NAME)' \
	 DB_USER='$(DB_USER)' \
	 DB_PASSWORD='$(DB_PASSWORD)' \
	 DB_ROOT_PASSWORD='$(DB_ROOT_PASSWORD)' \
	 SERVER_PORT='$(SERVER_PORT)' \
	 WEB_PORT='$(WEB_PORT)' \
	 WEB_HOST='$(WEB_HOST)' \
	 CORS_ORIGIN='$(CORS_ORIGIN)' \
	 ADMIN_PASSWORD='$(ADMIN_PASSWORD)' \
	 ADMIN_EMAIL='$(ADMIN_EMAIL)' \
	 ADMIN_NAME='$(ADMIN_NAME)' \
	 DATABASE_URL='$(DATABASE_URL)' \
	 bash scripts/dev.sh

.PHONY: db-up
db-up: ## 创建并启动 MariaDB 容器 (已存在则直接启动)
	@if docker ps -a --format '{{.Names}}' | grep -qx '$(DB_CONTAINER)'; then \
		docker start $(DB_CONTAINER) >/dev/null; \
	else \
		docker run -d --name $(DB_CONTAINER) \
			-e MARIADB_ROOT_PASSWORD=$(DB_ROOT_PASSWORD) \
			-e MARIADB_DATABASE=$(DB_NAME) \
			-e MARIADB_USER=$(DB_USER) \
			-e MARIADB_PASSWORD=$(DB_PASSWORD) \
			-p $(DB_PORT):3306 \
			-v $(DB_VOLUME):/var/lib/mysql \
			$(DB_IMAGE) >/dev/null; \
	fi
	@printf '等待 MariaDB 就绪 (127.0.0.1:%s)...' "$(DB_PORT)"
	@until docker exec $(DB_CONTAINER) mariadb -uroot -p$(DB_ROOT_PASSWORD) -e 'SELECT 1' >/dev/null 2>&1; do \
		printf '.'; sleep 1; \
	done
	@echo " ready"
	@echo "数据库就绪: mysql://$(DB_USER):***@127.0.0.1:$(DB_PORT)/$(DB_NAME)"

.PHONY: db-down
db-down: ## 停止 MariaDB 容器 (数据保留在卷中)
	@docker stop $(DB_CONTAINER) >/dev/null 2>&1 || true
	@echo "已停止 $(DB_CONTAINER)"

.PHONY: db-reset
db-reset: ## 删除容器 + 数据卷, 下次 db-up 得到全新数据库
	@docker rm -f $(DB_CONTAINER) >/dev/null 2>&1 || true
	@docker volume rm $(DB_VOLUME) >/dev/null 2>&1 || true
	@echo "已清除 $(DB_CONTAINER) 及其数据卷"

.PHONY: db-logs
db-logs: ## 跟随 MariaDB 容器日志
	@docker logs -f $(DB_CONTAINER)

.PHONY: db-shell
db-shell: ## 进入 MariaDB 命令行
	@docker exec -it $(DB_CONTAINER) mariadb -uroot -p$(DB_ROOT_PASSWORD) $(DB_NAME)

.PHONY: server
server: ## 前台运行后端 (自动编译 + 迁移; Ctrl-C 退出)
	DATABASE_URL='$(DATABASE_URL)' \
	RUN_MIGRATIONS=true \
	CIM_MIGRATIONS_DIR='$(ROOT)/crates/cim-storage/migrations' \
	CORS_ORIGIN='$(CORS_ORIGIN)' \
	PORT=$(SERVER_PORT) \
	cargo run -p cim-server

.PHONY: web-dev
web-dev: ## 前台运行 Vite 控制台开发服务器 (代理到后端; --host 让 Windows 浏览器可访问)
	@cd frontend && CIM_BACKEND_PORT=$(SERVER_PORT) \
		npm run dev --workspace cim-web -- --port $(WEB_PORT) --host $(WEB_HOST)

.PHONY: web-build
web-build: ## 类型检查 + 构建控制台到仓库根 dist/ (由后端托管)
	@cd frontend && npm run build

##@ 安装 (Setup)

.PHONY: web-install
web-install: ## 安装前端依赖 (npm workspaces)
	@cd frontend && npm install

.PHONY: cli
cli: ## 安装 sqlx-cli (数据库命令行工具)
	cargo install sqlx-cli --no-default-features --features rustls,mysql

##@ 构建与质量门禁 (Build & Quality)

.PHONY: build
build: ## 构建 release 二进制
	@cargo build --release

.PHONY: fmt
fmt: ## 格式化 Rust 代码 (nightly rustfmt, 仓库规则)
	@cargo +nightly fmt --all

.PHONY: clippy
clippy: ## 运行 clippy (全 targets + tests, 零警告)
	@cargo clippy --workspace --all-targets --all-features --tests --all

.PHONY: test
test: ## 按模块运行单元测试 (禁止一次 cargo test --workspace)
	@set -e; for crate in cim-slo cim-pim cim-storage cim-telemetry cim-server cim-client cim-cli cim-mcp; do \
		echo "== $$crate =="; \
		cargo test -p $$crate || exit 1; \
	done

.PHONY: web-test
web-test: ## 运行 TypeScript SDK 测试 (vitest)
	@cd frontend && npm test

.PHONY: check
check: ## cargo check --all
	@cargo check --all

##@ 容器部署 (Docker deploy)

# 镜像 tag (CI 注入真实版本)
IMAGE_TAG       ?= dev
SERVER_IMAGE    ?= cim-server:$(IMAGE_TAG)
WEB_IMAGE       ?= cim-web:$(IMAGE_TAG)
# 调试镜像: 内置 busybox shell, 仅用于本地/CI 排查
SERVER_DEBUG_IMAGE ?= cim-server:$(IMAGE_TAG)-debug

# commit 信息 (CI 注入: GITHUB_SHA / CI_COMMIT_SHORT_SHA / CI_COMMIT_TIMESTAMP);
# 缺省时 .git 在构建上下文外, build.rs 会看到空 env, server version 不含 commit
BUILD_COMMIT_HASH        ?= $(shell git rev-parse HEAD 2>/dev/null)
BUILD_COMMIT_SHORT_HASH  ?= $(shell git rev-parse --short HEAD 2>/dev/null)
BUILD_COMMIT_DATE        ?= $(shell git log -1 --date=short --format=%cd 2>/dev/null)
BUILD_ARGS               := \
	--build-arg BUILD_COMMIT_HASH="$(BUILD_COMMIT_HASH)" \
	--build-arg BUILD_COMMIT_SHORT_HASH="$(BUILD_COMMIT_SHORT_HASH)" \
	--build-arg BUILD_COMMIT_DATE="$(BUILD_COMMIT_DATE)"

# Dockerfile 使用 # syntax=docker/dockerfile:1.7 + --mount=type=cache (BuildKit 特性);
# 旧版 docker daemon (legacy builder) 不识别 --mount 会整 stage 失败.
# 优先 docker buildx (默认 docker 20.10+ 自带 buildkit), 旧版自动回退 DOCKER_BUILDKIT=1
DOCKER_BUILDX := $(shell docker buildx version >/dev/null 2>&1 && echo "yes")
ifdef DOCKER_BUILDX
  DOCKER_BUILD = docker buildx build --load
else
  DOCKER_BUILD = DOCKER_BUILDKIT=1 docker build
endif

.PHONY: image
image: server-image web-image ## 多阶段构建 server + web 镜像 (无需宿主 cargo, 全在镜像内)

.PHONY: rs
rs: ## 构建 server 镜像并以 root-less 容器运行 (:30050), 自动 /livez 冒烟
	$(DOCKER_BUILD) $(BUILD_ARGS) -f Dockerfile.server -t $(SERVER_IMAGE) . && \
	docker rm -f cim-server >/dev/null 2>&1 || true && \
	docker run -d -p 30050:30050 --restart=unless-stopped --name cim-server $(SERVER_IMAGE)
	@echo "等待 /livez 就绪..."
	@for i in $$(seq 1 20); do \
		if curl -sfm2 http://127.0.0.1:30050/livez >/dev/null 2>&1; then \
			echo "✓ /livez up after $${i}s"; \
			break; \
		fi; \
		sleep 1; \
	done
	@if ! curl -sfm2 http://127.0.0.1:30050/livez >/dev/null 2>&1; then \
		echo "✗ /livez 失败 (20s 内未就绪, 查看 docker logs): "; \
		docker logs --tail 30 cim-server; \
		exit 1; \
	fi
	@echo ""
	@echo "  容器运行:     docker ps -f name=cim-server"
	@echo "  看 logs:      docker logs -f cim-server"
	@echo "  自测 readyz:  curl http://127.0.0.1:30050/readyz"
	@echo "  停止:         docker rm -f cim-server"

.PHONY: web-image
web-image: ## 多阶段构建前端控制台镜像 (nginx 托管 dist, ~50MB)
	$(DOCKER_BUILD) -f Dockerfile.web -t $(WEB_IMAGE) .

.PHONY: server-image
server-image: ## 多阶段构建 server 镜像 (distroless cc-debian13:nonroot)
	$(DOCKER_BUILD) $(BUILD_ARGS) -f Dockerfile.server -t $(SERVER_IMAGE) .

.PHONY: server-debug-image
server-debug-image: ## 构建 server 调试镜像 (distroless cc-debian13:debug-nonroot, 内含 busybox shell)
	$(DOCKER_BUILD) $(BUILD_ARGS) -f Dockerfile.server.debug -t $(SERVER_DEBUG_IMAGE) .

.PHONY: server-debug
server-debug: server-debug-image ## 构建并以调试模式启动 server (:30050), 可 docker exec 进 shell
	docker rm -f cim-server-debug 2>/dev/null || true
	@if [ -z "$$DATABASE_URL" ]; then \
		echo "ERROR: DATABASE_URL 未设置" >&2; \
		echo "用法: DATABASE_URL=mysql://user:pass@host:3306/db make server-debug" >&2; \
		exit 1; \
	fi
	@# 在 Makefile 层求默认值; 避免 POSIX sh 不展开 $${VAR:-default} 导致字面量进容器
	$(eval CORS_ORIGIN_EFFECTIVE := $(or $(CORS_ORIGIN),*))
	$(eval RUN_MIGRATIONS_EFFECTIVE := $(or $(RUN_MIGRATIONS),false))
	$(eval RUST_LOG_EFFECTIVE := $(or $(RUST_LOG),info,cim_server=debug))
	@# 准备 /data 临时目录与最小 server.toml (与镜像 CMD -c /data/server.toml 一致).
	@# 关键: AppConfig 通过 toml::from_str 反序列化, 必填字段 (database_url, cors_origin)
	@# 缺一即 fail. DATABASE_URL 来自父 shell 注入到 toml (server main.rs:toml-load 路径
	@# 不会额外从 env 覆盖, 也即 toml 一旦 parse 成功, 值就被冻结为 toml 内容),
	@# 其他字段均有 serde(default), 留 AppConfig 默认值
	@mkdir -p /tmp/cim-debug-data && \
	chmod 0755 /tmp/cim-debug-data && \
	umask 0 && \
	{ \
		echo '# CIM debug config (autogen by make server-debug)'; \
		printf 'database_url   = "%s"\n' "$$DATABASE_URL"; \
		echo 'cors_origin    = "*"'; \
		echo 'run_migrations = false'; \
	} > /tmp/cim-debug-data/server.toml
	@echo "  生成的 server.toml 内容:" && cat /tmp/cim-debug-data/server.toml | sed 's/database_url.*=.*/database_url   = "***"/'
	docker run -d --name cim-server-debug \
		-p 30050:30050 \
		-v /tmp/cim-debug-data:/data:ro \
		-e DATABASE_URL \
		-e CORS_ORIGIN='$(CORS_ORIGIN_EFFECTIVE)' \
		-e RUN_MIGRATIONS='$(RUN_MIGRATIONS_EFFECTIVE)' \
		-e RUST_LOG='$(RUST_LOG_EFFECTIVE)' \
		$(SERVER_DEBUG_IMAGE)
	@echo "调试容器已启动: cim-server-debug"
	@echo "临时配置: /tmp/cim-debug-data/server.toml (ro 挂到 /data)"
	@echo ""
	@echo "  进去排查    docker exec -it cim-server-debug /busybox/sh"
	@echo "  查看动态库  docker exec cim-server-debug /busybox/sh -c 'cat /proc/1/maps | head'"
	@echo "  查看挂载点  docker exec cim-server-debug /busybox/ls -la /data /tmp"
	@echo "  测试内部端口 docker exec cim-server-debug /busybox/wget -qO- http://localhost:30050/livez"
	@echo "  抓进程      docker exec cim-server-debug /busybox/sh -c 'cat /proc/1/status'"
	@echo "  网络连接    docker exec cim-server-debug /busybox/netstat -tlnp"
	@echo "  停止        docker rm -f cim-server-debug"
	@echo "  清理        rm -rf /tmp/cim-debug-data"

.PHONY: server-debug-shell
server-debug-shell: ## 进入调试容器的交互 shell (/busybox/sh)
	docker exec -it cim-server-debug /busybox/sh

.PHONY: ds
ds: ## 删除 server 与 web 容器 + 镜像
	docker rm -f cim-server cim-web 2>/dev/null || true; \
	docker rmi -f $(SERVER_IMAGE) $(WEB_IMAGE) 2>/dev/null || true

##@ k8s 部署 (Production k8s)

.PHONY: k8s-apply
k8s-apply: ## 渲染 IMAGE_TAG 占位符并 apply (CI 注入真实 tag)
	@sed "s/{{IMAGE_TAG}}/$(IMAGE_TAG)/g" k8s/server.yaml k8s/web.yaml k8s/config.yaml \
		| kubectl apply -f -

.PHONY: k8s-delete
k8s-delete: ## 删除 k8s 部署 (保留 Secret)
	kubectl delete -f k8s/server.yaml --ignore-not-found; \
	kubectl delete -f k8s/web.yaml    --ignore-not-found; \
	kubectl delete -f k8s/config.yaml --ignore-not-found

.PHONY: k8s-up
k8s-up: ## operator + 镜像 + CR + 冒烟 + 引导 (kind 集群需手动创建; scripts/k8s-deploy.sh up)
	./scripts/k8s-deploy.sh up

.PHONY: k8s-images
k8s-images: ## 仅构建 + kind load 三个本地镜像 (scripts/cim-images.sh both)
	./scripts/cim-images.sh both

.PHONY: k8s-admin
k8s-admin: ## 仅引导平台初始管理员 (scripts/cim-admin.sh)
	./scripts/cim-admin.sh

.PHONY: k8s-down
k8s-down: ## 删除本地 kind 集群 (registry 保留)
	./scripts/k8s-deploy.sh down
FORMATTING_BEGIN_BLUE = \033[36m
FORMATTING_BEGIN_YELLOW = \033[33m
FORMATTING_END = \033[0m

.PHONY: help
help:
	@awk 'BEGIN {\
	    FS = ":.*##"; \
	    printf                "Usage: ${FORMATTING_BEGIN_YELLOW}OPTION${FORMATTING_END}=<value> make ${FORMATTING_BEGIN_BLUE}<target>${FORMATTING_END}\n"\
	  } \
	  /^[a-zA-Z0-9_-]+:.*?##/ { printf "  ${FORMATTING_BEGIN_YELLOW}%-46s${FORMATTING_END} %s\n", $$1, $$2 } \
	  /^.?.?##~/              { printf "   %-46s${FORMATTING_BEGIN_YELLOW}%-46s${FORMATTING_END}\n", "", substr($$1, 6) } \
	  /^##@/                  { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)
