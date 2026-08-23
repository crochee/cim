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
	@set -e; for crate in cim-slo cim-pim cim-storage cim-telemetry cim-server cim-client cim-cli cim-watch; do \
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

.PHONY: rs
rs: build ## 构建镜像并运行 server 容器 (:30050)
	docker build -f Dockerfile.server -t server:latest . && \
	docker run -itd -p 30050:30050 --restart=always --name server server:latest

.PHONY: image
image: build ## 构建镜像并用 slim 收缩后运行 (需要 docker-slim)
	docker build -f Dockerfile.server -t server:latest . && \
	slim build --http-probe=false --image-build-engine docker --target server:latest && \
	docker tag server.slim:latest server:latest && \
	docker run -itd -p 30050:30050 --restart=always --name server server:latest

.PHONY: ds
ds: ## 删除 server 容器与镜像
	docker rm server -f && \
	docker rmi server

##@ 清理 (Clean)

.PHONY: clean
clean: ## 删除所有构建产物
	@cargo clean

FORMATTING_BEGIN_YELLOW = \033[0;33m
FORMATTING_BEGIN_BLUE = \033[36m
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
