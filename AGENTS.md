# AGENTS.md

本文件汇总项目环境、工具链配置、编码规范与代码同步约定，供所有 agent（包括 Claude Code 等）统一遵循。

***

# 1. 环境

- 真实 LLM API 配置位于仓库根目录的 `.env` 文件中。

## 1.1 OTel（配置驱动）

OTLP 导出管道始终编译（无 cargo feature 开关），运行期由环境变量选择 sink：
设置了 `OTLP_ENDPOINT` 走 OTLP 导出，未设置退化为 console tracing。

- `OTLP_ENDPOINT` — OTLP collector 地址，scheme 自动选择 gRPC/HTTP
  （`grpc://` / `https://` / 无 scheme → gRPC；`http://` → HTTP，4317 端口例外走 gRPC）
  未设置时退化为 console tracing。
- `OTEL_SAMPLER` — 采样器覆盖（`always_on` / `always_off` / `trace_id_ratio:0.1`），
  默认 `ParentBased(AlwaysOn)`。设置后包裹 `ParentBased` 以兼容父 trace 采样决策。
- `CIM_LOG_DIR` — 设置后额外写文件日志 `{CIM_LOG_DIR}/cim.log`（追加模式、无 ANSI），
  与 console / OTLP 叠加组合（单次 `try_init` 原子装配）。

遥测栈依赖（tracing / tracing-subscriber / opentelemetry 系列 /
tracing-opentelemetry / prometheus）统一收口在根 `Cargo.toml`
`[workspace.dependencies]`，全部 `default-features = false`，只启用实际用到的
feature（OTel metrics/logs 信号关闭 —— metrics 走 prometheus；`tls-ring` +
`tls-webpki-roots` 支撑 `https://` gRPC 端点的 TLS）。

服务器观测面（`cim-server` 内置）：

- `/livez` — 存活探针（liveness），恒 200（进程能答 HTTP 即存活）。
- `/readyz` — 就绪探针，检查数据库连通（`SELECT 1`，1s 预算）；失败返回 503 与失败项列表。
- `/metrics` — Prometheus 文本格式（`http_requests_total`、`http_requests_duration_seconds`）。
- W3C TraceContext（`traceparent` / `tracestate`）由中间件提取/回注，
  响应附带 `x-request-time-ms`；探针与 metrics 端点刻意置于
  traced/metric 栈之外，避免探针刷日志、烧 trace id、污染 RED 指标。

详见 [crates/cim-telemetry/README.md](crates/cim-telemetry/README.md)。

## 1.2 npm workspaces（前端 + TS SDK）
- 前端项目统一在 `frontend/` 子目录管理（npm workspaces）：
  `frontend/sdk/`（`@cim/sdk`，TypeScript 客户端 SDK）与
  `frontend/cim-web/`（管理控制台，Vite + React 19 + TS）。
- `cim-web` 以 lib 方式引用 SDK：`"@cim/sdk": "workspace:*"`，
  该依赖声明即后续新前端项目消费 SDK 的标准样例（详见
  [frontend/README.md](frontend/README.md)）。
- 常用入口（或见 Makefile 的 `web-*` 目标，均在 `frontend/` 内执行）：
  - `cd frontend && npm install` — 安装依赖
  - `cd frontend && npm run dev` — 控制台开发服务器（代理 `/apis`、`/token` 到
    `CIM_BACKEND_PORT`，默认 30050）
  - `cd frontend && npm test` — `@cim/sdk` 单元测试（vitest）
  - `cd frontend && npm run build` — 类型检查 + 产出仓库根 `dist/`（server 以 SPA 方式托管）
- 前端仅使用自维护的设计令牌（`frontend/cim-web/src/styles/`），不依赖
  UI 组件库；请求逻辑一律通过 `@cim/sdk`，不得直接 `fetch` 后端。
- Rust 侧另有两个 crate：`crates/cim-client`（Rust SDK）与
  `crates/cim-cli`（`cim` CLI，基于 cim-client），均需通过
  `cargo fmt` / `clippy` / 按模块测试。

***

# 2. 代码同步规范

- 不主动 push 代码到远程仓库。
- 使用 `find` 仅在不得已时执行；优先作用于仓库根目录内的文件。
- 搜索路径优先级：本地工作空间 > HOME 目录 > 其他目录。
- 优先使用系统tool工具代替grep和find,如果没有这样的工具则：
  - 统一使用 `rg`（ripgrep）替代 `grep`。
  - 统一使用 `fd`（fd-find）替代 `find`。

***

# 3. Rust 编码规范

## 3.1 代码质量

- 新产生的 Rust 代码，若没有使用请直接删除；不得使用 `dead_code` / `unused` 等属性抑制警告。
- 整体代码保持干净整洁，控制圈复杂度，优先可读性与可维护性。
- 遵循 Rust 官方编码风格指南（Rust Style Guide）。

## 3.2 依赖版本规范

- 所有依赖项（包括 `Cargo.toml` 中的直接依赖与传递依赖）均采用主次版本（major.minor）格式，例：`1.1.0` → `1.1`、`2.3.1` → `2.3`。
- 禁止使用完整三段版本号（如 `1.1.0`）或单段版本号（如 `1`）。

## 3.3 代码格式化

每次完成编写后必须执行：

```bash
cargo +nightly fmt --all
```

## 3.4 代码检查

格式化后必须执行并修复所有警告与错误：

```bash
cargo clippy --all-targets --all-features --tests --all
```

要求：

- 修复所有 clippy 警告，确保检查通过。
- 保持 `cargo +nightly fmt` 风格统一。

## 3.5 运行规则

- 不要主动向用户提问，自己探索最佳路径并实施。

## 3.6 强制要求

- 所有 Rust 代码必须符合 Rust 编码规范。
- 所有 Rust 代码必须通过 clippy 检查。
- 所有 Rust 代码必须通过 `cargo fmt` 格式化。
- 所有 Rust 代码必须包含测试用例。
- 所有 Rust lib库只能使用thiserror库进行错误处理。
- 所有 Rust app应用只能使用anyhow库进行错误处理。

## 3.7 测试与编译规范

- 测试**禁止**一次性执行 `cargo test --workspace`；必须按模块分批执行：`cargo test -p <模块名> <...>`。
- 发现磁盘占用率过高时清理无用文件和构建产物（例如 `cargo clean`），避免 WSL 崩溃。

## 3.8 项目基线配置（单点真相）

下列配置已统一在仓库根目录文件中，是所有 crate 必须遵守的基线；agent 修改前应阅读相关文件而非各自复制：

- [rust-toolchain.toml](file:///home/crochee/workspace/synthia/rust-toolchain.toml) — 固定使用 `stable` 通道；`cargo +nightly fmt --all` 是格式化的特例（rustfmt 配置要求 nightly），其余命令一律使用 stable。
- [rustfmt.toml](file:///home/crochee/workspace/synthia/rustfmt.toml) — edition `2024`、`max_width = 80`、`imports_granularity = "Crate"`、`group_imports = "StdExternalCrate"`、`use_small_heuristics = "Default"` 等。
- [clippy.toml](file:///home/crochee/workspace/synthia/clippy.toml) — `cognitive-complexity-threshold = 20`、`warn-on-all-wildcard-imports = true`；在测试代码中允许 `expect` / `unwrap` / `dbg`；禁用 `map_or/map_or_else/for_each/try_for_each` 及 `std::mem::forget` / `std::ptr::read_unaligned`。
- [Cargo.toml](file:///home/crochee/workspace/synthia/Cargo.toml) — workspace `resolver = "2"`、`edition = "2024"`、`rust-version = "1.95"`；release profile 已固定 `opt-level = 3` / `lto = "thin"` / `codegen-units = 1` / `strip = "symbols"`，**不得随意调整**。
- [deny.toml](file:///home/crochee/workspace/synthia/deny.toml) — `cargo-deny` 的许可证 / advisory / ban 审计入口（占位配置）；新增依赖须保证通过该审计。

## 3.9 圈复杂度与代码异味

- 函数 / 方法的认知复杂度阈值遵循 [clippy.toml](file:///home/crochee/workspace/synthia/clippy.toml) 的 `cognitive-complexity-threshold = 20`；超出时优先拆分而非放宽阈值。
- 禁止使用通配符导入（`use foo::*;`），由 `warn-on-all-wildcard-imports = true` 强制。
- 优先使用 `for` 循环处理副作用场景，而非 `for_each` / `try_for_each`。
- 优先 `map(..).unwrap_or(..)` / `map(..).unwrap_or_else(..)`，而非 `map_or` / `map_or_else`。
- 禁止 `std::mem::forget`（内存泄漏风险）与 `std::ptr::read_unaligned`（unsafe 指针操作）。
- 编写 doc comment 时遵守 `doc-valid-idents` 白名单（如 `MiB`、`IPv4`、`OAuth`、`PostgreSQL` 等），避免触发 `clippy::doc_markdown` 警告。

## 3.10 依赖与 MSRV

- 所有依赖（直接 + 传递）一律使用 `major.minor` 格式，详见 `3.2`。
- 引入新依赖时优先复用 [Cargo.toml](file:///home/crochee/workspace/synthia/Cargo.toml) 中 `[workspace.dependencies]` 已声明的依赖；crate 内通过 `dep = { workspace = true }` 引用，禁止各自写版本号。
- 必须满足 workspace 声明的 MSRV `rust-version = "1.95"`；引入依赖前确认其 MSRV 不高于本项目。
- 新增依赖应同步检查 `cargo deny`（[deny.toml](file:///home/crochee/workspace/synthia/deny.toml)）许可证、advisory 与重复项是否通过。

## 3.11 自动化入口（Makefile）

优先通过仓库根目录的 [Makefile](file:///home/crochee/workspace/synthia/Makefile) 触发质量门禁，避免在脚本里拼装裸命令：

| 目标               | 作用                                                                  |
| ---------------- | ------------------------------------------------------------------- |
| `make fmt-rust`  | 格式化 Rust 代码（`cargo +nightly fmt --all`）                             |
| `make lint-rust` | Clippy（`--all-targets --all-features --tests --all -- -D warnings`） |
| `make test-unit` | 运行单元测试（`cargo test --workspace --lib`，CI 友好）                        |
| `make test-wire` | 契约回归测试（`cargo test -p synthia-core --features http,axum`）           |

任何对 `clippy.toml` / `rustfmt.toml` / `deny.toml` / `Cargo.toml` 的修改必须在同一变更中更新本文件对应引用，避免规则与配置漂移。

***

# 4. Web 前端编码规范

## 4.1 基本要求

- 0 lint（无 lint 错误/警告）。
- 需要格式化。
- 能运行起来。
- 能通过测试。
- 代码符合 Web TS / HTML / CSS 编码规范。
- 整体通过 UI 测试。

## 4.2 前端页面效果优化

- 优化前端页面效果时尽量自行操作浏览器进行验证。
- 优化时要考虑用户的操作习惯。
- 可使用 Playwright 测试前端页面效果。


