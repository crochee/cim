# cim OIDC / IAM 标准合规与规模就绪评审

> 2026-08-30 · 依据实测证据（openidconnect SDK 全 grant 验证、kind 从零部署、
> 浏览器全业务联调、集群内 wrk 压测）+ 源码锚点。每条结论可追溯到代码文件
> 或本次运行的验证输出。

## 1. 验证方法（本次实际执行）

| 层面 | 执行内容 | 结果 |
|---|---|---|
| 协议层 | 用 `openidconnect`（Rust 标准 RP 库）驱动**全部 grant**：`authorization_code`（PKCE S256 + 浏览器腿 + userinfo）、`refresh_token`（轮换 + 重放拒绝 + 整族吊销）、`password`（nonce 绑定 + id_token 校验）、`client_credentials`（SA 凭证）、`urn:ietf:params:oauth:grant-type:jwt-bearer`（mock 外部 IdP + 断言验签 + 会话 JWT 对 OP JWKS 验签）、`urn:ietf:params:oauth:grant-type:token-exchange`（RFC 8693 跨账号 AssumeRole）、RFC 7009 撤销 | 全 PASS（`crates/cim-client/examples/openid_connect_sdk_e2e.rs`，54 项断言） |
| 发现层 | `CoreProviderMetadata::discover` 解析 well-known，逐项断言 6 个 grant_type 均在广告列表且与实现一致（`provider/discovery.rs` 与 `GrantRegistry::standard()` 一一对应） | PASS |
| 部署层 | kind 从零部署（operator + server + web + MariaDB），Cim CR phase=Ready（关键条件全 True），9 步业务 sweep | 9/9 PASS（两轮，幂等） |
| UI 层 | 浏览器全业务模拟：登录/登出/会话恢复，11 个资源页全部渲染真实后端数据；用户/组/角色/策略/SA 创建、SA 密钥轮换、角色分配、策略挂载、成员绑定、会话撤销、审计、provider 列表 | PASS |
| SQL 层 | MariaDB general log 逐 grant 计数：连接数恒 1（池复用）；client_credentials 3→2（消除重复 SA SELECT）、authorization_code 4→3 稳态（消除每交换一次 provider 全表扫描） | PASS（见 §5.1） |
| 负载层 | `oha`（Rust 负载工具）压测 release 单副本 | 见 §5 |

## 2. 标准覆盖矩阵

| 标准 | 要求 | cim 实现 | 证据 |
|---|---|---|---|
| OAuth 2.1 / RFC 6749 | 授权码 + PKCE 强制 | `/authorize` 拒绝 plain/空 challenge，`/token` 再校 S256 | `provider/authorize.rs`、`authorize/code.rs`（README §三） |
| OAuth 2.1 BCP §4.14 | refresh token 轮换 + 重放检测 | CAS 轮换（`rotate_refresh`）；重放 → 整族吊销，实测 400 "already been used"/"revoked" | `authorize/refresh.rs`、`cim-storage/src/mariadb/refresh_token.rs` |
| OIDC Core 1.0 | discovery / code flow / userinfo | well-known 由配置实时派生（无漂移）；userinfo 限白名单字段 | `provider/discovery.rs`、`provider/userinfo.rs` |
| OIDC Core §3.1.3.7 | `at_hash` | `S256(access_token)` 左 128bit base64url，仅 id_token | `authorize/issue.rs::at_hash_for` |
| RFC 7636 PKCE | S256 | 仅广告 S256；plain 拒绝 | `protocol.rs`、`authorize.rs` |
| RFC 7519 JWT | RS256 + `kid` + exp/nbf | 断言验签含 nbf（IAM 基线 §4.2）；JWKS 按 kid 选键 | `authorize/jwt_bearer.rs` |
| RFC 7523 | jwt-bearer 联邦 | 外部 IdP discovery/JWKS 实时解析（TTL 缓存），iss/aud/nbf/exp 校验，策略门控 | `authorize/jwt_bearer.rs`（实测全链） |
| RFC 7009 | 撤销 | `/revoke` + `DELETE /apis/v1/refresh_tokens/{id}` 均置 `revoked_at` | `provider/revoke.rs`（实测） |
| RFC 6749 §7.1 | token 响应缓存 | `/token` 强制 `Cache-Control: no-store` + `Pragma: no-cache` | `provider/token_handler.rs` |
| CSRF（OIDC §3.2.2.5） | state 双绑 | cookie（HttpOnly+Secure+SameSite=Lax）+ 表单隐藏域，任一侧不符 400 | `end_user/`（实测浏览器腿） |
| NIST 800-63B §5.1.1 | 记忆密钥策略 | 长度制策略 `^[a-zA-Z][a-zA-Z0-9_#@$]{14,254}$`（首字符字母），UI 同步提示 | `cim-slo/src/regexp.rs`（实测弱密码信封 1010004） |
| NIST 800-63B | 存储哈希 | argon2id m=19456 KiB t=2 p=1，非 PHC 自描述信封（防算法/成本泄漏），带 pepper | `cim-slo/src/crypto/password.rs`（`cim-opaque-argon2-envelope`） |
| 反枚举（CIM-006） | 失败路径时序对齐 | 未知用户/禁用/密码错均跑 dummy_verify（静态 argon2 信封） | `end_user/callback.rs` |
| 防爆破 | 共享限流 | `login_attempt` 表按 `(subject, window_start)` 原子计数，多副本共享预算 | `services/ratelimit.rs`、`mariadb/login_attempt.rs` |
| 审计 | 不可变追踪 | `audit_event` append-only；登录/签发/授权拒绝/管理操作全记录 | 实测 Audit 页 + `services/audit.rs` |
| 密钥轮换 | 自动 + 无停机 | 60s 检查 + `next_rotation` CAS；JWKS max-age ≥120s 地板 | `services/key.rs`、`provider/jwks.rs` |
| 租户隔离 | 账户层级 ABAC | `account` 树 + `role_assignment`/`role_policy_binding` + cim-pim PDP；跨租户政策移植被显式拒绝 | `api/authz/role_policy_bindings.rs`（实测） |
| 结构绑定不变性 | 不可重绑定 | 角色分配/策略挂载不可 PUT 改写，删前必须解除（实测 UI 拒绝删除带分配的用户） | `cim-immutable-binding-convention` |

## 3. 业界对照（云 IAM 形态）

- **单一 OP + 首方 RP**（client registry 已退役）：`/authorize` 仅接受 self `cim` 行 —— 攻击面最小化的
  "keycloak 式多客户端" 反模式；服务主体走 `client_credentials`、联邦走 RFC 7523，与 AWS IAM
  Roles Anywhere / AssumeRoleWithOIDC 同构。
- **无状态副本**：协议状态全在 MariaDB，无会话亲和 —— 与 Zitadel/Keycloak 的 HA 姿态一致，
  且并发安全由存储层 CAS/原子删除保证（OAuth 2.1 BCP §4.14 多副本正确性）。
- **密钥管理**：签名密钥在 DB（cim-ops 写、server 每次现读 + TTL 缓存），operator 只调度
  cron —— 云上 KMS 的本地等价物；轮换收敛 ≤60s。
- **分页/ID**：雪花 ID 十进制字符串（Zitadel 同族）+ 协议对象 UUID v4（RFC 9562 §8 场景），
  见 `docs/id-design.md`。

## 4. 已知缺口与已落地演进（后续迭代）

1. **DPoP（RFC 9449）** — 明确 out of scope（bearer-only）；对敏感写路径是云 IAM 级加分项。
2. **PAR（RFC 9126）** — out of scope；`/authorize` 仅直接查询参数。
3. **MFA / WebAuthn（FIDO2）** — TOTP（RFC 6238）已落地：登录第二因素 + 注册 API + `/token`
   密码授权强制；WebAuthn（FIDO2）仍未实现。
4. **Backchannel logout（OIDC §5）** — front-channel `end_session`（RP-Initiated Logout）已实现
   （校验 `id_token_hint` 后吊销该用户全部 refresh 会话，同源 `post_logout_redirect_uri` 回跳）；
   backchannel logout（OP 主动通知 RP）仍缺失。
5. **管理 API 的 SCIM 化** — 用户/组供给目前走 REST，无 SCIM 2.0 协议面。
6. **RFC 7662 introspection** — 已实现（`/introspect`，PDP 门控，资源服务器可查 token 活性与 claims）。

## 5. 规模与 QPS（实测 + 架构分析）

`oha` 1.16（Rust 负载工具）压测 **release 单副本**（本地隔离栈，WSL2 笔记本，与 kind 集群
同宿主同编译产物；成功率为 100%）：

| 端点 | 实测吞吐（本次） | 单请求瓶颈 |
|---|---|---|
| `/livez` | **107,726 req/s**（200 并发） | 无（探针栈外） |
| `/readyz` | **6,042 req/s**（100 并发） | `SELECT 1`（1s 预算健康检查） |
| `/userinfo`（bearer） | **4,023 req/s**（50 并发） | JWT 验签 + 每请求 1 次 DB 读（self-provider id TTL 缓存） |
| `/jwks` | **5,062 req/s**（100 并发） | **每请求 1 次 key 表 SELECT**（可缓存，见下） |
| `/token` client_credentials | **70.6 req/s**（20 并发） | argon2id 19 MiB/t=2（设计意图：机器凭证低频高成本）+ audit INSERT |
| `/token` 错误路径 | **66,515 req/s**（100 并发） | 表单解析 + 错误信封 |

（此前一轮在集群内用 wrk 测得的 39,554 / 5,345 / 4,533 / 29.2 / 26,030 req/s 与本轮
oha 同量级，方向一致：基础设施路径十万级、验签路径千级、KDF 路径低频是刻意的。）

### 5.1 SQL 最小化（本次完成，general log 实测）

逐 grant 统计 MariaDB 查询/连接数（`mysql.general_log`，过滤事务控制语句）：

| 路径 | 优化前 | 优化后 | 说明 |
|---|---|---|---|
| `client_credentials` | 3 查询 | **2 查询** | 删除 audit 块的重复 SA SELECT：`grant()` 与审计记录共用同一行（`client_credentials.rs`） |
| `authorization_code` 交换 | 4 查询 | **3 查询**（稳态） | client_id 名称校验改走注册常量 `SELF_PROVIDER_NAME`（行本来就按该名查出，语义等价），消除每交换一次 `oidc_provider` 全表扫描（`code.rs`） |
| `password` | 2 | 2 | user SELECT + audit INSERT（下限） |
| `refresh_token` | 2 | 2 | rt SELECT + 轮换 UPDATE（CAS，下限） |
| `revoke` | 3 | 3 | rt SELECT + UPDATE + audit INSERT（下限） |
| 所有路径连接数 | 1/请求 | 1/请求 | 池复用，无逐请求建连 |

同时修复：平台级 role（`account_id` NULL）绑定/分配时存储层 `COALESCE(role.account_id, 0)`
对齐 `0` = 平台级约定，消除 NOT NULL 击穿的 500（`role_policy_binding.rs` /
`role_assignment.rs`）。签名 key 行与 self provider id 均 TTL 缓存（600s/60s），
mint/verify 稳态不读 key 表（tokenx.rs / store.rs）。

**百万 QPS 就绪性分析（诚实结论）**：

- 单节点不可能到 1M QPS（本机单副本实测：纯基础设施路径 ~108k/s，验签路径 ~4k/s）。
  1M QPS 需要水平舰队：**无状态副本架构已就绪**（协议状态全在 DB、无亲和，本次已实测
  2 副本下 code 单次消费与 refresh CAS 轮换正确），API 层按副本数线性扩展。
- 到 1M QPS 的四个卡点与对策：
  1. `/jwks` 每请求读 key 表 → 进程内 TTL 缓存整个 JWKS 文档（公钥数据、轮换感知）即可消除，
     预期提升至与 userinfo 同级；当前是最大的无谓 DB 读。
  2. `/userinfo` 每请求 1 次 DB 读 → 只读副本池（`DATABASE_URL_REPLICA` 已存在）fan-out，
     **扩读是现成的**；主库只承接写。
  3. grant 路径的 audit INSERT（每签发一次写库）→ 高吞吐下需批量化/异步落盘，当前是同步的
     （stateless 重构后进程内审计队列已移除：无 mpsc、无丢事件计数，事件同步落库、失败仅日志）——
     这是刻意的审计强度取舍，规模化的代价。
  4. `client_credentials` 的 argon2 是 CPU 上限（70/s 级，20 并发）→ 机器认证天然低频；如需更高，
     引入短 TTL token 缓存做 KDF 摊销，或分派到独立 KDF 池。
- **硬边界**：MariaDB 主实例单点，只读副本不提供主故障转移；主库高可用（Galera/复制）属
  基础设施层，是 1M QPS 写入侧的前提，不在本仓范围。

## 6. 结论

协议面（OIDC Core / OAuth 2.1 / RFC 7009 / 7523 / 7636 / 7519）逐条实现并有本次全链实测
通过；安全姿态（argon2 信封、CIM-006 时序对齐、共享限流、CSRF 双闸、审计）对齐 NIST
800-63B 与云 IAM 通行做法；部署与运维面（operator、探针、滚动、密钥轮换）经 kind 从零
部署验证。规模面：水平扩展架构就绪，实测单副本基线已记录；1M QPS 需舰队 + 只读池 +
§5 的四项优化，主库高可用是前提。
