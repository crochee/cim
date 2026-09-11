# cim OIDC 流程总览

本目录是 cim 的 OIDC / OAuth2 表面。cim 既是 OP(identity provider),也
是它自己的唯一 relying party(注册在 `oidc_provider` 表里、name =
[`protocol::SELF_PROVIDER_NAME`] 的 self 行)。所有调用方——内部 console、
CI/CD 上的服务主体、其他云的联邦工作负载——都走同一套端点,**没有
`/v1/internal/token` 之类的旁路**。

本 README 的每一条事实都在 `crates/cim-server/src/oidc/` 下的源文件里
有直接锚点;读完后任何疑问都应回到具体文件定位。

## 一、本质流程

```
RP 浏览器/控制台
  │
  │  GET /authorize?client_id=...&response_type=code
  │             &scope=openid ...&code_challenge=...&state=...
  ▼
authorize.rs::auth_handler
  │  - parse_auth_request: PKCE S256、client_id=cim、redirect_uri 同源
  │  - authrequest 表落行 (id=uuid, expiry=now+auth_code_ttl)
  │
  ▼  302 Location: /login?client_id=...&scope=...&state=...

GET /login                          ← end_user/page.rs
  │  - 写 cim_oidc_state SameSite cookie
  │  - 渲染 password.html(仅 self 'cim' 行身份)
  │  - 表单固定 POST 到 cim 的 /login/callback(CALLBACK_PATH 常量)
  ▼

POST /login/callback               ← end_user/callback.rs
  │  - CSRF: form.state == cim_oidc_state cookie
  │  - self 'cim' 行 → 本地 password::authenticate (CIM-006 时序对齐)
  ▼
Identity { claim: Claim{sub, opts}, account_id }
  │
  ▼
complete_pending_request
  - send_code:claim 直接盖到 authcode 行,删除 authrequest(不写回 authrequest)
  ▼
302 <redirect_uri>?code=...&state=...
  │
  ▼
POST /token  grant_type=authorization_code
  │  - client_id 必填且绑定 code 的 RP(自我 provider id 或 name)
  │  - code_verifier 走 PKCE S256
  │  - CodeGrant::grant:
  │      consume_auth_code(原子单次,先于 mint) → mint access_token
  │      → at_hash → mint id_token → scope 含 offline_access → mint refresh_token
  ▼
200 { access_token, id_token, refresh_token?, expires_in, token_type, scopes }
```

这张图回答原帖的三个提问:

1. **从 `/authorize` 开始**:入口就是 [`provider/authorize.rs`](../cim-server/src/oidc/provider/authorize.rs) 的
   `auth_handler`,落 `authrequest` 行后 302 到 `/login`。
2. **login callback 按 provider 行分派**:登录页表单固定 POST 到
   [`end_user/callback.rs`](../cim-server/src/oidc/end_user/callback.rs)
   的 `login_callback`(CALLBACK_PATH 常量)。`login_self_password`
   [`password::authenticate`](../cim-server/src/oidc/end_user/callback.rs)
   对 self 'cim' 行在本进程校验密码(CIM-006 时序对齐)——外部行的
   密码转发已删除,联邦只走 `/token` 的 jwt-bearer grant。
3. **共同逻辑 = 验证密码得到 `/token` 输入和 claim**:登录把
   `claim { sub, opts }` 落到 `authcode.claim` 上,`/token` 端的 `code +
   verifier + redirect_uri` + 内嵌 claim 是同形的输入——`CodeGrant::grant`
   ([`authorize/code.rs`](../cim-server/src/oidc/authorize/code.rs#L38-L130)) 对"code 是谁 mint 的"毫不知情。

## 二、模块对照表

| 文件 | 角色 | 关键导出 |
|---|---|---|
| [`protocol.rs`](../cim-server/src/oidc/protocol.rs) | 词汇表:paths / scopes / grant_types / PKCE methods / signing algs / token-endpoint auth methods | `AUTHORIZE_PATH`、`TOKEN_PATH`、`SCOPE_*`、`GRANT_TYPE_*` |
| [`mod.rs`](../cim-server/src/oidc/mod.rs) | 树根 + 顶层文档;声明 `end_user / protocol / provider / store / token` | `pub use protocol::SELF_PROVIDER_NAME` |
| `provider/` | OP HTTP 表面 | `new_router()` 把 6 个端点绑到同一 `Router` |
| `provider/authorize.rs` | `/authorize` 端点:解析、PKCE 校验、落 `authrequest`、302 到 `/login` | `AuthRequest`、`AuthRequestState`、`parse_auth_request` |
| `provider/discovery.rs` | `/.well-known/openid-configuration`,从 server config 实时派生,不落库 | `openid_configuration()`、`OpenIDConfiguration` |
| `provider/jwks.rs` | `/jwks` | `jwk_handler()` |
| `provider/token_handler.rs` | `/token`:解 `grant_type`,派发到 `GrantRegistry::standard()` | `token_handler()` |
| `provider/userinfo.rs` | `/userinfo`(bearer access_token → claim) | — |
| `provider/revoke.rs` | `/revoke`(RFC 7009) | — |
| `provider/mod.rs` | `new_router()`(OP 六端点单 router) | — |
| `end_user/` | RP-侧 EU 浏览器登录 | `LOGIN_PATH`、`CALLBACK_PATH`、`STATE_COOKIE_NAME`、`LoginForm` |
| `end_user/page.rs` | `GET /login` 渲染 `password.html`、落 SameSite cookie | `password_login_html()` |
| `end_user/callback.rs` | `POST /login/callback` 收口:CSRF + self 'cim' 行本地密码 grant | `login_callback()` + `login_self_password` + 内嵌 `password::authenticate` |
| `end_user/mod.rs` | `GET /login`（页面）+ `POST /login/callback`（cim 内部 login callback）两条路由 | `LOGIN_PATH`、`CALLBACK_PATH`、`new_router()` |
| `store.rs` | `OIDCStore` facade + `OIDCStoreImpl`(AppState-backed) | — |
| `authorize/` | grant 派发(`mod.rs`)+ token 三件套 mint(`issue.rs`) | `GrantRegistry` / `Claims` / `TokenResponse` |
| `authorize/mod.rs` | `Grant` trait + `GrantRegistry::standard()` 派发 6 个 grant(`authorization_code` / `refresh_token` / `client_credentials` / `password` / jwt-bearer / token-exchange);`jwt_bearer` 在 `authorize/jwt_bearer.rs` 内敛整个 AssumeRoleWithOIDC 流程 | `Grant`、`GrantRegistry`、`decode()` |
| `authorize/issue.rs` | 三件套 vocabulary + 共享 mint 助手:access + `at_hash` id_token 对、旋转 refresh 会话(所有用户会话 grant 共用) | `Claims`、`TokenResponse`、`Token`、`mint_user_tokens`、`issue_refresh_session` |
| `authorize/code.rs` | `authorization_code` grant;PKCE → at_hash → 单次删除 | `CodeGrant`、`CodeGrantHandler` |
| `authorize/refresh.rs` | `refresh_token` grant | — |
| `authorize/client_credentials.rs` | `client_credentials` grant(服务主体) | — |
| [`tokenx.rs`](../cim-server/src/oidc/tokenx.rs) | `AccessToken` 实现 `Token` trait(签名 + 验证,TTL 缓存 key 行) | `AccessToken`、`JwkKey` |
| `authorize/jwt_bearer.rs` | RFC 7523 jwt-bearer grant;Discovery/JWKS 查找自包含在本模块 | `JwtBearerGrantHandler` |

## 三、关键不变量

逐条可在源里直接验证:

- **单一认证边界**:internal / external / 服务主体 / 联邦走同一个 `/token`。
  见 [`oidc/mod.rs`](../cim-server/src/oidc/mod.rs#L21-L44) 顶层注释。
- **`response_type` 仅 `code`**:implicit / hybrid 在 `parse_auth_request` 里
  直接 400(CIM-011)。见 [`provider/authorize.rs`](../cim-server/src/oidc/provider/authorize.rs#L184-L201)。
- **PKCE 全链强制 S256**:`authorize` 拒绝 plain + 空 challenge;`token`
  再校一次 `S256(verifier) == stored challenge`。见
  [`provider/authorize.rs`](../cim-server/src/oidc/provider/authorize.rs#L207-L228)
  与 [`authorize/code.rs`](../cim-server/src/oidc/authorize/code.rs#L58-L75)。
- **`client_id` 必须是 self 'cim' 行**(id 或 name 二选一)。其他 client
  已被注册表退役,见
  [`provider/authorize.rs`](../cim-server/src/oidc/provider/authorize.rs#L230-L237)。
- **`redirect_uri` 必须与 OP issuer 同源**(或 dev 模式 `localhost*`)。见
  [`provider/authorize.rs`](../cim-server/src/oidc/provider/authorize.rs#L264-L287)。
- **登录状态无副本亲和**:pending `/authorize` 落 `auth_request` 表(而非
  进程内存),`cim_oidc_state` cookie 里的 `state` 就是 lookup key——
  `GET /login` 打到 replica A、`POST /login/callback` 打到 replica B
  也能完成流程。`cim-server` 因此是水平可扩展的无状态工作负载:
  协议状态全部在 MariaDB,签名/验签路径经进程内 TTL 缓存读 `key` 行
  (unknown-`kid` 触发强制重读,见 `tokenx.rs`),self provider
  id 同理短 TTL 缓存(见 `app.rs`)。
- **CSRF 双闸**:`state` 同时走 cookie(`cim_oidc_state`,`HttpOnly + Secure
  + SameSite=Lax + path=/login`)和表单隐藏域;任何一边对不上就在
  `login_callback` 里 400 + 清理 cookie。见
  [`end_user/mod.rs`](../cim-server/src/oidc/end_user/mod.rs#L57) 与
  [`end_user/callback.rs`](../cim-server/src/oidc/end_user/callback.rs#L67-L78)。
- **CIM-006 时序对齐**:`password::authenticate` 三条失败路径(未知用户 /
  禁用 / 密码错)都跑一次 `dummy_verify`,共享 argon2 成本。见
  [`end_user/callback.rs`](../cim-server/src/oidc/end_user/callback.rs#L307-L380)。
- **auth code 单次 + 短 TTL**:`auth_code_ttl` 默认 300s(见
  `provider/authorize.rs`);`CodeGrant::grant` 在 mint 任何 token **之前**
  以原子 `consume_auth_code`(`DELETE … WHERE id=?` + 校验影响行数)抢占
  单次权 —— 多副本并发兑同一 code 时 InnoDB 行锁保证只有一个副本拿到
  `true`,输家直接 `invalid_grant`,不存在读-删窗口下的双兑(RFC 6749
  §4.1.2)。见 [`authorize/code.rs`](../cim-server/src/oidc/authorize/code.rs)。
- **refresh token 轮换带 CAS**:`update_refresh_token` 的写盘走
  `rotate_refresh`(`UPDATE … WHERE token = 旧值 AND revoked_at IS NULL
  AND deleted = 0` + 影响行数校验)。两个副本并发刷新同一 token 时只有
  赢家落盘,输家触发整族吊销 —— 不会像裸 `REPLACE` 那样同一会话发出去
  两个新值(OAuth 2.1 BCP §4.14.2 / §4.14.3)。见
  [`authorize/refresh.rs`](../cim-server/src/oidc/authorize/refresh.rs)。
- **`at_hash` 仅在 id_token 上**:`S256(access_token) → 左 128bit →
  base64url`,符合 OIDC Core §3.1.3.7 / RFC 7519 §3.1.6。mint 顺序
  (access 先、`at_hash` 后 id_token)统一收在
  [`authorize/issue.rs::mint_user_tokens`](../cim-server/src/oidc/authorize/issue.rs#L240-L262),
  见 [`authorize/issue.rs::at_hash_for`](../cim-server/src/oidc/authorize/issue.rs#L220-L223)。
- **audience = self provider id(唯一 RS 标识)**:三条 mint 路径全部盖章
  同一 audience——用户会话 grant(code/password/refresh 经
  `audience_for(client_id)`)、`client_credentials`、jwt-bearer 会话
  JWT——API gate 与 `/userinfo` 均以它绑定验签(RFC 9068 §2)。见
  [`authorize/issue.rs`](../cim-server/src/oidc/authorize/issue.rs#L31-L40)。
- **`/token` 响应强制 `Cache-Control: no-store` + `Pragma: no-cache`**。见
  [`provider/token_handler.rs`](../cim-server/src/oidc/provider/token_handler.rs#L26-L27,L45-L47)。
- **5 个 grant 注册在单点**:`authorization_code` / `refresh_token` /
  `client_credentials` / `password` /
  `urn:ietf:params:oauth:grant-type:jwt-bearer`,
  新增 grant = 新增一个 `Grant` impl + 插进 `GrantRegistry::standard()`。
  见 [`authorize/mod.rs`](../cim-server/src/oidc/authorize/mod.rs#L115-L156)。

## 四、`/token` grant 派发表

| `grant_type` | 实现位置 | 输入 | 响应形状 |
|---|---|---|---|
| `authorization_code` | [`authorize/code.rs::CodeGrantHandler`](../cim-server/src/oidc/authorize/code.rs#L138-L165) | `code`, `client_id`, `redirect_uri`, `code_verifier` | `TokenResponse`(access + id + 可选 refresh) |
| `refresh_token` | [`authorize/refresh.rs`](../cim-server/src/oidc/authorize/refresh.rs) | `refresh_token` | `TokenResponse` |
| `client_credentials` | [`authorize/client_credentials.rs`](../cim-server/src/oidc/authorize/client_credentials.rs) | `client_id`, `client_secret` | `TokenResponse` |
| `password` | [`authorize/password.rs`](../cim-server/src/oidc/authorize/password.rs) | `username`, `password`, `scope`, `nonce?` | `TokenResponse`(先验 scope → 本地验密码 → 走共享 `mint_user_tokens` / `issue_refresh_session`,nonce 回显到 id_token) |
| `urn:ietf:params:oauth:grant-type:jwt-bearer` | [`authorize/jwt_bearer.rs`](../cim-server/src/oidc/authorize/jwt_bearer.rs) | RFC 7523 `assertion` | `TokenResponse`(session JWT;不落 `sts_session` 行) |
| `urn:ietf:params:oauth:grant-type:token-exchange` | [`authorize/exchange.rs`](../cim-server/src/oidc/authorize/exchange.rs) | `subject_token`, `subject_token_type`, `audience` | `TokenResponse`(受限角色 JWT;TTL 封顶 subject 剩余寿命) |

`/token` 的 HTTP 层只做"解 form、查 `GrantRegistry`、序列化
`TokenResponse`"三件事,见
[`provider/token_handler.rs`](../cim-server/src/oidc/provider/token_handler.rs#L29-L49)。

## 五、cim 与外部 IdP 的对称结构

`oidc_provider` 表的每一行都描述一个 IdP,**包括 cim 自己**。登录页
只渲染 self 'cim' 行,表单**固定 POST 到 cim 自己的 `/login/callback`**
(`CALLBACK_PATH` 常量):

- **self 行**(`name == "cim"`):`login_self_password` 在本进程跑本地
  密码 grant(CIM-006 时序对齐),直接得到 `claim` 并 mint `authcode`。
- **外部行**:不参与浏览器密码登录。联邦走 `/token` 的
  `urn:ietf:params:oauth:grant-type:jwt-bearer`(RFC 7523
  AssumeRoleWithOIDC);行内只存 `issuer` + 期望 `audience`,RP 凭据
  与密码转发流程(ROPC)已随 OAuth 2.1 / RFC 9700 废弃移除。

**租户可见性**:self 'cim' 行(`account_id = NULL`)是全局行——所有
account 可见(但 bootstrap 托管、只读,任何调用者都不能 put/delete)。
account 创建的 provider 行归属该 account,仅本 account 的管理员可见
/可管理;platform 调用者可见并可管理全部非 self 行。管理 API 的
list/get 做可见性过滤,create 对 account 调用者强制 `account_id =
自己`,put/delete 校验归属。联邦交换路径(`/token` jwt-bearer)没有
调用者 account 上下文(断言本身就是凭据),其信任边界由 provider
policy 语句的 `subjects` 正则承担,与租户隔离正交。

**role / policy 同样按 account 隔离**:`account_id = NULL`(platform-
global)的行对所有 account 可见,但仅 platform 可管理;`account_id =
X` 的行仅 X account 的管理员可见可管理。role 表已改为支持 NULL
归属(迁移后),platform 可通过 create 传 `account_id: null` 建全局
role/policy。绑定归属约定:`role_policy_binding` / `role_assignment`
对全局 role 反规范化 `account_id = 0`(与 `oidc_provider.rebind` 的
`COALESCE(role.account_id, 0)` 一致),0 不在任何 account chain 中,
因此租户列表天然看不到这些平台绑定。token-exchange 假设全局 role
时产出的令牌不带 `restriction.accounts` 限定(全局角色无子树收窄)。

## 六、"共同逻辑"的工程落点

原帖把内外两条登录路的"共同逻辑"概括为"验证密码得到 `/token` 接口
的输入和 claim 信息"。外部密码路已删除,这条逻辑收在
[`end_user/callback.rs`](../cim-server/src/oidc/end_user/callback.rs)
的 `login_callback` 里:

- `login_self_password`(self 'cim' 行):
  [`password::authenticate`](../cim-server/src/oidc/end_user/callback.rs)
  (CIM-006 时序对齐)→ audit → `complete_pending_request`(透传
  `auth_req`)→ `send_code` 把 `claim` 直接盖到单次 `authcode` 行
  (不写回 `authrequest`,认证发生在 auth code)→ 302
  `redirect_uri?code=…&state=…`

`login_callback`(POST `/login/callback` 的 handler)一气呵成:CSRF cookie
比对 + 加载 `authrequest` + 调用 `login_self_password` + 统一清 cookie;
`login_self_password` 负责产生响应(包括失败路径)。

"共同逻辑"即:**`claim { sub, opts }` 是最终交付物**——认证后
把 `claim` 交给 `send_code` 盖到单次 `authcode` 行,`/token` 端的
`CodeGrant::grant` 原封把它塞进 id_token / access_token claims。
本地登录方式(例如 LDAP 行、WebAuthn 行)若要在本进程跑,在
`login_self_password` 旁加一路即可,`login_callback` 本体不动。

## 七、跨 account AssumeRole(RFC 8693 token exchange)

云上「用现有令牌换另一个 account 角色的受限令牌」走 `/token` 的
`urn:ietf:params:oauth:grant-type:token-exchange`(实现:
[`authorize/exchange.rs`](../cim-server/src/oidc/authorize/exchange.rs)):

- **请求**:`subject_token`(cim 自身签发的 access token)+
  `subject_token_type=urn:ietf:params:oauth:token-type:access_token` +
  `audience=<目标 role id>`;`requested_token_type` 只接受 access_token。
- **信任声明**:目标 role 的 policy 集(经 `role_policy_binding` 挂接)必须
  Allow `action=sts:AssumeRole`(resource 匹配 `crn:iam:role:{id}`,subjects
  正则限定谁可假设)——与 jwt-bearer 的 `federate` 语句同构。
- **产物**:新令牌 `sub` 保持原主体,`roles=[目标角色]`,
  `restriction.accounts=[目标 role 的 account_id]`,TTL = min(sts_ttl,
  subject 剩余寿命)。下游 enforcement 全复用:`roles` 非空走 Info 联邦
  分支,`restriction` 收窄 account 子树。
- **护栏**:subject 令牌必须验签 + aud;带 restriction 的令牌拒绝交换
  (防自放大);`actor_token` 不接受(交换主体 == 被交换主体,不设 `act`)。
- **调用方**:`cim-client::tokens().token_exchange()`,
  SDK `tokens.tokenExchange()`,`cim token assume-role --role <id>`(用当前
  会话令牌)。

## 七、改动前的最小阅读路径

1. [`provider/authorize.rs`](../cim-server/src/oidc/provider/authorize.rs)
   —— `/authorize` 的所有硬约束都在这一文件里(PKCE / client_id /
   redirect_uri / scope / response_type / nonce)。
2. [`end_user/callback.rs`](../cim-server/src/oidc/end_user/callback.rs)
   —— login callback 的所有硬约束(CSRF / cookie / 失败时序对齐)。
3. [`authorize/code.rs`](../cim-server/src/oidc/authorize/code.rs)
   —— `/token` 兑换 code 的硬约束(PKCE → 单次删除);mint 三件套的
   精确顺序(access → `at_hash` → id_token → 可选 refresh)在
   [`authorize/issue.rs`](../cim-server/src/oidc/authorize/issue.rs) 的
   `mint_user_tokens` / `issue_refresh_session`,三个用户会话 grant
   共用。
4. [`authorize/mod.rs`](../cim-server/src/oidc/authorize/mod.rs)
   —— `GrantRegistry` 是新 grant 的唯一注册点。
5. [`store.rs`](../cim-server/src/oidc/store.rs)
   —— `OIDCStore` 是 OP 与 storage 之间的唯一窄缝。

## 八、多副本高可用 (HA) 姿态

cim-server 是**无状态**的:所有协议状态(auth_request / auth_code /
refresh_token / key)都在 MariaDB,副本只持有可重建的
进程内缓存(远端 IdP JWKS 网络缓存、策略正则);审计事件同步写库,
无进程内队列,因此
**直接加副本是可行的**——但"能跑"和"高可用"之间还有四道闸:

1. **并发安全由存储层保证,不在进程内**:
   - auth code 单次兑用是原子 `DELETE` + 影响行数校验(`consume_auth_code`),
     多副本并发兑同一 code 只有一个赢家;
   - refresh token 轮换是 `UPDATE … WHERE token = 旧值` 的 CAS
     写(`rotate_refresh`),并发刷新只有一个新值落盘,输家触发整族吊销;
   - 密钥轮换是 `next_rotation` CAS(见 `services/key.rs`),迁移与
     bootstrap 走 MariaDB advisory lock——三处都是"收敛而非协调"。
2. **后台循环全部幂等**:key rotation(每副本 60s 唤醒一次,单行主键读
   `next_rotation` 做时间检查,仅到期才写;6h 轮转 / 24h 验证宽限,
   每天约 1440 次检查对 4 次写,>99.7% 唤醒是空跑)与过期行
   GC(`services/cleanup`,每小时)在每个副本都跑,重复执行是 no-op,
   不需要选主。
3. **登录限流是副本共享的**:`login_attempt` 表按
   `(subject, window_start)` 主键做原子计数,10 个副本共享同一个
   预算;进程内计数器会让预算乘副本数。`LOGIN_MAX_ATTEMPTS=0` 关闭。
4. **部署侧(operator)**:readiness(`/readyz`,DB 连通)与 liveness
   (`/livez`)探针、Service 不发布未就绪 Pod、`maxSurge=1 /
   maxUnavailable=0` 滚动、hostname 拓扑分布 + 反亲和、
   `terminationGracePeriodSeconds=30`。HA 布局要求
   `replicas >= 2` 且 `pdbMinAvailable >= 1`(spec 字段,operator
   渲染 PDB)。

**已知边界**:MariaDB 主实例仍是单点 —— 副本池只扩读,不提供主故障
转移;主库高可用(主备复制 / Galera)属于基础设施层,不在本仓范围。