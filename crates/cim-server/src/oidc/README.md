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
  │  - 渲染 password.html,cim 行 + 外部 IdP 行作为 radio
  ▼

POST /login/callback               ← end_user/callback.rs
  │  - CSRF: form.state == cim_oidc_state cookie
  │  - 按 chosen provider_id 分支:
  │
  ├── name == "cim"                 → SelfPassword
  │     │
  │     │  password::authenticate   (CIM-006: 三路失败共享 dummy_verify)
  │     ▼
  │     Identity { claim: Claim{sub, opts}, account_id }
  │     │
  │     ▼
  │   complete_pending_request
  │     - auth_req.claim = claim    (回写 authrequest)
  │     - send_code → authcode 表落单次 code,删除 authrequest
  │     ▼
  │   302 <redirect_uri>?code=...&state=...
  │
  └── 其他 oidc_provider 行          → external_provider_redirect
        │
        ▼
      302 chosen.login_callback_uri?state=...
      (外部 IdP 自行完成认证,最终把 code+state 送回 cim /token)
                  │
                  ▼
POST /token  grant_type=authorization_code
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
2. **login callback uri 内外两路**:外路由 [`end_user/callback.rs::external_provider_redirect`](../cim-server/src/oidc/end_user/callback.rs#L222-L259)
   跳转 `chosen.login_callback_uri`;内路由 cim self 行
   [`SelfPassword`](../cim-server/src/oidc/end_user/callback.rs#L133-L217) 在本进程内完成密码校验。
3. **共同逻辑 = 验证密码得到 `/token` 输入和 claim**:两条路最终都把
   `claim { sub, opts }` 落到 `authcode.claim` 上,`/token` 端的 `code +
   verifier + redirect_uri` + 内嵌 claim 是同形的输入——`CodeGrant::grant`
   ([`token/code.rs`](../cim-server/src/oidc/token/code.rs#L38-L130)) 对"code 是谁 mint 的"毫不知情。

## 二、模块对照表

| 文件 | 角色 | 关键导出 |
|---|---|---|
| [`protocol.rs`](../cim-server/src/oidc/protocol.rs) | 词汇表:paths / scopes / grant_types / PKCE methods / signing algs / token-endpoint auth methods | `AUTHORIZE_PATH`、`TOKEN_PATH`、`SCOPE_*`、`GRANT_TYPE_*` |
| [`mod.rs`](../cim-server/src/oidc/mod.rs) | 树根 + 顶层文档;声明 `end_user / protocol / provider / store / token` | `pub use protocol::SELF_PROVIDER_NAME` |
| `provider/` | OP HTTP 表面 | `new_router()` 把 6 个端点绑到同一 `Router` |
| `provider/authorize.rs` | `/authorize` 端点:解析、PKCE 校验、落 `authrequest`、302 到 `/login` | `AuthRequest`、`AuthRequestState`、`parse_auth_request`、`complete_pending_request`、`send_code` |
| `provider/discovery.rs` | `/.well-known/openid-configuration` | `openid_configuration()` |
| `provider/jwks.rs` | `/jwks` | `jwk_handler()` |
| `provider/token_handler.rs` | `/token`:解 `grant_type`,派发到 `GrantRegistry::standard()` | `token_handler()` |
| `provider/userinfo.rs` | `/userinfo`(bearer access_token → claim) | — |
| `provider/revoke.rs` | `/revoke`(RFC 7009) | — |
| `provider/mod.rs` | `new_router()`、`valid_scope()`、`audience_for()` | — |
| `end_user/` | RP-侧 EU 浏览器登录 | `LOGIN_PATH`、`CALLBACK_PATH`、`STATE_COOKIE_NAME`、`LoginForm` |
| `end_user/page.rs` | `GET /login` 渲染 `password.html`、落 SameSite cookie | `password_login_html()` |
| `end_user/callback.rs` | `POST /login/callback` 收口:按 provider 行派发 `Authenticator` | `login_callback()` + `SelfPassword`/`External` + 内嵌 `password::authenticate` |
| `end_user/mod.rs` | `GET /login`（页面）+ `POST /login/callback`（cim 内部 login callback）两条路由 | `LOGIN_PATH`、`CALLBACK_PATH`、`new_router()` |
| `store.rs` | `OIDCStore` facade + `OIDCStoreImpl`(AppState-backed) | — |
| `token/` | grant 派发与三件套 mint | `GrantRegistry` / `Claims` / `TokenResponse` / `RefreshTokenHandler` |
| `token/grant.rs` | `Grant` trait + `GrantRegistry::standard()` 派发 4 个 grant;`jwt_bearer` 子模块包装 `services::federation` | `Grant`、`GrantRegistry`、`GrantOutcome` |
| `token/code.rs` | `authorization_code` grant;PKCE → at_hash → 单次删除 | `CodeGrant`、`CodeGrantHandler` |
| `token/refresh.rs` | `refresh_token` grant | — |
| `token/client_credentials.rs` | `client_credentials` grant(服务主体) | — |
| `token/tokenx.rs` | `AccessToken` 实现 `Token` trait;`Restriction`(a3s STS);`Claims` 字段定义 | `AccessToken`、`Claims`、`Restriction` |
| `token/mod.rs` | `Token` trait、`TokenResponse`、`RefreshTokenHandler` | `pub use tokenx::AccessToken` |

## 三、关键不变量

逐条可在源里直接验证:

- **单一认证边界**:internal / external / 服务主体 / 联邦走同一个 `/token`。
  见 [`oidc/mod.rs`](../cim-server/src/oidc/mod.rs#L21-L44) 顶层注释。
- **`response_type` 仅 `code`**:implicit / hybrid 在 `parse_auth_request` 里
  直接 400(CIM-011)。见 [`provider/authorize.rs`](../cim-server/src/oidc/provider/authorize.rs#L184-L201)。
- **PKCE 全链强制 S256**:`authorize` 拒绝 plain + 空 challenge;`token`
  再校一次 `S256(verifier) == stored challenge`。见
  [`provider/authorize.rs`](../cim-server/src/oidc/provider/authorize.rs#L207-L228)
  与 [`token/code.rs`](../cim-server/src/oidc/token/code.rs#L58-L75)。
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
  (unknown-`kid` 触发强制重读,见 `token/tokenx.rs`),self provider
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
  §4.1.2)。见 [`token/code.rs`](../cim-server/src/oidc/token/code.rs)。
- **refresh token 轮换带 CAS**:`update_refresh_token` 的写盘走
  `rotate_refresh`(`UPDATE … WHERE token = 旧值 AND revoked_at IS NULL
  AND deleted = 0` + 影响行数校验)。两个副本并发刷新同一 token 时只有
  赢家落盘,输家触发整族吊销 —— 不会像裸 `REPLACE` 那样同一会话发出去
  两个新值(OAuth 2.1 BCP §4.14.2 / §4.14.3)。见
  [`token/refresh.rs`](../cim-server/src/oidc/token/refresh.rs)。
- **`at_hash` 仅在 id_token 上**:`S256(access_token) → 左 128bit →
  base64url`,符合 OIDC Core §3.1.3.7 / RFC 7519 §3.1.6。见
  [`token/code.rs`](../cim-server/src/oidc/token/code.rs#L91-L98) 与
  [`token/code.rs::at_hash_for`](../cim-server/src/oidc/token/code.rs#L169-L172)。
- **audience = self provider id**:`audience_for(client_id)` 在 client
  registry 退役后只剩 self provider id。见
  [`provider/mod.rs`](../cim-server/src/oidc/provider/mod.rs#L105-L111)。
- **`/token` 响应强制 `Cache-Control: no-store` + `Pragma: no-cache`**。见
  [`provider/token_handler.rs`](../cim-server/src/oidc/provider/token_handler.rs#L26-L27,L45-L47)。
- **4 个 grant 注册在单点**:`authorization_code` / `refresh_token` /
  `client_credentials` / `urn:ietf:params:oauth:grant-type:jwt-bearer`,
  新增 grant = 新增一个 `Grant` impl + 插进 `GrantRegistry::standard()`。
  见 [`token/grant.rs`](../cim-server/src/oidc/token/grant.rs#L93-L105)。

## 四、`/token` grant 派发表

| `grant_type` | 实现位置 | 输入 | 响应形状 |
|---|---|---|---|
| `authorization_code` | [`token/code.rs::CodeGrantHandler`](../cim-server/src/oidc/token/code.rs#L138-L165) | `code`, `redirect_uri`, `code_verifier` | `TokenResponse`(access + id + 可选 refresh) |
| `refresh_token` | [`token/refresh.rs`](../cim-server/src/oidc/token/refresh.rs) | `refresh_token` | `TokenResponse` |
| `client_credentials` | [`token/client_credentials.rs`](../cim-server/src/oidc/token/client_credentials.rs) | `client_id`, `client_secret` | `TokenResponse` |
| `urn:ietf:params:oauth:grant-type:jwt-bearer` | [`token/grant.rs::jwt_bearer`](../cim-server/src/oidc/token/grant.rs#L145-L188) | RFC 7523 `assertion` | `GrantOutcome::Federation`(STS: 临时 AK/SK + session JWT) |

`/token` 的 HTTP 层只做"解 form、查 `GrantRegistry`、按 `GrantOutcome`
变体选 JSON 信封"三件事,见
[`provider/token_handler.rs`](../cim-server/src/oidc/provider/token_handler.rs#L29-L49)。

## 五、cim 与外部 IdP 的对称结构

`oidc_provider` 表的每一行都描述一个 IdP,**包括 cim 自己**。差别只在
callback 处的一跳:

- **self 行**(`name == "cim"`):`SelfPassword` 在本进程跑密码 grant,
  直接得到 `claim` 并 mint `authcode`。
- **外部行**:POST `/login` 立刻 302 到该行的 `login_callback_uri`,把
  `state` 透传;IdP 完成后用 `code+state` 回到 cim 的 `/token`。`/token`
  端不区分内外——只看 `code_verifier` 能否验回 `authcode.code_challenge`。
  即便外部 IdP 完成了密码/认证,**`claim` 仍要落到 `authcode.claim` 上**,
  这就是原帖所说的"共同逻辑"。

## 六、"共同逻辑"的工程落点

原帖把内/外两条 callback 的"共同逻辑"概括为"验证密码得到 `/token`
接口的输入和 claim 信息"。这个共同逻辑现在抽成了
[`end_user/callback.rs`](../cim-server/src/oidc/end_user/callback.rs)
里的 `Authenticator` trait——文件私有、单方法:

```rust
#[async_trait::async_trait]
trait Authenticator: Send + Sync {
    async fn login_redirect(
        &self,
        app: &AppState,
        jar: &CookieJar,
        form: &LoginForm,
        chosen: &oidc_provider::OidcProvider,
        auth_req: &authrequest::AuthRequest,
        store: &OIDCStoreImpl,
        client_ip: IpAddr,
    ) -> Result<Response>;
}
```

两个 impl 就是两条 callback 路:

- `SelfPassword`(self 行):`password::authenticate`(CIM-006 时序对
  齐)→ audit → `complete_pending_request` 把 `claim` 盖到 `authrequest`
  → `send_code` 落单次 `authcode` → 302 `redirect_uri?code=…&state=…`
- `External`(其他行):把 `state` 拼到该行的 `login_callback_uri` 后
  302 转发,凭据不在本地受理

`login_callback`(POST `/login/callback` 的 handler)只做"CSRF cookie
比对 + 加载 `authrequest` + 解析 provider 行 + 选 authenticator + 统一
清 cookie",把"产生响应"(包括各自失败路径)委托给 trait impl——
`pick_authenticator` 按 `chosen.name == SELF_PROVIDER_NAME` 二选一。

两条路共享的实质契约是三条:

1. **入口都是 `LoginForm` + `AuthRequest`**:`/authorize` 写 `authrequest`
   行,登录页拿到同一行;两支都用 `state` 作为 lookup key。
2. **出口都是 `authcode` 行**:`complete_pending_request` 不在乎调用方是
   cim 还是外部 IdP——只要把 `claim` 盖到 `auth_req.claim` 上,再调
   `send_code`,就有 `authcode` 行落库。外部 IdP 那条路则由 IdP 自己的
   流程把 `code+state` 送回 `/token`,`/token` 端同样按 `authcode.claim`
   装填 Claims。
3. **`claim { sub, opts }` 是最终交付物**:不论是 cim 自己跑
   [`password::authenticate`](../cim-server/src/oidc/end_user/callback.rs)
   拿到 `Claim { sub: user.id, opts: user.claim }`,还是外部 IdP 完成认
   证后由 cim 在 `/token` 端读回,**`claim` 必须落到 `authcode.claim`
   上**,才能在 `CodeGrant::grant` 里被原封塞进 id_token / access_token
   claims。

也就是说,"共同逻辑"既是**事实上的等价**(三条契约),也是**接口上的
统一**(`Authenticator` 单方法 trait);新增第三种登录方式(例如 LDAP
行、WebAuthn 行)时,加一个 impl + 在 `pick_authenticator` 里加一个判
别分支即可,`login_callback` 本体不动。

## 七、改动前的最小阅读路径

1. [`provider/authorize.rs`](../cim-server/src/oidc/provider/authorize.rs)
   —— `/authorize` 的所有硬约束都在这一文件里(PKCE / client_id /
   redirect_uri / scope / response_type / nonce)。
2. [`end_user/callback.rs`](../cim-server/src/oidc/end_user/callback.rs)
   —— login callback 的所有硬约束(CSRF / cookie / 失败时序对齐)。
3. [`token/code.rs`](../cim-server/src/oidc/token/code.rs)
   —— `/token` 颁发三件套的精确顺序(PKCE → at_hash → 单次删除)。
4. [`token/grant.rs`](../cim-server/src/oidc/token/grant.rs)
   —— `GrantRegistry` 是新 grant 的唯一注册点。
5. [`store.rs`](../cim-server/src/oidc/store.rs)
   —— `OIDCStore` 是 OP 与 storage 之间的唯一窄缝。

## 八、多副本高可用 (HA) 姿态

cim-server 是**无状态**的:所有协议状态(auth_request / auth_code /
refresh_token / sts_session / key)都在 MariaDB,副本只持有可重建的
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
2. **后台循环全部幂等**:key rotation(60s 一次读 + 仅到期才写)与
   过期行 GC(`services/cleanup`,每小时)在每个副本都跑,重复执行是
   no-op,不需要选主。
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