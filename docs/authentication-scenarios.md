# cim 认证体系集成指南 —— 三大场景的使用与样例代码

本文档回答三个问题:**三大认证场景在 cim 上怎么用、客户端代码怎么写、后续如何集成**。
所有端点、请求字段、TTL 均直接锚定 `crates/cim-server/src/oidc/` 源码(2026-08-30 对齐
RFC 6749 / OIDC Core / RFC 7636 / RFC 7523 / RFC 8693 / RFC 7009 / RFC 9068)。

## 0. 总览:统一 STS,一个 `/token`

cim 即 STS(安全令牌服务)。**所有场景都走同一套端点,没有 `/v1/internal/token` 之类旁路**:

| 场景 | 凭证形态 | Grant | 产物 |
|---|---|---|---|
| 人类用户(Web 控制台 / App / SPA) | 浏览器 + 账号密码 | `authorization_code` + PKCE + `refresh_token` | access + id + refresh 三件套 |
| 外部工作负载(CI/CD、跨云联邦) | 外部 IdP 签发的短时 JWT | `urn:ietf:params:oauth:grant-type:jwt-bearer` (RFC 7523) | 受限 session JWT(映射到内部角色) |
| 内部微服务互调 | Service Account ID + Secret | `client_credentials` | 短效服务主体 JWT |
| (延伸)跨账号 AssumeRole | 现有 cim access token | `urn:ietf:params:oauth:grant-type:token-exchange` (RFC 8693) | 目标角色受限 JWT |

- 令牌端点:`POST {issuer}/token`(form-encoded)。
- 发现文档:`GET {issuer}/.well-known/openid-configuration` —— 一次拉取即可拿到全部端点与
  支持能力(`grant_types_supported` 列出的正是上表 6 个 grant;`code_challenge_methods_supported`
  仅 `S256`;`token_endpoint_auth_methods_supported` 为 `client_secret_post` / `client_secret_basic` / `none`)。
- **aud 契约(RFC 9068 §2)**:所有 mint 路径(用户 grant / client_credentials / 联邦 session)都盖章
  同一个 `aud` —— self provider 行 id(资源服务器自身标识)。API 网关与 `/userinfo` 验签时强制绑定该 aud。
  客户端无需关心 aud 值,但要知道:token 只对 cim 自己的 API 有效。
- **唯一 relying party**:`/authorize` 只接受 `client_id = "cim"`(self provider 行 id 或 name)。
- 常见 TTL(全部可配,见 `config.rs`):

| 凭据 | 默认 TTL | 配置项 |
|---|---|---|
| 用户 access_token(code/password/refresh) | 3600s(1h) | `expiration` |
| client_credentials token | 1800s(30min) | `machine_token_ttl` |
| 联邦 / 交换 session token | 3600s(1h,基线 1–12h) | `sts_ttl`(交换另受 subject 剩余寿命封顶) |
| authorization code | 300s(5min) | `auth_code_ttl` |
| refresh token | 绝对 7d(0 可关),未使用 60d | `absolute_lifetime` / `valid_if_not_used_for` |

---

## 1. 通用前置

### 1.1 服务器与身份

- 本地开发栈:`scripts/dev.sh` 一键起 MariaDB + 后端 `http://127.0.0.1:30050` + Vite `:3000`,
  bootstrap 管理员凭据记录在 `.dev/admin.txt`。
- 生产:配置 `--issuer <域名>`(默认 `0.0.0.0`)与 `--port`;控制台与 OP 同源部署。
- 管理 API:`/apis/v1/...`(账号/用户/角色/策略/绑定/服务账号/oidc-providers),全部要求
  `Authorization: Bearer <access_token>`。

### 1.2 redirect_uri 规则(场景一必需)

`/authorize` 的 `redirect_uri` 必须与 OP issuer **同源**(白名单即同源校验,无开放重定向);
仅当服务器以 `ALLOW_LOCALHOST_REDIRECT=true` 启动时,额外放行 `http://localhost*`
(dev 脚本默认开启)。

### 1.3 scope 词汇表

`openid` 必填,其余为 `profile` / `email` / `groups` / `offline_access`(refresh token 触发条件)/ `federated:id`。
未知 scope 直接 400。

### 1.4 错误响应

所有端点错误为**扁平 JSON envelope**,HTTP 状态即语义(代码见 `error.rs::AppCode`):

```json
{ "code": "1010006", "message": "client_id does not match the code's relying party" }
```

| HTTP | code | 含义 |
|---|---|---|
| 400 | `1010006` | 请求畸形 / 凭据失败:无效 code、verifier 不匹配、断言验签失败、SA 凭据错 —— 重试无意义,重新认证 |
| 401 | `1010003` | 未认证 / access token 失效(可尝试 refresh 后重试一次) |
| 403 | `1010005` | 已认证但无权(含 SA 被禁用、信任策略拒绝) |
| 404 | `1010002` | 资源不存在 |
| 422 | `1010004` | 入参校验失败 |
| 500 | `1010001` | 服务器故障 |

---

## 2. 场景一:人类用户 —— 授权码 + PKCE + Refresh Token

适用:Web 控制台、移动 App、SPA。浏览器重定向 + 服务器托管登录页,OP 不接触客户端密钥。

### 2.1 流程与端点

```
SPA                                        cim OP
 │ ① 生成 verifier/challenge(S256)、state、nonce
 │ ② GET /authorize?response_type=code&client_id=cim
 │      &scope=openid profile email offline_access
 │      &redirect_uri=<同源回调>&state=<uuid>&nonce=<uuid>
 │      &code_challenge=<S256>&code_challenge_method=S256
 │ ───────────────────────────────────────────────▶
 │   校验:response_type=code、client_id=cim、scope、nonce、
 │   state、redirect_uri 同源、PKCE S256(plain 拒绝)
 │   落 auth_request 行 → 302 /login?…&state=…
 │ ◀───────────────────────────────────────────────
 │ ③ GET /login —— 写 HttpOnly+Secure+SameSite=Lax 的
 │    cim_oidc_state cookie,渲染登录页
 │ ④ POST /login/callback  (username/password/state)
 │    CSRF:form.state == cookie;本地 argon2 验密(CIM-006
 │    时序对齐)+ 登录限流;mint 单次 auth code
 │    → 302 <redirect_uri>?code=…&state=…
 │ ◀───────────────────────────────────────────────
 │ ⑤ POST /token
 │    grant_type=authorization_code
 │    client_id=cim   code=<单次>   redirect_uri=<原样>
 │    code_verifier=<① 的 verifier>
 │    — client_id 绑定 code 的 RP;S256(verifier)==stored
 │      挑战;redirect_uri 一致;原子单次消费(先删后铸)
 │    — mint:access → at_hash → id_token → 含
 │      offline_access 才铸 refresh(轮换制)
 │ ◀── 200 { access_token, id_token, refresh_token?, … }
 │
 │ 后续:⑥ 用 access_token 调业务 API
 │ ⑦ refresh:POST /token grant_type=refresh_token
 │      refresh_token=<不透明串> → 新三件套(旧值轮换)
 │ ⑧ 撤销:POST /revoke token=<refresh_token>
 │      (或管理员 DELETE /apis/v1/refresh_tokens/{id})
```

`/token` 响应(RFC 6749 §5.1,响应强制 `Cache-Control: no-store`):

```json
{
  "access_token": "<jwt>",
  "token_type": "bearer",
  "expires_in": 3600,
  "refresh_token": "<不透明 json 串,原样回传>",
  "id_token": "<jwt,含 sub/iss/aud/nonce/at_hash>",
  "scopes": ["openid", "profile", "email", "offline_access"]
}
```

### 2.2 样例代码

#### curl(浏览器腿手动,Token 腿脚本化)

```bash
BASE=http://127.0.0.1:30050
# ① 浏览器完成 /authorize → /login → /login/callback 后,从回调 URL 取 code 与 state
# ② 换 token(PKCE verifier 必须在第一步保存)
curl -sS "$BASE/token" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=authorization_code' \
  --data-urlencode 'client_id=cim' \
  --data-urlencode "code=$CODE" \
  --data-urlencode "redirect_uri=$REDIRECT_URI" \
  --data-urlencode "code_verifier=$VERIFIER"
# → 保存 access_token / refresh_token

# ③ 刷新(轮换:每次返回新 refresh_token,旧值仅在复用窗口内容忍,窗口外触发整族吊销)
curl -sS "$BASE/token" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=refresh_token' \
  --data-urlencode "refresh_token=$REFRESH"

# ④ 撤销(仅 refresh token;未知/已撤销也返回 200)
curl -sS "$BASE/revoke" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode "token=$REFRESH" \
  --data-urlencode 'token_type_hint=refresh_token'

# ⑤ 携带 token 调业务 API
curl -sS "$BASE/userinfo" -H "Authorization: Bearer $ACCESS_TOKEN"
```

#### TypeScript(SPA,与 `frontend/cim-web/src/auth/oidc.ts` 同构)

```ts
import { client, session } from '@cim/sdk';

const CLIENT_ID = 'cim';
const SCOPE = 'openid profile email offline_access';
const REDIRECT = `${window.location.origin}/console/callback`;

// —— 登录:PKCE 生成 + 跳转 OP ——
function base64Url(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
const verifier = base64Url(crypto.getRandomValues(new Uint8Array(64))); // RFC 7636: 43–128 字符
const challenge = base64Url(
  new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))),
);
const state = crypto.randomUUID();
const nonce = crypto.randomUUID();
// verifier 以 state 为键暂存(sessionStorage),供回调页兑换
sessionStorage.setItem('cim.oauth', JSON.stringify({ state, verifier, redirectUri: REDIRECT }));

const params = new URLSearchParams({
  response_type: 'code',
  client_id: CLIENT_ID,
  redirect_uri: REDIRECT,
  scope: SCOPE,
  state,
  nonce,
  code_challenge: challenge,
  code_challenge_method: 'S256',
});
window.location.assign(`/authorize?${params.toString()}`);

// —— 回调页:校验 state → 兑换 code → 采用会话 ——
const pending = JSON.parse(sessionStorage.getItem('cim.oauth')!);
sessionStorage.removeItem('cim.oauth');
if (pending?.state !== stateFromUrl) return; // 防 CSRF:state 不符即丢弃

function subjectFromIdToken(idToken?: string): string | undefined {
  // 解码 id_token payload,取 preferred_username/name/email 作为显示名
  try {
    const payload = JSON.parse(atob(idToken!.split('.')[1]));
    return payload.preferred_username ?? payload.name ?? payload.email ?? payload.sub;
  } catch { return undefined; }
}

const tokens = await client.tokens.authorizationCode({
  client_id: CLIENT_ID,
  code: codeFromUrl,
  redirect_uri: pending.redirectUri,
  code_verifier: pending.verifier,
});
await session.adopt(tokens, subjectFromIdToken(tokens.id_token)); // 之后 SDK 自动附加 Bearer

// —— 后续:SDK 会话层自动在过期前 30s 用 refresh_token 静默续期(轮换)——
await client.users.list({}); // 无需手动处理 token

// —— 登出:撤销 refresh token 并清本地会话 ——
await client.tokens.revoke(refreshToken);
session.logout();
```

#### Rust(cim-client SDK)

```rust
use cim_client::CimClient;
use std::sync::Arc;

// 浏览器腿之后:兑换 code 并采用会话
let sdk = CimClient::new("http://127.0.0.1:30050")?;
let tokens = sdk
    .tokens()
    .authorization_code("cim", code, "http://localhost:3000/console/callback", verifier)
    .await?;
let session = Arc::new(cim_client::SessionManager::new("http://127.0.0.1:30050")?);
session.adopt(tokens, Some(subject)).await; // subject: &str(登录用户标识)
let client = sdk.with_session(session.clone());

// 透明续期:SessionManager 在过期前 30s 自动 refresh(单飞、轮换)
let claims = client.userinfo().await?;

// 主动刷新 / 撤销
session.force_refresh().await?;
client.tokens().revoke(&refresh_token).await?;
```

完整浏览器端到端参考:`crates/cim-client/examples/oidc_provider_e2e.rs`
(discovery → authorize → login cookie → callback → code 兑换 → id_token JWKS 验签 →
userinfo → refresh 轮换 → RFC 7009 撤销,全部断言)。

### 2.3 安全强化对照(需求 → 实现)

| 需求 | cim 实现 |
|---|---|
| redirect_uri 白名单,防开放重定向 | `/authorize` 强制 redirect_uri 与 OP issuer 同源;dev 才开 `ALLOW_LOCALHOST_REDIRECT` |
| state 必填,防 CSRF | `state` 双闸:`cim_oidc_state` cookie(HttpOnly+Secure+SameSite=Lax)+ 表单/回调回显一致 |
| PKCE | `/authorize` 拒绝空 challenge 与 `plain`,仅 `S256`;`/token` 用 verifier 复算比对 |
| MFA | **当前 OP 未内置 TOTP/WebAuthn 门**(本地用户为 argon2 密码 + 登录限流)。PC 端强制 MFA 的落法:置于支持 MFA 的外部 IdP 之后,经场景二 jwt-bearer 联邦接入;或在 `login_self_password` 旁扩展二次认证 |
| 无感续期 | refresh token 轮换 + CAS(`UPDATE … WHERE token=旧值`),并发刷新只有一个新值落盘,输家触发整族吊销(OAuth 2.1 BCP §4.14) |

### 2.4 客户端集成要点

- **refresh token 是不透明串,原样保存、原样回传**;每次刷新会轮换,客户端必须落盘新值,
  否则下次刷新触发复用检测(窗口外整族吊销)。
- access token 无撤销开关,靠短 TTL 自灭;会话终止 = 撤销 refresh token。
- 多副本 HA 下协议状态全在 MariaDB,客户端无状态亲和要求。

---

## 3. 场景二:外部第三方工作负载 —— RFC 7523 JWT Bearer(AssumeRoleWithOIDC)

适用:GitHub Actions、GitLab CI、Jenkins、其他云平台。仓库与流水线**零长期密钥**。

### 3.1 使用说明

外部平台用自己的私钥签发短时 JWT(5–10min),cim 校验签名后按**信任策略**把外部属性
映射为内部角色,下发受限 session JWT。完整流程在 `oidc/authorize/jwt_bearer.rs`。

**一次性管理配置(管理员做,与工作负载无关):**

1. 建**角色**(`POST /apis/v1/roles`)—— 联邦产物要映射到的内部角色。
2. 建**信任策略**(`POST /apis/v1/oidc_providers`,body 内嵌 `statement`)——
   `name` + 外部 `issuer` + 期望 `audience` + `role_id` + 策略语句。
   - 断言验证:`RS256`、`iss` 钉死为 provider.issuer、`aud` 必须等于 provider.audience
     (服务器 `REQUIRE_AUD=true` 默认开启,无 audience 的 provider 直接拒绝)、`exp`、`nbf` 全查。
   - 信任策略 = 该 role 上的策略语句(PDP 求值):
     `resource=oidc-provider:{name}`、`action=assume`、`subject=断言 sub`、
     **context = 断言全部 claims**(`repo`、`ref`、`actor` 等直接作为条件键)。
   - 语句条件键缺失 → 条件失败(闭环,不能靠省略字段绕过)。

**断言要求(外部 IdP 签发):**

```json
{ "iss": "<provider.issuer 必须一致>", "aud": "<provider.audience 必须一致>",
  "sub": "<外部主体>", "iat": 1725000000, "nbf": 1725000000, "exp": 1725000600,
  "repo": "my-org/production", "ref": "refs/heads/main", "actor": "octocat" }
```

**产物**:与所有 `/token` 响应同构,无存储、短 TTL(`sts_ttl` 默认 3600s):
`sub = oidc:{provider_id}:{断言sub}`、`roles=[映射角色]`、`act=<断言sub>`、
`restriction.accounts=[provider 归属 account]` —— 下游授权全部复用现有 enforcement。

### 3.2 样例代码

#### 3.2.1 管理员配置(curl,一次)

```bash
BASE=http://127.0.0.1:30050
ADMIN_TOKEN=<bootstrap/管理员 access_token>

# ① 角色(GitHub 流水线要落到的内部角色)
curl -sS "$BASE/apis/v1/roles" -X POST \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"ci-deployer","desc":"CI/CD deploy role","account_id":null}'
# → {"id":"<role_id>"}

# ② 注册外部 IdP + 信任策略
#    信任规则:repo == my-org/production 且 ref 匹配 main / release/*
#    才允许 assume;subjects 用模板限定断言主体
#    (subjects/resources 模板语义:<...> 内为正则,锚定整串;
#    不含 <...> 的字面量 = 精确匹配)
curl -sS "$BASE/apis/v1/oidc_providers" -X POST \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "name": "github",
    "issuer": "https://token.actions.githubusercontent.com",
    "audience": "cim-production",
    "role_id": "<role_id>",
    "account_id": null,
    "statement": [{
      "effect": "Allow",
      "subjects": ["repo:my-org/production:<.+>"],
      "actions": ["assume"],
      "resources": ["oidc-provider:github"],
      "conditions": {
        "repo": { "type": "StringCmp",
                  "options": { "values": [{ "equal": true, "ignore_case": false, "value": "my-org/production" }] } },
        "ref":  { "type": "StringMatch",
                  "options": { "matches": "^refs/heads/(main|release/.*)$" } }
      }
    }]
  }'
# → {"id":"<provider_id>"}   (provider↔role 经 role_assignment 自动挂接)
```

可用条件类型:`StringCmp`(equal/ignore_case)、`StringMatch`(正则)、`CIDR`、`Boolean`、
`NumericCmp`、`TimeCmp`、`ResourceContains`(见 `cim-pim/src/condition/`)。

#### 3.2.2 GitHub Actions workflow(外部侧,零密钥)

```yaml
# .github/workflows/deploy.yml
permissions:
  id-token: write          # 让 GitHub 签发 OIDC JWT
  contents: read

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - name: Assume role (RFC 7523)
        id: assume
        env:
          CIM_TOKEN_ENDPOINT: https://iam.example.com/token
          CIM_AUDIENCE: cim-production   # 必须等于 provider.audience
        run: |
          # GitHub 自动注入 $ACTIONS_ID_TOKEN_REQUEST_URL / $ACTIONS_ID_TOKEN_REQUEST_TOKEN
          # ① 取断言(aud 由 GitHub 按配置写入)
          JWT=$(curl -sS -H "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
                "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=$CIM_AUDIENCE")
          # ② 换 cim 会话 token
          TOKENS=$(curl -sS "$CIM_TOKEN_ENDPOINT" \
                -H 'Content-Type: application/x-www-form-urlencoded' \
                --data-urlencode 'grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer' \
                --data-urlencode "assertion=$JWT")
          echo "CIM_TOKEN=$(echo "$TOKENS" | jq -r .access_token)" >> "$GITHUB_OUTPUT"

      - name: Deploy via cim API
        run: |
          curl -sS https://iam.example.com/apis/v1/... \
            -H "Authorization: Bearer ${{ steps.assume.outputs.CIM_TOKEN }}"
```

#### 3.2.3 通用外部 IdP(自建签名示例,Node)

```ts
import jwt from 'jsonwebtoken';

// 外部 IdP 侧:用 IdP 私钥签发 5–10min 断言(RS256;cim 从
// {issuer}/.well-known/openid-configuration → jwks_uri 拉公钥验签)
const now = Math.floor(Date.now() / 1000);
const assertion = jwt.sign(
  {
    iss: 'https://idp.example.com',      // 必须 == provider.issuer
    aud: 'cim-production',               // 必须 == provider.audience
    sub: 'gitlab-runner',
    iat: now,
    nbf: now,
    exp: now + 300,                      // 5 分钟
    repo: 'my-org/production',           // 自定义 claims → 信任策略 context
    ref: 'refs/heads/main',
    actor: 'cicd-bot',
  },
  idpPrivateKey,
  { algorithm: 'RS256', keyid: 'idp-key-1' },
);

// 工作负载侧:POST /token
const form = new URLSearchParams({
  grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
  assertion,
});
const resp = await fetch('https://iam.example.com/token', {
  method: 'POST',
  headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  body: form,
});
const { access_token, expires_in } = await resp.json(); // 之后作为 Bearer 使用
```

#### 3.2.4 curl / CLI

```bash
# curl:直接把外部 IdP 的 JWT 作为 assertion 提交
curl -sS "$BASE/token" -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer' \
  --data-urlencode "assertion=$EXTERNAL_JWT"

# CLI(读 stdin 或 --assertion)
cim token federate --assertion "$EXTERNAL_JWT"

# Rust SDK
let tokens = sdk.tokens().jwt_bearer(&assertion).await?;
```

### 3.3 集成要点

- **issuer 必须公网可达**:cim 每次联邦请求都实时拉 `{issuer}/.well-known/openid-configuration`
  与 `jwks_uri`(5min TTL 缓存),IdP 必须能回应发现文档 + JWKS。
- 断言失败统一 `400`(`1010006`):凭据错误,不是服务器故障;重试无意义,需修正断言或信任策略。
- provider 归属:account 建的 provider 只服务该 account;平台级 `account_id=null` 全局可见。
- self `cim` 行永不接受为断言(自证不可为凭)。

---

## 4. 场景三:内部微服务 —— Client Credentials Grant

适用:微服务互调、定时任务、数据管道。**Service Account(ID + Secret)即机器主体**,
client_id/client_secret 认证的是 `service_account` 行,不再有独立的 client 注册表。

### 4.1 使用说明

1. **创建服务账号**(管理员):`POST /apis/v1/service_accounts {name, desc, account_id}`
   → 返回 `id`(= `client_id`)+ **仅此一次可见的 `client_secret`**(32 位随机,
   argon2 封存,服务端不保存明文)。
2. **取 token**:`POST /token` `grant_type=client_credentials`,凭据**只走一种方式**:
   - form:`client_id` + `client_secret`(`client_secret_post`),或
   - Basic 头:`Authorization: Basic base64(client_id:client_secret)`(两半都在头里)
   - 混搭(form id + Basic secret)被拒绝。
3. **产物**:`sub = 服务账号 id`、`client_id` claim = 同一 id(ABAC 可直接按 SA 绑策略)、
   无 id_token / refresh,TTL = `machine_token_ttl`(默认 1800s)。
4. **轮换**:`PUT /apis/v1/service_accounts/{id}`(或 CLI `cim rotate`)→ 新 secret 只返回一次,
   旧值立即失效。禁用:SA `status=0` 时 grant 直接 403。

### 4.2 样例代码

```bash
BASE=http://127.0.0.1:30050

# ① 创建服务账号(client_secret 仅此一次!)
curl -sS "$BASE/apis/v1/service_accounts" -X POST \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"order-service","desc":"order → inventory","account_id":"<account_id>"}'
# → {"id":"sa_xxxx","client_id":"sa_xxxx","client_secret":"<仅此一次>"}
#    —— 立即放入部署机密,勿再查询;client_id == id

# ② 取 token:client_secret_post
curl -sS "$BASE/token" -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=client_credentials' \
  --data-urlencode "client_id=$SA_ID" \
  --data-urlencode "client_secret=$SA_SECRET"
# → { "access_token":"<jwt>", "token_type":"bearer", "expires_in":1800 }

#    等价 Basic 形式(二选一,禁混用)
curl -sS "$BASE/token" -u "$SA_ID:$SA_SECRET" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=client_credentials'

# ③ 轮换(旧 secret 立即失效,新值仅此一次)
curl -sS "$BASE/apis/v1/service_accounts/$SA_ID" -X PUT \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"order-service","desc":"order → inventory","account_id":"<account_id>"}'
```

```ts
// Node 服务侧
const { access_token, expires_in } = await client.tokens.clientCredentials({
  client_id: process.env.CIM_SA_ID!,
  client_secret: process.env.CIM_SA_SECRET!,   // 来自部署机密 / K8s Secret
});
// 之后:Authorization: Bearer <access_token>,过期前重新取
```

```rust
// Rust 服务侧
let tokens = sdk.tokens().client_credentials(&sa_id, &sa_secret).await?;
let session = Arc::new(cim_client::SessionManager::new(base)?);
session.adopt(tokens, Some(&sa_id)).await;
let client = sdk.with_session(session.clone());
```

```bash
# CLI
cim token client-credentials --client-id "$CIM_SA_ID" --client-secret "$CIM_SA_SECRET"
# 也支持 CIM_SA_ID / CIM_SA_SECRET 环境变量,便于 CI 注入
```

### 4.3 集成要点与 mTLS 替代

- secret 只出现两次:创建/轮换响应。落盘走 K8s Secret / KMS,勿进代码仓库与 CI 明文变量。
- 更安全的替代(基础设施层):Istio/Consul mTLS 承担服务间互信,STS 仅做首次身份注册 ——
  该层不在本仓范围,`client_credentials` 是应用层的等价物。

---

## 5. 延伸:跨账号 AssumeRole(RFC 8693 token-exchange)

用现有 access token 换**另一个账号角色**的受限 token(需求「角色扮演」的云内等价物):

```bash
curl -sS "$BASE/token" -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=urn:ietf:params:oauth:grant-type:token-exchange' \
  --data-urlencode "subject_token=$ACCESS_TOKEN" \
  --data-urlencode 'subject_token_type=urn:ietf:params:oauth:token-type:access_token' \
  --data-urlencode "audience=$TARGET_ROLE_ID" \
  --data-urlencode 'requested_token_type=urn:ietf:params:oauth:token-type:access_token'
```

- 信任声明写在**目标角色**的策略上:`action=sts:AssumeRole`、`resources` 匹配
  `crn:iam:role:{id}`、`subjects` 正则限定谁能假设。
- 产物:`sub` 不变、`roles=[目标角色]`、`restriction.accounts=[目标角色账号]`,
  TTL = min(`sts_ttl`, subject 剩余寿命);带 restriction 的受限 token 拒绝再交换。
- CLI:`cim token assume-role --role <role_id>`;Rust:`tokens().token_exchange(at, role)`。

---

## 6. 客户端集成总表

### 6.1 场景 × 语言 × 方法

| 操作 | Rust SDK (`cim-client`) | TS SDK (`@cim/sdk`) | CLI | 裸 HTTP |
|---|---|---|---|---|
| 场景一:兑换 code | `tokens().authorization_code("cim", code, redirect_uri, verifier)` | `tokens.authorizationCode({client_id:'cim', code, redirect_uri, code_verifier})` | (控制台登录) | `POST /token` |
| 场景一:刷新 | `tokens().refresh(rt)` / 会话层自动 | `tokens.refresh({refresh_token})` / 会话层自动 | — | `POST /token` |
| 场景一:撤销 | `tokens().revoke(rt)` | `tokens.revoke(rt)` | 会话 `logout` | `POST /revoke` |
| 场景二:联邦 | `tokens().jwt_bearer(assertion)` | `tokens.jwtBearer(assertion)` | `cim token federate` | `POST /token` |
| 场景三:机器 token | `tokens().client_credentials(id, secret)` | `tokens.clientCredentials({client_id, client_secret})` | `cim token client-credentials` | `POST /token` |
| 延伸:AssumeRole | `tokens().token_exchange(at, role)` | `tokens.tokenExchange({subject_token, audience})` | `cim token assume-role` | `POST /token` |
| 会话采用 | `SessionManager::adopt(TokenResponse, subject)` | `session.adopt(TokenResponse, subject)` | 存 `~/.cim/config.toml` | — |

管理面(`/apis/v1`):账号/用户/组/SA/角色/策略/绑定/oidc-providers 的增删改查,
Rust `client.users().create(..)` 等、TS `client.roles.list(..)` 等、CLI
`cim service-accounts create --data '{...}'` / `cim roles create` / `cim policies create` /
`cim bind <role> <policy>` / `cim assign <role> <principal> --type ServiceAccount`。

### 6.2 通用调用规约

- 所有业务/管理 API 用 `Authorization: Bearer <access_token>`;网关按
  `aud`(= self provider id)+ 签名验票(RFC 9068),再按 `sub`/`roles`/`restriction` + PDP 授权。
- 权限检查:`POST /apis/v1/authz {resource, action, account_id?, context?}` → 204 允许 / 403 拒绝。
- 身份信息:`GET /userinfo` → `sub`/`name`/`email`/`preferred_username`/`groups` 等
  (SA 与联邦 token 只回 `sub` —— aud 统一的副作用,非安全问题)。
- 错误处理:401(`1010003`)→ 尝试 `force_refresh()`(服务端吊销可恢复);仍失败则重新登录;
  400(`1010006`)= 凭据/code/断言失败,重试无意义,直接重新认证。
- 安全清单:
  - verifier/refresh_token 永不出浏览器安全存储;refresh_token 每次轮换后落盘新值。
  - 外部断言 TTL 5–10min,iss/aud/exp/nbf 由 cim 强制校验,客户端无需自建校验。
  - SA secret 只存部署机密;`REQUIRE_AUD=true` 保持开启,provider 必须配置 audience。

### 6.3 验证路径(已有可运行样例)

- 场景一全链路:`cargo run -p cim-client --example oidc_provider_e2e -- [base] [user] [pass]`
  (服务器需 `ALLOW_LOCALHOST_REDIRECT=true`,dev 脚本默认开)。
- 场景二/三/延伸(6 个 grant 全覆盖):`crates/cim-client/examples/openid_connect_sdk_e2e.rs`
  —— 内置 mock 外部 IdP(discovery+JWKS)、注册 provider/角色/策略、签发 RS256 断言联邦、
  SA client_credentials、RFC 8693 交换,断言会话 JWT 的 roles/restriction/sub。
