# cim

overview [[./docs/overview.png]]
audit [[./docs/audit.jpg]]

Cloud identity & access management in one Rust binary: **tenant/user
management**, **OIDC authentication**, **role + ABAC authorization**, and a
**token service** covering human users, external federated workloads
and service accounts. No permanent keys anywhere: every caller finally
presents a short-lived cim-issued credential.

The design follows the IAM baseline: flat tenant accounts with
tenant-scoped and platform-global policies, "RBAC as the skeleton,
ABAC as the soul", OAuth 2.0 / OIDC (RFC 6749, RFC 7523, RFC 7662,
RFC 8693, OIDC Core) and default-deny everywhere.

## Code layout

```
crates/cim-server/src/
├── routes.rs         # router assembly, tracing/metrics middleware
├── auth.rs           # request identity extractors (Info/Auth)
├── api/              # HTTP controllers, grouped by domain
│   ├── identity/     #   accounts, users, groups, service_accounts,
│   │                 #   session admin, trusted OIDC providers
│   └── authz/        #   policies, roles, role assignments, check, audit
├── oidc/             # the OIDC provider: flows, grants, keys
│   ├── provider/     #   discovery/authorize/token/userinfo/revoke/jwks
│   ├── end_user/     #   self login pages (/login, /login/callback)
│   └── authorize/    #   the five grants + token minting (tokenx)
├── services/         # domain logic (no HTTP)
│   ├── bootstrap.rs  #   platform bootstrap + self-provider registration
│   ├── identity.rs   #   tenant provisioning
│   ├── authorization.rs # the PDP: ABAC + token restrictions
│   ├── federation.rs #   RFC 7523 AssumeRoleWithOIDC
│   └── audit.rs      #   audit emission
├── app.rs            # AppState + store wiring
└── config.rs         # AppConfig
crates/cim-storage/   # entities + MariaDB implementations + migrations
crates/cim-pim/       # the ABAC engine (statements, conditions, matcher)
crates/cim-client/    # Rust client SDK: typed resources, token grants,
                      #   session with single-flight refresh
crates/cim-cli/       # the `cim` CLI on top of cim-client (clap)
crates/cim-mcp/       # the `cim-mcp` MCP server (rmcp) for AI agents:
                      #   tools/resources/prompts, stdio + Streamable HTTP
frontend/sdk/         # @cim/sdk — TypeScript client SDK (fetch, zero deps)
frontend/cim-web/     # management console (Vite + React 19 + TS), uses @cim/sdk
```

## Identity model

| Entity | Purpose |
| :--- | :--- |
| **Account** | Tenant container; flat (no parent tree), billing/isolation boundary. |
| **User** | Human; `status` (enable/disable), argon2 password, `attrs` (ABAC subject attributes). |
| **Group** | Batch role assignment for users. |
| **ServiceAccount** | Machine identity; argon2-hashed secret with `credential_version`, rotated via PUT. |

**Role discipline**: permissions attach to policies, policies attach to
**roles** (`role_policy_binding`), roles are assigned to principals
(`role_assignment`: User / Group / ServiceAccount / OidcProvider, with
optional attribute `condition`). There is deliberately no API to bind a
policy directly to a person — personnel changes never touch permission
definitions.

## Authorization (PDP)

`services::authorization::check` is the single decision point used by
every API call and by `POST /authz`:

1. **STS token restrictions** (only narrow),
2. **policy statements** resolved through the subject's roles — accounts
   are flat, so a policy attached to account A applies to A only;
   platform-global policies (`account_id` NULL) apply to every
   account,
3. **role-assignment and role-policy-binding conditions** ANDed into
   each statement,

evaluated with the full request context: `client_ip`, `host`,
`user.<attr>` (subject attributes like `department`), plus any
caller-supplied values. Default deny; explicit `Deny` overrides.

## Authentication scenarios

1. **Humans** — OIDC authorization code + PKCE (mandatory), refresh
   token with rotation, or the password grant (served on `/token` and
   used by the in-process `/login` page). The OAuth client registry is
   retired: human grants authenticate the user alone. The password
   surface is gated by the replica-shared login brute-force limiter.
2. **External workloads** (CI/CD, cross-cloud) — RFC 7523 JWT bearer:
   `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=<jwt>`
   cim discovers the provider's JWKS (5-minute cache), verifies
   `iss`/`aud`/`exp`/signature, evaluates the provider's **trust
   policy** (statements over the assertion claims) and returns a
   short-lived session JWT bound to the mapped role — the same
   `/token` envelope as every other grant, nothing stored.
   Pipelines keep zero long-lived secrets.
3. **Service accounts** — `POST /token` with
   `grant_type=client_credentials`: service accounts exchange id +
   secret for a 15-30-minute JWT whose subject resolves through role
   assignments like any principal.

## Token lifecycle

| Credential | Lifetime (default) | Notes |
| :--- | :-- | :--- |
| Access token (JWT) | `expiration` 1h | carries `jti`, `iss`, `aud`, subject, optional restrictions/roles |
| Refresh token | 7-30d (rotation knobs) | offline sessions, revocable |
| Federation session JWT | `sts_ttl` 1h (1-12h) | jwt-bearer grant; nothing stored |
| Machine token | `machine_token_ttl` 30min | client_credentials grant |

All refresh tokens carry a `revoked_at` column; revocation lives on
the refresh-token row itself — `DELETE /apis/v1/refresh_tokens/{id}`
(session admin) or RFC 7009 `POST /revoke` stamp it, and the refresh
grant rejects revoked rows. Access tokens are short-lived JWTs with no
server-side kill switch and die at their own expiry. The OAuth client
registry is retired: human grants (password / refresh / authorization
code) authenticate the user alone, machine credentials authenticate a
`service_account` (the client_credentials grant), and the console/CLI
log in with the bootstrap user id + password.

## Audit

Append-only `audit_event` store (no update/delete path): authentication
events (`authn.*`), token issuance (`token.*`) and every authorization
denial (`authz.deny`) with subject, ip and structured detail. Query via
`GET /apis/v1/audit_events`.

## Quick start

```sh
docker run -d --name cim-mariadb -e MARIADB_ROOT_PASSWORD=root123 \
  -e MARIADB_DATABASE=cim -p 3306:3306 mariadb:11
cargo run -p cim-server -- -c server.example.toml   # edit database_url

# bootstrap the platform. The response is the ONLY chance to capture
# the platform admin's user id (`USER_ID`); save it — the console/CLI
# log in with that id + password.
curl -X POST :30050/apis/v1/users -d '{"desc":"admin","password":"AdminPassword12345"}'
#   { "id": "<USER_ID>" }

# tenant + admin in one call
curl -X POST :30050/apis/v1/accounts -H "Authorization: Bearer $T" \
  -d '{"name":"acme","desc":"Acme","admin":{"desc":"admin","password":"AcmeAdminPass12345"}}'
# grant a developer a read-only role
curl -X POST :30050/apis/v1/roles        -H "Authorization: Bearer $T" -d '{"name":"reader","desc":"ro"}'
curl -X POST :30050/apis/v1/policies     -H "Authorization: Bearer $T" -d '{"desc":"read","statement":[{"effect":"Allow","subjects":["<.+>"],"actions":["get","list"],"resources":["<crn:iam:user.*>"]}]}'
curl -X POST :30050/apis/v1/role_policy_bindings -H "Authorization: Bearer $T" -d '{"policy_id":P,"role_id":R}'
curl -X POST :30050/apis/v1/role_assignments -H "Authorization: Bearer $T" -d '{"role_id":R,"principal_type":"User","principal_id":U}'
# service-to-service credential (client_credentials grant on /token)
curl -X POST :30050/token -u $SA_ID:$SA_SECRET -d grant_type=client_credentials
# federate a CI pipeline
curl -X POST :30050/token -d 'grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=<external-jwt>'
```

## Clients: SDKs and CLI

**`frontend/sdk/` — `@cim/sdk` (TypeScript)** powers the console and any TS/JS
service: typed entities for every resource, the token-grant set
(refresh, client-credentials, RFC 7523 jwt-bearer, authorization
code), and a `SessionManager` with single-flight refresh and a
401 → refresh → replay transport hook. Sessions come from the browser
login (authorization_code, PKCE) or a service-account credential.

```ts
import { CimClient, SessionManager } from '@cim/sdk';

const session = new SessionManager({ baseUrl: '' });
const client = new CimClient({ baseUrl: '', session });
// Establish a session via the browser login (authorization_code) or
// client_credentials, then call the API.
const users = await client.users.list({ limit: 100 });
```

**`crates/cim-client` — Rust SDK** is the same surface for Rust
consumers: `CimClient::new(base)?.with_session(session)`,
`client.users().list(params)`, `client.tokens().client_credentials(...)`.

**`crates/cim-cli` — the `cim` CLI** drives the Rust SDK from the
terminal. Sessions persist in `~/.cim/config.toml` (0600); env vars
`CIM_SERVER`, `CIM_CLIENT_ID`, `CIM_CLIENT_SECRET` override.

```sh
cim token client-credentials --client-id ID --client-secret SECRET  # machine session
cim accounts create --data '{"name":"acme","desc":"Acme","admin":{...}}'
cim users ls --filter account_id=42        # tables, or --json
cim bind <role-id> <policy-id>             # role → policy
cim assign <role-id> <principal-id> --type User
cim rotate <sa-id> --data @sa.json         # new secret printed once
cim authz check crn:iam:user:42 get
```

**`crates/cim-mcp` — the `cim-mcp` MCP server** exposes the whole
IAM surface to AI agents over the [Model Context
Protocol](https://modelcontextprotocol.io) (official Rust SDK
`rmcp`, spec `2026-07-28`): one tool per management resource
(accounts / users / groups / service accounts / roles / policies /
role-policy bindings / role assignments / OIDC providers / audit)
plus the PDP check, secret rotation, and the full token-grant set
(client_credentials, RFC 7523 jwt-bearer, RFC 8693 token exchange,
authorization_code + PKCE, refresh, revoke). Two resources
(`cim://server`, `cim://whoami`) and an `iam-bootstrap` prompt
round it out. Sessions adopted via a grant tool live in the server
process and refresh transparently.

**K8s 服务化部署**（会话不随 agent 启停）：`Dockerfile.mcp` 构建 `cim-mcp`
镜像（cargo-chef + distroless，与 server 同构）；`k8s/mcp.yaml` 提供
Deployment + Service（Streamable HTTP :30060，上游 env `CIM_SERVER_URL`
指向同 namespace 的 `cim-server` Service；tcpSocket 探针 — 进程无
/livez 端点）。单副本有意为之：MCP 会话（采到的 token）在副本内存，
多副本 = 会话分片，Pod 重启即匿名、重登一次即恢复。

```sh
docker build -f Dockerfile.mcp -t cim-mcp:0.1.0 .
kind load docker-image cim-mcp:0.1.0 --name cim
sed 's/{{IMAGE_TAG}}/0.1.0/g' k8s/mcp.yaml | kubectl apply -n cim-system -f -
kubectl -n cim-system port-forward svc/cim-mcp 30060:30060   # 本地 omp 接入
```

omp（或任何 Streamable HTTP MCP 客户端）配置指向服务：

```json
{
  "mcpServers": {
    "cim": {
      "type": "http",
      "url": "http://127.0.0.1:30060/mcp"
    }
  }
}
```

## Web console

`frontend/cim-web/` is the management console — **Vite + React 19 +
TypeScript** on `@cim/sdk`, styled with a "Linear restrained" token
theme (Inter/JetBrains Mono, hairline borders, white cards) shared
with the synthia family of consoles. Sidebar groups: Identity
(accounts/users/groups/service accounts), Access (roles/policies/
assignments), Security (audit/sessions/federation).

Both frontend projects live under `frontend/` (npm workspaces), and
the console consumes the SDK as a plain library dependency — see
[frontend/README.md](frontend/README.md) for the consumption recipe.
`cd frontend && npm run dev --workspace cim-web` serves on :3000 and
proxies `/apis`, `/token`, `/authz`, `/userinfo` to the backend
(`CIM_BACKEND_PORT` overrides :30050). `cd frontend && npm run build`
type-checks and emits the repo-root `dist/`, which the server serves
as the SPA (browser routes fall back to `index.html`; API paths keep
the JSON 404 envelope).

## Explicit scope decisions

- **ABAC context schema (F10, deferred)**: `/authz` and handler-supplied
  context keys are trusted today. Hardening plan (next iteration):
  declare allowed condition keys per policy (`context_schema`), reject
  unknown keys at policy-create time, and have the PDP evaluate only
  declared keys. This closes the "caller invents a context attribute
  the policy happens to trust" gap without breaking existing policies.
- **Session/token store**: MariaDB with expiry columns instead of the
  spec's Redis. Single-binary deployments keep one dependency; Redis
  becomes worthwhile for multi-instance HA — the storage traits make
  that swap local.
- **MFA (TOTP/WebAuthn)**: deferred. Needs enrollment UX and a
  WebAuthn decision; the auth flow already has the hook points
  (the login page and the provider-row dispatch in
  `end_user/callback.rs`).
- **KMS envelope encryption for client secrets**: deployment-level;
  secrets are argon2-hashed at rest today.
- **HTTPS/TLS 1.3**: terminated at the ingress (chart/nginx) in front
  of the server, per cloud-native convention.
- mTLS between services: infrastructure-layer option (Istio/Consul);
  the internal token flow works with or without it.
