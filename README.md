# cim

Cloud identity & access management in one Rust binary: **tenant/user
management**, **OIDC authentication**, **role + ABAC authorization**, and
an **STS** (token service) covering human users, external federated
workloads and internal microservices. No permanent keys anywhere: every
caller finally presents a short-lived cim-issued credential.

The design follows the IAM baseline: a3s-style hierarchical tenant
namespaces with downward-propagating policies, "RBAC as the skeleton,
ABAC as the soul", OAuth 2.0 / OIDC (RFC 6749, RFC 7523, OIDC Core) and
default-deny everywhere.

## Code layout

```
crates/cim-server/src/
├── routes.rs         # router assembly, tracing/metrics middleware
├── auth.rs           # request identity extractors (Info/Auth)
├── api/              # HTTP controllers, grouped by domain
│   ├── identity/     #   accounts, users, groups, service_accounts
│   ├── authz/        #   policies, policy_roles, roles, role_assignments, check, audit
│   └── sts/          #   sessions, oidc_providers, internal token
├── oidc/             # the OIDC provider: flows, grants, keys
│   ├── provider.rs   #   discovery/authorize/token/userinfo
│   ├── end_user.rs   #   self login pages (/login, /callback)
│   └── token/        #   code, refresh, password, exchange, client_credentials
├── services/         # domain logic (no HTTP)
│   ├── bootstrap.rs  #   platform bootstrap
│   ├── identity.rs   #   tenant provisioning
│   ├── authorization.rs # the PDP: ABAC + STS restrictions
│   ├── federation.rs #   AssumeRoleWithOIDC (RFC 7523)
│   └── audit.rs      #   audit emission
├── app.rs            # AppState + store wiring
└── config.rs         # AppConfig
crates/cim-storage/   # entities + MariaDB implementations + migrations
crates/cim-pim/       # the ABAC engine (statements, conditions, matcher)
crates/cim-client/    # Rust client SDK: typed resources, token grants,
                      #   session with single-flight refresh
crates/cim-cli/       # the `cim` CLI on top of cim-client (clap)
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
**roles** (`policy_role`), roles are assigned to principals
(`role_assignment`: User / Group / ServiceAccount, with optional
attribute `condition`). There is deliberately no API to bind a policy
directly to a person — personnel changes never touch permission
definitions.

## Authorization (PDP)

`services::authorization::check` is the single decision point used by
every API call and by `POST /authz`:

1. **STS token restrictions** (only narrow),
2. **policy statements** resolved through the subject's roles — filtered
   to the target account's chain (a policy attached to account A applies
   to A and its descendants only),
3. **role-assignment conditions** ANDed into each statement,

evaluated with the full request context: `client_ip`, `host`,
`user.<attr>` (subject attributes like `department`), plus any
caller-supplied values. Default deny; explicit `Deny` overrides.

## Authentication scenarios

1. **Humans** — OIDC authorization code + PKCE (mandatory), refresh
   token with rotation, or the password grant. The password grant
   requires a confidential OAuth client (RFC 6749 §4.3, OAuth 2.1
   §4.3); `client_secret_post` and `client_secret_basic` both accepted.
2. **External workloads** (CI/CD, cross-cloud) — RFC 7523 JWT bearer:
   `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=<jwt>`
   cim discovers the provider's JWKS (5-minute cache), verifies
   `iss`/`aud`/`exp`/signature, evaluates the provider's **trust
   policy** (statements over the assertion claims) and returns a
   session token **plus a temporary AccessKeyId/SecretAccessKey** pair
   bound to the mapped role (`sts_session` records each issuance).
   Pipelines keep zero long-lived secrets.
3. **Internal microservices** — `POST /v1/internal/token`
   (client_credentials): service accounts exchange id + secret for a
   15-30-minute JWT whose subject resolves through role assignments
   like any principal.

## Token lifecycle

| Credential | Lifetime (default) | Notes |
| :--- | :-- | :--- |
| Access token (JWT) | `expiration` 1h | carries `jti`, `iss`, `aud`, subject, optional restrictions/roles |
| Refresh token | 7-30d (rotation knobs) | offline sessions, revocable |
| STS session token + AK/SK | `sts_ttl` 1h (1-12h) | federation only |
| Internal service token | `internal_token_ttl` 30min | service accounts |

All refresh tokens carry a `revoked_at` column; revocation lives on
the refresh-token row itself — `DELETE /apis/v1/refresh_tokens/{id}`
(session admin) or RFC 7009 `POST /revoke` stamp it, and the refresh
grant rejects revoked rows. Access tokens are short-lived JWTs with no
server-side kill switch and die at their own expiry. The OAuth client
registry is retired: human grants (password / refresh / authorization
code) authenticate the user alone, machine credentials authenticate a
`service_account` (client_credentials grant and `/v1/internal/token`),
and the console/CLI log in with the bootstrap user id + password.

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

# bootstrap the platform. The response is the ONLY chance to capture the
# console's OAuth client pair (`client_id` + `client_secret`); save them
# somewhere safe — open http://localhost:30050/ and paste them into the
# required "Console client" fields. The password grant is confidential-
# client-only, so the form rejects login without both halves, and the
# credentials are NOT remembered across browser sessions: each admin
# sign-in re-enters them so the secret never lives in the browser.
curl -X POST :30050/apis/v1/users -d '{"desc":"admin","password":"AdminPassword12345"}'
#   { "id": "<USER_ID>", "client_id": "<CID>", "client_secret": "<CSEC>" }

# tenant + admin in one call
curl -X POST :30050/apis/v1/accounts -H "Authorization: Bearer $T" \
  -d '{"name":"acme","desc":"Acme","admin":{"desc":"admin","password":"AcmeAdminPass12345"}}'
# grant a developer a read-only role
curl -X POST :30050/apis/v1/roles        -H "Authorization: Bearer $T" -d '{"name":"reader","desc":"ro"}'
curl -X POST :30050/apis/v1/policies     -H "Authorization: Bearer $T" -d '{"desc":"read","version":"v1","statement":[{"effect":"Allow","subjects":["<.+>"],"actions":["get","list"],"resources":["<crn:iam:user.*>"]}]}'
curl -X POST :30050/apis/v1/policy_roles -H "Authorization: Bearer $T" -d '{"policy_id":P,"role_id":R}'
curl -X POST :30050/apis/v1/role_assignments -H "Authorization: Bearer $T" -d '{"role_id":R,"principal_type":"User","principal_id":U}'
# service-to-service credential
curl -u $SA_ID:$SA_SECRET -X POST :30050/v1/internal/token -d grant_type=client_credentials
# federate a CI pipeline
curl -X POST :30050/token -d 'grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=<external-jwt>'
```

## Clients: SDKs and CLI

**`frontend/sdk/` — `@cim/sdk` (TypeScript)** powers the console and any TS/JS
service: typed entities for every resource, the full token-grant set
(password, refresh, client-credentials, RFC 8693 exchange, RFC 7523
jwt-bearer, internal service tokens), and a `SessionManager` with
single-flight refresh and a 401 → refresh → replay transport hook.
Both `clientId` and `clientSecret` are required constructor args
because every grant this SDK wraps is confidential-client-only.

```ts
import { CimClient, SessionManager } from '@cim/sdk';

const session = new SessionManager({ baseUrl: '', clientId, clientSecret });
const client = new CimClient({ baseUrl: '', session });
await session.loginPassword(userId, password);
const users = await client.users.list({ limit: 100 });
```

**`crates/cim-client` — Rust SDK** is the same surface for Rust
consumers: `CimClient::new(base)?.with_session(session)`,
`client.users().list(params)`, `client.tokens().exchange(...)`.

**`crates/cim-cli` — the `cim` CLI** drives the Rust SDK from the
terminal. Sessions persist in `~/.cim/config.toml` (0600); env vars
`CIM_SERVER`, `CIM_CLIENT_ID`, `CIM_CLIENT_SECRET` override.

```sh
cim login -s http://localhost:30050 -u <user-id> [-p <password>] --client-id ID --client-secret SECRET
cim accounts create --data '{"name":"acme","desc":"Acme","admin":{...}}'
cim users ls --filter account_id=42        # tables, or --json
cim attach <policy-id> <role-id>           # policy → role
cim assign <role-id> <principal-id> --type User
cim rotate <sa-id> --data @sa.json         # new secret printed once
cim authz check crn:iam:user:42 get
cim token internal --client-id ID --client-secret SECRET
cim audit ls --filter category=authz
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
  (connector callbacks, login page).
- **KMS envelope encryption for client secrets**: deployment-level;
  secrets are argon2-hashed at rest today.
- **HTTPS/TLS 1.3**: terminated at the ingress (chart/nginx) in front
  of the server, per cloud-native convention.
- mTLS between services: infrastructure-layer option (Istio/Consul);
  the internal token flow works with or without it.