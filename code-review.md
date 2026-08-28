# cim Code Review — IAM Model, Login Flow, Related Resources, Frontend

**Scope:** account creation/provisioning chain, login (OIDC authorize → password grant → token; STS jwt-bearer; client_credentials; refresh/revoke), related-resource wiring (User/Group/Role/Policy/OidcProvider/ServiceAccount/RoleAssignment/RolePolicyBinding/GroupUser/AuditEvent/RefreshTokenSession/StsSession/Key), frontend list pages + login.
**Method:** full read of `cim-server` services/api/oidc, `cim-storage` models + MariaDB impls + schema, frontend console pages/SDK; two parallel sub-audits (frontend consistency, auth test coverage). All citations are `file:line` verified against the working tree.
**Verdict:** **incorrect** — one P0 privilege-escalation chain, several P1 integrity/tenancy defects. The OIDC core (PKCE S256, code TTL, rotation, revocation column) and the error envelope are solid; the tenancy enforcement on edge/binding endpoints and the audit surface are where the design breaks down.

---

## P0 — Privilege escalation / tenant isolation

### F1. Cross-tenant privilege escalation: unscoped edge lists + unvalidated FK creates on group_users / role_assignments / role_policy_bindings
**Evidence chain (every step reachable by any tenant admin):**
1. `GET /apis/v1/group_users` — handler authorizes the caller's own account, then passes the caller's list params straight to the store; `group_user` carries no `account_id`, and the store's `combine_param` only filters on `id`/`group_id`/`user_id` — **no params ⇒ every row of every tenant**, including the platform `Admin` group id and platform-admin user id.
   - `crates/cim-server/src/api/identity/group_users.rs:54-70` (no scoping); `crates/cim-storage/src/mariadb/group_user.rs:100-140` (SQL has only caller filters).
2. Same shape on `role_assignments` (filter: `id`/`role_id`/`principal_id` — `crates/cim-server/src/api/authz/role_assignments.rs:62-89`) and `role_policy_bindings` (filter ignores the row's own `account_id` — `crates/cim-server/src/api/authz/role_policy_bindings.rs:57-89`). ⇒ PlatformAdmin `role_id` is enumerable.
3. `POST /apis/v1/group_users` — authorizes the caller's home account, then binds **caller-supplied** `group_id`/`user_id` with zero ownership validation (`crates/cim-server/src/api/identity/group_users.rs:33-49`). Same on `POST /role_assignments` (`role_assignments.rs:38-56`), `POST /role_policy_bindings` (`role_policy_bindings.rs:33-56`), `POST /oidc_providers` role binding (`crates/cim-server/src/api/sts/oidc_providers.rs:104-161`).
4. PDP resolves group memberships transitively and applies global (`account_id IS NULL`) policies to every chain: `crates/cim-storage/src/mariadb/policy.rs:288-353` (`gu.user_id = subject` join + `t3.account_id IS NULL OR ...`). The platform admin policy is exactly such a NULL policy with `Allow <.*> <.*> <.*>` (`crates/cim-server/src/services/identity.rs:113-122`).

**Impact:** tenant admin lists group_users → finds platform `Admin` group → `POST /group_users {group_id: <platform Admin group>, user_id: <own user>}` → own user inherits PlatformAdmin (allow-all, all accounts). Full platform takeover, no input beyond authenticated tenant-admin credentials. The repo already recognizes this attack class on the PUT paths (`role_assignments.rs:136-141`, `group_users.rs:114-118` guard rebinding with exactly this rationale) — the POST/list omission is clearly unintentional.
**Fix sketch:**
- In each create handler, load the referenced rows (`group`, `user`, `role`, `policy`) and require their `account_id` to sit inside the authorized target chain before inserting; return 403/404 otherwise. `service_accounts.rs:60-63` already shows the right pattern (`is_allow(account_context(&input.account_id))` against the *input's* account).
- Scope the list/watch surfaces: join `group_user` → `group.account_id`, filter `role_policy_binding.account_id`, and add an account filter to `role_assignment` (the column exists: schema `role_assignment.account_id`, `crates/cim-storage/migrations/20240108014631_init.up.sql:150-170`).

### F2. By-id endpoints authorize the caller's home account, never the object's tenancy
`get/put/delete` on `group_users`, `role_assignments`, `role_policy_bindings`, `oidc_providers`, `sts_sessions`, `refresh_tokens` all do `is_allow(account_context(&info.default_account()))` and then fetch/delete **any** row by id:
- `crates/cim-server/src/api/identity/group_users.rs:73-101`
- `crates/cim-server/src/api/authz/role_assignments.rs:94-141`
- `crates/cim-server/src/api/authz/role_policy_bindings.rs:91-121`
- `crates/cim-server/src/api/sts/oidc_providers.rs:202-313`
- `crates/cim-server/src/api/sts/sessions.rs:60-140` (a tenant admin can revoke **any** tenant's — including the platform admin's — refresh/STS session by id: `sessions.rs:113-120`, `sessions.rs:130-140`)

**Impact:** cross-tenant read, mutate, and revoke/delete (DoS on other tenants' sessions and trust bindings) once an id is known — and F1 shows ids are enumerable. Contrast the correct pattern in `users.rs:70-81`, `groups.rs:73-84`, `roles.rs:71-82`, `policies.rs:74-89`: load row → `is_allow(account_context(&row.account_id))`.
**Fix sketch:** mirror the users/groups pattern — load the row first, derive its tenancy (`group_user` via its group; `role_assignment` via its role; sessions via `account_id`/owner user), then authorize against that account.

### F3. Audit trail lists every tenant's events
`AuditEvent::ListParams` has no `account_id` field (only `category`/`subject`/`pagination` — `crates/cim-storage/src/audit_event.rs:43-53`); the MariaDB `combine_param` matches (`crates/cim-storage/src/mariadb/audit_event.rs:184-203`). The handler authorizes the caller's account and then returns the global stream: `crates/cim-server/src/api/authz/audit.rs:33-46`.
**Impact:** any tenant admin can read platform and sibling-tenant audit events (subjects, IPs, account ids, actions) — information disclosure of exactly the data the audit trail holds.
**Fix sketch:** add `account_id: Option<String>` to `AuditEvent::ListParams`, filter `(account_id = ? OR (account_id IS NULL AND <platform-admin-only>))` in SQL, default it to the caller's account in the handler like `list_user` does (`users.rs:46-56`).

---

## P1 — Reliability / security-of-flow

### F4. SSE watch panics on client disconnect — in *another* request's task
`crates/cim-server/src/api/mod.rs:60-64`: the watcher closure does `tx.send(event).unwrap()`. The `remove` guard and `rx` both live inside the `stream!` generator; when the SSE client disconnects, `rx` can drop while the closure is still registered, so the next `notify` — which runs **synchronously inside `WatchStore::put/delete` of an unrelated writer's handler** (`crates/cim-storage/src/watch.rs:47-58`, `crates/cim-watch/src/lib.rs:106-113`) — panics and kills that writer's request task.
**Fix sketch:** `if tx.send(event).is_err() { /* receiver gone; drop via guard */ }` — and rely on the `Remove` guard for unregistration (also satisfies the repo's no-`unwrap`-in-prod rule, AGENTS.md §3.1/§3.6).

### F5. Interactive browser login writes no audit events (success or failure)
`auth_page_callback` (`crates/cim-server/src/oidc/mod.rs:65-135`) and `oidc::password::authenticate` (`mod.rs:136-177`) never call `services::audit::record`. Only the token-endpoint password grant is audited (`crates/cim-server/src/oidc/provider.rs:249-257`, `ok` flag included). The primary console login path — including brute-force failures — is invisible to the audit trail despite the `authn` category existing for it.
**Fix sketch:** record `authn.login` (ok/fail + username + ip) around `password::authenticate` in `auth_page_callback`.

### F6. Console logout never revokes the refresh token
`frontend/cim-web/src/auth/AuthContext.tsx:65-68` calls `session.logout()`, which only clears local state (`frontend/sdk/src/session.ts:135-139`). The refresh token stays server-valid for up to `absolute_lifetime` (default 7d) / `valid_if_not_used_for` (default **60d**, `crates/cim-server/src/config.rs:55-66`). A "logged out" browser that kept a copy of the token (or an XSS exfil) keeps a live session. The server already exposes possession-based `/revoke` (`crates/cim-server/src/oidc/revoke.rs:30-53`).
**Fix sketch:** in `SessionManager.logout`, `POST /revoke` with `refresh_token` (best-effort, ignore errors) before clearing state.

### F7. Account deletion orphans every related row — and the UI claims the opposite
`crates/cim-storage/src/mariadb/account.rs:75-103` soft-deletes only the `account` row (refusing while any user exists). No FKs, no cascades anywhere (`20240108014631_init.up.sql` — `group`, `role`, `policy`, `role_policy_binding`, `service_account`, `oidc_provider`, `sts_session` all keep `account_id` pointing at the dead account). Meanwhile the console's confirm dialog states: *"All users, groups, roles and policies in this account are removed."* — `frontend/cim-web/src/pages/AccountsPage.tsx:96-98`.
**Impact:** orphaned rows stay live in list endpoints (and in the PDP for NULL/global cases), contradicting both the UI text and tenant-offboarding expectations (AWS deletes account-scoped IAM on account close).
**Fix sketch:** either cascade-soft-delete all `account_id`-scoped tables in one transaction, or restrict deletion until the account is empty of *all* resource types — and fix the dialog copy to match.

### F8. `provision_admin` is not transactional; the doc comment (and migration header) claim "one transaction"
`create_account` writes account → user → group → group_user → role → policy → role_policy_binding → role_assignment as **eight separate implicit transactions** (`crates/cim-server/src/services/identity.rs:68-155, 179-231`). A failure after step 2 leaves a tenant whose admin exists but has zero permissions and no compensation path; the 500 the caller sees gives no hint which rows landed. Docs asserting atomicity: `identity.rs:165-166` ("bootstrapped in one transaction") and `crates/cim-storage/migrations/20240108014631_init.up.sql:8`.
**Fix sketch:** wrap the whole chain in one `sqlx` transaction (`pool.begin()` … commit), or at minimum fix the docs to document the failure window and add idempotent cleanup on retry (delete-by-account before re-provision).

---

## P2 — Contract / coverage gaps

### F9. Tenant-admin `claim` (email, name…) is parsed, validated, then silently dropped
`AdminContent.claim` (`crates/cim-server/src/services/identity.rs:19-20`) is deserialized and `#[validate(nested)]`-checked, but `create_account` writes `claim: cim_storage::ClaimOpts::default()` (`identity.rs:210`); only `desc`/`password` are consumed (`identity.rs:197-203`). The Rust SDK exposes the field (`crates/cim-client/src/types.rs:155-156`), so callers reasonably send an admin email that never persists.
**Fix sketch:** destructure `admin.claim` and pass it into the `User` build.

### F10. Token exchange can *widen* the permission restriction, contradicting its own contract
`crates/cim-server/src/oidc/token/exchange.rs:37-41` documents "can only be *more* restricted". Accounts are validated against the parent's subtree (`exchange.rs:95-105`), but requested `permission` patterns **replace** the parent's with no intersection (`exchange.rs:106-115`). Not an escalation by itself (policy evaluation still applies on top), but it breaks the narrowing guarantee and defense-in-depth.
**Fix sketch:** reject any requested permission that does not match (per `check_permissions` semantics) a parent permission.

### F11. Refresh-token reuse detection does not revoke the family
With defaults (`rotate_refresh_tokens=true`, `reuse_interval=0`), replaying a rotated-away refresh token returns 400 "already been used" but leaves the live chain untouched (`crates/cim-server/src/oidc/token/refresh.rs:186-196`). OAuth 2.1 BCP: reuse detection should revoke the entire token family (it indicates theft). Also note `/revoke` accepts the obsolete half (`revoke.rs:87-89`) while the grant rejects it — deliberate leniency that's worth a comment at minimum.
**Fix sketch:** on the "already used" branch, stamp `revoked_at` on the row (killing the family) before returning the error.

### F12. Audit gaps on failure paths and the client_credentials grant
- STS-restriction denials (`check_permissions` / `check_account_scope`) return early **without** the `authz.deny` record — `crates/cim-server/src/services/authorization/mod.rs:26-32` vs the matcher-deny record at `:37-55`.
- `federation.jwt_bearer` is success-only (`crates/cim-server/src/oidc/provider.rs:294-307` — `?` propagates before `record`).
- `internal.client_credentials` is success-only (`crates/cim-server/src/api/sts/internal.rs:74-95`).
- The `/token` `client_credentials` grant writes **no** audit event at all (`crates/cim-server/src/oidc/token/client_credentials.rs:55-84`) — an unauthenticated endpoint minting bearer tokens with zero trail.
**Fix sketch:** capture the result then record with `ok` (the `password.grant` pattern at `provider.rs:248-257` is the template), and add a `token.client_credentials` record.

### F13. Default token lifetimes contradict the "short expiry, no kill switch" story
`revoke.rs:3-8` and `sessions.rs:124-130` justify having no access-token kill switch with "die at their own short expiry", but the default access-token TTL is **3600s** (`crates/cim-server/src/config.rs:39-42`); and `valid_if_not_used_for` defaults to 60d while its own comment cites a 7-30d IAM baseline (`config.rs:63-66`).
**Fix sketch:** default `expiration` to 600-900s and `valid_if_not_used_for` to ≤30d, or wire introspection/shorter margins where the 1h default is load-bearing.

### F14. RFC 6749 status-code deviations on the unauthenticated grant surface
Invalid client secret on `client_credentials` returns **403** (`client_credentials.rs:68-70`) where RFC 6749 §5.2 requires 401 `invalid_client`; the internal STS twin does the same (`internal.rs:57-59`). Not exploitable, but SDKs and monitors key off 401 for re-auth.
**Fix sketch:** `errors::unauthorized()` for credential failures on both paths.

### F15. No integration tests for any grant flow; no test asserts audit emission
`cim-server` has **no `tests/` directory**. Untested end-to-end: password grant (success/failure), refresh (rotation, reuse, `revoked_at`), authorization code + S256 verify, client_credentials grant, jwt-bearer federation, `/revoke`, token exchange, `/v1/internal/token`. Only `parse_auth_request` (5 unit tests, `oidc/mod.rs:498-663`) and credential *extraction* (`client_credentials.rs:109-147`) are covered; nothing anywhere asserts an audit row is written. This violates AGENTS.md §3.6 ("所有 Rust 代码必须包含测试用例") for the most security-critical module in the crate.
**Fix sketch:** add a `tests/` harness driving the router against a test database (the `cim-e2e` scripts prove the stack is scriptable) covering each grant + revoke + one audit assertion per flow.

---

## P3 — Consistency / ergonomics

### F16. Frontend cross-reference linking is inconsistent
`AssignmentsPage` renders `role_id`/`policy_id`/`principal_id` as plain spans (`frontend/cim-web/src/pages/AssignmentsPage.tsx:135-142, 287-293`) and `SessionsPage` renders `role_id` dead (`SessionsPage.tsx:153`) although the same reference type is linked on `RolesPage.tsx:275` (binding → `/policies/:id`) and `GroupsPage.tsx:283` (member → `/users/:id`), and all detail routes exist (`App.tsx:88-104`).
**Fix sketch:** link every cross-reference id that has a detail route.

### F17. UsersPage searches a field it never displays
`frontend/cim-web/src/pages/UsersPage.tsx:23` matches on `row.name` in the search filter, but the columns are ID/Description/Email/Account/Status (`UsersPage.tsx:64-73`) — a query can match rows "invisibly" and the user's name is unreachable from the list (also absent from the detail dl, `UsersPage.tsx:236-247`).
**Fix sketch:** add a Name column (or drop `name` from the matcher).

### F18. Lists silently truncate; captured `total` never rendered
All pages fetch one page at fixed limits (200 everywhere; 500 for assignments/bindings `AssignmentsPage.tsx:93, 250`; 50 on an account detail sublist `AccountsPage.tsx:297`), client-side filter only, and `useResourceList` captures `result.total` (`frontend/cim-web/src/hooks/useResourceList.ts:19-29`) that no page renders. A tenant with >200 users sees a truncated list with no indicator.
**Fix sketch:** render `total` (e.g. "showing 200 of 812") or paginate.

### F19. Login is by raw numeric user id; the `user.email` column is never a login key
Both the password grant (`crates/cim-server/src/oidc/token/password.rs:71-77`) and the browser login (`oidc/mod.rs:157-168`) treat `username` as the snowflake `user.id`; the schema even carries `UNIQUE idx_account_id_email_deleted` (`init.up.sql:66`) but nothing resolves email → user. The login page prompt says "Enter your username" (`oidc/end_user.rs:104`), which is misleading when the accepted value is an 18-digit id. Industry standard (AWS root email, Okta email) is identifier-based login.
**Fix sketch:** resolve `username` against `email`/`preferred_username` first, falling back to numeric id.

### F20. Stale doc: federation policy "ends up as `principal_type = Policy` rows"
`crates/cim-server/src/api/sts/oidc_providers.rs:4-7` — the value is `OidcProvider = 5` (`crates/cim-storage/src/role_assignment.rs:34-52`); 4/`Policy` no longer exists. Same file's SQL and `federation.rs:196-204` correctly use 5. Doc-only drift.
**Fix sketch:** reword to `principal_type = OidcProvider (5)`.

### F21. Platform bootstrap diverges from the same-id convention
Tenant creation pins `user.id = account.id` (`identity.rs:194-196`, documented at `:31-33`, `:44-47`, and `init.up.sql:8-11`), but platform bootstrap mints an independent `user_id` (`crates/cim-server/src/services/bootstrap.rs:141-160`). No SQL/ORM code depends on the convention (verified by grep — no `user.account_id = user.id` join anywhere), and the API returns `admin_id`, so nothing *breaks* if either changes; the inconsistency is a documentation/expectation trap for operators who assume "admin login = account id" (the k8s bootstrap flow already had to record the admin id separately).
**Fix sketch:** either apply same-id to the platform bootstrap too, or document the divergence in one place (identity.rs doc block).

---

## Adjudication of the review questions

| Question | Verdict |
|---|---|
| Can a tenant exist without an admin? | **No.** `create_account` always provisions a same-id admin (`identity.rs:31-33, 179-231`); platform bootstrap is likewise gated to "no account exists" (`bootstrap.rs:108-121`). |
| Can a policy exist with `account_id` NULL (global)? | **Yes by design** (`init.up.sql:126`), and `POST /policies` cannot create one — it always stamps the caller's account (`policies.rs:33-48`). NULL policies originate only from platform bootstrap and the federation provider path. |
| Is the platform admin's NULL policy legitimate / does it leak? | Legitimate in the AWS-global style and correctly unreachable through `role_assignment` edges — **but** F1/F2 break the edge integrity that this isolation depends on. Fix F1/F2 and the NULL-policy model holds. |
| Same-id convention: intentional, documented, what breaks? | Intentional and documented (identity.rs, migration header); nothing in SQL depends on it; platform bootstrap diverges (F21). |
| Provision order & failure window | Group → group_user → role → policy → role_policy_binding → role_assignment, each its own transaction (F8) — doc claims one transaction; failure window unhandled. |
| Account deletion cascades? | None; account row only; UI copy overstates (F7). |
| PKCE S256 enforced? | **Yes** — default `require_pkce=true` rejects plain (`oidc/mod.rs:373-401`); `code_challenge` is a *required validated field* (`oidc/auth.rs:26-27`), so PKCE-less authorize is impossible regardless of config; S256 verified at exchange (`token/code.rs:61-79`). |
| Auth-code TTL? | 300s default (`config.rs:70-75`), applied to both auth_request and auth_code (`provider.rs:153-156`, `mod.rs:216-221`). ✓ |
| Refresh rotation? | One-time-use rotation on by default (`reuse_interval=0` → strict); reuse detected but family not revoked (F11); revoke accepts obsolete half (`revoke.rs:87-89`). |
| Revocation propagation? | `revoked_at` column kills refresh (RFC 7009 + admin DELETE); access tokens have no kill switch — acceptable only with short TTL, which the 3600s default is not (F13). |
| Frontend consistency | All 12 list surfaces use `ResourceList`; secrets are reveal-once only; zero raw `fetch()`. Remaining drift: F16-F18. |
| Audit coverage / taxonomy | Taxonomy exists (`authn|token|authz|admin`); coverage holes: interactive login (F5), failure paths + client_credentials (F12), plus the F3 tenancy leak. |
| Error envelope | Stable flat `{"code","message"}`, codes 1010001-1010006 asserted by tests (`error.rs:499-507`); SDK `CimError` maps the same table (`frontend/sdk/src/error.ts`) and pages surface `message`. ✓ |
| Auth-flow tests | Absent for all grants (F15). |
