# cim-operator End-to-End Runbook (local kind)

Date: 2026-08-24
Status: Reference runbook for the validated deployment loop on a local
`kind` cluster (control-plane only, registry containerd-injected mirror,
operator image mirrored as `localhost:5000/cim-operator:0.1.0`).

Companion documents:

- Design spec: [`docs/superpowers/specs/2026-08-23-cim-operator-design.md`](../superpowers/specs/2026-08-23-cim-operator-design.md)
- Reconcile design: [`reconcile.md`](reconcile.md)
- Operator manifest bundle: [`crates/cim-operator/dist/operator.yaml`](../../crates/cim-operator/dist/operator.yaml)
- Embedded CRD: [`crates/cim-operator/crds/cloud.crochee.io_cims.json`](../../crates/cim-operator/crds/cloud.crochee.io_cims.json)

## 1. Topology

```
┌──────────────────────┐         ┌────────────────────────┐
│ kubectl apply -f     │ ──CR──▶ │ cim-operator (1+ repl) │
│ cim.yaml             │         │  ├─ Lease cim-operator │
│ (cloud.crochee.io/   │         │  │  (coordination.k8s.io)
│  v1alpha1, kind Cim) │         │  ├─ Controller (kube::Controller)
└──────────────────────┘         │  ├─ Webhook (axum, :9090)
                                 │  └─ SSA children: db / server / web / tls / migration
                                 └────────────────────────┘
                                              │
                       watches CR             │
                                              ▼
                          ┌─────────────────────────────────────┐
                          │ Children (ownerRef=cim/<uid>)        │
                          │  ├─ StatefulSet cim-db (+ PVC)       │
                          │  ├─ Deployment cim-server (+ CM,     │
                          │  │  HPA, PDB) — rotation in-process  │
                          │  ├─ Deployment cim-web (+ ConfigMap) │
                          │  └─ Jobs (init db, migration,        │
                          │     backup/restore)                  │
                          └─────────────────────────────────────┘
                                              │
                                              ▼
                          ┌─────────────────────────────────────┐
                          │ User plane (proxied via cim-web)    │
                          │  ├─ /                  (SPA)         │
                          │  ├─ /apis/v1/* (proxy → cim-server) │
                          │  └─ /token    (proxy → cim-server) │
                          └─────────────────────────────────────┘
```

## 2. Day-0: bring the loop up

> 自动化: `scripts/k8s-deploy.sh up` 一键完成下述全部步骤 (集群 / 镜像 / operator / CR / 就绪等待 / 平台管理员引导); `expose` / `status` / `down` 子命令对应端口转发 / 概览 / 销毁。

### 2.1 Cluster

```bash
# Already-running local kind cluster; nothing to do if you have it.
kubectl cluster-info              # → https://127.0.0.1:<port>
kubectl get nodes -o wide        # → cim-control-plane Ready
docker ps | grep -E "registry|control-plane"   # → registry:2 + cim-control-plane
```

### 2.2 Image

```bash
cargo build --release -p cim-operator
docker build -f Dockerfile.operator -t localhost:5000/cim-operator:0.1.0 .
kind load docker-image localhost:5000/cim-operator:0.1.0 --name cim
```

The `localhost:5000/*` image references are a naming convention only
(host-side `cim-registry` container); images enter the node via
`kind load docker-image`, never via a containerd mirror — containerd 1.7+
refuses to load the CRI plugin when `registry.mirrors` and `config_path`
are both set.

### 2.3 RBAC + Service

```bash
kubectl apply -f crates/cim-operator/dist/operator.yaml
```

The bundle ships Namespace + ServiceAccount + ClusterRole +
ClusterRoleBinding + operator Service + Deployment. The **CRD itself
is *not* in the bundle** — the operator registers it from the embedded
JSON at startup (`runtime::ensure_crd`), so the bundle is idempotent
against CRD drift between versions.

### 2.4 CR

```bash
kubectl apply -f dev/04-cim-cr.yaml
```

The CR references three admin credentials baked into the operator
manifest; on a fresh DB the bootstrap-admin call (`POST /apis/v1/users`)
mints an OAuth client and seeds the platform admin, with credentials
echoed to `.dev/admin.txt` by the standard `make dev` flow. For the
kind-deployed stack, grab the secret via:

```bash
kubectl logs -n cim-system deploy/cim-server | grep -E 'BOOTSTRAP|admin'
# or
kubectl exec -n cim-system cim-server-<id> -- ls /etc/cim  # bootstrap artefacts in the Pod
```

(SQL backdoor for emergency re-bootstrap: `kubectl port-forward
cim-db-0 3306:3306 &`, then `DATABASE_URL=... sqlx database drop
&& sqlx database create && RUST_LOG=info RUN_MIGRATIONS=true make
server` to reseed.)

### 2.5 Day-0 success criteria

```bash
# 1. Operator pod is up
kubectl get pods -n cim-system -l app=cim-operator
# → cim-operator-<rs>-<pod>   1/1   Running

# 2. Lease (one operator at a time, frozen during handover)
kubectl get lease -n cim-system cim-operator -o jsonpath='{.spec.holderIdentity}'
# → cim-operator-<rs>-<pod>

# 3. CR is Ready
kubectl get cim -n cim-system -o jsonpath='{.items[*].status.phase}{"\n"}'
# → Ready

# 4. Every condition is True
kubectl get cim -n cim-system -o jsonpath='{range .items[0].status.conditions[*]}{.type}={.status}\n{end}'
# → DatabaseReady=True, ServerReady=True, WebReady=True,
#    CertificateReady=True, CAInitialized=True
#    (migrations are a cim-server startup phase — ServerReady implies
#     the schema is migrated; key rotation runs in-process, no condition)
```

## 3. Day-2: observe a reconcile loop

The Controller runtime honors `Action::requeue(Duration)` from every
reconcile, *plus* the `watcher` notifies on every CR `object updated`
event. The simplest end-to-end smoke is: bump a single field, watch
the operator log + the child Deployment respond within a few seconds.

```bash
# Bump server replicas; expect Operator to re-apply Deployment with new replicas.
kubectl patch cim -n cim-system cim \
  --type merge \
  -p '{"spec":{"server":{"replicas":2}}}'

kubectl logs -n cim-system -l app=cim-operator --since=30s | head -10
# → INFO reconciling object{object.ref=Cim... object.reason=object updated}:
#     cim_operator::controllers::cim: reconciling Cim cim=cim ns=cim-system
# → DEBUG reconciling object{...}: cim_operator::controllers::server:
#     server reconcile complete cim=cim ns=cim-system ready_replicas=1 desired=2

kubectl get deploy -n cim-system cim-server -o jsonpath='{.spec.replicas}{"\n"}'
# → 2
```

Restore to 1 the same way; the operator re-applies immediately.

## 4. Day-2: confirm lease handover

The leader loop in `runtime::leader_loop` reads the Lease every
`LEASE_RENEW_SECONDS` (10s) and tries to either:

1. **Create** the lease when missing (cold start).
2. **Renew** the lease when `holderIdentity == self` (steady state).
3. **Take over** a lease held by someone else when its `renew_time` is
   older than `LEASE_TTL_SECONDS` (30s) ago — this prevents a dead
   leader from blocking the cluster forever.

```bash
# Force a clean handover.
kubectl delete lease -n cim-system cim-operator
kubectl rollout restart deployment/cim-operator -n cim-system

# Within ~30s the new pod should hold the lease and report transitions=1.
kubectl get lease -n cim-system cim-operator -o yaml \
  | grep -E "holderIdentity|leaseTransitions|renewTime"
# → holderIdentity: cim-operator-<new-rs>-<pod>
#    leaseTransitions: 1
#    renewTime: <recent>
```

## 5. Business plane (UI)

The `cim-web` Deployment runs nginx with `CIM_API_UPSTREAM` pointing
at the in-cluster `cim-server` Service. Local kind exposes two ports
that the operator does **not** declare (they're `hostPort`s baked into
the kind cluster in `dev/kind-config.yaml`):

| Host port | Proxied to         | Use                                  |
| --------- | ------------------ | ------------------------------------ |
| 30050     | `cim-server:30050` | Direct backend (livez/readyz/metrics, /apis/v1/*, /token) |
| 30002     | `cim-web:80`       | SPA console + same backend proxy     |

```bash
# Option A — port-forward in-cluster via kubectl.
kubectl port-forward -n cim-system svc/cim-server 30050:30050 &
kubectl port-forward -n cim-system svc/cim-web    30002:80   &

# Option B — hit through the cluster's hostPort mapping (no kubectl noise).
curl -sS http://localhost:30050/livez    # {"status":"ok"}
curl -sS http://localhost:30050/readyz   # {"status":"ok"} 200
curl -sS -I http://localhost:30002/     # HTTP/1.1 200 nginx/1.27.5 (SPA)
# Human login goes through the browser (authorization_code, PKCE);
# machine access uses the service-account credential on the unified
# /token surface (client_credentials grant).
curl -sS -X POST http://localhost:30050/token \
  -u '<sa_id>:<sa_secret>' -d grant_type=client_credentials
```

The SPA's `@cim/sdk` does the exact same call (see
[`frontend/sdk/src/session.ts`](../../frontend/sdk/src/session.ts)
and [`tokens.ts`](../../frontend/sdk/src/tokens.ts)); driving the loop
via curl is equivalent to driving it via the React console.

## 6. Operator probes

The operator runs its own axum server on port 9090 (configurable via
`OPERATOR_BIND`). Probes are intentionally *not* gated on the lease:
a 1-replica Deployment would deadlock rollouts without this.

```bash
kubectl port-forward -n cim-system svc/cim-operator 9090:9090 &
curl -sS http://127.0.0.1:9090/livez    # → "ok"  (always 200 while process alive)
curl -sS http://127.0.0.1:9090/readyz   # → 200 (ServiceAccount token can list Pods)
curl -sS http://127.0.0.1:9090/metrics  # → Prometheus text format
```

Key rotation runs **in-process** inside `cim-server`: every replica's
periodic task (`spawn_key_rotation`,
`crates/cim-server/src/services/key.rs`) checks
`Keys.next_rotation` every 60s and, when due, rotates the row. The
server holds no JWKS cache — every mint/verify reads the row fresh,
so the new key is live from the next operation on any replica. There
is no CronJob, no CLI, no
`/v1/keys` webhook, and no JWKS Secret patching — the operator is not
involved. To force a rotation, age the row and let any replica's loop
pick it up within 60s:

```bash
kubectl -n cim-system exec sts/cim-db -- \
  mariadb -u"$DB_USER" -p"$DB_PASS" "$DB_NAME" \
  -e "UPDATE \`key\` SET next_rotation=1"
sleep 65
curl -sS http://127.0.0.1:30050/jwks | jq '.keys[0].kid'   # → kid changed
```

## 7. Code quality gates

The operator crate is held to the workspace invariants:

```bash
cargo fmt          # stable → no-op; cargo +nightly fmt --all rewrites formatting
cargo +nightly fmt --all
cargo clippy -p cim-operator --all-targets --all-features --tests -- -D warnings
cargo test -p cim-operator --lib
```

The CI gate fails on any `clippy::needless_update`, `dbg_macro`,
`todo`, `clone_on_ref_ptr`, or `future_not_send`. Every k8s_openapi
struct literal uses `..Default::default()` deliberately (and functions
that span enough struct literals carry
`#[allow(clippy::needless_update)]`) so a future `Cargo.toml` release
that adds a new field to `DeploymentSpec` doesn't break the build.
