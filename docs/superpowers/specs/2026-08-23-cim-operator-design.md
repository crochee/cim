# cim-operator — Design Spec

Date: 2026-08-23
Status: Approved (pending implementation plan)

## 1. Goal

Replace the static `k8s/*.yaml` + `chart/cim/` deployment of `cim` with a
single Rust-based Kubernetes Operator built on `kube-rs`. The Operator:

- Watches a single namespaced CR `Cim` (apiVersion `cloud.crochee.io/v1alpha1`)
  and reconciles the full cim topology (database, server, web, key rotation).
- Splits the server's in-process key rotation loop into an externally-scheduled
  Kubernetes CronJob that triggers a tiny admin-only `cim-server` mode.
- Removes static `Deployment`/`Service`/`Ingress` manifests and the Helm chart
  from `chart/cim/`. The new deployment flow is:
  1. install the operator (`helm install cim-operator ./chart/cim-operator`),
  2. apply a sample `Cim` CR (`kubectl apply -f k8s/samples/cim.yaml`).

## 2. Non-goals

- Multi-region / multi-cluster replication of MariaDB. The Operator manages a
  single primary StatefulSet for v1alpha1.
- Replacing `cim-storage` with a different backing store. MariaDB remains the
  only database engine.
- Backwards compatibility with `k8s/server.yaml`, `k8s/web.yaml`,
  `k8s/config.yaml`, `k8s/secret.example.yaml` and `chart/cim/`. They are
  deleted in the same change.
- HA for the Operator itself. Single replica with leader-election; no second
  replica needed for v1alpha1.
- TLS termination in the Operator. The existing `cim-web` Ingress terminates
  TLS; the Operator's webhook (port 9090) is cluster-internal and uses
  ServiceAccount tokens.

## 3. CRD surface

### 3.1 `Cim` (apiVersion `cloud.crochee.io/v1alpha1`)

Namespaced. One CR per logical cim install. Spec:

```yaml
apiVersion: cloud.crochee.io/v1alpha1
kind: Cim
metadata:
  name: cim
  namespace: cim-system
spec:
  database:
    image: "mariadb:11"
    replicas: 1
    storage: 10Gi
    storageClassName: ""        # empty = cluster default
    resources:                  # optional; defaults provided
      requests: { cpu: 250m, memory: 512Mi }
      limits:   { cpu: "1", memory: 1Gi }
    retentionPolicy: Retain     # Retain | Delete (PVCs on CR delete)
    initBootstrap: true         # create 'cim' database + first run after first ready
    rootPasswordSecretRef:      # optional existing Secret
      name: cim-db-root
      key: password
  server:
    image: cim-server
    tag: "0.1.0"
    replicas: 1
    corsOrigin: "https://cim.example.com"
    issuer: "cim.example.com"
    envFrom: []                 # additional Secret/ConfigMap envFrom entries
    resources:                  # optional; defaults provided
      requests: { cpu: 250m, memory: 256Mi }
      limits:   { cpu: "2", memory: 1Gi }
    autoscaling:
      enabled: true
      minReplicas: 1
      maxReplicas: 5
      cpuUtilization: 70
    pdbMinAvailable: 1
  web:
    enabled: true
    image: cim-web
    tag: "0.1.0"
    replicas: 1
    apiUpstream: ""             # empty = http://cim-server.<ns>.svc
    ingress:
      enabled: true
      className: nginx
      host: cim.example.com
      tlsSecretName: cim-web-tls
      annotations: {}
  keyRotation:
    enabled: true
    schedule: "0 2 * * *"                # kube CronJob format
    rotationFrequencySeconds: 86400      # mirrored into DB next_rotation cap
    keepSeconds: 604800                  # 7d verification-key grace
    backoffLimit: 3
    concurrencyPolicy: Forbid            # Forbid | Allow | Replace
    successfulJobsHistoryLimit: 3
    failedJobsHistoryLimit: 3
    suspend: false
    resources:
      requests: { cpu: 100m, memory: 128Mi }
      limits:   { cpu: 500m, memory: 256Mi }
```

Status:

```yaml
status:
  phase: Reconciling | Ready | Degraded | Failed
  observedGeneration: 5
  conditions:
    - type: DatabaseReady
      status: "True"
      reason: StatefulSetReady
      message: "1/1 replicas ready"
      lastTransitionTime: ...
    - type: ServerReady
    - type: WebReady
    - type: KeyRotationConfigured
  database:    { state, readyReplicas, pvcNames }
  server:      { state, readyReplicas, endpoint }
  web:         { state, readyReplicas, url }
  keyRotation:
    lastScheduledTime: ...
    lastSucceededTime: ...
    lastJobName: cim-key-rotate-28912340
    lastError: ""
```

### 3.2 No manual rotation CR

Key rotation is triggered exclusively by the CronJob. Manual rotations are
performed with `kubectl create job --from=cronjob/cim-key-rotate -n cim-system
manual-$(date +%s)` — the CronJob template is reusable.

## 4. Architecture

```
                      ┌──────────────────────────────────┐
                      │            k8s API               │
                      │  Cim CR  │  Children resources   │
                      └────┬──────────────┬──────────────┘
                           │ watch        │ patch/apply
                           ▼              ▲
┌──────────────────────────────────────────────────────────────┐
│ cim-operator (1 replica, leader-election)                    │
│                                                              │
│  ┌────────────────┐   ┌────────────────────────────────────┐ │
│  │ reconciler(s)  │──▶│ desired-state builders per child  │ │
│  └────────────────┘   └────────────────────────────────────┘ │
│           │                                                  │
│           ▼                                                  │
│  ┌─────────────────────────────────────────────────────────┐ │
│  │ webhook: /v1/keys  /livez  /readyz  /metrics            │ │
│  │   POST /v1/keys { jwks } → patches cim-server-keys Sec  │ │
│  └─────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────────────┐
│ MariaDB StatefulSet (operator-owned)                         │
│   ◦ Service cim-db                                           │
│   ◦ PVC cim-data-cim-db-0                                    │
│   ◦ Secret cim-db-root (generated if not provided)           │
└──────────────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────────────┐
│ cim-server Deployment (operator-owned)                       │
│   ◦ Service cim-server                                       │
│   ◦ ConfigMap cim-server-config                              │
│   ◦ Secret cim-server-secret (DATABASE_URL, OTLP_ENDPOINT)   │
│   ◦ Secret cim-server-keys   (JWKS file, rotated externally) │
│   ◦ HPA + PDB                                                │
└──────────────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────────────┐
│ cim-web Deployment (operator-owned)                          │
│   ◦ Service cim-web                                          │
│   ◦ ConfigMap cim-web-nginx  (nginx.conf with CIM_API_UPSTR) │
│   ◦ Ingress cim-web                                          │
└──────────────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────────────┐
│ CronJob cim-key-rotate (operator-owned)                      │
│   ◦ schedule from spec.keyRotation.schedule                  │
│   ◦ Pod runs cim-server --admin-only:                        │
│       curl /admin/keys/rotate  →  updates DB                 │
│       curl operator /v1/keys    →  updates Secret            │
└──────────────────────────────────────────────────────────────┘
```

## 5. Reconcile pipeline

The reconciler is one function per CR (`controllers/cim_deployment.rs`). It
runs a fan-out across children so a single failing child doesn't block
siblings:

```
reconcile_cim(name, ns):
  attach_finalizer_if_missing()
  fetch spec + status.observedGeneration
  if status.observedGeneration == metadata.generation:
    skip_full_reconcile, only refresh status
  fan_out([
    reconcile_database(state),       # StatefulSet, Service, PVCs, Secret, bootstrap Job
    reconcile_server(state),         # Deployment, Service, ConfigMap, Secret wiring
    reconcile_web(state),            # Deployment, Service, Ingress, ConfigMap
    reconcile_key_rotation(state),   # CronJob
  ])
  refresh_status()                  # per-child Ready + conditions
  requeue_after = min(child_poll_interval)
```

Each child reconciler follows the same shape: **fetch owned → diff against
desired → server-side apply patch**. All child resources carry
`metadata.ownerReferences` pointing to the `Cim` CR, so deletion cascades.

### 5.1 Finalizer

`Cim` deletion triggers a finalizer that:
1. Deletes children (Server, Web, CronJob).
2. Honors `spec.database.retentionPolicy`:
   - `Retain`: leaves the StatefulSet and PVCs in place, prints a warning in
     the operator log; the database secret is preserved.
   - `Delete`: deletes the StatefulSet and PVCs.
3. Removes the finalizer; k8s GC removes the CR.

### 5.2 Bootstrap

When `spec.database.initBootstrap` is true and the Operator sees the
StatefulSet reach `Ready`, it runs a one-shot Job using the `mariadb:11`
image that:
- creates the `cim` database if absent,
- runs the cim-server migration on first boot via `RUN_MIGRATIONS=true` set
  on the cim-server Deployment.

The bootstrap Job is owned by the `Cim` CR and is cleaned up after success.

## 6. Key rotation split

Today: `cim-server` runs `KeyRotator::rotate()` in a 60-second
`tokio::spawn` loop, holding the DB pool. We split this into three pieces,
**without** introducing new library crates.

### 6.1 `cim-server` changes

- `bin/main.rs`: remove the `key_rotate()` background task.
- Add `--admin-only` flag (new module `admin::server`):
  - starts a small axum router bound to `127.0.0.1:30051`,
  - skips the full API server bootstrap (no DB pool, no migration),
  - opens its own DB pool on demand for the rotate endpoint,
  - loads `CIM_ADMIN_TOKEN` from disk (mounted Secret) and gates routes
    behind a bearer-token middleware,
  - exposes:
    - `POST /admin/keys/rotate` — calls `KeyRotator::rotate()`, returns
      `{ jwks, last_rotation }` JSON,
    - `GET  /livez` and `GET  /readyz` for Job-side probes.
- Normal server mode (`bin/main.rs`, no flag) continues to read JWKS from
  `/etc/cim/jwks/active.json` (mounted from Secret `cim-server-keys`) and
  reloads on file change via inotify. No DB polling.
- `KeyRotator` itself stays in `crates/cim-server/src/oidc/key.rs` and is
  re-exported as `pub use crate::oidc::key::{KeyRotator, RotationStrategy}`
  from the `cim_server` library (the CLI path uses this re-export via the
  same binary).

### 6.2 CronJob template

```yaml
apiVersion: batch/v1
kind: CronJob
metadata:
  name: cim-key-rotate
spec:
  schedule: "0 2 * * *"
  concurrencyPolicy: Forbid
  successfulJobsHistoryLimit: 3
  failedJobsHistoryLimit: 3
  jobTemplate:
    spec:
      backoffLimit: 3
      template:
        spec:
          restartPolicy: OnFailure
          serviceAccountName: cim-key-rotate
          automountServiceAccountToken: true
          securityContext:
            runAsNonRoot: true
            runAsUser: 65532
            runAsGroup: 65532
            fsGroup: 65532
            seccompProfile: { type: RuntimeDefault }
          containers:
            - name: rotate
              image: cim-server:0.1.0
              imagePullPolicy: IfNotPresent
              command:
                - /bin/sh
                - -c
                - |
                  set -euo pipefail
                  cim-server \
                    --config /etc/cim/server.toml \
                    --admin-only \
                    --admin-bind 127.0.0.1:30051 &
                  SERVER_PID=$!
                  trap 'kill $SERVER_PID 2>/dev/null || true' EXIT
                  for i in $(seq 1 30); do
                    curl -fsS http://127.0.0.1:30051/livez && break
                    sleep 1
                  done
                  JWKS=$(curl -fsS -X POST \
                    -H "Authorization: Bearer ${CIM_ADMIN_TOKEN}" \
                    http://127.0.0.1:30051/admin/keys/rotate)
                  curl -fsS -X POST \
                    -H "Authorization: Bearer ${CIM_OPERATOR_TOKEN}" \
                    -H "Content-Type: application/json" \
                    -d "{\"jwks\": ${JWKS}}" \
                    http://cim-operator.cim-system.svc:9090/v1/keys
              env:
                - name: CIM_ADMIN_TOKEN
                  valueFrom: { secretKeyRef: { name: cim-server-admin, key: token } }
                - name: CIM_OPERATOR_TOKEN
                  valueFrom: { secretKeyRef: { name: cim-key-rotate, key: operator-token } }
              resources:
                requests: { cpu: 100m, memory: 128Mi }
                limits:   { cpu: 500m, memory: 256Mi }
              securityContext:
                allowPrivilegeEscalation: false
                readOnlyRootFilesystem: true
                capabilities: { drop: ["ALL"] }
              volumeMounts:
                - name: config
                  mountPath: /etc/cim
                  readOnly: true
          volumes:
            - name: config
              configMap: { name: cim-server-config }
```

The Job's ServiceAccount `cim-key-rotate` carries a token that the Operator
issues; this token is checked on the Operator's `/v1/keys` endpoint via
TokenReview API (RBAC enforced at the k8s API layer, not in the operator).

### 6.3 Operator webhook `POST /v1/keys`

Bound on `0.0.0.0:9090` inside the cluster; RBAC-protected by the
`ServiceAccount` token of the calling Pod (verified via
`kubernetes.authentication.k8s.io/v1` `TokenReview`). On a valid request:

1. Decode `{ "jwks": "..." }` JSON.
2. Patch the Secret `cim-server-keys` (`data["jwks.json"]`).
3. Update `Cim.status.keyRotation.lastSucceededTime` and `lastJobName`.

If the publish fails, the CronJob Pod exits non-zero; the next scheduled
run will retry, and the in-DB `Keys` row is already updated (the failure is
in publishing the public JWKS to running server Pods).

## 7. CRD registration, RBAC, deployment

### 7.1 Bundle

`crates/cim-operator/dist/operator.yaml` (kustomize-ready, single file):

- `Namespace cim-system`
- `ServiceAccount cim-operator` + `ClusterRole` granting:
  - `apps`: `get,list,watch,create,update,patch,delete` on
    `deployments,statefulsets`
  - `batch`: `get,list,watch,create,update,patch,delete` on `jobs,cronjobs`
  - `core`: `get,list,watch,create,update,patch,delete` on
    `services,secrets,configmaps,persistentvolumeclaims,serviceaccounts,pods`
  - `networking.k8s.io`: `get,list,watch,create,update,patch,delete` on
    `ingresses`
  - `cloud.crochee.io`: `*` on `cims`
  - `policy`: `get,list,watch,create,update,patch,delete` on
    `poddisruptionbudgets`
  - `autoscaling`: `get,list,watch,create,update,patch,delete` on
    `horizontalpodautoscalers`
  - `authentication.k8s.io`: `create` on `tokenreviews`
- `Deployment cim-operator`:
  - replicas: 1, leader-election via `Lease` resource
  - container ports: 9090 (webhook + metrics), single port
  - probes: `/livez`, `/readyz` (checks apiserver + cache synced)
  - env: `OTLP_ENDPOINT`, `RUST_LOG`, `CIM_LOG_DIR`, `OPERATOR_NAMESPACE`
  - resources requests/limits sensible for control plane

### 7.2 CRD YAML

`crates/cim-operator/crds/cloud.crochee.io_cims.yaml` is generated from the
Rust types in `crates/cim-operator/src/crd/cim_deployment.rs` via
`schemars` + a small build script. Generation is part of `make build` so the
YAML stays in sync with code.

### 7.3 Helm chart

`chart/cim-operator/` (new). Templates:

- `templates/operator.yaml` — wraps `dist/operator.yaml` with Helm value
  overrides for image, namespace, log level.
- `templates/crds.yaml` — the generated CRD YAML, applied via
  `helm install --skip-crds` if the operator manages its own CRDs.

The old `chart/cim/` is deleted.

## 8. Code layout

```
crates/cim-operator/
├── Cargo.toml
├── README.md
├── build.rs                       # generate CRD YAML at build time
├── crds/                          # generated YAML CRDs
├── dist/operator.yaml             # bundled install YAML
├── src/
│   ├── main.rs                    # binary entry; config, telemetry, leader-election
│   ├── config.rs                  # operator config
│   ├── error.rs                   # anyhow (anyhow app crate)
│   ├── telemetry.rs               # OTel + Prometheus exporter
│   ├── context.rs                 # OperatorContext (kube::Client, webhook state)
│   ├── webhook.rs                 # axum: /v1/keys, /livez, /readyz, /metrics
│   ├── crd/
│   │   ├── mod.rs
│   │   └── cim_deployment.rs      # Spec, Status, Conditions, ApiResource
│   ├── controllers/
│   │   ├── mod.rs
│   │   ├── cim_deployment.rs      # top-level reconcile + finalizer
│   │   ├── database.rs
│   │   ├── server.rs
│   │   ├── web.rs
│   │   └── key_rotation.rs        # CronJob + one-shot Jobs + status
│   ├── resources/                 # desired-state builders (pure functions)
│   │   ├── mod.rs
│   │   ├── database.rs
│   │   ├── server.rs
│   │   ├── web.rs
│   │   └── key_rotation.rs
│   └── finalizer.rs
└── tests/
    └── integration.rs             # envtest-based

crates/cim-server/src/
├── bin/main.rs                    # remove key_rotate(); add --admin-only
├── admin/                         # new
│   ├── mod.rs                     #   router
│   ├── auth.rs                    #   BearerToken middleware
│   └── keys.rs                    #   POST /keys/rotate, GET /readyz
├── app.rs                         # admin Token mount path
└── oidc/key.rs                    # re-exported as pub from cim_server lib root
```

### 8.1 Workspace dependencies added

In root `Cargo.toml` `[workspace.dependencies]`:

- `kube = { version = "1", features = ["runtime", "derive"] }`
- `k8s-openapi = { version = "0.27", features = ["v1_30"] }` (pinned by kube)
- `schemars = "0.8"`
- `tower = "0.5"`
- `futures-util` already present

New crate `cim-operator` is added to `workspace.members`. `cim-server` lib
re-export is added (no new dep). All version strings follow the project's
`major.minor` rule.

## 9. Error handling, observability, testing

### 9.1 Errors

- `cim-operator` is an app binary → uses `anyhow` per project rules.
- Reconcile failures are surfaced via `Cim.status.conditions` (typed enums).
- Distinguish transient (`Requeue`) vs permanent (`status.phase = Failed`)
  failures.

### 9.2 Tracing

Reuses `cim-telemetry` with the same env-var contract: `OTLP_ENDPOINT`,
`CIM_LOG_DIR`, `RUST_LOG`. The Operator's spans carry `cim.resource =
cloud.crochee.io/v1alpha1/Cim/<name>`.

### 9.3 Metrics

Prometheus text on `/metrics`:

- `cim_operator_reconcile_total{controller,result}`
- `cim_operator_reconcile_duration_seconds{controller}`
- `cim_operator_children_out_of_sync{child_kind}`
- `cim_operator_key_rotation_total{result}`
- `cim_operator_key_rotation_last_success_timestamp`

### 9.4 Tests

Per project rule (no full workspace `cargo test`), tests are run per crate:

- `cargo test -p cim-operator` — unit tests on desired-state builders and
  diff helpers.
- `cargo test -p cim-operator --features envtest` — runs `kube-apiserver`
  + `etcd` binaries, applies a sample `Cim`, asserts that all expected
  child resources appear, mutates the CR, asserts rollforward, deletes the
  CR and asserts cascading delete.
- `cargo test -p cim-server` — adds unit tests for admin bearer auth
  middleware and the JWKS file-watch reload behavior.
- `cargo test -p cim-server --features http,axum` — wire test that boots
  admin mode, calls `/admin/keys/rotate`, asserts DB row update.

## 10. Migration / compatibility

The change is **not backwards-compatible** by design:

- `k8s/server.yaml`, `k8s/web.yaml`, `k8s/config.yaml`,
  `k8s/secret.example.yaml` are deleted.
- `chart/cim/` is deleted.
- A new `k8s/samples/cim.yaml` is added as a sample `Cim` CR.
- README's "Quick start" / "Deployment" sections are rewritten to use the
  operator flow.
- `cim-server` loses its in-process rotation loop. DB keys persisted by the
  old loop are picked up unchanged on first run of the new path (no key
  material is generated twice).

No compat shims or deprecation warnings — clean cutover.

## 11. Open questions

None at design time. Implementation questions will be raised in the plan.

## 12. Out of scope (future work)

- Multi-region failover (`replicas: 3` + replication).
- Backup CronJob that calls `mariadb-dump` to S3.
- Prometheus `ServiceMonitor` + Grafana dashboard JSON.
- Helm-managed CRDs (vs the bundled YAML).
- Cluster-scoped mode.
