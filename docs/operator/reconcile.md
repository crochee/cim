# cim-operator Reconcile Design

Date: 2026-08-23
Status: Adopted (supersedes earlier 5-state design in
`docs/superpowers/specs/2026-08-23-cim-operator-design.md` §5.3.3)

This document captures the **final** reconcile design after the
adversarial review. It reflects these key changes from the original
spec:

1. **Deployment** for `cim-server` (not a hand-rolled pod pool).
2. **conditions[]-driven** status model (no explicit 5-state
   `RollingState` enum).
3. **mariadb-dump / restore** for schema recovery (not
   `Migrator::undo`).
4. **Root CA private key never leaves the operator** (root + intermediate
   separated).
5. **Architecture 3 (revised)**: migrations are **owned entirely by
   `cim-server`** — the `.sql` set is baked into the server image
   and every replica applies `sqlx::migrate` at startup before
   binding listeners (`RUN_MIGRATIONS` defaults on). There is no
   `migrate up` subcommand, no one-shot migrate Job, and no
   migration ConfigMap; the operator renders no migration child.
   Database backup / restore runs the **official `mariadb` image**
   (`mariadb-dump` / `mariadb`) against the `<cr>-db-backup` PVC —
   the operator reconciles a nightly `mariadb-dump` CronJob into
   that PVC (`spec.database.backupSchedule`, default `0 2 * * *`);
   signing-key rotation runs **in-process**
   inside `cim-server` (a periodic task that rotates the `Keys` row;
   the server reads it through a 10-minute TTL cache with an
   unknown-`kid` reload fallback) and has no CLI form. The operator
   owns no rotation code and no `/v1/keys` webhook.

The companion spec at
`docs/superpowers/specs/2026-08-23-cim-operator-design.md` describes
the overall Operator architecture and the original spec. This document
focuses on the reconcile pipeline, state model, migration lifecycle,
key rotation lifecycle, and TLS lifecycle.

## 1. Scope and decision log

| Decision | Resolution | Rationale |
| --- | --- | --- |
| TLS issuance | Operator-built **EC P-256** root CA + intermediate, stored in `<cr.name>-web-root-ca` (root) and `<cr.name>-web-tls` (intermediate) | Mirrors `kubeadm` and `etcd-operator`. Root key never leaves the operator. |
| Pod rolling | Use **Deployment** with `cim.crochee.io/role=server` label; a single template serves both the migration and steady-state phases (migrations run at startup) | Re-enables `autoscaling`, `PodDisruptionBudget`, `kubectl rollout`. The original `RollingState` machine became the price of bypassing these for no real benefit. |
| Status model | Use **`conditions[]`** (`DatabaseReady`, `ServerReady`, `WebReady`, `CertificateReady`, `CAInitialized`) plus `phase` | Aligns with cert-manager, Crossplane, Knative. A 5-state `RollingState` was too implementation-specific. |
| Schema recovery | **forward-only migrations + manual `mariadb-dump` restore** from the `<cr>-db-backup` PVC | `Migrator::undo` cannot reliably reverse partial DDL in InnoDB; `mariadb-dump` is a battle-tested restore path. The operator does not orchestrate the restore in-process. |
| Migrate driver | **`cim-server` startup** — the `.sql` set is baked into the server image and every replica applies `sqlx::migrate` before binding listeners (`RUN_MIGRATIONS` defaults on) | One code path for local dev and the cluster; a pod is only Ready after its migrations finished, so Deployment readiness doubles as the migration signal. sqlx's checksum validation in `_cim_migrations` guards against dirty/diverged history. No operator migration child exists. |
| Key rotation driver | In-process periodic task inside `cim-server` (`spawn_key_rotation`), running on **every replica**: every 60s it re-reads `Keys.next_rotation` from the store and, when due, rotates the row. There is no CLI and no CronJob; to rotate immediately, set `key.next_rotation` in the past and any replica's loop picks it up within 60s. | `cim-server` owns the `Keys` writes, and every mint/verify reads the row through a TTL cache that force-reloads on an unknown `kid` — so a rotation propagates to signing/verification within one cache TTL and never requires an operator webhook. The `next_rotation` re-read guard makes the per-replica loops safe: only the first replica to observe a due row writes. |

## 2. CR additions

The following fields extend `spec` in `Cim` (apiVersion
`cloud.crochee.io/v1alpha1`):

```yaml
spec:
  web:
    tls:
      mode: OperatorManaged             # OperatorManaged | External
      intermediateCertValiditySeconds: 7776000   # 90d
      renewBeforeSeconds: 2592000                # 30d
      commonName: ""                            # empty = ingress.host
      sans: []                                  # additional SANs
  database:
    # No `migration` spec: migrations are owned by the cim-server
    # image (baked `.sql` set applied at startup).
  server:
    podManagementPolicy: OrderedReady  # OrderedReady | Parallel
```

The `status` field gains:

```yaml
status:
  conditions:
    - type: CAInitialized
      status: "True"
      reason: RootCASecretCreated
      lastTransitionTime: ...
    - type: CertificateReady
      status: "True"
      reason: IntermediateIssued
      message: "renews at 2026-11-21T00:00:00Z"
    # DatabaseReady / ServerReady / WebReady unchanged. There is no
    # MigrationReady condition — migrations are a startup phase of
    # the cim-server Deployment, so ServerReady already implies the
    # schema is migrated.
  database:
    backupPVC: cim-db-backup            # provisioned for mariadb-dump backup
```

The previously proposed `status.server.rollingState` is **removed**.

## 3. Reconcile pipeline

```rust
async fn reconcile_cim(cim: Arc<Cim>, ctx: Arc<Ctx>) -> Result<Action> {
    if cim.is_being_deleted() { return run_finalizer(cim).await; }
    ensure_finalizer(cim).await?;

    // Phase 1: foundations (order-sensitive)
    reconcile_root_ca_secret(cim).await?;        // §5
    reconcile_intermediate_tls(cim).await?;       // §5, renew or issue
    reconcile_db_config(cim).await?;              // §6
    reconcile_db_sts(cim).await?;                 // §6
    reconcile_db_service(cim).await?;
    reconcile_db_pvc(cim).await?;
    reconcile_db_backup_pvc(cim).await?;          // §6 (mariadb-dump target)
    reconcile_db_backup_cronjob(cim).await?;      // §6 (nightly mariadb-dump into -db-backup)
    reconcile_db_bootstrap_job(cim).await?;       // spec §5.2

    // Phase 2: server (Deployment, see §4). Migrations are NOT a
    // child: the server image applies sqlx::migrate at startup.
    reconcile_server_deployment(cim).await?;      // §4 / §10
    reconcile_server_service(cim).await?;
    reconcile_server_config(cim).await?;          // toml
    reconcile_server_secret(cim).await?;
    reconcile_server_hpa(cim).await?;
    reconcile_server_pdb(cim).await?;

    // Phase 3: web (uses intermediate TLS)
    reconcile_web_config(cim).await?;
    reconcile_web_deployment(cim).await?;          // still Deployment per spec §3
    reconcile_web_service(cim).await?;
    reconcile_web_ingress(cim).await?;

    refresh_status(cim).await;
    Ok(Action::requeue(Duration::from_secs(30)))
}
```

Phase 1 is sequential. Phases 2–3 may `tokio::try_join!` against each
other; each sub-reconciler writes its own conditions and a final
`refresh_status` aggregates the overall `phase`.

> **Key rotation is not reconciled by the operator.** Signing-key
> rotation runs in-process inside `cim-server` (see §9.8) — the
> operator renders no CronJob, no `/v1/keys` webhook, and no
> `KeyRotationConfigured` condition.

## 4. Server Deployment model (not a hand-rolled pod pool)

The Operator reconciles a `Deployment` for `cim-server`. There is a
single pod-template flavor — migrations are part of startup, not a
special mode:

| Aspect | Value |
| --- | --- |
| `RUN_MIGRATIONS` env | **not set** — the binary default is on; the image also sets `CIM_MIGRATIONS_DIR` to the baked-in `.sql` dir |
| `migrations` volume | none — the `.sql` set is baked into the server image at `/usr/local/share/cim/migrations` (see Dockerfile.server) |
| pod label `cim.crochee.io/role` | always `server` — the Service selector never matches anything else |

The Service selector is fixed at `cim.crochee.io/role: server`; there
is no `server-migrate` role because the migrating pod **is** a
serving pod — it simply is not Ready until `sqlx::migrate` finished
and the listener bound.

The Deployment has:

```yaml
spec:
  replicas: <desired>
  strategy:
    type: RollingUpdate
    rollingUpdate:
      maxSurge: 1
      maxUnavailable: 0
  template:
    metadata:
      labels:
        cim.crochee.io/role: server          # Service selector
      annotations:
        cim.crochee.io/config-hash: "<sha>"  # rolling trigger
    spec:
      initContainers:
        - name: wait-for-db                   # mariadb:11 /dev/tcp probe of cim-db:3306
      containers:
        - name: server
          env:
            - { name: DATABASE_URL, valueFrom: ... }  # root Secret `url` key
          # RUN_MIGRATIONS / CIM_MIGRATIONS_DIR come from the image
          # ENV; no migrations volume — the `.sql` set is baked in.
```

The startup sequence inside the container is
`wait-for-db → connect → migrate → bind axum → serve`; the binary
handles `RUN_MIGRATIONS` itself at startup.

### 4.1 Why Deployment

- `HorizontalPodAutoscaler` and `PodDisruptionBudget` work without
  further glue.
- `kubectl rollout status` / `rollout undo` / `rollout history` work
  out of the box.
- The original spec listed `spec.server.autoscaling` and
  `spec.server.pdbMinAvailable`. A hand-rolled pod pool would have
  silently broken both. The Deployment preserves them.

### 4.2 Stateless and highly available

`cim-server` is a stateless, horizontally-scalable workload; every
replica is interchangeable and the Deployment may run `replicas > 1`:

- **No per-replica session state.** The OIDC login round-trip
  (`/authorize` → `/login` → `/login/callback` → `/token`) persists
  its pending request in the shared `auth_request` table, keyed by
  the `state` the `cim_oidc_state` cookie carries. A browser that
  GETs `/login` on replica A can POST `/login/callback` to replica B.
- **Loose in-process protocol caches.** Every mint and verify reads
  the `Keys` row through a 10-minute TTL cache and force-reloads it on
  an unknown `kid`; the OP audience resolves the self provider row
  through a 60-second TTL cache (see `app.rs`). All of it is
  reconstructible from the DB — the only cross-replica state is the
  remote-IdP JWKS network cache, so replicas need no coordination.
  Audit events are written synchronously to the DB; there is no
  in-process audit queue.
- **Replica-safe key rotation.** Every replica runs
  `spawn_key_rotation`; the loop re-reads `Keys.next_rotation`
  directly from the store and rotates under a re-read guard, so only
  the first replica to observe a due row writes and the others skip
  (§9.8). No leader election, no operator webhook.
- **Migrations run before serving, per replica.** Every replica
  applies `sqlx::migrate` at startup before binding listeners, and a
  pod is not Ready until that finished. `maxUnavailable: 0` keeps
  the old replicas serving while the rolled pods migrate, so DDL
  never races a joining replica.
- **No session affinity.** `cim-web` and the operator Service need no
  `sessionAffinity` / sticky sessions — state lives in the shared
  database, not in the process.

## 5. Root CA and intermediate certificate

### 5.1 Root CA Secret (operator-internal)

```
Secret: <cr.name>-web-root-ca     (Opaque, ownerRef → Cim)
metadata:
  annotations:
    cim.crochee.io/ca-serial: "1"
data:
  tls.crt: <root cert PEM>        # 10y EC P-256 self-signed
  tls.key: <root key PEM>         # never mounted into a Pod
  ca.crt:  <root cert PEM>        # duplicate for downstream tooling
  serial: "<next serial uint64>"  # monotonic counter, atomic increment
```

Rules:

- Created on first reconcile if absent.
- `data.tls.key` is **never** referenced by any Pod volume; it stays in
  the operator process.
- `metadata.annotations["cim.crochee.io/ca-serial"]` is the operator's
  record of the next serial; serves as a fencing token across leader
  election restarts.

### 5.2 Intermediate certificate (Pod-mounted)

```
Secret: <cr.name>-web-tls         (kubernetes.io/tls, ownerRef → Cim)
data:
  tls.crt:  <intermediate cert>
  tls.key:  <intermediate key>
not_after: "2026-11-21T00:00:00Z"   # tracked via annotation
```

Reconciler logic:

```
if (Secret missing) or (now > not_after - renewBeforeSeconds):
    issue new intermediate signed by root CA
    patch Secret (resourceVersion bumps naturally)
    emit event CertificateRenewed
    annotate Deployment template cim.crochee.io/tls-version=<new serial>
        → triggers web Deployment rolling restart so nginx reloads certs
```

### 5.3 Pod mount

```yaml
volumes:
  - name: tls
    secret:
      secretName: <cr.name>-web-tls
      defaultMode: 0o444
containers:
  - name: web
    volumeMounts:
      - { name: tls, mountPath: /etc/cim/tls, readOnly: true }
```

### 5.4 Trust chain delivery (optional, post-v1alpha1)

The Operator may expose a ConfigMap `<cr.name>-web-ca-bundle` containing
the root `ca.crt` so users can install it in their browsers. Not in
v1alpha1 scope.

## 6. Database StatefulSet

Reuses spec §5.0 design. New child resource:

```
PersistentVolumeClaim: <cr.name>-db-backup
  accessModes: [ReadWriteOnce]
  resources: { requests: { storage: 10Gi } }   # defaults; CRD-overridable
  storageClassName: <spec.database.storageClassName>
```

Used to hold `mariadb-dump` backups. The operator reconciles a
backup **CronJob** (`<cr.name>-db-backup`) that runs the official
`mariadb` image (`mariadb-dump --databases cim`) into this PVC on
`spec.database.backupSchedule` (default `0 2 * * *`, daily at
02:00), with `concurrencyPolicy: Forbid`, `restartPolicy: OnFailure`
and a 7-job history limit (`spec.database.backupHistoryLimit`).
Backups are also the source for the manual pre-migration snapshot in
§9.2; restores remain a human decision and are not orchestrated by
this operator in-process.

## 7. Migrations (owned by cim-server, no operator child)

There is **no migration ConfigMap, no migration Job, and no
`migrate up` subcommand.** The `.sql` set lives in the
`cim-storage` crate and is baked into the server image at
`/usr/local/share/cim/migrations` (Dockerfile.server); the image
sets `CIM_MIGRATIONS_DIR` and `RUN_MIGRATIONS` defaults on.

## 8. Migration lifecycle (no `RollingState`)

Migrations are a **startup phase of the cim-server Deployment**,
not a separately-reconciled child. The operator only guarantees
ordering (the `wait-for-db` init container) and surfaces readiness
(the Deployment's readiness gates on the migrated schema).

### 8.1 What happens on deploy / upgrade

```
wait-for-db (init container, /dev/tcp probe of cim-db:3306)
  → connect (DATABASE_URL from the <cr.name>-db-root Secret `url` key)
  → sqlx::migrate::run against the image-baked CIM_MIGRATIONS_DIR
  → bind axum listeners → Ready
```

Because a pod only becomes Ready after its migrations finished, the
Deployment's rollout progress **is** the migration progress:

- a server image tag bump (new `.sql` set) rolls the Deployment
  (`maxUnavailable: 0`, old replicas keep serving while the new
  ones migrate);
- sqlx's checksum validation inside `_cim_migrations` rejects any
  dirty or diverged history — the pod exits non-zero and
  CrashLoopBackOffs instead of half-applying DDL.

There is no `migrate up` subcommand, no one-shot Job, no dedicated
migrate ServiceAccount; the operator never spawns a migrate pod
separate from the serving Deployment.

### 8.2 Completion signal

There is **no `MigrationReady` condition and no
`status.database.migratedVersion`** — they were removed because the
migration is indistinguishable from server readiness. The migration
has "completed" when the server Deployment is ready
(`ServerReady=True`): by construction, every ready pod applied the
image-baked `sqlx::migrate` set before binding its listener.

### 8.3 Steady state

After convergence the rolled pods are ordinary
`cim.crochee.io/role=server` replicas that already applied the new
schema before serving. Old replicas are drained by the Deployment
controller; there is no operator-managed rollback of the template.

### 8.4 Single Secret lifecycle for the database

One operator-managed Secret backs the database — the root
credentials Secret `<cr.name>-db-root`. The Secret holds two
keys: `password` (raw root password) and `url` (the runtime
`mysql://root:<pwd>@…/cim` DSN). The StatefulSet, the PVC, and
every workload reading the DSN share one lifetime — all
operator-managed and GC'd together when the `Cim` CR is
removed, so the password never drifts.

The cim-db StatefulSet renders the following env:

| Env | Source | Effect on first boot |
| --- | --- | --- |
| `MARIADB_ROOT_PASSWORD` | Secret `password` key | sets root@localhost + root@% (entry-point uses `MARIADB_ROOT_HOST=%`) |
| `MARIADB_ROOT_HOST` | `%` (literal) | root accepts TCP from cim-server / migrate / key-rotation Pods |
| `MARIADB_USER` | `cim` (literal) | provision a non-privileged `cim` account on the database |
| `MARIADB_USER_HOST` | `%` (literal) | `cim@%` accepts TCP from any runtime Pod |
| `MARIADB_PASSWORD` | Secret `password` key (same as root) | password for `cim@%` |
| `MARIADB_DATABASE` | `cim` (literal) | `CREATE DATABASE IF NOT EXISTS cim` |

The entry-point script on a fresh PVC:

1. `CREATE USER 'root'@'%' IDENTIFIED BY '<root password>'`
2. `GRANT ALL ON *.* TO 'root'@'%' WITH GRANT OPTION`
3. `CREATE USER 'cim'@'%' IDENTIFIED BY '<cim password>'`
4. `GRANT ALL ON \`cim\`.* TO 'cim'@'%'`

Both passwords come from the same Secret (`password` key), so
rotating the Secret rotates both accounts together. When the
PVC persists across reconciles (a normal case — see
[reconcile §6 retention]()), the entry-point skips user
creation; the password injected via `MARIADB_PASSWORD` /
`MARIADB_ROOT_PASSWORD` must match whatever the entry-point
originally used. Because the Secret + PVC share one lifetime
in the operator, this is always true: the Secret is never
recreated while the PVC exists.

Override via `spec.database.rootPasswordSecretRef` to bring
your own Secret (e.g. one sealed by an external KMS). When
overridden, the operator does **not** GC your Secret and does
not own its lifecycle — your CR reconciliation story owns it.


## 9. Failure handling

### 9.1 What failure looks like

With startup migrations there is no Job status to read — a failed
migration is a pod that never converges:

- the rolled pods exit non-zero during startup (connect failure, or
  sqlx rejected a dirty / diverged `_cim_migrations` history) and
  enter CrashLoopBackOff;
- `ServerReady=False` (Deployment not ready) surfaces it;
- `kubectl rollout status deployment/<cr>-server` hangs;
  `kubectl logs` on a new pod shows the sqlx error.

### 9.2 Recovery (manual, mariadb image)

The operator deliberately does **not** orchestrate a rollback —
half-applied DDL recovery is a human decision. The recovery path
uses the official `mariadb` image against the provisioned
`<cr.name>-db-backup` PVC:

1. **Backup** (before any risky migration): a nightly dump is taken
   automatically by the operator's backup CronJob (§6); for an
   ad-hoc pre-migration snapshot, run manually:

   ```
   kubectl -n cim-system run db-backup --rm -it --restart=Never \
     --image=mariadb:11 --overrides='<spec mounting the -db-backup PVC>' \
     -- bash -c 'mariadb-dump --protocol=tcp -h cim-db -u root -p"$PW" cim \
                 > /backup/pre-migrate.sql'
   ```

2. **Restore** (after a failed migration):

   ```
   kubectl ... -- bash -c 'mariadb --protocol=tcp -h cim-db -u root -p"$PW" cim \
                            < /backup/pre-migrate.sql'
   ```

3. Roll the server image tag back to the previous good tag (the
   previous `.sql` set) and let the Deployment roll to it.

The last known-good schema is implied by the last known-good server
image tag; there is no `migratedVersion` bookkeeping to preserve.

## 10. Conditions taxonomy

The final `status.conditions[]` set:

| Type | When True | When False |
| --- | --- | --- |
| `CAInitialized` | root CA Secret exists and is non-empty | not yet created |
| `CertificateReady` | intermediate Secret is fresh (`now < not_after`) | expired or missing |
| `DatabaseReady` | StatefulSet readyReplicas == replicas, bootstrap done | not ready / bootstrap pending |
| `ServerReady` | Deployment readyReplicas == replicas, `/readyz` 200 | not ready |
| `WebReady` | Deployment readyReplicas == replicas, ingress admitted | not ready |

Migrations deliberately have **no condition**: they are a startup
phase of the cim-server Deployment, so `ServerReady` already
implies the schema is migrated. Key rotation also has **no
condition**: it runs in-process inside `cim-server` and never
touches the operator (§9.8).

`status.phase` aggregation:

- `Ready` — all conditions True
- `Reconciling` — at least one condition is `Unknown` (in flight)
- `Degraded` — at least one condition `False` but recoverable
- `Failed` — at least one condition `False` with reason that requires
  human action

### 9.8 Key rotation (in-process, no operator involvement)

Signing-key rotation is owned entirely by `cim-server`. A periodic
task (`crates/cim-server/src/services/key.rs` →
`spawn_key_rotation`) wakes every 60s and re-reads the `Keys` row
from the store. When `Keys.next_rotation <= now` it rotates the row
(mints a new RSA-2048 signing key, prepends the fresh public key to
`verification_keys` with a 7-day grace, prunes expired verification
keys, advances `next_rotation` by `ROTATION_FREQUENCY_SECS` = 1 day).
The server reads the `Keys` row through a process-local TTL cache
(`token/tokenx.rs`, 10 minutes) and reloads it on demand when a token
carries an unknown `kid` — so the rotated key signs from the next
operation on any replica, with the cache window closed by the
unknown-`kid` fallback.

The atomicity boundary is the **DB row write** over `Keys`. The
`next_rotation` re-read guard makes the per-replica loops safe:

| Driver | Behavior |
| --- | --- |
| each replica's in-process loop | races under the guard; the first to observe `next_rotation <= now` writes the rotated row, the others skip |

An immediate (out-of-schedule) rotation is forced by aging the row —
no CLI, no operator involvement:

```
kubectl -n cim-system exec sts/cim-db -- \
  mariadb -u... -p... cim -e "UPDATE \`key\` SET next_rotation=1"
# any replica's loop rotates within 60s; verify the JWKS kid changed
```

Failure modes:

| Failure | Outcome | Auto-retry |
| --- | --- | --- |
| DB read fails (connection) | loop logs a warning and continues; no rotation | next 60s tick |
| DB write fails (connection, lock) | `next_rotation` unchanged (still in the past); signing continues with the current key | next 60s tick |

Rotation propagates to the outside world via the **JWKS endpoint**,
which advertises every verification key still inside its grace
window — RPs can verify tokens minted before and after the rotation.
No k8s Secret, no operator webhook, no status writes on the `Cim` CR.

## 11. OwnerReferences and GC

| Resource | ownerRef | Created by operator | Notes |
| --- | --- | --- | --- |
| `<cr.name>-web-root-ca` | yes | yes | immutable; recreate = break chain |
| `<cr.name>-web-tls` | yes | yes | renew creates new content, not new Secret |
| `<cr.name>-db` StatefulSet | yes | yes | detached from GC on `retentionPolicy=Retain`; explicitly deleted on `Delete` |
| `<cr.name>-db` data PVC (`data-<cr.name>-db-0`) | via STS | STS controller | survives on `retentionPolicy=Retain` (detached together with the STS) |
| `<cr.name>-db-backup` PVC | yes | yes | survives only on `retentionPolicy=Retain` |
| `<cr.name>-db-backup` CronJob | yes | yes | nightly `mariadb-dump` into the backup PVC (§6) |
| `<cr.name>-db-pdb` | yes | yes | `minAvailable: 1`; GC'd with the CR |
| `<cr.name>-db-root` Secret | yes | yes (unless `rootPasswordSecretRef`) | Bootstrap password + runtime DSN; shared lifetime with the StatefulSet PVC and every workload reading the DSN. On `retentionPolicy=Retain` the Secret is GC'd with the CR — export the password before deleting the CR if you need to reattach the retained database |
| `cim-server` Deployment / Service / ConfigMap | yes | yes | |
| `cim-web` Deployment / Service / Ingress / ConfigMap | yes | yes | |

All resource names are prefixed with `<cr.name>-` to avoid collisions
when multiple `Cim` CRs share a namespace.

## 12. Observability

### 12.1 Metrics (Prometheus, `/metrics`)

```
cim_operator_ca_init_total{result}
cim_operator_cert_renew_total{result, cr}
cim_operator_reconcile_total{controller, result}     # existing
cim_operator_reconcile_duration_seconds{controller}  # existing
cim_operator_children_out_of_sync{child_kind, cr}    # existing
```

### 12.2 Events

Emitted on the `Cim` resource via the Kubernetes events API:

- `Normal CAInitialized`
- `Normal CertificateRenewed`
- `Normal CimCreated`
- `Normal AllChildrenReady`

### 12.3 Tracing

Reuses `cim-telemetry` per spec §9.2. Spans carry:

- `cim.resource = cloud.crochee.io/v1alpha1/Cim/<name>`
- `cim.controller = server | web | key_rotation`

## 14. CRD schema validation

```yaml
spec:
  web:
    tls:
      mode: enum { OperatorManaged, External }
      intermediateCertValiditySeconds: integer, 3600..31536000
      renewBeforeSeconds: integer, 0..31536000
      commonName: string, max 253
      sans: array<string>, max 64 entries
  database:
    # Operator-managed default `<cr.name>-db-root`. Override
    # to bring your own Secret; when overridden the operator
    # does NOT own the Secret's lifecycle.
    rootPasswordSecretRef: { name: string, key: "password"|"url" }
    # replicas > 1 is REJECTED at reconcile (split-brain MariaDB);
    # keep replicas: 1.
    backupSchedule: cron string, default "0 2 * * *"
    backupHistoryLimit: integer, default 7
  server:
    podManagementPolicy: enum { OrderedReady, Parallel }
    tag: pattern '^[a-zA-Z0-9._-]{1,128}$'  # rejects "latest" and empty
```

There is no `spec.database.migration` schema — migrations are owned
by the `cim-server` image.

## 15. Test matrix

| Test | Command | Covers |
| --- | --- | --- |
| Unit | `cargo test -p cim-operator` | desired-state builders, condition aggregation, hash computation |
| Unit | `cargo test -p cim-server` | admin bearer auth, RUN_MIGRATIONS toggle, jwks file watch |
| Unit | `cargo test -p cim-storage` | Migrator::new, pool + runtime migration |
| envtest | `cargo test -p cim-operator --features envtest` | full pipeline: bootstrap → server ready → web ready |
| envtest | same | CA init → cert issuance → cim-web Pod ready → Ingress admitted |
| envtest | same | certificate renew before expiry → web rolling restart |
| wire | `cargo test -p cim-server --features http,axum` | `/admin/keys/rotate`, `/admin/migrations/applied` |

## 16. Migration from v0 static manifests

There is **no** automatic takeover. The operator only reconciles
resources that carry `ownerRef → <Cim CR>`. Pre-existing
`k8s/server.yaml`, `k8s/web.yaml`, `k8s/config.yaml`,
`k8s/secret.example.yaml` and `chart/cim/` artifacts must be
`kubectl delete`d before the operator is installed. The operator
emits a `Warning OrphanDetected` event when it sees untagged
resources of the same name in its namespace, but does **not** adopt
them.

## 17. Future work (out of scope for v1alpha1)

- Multi-region failover (`replicas: 3` + MariaDB GTID replication).
- Off-site backup: push the nightly `mariadb-dump` (currently
  written to the local `<cr>-db-backup` PVC by the operator's backup
  CronJob, §6) to S3.
- `ServiceMonitor` and Grafana dashboard JSON.
- Helm-managed CRDs.
- Cluster-scoped mode.
- `expand-contract` schema-change workflow (vs forward-only).
