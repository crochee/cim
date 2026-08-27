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
3. **mariadb-dump / restore** for migration rollback (not
   `Migrator::undo`).
4. **Root CA private key never leaves the operator** (root + intermediate
   separated).
5. **Architecture 2**: a single `cim-ops` CLI image handles `migrate`,
   `keys rotate`, `keys publish`, `db dump`, `db restore`. Migration
   runs as a `Job` invoking `cim-ops`; key rotation is driven by a
   `CronJob` invoking `cim-ops` and the operator's `/v1/keys`
   webhook. `cim-server` carries zero rotation/migrate code.

The companion spec at
`docs/superpowers/specs/2026-08-23-cim-operator-design.md` describes
the overall Operator architecture and the original spec. This document
focuses on the reconcile pipeline, state model, migration lifecycle,
key rotation lifecycle, and TLS lifecycle.

## 1. Scope and decision log

| Decision | Resolution | Rationale |
| --- | --- | --- |
| TLS issuance | Operator-built **EC P-256** root CA + intermediate, stored in `<cr.name>-web-root-ca` (root) and `<cr.name>-web-tls` (intermediate) | Mirrors `kubeadm` and `etcd-operator`. Root key never leaves the operator. |
| Pod rolling | Use **Deployment** with `cim.crochee.io/role=server` label; intermediate migrate pods use a different label so the Service selector naturally excludes them | Re-enables `autoscaling`, `PodDisruptionBudget`, `kubectl rollout`. The original `RollingState` machine became the price of bypassing these for no real benefit. |
| Status model | Use **`conditions[]`** (`DatabaseReady`, `ServerReady`, `WebReady`, `KeyRotationConfigured`, `MigrationReady`, `CertificateReady`, `CAInitialized`) plus `phase` | Aligns with cert-manager, Crossplane, Knative. A 5-state `RollingState` was too implementation-specific. |
| Migration rollback | **forward-only migrations + mariadb-dump / restore** when `autoRollback: true` AND `destructive: true` | `Migrator::undo` cannot reliably reverse partial DDL in InnoDB; `mariadb-dump` is a battle-tested restore path. Both flags are off by default. |
| Migrate pre-check | `cim-ops migrate up` validates `_cim_migrations` table existence, version monotonicity, and dir/file completeness **before** running `Migrator::run` | Catches dirty state, mismatched dir, and missing files at the CLI boundary rather than half-applied DDL in InnoDB. Pre-check failure exits non-zero without touching the schema. |
| Key rotation driver | K8s `CronJob` runs a one-shot `cim-ops` Pod: `cim-ops keys rotate` (DB write) → `cim-ops keys publish` (HTTP to operator `/v1/keys`); the two stages are decoupled and a publish failure does **not** roll back the DB. | `cim-server` carries zero rotation code. The CronJob is the only driver; `cim-ops` is a single-image CLI for migrate + rotate. `KeyRotator::rotate()` is a business-domain operation on the `Keys` table — its atomicity boundary is the DB transaction, not a two-phase commit with k8s. |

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
    migration:
      autoRollback: false            # default false (avoids accidental destructive ops)
      destructive: false             # second-stage guard; required for restore
      attemptsBeforeFailing: 1       # Job's backoffLimit; pre-check skips retries
      timeoutSeconds: 300            # Job's activeDeadlineSeconds
      schedulingWindowSeconds: 0     # 0 = any time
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
    - type: MigrationReady
      status: "True"
      reason: UpToDate
      message: "migratedVersion=20260824000001"
    # DatabaseReady / ServerReady / WebReady / KeyRotationConfigured unchanged
  database:
    migrateVersion: "20260824000001"     # currently-mounted CM annotation
    migratedVersion: "20260824000001"   # last successful migration
    migrationInProgress: false
    lastMigrationError:                 # populated on failure
      code: ""
      message: ""
      attemptPod: ""
      timestamp: ""
    backupPVC: cim-db-backup            # referenced by rollback path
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
    reconcile_db_backup_pvc(cim).await?;          // §7
    reconcile_db_bootstrap_job(cim).await?;       // spec §5.2
    reconcile_migrate_cm(cim).await?;             // §8

    // Phase 2: server (Deployment, see §4)
    let migration = reconcile_migration(cim).await?;   // §9
    reconcile_server_deployment(cim, &migration).await?;  // §10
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

    // Phase 4: key rotation
    reconcile_key_rotation_cron(cim).await?;

    refresh_status(cim, &migration).await;
    Ok(Action::requeue(Duration::from_secs(30)))
}
```

Phase 1 is sequential. Phases 2–4 may `tokio::try_join!` against each
other; each sub-reconciler writes its own conditions and a final
`refresh_status` aggregates the overall `phase`.

## 4. Server Deployment model (not a hand-rolled pod pool)

The Operator reconciles a `Deployment` for `cim-server`. There are two
flavors of pod template that the Operator toggles by writing the
**same** Deployment with different pod-template fields:

| Variant | When | `RUN_MIGRATIONS` env | `migrations` volume | pod label `cim.crochee.io/role` |
| --- | --- | --- | --- | --- |
| idle | default (no migration in flight) | `false` | not mounted | `server` |
| migrate | a CM `migrate-version` change is detected | `true` | `cim-migrate-files` mounted at `/etc/cim/migrations` | `server-migrate` |

The Service selector is fixed at `cim.crochee.io/role: server` and
**never** matches `server-migrate`. This keeps the migrating Pod from
receiving traffic without the Operator having to delete it manually.

The Deployment has:

```yaml
spec:
  replicas: <desired>             # 1 during migration, original value after
  strategy:
    type: RollingUpdate
    rollingUpdate:
      maxSurge: 0
      maxUnavailable: 1
  template:
    metadata:
      labels:
        cim.crochee.io/role: server          # Service selector
        # `server-migrate` is added by the Operator during migration; the
        # Deployment selector matches both during the transition.
      annotations:
        cim.crochee.io/config-hash: "<sha>"  # rolling trigger
        cim.crochee.io/migrate-version: "<v>" # currently-mounted migration
    spec:
      containers:
        - name: server
          env:
            - { name: RUN_MIGRATIONS, value: "false" }   # patched during migration
          # `migrations` volume + volumeMount added during migration only
```

The Operator never injects initContainers; the binary handles
`RUN_MIGRATIONS` itself at startup.

### 4.1 Why Deployment

- `HorizontalPodAutoscaler` and `PodDisruptionBudget` work without
  further glue.
- `kubectl rollout status` / `rollout undo` / `rollout history` work
  out of the box.
- The original spec listed `spec.server.autoscaling` and
  `spec.server.pdbMinAvailable`. A hand-rolled pod pool would have
  silently broken both. The Deployment preserves them.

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

Used by the rollback path (§9.5).

## 7. Migration ConfigMap

```
ConfigMap: <cr.name>-cim-migrate-files
metadata:
  annotations:
    cim.crochee.io/migrate-version: "20260824000001"
data:
  20260823000001_init.up.sql: |
    CREATE TABLE ...
  20260824000001_add_col.up.sql: |
    ALTER TABLE ...
```

- `cim.crochee.io/migrate-version` is a `YYYYMMDDhhmmssNN` string,
  monotonically increasing.
- The Operator renders data from its embedded migrations unless
  `spec.database.migration.sourceConfigMapRef` overrides.
- After a successful rollback (§9.5 step 6) the Operator rewrites this
  annotation back to `status.database.migratedVersion` so the next
  reconcile does not re-trigger the same migration.

## 8. Migration lifecycle (no `RollingState`)

The migration state is described entirely by `status.conditions` and
`status.database.*`. There is no 5-state enum.

### 8.1 Detection

```
cm_version := cim-migrate-files.metadata.annotations["cim.crochee.io/migrate-version"]
migrated   := status.database.migratedVersion
if cm_version == migrated:
    # nothing to do; condition MigrationReady=True
else:
    # migration needed; render migrate pod
```

### 8.2 Migrate Job (cim-ops)

The Operator renders a one-shot `Job` running the `cim-ops` image.
`cim-server` carries no migrate code; the migration is a pure
side-effect via the `cim-ops` CLI:

```yaml
apiVersion: batch/v1
kind: Job
metadata:
  name: <cr.name>-migrate-<cm-version>
  ownerReferences: [{ ...cim... }]
spec:
  backoffLimit: 0              # pre-check or DDL failure → do not retry
  ttlSecondsAfterFinished: 600
  template:
    spec:
      restartPolicy: Never
      serviceAccountName: <cr.name>-migrate
      automountServiceAccountToken: false
      containers:
        - name: migrate
          image: cim-ops:tag
          command:
            - /bin/sh
            - -c
            - |
              set -euo pipefail
              cim-ops migrate up \
                --database-url "$DATABASE_URL" \
                --migrations-dir /etc/cim/migrations
          env:
            - name: DATABASE_URL
              # Runtime / migration / key-rotation workloads all
              # consume the `url` DSN key from the operator-
              # generated `<cr.name>-db-root` Secret. The root
              # account accepts TCP because the cim-db
              # StatefulSet sets `MARIADB_ROOT_HOST=%`. The
              # root Secret, the StatefulSet PVC, and every
              # workload reading this DSN share one lifetime —
              # all operator-managed and GC'd together when the
              # `Cim` CR is removed. Override via
              valueFrom: { secretKeyRef: { name: <cr.name>-db-root, key: url } }
            - name: RUST_LOG
              value: info
          resources: { requests: { cpu: 100m, memory: 128Mi }, limits: { cpu: 500m, memory: 256Mi } }
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: { drop: ["ALL"] }
          volumeMounts:
            - name: migrations
              mountPath: /etc/cim/migrations
              readOnly: true
      volumes:
        - name: migrations
          configMap:
            name: <cr.name>-cim-migrate-files
```

The Job is owned by the `Cim` CR (`ownerRef`), so deletion of the CR
GCs in-flight Jobs. `backoffLimit: 0` is critical: a pre-check
failure or a DDL failure must not silently retry — the operator
decides whether to re-render.

The Service selector `cim.crochee.io/role=server` is unaffected;
migrate Jobs run to completion without ever touching the
`cim-server` Service.

### 8.3 Completion signal

The Operator considers the migration done when **all** of the following
hold:

1. The Job's `status.succeeded == 1` (the `cim-ops migrate up` process
   exited 0; pre-check passed and `Migrator::run` finished).
2. The Operator independently re-queries the DB:
   `SELECT MAX(version) FROM _cim_migrations` returns `cm_version`
   (defends against a Job that exited 0 but somehow left the table
   inconsistent; in practice this is belt-and-suspenders but it makes
   the success signal robust without a side-channel HTTP probe).
3. The Job's `status.conditions[type=Complete].status == "True"`.

When all three hold, the Operator:

- patches `status.database.migratedVersion = cm_version`,
- sets `MigrationReady=True, reason=MigrationCompleted`,
- emits Event `MigrationCompleted`.

The Operator does **not** rely on any HTTP probe on the `cim-server`
Pod for migration completion — `cim-server` is a passive consumer of
the schema; the source of truth is the `cim-migrate-files` CM
annotation and `_cim_migrations` table.

### 8.4 Rollback to steady state

`cim-server` was never modified by the migration path: the migrate
Job runs to completion and exits, leaving the `cim-server`
Deployment untouched. There is **no** "restore Deployment template"
step. The Operator only:

1. clears `status.database.migrationInProgress = false`,
2. leaves `status.database.migratedVersion` at the now-current
   `cm_version`,
3. lets `ttlSecondsAfterFinished: 600` GC the Job.

The `cim-server` Deployment's pods have been serving throughout the
migration; they have always been `cim.crochee.io/role=server`. They
simply pick up the new schema the next time a query touches a
changed column. There is no rolling restart triggered by migration
success.

### 8.5 Single Secret lifecycle for the database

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

### 9.1 Conditions for failure

The migration is considered failed when **any** of the following
hold (the Job model removes the restart-count heuristic — Jobs have
no restarts under `restartPolicy: Never`):

- the Job's `status.conditions[type=Failed].status == "True"`, OR
- the Job exited 0 but `MAX(_cim_migrations.version) != cm_version`
  (the post-completion DB re-query in §8.3 step 2 catches this), OR
- the Job exceeded the per-attempt `ActiveDeadlineSeconds` (default
  `300`, overridable via `spec.database.migration.timeoutSeconds`),
- the pre-check inside `cim-ops migrate up` rejected the migration
  before any DDL was issued (see §9.7).

The threshold for the post-completion DB query comes from
`spec.database.migration.podRestartThreshold` repurposed as
`attemptsBeforeFailing`; `elapsedSecondsThreshold` is renamed
`timeoutSeconds` and bound directly to the Job's
`ActiveDeadlineSeconds`.

### 9.2 Status writes

On detection:

- `MigrationReady=False, reason=MigrationFailed`
- `status.database.lastMigrationError.{code,message,attemptPod,timestamp}`
- `status.database.rollbackAttempts += 1`
- Event `MigrationFailed` on the Cim resource.

### 9.3 Auto-rollback decision

```
if not spec.database.migration.autoRollback:
    phase=Degraded
    event MigrationFailedManual
    return  # wait for human

if not spec.database.migration.destructive:
    MigrationReady=False, reason=RollbackGuarded
    message: "autoRollback=true requires destructive=true"
    return  # wait for human to opt in
```

### 9.4 Rollback step 1 — backup

```
Job: <cr.name>-db-backup-pre-migrate-<timestamp>
  image: cim-ops:tag
  command:
    - cim-ops
    - db
    - dump
    - --database-url
    - "$DATABASE_URL"
    - --out
    - /backup/pre-migrate.sql
  volumes:
    - name: backup
      persistentVolumeClaim: { claimName: <cr.name>-db-backup }
  restartPolicy: Never
  ttlSecondsAfterFinished: 86400
  activeDeadlineSeconds: <spec.database.migration.timeoutSeconds>
```

`cim-ops db dump` shells out to `mysqldump` with the same flags as
before; the binary carries the mariadb client tools in the same
image. If the backup Job fails: `phase=Failed, reason=BackupFailed`;
the operator stops; the user must inspect.

### 9.5 Rollback step 2 — restore

```
Job: <cr.name>-db-restore-pre-migrate-<timestamp>
  image: cim-ops:tag
  command:
    - cim-ops
    - db
    - restore
    - --database-url
    - "$DATABASE_URL"
    - --in
    - /backup/pre-migrate.sql
  volumes:
    - name: backup
      persistentVolumeClaim: { claimName: <cr.name>-db-backup }
  restartPolicy: Never
  ttlSecondsAfterFinished: 300
  activeDeadlineSeconds: <spec.database.migration.timeoutSeconds>
```

`cim-ops db restore` shells out to `mysql`. If the restore Job
fails: `phase=Failed, reason=RestoreFailed`; operator stops; user
inspects.

### 9.7 Migrate pre-check (Q1)

`cim-ops migrate up` performs the following checks **before** any
DDL is issued. Each check fails fast with a non-zero exit and a
structured error to stderr:

1. **Table exists**:
   `SELECT 1 FROM information_schema.tables WHERE table_name = '_cim_migrations' AND table_schema = DATABASE()`.
   If the table is absent, exit 2 `PRECHECK_TABLE_MISSING`. The
   `cim-storage` migration is the only thing that creates it, so
   this fires only on a fresh DB whose `Migrator::new` registration
   was skipped. Operator treats this as `MigrationFailed` and
   re-renders after the `DatabaseReady` bootstrap Job runs.

2. **Version monotonicity**:
   `SELECT version FROM _cim_migrations ORDER BY version`.
   Reject if the sequence is not strictly increasing by 1, or if
   any row's `checksum` does not match the corresponding file in
   `migrations_dir`. Exit 3 `PRECHECK_DIRTY_TABLE`. Operator treats
   this as `Failed` and stops; manual inspection required (the
   spec's `forward-only` invariant has been violated).

3. **Dir/file completeness**:
   For every `version` recorded in `_cim_migrations` up to and
   including `MAX(version)`, the file
   `<migrations_dir>/<version>_<label>.up.sql` must exist. If a file
   is missing, exit 4 `PRECHECK_FILES_INCOMPLETE`. Operator treats
   this as `Failed`; the user must restore the missing file (e.g.
   by re-applying the same `sourceConfigMapRef`).

4. **Pending-target sanity**: the `cm_version` announced in the
   `cim-migrate-files` ConfigMap annotation must be **strictly
   greater** than `MAX(version)` in `_cim_migrations`. If
   `cm_version <= MAX(version)`, exit 5 `PRECHECK_STALE_VERSION`
   (operator should have caught this earlier via
   `migratedVersion == cm_version`; defensive).

All pre-check exits are non-retryable: `backoffLimit: 0` in the Job
template. The Operator reacts to the Job's failure by transitioning
to `MigrationReady=False, reason=PrecheckFailed` and emitting the
matching event (`PrecheckDirtyTable` etc.). The `cim-server`
Deployment is not touched.

### 9.6 Rollback step 3 — state recovery

Once restore succeeds:

1. `status.database.migratedVersion` stays at the previous good value
   (it was never advanced to the failed version).
2. `cim-migrate-files` annotation is rewritten to
   `status.database.migratedVersion` so the next reconcile does not
   re-trigger the failing migration.
3. The migrate pod is allowed to terminate (`replicas: 0` then
   `replicas: <spec.server.replicas>` with idle template).
4. `MigrationReady=True, reason=AutoRolledBack, message="rolled back
   to <lastGood>"`.
5. Event `MigrationRolledBack` on the Cim resource.

If `rollbackAttempts >= maxRollbackAttempts` (a future spec addition,
default 1) the operator sets `phase=Failed,
reason=MigrationRollbackFailed` and stops.

## 10. Conditions taxonomy

The final `status.conditions[]` set:

| Type | When True | When False |
| --- | --- | --- |
| `CAInitialized` | root CA Secret exists and is non-empty | not yet created |
| `CertificateReady` | intermediate Secret is fresh (`now < not_after`) | expired or missing |
| `DatabaseReady` | StatefulSet readyReplicas == replicas, bootstrap done | not ready / bootstrap pending |
| `MigrationReady` | `migratedVersion == cm_version` and no in-flight pod | migration in progress or failed |
| `ServerReady` | Deployment readyReplicas == replicas, `/readyz` 200 | not ready |
| `WebReady` | Deployment readyReplicas == replicas, ingress admitted | not ready |
| `KeyRotationConfigured` | CronJob exists, last job status acceptable | CronJob missing or last job failed |

`status.phase` aggregation:

- `Ready` — all conditions True
- `Reconciling` — at least one condition is `Unknown` (in flight)
- `Degraded` — at least one condition `False` but recoverable (e.g.
  `MigrationReady=False, reason=AutoRolledBack`)
- `Failed` — at least one condition `False` with reason that requires
  human action (e.g. `BackupFailed`, `RestoreFailed`)

### 9.8 Key rotation failure modes (Q2 — "业务向")

Key rotation is intentionally **not** a two-phase commit between DB
and k8s Secret. The two stages are decoupled:

```
CronJob Pod
  ├── cim-ops keys rotate     # business-domain write to `Keys` table
  └── cim-ops keys publish    # HTTP POST operator /v1/keys  (patch Secret)
```

The atomicity boundary of `KeyRotator::rotate()` is the **DB
transaction** over the `Keys` row. The `cim_server::oidc::key`
module treats this as a business operation on a business table —
not as a k8s-aware "rotate the deployment's keys" gesture. The
operator and Secret are downstream consumers.

Failure modes:

| Stage | Failure | Outcome | CronJob exit | Auto-retry |
| --- | --- | --- | --- | --- |
| `keys rotate` | DB write fails (connection, lock) | DB unchanged; `Keys.next_rotation` still in the past; next run will retry | 1 (Job `Failed`) | `backoffLimit: 3` (transient) |
| `keys rotate` succeeds, `keys publish` fails (operator down, network, TokenReview rejection) | **DB is updated, Secret is not** | Running `cim-server` Pods continue to serve with the old JWKS file mounted from Secret. The `Keys` table already carries the new signing key. | non-zero | next scheduled run will retry publish; the new `keys rotate` call will see `next_rotation > now` and **skip** (idempotency guard inside `KeyRotator::rotate()`) |
| `keys rotate` succeeds, `keys publish` succeeds | DB and Secret in sync | `cim-server` Pods will pick up the new JWKS on the next inotify reload (or Pod restart if inotify missed it) | 0 | n/a |

Critical consequence of decoupling: **a publish failure does not
roll back the DB**. The next rotation is gated by
`Keys.next_rotation`, so a failed publish does not cause a re-rotate
— the JWKS is published as soon as `cim-ops keys publish` succeeds
on a subsequent run, possibly with a separate one-shot Job:

```
kubectl create job --from=cronjob/<cr.name>-key-rotate -n cim-system \
  manual-$(date +%s) -- /bin/sh -c \
  'JWKS=$(cim-ops keys rotate --database-url "$DATABASE_URL") \
   && cim-ops keys publish --operator-url "$OPERATOR_URL" --sa-token "$SA_TOKEN"'
```

The CronJob's own template is reusable for ad-hoc re-publishes; no
separate "publish" Job is required.

Status writes on the `Cim` CR:

- `cim-ops keys rotate` succeeded, `cim-ops keys publish` succeeded →
  `KeyRotationConfigured=True, reason=RotationPublished`,
  `status.keyRotation.lastSucceededTime = now`,
  `status.keyRotation.lastJobName = <cronjob-pod-name>`,
  `status.keyRotation.lastError = ""`.
- `cim-ops keys rotate` succeeded, `cim-ops keys publish` failed →
  `KeyRotationConfigured=False, reason=PublishFailed`,
  `status.keyRotation.lastError = <stderr from cim-ops keys publish>`,
  Event `KeyRotationPublishFailed`. The DB is intentionally left
  consistent; the operator does **not** re-trigger rotation.
- `cim-ops keys rotate` failed (DB write) → `KeyRotationConfigured=False,
  reason=RotateFailed`, `status.keyRotation.lastError = <stderr>`,
  Event `KeyRotationDBFailed`. The next scheduled run will retry.

The CronJob's `concurrencyPolicy: Forbid` plus the
`KeyRotator::rotate()` idempotency guard together prevent
double-rotation if a manual `kubectl create job` happens to coincide
with a scheduled run.

## 11. OwnerReferences and GC

| Resource | ownerRef | Created by operator | Notes |
| --- | --- | --- | --- |
| `<cr.name>-web-root-ca` | yes | yes | immutable; recreate = break chain |
| `<cr.name>-web-tls` | yes | yes | renew creates new content, not new Secret |
| `<cr.name>-db-backup` PVC | yes | yes | survives only on `retentionPolicy=Retain` |
| `<cr.name>-db-root` Secret | yes | yes (unless `rootPasswordSecretRef`) | Bootstrap password + runtime DSN; shared lifetime with the StatefulSet PVC and every workload reading the DSN |
| `cim-server` Deployment / Service / ConfigMap | yes | yes | |
| `cim-web` Deployment / Service / Ingress / ConfigMap | yes | yes | |
| `cim-key-rotate` CronJob / SA / RoleBinding | yes | yes | |

All resource names are prefixed with `<cr.name>-` to avoid collisions
when multiple `Cim` CRs share a namespace.

## 12. Observability

### 12.1 Metrics (Prometheus, `/metrics`)

```
cim_operator_ca_init_total{result}
cim_operator_cert_renew_total{result, cr}
cim_operator_migrate_rollback_total{result, cr}
cim_operator_reconcile_total{controller, result}     # existing
cim_operator_reconcile_duration_seconds{controller}  # existing
cim_operator_children_out_of_sync{child_kind, cr}    # existing
```

### 12.2 Events

Emitted on the `Cim` resource via the Kubernetes events API:

- `Normal CAInitialized`
- `Normal CertificateRenewed`
- `Normal MigrationCompleted`
- `Warning MigrationFailed`
- `Normal MigrationRolledBack`
- `Warning BackupFailed`
- `Warning RestoreFailed`

### 12.3 Tracing

Reuses `cim-telemetry` per spec §9.2. Spans carry:

- `cim.resource = cloud.crochee.io/v1alpha1/Cim/<name>`
- `cim.controller = server | web | key_rotation | migration`
- For migration lifecycle: `cim.migration.phase = detect | up | backup | restore | recover`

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
    migration:
      autoRollback: boolean
      destructive: boolean
      attemptsBeforeFailing: integer, 1..50     # renamed from podRestartThreshold
      timeoutSeconds: integer, 1..3600          # renamed from elapsedSecondsThreshold
      schedulingWindowSeconds: integer, 0..86400
  server:
    podManagementPolicy: enum { OrderedReady, Parallel }
    tag: pattern '^[a-zA-Z0-9._-]{1,128}$'  # rejects "latest" and empty
```

## 15. Test matrix

| Test | Command | Covers |
| --- | --- | --- |
| Unit | `cargo test -p cim-operator` | desired-state builders, condition aggregation, hash computation |
| Unit | `cargo test -p cim-server` | admin bearer auth, RUN_MIGRATIONS toggle, jwks file watch |
| Unit | `cargo test -p cim-storage` | Migrator::new, dump/restore helper, pre-check |
| envtest | `cargo test -p cim-operator --features envtest` | full pipeline: bootstrap → migrate up → completion |
| envtest | same | migration failure → autoRollback=true → backup → restore → state recovery |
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
- Backup CronJob that pushes `mariadb-dump` to S3.
- `ServiceMonitor` and Grafana dashboard JSON.
- Helm-managed CRDs.
- Cluster-scoped mode.
- `expand-contract` schema-change workflow (vs forward-only).
