# Runbook 01 — PostgreSQL Backup, Verification & Off-Host Restoration

**System:** Veyonix Control Plane (PostgreSQL 17 target / PostgreSQL 18.6 locally verified)
**Audience:** On-call SRE / Database Administrator
**Classification:** Operational Runbook — Production Qualification Required (`EXT-09` off-host restore remains pending external infrastructure)

---

## 1. Architecture & Role Separation Prerequisites

Veyonix separates PostgreSQL credentials across three distinct roles:

| Role                  | Purpose                                                                              | Privileges                                                                                                                                                  |
| --------------------- | ------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `veyonix` (owner)     | Schema migrations, `pg_dump`, `pg_restore`, partition ownership                      | Schema/table owner; NEVER injected into API or Worker runtime containers (`DEF-016`)                                                                        |
| `veyonix_runtime`     | API & Worker application traffic (`DATABASE_RUNTIME_URL`)                            | `NOSUPERUSER NOBYPASSRLS`, inherits `veyonix_app`, no `TEMP` privilege, SELECT-only on catalog tables (`permissions`, `role_permissions`, `agent_releases`) |
| `veyonix_maintenance` | BullMQ scheduled cleanup, retention, partition creation (`DATABASE_MAINTENANCE_URL`) | `NOSUPERUSER NOBYPASSRLS NOINHERIT`, EXECUTE only on allowlisted `SECURITY DEFINER` maintenance functions requiring `app.maintenance_authorized = 'true'`   |

All backup/restore commands MUST authenticate with the owner/backup role (`veyonix` or dedicated `pg_read_all_data` backup role) — never `veyonix_runtime`, which is subject to `FORCE ROW LEVEL SECURITY` and fails/omits RLS-protected tenant rows during `pg_dump` (verified live on PostgreSQL 18.6: `pg_dump` as `veyonix_runtime` exited `1` with `0` tenant rows dumped).

> **URI Format Note:** Standard `psql`, `pg_dump`, `pg_dumpall`, and `pg_restore` reject Prisma's `?schema=public` query parameter (`invalid URI query parameter: "schema"`). Use a standard libpq URI (`PG_OWNER_URI="postgresql://veyonix:...@host:5432/veyonix"`) for PostgreSQL client tools, and reserve `DATABASE_URL` (`?schema=public`) for Prisma CLI commands. Disable shell command tracing (`set +x`) before handling connection URIs so credentials are never printed to stdout/stderr.

---

## 2. Logical Backup Procedure (`pg_dump` Custom Format)

1. Confirm cluster health and UTC session timezone _(Executed & verified locally on PG 18.6)_:
   ```bash
   set +x
   psql "$PG_OWNER_URI" -v ON_ERROR_STOP=1 -c "SELECT version(), current_setting('TimeZone'), pg_is_in_recovery();"
   ```
2. Verify all monthly telemetry partitions have zero privilege/RLS exposure before snapshotting _(Executed & verified locally on PG 18.6)_:
   ```bash
   psql "$PG_OWNER_URI" -tAc "SELECT count(*) FROM public.veyonix_verify_telemetry_partitions();"
   # Expected: 0
   ```
3. Capture consistent logical backup (custom format `-Fc`, compressed, preserving object ownership and access privileges by omitting `--no-owner` and `--no-privileges`, which are boolean flags in `pg_dump`/`pg_restore` that do NOT accept `=false`) _(Executed & verified locally on PG 18.6)_:
   ```bash
   TS=$(date -u +"%Y%m%dT%H%M%SZ")
   pg_dump "$PG_OWNER_URI" \
     --format=custom \
     --compress=6 \
     --file="/secure-backups/veyonix-${TS}.dump"
   sha256sum "/secure-backups/veyonix-${TS}.dump" > "/secure-backups/veyonix-${TS}.dump.sha256"
   ```
4. Also back up cluster-wide role definitions (excluding role passwords) _(Executed & verified locally on PG 18.6)_:
   ```bash
   pg_dumpall --dbname="$PG_OWNER_URI" --roles-only --no-role-passwords > "/secure-backups/veyonix-roles-${TS}.sql"
   ```
5. Encrypt backups at rest (e.g., KMS / age / GPG) and replicate off-host to immutable object storage with retention lock _(Requires external infrastructure — `EXT-09`)_.

---

## 3. Clean-Target Restore & Post-Restore Security Verification

1. Verify checksum of the backup artifact and guard against accidentally targeting the source database _(Executed & verified locally on PG 18.6)_:
   ```bash
   set +x
   test "$PG_OWNER_URI" != "$TARGET_OWNER_URI" || { echo "ABORT: target equals source" >&2; exit 1; }
   sha256sum -c "/secure-backups/veyonix-${TS}.dump.sha256"
   ```
2. Provision a clean target PostgreSQL instance and database (matching major version, UTF-8 encoding, UTC timezone) and create least-privilege roles + cluster defaults _(Executed & verified locally on PG 18.6; requires superuser for `ALTER SYSTEM` in `init.sql`)_:
   ```bash
   psql "$TARGET_OWNER_URI" -v ON_ERROR_STOP=1 -f infra/docker/postgres/init.sql
   ```
   Inject fresh secrets for `veyonix_runtime` and `veyonix_maintenance` via `ALTER ROLE ... WITH PASSWORD` from the secrets manager (never hardcoded SQL).
3. Restore database into the **clean empty target database** (preserves object ownership and grants by omitting `--no-owner` and `--no-privileges`; `--exit-on-error` fails fast) _(Executed & verified locally on PG 18.6)_:
   ```bash
   pg_restore \
     --dbname="$TARGET_OWNER_URI" \
     --exit-on-error \
     "/secure-backups/veyonix-${TS}.dump"
   ```
   - **Destructive overwrite warning:** Only add `--clean --if-exists` if intentionally overwriting an **already-populated non-production target database**. NEVER pass `--clean` without first confirming `TARGET_OWNER_URI` points strictly to the intended disposable/recovery target.
   - Re-assert database-level `TEMP` revocation on the target database (database-level ACLs are not emitted by `pg_dump` without `--create`):
     ```bash
     psql "$TARGET_OWNER_URI" -v ON_ERROR_STOP=1 -c \
       "REVOKE TEMP ON DATABASE \"${TARGET_DB_NAME}\" FROM PUBLIC, veyonix_app, veyonix_runtime, veyonix_maintenance;"
     ```
4. Run mandatory post-restore integrity & security checks (ALL must pass before switching traffic) _(Executed & verified locally on PG 18.6)_:
   - Migration table parity:
     ```bash
     PROCESS_ROLE=migration DATABASE_URL="${TARGET_OWNER_URI}?schema=public" \
       pnpm --filter=@veyonix/backend exec prisma migrate status
     ```
   - Telemetry partition RLS & grant check:
     ```bash
     psql "$TARGET_OWNER_URI" -tAc "SELECT count(*) FROM public.veyonix_verify_telemetry_partitions();"
     # MUST equal 0
     ```
   - Verify `TEMP` privilege remains revoked for non-owner roles (`T0K-DB-001`):
     ```bash
     psql "$TARGET_RUNTIME_URI" -c "CREATE TEMP TABLE _probe(x int);"
     # MUST fail with SQLSTATE 42501 (permission denied to create temporary tables)
     ```
   - Verify `veyonix_runtime` cannot write catalog tables (`T0K-DB-004`):
     ```bash
     psql "$TARGET_RUNTIME_URI" -c "DELETE FROM public.permissions WHERE false;"
     # MUST fail with SQLSTATE 42501 (permission denied for table permissions)
     ```
   - Verify `FORCE ROW LEVEL SECURITY` blocks unscoped reads on restored tenant tables:
     ```bash
     psql "$TARGET_RUNTIME_URI" -tAc "SELECT count(*) FROM public.sites;"
     # MUST equal 0 without app.scope_mode / app.tenant_id / app.organization_id
     ```
   - Verify owner-role row counts on `organizations`, `users`, `devices`, `policies`, `sites`, `telemetry_activity_events`, `audit_logs` match pre-backup counts.

---

## 4. Point-in-Time Recovery (PITR) Requirements for Production

Before production go-live (`EXT-09`), configure continuous WAL archiving (`archive_mode = on`, `pgBackRest` or managed RDS/Cloud SQL automated PITR) with:

- RPO target: ≤ 5 minutes
- RTO target: ≤ 30 minutes
- Quarterly automated restore drills to an isolated off-host instance verifying RLS and application readiness probes.
