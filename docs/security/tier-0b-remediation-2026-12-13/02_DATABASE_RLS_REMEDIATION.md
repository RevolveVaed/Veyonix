# Tier 0B Remediation — Workstream A (`IRA-001`: PostgreSQL Partition RLS & SECURITY DEFINER Hardening)

**Status:** `RESOLVED_AND_VERIFIED` (verified live on disposable PostgreSQL 18.6; PostgreSQL 17 CI pending)

---

## 1. Live Vulnerability Reproduction (Before Fix)

Executed directly against disposable PostgreSQL 18.6 (`127.0.0.1:5439/veyonix_test`, rolled back cleanly):

1. **Telemetry Child-Partition RLS Bypass Confirmed:**
   - All 6 child partitions (`telemetry_host_metrics_{2026_12,2027_01,default}`, `telemetry_activity_events_{2026_12,2027_01,default}`) had `relrowsecurity = f`, `relforcerowsecurity = f`, and `has_table_privilege('veyonix_runtime', ..., 'SELECT'/'INSERT'/'DELETE') = t`.
   - Executing `SET LOCAL ROLE veyonix_runtime` with **zero tenant context** returned `0` rows from parent `telemetry_host_metrics`, but **`1` row directly from `telemetry_host_metrics_2026_12`** — proving full cross-tenant read/write bypass via child partition names.
2. **Default `PUBLIC` `EXECUTE` on All `SECURITY DEFINER` Functions Confirmed:**
   - All 14 `veyonix_*` functions had `has_function_privilege('public', oid, 'EXECUTE') = t` and `has_function_privilege('veyonix_runtime', oid, 'EXECUTE') = t`.
3. **Unbounded Global Dedup Wipe Confirmed:**
   - Executing `SELECT * FROM veyonix_cleanup_expired_records('9999-12-31T00:00:00Z'::timestamptz)` as `veyonix_runtime` succeeded and returned `prunedDedup = 1`, proving any API DB connection could wipe all tenants' active telemetry deduplication history.

---

## 2. Implemented Remediation

### Additive Migration: `apps/backend/prisma/migrations/20261213030000_ira001_partition_rls_and_function_hardening/migration.sql`

1. **Dedicated Least-Privilege Maintenance Role (`veyonix_maintenance`):**
   - Provisioned `veyonix_maintenance LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT`.
   - Explicitly revoked `veyonix_app` membership, schema `CREATE`, `_prisma_migrations`, and all direct table/sequence privileges in `public`. Granted ONLY `USAGE ON SCHEMA public` and `EXECUTE ON FUNCTION veyonix_cleanup_expired_records(TIMESTAMPTZ, INTEGER)`.
   - Strict separation of duties: `veyonix_runtime` serves API traffic and cannot run global cleanup; `veyonix_maintenance` runs scheduled cleanup and cannot directly query tenant tables (`devices`, `users`, `policies`, etc.).
2. **Defense-in-Depth Telemetry Child-Partition Hardening (`veyonix_harden_telemetry_partitions()`):**
   - For every child partition of `telemetry_host_metrics` and `telemetry_activity_events`:
     - Applies `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY` and attaches matching `ORG` (`veyonix_rls_org_match`) and `DEVICE` (`veyonix_rls_device_match`) policies.
     - Executes `REVOKE ALL ON TABLE public.<child> FROM PUBLIC, veyonix_app, veyonix_runtime, veyonix_maintenance` so direct child queries fail immediately with SQLSTATE `42501` while parent partitioned queries continue enforcing parent privileges and RLS.
   - Installed re-entrancy-guarded DDL event trigger `trg_veyonix_harden_telemetry_partitions` (`ddl_command_end` on `CREATE TABLE`, `ALTER TABLE`, filtered via `pg_event_trigger_ddl_commands()` and `veyonix.in_partition_hardening` GUC, wrapped in `EXCEPTION WHEN insufficient_privilege THEN NULL` for managed PostgreSQL compatibility) so newly created/attached partitions inherit identical hardening automatically.
3. **Eliminated Unused Oracle & Hardened Boundary Functions:**
   - Dropped `veyonix_resolve_policy_scope(UUID)` (zero callers in codebase).
   - Added null/minimum-length (`>= 32`) guards in `veyonix_consume_enrollment_token(TEXT)` and `veyonix_lookup_invitation_by_hash(TEXT)`.
   - Revoked `UPDATE, DELETE, TRUNCATE` on `audit_logs` from `PUBLIC, veyonix_app, veyonix_runtime, veyonix_maintenance`.
4. **Bounded, Maintenance-Only, Explicitly Authorized Cleanup:**
   - Replaced `veyonix_cleanup_expired_records(TIMESTAMPTZ)` with `veyonix_cleanup_expired_records(p_dedup_cutoff TIMESTAMPTZ, p_batch_limit INTEGER DEFAULT 10000)`:
     - Requires transaction-local `current_setting('app.maintenance_authorized', true) = 'true'` (else `42501`).
     - Rejects `NULL` cutoff (`22004`).
     - Rejects future or `<24h` cutoffs (`p_dedup_cutoff > NOW() - INTERVAL '1 day'`, `22023`).
     - Enforces `p_batch_limit` in `[1, 50000]` (`22023`) using `LIMIT p_batch_limit FOR UPDATE SKIP LOCKED`.
     - Revoked `EXECUTE` from `PUBLIC`, `veyonix_app`, and `veyonix_runtime`; granted exclusively to `veyonix_maintenance`.
5. **Zero Default `PUBLIC` `EXECUTE` on All `veyonix_*` Functions:**
   - Revoked `ALL` from `PUBLIC` on all 15 `veyonix_*` functions (RLS helpers, boundary functions, trigger functions, partition helpers) and granted `EXECUTE` strictly to minimum required roles.

### Backend Wiring

- `apps/backend/src/bootstrap/prisma.ts`: Removed dead `resolvePolicyScope` / `ResolvedPolicyScope`; hardened `runCleanupExpiredRecords(prisma, dedupCutoff, { authorized, batchLimit })` to require `authorized: true` and execute inside `$transaction` setting `set_config('app.maintenance_authorized', 'true', true)`.
- `apps/backend/src/config/index.ts`: Added `DATABASE_MAINTENANCE_URL`.
- `apps/backend/src/workers/worker-runtime.ts`: Added dedicated `managedMaintenancePrisma` pool (validated via `assertRuntimeDatabaseRole`), wired `QueueNames.CLEANUP` to pass `maintenancePrisma` + `{ authorized: true }`, logged fail-closed warning if omitted under `RLS_ENFORCE_RUNTIME_ROLE=true`, and closed cleanly on shutdown.

---

## 3. Post-Fix Verification Evidence

- Migration `20261213030000_ira001_partition_rls_and_function_hardening` deployed cleanly on disposable PostgreSQL 18.6 (`8 migrations found`, `Database schema is up to date!`).
- **Live SQL + Integration Suite (`PostgresRlsIsolation.test.ts`, 10/10 passing under live `veyonix_runtime` + `veyonix_maintenance`):**
  - All 6 child partitions verified `relrowsecurity = t`, `relforcerowsecurity = t`, and `SELECT/INSERT/UPDATE/DELETE` privilege `= f` for `veyonix_runtime` and `PUBLIC`.
  - Direct `SELECT`, `INSERT`, and `DELETE` against child partitions as `veyonix_runtime` (with no context and with ORG context) failed with SQLSTATE `42501`.
  - Parent `telemetry_host_metrics` queries as `veyonix_runtime` failed closed (`0` rows) without context and succeeded with strict isolation under `ORG` and `DEVICE` contexts.
  - Creating a dynamic future partition (`telemetry_host_metrics_2027_03`) inside a rolled-back transaction automatically received `FORCE RLS` and revoked `veyonix_runtime` direct privileges via the DDL event trigger.
  - All 15 `veyonix_*` functions confirmed `pub_exec = f`; `veyonix_resolve_policy_scope` confirmed absent from `pg_proc`.
  - `veyonix_runtime` denied `veyonix_cleanup_expired_records` (`42501`); `veyonix_maintenance` denied direct `SELECT` on `devices` (`42501`), denied cleanup without `app.maintenance_authorized = 'true'` (`42501`), rejected `NULL` (`22004`), future `'9999-12-31'` (`22023`), `<24h` (`22023`), and `batchLimit = 0` (`22023`), and pruned ONLY eligible historical dedup rows (`>10d`) while preserving recent rows.
  - `WorkerAndObservability.e2e.test.ts` (4/4 passing) executed real BullMQ `CLEANUP` jobs through `veyonix_maintenance`.
