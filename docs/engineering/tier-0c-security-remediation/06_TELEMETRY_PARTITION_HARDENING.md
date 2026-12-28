# 06 — Telemetry Partition Hardening (`DEF-004`)

**Status:** **Fixed and verified** _(PostgreSQL 17 exact-version check **Blocked by external infrastructure** — verified locally on PostgreSQL `18.6`)_

---

## 1. Root Cause

The prior partition hardening migration (`20261213030000_ira001_partition_rls_and_function_hardening`) relied on a superuser DDL event trigger (`trg_veyonix_harden_telemetry_partitions`) to automatically apply `ENABLE/FORCE ROW LEVEL SECURITY`, attach the 3 canonical policies, and `REVOKE ALL` direct child-table grants whenever a future partition was created.

On managed PostgreSQL platforms (RDS, Cloud SQL, AlloyDB, Azure Flexible Server) where the migration owner lacks superuser event-trigger privileges, a plain `CREATE TABLE ... PARTITION OF ...` leaves the new child partition without RLS and potentially exposed to default DML grants.

---

## 2. Implemented Hardening

In additive migration `apps/backend/prisma/migrations/20261221000000_tier0c_security_remediation/migration.sql`:

1. **`veyonix_create_telemetry_partition(p_parent_table, p_partition_name, p_range_start, p_range_end)`** (`SECURITY DEFINER`, `SET search_path = public`):
   - Validates `p_parent_table` strictly in `('telemetry_host_metrics', 'telemetry_activity_events')`.
   - Validates `p_partition_name` strictly matches `^(telemetry_host_metrics|telemetry_activity_events)_[0-9]{4}_[0-9]{2}$` and matches the parent prefix.
   - Validates `p_range_start` and `p_range_end` (`range_end > range_start`), converting `TIMESTAMPTZ` bounds to UTC `TIMESTAMP(3)` to match the table column type.
   - **Step A:** Creates detached table with `LIKE ... INCLUDING DEFAULTS INCLUDING CONSTRAINTS INCLUDING INDEXES`.
   - **Step B:** Immediately executes `REVOKE ALL ON TABLE ... FROM PUBLIC, veyonix_app, veyonix_runtime, veyonix_maintenance`.
   - **Step C:** Enables & forces RLS and installs the 3 canonical policies (`_org_all`, `_device_select`, `_device_insert`).
   - **Step D:** Queries `pg_class`, `pg_policy`, and `has_table_privilege` and raises `SQLSTATE 42501` if ANY hardening invariant fails — **before** attaching.
   - **Step E:** Executes `ATTACH PARTITION` **only** after pre-attach verification passes.
   - Revokes `EXECUTE` from `PUBLIC`, `veyonix_app`, `veyonix_runtime`, and `veyonix_maintenance` (migration-owner only).

2. **`veyonix_verify_telemetry_partitions()`** (`SECURITY DEFINER`, `SET search_path = public`, read-only):
   - Returns **only** unhardened/exposed child partitions (`0 rows` = fully hardened).
   - Executable by `veyonix_app` and `veyonix_maintenance` (revoked from `PUBLIC`).

3. **Missing-Trigger Operator Warning:**
   - Emits an explicit `RAISE WARNING` if `trg_veyonix_harden_telemetry_partitions` is absent (managed PG environments).

4. **Startup Guard (`apps/backend/src/bootstrap/prisma.ts`):**
   - `assertTelemetryPartitionsHardened()` runs at API & worker startup under strict mode (`RLS_ENFORCE_RUNTIME_ROLE=true`) and fails closed if `veyonix_verify_telemetry_partitions()` returns any row.

---

## 3. Verification Evidence

- **Empty-DB Migration Deploy (PG `18.6`):** All **9** migrations applied cleanly; direct check `SELECT * FROM veyonix_verify_telemetry_partitions();` returned **`0 rows`**.
- **Live Integration Test (`PostgresRlsIsolation.test.ts` — `DEF-004`, `12/12` passed with `RLS_ENFORCE_RUNTIME_ROLE=true`):**
  - Inside a rolled-back transaction, disables `trg_veyonix_harden_telemetry_partitions` (simulating managed PG).
  - Confirms raw `CREATE TABLE public.telemetry_host_metrics_2027_05 PARTITION OF public.telemetry_host_metrics ...` is caught as exposed (`rawExposedCount === 1`) by `veyonix_verify_telemetry_partitions()`.
  - Drops the raw partition and creates `telemetry_host_metrics_2027_04` via `veyonix_create_telemetry_partition(...)`: confirms `safeExposedCount === 0`.
  - Confirms **both** `veyonix_runtime` and `veyonix_maintenance` receive `42501 permission denied` when attempting to invoke `veyonix_create_telemetry_partition(...)`.
  - Provisions committed `telemetry_host_metrics_2027_04`, confirms `veyonix_verify_telemetry_partitions()` returns `[]`, confirms `veyonix_runtime` receives `42501` on direct child `SELECT`.
  - Inserts a metric row through the parent table under `DEVICE A1` RLS with `ingestedAt = 2027-04-15T12:00:00Z`: confirms `ORG B` reads `[]` and `ORG A` reads `1` row with `tableoid::regclass::text === 'telemetry_host_metrics_2027_04'`.
  - Cleans up the synthetic test partition in `finally`.
- **CI Integration:** `.github/workflows/ci.yml` executes `SELECT * FROM veyonix_verify_telemetry_partitions();` against both PostgreSQL `17` and PostgreSQL `18`.
