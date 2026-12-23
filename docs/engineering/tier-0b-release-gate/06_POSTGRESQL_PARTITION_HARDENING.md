# 06 — PostgreSQL Telemetry Partition Hardening (`DEF-004`)

**Mission ID:** `VEYONIX-T0B-RG-01`
**Defect:** `DEF-004` (P1 — **OPEN**, exposure window proven live on PG 18.6)
**Audit Date (UTC):** `2026-12-21`

---

## Executive Summary

A live catalog and dynamic-partition test on a fresh disposable **PostgreSQL 18.6** instance (`8/8` Prisma migrations deployed) **conclusively proved that a real cross-tenant exposure window exists on managed PostgreSQL platforms** where non-superuser migration roles cannot install `trg_veyonix_harden_telemetry_partitions` (`CREATE EVENT TRIGGER` catches `insufficient_privilege` and silently executes `NULL;`).

Because migration `20261213010000:35-38` configures `ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO veyonix_app;`, any newly created telemetry child partition created without the event trigger **immediately exposes `SELECT`, `INSERT`, `UPDATE`, and `DELETE` to `veyonix_runtime` with Row-Level Security disabled (`rls_enabled = f, rls_forced = f, policy_count = 0`)** until `veyonix_harden_telemetry_partitions()` runs. Periodic cron hardening is **insufficient**; future partitions must be created and hardened **atomically inside a single transaction**.

---

## Investigation Scope

- Line-by-line audit of `20261213030000_ira001_partition_rls_and_function_hardening/migration.sql` (`lines 50–185`), `20261213010000/migration.sql:35-38`, and `20261212000000/migration.sql:218-254`.
- Live verification of all **19 parent RLS tables**, all **6 existing telemetry child partitions**, all **15 `veyonix_*` functions**, `pg_event_trigger`, and `pg_default_acl`.
- Live rolled-back simulation of dynamic child partition creation **with** and **without** the DDL event trigger.
- Design of a zero-exposure managed-PostgreSQL provisioning procedure and reproducible SQL verification script.

---

## Actual Findings

### 1. Answers to All 10 Required `veyonix_harden_telemetry_partitions()` Questions

| #   | Question                                                             | Verified Answer (Live PG 18.6 Catalog — `steps/3477` §4–5)                                                                                                                                                                                                                                                                                |
| --- | -------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1   | **Who owns the function?**                                           | Migration owner role (`veyonix` in disposable test; whichever role executes `prisma migrate deploy`)                                                                                                                                                                                                                                      |
| 2   | **Which role can execute it?**                                       | **Owner only** (`acl = {veyonix=X/veyonix}`); `PUBLIC` execute explicitly revoked (`migration.sql:121`)                                                                                                                                                                                                                                   |
| 3   | **Does it use `SECURITY DEFINER`?**                                  | **Yes** (`prosecdef = t`)                                                                                                                                                                                                                                                                                                                 |
| 4   | **Is its `search_path` explicitly secured?**                         | **Yes** (`proconfig = {search_path=public}`)                                                                                                                                                                                                                                                                                              |
| 5   | **Can `veyonix_runtime` execute it?**                                | **No** (`rt_exec = f`)                                                                                                                                                                                                                                                                                                                    |
| 6   | **Can `veyonix_maintenance` execute it?**                            | **No** (`maint_exec = f`)                                                                                                                                                                                                                                                                                                                 |
| 7   | **Can untrusted users manipulate its inputs?**                       | **No** — takes **zero parameters** (`args = ''`); scans `pg_inherits` for hardcoded `('telemetry_host_metrics', 'telemetry_activity_events')` in schema `public`                                                                                                                                                                          |
| 8   | **Are newly created partitions protected before app access?**        | **With event trigger:** **Yes** (`steps/3477` §7: `rls_enabled=t, rls_forced=t, policy_count=3, rt_select=f, rt_insert=f` immediately upon `CREATE TABLE`). **Without event trigger (managed PG):** **No** (`steps/3477` §8: `BEFORE_HARDEN` shows `rls_enabled=f, rls_forced=f, policy_count=0, rt_select=t, rt_insert=t, rt_delete=t`!) |
| 9   | **What happens if partition creation succeeds but hardening fails?** | **With event trigger:** event trigger re-raises exception (`RAISE;`), rolling back `CREATE TABLE`. **Without event trigger (separate calls):** partition commits **fully exposed** to `veyonix_runtime` with zero RLS!                                                                                                                    |
| 10  | **Is there a safe operational recovery procedure?**                  | Run `SELECT veyonix_harden_telemetry_partitions();` as owner immediately (idempotent: `DROP POLICY IF EXISTS` + `ENABLE/FORCE RLS` + `REVOKE ALL`), then verify zero exposed partitions via the assertion query below.                                                                                                                    |

### 2. Live Proof of Managed-PostgreSQL Exposure Window (`steps/3477` §7–8)

```text
--- WITH EVENT TRIGGER (telemetry_host_metrics_2099_01) ---
rls_enabled=t | rls_forced=t | policy_count=3 | rt_select=f | rt_insert=f

--- WITHOUT EVENT TRIGGER (telemetry_host_metrics_2099_02) ---
BEFORE_HARDEN | rls_enabled=f | rls_forced=f | policy_count=0 | rt_select=t | rt_insert=t | rt_delete=t
SELECT veyonix_harden_telemetry_partitions() -> hardened_count = 7
AFTER_HARDEN  | rls_enabled=t | rls_forced=t | policy_count=3 | rt_select=f | rt_insert=f | rt_delete=f
```

- **Additional managed-PG ownership risk:** If a future partition is created by a different role than the owner of `veyonix_harden_telemetry_partitions()` (e.g., an RDS cron role separate from migration owner), `ALTER TABLE ... ENABLE ROW LEVEL SECURITY` inside `SECURITY DEFINER` fails with `must be owner of table`.
- **Silent fallback risk:** `migration.sql:179-184` catches `insufficient_privilege` and executes `NULL;` **without even raising a `NOTICE` or `WARNING`**, so operators deploying to RDS / Cloud SQL / Azure Flexible Server receive zero deployment warning that automatic protection is absent.

### 3. Verified Baseline Catalog State (`steps/3477` §2–3, §6)

- **19 parent RLS tables:** All `relrowsecurity = t`, `relforcerowsecurity = t`, `1–3` policies each (`audit_logs`, `compiled_policies`, `device_assignments`, `device_commands`, `device_group_memberships`, `device_groups`, `device_update_rollouts`, `devices`, `enrollment_tokens`, `invitations`, `organization_features`, `policies`, `policy_assignments`, `policy_versions`, `sites`, `telemetry_activity_events`, `telemetry_batches`, `telemetry_event_dedup`, `telemetry_host_metrics`).
- **6 existing telemetry child partitions** (`_2026_12`, `_2027_01`, `_default` × 2): All `rls_enabled = t`, `rls_forced = t`, `policy_count = 3`, `rt_select/insert/update/delete = f`, `maint_select = f`, `app_select = f`.
- **`pg_default_acl` in `public`:** `veyonix` grants `arwd` (tables) and `rU` (sequences) to `veyonix_app` — this is the exact root cause of why unhardened child partitions become immediately writable/readable by `veyonix_runtime`!

### 4. Safe Zero-Exposure Managed-PostgreSQL Strategy

Never run periodic cron hardening as the primary control. Instead enforce all 4 layers:

1. **Atomic Single-Transaction Provisioning (Mandatory Pattern):**
   ```sql
   BEGIN;
     CREATE TABLE public.telemetry_host_metrics_2027_02
       PARTITION OF public.telemetry_host_metrics
       FOR VALUES FROM ('2027-02-01T00:00:00Z') TO ('2027-03-01T00:00:00Z');
     SELECT veyonix_harden_telemetry_partitions();
   COMMIT;
   ```
   Under PostgreSQL MVCC, **no other session can observe or query the new partition until `COMMIT`**, and if hardening fails the entire `CREATE TABLE` rolls back automatically.
2. **Pre-Activation Assertion Inside Same Transaction (Optional `DO $$` Guard):** Raise exception and rollback if ANY telemetry child partition has `NOT relrowsecurity`, `NOT relforcerowsecurity`, `< 3` policies, or `has_table_privilege('veyonix_runtime', oid, 'SELECT,INSERT,UPDATE,DELETE')`.
3. **Deployment-Time / API Startup Assertion:** Emit a warning or fail closed in staging/prod if the assertion query returns `> 0` rows (and emit a `NOTICE`/`WARNING` in migration SQL when `CREATE EVENT TRIGGER` hits `insufficient_privilege`).
4. **Continuous Drift Monitoring Alert (Prometheus/Cron):** Run the zero-row assertion query every 5 minutes with a P0 alert if `exposed_count > 0`.

### 5. Reproducible SQL Verification Script

```sql
-- Returns 0 rows when all telemetry child partitions are properly hardened.
SELECT
  parent.relname AS parent_table,
  child.relname AS child_partition,
  child.relrowsecurity,
  child.relforcerowsecurity,
  (SELECT count(*) FROM pg_policy p WHERE p.polrelid = child.oid) AS policy_count,
  has_table_privilege('veyonix_runtime', child.oid, 'SELECT,INSERT,UPDATE,DELETE') AS rt_has_any_dml,
  has_table_privilege('veyonix_app', child.oid, 'SELECT,INSERT,UPDATE,DELETE') AS app_has_any_dml
FROM pg_inherits inh
JOIN pg_class child ON child.oid = inh.inhrelid
JOIN pg_class parent ON parent.oid = inh.inhparent
JOIN pg_namespace ns ON ns.oid = child.relnamespace
WHERE ns.nspname = 'public'
  AND parent.relname IN ('telemetry_host_metrics', 'telemetry_activity_events')
  AND (
    NOT child.relrowsecurity
    OR NOT child.relforcerowsecurity
    OR (SELECT count(*) FROM pg_policy p WHERE p.polrelid = child.oid) < 3
    OR has_table_privilege('veyonix_runtime', child.oid, 'SELECT,INSERT,UPDATE,DELETE')
    OR has_table_privilege('veyonix_app', child.oid, 'SELECT,INSERT,UPDATE,DELETE')
  )
ORDER BY parent.relname, child.relname;
```

---

## Evidence References

- Live disposable PG 18.6 run: `steps/3477/output.txt` (`2026-12-21T09:00:46Z`, `PSQL_EXIT=0`, temporary cluster stopped and deleted via `trap`).
- Migration SQL: `apps/backend/prisma/migrations/20261213030000_ira001_partition_rls_and_function_hardening/migration.sql:50-185`.

---

## Relevant Files and Source Locations

- `apps/backend/prisma/migrations/20261213030000_ira001_partition_rls_and_function_hardening/migration.sql:56-184`
- `apps/backend/prisma/migrations/20261213010000_ira001_runtime_rls_and_role/migration.sql:35-38`
- `apps/backend/prisma/migrations/20261212000000_phase2b_hierarchy_ed25519_commands_telemetry_rls/migration.sql:218-254`

---

## Commands Executed

```bash
initdb -D /tmp/veyonix-rg01-pg-verify/data -U veyonix --auth=trust
pg_ctl ... -o "-p 54399 -h 127.0.0.1" start
DATABASE_URL="postgresql://veyonix@127.0.0.1:54399/veyonix_verify" pnpm --filter=@veyonix/backend exec prisma migrate deploy
psql -v ON_ERROR_STOP=1 -h 127.0.0.1 -p 54399 -U veyonix -d veyonix_verify <10-section catalog & rolled-back trigger tests>
```

---

## Results

- All 19 parent RLS tables verified (`t`/`t`).
- All 6 existing child partitions verified (`t`/`t`, `3` policies, zero direct runtime/app/maintenance DML).
- Event-trigger path verified (`telemetry_host_metrics_2099_01` hardened atomically).
- Managed-PG exposure window **proven live** (`telemetry_host_metrics_2099_02` exposed `rt_select/insert/delete = t` before hardening, closed to `f` after hardening).
- Cleanup verified (`leftover_2099_partitions = 0`, temp cluster stopped & deleted).

---

## Limitations

- Tested on PG 18.6 superuser role simulating disabled event trigger via `ALTER EVENT TRIGGER ... DISABLE`; not yet tested on actual AWS RDS / Cloud SQL / Azure managed PG instances.
- Note: Existing `telemetry_*_2027_01` partition covers through `2027-02-01`; `2027-02` partitions must be provisioned soon (currently traffic after `2027-02-01` lands in `_default`!).

---

## Recommendations

1. Build an additive migration/runbook adding an atomic `veyonix_create_telemetry_partition(parent_name TEXT, start_ts TIMESTAMPTZ, end_ts TIMESTAMPTZ)` helper owned by the migration owner that runs `CREATE TABLE ... PARTITION OF ...` and `veyonix_harden_telemetry_partitions()` inside the same transaction.
2. Add a `RAISE WARNING` in migration docs/scripts whenever `trg_veyonix_harden_telemetry_partitions` is absent in `pg_event_trigger`.
3. Add a deployment-time check asserting `0` exposed partitions using the SQL verification script above.
4. Schedule `2027-02+` partition creation (avoid accumulating hot data inside `_default` partitions).

---

## Acceptance Criteria

- [ ] Managed-PG atomic partition-creation helper/runbook approved and tested under a non-superuser owner role.
- [ ] Reproducible SQL verification script integrated into deployment checks and drift monitoring (0 rows returned).
- [ ] `DEF-004` closed prior to production managed-PG rollout.
