# Runbook 09 — PostgreSQL Role Separation, Partition Provisioning & Maintenance Operations

**System:** Veyonix PostgreSQL Security Architecture (Migrations 6, 8, 9, 10, 11, 12, 13)
**Audience:** DBA / Platform SRE

---

## 1. Enforced Least-Privilege Role Model

Verify role attributes periodically against production/staging databases:

```sql
SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolcanlogin, rolbypassrls, rolinherit
FROM pg_roles
WHERE rolname IN ('veyonix', 'veyonix_app', 'veyonix_runtime', 'veyonix_maintenance')
ORDER BY rolname;
```

Expected invariants:

- `veyonix_app`: `rolsuper=f, rolcanlogin=f, rolbypassrls=f`
- `veyonix_runtime`: `rolsuper=f, rolcanlogin=t, rolbypassrls=f, rolinherit=t` (member of `veyonix_app`)
- `veyonix_maintenance`: `rolsuper=f, rolcanlogin=t, rolbypassrls=f, rolinherit=f` (NOT member of `veyonix_app`)
- Zero `TEMP` database privilege for `PUBLIC`, `veyonix_app`, `veyonix_runtime`, `veyonix_maintenance` (`T0K-DB-001`).

---

## 2. Monthly Telemetry Partition Provisioning (`T0K-DB-007`)

`telemetry_activity_events` and `telemetry_host_metrics` are RANGE-partitioned by `"occurredAt"` (UTC monthly partitions).

- **Automated provisioning:** The standalone BullMQ `cleanup` worker invokes `veyonix_maintenance_ensure_telemetry_partition(year, month)` via `DATABASE_MAINTENANCE_URL` inside a transaction with `SET LOCAL app.maintenance_authorized = 'true'`, provisioning the current month and next 2 months ahead automatically.
- **Manual pre-provisioning / audit (maintenance or owner role):**
  ```sql
  BEGIN;
  SELECT set_config('app.maintenance_authorized', 'true', true);
  SELECT public.veyonix_maintenance_ensure_telemetry_partition(2027, 2);
  COMMIT;

  -- Mandatory post-provisioning security audit (MUST return 0 rows):
  SELECT * FROM public.veyonix_verify_telemetry_partitions();
  ```
- **Why this matters:** Every child partition automatically receives `ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, strict `ORG`/`DEVICE` policies scoped `TO veyonix_app`, and `REVOKE ALL` from `PUBLIC` and `veyonix_maintenance`.

---

## 3. Credential Rotation Without Downtime

1. Update password for `veyonix_runtime` (or `veyonix_maintenance`) in secrets manager and PostgreSQL:
   ```sql
   ALTER ROLE veyonix_runtime WITH PASSWORD '<NEW_SECRET_FROM_VAULT>';
   ```
2. Perform rolling restart of `api` and `worker` instances so pools reconnect with the rotated secret.
3. Verify `/health/ready` returns `200` on both `api` (port 3000) and `worker` (port 3001) and zero `FATAL: password authentication failed` errors appear in PostgreSQL logs.
4. Confirm neither `api` nor `worker` container environments expose `DATABASE_URL` (`! env | grep ^DATABASE_URL=`).

---

## 4. Routine Security Verification Queries

Run weekly (or via automated compliance check):

```sql
-- 1. Zero exposed telemetry partitions
SELECT count(*) AS exposed_partitions FROM public.veyonix_verify_telemetry_partitions();

-- 2. All 22 tenant tables have relrowsecurity = true AND relforcerowsecurity = true
SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relname IN (
    'sites','device_groups','organization_features','devices','policies',
    'compiled_policies','device_commands','telemetry_batches',
    'telemetry_host_metrics','telemetry_activity_events','device_update_rollouts',
    'policy_assignments','policy_versions','enrollment_tokens','invitations',
    'device_assignments','device_group_memberships','telemetry_event_dedup',
    'audit_logs','scoped_role_assignments','organization_retention_policies',
    'privacy_data_requests'
  )
  AND (NOT c.relrowsecurity OR NOT c.relforcerowsecurity);
-- Expected: 0 rows
```
