# 03 — Migration 11 & Database Integrity Audit (Additive Migration 12)

**Workstream:** B — Migration 11 & Database Integrity Audit  
**Database Verified Locally:** Disposable SCRAM-SHA-256 **PostgreSQL `18.6`** (Exact PostgreSQL `17` remains **`BLOCKED`** pending Docker/CI — see [Report 08](file:///home/vaed/Desktop/Veyonix/Veyonix-/docs/engineering/tier-0g-release-candidate-qualification/08_EXTERNAL_INFRASTRUCTURE_QUALIFICATION.md))  
**Actual Migration 11 Path:** [20261222020000_tier0f_hierarchical_rbac_and_privacy/migration.sql](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/prisma/migrations/20261222020000_tier0f_hierarchical_rbac_and_privacy/migration.sql)  
**Additive Migration 12 Path:** [20261223000000_tier0g_security_hardening/migration.sql](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/prisma/migrations/20261223000000_tier0g_security_hardening/migration.sql)

---

## 1. Line-by-Line Inspection of Migration 11

| Check                                                      | Observed State in Migration 11                                                                                                                                                                           | Verdict                                                                                                                                              |
| ---------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| Additive schema safety                                     | Uses `ADD VALUE IF NOT EXISTS`, `CREATE TABLE IF NOT EXISTS`, `CREATE INDEX IF NOT EXISTS`, `DO $$ EXCEPTION WHEN duplicate_object $$`                                                                   | **`PASS`**                                                                                                                                           |
| Foreign keys & cascades                                    | `scoped_role_assignments`, `organization_retention_policies`, `privacy_data_requests` all FK to `organizations(id)` (`ON DELETE CASCADE`)                                                                | **`PASS`**                                                                                                                                           |
| Active assignment uniqueness                               | Partial unique index `scoped_role_assignments_active_unique_idx` (`WHERE "revokedAt" IS NULL`) prevents duplicate active grants while allowing historical re-grant after revocation                      | **`PASS`**                                                                                                                                           |
| RLS + `FORCE ROW LEVEL SECURITY`                           | Enabled & forced on all 3 new tables (`veyonix_rls_org_match("tenantId", "organizationId")`)                                                                                                             | **`PASS`**                                                                                                                                           |
| `SECURITY DEFINER` & `search_path`                         | Both `veyonix_validate_scoped_role_assignment()` and `veyonix_drop_expired_telemetry_partition()` set `SECURITY DEFINER SET search_path = public SET timezone = 'UTC'`                                   | **`PASS`**                                                                                                                                           |
| Function execute privileges                                | `REVOKE ALL ... FROM PUBLIC, veyonix_app, veyonix_runtime; GRANT EXECUTE ... TO veyonix_maintenance;` verified via `has_function_privilege()` (`PUBLIC=f`, `veyonix_runtime=f`, `veyonix_maintenance=t`) | **`PASS`**                                                                                                                                           |
| Partition drop allowlist & lock                            | Strict regex `^telemetry_(activity_events                                                                                                                                                                | host_metrics)_[0-9]{4}_[0-9]{2}$`, `pg_inherits`check,`pg_try_advisory_xact_lock`, active-month UTC guard, multi-tenant legal-hold & retention check | **`PASS`** |
| **Trigger `UPDATE` Soft-Delete Edge Case (`T0G-SEC-008`)** | `trg_validate_scoped_role_assignment` fired on `BEFORE INSERT OR UPDATE` and rejected `UPDATE ... SET revokedAt = NOW()` if target site/group/device had `deletedAt IS NOT NULL`!                        | **`FAIL` → Remediated in Additive Migration 12**                                                                                                     |

---

## 2. Finding `T0G-SEC-008` (P1) & Additive Migration 12 Remediation

- **Rule Respected:** Historical Migration 11 was **NOT rewritten or mutated**.
- **Additive Fix ([20261223000000_tier0g_security_hardening/migration.sql](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/prisma/migrations/20261223000000_tier0g_security_hardening/migration.sql)):**
  1. Updates `veyonix_validate_scoped_role_assignment()` via `CREATE OR REPLACE FUNCTION` so revocation-only `UPDATE` statements (`NEW."revokedAt" IS NOT NULL` with immutable `organizationId`, `userId`, `roleId`, `scopeType`, `scopeId`, `effect`) succeed cleanly even after target site/group/device soft-deletion.
  2. Strengthens `INSERT` / scope-changing `UPDATE` validation at the database layer to also require an active `organization_memberships` record for `(userId, organizationId)` and verify org-specific `roleId` ownership (`r."organizationId" IS NULL OR r."organizationId" = NEW."organizationId"`).
  3. Re-asserts `REVOKE ALL ON FUNCTION veyonix_validate_scoped_role_assignment() FROM PUBLIC, veyonix_app, veyonix_runtime;`.

---

## 3. Verified Live Lifecycle & Privilege Matrix (PostgreSQL 18.6 SCRAM-SHA-256)

| Lifecycle / Privilege Check                                                                                  | Live Observed Result                                                                        |
| ------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------- |
| Empty DB → Migrations `1..12`                                                                                | **`PASS`** (`12` rows in `_prisma_migrations`, `veyonix_verify_telemetry_partitions() = 0`) |
| Incremental DB (`1..10` → `11` → `12`) + `seed.ts` × 2                                                       | **`PASS`** (`UPGRADE_MIGRATIONS=12`, `EXPOSED_PARTS=0`, double-seed idempotent)             |
| `has_function_privilege('public', 'veyonix_drop_expired_telemetry_partition(...)', 'EXECUTE')`               | **`f` (DENIED)**                                                                            |
| `has_function_privilege('veyonix_runtime', 'veyonix_drop_expired_telemetry_partition(...)', 'EXECUTE')`      | **`f` (DENIED)**                                                                            |
| `has_function_privilege('veyonix_maintenance', 'veyonix_drop_expired_telemetry_partition(...)', 'EXECUTE')`  | **`t` (ALLOWED)**                                                                           |
| Direct DDL as `veyonix_runtime` (`CREATE TABLE should_fail_ddl ...`)                                         | **`PASS` — DENIED (`permission denied`)**                                                   |
| Direct query without RLS context (`SELECT count(*) FROM scoped_role_assignments`) as `veyonix_runtime`       | **`0` rows (fail-closed)**                                                                  |
| Revoke `ScopedRoleAssignment` after soft-deleting target `Device` (`Tier0GReleaseQualification.e2e.test.ts`) | **`PASS` (HTTP `200`)**                                                                     |
| Interleaved concurrent Org A/B transactions + rolled-back exceptions on shared `pg.Pool`                     | **`PASS` (zero context bleed)**                                                             |
