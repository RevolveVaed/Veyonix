# 04 — Database Migration and RLS Verification Report

**Document title:** Veyonix Tier 0B — Database Migration and RLS Verification Report
**Version:** 1.0.0
**Generation date:** 2026-12-21
**Scope:** Prisma 7.10.1 schema validation, clean empty-database deployment of all 8 migrations on PostgreSQL 18.6, database role privilege separation (`veyonix`, `veyonix_app`, `veyonix_runtime`, `veyonix_maintenance`), Row-Level Security policies on all 19 tenant tables and all 6 telemetry child partitions, `SECURITY DEFINER` function privileges, `audit_logs` append-only protections, and transaction/connection-pool isolation.

---

## Evidence References

- `task-3334` (`steps/3334/output.txt`, exit `0`, `2026-12-21T08:38:50Z`):
  - Fresh `initdb` PostgreSQL `18.6 (Debian 18.6-3)` cluster on `127.0.0.1:5439/veyonix_test`
  - `prisma validate`, `prisma migrate deploy` (empty DB -> 8/8 applied), `prisma migrate status` (`Database schema is up to date!`)
  - `PostgresRlsIsolation.test.ts` (`10/10` passed with `RLS_ENFORCE_RUNTIME_ROLE=true`)
  - `PrismaSessionRepository.test.ts` (`5/5`), `PrismaUserRepository.test.ts` (`6/6`)
  - `WorkerAndObservability.e2e.test.ts` (`4/4` executing live `CLEANUP` worker through `veyonix_maintenance`)
- Historical `task-3242` (`steps/3242/output.txt`): Live proof that unscoped write to `device_commands` under `veyonix_runtime` fails with PostgreSQL `SQLSTATE 42501` (`P2039`: `new row violates row-level security policy for table "device_commands"`).
- Migration source: `apps/backend/prisma/migrations/20261213030000_ira001_partition_rls_and_function_hardening/migration.sql`.

---

## Findings

### 1. Clean Empty-Database Migration Deployment (PostgreSQL 18.6)

All 8 migrations applied sequentially without error on a brand-new empty PostgreSQL 18.6 cluster:

1. `20261210000000_init_baseline`
2. `20261210180000_phase1_security_and_integrity`
3. `20261210190000_add_organization_product_edition`
4. `20261212000000_phase2b_hierarchy_ed25519_commands_telemetry_rls`
5. `20261213000000_ira002_policy_assignment_isolation`
6. `20261213010000_ira001_runtime_rls_and_role`
7. `20261213020000_ira009_session_organization_binding`
8. `20261213030000_ira001_partition_rls_and_function_hardening`

`prisma migrate status` reported `8 migrations found in prisma/migrations` and `Database schema is up to date!`.

### 2. Least-Privilege Role Separation Matrix

| Role                  | Attributes                                                                       | Member of `veyonix_app` | DDL / `_prisma_migrations` | Tenant Table Access                                                                      | Cleanup Function (`veyonix_cleanup_expired_records`)                                               |
| --------------------- | -------------------------------------------------------------------------------- | ----------------------- | -------------------------- | ---------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| `veyonix`             | Migration owner                                                                  | N/A                     | YES (migrations only)      | Owner                                                                                    | Owner (app refuses under `RLS_ENFORCE_RUNTIME_ROLE=true`)                                          |
| `veyonix_app`         | `NOLOGIN`, `NOSUPERUSER`, `NOBYPASSRLS`                                          | N/A (policy role)       | NO                         | RLS-governed (parent tables only)                                                        | NO (`REVOKED`)                                                                                     |
| `veyonix_runtime`     | `LOGIN`, `NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOBYPASSRLS`, `INHERIT`   | YES                     | NO (`42501`)               | RLS-governed via parent tables (`0` rows unscoped); child partitions `REVOKED` (`42501`) | NO (`42501`)                                                                                       |
| `veyonix_maintenance` | `LOGIN`, `NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOBYPASSRLS`, `NOINHERIT` | NO (`REVOKED`)          | NO (`42501`)               | NO (`42501` on `devices` etc.)                                                           | YES (requires `app.maintenance_authorized='true'`, non-null cutoff `>=24h` old, batch `[1,50000]`) |

### 3. Row-Level Security & Child-Partition Protection (`PostgresRlsIsolation.test.ts` — 10/10)

- **19 parent tenant tables verified** with `relrowsecurity = true` AND `relforcerowsecurity = true`: `sites`, `device_groups`, `organization_features`, `devices`, `policies`, `policy_assignments`, `policy_versions`, `compiled_policies`, `device_commands`, `telemetry_batches`, `telemetry_host_metrics`, `telemetry_activity_events`, `telemetry_event_dedup`, `device_update_rollouts`, `device_assignments`, `device_group_memberships`, `enrollment_tokens`, `invitations`, `audit_logs`.
- **All 6 telemetry child partitions verified** (`telemetry_host_metrics_{2026_12,2027_01,default}`, `telemetry_activity_events_{2026_12,2027_01,default}`):
  - `ENABLE` + `FORCE ROW LEVEL SECURITY` enabled with matching `ORG` and `DEVICE` policies.
  - Direct `SELECT`/`INSERT`/`UPDATE`/`DELETE` revoked from `PUBLIC`, `veyonix_app`, `veyonix_runtime`, and `veyonix_maintenance`; live probes confirmed `SQLSTATE 42501` under both unscoped and `ORG` contexts.
  - Parent partitioned queries (`telemetry_host_metrics`) continue working with strict `ORG`/`DEVICE` isolation and fail closed (`0` rows) when unscoped.
- **Automatic future-partition hardening verified:** Creating `telemetry_host_metrics_2027_03` inside a rolled-back transaction triggered `trg_veyonix_harden_telemetry_partitions` (`ddl_command_end` with re-entrancy guard `veyonix.in_partition_hardening`), automatically applying `FORCE RLS` and revoking `veyonix_runtime` direct privileges.
- **`SECURITY DEFINER` function audit verified:** `veyonix_resolve_policy_scope(UUID)` confirmed dropped; all 15 remaining `veyonix_*` functions have `PUBLIC` `EXECUTE = false`; `audit_logs` `UPDATE`/`DELETE`/`TRUNCATE` confirmed denied (`42501`).
- **Transaction & pool-reuse isolation verified:** Single-connection pool tests confirmed zero GUC leakage after both committed and rolled-back transactions, nested cross-org context switching rejected (`ForbiddenError`), `DEVICE` scope isolated to a single device with write/delete denied, and 10 concurrent interleaved multi-org transactions strictly isolated.
- **Cross-tenant trigger enforcement verified (`IRA-002`):** `policy_assignments` rejects cross-tenant `TENANT`/`SITE`/`GROUP`/`DEVICE` targets and mismatched `organizationId`; `compiled_policies` rejects spoofed `organizationId`/`tenantId` on `INSERT` and `UPDATE` with `SQLSTATE 42501`.

### 4. Compatibility & Operational Caveats

- **PostgreSQL 17 Compatibility:** Not yet executed on PostgreSQL `17` (local binary is `18.6`). `.github/workflows/ci.yml` targets `postgres:17-alpine` with both `veyonix_runtime` and `veyonix_maintenance` provisioned.
- **Managed PostgreSQL Caveat (P1):** `CREATE EVENT TRIGGER` is wrapped in `EXCEPTION WHEN insufficient_privilege THEN NULL`. Non-superuser managed DB deployments (e.g., RDS/Cloud SQL) must explicitly run `SELECT veyonix_harden_telemetry_partitions();` after creating or attaching new telemetry partitions.

---

## Conclusion

All 8 Prisma migrations deploy cleanly from scratch on PostgreSQL 18.6, and **database-layer RLS & privilege separation are genuinely enforced and verified** under `veyonix_runtime` and `veyonix_maintenance` with `RLS_ENFORCE_RUNTIME_ROLE=true`. Application-level filtering is defense-in-depth only, not a substitute for RLS.

---

## Outstanding Actions

1. Run `.github/workflows/ci.yml` `integration-tests` job against exact `postgres:17-alpine`.
2. Add explicit `SELECT veyonix_harden_telemetry_partitions();` step to future automated partition-creation jobs and managed-PG deployment runbooks.
3. Ensure production deployment injects strong unique passwords for `veyonix_runtime` and `veyonix_maintenance` via secrets management.
