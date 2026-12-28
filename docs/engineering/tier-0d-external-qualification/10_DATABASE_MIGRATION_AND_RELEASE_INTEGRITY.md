# 10 — Database Migration & Release Integrity + Logical Commit Plan (Workstream H)

**Status:** **`PASS`** (All 9 migrations audited & verified on BOTH empty-DB and incremental 1..8 → seed → 9 upgrade paths; 226 working-tree entries inventoried; 8-group logical commit plan prepared without staging or committing).

---

## 1. Chronological Audit of All 9 Prisma Migrations

| #   | Migration Directory                                               | Purpose                                                                                                                                                                                                                                                           | Safety & Idempotency Audit                                                                                             |
| --- | ----------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| 1   | `20261210000000_init_baseline`                                    | Core baseline schema (`tenants`, `organizations`, `users`, `sessions`, `roles`, `devices`, `policies`, etc.)                                                                                                                                                      | Clean baseline DDL; extensions (`pgcrypto`, `uuid-ossp`).                                                              |
| 2   | `20261210180000_phase1_security_and_integrity`                    | Phase 1 FK orphan guards & integrity constraints                                                                                                                                                                                                                  | Explicitly fails on orphaned `devices`/`enrollment_tokens` rather than silently deleting.                              |
| 3   | `20261210190000_add_organization_product_edition`                 | Adds `ProductEdition` (`EDUCATION`, `ENTERPRISE`)                                                                                                                                                                                                                 | Additive enum/column; safe for existing rows.                                                                          |
| 4   | `20261212000000_phase2b_hierarchy_ed25519_commands_telemetry_rls` | Sites, groups, Ed25519 keys, durable C2, declaratively partitioned telemetry tables, initial RLS                                                                                                                                                                  | Additive tables & partitions (`2026_12`, `2027_01`, `default`).                                                        |
| 5   | `20261213000000_ira002_policy_assignment_isolation`               | `veyonix_sync_tenant_id`, `veyonix_sync_compiled_policy_scope`, `veyonix_validate_policy_assignment_scope` (`SECURITY DEFINER`, `SET search_path = public`)                                                                                                       | Rejects cross-tenant target assignment & tenant moves.                                                                 |
| 6   | `20261213010000_ira001_runtime_rls_and_role`                      | Creates `veyonix_app` & `veyonix_runtime` (`NOBYPASSRLS`), enables + forces RLS on all tenant tables, boundary `SECURITY DEFINER` helpers                                                                                                                         | All functions set `SET search_path = public`.                                                                          |
| 7   | `20261213020000_ira009_session_organization_binding`              | Binds `sessions` to `organizationId`                                                                                                                                                                                                                              | Additive column/index/FK.                                                                                              |
| 8   | `20261213030000_ira001_partition_rls_and_function_hardening`      | Creates `veyonix_maintenance`, hardens all child partitions (`ENABLE/FORCE RLS` + `REVOKE ALL`), drops `veyonix_resolve_policy_scope`, revokes `PUBLIC EXECUTE` on all `veyonix_*`, reinforces append-only `audit_logs`, bounds `veyonix_cleanup_expired_records` | Verified live via `PostgresRlsIsolation.test.ts` (`12/12`).                                                            |
| 9   | `20261221000000_tier0c_security_remediation`                      | Additive `email_verifications` hardening columns (`organizationId`, `tokenNonce`, `deliveryStatus`, etc.), composite operational indexes, atomic `veyonix_create_telemetry_partition()` & read-only `veyonix_verify_telemetry_partitions()`                       | Verified on BOTH empty-DB (`9/9`) AND incremental upgrade (`1..8` → seed legacy row → `9` → `UPGRADE_MIGRATION_CHECK=1 | PENDING | 0`). |

Historical migrations `1..8` were **never edited** during Tier 0D.

---

## 2. Complete Working-Tree Change Inventory (226 Entries — `152` Modified, `18` Untracked Roots / `74` Expanded Untracked Files)

| Domain Group                                                                                                | Entry Count | Mission Provenance                                                                                      |
| ----------------------------------------------------------------------------------------------------------- | ----------: | ------------------------------------------------------------------------------------------------------- |
| `db_rls_migrations` (`apps/backend/prisma/`)                                                                |         `6` | Tier 0B (`migrations 5–8`), Tier 0C (`migration 9`, `schema.prisma`)                                    |
| `auth_email_identity` (`modules/identity/`, `shared/mail/`)                                                 |        `24` | Tier 0B (IRA-009), Tier 0C (`DEF-018`), Tier 0D (`T0D-MAIL-001/002`)                                    |
| `analytics_telemetry` (`modules/analytics/`)                                                                |         `5` | Tier 0C (`DEF-019`), Tier 0D (Zod v4 `z.enum`)                                                          |
| `policies_concurrency` (`modules/policies/`)                                                                |        `13` | Tier 0B (IRA-002), Tier 0C (`DEF-020`), Tier 0D (Zod v4 `z.record`)                                     |
| `devices_ws_workers` (`modules/devices/`, `websocket/`, `workers/`, `queues/`)                              |        `18` | Tier 0B (IRA-007), Tier 0C (`DEF-016/018/020`), Tier 0D (Zod v4, `heartbeatStatus`)                     |
| `config_bootstrap_core` (`apps/backend/src/config/`, `bootstrap/`, `presentation/`, `organizations/`, etc.) |        `28` | Tier 0B, Tier 0C (`DEF-016/017`), Tier 0D (Zod v4, `T0D-OPS-001` heartbeat thresholds)                  |
| `rust_agent` (`apps/agent/`)                                                                                |        `43` | Tier 0B (IRA-003/006), Tier 0C (`DEF-014/015`), Tier 0D (`T0D-WIN-001`)                                 |
| `deps_frontend` (`package.json`, `pnpm-lock.yaml`, `packages/*`, `apps/frontend/*`)                         |         `9` | Tier 0C (overrides + `react-router-dom`), Tier 0D (Zod v4, ESLint peers, `T0D-FE-001/002`, lazy routes) |
| `docker_ci_infra` (`Dockerfile`, `docker-compose.yml`, `.github/workflows/ci.yml`, `infra/`)                |         `6` | Tier 0B (IRA-008), Tier 0C (`DEF-016/023`), Tier 0D (`T0D-INFRA-001..004`)                              |
| `tests` (`apps/backend/tests/`, `apps/frontend/tests/`)                                                     |        `12` | Tier 0B, Tier 0C, Tier 0D (`Tier0DZodAndMailQualification.test.ts`, `frontend-runtime.test.tsx`)        |
| `docs_reports` (`docs/security/`, `docs/engineering/tier-0b-*`, `tier-0c-*`, `tier-0d-*`)                   |       `61+` | Tier 0B, Tier 0C, Tier 0D engineering reports & checkpoints                                             |
| `other` (`.prettierignore`)                                                                                 |         `1` | Pre-existing formatting config                                                                          |

---

## 3. Logical Commit Plan (Prepared ONLY — Zero Files Staged or Committed)

When the project owner authorizes local commits on `feat/hardening-and-roadmap`, stage and commit strictly in dependency order:

1. **Commit 1 — Database Security, RLS & Partition Hardening:**
   - `apps/backend/prisma/schema.prisma`, `apps/backend/prisma/migrations/20261213*`, `apps/backend/prisma/migrations/20261221000000_tier0c_security_remediation/`, `apps/backend/src/bootstrap/{prisma,container}.ts`, `apps/backend/src/config/{database,index,logger}.ts`, `apps/backend/.env.example`, `apps/backend/tests/integration/security/PostgresRlsIsolation.test.ts`
2. **Commit 2 — Authentication, Session Binding & Email Verification Security:**
   - `apps/backend/src/modules/identity/**`, `apps/backend/src/shared/mail/MailTransport.ts`, `apps/backend/src/queues/index.ts`, `apps/backend/tests/unit/security/Tier0CSecurityRemediation.test.ts`, `apps/backend/tests/unit/security/Tier0DZodAndMailQualification.test.ts`, `apps/backend/tests/e2e/security/Tier0CRemediation.e2e.test.ts`
3. **Commit 3 — Persistent RLS Analytics Repository:**
   - `apps/backend/src/modules/analytics/**`
4. **Commit 4 — Policy Recompilation Concurrency, Cache Monotonicity & WebSocket/Worker Hardening:**
   - `apps/backend/src/modules/policies/**`, `apps/backend/src/modules/devices/**`, `apps/backend/src/modules/organizations/**`, `apps/backend/src/config/agent.ts`, `apps/backend/src/websocket/**`, `apps/backend/src/workers/worker-runtime.ts`, `apps/backend/tests/e2e/{agent,platform,security}/**`
5. **Commit 5 — Rust Endpoint Agent Command Integrity, DPAPI ACL & Windows SCM Lifecycle:**
   - `apps/agent/**`
6. **Commit 6 — Dependency Remediation (Zod v4, ESLint Peers, Overrides) & Frontend Route Splitting/Auth Hardening:**
   - `package.json`, `pnpm-lock.yaml`, `apps/backend/package.json`, `packages/shared-config/package.json`, `packages/eslint-config/package.json`, `apps/frontend/**`, `.prettierignore`
7. **Commit 7 — Docker Multi-Stage Migrator, Compose 3-Role Isolation & Hardened CI/CD:**
   - `apps/backend/Dockerfile`, `docker-compose.yml`, `infra/docker/**`, `.github/workflows/ci.yml`
8. **Commit 8 — Engineering Audits, Qualification Reports & Checkpoints:**
   - `docs/security/**`, `docs/engineering/tier-0b-release-gate/**`, `docs/engineering/tier-0c-security-remediation/**`, `docs/engineering/tier-0d-external-qualification/**`

_Dependencies:_ Commit 1 MUST precede Commits 2–4 and 7; Commit 6's `apps/backend/src` Zod v4 updates MUST land with or immediately after Commit 1–4 before running CI `security-audit`.
