# Tier 0M.3 — Failure C: PostgreSQL 17 + Redis 7 Integration Job Root Cause

**Failed Job:** `Integration & E2E (PG 17 + Redis 7)` — Job ID `160987622301`
**URL:** https://github.com/Vaedshukla/Veyonix-/actions/runs/52065364936/job/160987622301
**Executed Commit in Run #12:** `204a9d12a41f1579bc50891b7233c17e3183bdc8` _(prior to Tier 0M.2 commit `d7a9223`)_

---

## 1. Evidence & Cross-Matrix Comparison With PG 18 + Redis 8

### GitHub API Observations (`GET /actions/jobs/160987622301` & `/check-runs/160987622301/annotations`)

- Steps 1–10 **all succeeded** on hosted `postgres:17-alpine` + `redis:7-alpine`:
  - Step 2 (`Initialize containers`, `postgres:17-alpine`): `05:53:37Z` -> `05:54:01Z` (`success`)
  - Step 4 (`Start hardened Redis 7 container (infra/docker/redis/redis.conf)`): `05:54:02Z` -> `05:54:04Z` (`success` — `PONG`, `maxmemory-policy=noeviction`, `FLUSHALL`/`FLUSHDB`/`DEBUG` denied)
  - Step 8 (`Generate Prisma client & deploy migrations`): `05:54:15Z` -> `05:54:19Z` (`success` — **all 13 migrations deployed cleanly on PostgreSQL 17**)
  - Step 9 (`Configure least-privilege veyonix_runtime and veyonix_maintenance passwords`): `05:54:19Z` -> `05:54:19Z` (`success`)
  - Step 10 (`Verify telemetry child partition hardening (DEF-004)`): `05:54:19Z` -> `05:54:19Z` (`success`, `EXPOSED=0`)
- **Step 11 (`Run integration tests (RLS + veyonix_runtime + veyonix_maintenance)`):** `05:54:19Z` -> `05:54:24Z` (**5 seconds total**), `conclusion=failure`, check-run annotation at **log line `69`**: `Process completed with exit code 1.`
- Steps 12–13 skipped; Step 14 (`Stop hardened Redis container`) succeeded.

### Raw Log Access Limitation (Honest Disclosure)

- Identically to Job `160987621768`, raw log retrieval via `GET /actions/jobs/160987622301/logs` returned `HTTP 403` without authentication, and the browser UI required sign-in (`"Sign in to view logs"`). Raw Step 11 stdout was therefore not directly readable.

---

## 2. PostgreSQL 17 vs PostgreSQL 18 Compatibility Audit

1. **Shared Root Cause Evidence:**
   - Both matrix legs ran the exact same job definition on `204a9d1` without pre-building `@veyonix/shared-types` and `@veyonix/shared-config` prior to Step 11.
   - Both legs passed Steps 1–10 (confirming zero migration, role, extension, partition, or hardened `redis.conf` failures on either PG 17/Redis 7 or PG 18/Redis 8).
   - Both legs failed Step 11 in `3–5s` at the **exact same log line (`69`)**, matching the deterministic clean-checkout `204a9d1` Vitest collection crash on `@veyonix/shared-config` (`0` tests executed).
2. **Static PostgreSQL 17 Compatibility Scan Across All 13 Migrations & Integration Tests:**
   - Scanned all 13 `apps/backend/prisma/migrations/*/migration.sql` files for PostgreSQL 18-only features (`uuidv7()`, `VIRTUAL` generated columns, `OLD`/`NEW` in `RETURNING`, `NOT ENFORCED` constraints, `WITHOUT OVERLAPS`): **`0` occurrences**.
   - Verified all extensions (`pgcrypto`, `uuid-ossp`, `pg_trgm`), system catalogs (`pg_roles`, `pg_class`, `pg_inherits`, `pg_proc`, `pg_namespace`, `pg_event_trigger`, `pg_event_trigger_ddl_commands()`), `FORCE ROW LEVEL SECURITY`, `ALTER ROLE ... NOBYPASSRLS`, and `SECURITY DEFINER` triggers are standard PostgreSQL 14–18 constructs.
   - Furthermore, Step 8 (`prisma migrate deploy`), Step 9 (`ALTER ROLE`), and Step 10 (`veyonix_verify_telemetry_partitions()`) **actually executed and passed on hosted `postgres:17-alpine`** in Run #12!
3. **Local Environment Limitation:**
   - Only PostgreSQL `18.6` (`/usr/lib/postgresql/18`) and Redis `8.0.6` are installed on this host, and Docker is unavailable.
   - Therefore, local runtime execution of `test:integration` and `test:e2e` on **PostgreSQL 17 + Redis 7** is **`NOT RUN` locally** and must be confirmed on hosted GitHub Actions once the owner authorizes pushing the corrected workflow.

---

## 3. Conclusion for Failure C

- **Root Cause:** Same shared-workspace build prerequisite missing before Step 11 on commit `204a9d1` — **already resolved for both matrix legs in local Tier 0M.2 commit `d7a9223`**.
- **Workflow Verification:** Confirmed that both `pg_version: '17' / redis_version: '7'` and `pg_version: '18' / redis_version: '8'` share the single corrected `integration-tests` job definition (shared packages built once before `test:integration`, single `pnpm --filter=@veyonix/backend build` before `test:e2e`, `if: always()` Redis cleanup preserved).
- **Remaining Gate:** Live hosted GitHub Actions execution of Steps 11–13 on `postgres:17-alpine` + `redis:7-alpine`.
