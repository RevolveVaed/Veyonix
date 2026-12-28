# Tier 0K — Workstreams C & D: PostgreSQL 18.6, RLS Hardening, Indexes & Redis/BullMQ Qualification

- **Verification Timestamp (UTC):** `2026-12-25T13:57:22Z`
- **Local Infrastructure Tested:** PostgreSQL `18.6`, Redis `8.0.6` (`RLS_ENFORCE_RUNTIME_ROLE=true`)
- **External Infrastructure Note:** PostgreSQL `17` and Redis `7` remain `BLOCKED` locally (`EXT-02`); CI workflow `.github/workflows/ci.yml` executes both `PG 17 + Redis 7` and `PG 18 + Redis 8` matrix targets once authorized for remote push.
- **Migration Count:** `13` (`Migrations 1–12` untouched; additive Migration 13 `20261225000000_tier0k_rls_pgtemp_indexes_hardening` added).

---

## 1. Live PostgreSQL 18.6 Security Assertions (Migration 13)

All 13 migrations deployed cleanly onto a fresh disposable `veyonix_test` cluster initialized via `infra/docker/postgres/init.sql`, and all live PostgreSQL role-boundary assertions passed:

| Assertion                                                                                                  | Finding           | Role Tested             | Measured Result                                                                                                       |
| ---------------------------------------------------------------------------------------------------------- | ----------------- | ----------------------- | --------------------------------------------------------------------------------------------------------------------- |
| `SELECT COUNT(*) FROM public.veyonix_verify_telemetry_partitions()`                                        | `T0K-DB-011`      | `veyonix` (owner)       | **`0`** exposed partitions (checks `public`, `veyonix_app`, `veyonix_runtime`, and `veyonix_maintenance`)             |
| `CREATE TEMP TABLE pg_temp_attack(x int)`                                                                  | `T0K-DB-001` (P0) | `veyonix_runtime`       | **BLOCKED** (`permission denied for database`)                                                                        |
| `CREATE TEMP TABLE pg_temp_attack(x int)`                                                                  | `T0K-DB-001` (P0) | `veyonix_maintenance`   | **BLOCKED** (`permission denied for database`)                                                                        |
| `INSERT INTO public.permissions (...)`                                                                     | `T0K-DB-004` (P1) | `veyonix_runtime`       | **BLOCKED** (`permission denied for table permissions`)                                                               |
| `INSERT INTO public.agent_releases (...)`                                                                  | `T0K-DB-004` (P1) | `veyonix_runtime`       | **BLOCKED** (`permission denied for table agent_releases`)                                                            |
| `INSERT INTO public.audit_logs (..., "organizationId" = NULL, "tenantId" = orgA)`                          | `T0K-DB-003` (P1) | `veyonix_runtime`       | **BLOCKED** by `veyonix_sync_optional_org_tenant_id` trigger + `audit_logs_insert_isolation` RLS                      |
| `veyonix_maintenance_ensure_telemetry_partition(...)` without `app.maintenance_authorized`                 | `T0K-DB-007` (P1) | `veyonix_maintenance`   | **BLOCKED** (`42501: Maintenance authorization context is required.`)                                                 |
| `veyonix_maintenance_ensure_telemetry_partition(...)` with `SET LOCAL app.maintenance_authorized = 'true'` | `T0K-DB-007` (P1) | `veyonix_maintenance`   | **SUCCEEDED** (idempotent when partition already exists) and `veyonix_verify_telemetry_partitions()` remained **`0`** |
| `BIGINT` `uptimeSecs = 3_000_000_000` ingest + Privacy Export                                              | `T0K-DB-002` (P0) | `veyonix_runtime` (E2E) | **PASSED** (HTTP `200` ingest, HTTP `201` export, HTTP `200` download, zero `INT4` overflow or `BigInt` JSON crash)   |

---

## 2. Before vs. After Migration 13 SQL `EXPLAIN (ANALYZE, BUFFERS)` Benchmarks

- **Dataset:** Identical synthetic multi-tenant dataset seeded into two side-by-side PostgreSQL 18.6 databases: `veyonix_bench_pre` (Migrations 1–12) vs. `veyonix_bench_post` (Migrations 1–13), followed by `ANALYZE`:
  - `10` organizations, `500` devices (`50`/org), `2,500` compiled policy versions (`5`/device), `30,000` partitioned `telemetry_activity_events` (`3,000`/org), `6,000` `audit_logs` (`600`/org).

| Query                                                                                                                                                                                                    | Pre-Migration 13 Plan & Timing                                                                                                                      | Post-Migration 13 Plan & Timing                                                                                                                                                | Measured Improvement                                              |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------- |
| **Q1:** `SELECT DISTINCT ON ("deviceId") ... FROM compiled_policies WHERE "organizationId" = $1 ORDER BY "deviceId", version DESC`                                                                       | `Unique -> Sort (quicksort 42kB) -> Index Scan` — **`0.216 ms`**, `19` shared buffer hits                                                           | `Unique -> Index Scan using compiled_policies_org_device_version_desc_idx` (zero Sort!) — **`0.124 ms`**, `17` shared buffer hits                                              | **1.74× faster**, eliminates `O(N log N)` sort                    |
| **Q2:** `SELECT ... FROM telemetry_activity_events WHERE "organizationId" = $1 AND "ingestedAt" >= ... AND "occurredAt" >= ... AND action = 'BLOCK' ORDER BY "occurredAt" DESC, "eventId" DESC LIMIT 50` | `Limit -> Sort -> Append` (`Index Scan` removing `2,400` rows + `Seq Scan` on `2027_01`/`default`) — **`1.373 ms`**, **`3,036`** shared buffer hits | `Limit -> Incremental Sort -> Merge Append` via `telemetry_activity_events_*_organizationId_occurredAt_idx` (stops at `51` rows) — **`0.161 ms`**, **`19`** shared buffer hits | **8.53× faster**, **159.8× fewer buffer hits**                    |
| **Q3:** `SELECT ... FROM devices WHERE "organizationId" = $1 AND "deletedAt" IS NULL AND status = 'ACTIVE' AND hostname ILIKE '%LAB-1-15%' ORDER BY "lastSeenAt" DESC LIMIT 25`                          | `Index Scan using devices_organizationId_idx` — **`0.047 ms`**, `3` shared buffer hits                                                              | `Index Scan using devices_organizationId_idx` — **`0.043 ms`**, `3` shared buffer hits (`devices_hostname_trgm_idx` GIN index ready for larger 1k–10k+ org fleets)             | Equivalent at 50 devices/org; trigram index provisioned for scale |
| **Q4:** `SELECT ... FROM audit_logs WHERE "organizationId" = $1 AND action = $2 ORDER BY "createdAt" DESC LIMIT 50`                                                                                      | `Limit -> Sort (26kB) -> Index Scan` removing `583` filtered rows — **`0.085 ms`**                                                                  | `Limit -> Index Scan using audit_logs_org_action_createdAt_desc_idx` (zero Sort, `0` filtered rows) — **`0.037 ms`**                                                           | **2.30× faster**, eliminates sort & filter waste                  |

---

## 3. Redis 8.0.6 & BullMQ Hardening Verification

- **BullMQ v5 Colon-Free `jobId` & Event Adaptation (`T0K-REDIS-001`):** Verified via `Tier0KAdversarialHardening.test.ts` + live `WorkerAndObservability.e2e.test.ts` (`4/4` passed) + `Tier0CRemediation.e2e.test.ts` (`2/2` passed).
- **BullMQ Namespace Prefix (`T0K-REDIS-008`), TLS `rediss://`, ACL `username`, `UnrecoverableError` (`T0K-REDIS-005`):** Verified in unit tests and live E2E worker tests (`veyonix:bull` prefix + `veyonix:` Redis key prefix across `RedisSessionCache`, `RedisPolicyCache`, and `RedisConnectionRegistry`).
- **Dead Duplicate Command Worker Removed (`T0K-REDIS-004`):** Deleted unused `apps/backend/src/websocket/workers/command-dispatcher.worker.ts`; single hardened `AGENT` worker in `worker-runtime.ts` enforces `ACTIVE` device check, `receivers > 0` delivery verification, and `UnrecoverableError` on malformed payloads.
- **Live Backend Test Totals After Waves 1 & 2:**
  - Backend Unit: **93/93 passed** (`14` files, including `7` new Tier 0K adversarial unit tests)
  - Backend Integration: **23/23 passed** (`3` files, `RLS_ENFORCE_RUNTIME_ROLE=true`)
  - Backend E2E: **85/85 passed** (`78` existing across `9` files + `7` new Tier 0K adversarial E2E security tests in `Tier0KAdversarialSecurity.e2e.test.ts`)
