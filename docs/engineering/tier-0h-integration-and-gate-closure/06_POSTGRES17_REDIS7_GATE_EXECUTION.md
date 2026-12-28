# 06 — Exact PostgreSQL 17 & Redis 7 Gate Execution (`EXT-02`)

**Workstream:** D — PostgreSQL 17 and Redis 7 Qualification  
**Gate ID:** `EXT-02`  
**Status:** **`BLOCKED`**

---

## 1. Live Host Capability Probe

Executed on `2026-12-23T07:22:00Z`:

- `/usr/lib/postgresql/17/bin/postgres` → **`MISSING`** (host has PostgreSQL `18.6` only)
- `redis-server --version` → **`8.0.6`** (host lacks Redis `7.x`)
- `docker` / `podman` → **`MISSING`** (cannot spin up `postgres:17-alpine` or `redis:7-alpine`)

Compatibility with PostgreSQL 17 and Redis 7 is **NOT extrapolated** from local PostgreSQL 18.6 / Redis 8.0.6 test passes.

---

## 2. Exact Owner-Authorized Closure Procedure

Execute against exact `postgres:17-alpine` and `redis:7-alpine` (either via `.github/workflows/ci.yml` `integration-tests` matrix leg `pg_version: '17', redis_version: '7'`, or on a Docker-enabled host):

1. Start `postgres:17-alpine` with `scram-sha-256` auth and `redis:7-alpine` with `infra/docker/redis/redis.conf` + `--requirepass` (`noeviction`, `FLUSHALL`/`FLUSHDB`/`DEBUG` renamed).
2. Verify empty DB migrations `1..12`, incremental upgrade `1..10 → 11 → 12`, double `prisma/seed.ts` idempotency, and `veyonix_verify_telemetry_partitions() = 0`.
3. Verify invalid-password rejection for SCRAM-SHA-256 and Redis `NOAUTH`.
4. Verify `veyonix_runtime` (`NOSUPERUSER`, `NOBYPASSRLS`) is denied DDL and denied `veyonix_drop_expired_telemetry_partition`, while `veyonix_maintenance` executes partition checks cleanly.
5. Run with `RLS_ENFORCE_RUNTIME_ROLE=true`:
   - `pnpm --filter=@veyonix/backend test:integration`
   - `pnpm --filter=@veyonix/backend test:e2e` (including `Tier0FProductization.e2e.test.ts` and `Tier0GReleaseQualification.e2e.test.ts`)
6. Execute BullMQ queue & Lua monotonic policy cache tests + live Redis 7 outage (`200 → 503 → 200`) recovery.
7. Record the exact observed PostgreSQL 17 / Redis 7 test counts directly from runner output.
