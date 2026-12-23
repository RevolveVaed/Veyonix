# 03 — PostgreSQL 17 & Redis 7 External Infrastructure Qualification

**Mission ID:** `VEYONIX-T0E-PRODUCTION-QUALIFICATION`  
**Workstream:** B — PostgreSQL 17 and Redis 7 Exact Version Qualification  
**Exact Version Status (PG 17 / Redis 7):** **`BLOCKED`** (Host has PG `18.6` & Redis `8.0.6` only; no Docker, no `sudo`)  
**SCRAM-SHA-256 & Production Config Hardening (PG 18.6 / Redis 8.0.6):** **`PASS`**

---

## 1. Host Infrastructure Inventory

| Engine     | Target Production Version     | Local Host Version                    | Exact Target Status                                   |
| ---------- | ----------------------------- | ------------------------------------- | ----------------------------------------------------- |
| PostgreSQL | `17.x` (`postgres:17-alpine`) | `18.6` (`/usr/lib/postgresql/18/bin`) | **`BLOCKED`** — PG 17 binaries & Docker unavailable   |
| Redis      | `7.x` (`redis:7-alpine`)      | `8.0.6` (`/usr/bin/redis-server`)     | **`BLOCKED`** — Redis 7 binaries & Docker unavailable |

Exact PostgreSQL 17 and Redis 7 compatibility is **NOT claimed** from PostgreSQL 18.6 / Redis 8.0.6 runs. Both remain **`BLOCKED`** until executed in GitHub Actions (`integration-tests` and `docker` jobs pinned to `postgres:17-alpine` and `redis:7-alpine`) or a Docker staging host.

---

## 2. Production-Grade Database & Redis Qualification Closed Locally (PG 18.6 / Redis 8.0.6)

Although exact target major versions are unavailable locally, Tier 0E closed the prior Tier 0D **authentication-fidelity gap** (previous local runs used `trust` auth) by running all Tier 0E exercises against **SCRAM-SHA-256-enforced PostgreSQL `18.6`** and **password-authenticated Redis `8.0.6` with `infra/docker/redis/redis.conf`**.

### 2.1 SCRAM-SHA-256 Authentication & Role Separation (Drill 1 & Drill 2)

Disposable PostgreSQL `18.6` clusters were initialized with `--auth=scram-sha-256`, `password_encryption = 'scram-sha-256'`, and strict `pg_hba.conf` (`scram-sha-256` on both `local` and `127.0.0.1/32` — zero `trust` rules):

| Check                                                           | Result     | Evidence                                                                                                             |
| --------------------------------------------------------------- | ---------- | -------------------------------------------------------------------------------------------------------------------- |
| `pg_authid` verifier algorithm                                  | **`PASS`** | `veyonix:SCRAM-SHA-256`, `veyonix_maintenance:SCRAM-SHA-256`, `veyonix_runtime:SCRAM-SHA-256`                        |
| Invalid password rejection across all 3 roles                   | **`PASS`** | `SCRAM_INVALID_PW_REJECTED=3/3` (`veyonix`, `veyonix_runtime`, `veyonix_maintenance` all denied with wrong password) |
| All 10 Prisma migrations deployed cleanly                       | **`PASS`** | `10 migrations found in prisma/migrations; Database schema is up to date!`                                           |
| Partition RLS verification function                             | **`PASS`** | `SELECT count(*) FROM veyonix_verify_telemetry_partitions()` = **`0`**                                               |
| `veyonix_runtime` DDL privilege denied                          | **`PASS`** | `CREATE TABLE public.should_fail (id int)` denied (`POST_RESTORE_RUNTIME_DDL=DENIED_OK`)                             |
| `veyonix_runtime` strict RLS isolation (with & without context) | **`PASS`** | `TEL_ORG_A=1`, `DEV_ORG_A=1`, `TEL_ORG_B=1`, `TEL_NO_CTX=0`, `DEV_NO_CTX=0`                                          |

### 2.2 Critical Real-World Production Bug Discovered & Fixed (`T0E-BE-002` — Non-UTC Cluster Timezone)

During Drill 2 on this host (OS timezone `Asia/Kolkata`, `UTC+05:30`), initializing PostgreSQL without forcing `TimeZone=UTC` exposed a **P1 production defect (`T0E-BE-002`)**:

- **Root Cause:** Prisma stores `DateTime` columns as `TIMESTAMP(3) WITHOUT TIME ZONE` in UTC, while `veyonix_consume_enrollment_token(TEXT)` and `veyonix_cleanup_expired_records(TIMESTAMPTZ, INTEGER)` compared `rec."expiresAt" <= NOW()` and `device_commands."expiresAt" < NOW()`. On an `Asia/Kolkata` (`UTC+05:30`) PostgreSQL cluster, `TIMESTAMP <= TIMESTAMPTZ` casts the UTC value as IST, making every enrollment token or device command with TTL `< 5.5 hours` appear already expired (`400 INVALID_ENROLLMENT_TOKEN`)!
- **Two-Layer Fix Applied:**
  1. [apps/backend/src/bootstrap/prisma.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/bootstrap/prisma.ts#L173): Added `-c TimeZone=UTC` alongside `-c statement_timeout=...` on every `pg.Pool` connection.
  2. [apps/backend/prisma/migrations/20261222010000_t0e_utc_timestamp_functions/migration.sql](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/prisma/migrations/20261222010000_t0e_utc_timestamp_functions/migration.sql): Additive, zero-lock Migration 10 pinning both functions via `ALTER FUNCTION ... SET timezone = 'UTC'`.
- **Verification:** Re-running Drill 2 against an `Asia/Kolkata` (`SHOW TimeZone;` = `Asia/Kolkata`) SCRAM-SHA-256 PostgreSQL cluster succeeded immediately across all 4 Ed25519 device enrollments and 46,610+ telemetry events.

### 2.3 Redis Production Hardening Verification (`infra/docker/redis/redis.conf`)

Live verification against Redis `8.0.6` started with `infra/docker/redis/redis.conf --requirepass <secret>`:

| Check                                             | Result     | Observed Output                                                              |
| ------------------------------------------------- | ---------- | ---------------------------------------------------------------------------- |
| `maxmemory-policy`                                | **`PASS`** | `noeviction` (BullMQ jobs, locks & revocation keys never evicted)            |
| Unauthenticated `PING` rejected                   | **`PASS`** | `NOAUTH Authentication required.`                                            |
| `FLUSHALL` disabled                               | **`PASS`** | `ERR unknown command 'FLUSHALL'`                                             |
| `appendonly yes` / `appendfsync everysec`         | **`PASS`** | Loaded verbatim from `infra/docker/redis/redis.conf`                         |
| Live Redis stop → fail-closed API `/health/ready` | **`PASS`** | HTTP **`503`** during outage, auto-recovered to HTTP **`200`** after restart |

---

## 3. Pending Exact PostgreSQL 17 & Redis 7 Gate

To convert Workstream B from **`BLOCKED`** to **`PASS`**, execute the existing CI `integration-tests` and `docker` jobs (which pin `postgres:17-alpine` and `redis:7-alpine`) on GitHub Actions or a Docker staging host and archive:

1. `SELECT version();` confirming `PostgreSQL 17.x`.
2. `redis-cli INFO server | grep redis_version` confirming `7.x`.
3. `prisma migrate deploy` (all 10 migrations) + `veyonix_verify_telemetry_partitions() = 0`.
4. Full `test:integration` + `test:e2e` with `RLS_ENFORCE_RUNTIME_ROLE=true` and SCRAM-SHA-256 `veyonix_runtime` / `veyonix_maintenance`.
