# 03 — PostgreSQL 17/18 & Redis 7/8 Compatibility Report (Workstream A2)

**Verdict by Target Stack:**

- **PostgreSQL `17` + Redis `7`:** **`BLOCKED`** (not installed locally; Docker Engine unavailable; configured in `.github/workflows/ci.yml` matrix)
- **PostgreSQL `18.6` + Redis `8.0.6`:** **`PASS`** (full live verification completed on disposable instances)

---

## 1. Environment Versions Inspected

| Component     | Target Version       | Host Available Version                            | Verification Status |
| ------------- | -------------------- | ------------------------------------------------- | ------------------- |
| PostgreSQL 17 | `postgres:17-alpine` | Not installed (`/usr/lib/postgresql/18/bin` only) | **`BLOCKED`**       |
| Redis 7       | `redis:7-alpine`     | Not installed (`redis-server v=8.0.6` only)       | **`BLOCKED`**       |
| PostgreSQL 18 | `postgres:18-alpine` | `PostgreSQL 18.6 (Debian 18.6-3)`                 | **`PASS`**          |
| Redis 8       | `redis:8-alpine`     | `Redis server v=8.0.6`                            | **`PASS`**          |

PostgreSQL 17 compatibility is **explicitly NOT inferred** from PostgreSQL 18.6 results.

---

## 2. Live PostgreSQL `18.6` Verification Matrix (`RLS_ENFORCE_RUNTIME_ROLE=true`)

| Check                                                  | Evidence                                                                                                                                                       | Result     |
| ------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------- |
| Empty-DB 9-migration deploy                            | `prisma migrate deploy` + `prisma migrate status` (`9 migrations found... Database schema is up to date!`)                                                     | **`PASS`** |
| Incremental upgrade (1..8 → seed → 9)                  | Seeded pre-Tier-0C `email_verifications` row survived Migration 9 (`1                                                                                          | PENDING    | 0`) | **`PASS`** |
| RLS + `FORCE ROW LEVEL SECURITY`                       | `PostgresRlsIsolation.test.ts` (`12/12` passed)                                                                                                                | **`PASS`** |
| `veyonix_runtime` role restrictions                    | Denied direct child partition DML (`42501`), `veyonix_cleanup_expired_records` (`42501`), `veyonix_create_telemetry_partition` (`42501`)                       | **`PASS`** |
| `veyonix_maintenance` role restrictions                | Zero tenant table access, denied `veyonix_create_telemetry_partition` (`42501`), permitted bounded authorized cleanup only                                     | **`PASS`** |
| Partition creation & verification helpers              | `veyonix_create_telemetry_partition` hardens detached table before attach even with event trigger disabled; `veyonix_verify_telemetry_partitions()` = `0 rows` | **`PASS`** |
| Advisory locks (`policy-compile:` & `policy-version:`) | `Tier0CRemediation.e2e.test.ts` concurrent policy version creation `[201, 201]` & deterministic compilation                                                    | **`PASS`** |
| Persistent RLS analytics & keyset pagination           | `PostgresRlsIsolation.test.ts` (`DEF-019`) + 16,600-event multi-tenant load benchmark (`0` loss, `0` cross-tenant leak)                                        | **`PASS`** |
| Pool lifecycle & live restart recovery                 | `pg_ctl restart -m fast` mid-pool: `0` uncaught exceptions (`pool.on('error')`), queries recovered automatically                                               | **`PASS`** |

---

## 3. Live Redis `8.0.6` Verification Matrix (`infra/docker/redis/redis.conf` + `--requirepass`)

| Check                                             | Evidence                                                                                                                 | Result     |
| ------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ | ---------- |
| Authentication (`--requirepass`)                  | All E2E & benchmark connections authenticated with password (`t0d_ci_redis_secret_987654`)                               | **`PASS`** |
| `maxmemory-policy noeviction`                     | Live `CONFIG GET maxmemory-policy` returned `noeviction`                                                                 | **`PASS`** |
| Dangerous commands disabled                       | Live `FLUSHALL` command rejected (`flushallBlocked: true`); `redis.conf` disables `FLUSHALL`, `FLUSHDB`, `DEBUG`         | **`PASS`** |
| BullMQ operation, retries & idempotency           | `Tier0CRemediation.e2e.test.ts` (`DEF-018`) & `WorkerAndObservability.e2e.test.ts` (`4/4` passed)                        | **`PASS`** |
| Lua script compatibility & monotonic policy cache | `RedisPolicyCache.setCompiledPolicyIfNewer` (`SET_IF_NEWER_VERSION_LUA`): wrote v5 (`true`), rejected stale v3 (`false`) | **`PASS`** |
| Fail-closed outage handling                       | `Fastify5Compatibility.e2e.test.ts` (`26/26` passed) confirms HTTP `503` on Redis outage                                 | **`PASS`** |
| Graceful worker & API Redis shutdown              | `CompiledServerLifecycle.e2e.test.ts` (`2/2`) + `WorkerAndObservability.e2e.test.ts` (`4/4`)                             | **`PASS`** |

---

## 4. PostgreSQL 17 / Redis 7 Compatibility Notes & CI Procedure

Static review of all 9 SQL migrations and Lua scripts found no PostgreSQL 18-only SQL syntax (`hashtextextended`, `pg_advisory_xact_lock`, declarative `PARTITION BY RANGE`, `ATTACH PARTITION`, `FORCE ROW LEVEL SECURITY`, `UNNEST`, and `COUNT(*) FILTER (...)` are all supported since PostgreSQL 11–14) and no Redis 8-only commands. However, actual runtime qualification on `postgres:17-alpine` + `redis:7-alpine` remains **`BLOCKED`** until executed via `.github/workflows/ci.yml`'s `integration-tests` matrix job (`pg_version: '17', redis_version: '7'`).
