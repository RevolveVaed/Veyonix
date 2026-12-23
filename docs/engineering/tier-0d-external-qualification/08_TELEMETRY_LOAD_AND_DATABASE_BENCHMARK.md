# 08 — Telemetry Load & Database Performance Benchmark (Workstream F)

**Status:** **`PASS`** (Up to **`99,941` events/sec** achieved under live PostgreSQL `18.6` `veyonix_runtime` RLS + Redis `8.0.6` auth/`noeviction`; zero data loss; zero cross-tenant leakage; live PostgreSQL restart recovery passed).

---

## 1. Benchmark Architecture & Environment

- **Target Path:** `withDeviceContext(runtimePrisma, { tenantId, organizationId, deviceId })` → `PrismaAnalyticsRepository.saveWebsiteVisits()` (parameterized PostgreSQL `UNNEST` bulk inserts into declaratively range-partitioned `telemetry_activity_events` under `FORCE ROW LEVEL SECURITY` using least-privilege `veyonix_runtime`).
- **Database:** Disposable local PostgreSQL `18.6` (`127.0.0.1:54399`, `veyonix_bench_test`, `poolMin: 2`, `poolMax: 16`, `connectionTimeoutMs: 5000`, all 9 migrations deployed).
- **Cache/Queue:** Disposable local Redis `8.0.6` (`127.0.0.1:6399`, `infra/docker/redis/redis.conf`, `--requirepass`, `maxmemory-policy noeviction`, `FLUSHALL`/`FLUSHDB`/`DEBUG` disabled).
- **Tenants:** 2 isolated organizations (`BenchOrgA`, `BenchOrgB`), 4 active devices each (`8` total devices), interleaved concurrent writes.
- **Script:** `scratch/t0d_telemetry_bench.ts` executed cleanly in `task-3968` (exit `0`).

---

## 2. Measured Progressive Throughput Tiers (100 → 10,000 Events)

| Tier           | Events Written | Batch / Concurrency |  Elapsed | Achieved Throughput |  Batch P50 |  Batch P95 |  Batch P99 | Errors | RSS Before → After | PG Conns | Redis Ping |
| -------------- | -------------: | ------------------- | -------: | ------------------: | ---------: | ---------: | ---------: | -----: | ------------------ | -------: | ---------: |
| **100 eps**    |          `100` | `25` / `2`          | `0.022s` |     **`4,621` eps** | `16.25 ms` | `16.34 ms` | `16.34 ms` |    `0` | `223.6 → 226.5 MB` |      `3` |  `0.45 ms` |
| **500 eps**    |          `500` | `50` / `4`          | `0.025s` |    **`19,629` eps** |  `9.70 ms` | `18.16 ms` | `18.16 ms` |    `0` | `226.5 → 230.7 MB` |      `5` |  `0.28 ms` |
| **1,000 eps**  |        `1,000` | `100` / `5`         | `0.020s` |    **`50,817` eps** |  `8.33 ms` | `15.06 ms` | `15.06 ms` |    `0` | `230.7 → 231.6 MB` |      `6` |  `0.30 ms` |
| **5,000 eps**  |        `5,000` | `250` / `8`         | `0.062s` |    **`80,183` eps** | `21.75 ms` | `37.71 ms` | `37.71 ms` |    `0` | `231.6 → 260.2 MB` |      `9` |  `0.18 ms` |
| **10,000 eps** |       `10,000` | `500` / `10`        | `0.100s` |    **`99,941` eps** | `41.27 ms` | `83.85 ms` | `83.85 ms` |    `0` | `262.0 → 257.6 MB` |     `11` |  `0.31 ms` |

**Key Takeaways:**

- Bulk `UNNEST` writes under `veyonix_runtime` RLS comfortably exceeded the `10,000` events/sec target by nearly 10x (`99,941` eps burst, P95 `83.85 ms`, `0` errors) with bounded pool utilization (`11/16` connections) and zero unbounded Node.js heap/RSS growth (`257.6 MB` post-10k burst).
- _Caveat:_ These measurements exercise direct repository + PostgreSQL RLS + Redis on local loopback without full TLS/HTTP reverse-proxy network RTT; sustained multi-minute HTTP-edge load testing on staging hardware is recommended before exceeding 10k endpoints.

---

## 3. Multi-Tenant Isolation & Integrity Verification Under Load

| Organization | Expected Written | Actual Persisted (SQL Summary via `veyonix_runtime`) |        Cross-Tenant Read Attempts | Foreign Rows Returned | Result     |
| ------------ | ---------------: | ---------------------------------------------------: | --------------------------------: | --------------------: | ---------- |
| `BenchOrgA`  |          `8,300` |                                              `8,300` | `listWebsiteVisits(orgB.device0)` |               **`0`** | **`PASS`** |
| `BenchOrgB`  |          `8,300` |                                              `8,300` | `listWebsiteVisits(orgA.device0)` |               **`0`** | **`PASS`** |
| **Total**    |     **`16,600`** |                              **`16,600`** (`0` lost) |                2 cross-org probes |               **`0`** | **`PASS`** |

---

## 4. Failure Mode & Resilience Verification

| Failure Simulation                                                         | Observed Behavior                                                                                       | Classification                   | Result                                                                                           |
| -------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- | -------------------------------- | ------------------------------------------------------------------------------------------------ |
| Missing RLS context (`repo.listWebsiteVisits` outside `withOrgContext`)    | Threw `ForbiddenError` immediately before SQL execution                                                 | Fail-closed                      | **`PASS`**                                                                                       |
| Live PostgreSQL fast restart (`pg_ctl restart -m fast`) during active pool | `pgRestartUncaughtErrors: 0` (`pool.on('error')` handled idle client reset); `pgRestartRecovered: true` | Graceful recovery                | **`PASS`**                                                                                       |
| Redis `noeviction` + `FLUSHALL` blocked + Lua monotonic cache              | `maxmemory-policy=noeviction`, `FLUSHALL` rejected, Lua v5 write accepted & stale v3 rollback rejected  | Hardened                         | **`PASS`**                                                                                       |
| Redis rate-limit/revocation outage (`Fastify5Compatibility.e2e.test.ts`)   | API returns HTTP `503 Service Unavailable`                                                              | Fail-closed                      | **`PASS`**                                                                                       |
| Invalid DB password (`--auth=trust` local PG harness artifact)             | Local disposable `initdb --auth=trust` ignores password auth on `127.0.0.1`                             | Harness limitation (NOT app bug) | **`NOT RUN`** under `scram-sha-256` _(Docker Compose `postgres:17-alpine` uses `scram-sha-256`)_ |
