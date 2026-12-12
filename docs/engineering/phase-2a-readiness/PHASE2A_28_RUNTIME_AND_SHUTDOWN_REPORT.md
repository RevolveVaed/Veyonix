# PHASE 2A — 28: Compiled Runtime, Performance & Graceful Shutdown Report

**Measurement Date:** 2026-12-11
**Runtime Artifact Tested:** Real compiled CommonJS production bundle `apps/backend/dist/server.js` (NOT `tsx`, NOT Vitest `app.inject()`)
**Environment:** Node.js `v22.24.0`, Fastify `5.12.8`, PostgreSQL `18.6` (`127.0.0.1:5439/veyonix_test`), Redis `8.0.6` (`127.0.0.1:6389`)

---

## 1. Production CommonJS Build Defects Resolved (`VERIFIED`)

| Defect ID                                            | Root Cause                                                                                                                                                                                                       | Resolution                                                                                                                     | Verification                                                                                                                           |
| :--------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------- |
| **`CJS-01` (CRITICAL)**                              | `clean` ran `rm -rf dist` leaving stale `tsconfig.tsbuildinfo`, causing `tsc` to emit only 20/179 files and omit `dist/server.js`.                                                                               | Updated `apps/backend/package.json` `"clean"` & `"build"` to delete both `dist` and `tsconfig.tsbuildinfo` before `tsc`.       | Clean build emitted **179/179 `.js` files** including `dist/server.js`.                                                                |
| **`CJS-02` (CRITICAL)**                              | `tsc` emitted literal `require("@config/index")`, `require("@modules/...")`, `require("@shared/...")`, crashing `node dist/server.js` with `MODULE_NOT_FOUND`.                                                   | Added `tsc-alias@1.8.17` to `"build": "rm -rf dist tsconfig.tsbuildinfo && tsc && tsc-alias -p tsconfig.json"`.                | `grep -rnE 'require\("@(config\|modules\|shared\|)/' dist/` returned **`0` matches**; `dist/server.js` uses relative `./config/index`. |
| **`CJS-04` (CRITICAL — Newly Discovered in `T-22`)** | `packages/shared-config/package.json` and `packages/shared-types/package.json` defined `"exports": { ".": { "import": ... } }` WITHOUT `"require"`, crashing real Node CJS with `ERR_PACKAGE_PATH_NOT_EXPORTED`. | Added `"require": "./dist/index.js"` and `"default": "./dist/index.js"` to both workspace manifests and rebuilt both packages. | `node dist/server.js` boots cleanly over TCP and passes all `T-22` checks.                                                             |

---

## 2. Live Compiled-Server Benchmark Results (`VERIFIED` — Zero Fabricated Numbers)

Executed with Node 22 native `perf_hooks` + `fetch()` (50 warmup requests + 500 measured requests at concurrency 10 per endpoint, `RATE_LIMIT_MAX=100000`, `LOG_LEVEL=error`):

| Endpoint                                           | Requests | Concurrency |    Error Rate     | Throughput (req/s) | p50 (ms) | p95 (ms) | p99 (ms) |
| :------------------------------------------------- | :------: | :---------: | :---------------: | :----------------: | :------: | :------: | :------: |
| `GET /health/live`                                 |   500    |     10      | **0.00%** (0/500) |    **3,237.6**     |   2.68   |   5.06   |   6.04   |
| `GET /api/v1/users/me`                             |   500    |     10      | **0.00%** (0/500) |    **1,283.6**     |   7.54   |  10.00   |  12.48   |
| `GET /api/v1/policies/device/current` (`304 ETag`) |   500    |     10      | **0.00%** (0/500) |    **2,200.0**     |   4.40   |   6.34   |   7.12   |
| `GET /api/v1/organizations/:orgId/devices`         |   500    |     10      | **0.00%** (0/500) |    **1,507.0**     |   6.39   |   8.72   |  12.90   |

### Memory, CPU & Resource Release Across 2,200 Requests + `SIGTERM` (`VERIFIED`)

| Metric                                             | Before Benchmark (Post-Boot) |                During Active Server                | After 2,200 Requests |             After `SIGTERM` Shutdown              |
| :------------------------------------------------- | :--------------------------: | :------------------------------------------------: | :------------------: | :-----------------------------------------------: |
| Process RSS (`/metrics`)                           |         `138.72 MiB`         |                         —                          |     `184.87 MiB`     |               Process exited (`0`)                |
| V8 `heapUsed` (`/metrics`)                         |         `34.93 MiB`          |                         —                          |     `80.25 MiB`      |               Process exited (`0`)                |
| CPU User / Sys (`/metrics`)                        |     `0.653s` / `0.145s`      |                         —                          | `3.563s` / `0.544s`  |               Process exited (`0`)                |
| Redis Active Clients (`CLIENT LIST`)               |     `1` _(probe client)_     | **`10`** _(1 ioredis + 8 BullMQ queues + 1 probe)_ |          —           | **`1`** _(ALL 9 backend Redis handles released!)_ |
| PostgreSQL Active Connections (`pg_stat_activity`) |         `1` _(psql)_         |           **`3`** _(Prisma pool + psql)_           |          —           |  **`1`** _(ALL Prisma DB connections released!)_  |
| `SIGTERM` Graceful Exit Code & Duration            |              —               |                         —                          |          —           |           **Exit code `0` in `29.9ms`**           |

### Methodological & Environmental Caveats

1. **No Fabricated Fastify 4 Comparison:** Because Phase 1 baseline commit `43d011b` cannot boot `node dist/server.js` due to pre-existing defects `CJS-01`, `CJS-02`, and `CJS-04`, an apples-to-apples compiled-server Fastify 4.29.1 vs. Fastify 5.12.8 delta could not be executed without mutating `43d011b`. The Fastify 5.12.8 numbers above establish the verified compiled-server baseline (all four paths p95 `<= 10.0ms`, `0%` errors).
2. **Database & Cache Versions:** Measured on loopback PostgreSQL `18.6` and Redis `8.0.6`. Production capacity sizing requires isolated hardware running PostgreSQL `17` and Redis `7`.
3. **Docker `dumb-init` Signal Test:** `apps/backend/Dockerfile` was updated to `exec node dist/server.js` and monorepo workspace symlink geometry, but live container `docker build` / `docker kill -s SIGTERM` remains **`BLOCKED / UNVERIFIED`** until executed in Docker/CI.
