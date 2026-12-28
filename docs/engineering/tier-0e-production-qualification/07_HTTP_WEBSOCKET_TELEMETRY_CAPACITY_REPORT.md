# 07 — Full-Stack HTTP + WebSocket Telemetry Capacity & Failure-Injection Report

**Mission ID:** `VEYONIX-T0E-PRODUCTION-QUALIFICATION`  
**Workstream:** F — Full-Stack HTTP + WebSocket Telemetry Load & Sustained Stress Qualification  
**Burst Tiers (`100` → `10,000` eps) & 60s Sustained HTTP+WS Test:** **`PASS`**  
**Failure-Injection & SIGTERM Matrix:** **`PASS`**  
**Long-Duration Soaks (`5-minute` & `15-minute`):** **`NOT RUN`** (explicitly outside single-session time budget; required in staging pre-pilot soak)

---

## 1. Test Architecture & Real Production Stack

Unlike Tier 0D's direct-repository `PrismaAnalyticsRepository` microbenchmark (`99,941` eps), Tier 0E drove **real end-to-end HTTP (`POST /api/v1/agent/telemetry/batch`) and live WebSocket (`/ws/v1/agent`) traffic** against **compiled production JavaScript** (`apps/backend/dist/server.js` + `apps/backend/dist/worker.js`) booted in `NODE_ENV=production`:

- **Process Separation:** `PROCESS_ROLE=api` (`dist/server.js`, `DATABASE_RUNTIME_URL` only — **zero `DATABASE_URL`**) + `PROCESS_ROLE=worker` (`dist/worker.js`, `DATABASE_RUNTIME_URL` + `DATABASE_MAINTENANCE_URL` — **zero `DATABASE_URL`**), `RLS_ENFORCE_RUNTIME_ROLE=true`, `SWAGGER_ENABLED=false`, `DATABASE_POOL_MAX=20`.
- **Database:** Disposable PostgreSQL `18.6` initialized with `--auth=scram-sha-256`, `pg_hba.conf` strict `scram-sha-256` (zero `trust`), OS cluster timezone `Asia/Kolkata` (`UTC+05:30`), all **10 Prisma migrations** applied.
- **Redis:** Disposable Redis `8.0.6` loaded with `infra/docker/redis/redis.conf` (`maxmemory-policy noeviction`, `appendonly yes`, `FLUSHALL`/`FLUSHDB`/`DEBUG` disabled) + `--requirepass`.
- **Enrolled Endpoints:** 4 real Ed25519 devices enrolled over HTTP (`POST /api/v1/agent/enroll` → `POST /api/v1/agent/auth/challenge` → `POST /api/v1/agent/auth/verify`) across 2 isolated organizations (`ScalerOrgA`, `ScalerOrgB`), each holding an active authenticated `/ws/v1/agent` WebSocket connection.

---

## 2. Major Performance Bottleneck Discovered & Remediated (`T0E-PERF-001`)

Running the initial baseline full-stack HTTP benchmark immediately exposed a real production bottleneck that the Tier 0D repository microbenchmark could not see:

- **Root Cause (`T0E-PERF-001`):** [AgentApiController.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/modules/devices/presentation/controllers/AgentApiController.ts) executed **2 sequential SQL round-trips per individual telemetry event** (`2N` queries per batch — `1,000` SQL queries per `500`-event HTTP batch!) inside one interactive Prisma transaction. This capped peak HTTP throughput at `4,575` eps (`436.01 ms` P50) and caused API RSS to grow `+72.0 MB` (`308.8 → 380.8 MB`) over 60 seconds of `500` eps sustained load.
- **Fix Applied:** Refactored `ingestTelemetryBatch` to deduplicate intra-batch IDs and execute **2 bulk parameterized `UNNEST` queries per collection** (`INSERT INTO telemetry_event_dedup ... FROM UNNEST(...) ON CONFLICT ("deviceId", "eventId") DO NOTHING RETURNING "eventId"` + bulk `INSERT INTO telemetry_activity_events` / `telemetry_host_metrics`) inside the same `withDeviceContext` RLS transaction — preserving 100% identical cross-partition idempotency and multi-tenant isolation while cutting SQL round-trips per `500`-event batch from **`1,000` → `2`**!

---

## 3. Measured Results: BEFORE vs AFTER `T0E-PERF-001`

### 3.1 Progressive HTTP Burst Tiers (`POST /api/v1/agent/telemetry/batch`)

| Tier         | Events | Batch / Concurrency | BEFORE Achieved (eps) | BEFORE P50 / P95 (ms) | **AFTER Achieved (eps)** | **AFTER P50 / P95 (ms)** | HTTP Errors |   Speedup |
| ------------ | -----: | ------------------- | --------------------: | --------------------: | -----------------------: | -----------------------: | ----------: | --------: |
| `100 eps`    |    100 | 25 × 2              |                 1,167 |         46.86 / 52.64 |                **2,327** |        **24.59 / 32.85** |         `0` |  **2.0×** |
| `500 eps`    |    500 | 50 × 4              |                 2,286 |        84.70 / 104.22 |                **8,589** |        **18.63 / 35.83** |         `0` |  **3.8×** |
| `1,000 eps`  |  1,000 | 100 × 4             |                 2,825 |       138.22 / 146.65 |               **18,281** |        **18.63 / 22.07** |         `0` |  **6.5×** |
| `5,000 eps`  |  5,000 | 250 × 4             |                 4,123 |       244.22 / 266.15 |               **32,806** |        **26.11 / 39.89** |         `0` |  **8.0×** |
| `10,000 eps` | 10,000 | 500 × 4             |                 4,575 |       436.01 / 444.27 |               **45,771** |        **41.20 / 52.82** |         `0` | **10.0×** |

### 3.2 Real 60-Second Sustained Steady-State HTTP + WebSocket Test (`500 eps` Paced)

| Metric                                            |             BEFORE `T0E-PERF-001` |                               **AFTER `T0E-PERF-001`** |
| ------------------------------------------------- | --------------------------------: | -----------------------------------------------------: |
| Duration                                          |                         `60.02 s` |                                          **`60.02 s`** |
| HTTP Batches / Events Accepted                    |       `240` req / `30,000` events |                        **`240` req / `30,000` events** |
| Sustained Rate                                    |                         `500` eps |                                          **`500` eps** |
| Latency P50 / P95 / P99                           | `117.88` / `127.92` / `134.62` ms |                     **`18.29` / `24.41` / `26.55` ms** |
| HTTP Errors                                       |                               `0` |                                                **`0`** |
| Live `/ws/v1/agent` Sockets / Pings / Disconnects |                  `4` / `48` / `0` |                                   **`4` / `48` / `0`** |
| API Process RSS (Start → End)                     |   `308.8 → 380.8 MB` (`+72.0 MB`) | **`290.8 → 267.6 MB` (`-23.2 MB`, flat/GC-reclaimed)** |
| Worker Process RSS (Start → End)                  |                `255.5 → 225.9 MB` |                                 **`210.7 → 180.8 MB`** |
| Active PostgreSQL Connections                     |               `7` (pool cap `20`) |                                **`7` (pool cap `20`)** |

### 3.3 Persistence, Idempotency & Multi-Tenant Integrity

| Check                                                                      | Result     | Measured Evidence                                                                               |
| -------------------------------------------------------------------------- | ---------- | ----------------------------------------------------------------------------------------------- |
| Total HTTP events accepted & persisted                                     | **`PASS`** | **`46,610` / `46,610`** (`23,460` Org A + `23,150` Org B, `zeroLoss: true`, `0` cross-org rows) |
| Idempotency replay (`batchId` re-submission)                               | **`PASS`** | HTTP `200`, `acceptedCount: 0`, `duplicateCount: 10`                                            |
| Probes (`/health/live`, `/ready`, `/startup`, worker `/ready`, `/metrics`) | **`PASS`** | All returned HTTP **`200`**                                                                     |

---

## 4. Failure-Injection & Graceful Shutdown Matrix

| Fault Scenario                                          | Expected Behavior                                                                             | Observed Result                                                    | Status     |
| ------------------------------------------------------- | --------------------------------------------------------------------------------------------- | ------------------------------------------------------------------ | ---------- |
| Malformed telemetry payload                             | Reject cleanly (`422`)                                                                        | HTTP **`422`**                                                     | **`PASS`** |
| Invalid device JWT                                      | Fail-closed auth (`401`)                                                                      | HTTP **`401`**                                                     | **`PASS`** |
| Live PostgreSQL fast restart (`pg_ctl restart -m fast`) | Pool absorbs drop without crashing; `/health/ready` recovers; post-restart telemetry persists | `pgRestartApiRecovered: true`, `postPgRestartBatchOk: true`        | **`PASS`** |
| Live Redis termination → recovery                       | `/health/ready` fails closed (`503`) during outage; recovers (`200`) after Redis restart      | `redisOutageReadyStatus: 503`, `redisRestartApiRecovered: true`    | **`PASS`** |
| `SIGTERM` to compiled API & Worker                      | Clean drain, exit code `0`, zero credentials in logs                                          | `apiExitCode: 0`, `workerExitCode: 0`, `secretLeakedInLogs: false` | **`PASS`** |

---

## 5. Honest Capacity Projection & Unexecuted Soaks

- **5-minute & 15-minute sustained soaks:** **`NOT RUN`** locally (explicitly required in staging before exceeding pilot scale).
- **Single-node capacity envelope (verified for `60s` + burst):** At `45,771` eps HTTP peak burst and `26.55 ms` P99 at `500` eps sustained, a single 4-vCPU / 8 GB RAM API node comfortably handles:
  - **Pilot (`5–10` devices, `<1` eps):** Negligible load (`<0.2%` of measured burst ceiling).
  - **Medium institution (`500` devices, ~`15–50` eps):** `<10%` of measured sustained baseline.
  - **Large institution (`5,000` devices, ~`150–500` eps):** Within single-node sustained baseline; horizontal 2-replica API deployment recommended for HA and failover headroom.
  - **Important caveat:** Current test used `4` WebSocket clients (not `1,000–5,000` simultaneous sockets) and PostgreSQL `18.6` on local loopback NVMe. Multi-hundred WebSocket fan-out and 15-minute staging soak MUST be run before scaling past 50 devices.
