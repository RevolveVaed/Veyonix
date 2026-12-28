# Veyonix Tier 0K — Bounded Local Performance, WebSocket Concurrency & Redis Resilience Benchmarks

**Mission ID:** `VEYONIX-T0K-ADVERSARIAL-HARDENING`
**Executed (UTC):** `2026-12-25T16:06:58Z` – `2026-12-25T16:07:09Z`
**Runtime Mode:** Compiled production JavaScript (`apps/backend/dist/server.js`), `NODE_ENV=production`, `PROCESS_ROLE=api`, `RLS_ENFORCE_RUNTIME_ROLE=true`, least-privilege `veyonix_runtime` ONLY (`DATABASE_URL` unset).

---

## 1. Host & Infrastructure Environment

| Component                     | Measured Value                                                                                                            |
| ----------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| OS / Kernel                   | Linux `7.2.15+kali-amd64` (`x86_64`)                                                                                      |
| CPU                           | 16 logical cores                                                                                                          |
| RAM                           | 31 GiB total (~23 GiB available)                                                                                          |
| Node.js                       | `v22.24.0`                                                                                                                |
| PostgreSQL (disposable local) | PostgreSQL `18.6` (`max_connections=150`, `timezone=UTC`, SCRAM-SHA-256, all 13 migrations + `prisma:seed`)               |
| Redis (disposable local)      | Redis `8.0.6` (`maxmemory=256mb`, `maxmemory-policy=noeviction`, `appendonly yes`, `appendfsync everysec`, password auth) |

> **Scope Limitation (Honest Engineering Classification):** These are bounded, single-host local benchmarks on loopback (`127.0.0.1`) against PostgreSQL 18.6 and Redis 8.0.6. They demonstrate code-path performance, memory stability, tenant isolation, and fail-closed outage behavior — they do **NOT** replace multi-node staging soak testing (`EXT-08`) or PostgreSQL 17 / Redis 7 CI verification (`EXT-02`).

---

## 2. Multi-Tenant Bulk Telemetry Ingestion Benchmark

- **Workload:** 2 isolated organizations (`Bench Org Alpha` ENTERPRISE, `Bench Org Beta` EDUCATION), 10 Ed25519-authenticated devices (5 per org), 200 HTTP batches × 250 activity events = **50,000 events** at concurrency 10 against `POST /api/v1/agent/telemetry/batch`. Every event target intentionally included `?token=SECRET_STRIP_ME` to test live sanitization under load.

| Metric                                             |                                      Measured Result |
| -------------------------------------------------- | ---------------------------------------------------: |
| Target / Accepted Events                           |             **50,000 / 50,000** (`0` failed batches) |
| Persisted Rows in Partitioned PostgreSQL           | **25,000** (Org A) + **25,000** (Org B) = **50,000** |
| Wall-Clock Duration                                |                                          **1.364 s** |
| Sustained Ingestion Throughput                     |                                **36,648 events/sec** |
| Batch HTTP Latency — P50                           |                                         **64.39 ms** |
| Batch HTTP Latency — P95                           |                                         **79.86 ms** |
| Batch HTTP Latency — P99                           |                                        **124.40 ms** |
| Batch HTTP Latency — Max                           |                                        **126.36 ms** |
| Unstripped Query Secrets in DB (`SECRET_STRIP_ME`) |                                       **0 / 50,000** |
| Cross-Tenant Leakage via Org A Analytics API       |                                                **0** |
| API Server RSS (before → after)                    |                              `264.3 MB` → `317.3 MB` |

---

## 3. 100 Concurrent Ed25519-Authenticated WebSocket Agents, C2 & Live Revocation

- **Workload:** 100 distinct Ed25519-enrolled devices across both organizations simultaneously authenticated via challenge-response JWT and connected to `/ws/v1/agent`.

| Metric                                                | Measured Result |
| ----------------------------------------------------- | --------------: |
| Concurrent Connected & Ping/Pong Acked Agents         |   **100 / 100** |
| Total Connect + Ping/Pong Ack Elapsed Time            |    **112.2 ms** |
| C2 Command Creation (`GET_AGENT_STATUS`)              |    **HTTP 201** |
| Real-Time `command.dispatch` Delivery Latency over WS |    **23.31 ms** |
| Live Device Revocations Closed with WS Code `4403`    |     **10 / 10** |
| 10-Device Revocation Propagation Elapsed Time         |    **187.6 ms** |
| API Server RSS at 100 Active WS Connections           |    **333.1 MB** |

---

## 4. Controlled Redis Outage & Recovery Drill

- **Scenario 1 — Redis with AOF Persistence (`appendonly yes`, matching `infra/docker/redis/redis.conf`):**
  - **Pre-outage:** `GET /health/live = 200`, `GET /health/ready = 200`, `GET /api/v1/users/me = 200`.
  - **During outage (`SHUTDOWN SAVE`):** `GET /health/live = 200` (process remains alive), `GET /health/ready = 503`, `GET /api/v1/users/me = 503` (strict fail-closed — zero auth/revocation bypass!).
  - **Post-recovery (Redis restarted on same port/password with AOF):**
    - `/health/ready` returned `200` in **1,604.7 ms**.
    - Existing user session preserved seamlessly (`GET /api/v1/users/me = 200`).
    - Non-revoked agent reconnected over `/ws/v1/agent` and received `pong` (**`true`**).
    - Previously revoked device remained strictly blocked (**`HTTP 401 DEVICE_REVOKED`**).
    - API Server RSS post-recovery: **333.5 MB** (no leak).
- **Scenario 2 — Ephemeral Cold-Empty Redis Restart (observed in earlier `--appendonly no` run `task-5656`):**
  - Confirmed fail-closed design: when Redis restarts empty without AOF, existing access tokens fail closed with **`HTTP 401 AUTH_SESSION_EXPIRED`** rather than risking resurrection of revoked sessions, proving why `appendonly yes` + `maxmemory-policy noeviction` in `infra/docker/redis/redis.conf` is mandatory for seamless restarts.

---

## 5. Production Compiled Server Graceful Shutdown (`SIGTERM`)

| Metric                |                    Measured Result |
| --------------------- | ---------------------------------: |
| Signal Sent           | `SIGTERM` to `node dist/server.js` |
| Process Exit Code     |                            **`0`** |
| Shutdown Elapsed Time |                        **`54 ms`** |
