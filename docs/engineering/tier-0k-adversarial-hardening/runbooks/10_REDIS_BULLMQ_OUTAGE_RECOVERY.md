# Runbook 10 — Redis & BullMQ Outage, Fail-Closed Behavior & Recovery

**System:** Veyonix Control Plane (Redis 7 target / Redis 8.0.6 locally verified, BullMQ 5.79.3)
**Design Principle:** PostgreSQL is the durable source of truth; Redis handles session/device revocation caching, distributed rate limiting, WebSocket pub/sub routing, and BullMQ job processing.

---

## 1. Expected Fail-Closed Behavior During a Redis Outage

Veyonix is intentionally architected **NOT to silently bypass security checks** when Redis becomes unreachable:

| Endpoint / Subsystem               | Behavior During Redis Outage                                                                                                                                                   | Rationale                                                                                                                              |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------- |
| `GET /health/live`                 | `200 OK`                                                                                                                                                                       | Process event loop is alive; orchestrator should NOT crash-loop healthy API containers because of external Redis failure               |
| `GET /health/ready` (API & Worker) | `503 Service Unavailable`                                                                                                                                                      | Removes degraded instance from load-balancer rotation                                                                                  |
| Authenticated API requests         | `503 Service Unavailable`                                                                                                                                                      | Prevents revoked sessions or revoked devices from bypassing Redis revocation checks (`Phase 1` security invariant)                     |
| Rate limiter                       | Fail-closed or controlled rejection depending on middleware                                                                                                                    | Prevents unthrottled brute-force bypass during Redis downtime                                                                          |
| WebSocket `/ws/v1/agent`           | New connections fail closed; connected agents retain local enforcement of cached policies on disk (`T0K-RUST-013`) and buffer telemetry in encrypted sled WAL (`T0K-RUST-010`) | Zero security drop on endpoints while control plane recovers                                                                           |
| BullMQ Workers                     | Pause job acquisition and retry connection with bounded exponential backoff                                                                                                    | No jobs lost from PostgreSQL source-of-truth tables (`email_verifications`, `password_resets`, `device_commands`, `compiled_policies`) |

---

## 2. Diagnosis Checklist

1. Check Redis process/container health and authentication:
   ```bash
   REDISCLI_AUTH="${REDIS_PASSWORD}" redis-cli -h "${REDIS_HOST}" -p "${REDIS_PORT}" ping
   REDISCLI_AUTH="${REDIS_PASSWORD}" redis-cli -h "${REDIS_HOST}" -p "${REDIS_PORT}" INFO memory replication persistence
   ```
2. Verify mandatory Redis safety config (`infra/docker/redis/redis.conf`):
   - `maxmemory-policy` MUST be **`noeviction`** (evicting BullMQ locks or security revocation keys causes silent security/job failures!).
   - `appendonly yes` with `appendfsync everysec`.
   - `FLUSHALL`, `FLUSHDB`, and `DEBUG` renamed to `""`.
3. Inspect memory pressure (`used_memory` vs `maxmemory`): if Redis hit OOM (`OOM command not allowed when used memory > 'maxmemory'`), inspect BullMQ completed/failed retention (`removeOnComplete`, `removeOnFail`) and scale `maxmemory` BEFORE restarting.

---

## 3. Recovery & Backlog Drain Procedure

1. Restore Redis service (failover to replica or restart with persisted AOF `/data/appendonly.aof`).
2. Monitor API and Worker readiness endpoints until both return `200 OK`:
   ```bash
   curl -sf "${APP_BASE_URL}/health/ready"
   curl -sf "http://127.0.0.1:${WORKER_HEALTH_PORT:-3001}/health/ready"
   ```
3. **Avoid Thundering Herd:** Agents automatically reconnect with exponential backoff + jitter (`T0K-RUST-016` / `ReconnectPolicy`) and flush buffered sled WAL telemetry in bounded batches (idempotent via `batchId` + `eventId` dedup).
4. **Verify Pending Durable Work:**
   - Unsent verification/password-reset emails: trigger or await cleanup/reconciliation of `email_verifications` / `password_resets` (`deliveryStatus = 'FAILED'`).
   - Pending C2 commands: agents automatically pick up `PENDING` commands via REST fallback on next heartbeat (`hasPendingCommands: true`).
   - Monitor `/metrics` (actual exported metrics in `apps/backend/src/modules/metrics/metrics.registry.ts`: `veyonix_ws_connected_agents`, `veyonix_worker_jobs_processed_total`, `veyonix_commands_issued_total`, `veyonix_commands_latency_seconds`, `veyonix_telemetry_events_ingested_total`, `veyonix_auth_failures_total`) until backlog returns to steady state.
