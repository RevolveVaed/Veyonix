# 06 — Heartbeat, Telemetry & Health Qualification Preflight

## 1. Source-Verified Heartbeat Contract & Thresholds

Audited across `apps/agent/crates/heartbeat/src/sender.rs`, `apps/agent/crates/veyonix-agent/src/orchestrator.rs`, `apps/backend/src/config/agent.ts`, `apps/backend/src/config/index.ts`, and `apps/backend/src/modules/devices/presentation/controllers/AgentApiController.ts`:

- **Agent Default Cadence:** `heartbeat.interval_secs = 30`, `telemetry.collect_interval_secs = 10`, `telemetry.flush_interval_secs = 60`, `telemetry.max_queue_size = 10000`.
- **Backend Heartbeat Freshness Thresholds (`apps/backend/src/config/agent.ts:30-47`):**
  - `HEARTBEAT_HEALTHY_MINUTES` default = **`5`** (`ageMs <= 5m` -> `'healthy'`).
  - `HEARTBEAT_DEGRADED_MINUTES` default = **`15`** (`5m < ageMs <= 15m` -> `'degraded'`).
  - Beyond `15` minutes (or `lastSeenAt === null`) -> `'offline'`.
  - Validated on startup (`config/index.ts:260`): `HEARTBEAT_DEGRADED_MINUTES > HEARTBEAT_HEALTHY_MINUTES`.
  - Used consistently across `AdminDevicesController` (`heartbeatStatus` filter) and `OrganizationsController` fleet alerts (`5–15m` degraded, `>15m` offline).
- **WebSocket Liveness Threshold (separate from REST freshness):** `AGENT_OFFLINE_THRESHOLD_MS = 120000` (2 minutes) closes stale WebSocket sockets and expires Redis presence TTL.
- **Confirmed & Remediated Preflight Defect — `T0M7-PREFLIGHT-005` (P2 — Moderate):**
  - `apps/agent/crates/heartbeat/src/sender.rs:38-52` previously ran `sys.refresh_all()` + `Disks::new_with_refreshed_list()` synchronously inside the async `send_ping` future every 30s, stalling the main Tokio worker thread.
  - Remediated by offloading targeted `refresh_cpu_usage()` + `refresh_memory()` + `Disks::new_with_refreshed_list()` onto `tokio::task::spawn_blocking`, with automated test `heartbeat::sender::tests::collects_heartbeat_metrics_via_blocking_pool`.

## 2. Source-Verified Telemetry WAL & Outage Resilience

Audited across `apps/agent/crates/telemetry/src/queue.rs`, `flusher.rs`, and `AgentApiController.ts:548-680`:
- Events are serialized and AES-256-GCM encrypted in `StorageEngine` (`namespaces::TELEMETRY_QUEUE`), bounded to `max_queue_size` (oldest-first eviction).
- `TelemetryFlusher::flush()` acquires an async mutex (`flush_lock`), peeks up to `100` events WITHOUT deleting them, sends `POST /api/v1/agent/telemetry/batch` with a UUID `batchId` and per-event UUID `eventId`, and calls `queue.ack_batch(&keys)` **only after** receiving HTTP `200`.
- On network/backend failure, events remain durably queued in encrypted `sled` WAL across outages and service restarts; backend deduplicates replayed `eventId`s via `telemetry_event_dedup`.
- Corrupt/undecryptable WAL entries are quarantined (deleted) during `peek_batch` so one bad record cannot wedge delivery.

## 3. Live Windows 10 & Windows 11 Test Matrix (`BLOCKED`)

| Test ID | Scenario | Windows 10 | Windows 11 |
|---|---|---|---|
| `WIN-HB-001` | Initial + recurring 30s heartbeat reports version, status, CPU/RAM/disk, policyHash | `BLOCKED` | `BLOCKED` |
| `WIN-HB-002` | Connectivity interruption verifies `healthy` (<=5m) -> `degraded` (5–15m) -> `offline` (>15m) | `BLOCKED` | `BLOCKED` |
| `WIN-TEL-001` | Telemetry batch persistence in PostgreSQL + org/device attribution | `BLOCKED` | `BLOCKED` |
| `WIN-TEL-002` | Temporary backend/network outage buffers in encrypted WAL and flushes cleanly upon recovery without duplicates | `BLOCKED` | `BLOCKED` |
| `WIN-TEL-003` | Redis outage degrades safely without corrupting PostgreSQL durable records | `BLOCKED` | `BLOCKED` |
