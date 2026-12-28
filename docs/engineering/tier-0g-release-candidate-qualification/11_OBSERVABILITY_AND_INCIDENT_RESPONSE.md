# 11 — Observability, Log Secret-Redaction & Incident Response Runbooks

**Workstream:** J — Observability & Incident Response  
**Status:** **`PASS` (`T0G-OBS-001` Remediated & Unit-Tested; Complete 10-Scenario Operator Runbook Pack Established)**

---

## 1. Observability & Log Redaction Audit (`T0G-OBS-001` Closed)

Auditing [logger.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/config/logger.ts) identified that Pino's `req` serializer logged raw `req.url` including query strings (which could expose `?token=...`, `?otp=...`, or PII search queries into log aggregators) and omitted `*.REDIS_PASSWORD`, `*.REDIS_URL`, `*.artifactPath`, `*.ed25519PrivateKey`, and `*.signingKey` from `redact.paths`.

- **Remediated:** `req.url` now strips query strings (`req.url.split('?', 1)[0]`), and all 5 additional secret paths were added to `redact.paths`.
- **Verified:**
  - Unit test in [Tier0GSecurityHardening.test.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/tests/unit/security/Tier0GSecurityHardening.test.ts) confirms `/api/v1/auth/verify-email?token=super_secret...` serializes strictly as `/api/v1/auth/verify-email`.
  - Live failure-injection log scan (`FI_API_LOGS_ZERO_SECRETS=PASS`) confirms zero PostgreSQL, Redis, or JWT secrets appear in production `dist/server.js` logs even during Redis outage errors.

### Verified Operational Signals

- **Health & Readiness:** `GET /health/live` (process liveness), `GET /health/ready` (verifies PG `SELECT 1` + Redis `PING`; verified `200 → 503 → 200` across live Redis outage/recovery), Worker readiness (`WORKER_HEALTH_PORT /health/ready`).
- **Prometheus Metrics (`GET /metrics`, protected by `X-Metrics-Token`):** `veyonix_ws_connected_agents`, `veyonix_commands_issued_total`, `veyonix_commands_latency_seconds`, `veyonix_policy_compilations_total`, `veyonix_worker_jobs_processed_total`, plus HTTP latency/status histograms.
- **OpenTelemetry:** Active trace context injected into every Pino JSON log via `getActiveTraceContext()` mixin; `x-correlation-id` propagated into `audit_logs`.

---

## 2. Actionable Incident Response Runbooks (All 10 Scenarios)

|   # | Incident Scenario                       | Detection Signal                                                                     | Immediate Operator Response                                                                                                                                                                                                                                       |
| --: | --------------------------------------- | ------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
|   1 | **PostgreSQL Outage / Pool Exhaustion** | `/health/ready` returns `503`; PG pool errors in Pino                                | Check PG primary & `pg_stat_activity`; verify `veyonix_runtime` connection limits; fail over replica if HA; confirm `/health/ready` returns `200` before re-enabling ingress.                                                                                     |
|   2 | **Redis Outage / Memory Pressure**      | `/health/ready` `503`; auth requests fail closed `503` (by design!)                  | Verify `redis-server` health & `INFO memory` (`noeviction`); restore Redis instance; API/Worker self-heal automatically (verified live in Workstream H5).                                                                                                         |
|   3 | **BullMQ Worker Crash / Queue Backlog** | Worker `/health/ready` `503`; growing queue wait counts                              | Inspect worker logs (`PROCESS_ROLE=worker`); restart worker container; verify `DATABASE_MAINTENANCE_URL` is configured for cleanup worker; confirm backlog drains.                                                                                                |
|   4 | **Compromised Endpoint Device**         | Unexpected telemetry, suspicious command failures, or stolen laptop                  | Immediately execute **Revoke Device** (`POST /organizations/:orgId/devices/:deviceId/revoke`) — sets `REVOKED` in PG, writes Redis revocation flag, broadcasts WS `session.revoke` close (`4403`), blocks all future auth/heartbeats.                             |
|   5 | **Unauthorized C2 Command Attempt**     | `403` bursts or unexpected `COMMAND_ISSUED` audit logs                               | Inspect `audit_logs` by `actorId`/`correlationId`; revoke suspect user's `ScopedRoleAssignment` (`DELETE /scoped-roles/:id`) or sessions immediately (0ms DB effect); enable legal hold if forensic preservation needed.                                          |
|   6 | **Failed / Regressed Policy Rollout**   | Spike in `outOfSyncPolicyDevices` or agent enforcement errors                        | Run `POST /api/v1/policies/preview` against affected device; publish corrective new policy version (monotonic version bump invalidates Redis cache & pushes `policy.invalidated` over WS).                                                                        |
|   7 | **Agent Auto-Update Failure**           | `UPDATE_AGENT` `FAILED` or rollback journal `ROLLED_BACK`                            | Confirm agent reverted to last known-good version via `GET_AGENT_STATUS`; verify release manifest Ed25519 signature, `minSupportedVersion`, and SHA-256 before republishing.                                                                                      |
|   8 | **Suspected Cross-Tenant Exposure**     | Any unexpected org ID in logs/reports or `veyonix_verify_telemetry_partitions() > 0` | Immediately place affected orgs under `legalHold=true`, run `SELECT * FROM veyonix_verify_telemetry_partitions()` & `assertRuntimeDatabaseRole` check, rotate compromised tokens, escalate to Security Lead & DPO.                                                |
|   9 | **Privacy Erasure / Retention Failure** | `privacy_data_requests.status = FAILED` or `BLOCKED_LEGAL_HOLD`                      | Check `errorMessage` (409 indicates active legal hold — verify with legal/DPO before lifting); re-run idempotent erasure (`POST /privacy/erasures`) safely once transient storage/DB fault clears.                                                                |
|  10 | **Disaster Recovery Backup Restore**    | Catastrophic DB corruption or accidental deletion                                    | Restore latest `pg_dump -Fc` or PITR WAL basebackup into clean DB; verify `_prisma_migrations=12`, `veyonix_verify_telemetry_partitions()=0`, and `has_function_privilege('veyonix_runtime', ...)=f`; replay post-backup erasure ledger before reopening ingress. |
