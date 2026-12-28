# 09 — Integrated System Qualification & Live Failure Injection

**Workstream:** H — Production-Like Integration & Failure Injection  
**Environment:** Disposable SCRAM-SHA-256 **PostgreSQL 18.6** (`veyonix_runtime` + `veyonix_maintenance`) + authenticated **Redis 8.0.6** (`infra/docker/redis/redis.conf`) + compiled ESM `apps/backend/dist/server.js` under `TZ=Asia/Kolkata` and `UTC`  
**Status:** **`PASS` (Locally Verified — Staging PG 17 / Redis 7 & 5m/15m Soaks Remain Pending)**

---

## 1. Live Failure-Injection Matrix Executed in Tier 0G

|   # | Injected Failure / Adversarial Scenario                                                                             | Expected Security / Reliability Behavior                               | Observed Evidence                                                                             | Status     |
| --: | ------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- | ---------- |
|   1 | **Live Redis Outage (`kill redis-server`) on Compiled `dist/server.js` (`TZ=Asia/Kolkata`, `NODE_ENV=production`)** | `/health/ready` transitions `200 → 503`; auth fails closed `503`       | `FI_READY_BEFORE_REDIS_OUTAGE=200`, `FI_READY_DURING_REDIS_OUTAGE=503`                        | **`PASS`** |
|   2 | **Redis Recovery After Outage**                                                                                     | API automatically reconnects and restores readiness without restart    | `FI_READY_AFTER_REDIS_RECOVERY=200`                                                           | **`PASS`** |
|   3 | **Graceful `SIGTERM` on Compiled `dist/server.js`**                                                                 | Clean exit code `0`, zero secrets in `api.log`                         | `FI_API_SIGTERM_EXIT=0`, `FI_API_LOGS_ZERO_SECRETS=PASS`                                      | **`PASS`** |
|   4 | **Interleaved Concurrent Org A / Org B Pooled Transactions + Deliberate Exceptions (`ROLLBACK`)**                   | Zero cross-tenant RLS context bleed across `pg.Pool` connections       | `10` concurrent tasks (`2` rolled back): Org B reads `0` Org A devices                        | **`PASS`** |
|   5 | **Mid-Session Legacy Role Revocation (No Redis Flush)**                                                             | Immediate `403` on next API call (zero 300s stale cache window)        | `200` → DB `userRole.deleteMany` → immediate `403` (`Tier0GReleaseQualification.e2e.test.ts`) | **`PASS`** |
|   6 | **Immediate `USER` Privacy Erasure Session Eviction**                                                               | Erased user's active JWT fails closed immediately (`401`)              | `GET /users/me` `200` → `POST /privacy/erasures` → immediate `401`                            | **`PASS`** |
|   7 | **Expired Privacy Export Artifact Download**                                                                        | Rejects `403` and purges expired artifact from storage                 | Backdated `expiresAt` → `GET /download` returns `403`                                         | **`PASS`** |
|   8 | **Revoking Scoped Role After Target Device Soft-Delete**                                                            | Succeeds cleanly (`200`) via Migration 12 trigger                      | `DELETE /scoped-roles/:id` returns `200`                                                      | **`PASS`** |
|   9 | **Invalid Ed25519 / Revoked Device / Oversized WS Frames / Terminal Command Overwrite**                             | Fail closed across REST & `/ws/v1/agent`                               | `AgentV1Ed25519AndRealtime.e2e.test.ts` (`5/5` passed)                                        | **`PASS`** |
|  10 | **Updater Activation Crash & Tampered Artifact / Symlink / Path Traversal**                                         | Rejects untrusted artifact; restores `KNOWN_GOOD` binary byte-for-byte | Rust `updater.rs` (`13/13` tests passing)                                                     | **`PASS`** |
|  11 | **Policy Recompilation Concurrency & Monotonic Redis Cache**                                                        | Advisory-locked sequential versioning; post-commit monotonic Lua cache | `Tier0CRemediation.e2e.test.ts` (`2/2` passed)                                                | **`PASS`** |

---

## 2. Integrated Multi-Tenant Enrollment & Timezone Verification

- Executed full end-to-end enrollment (`POST /devices/tokens` with `siteId`/`groupId` → `POST /api/v1/agent/enroll` Ed25519 → `/auth/challenge` → `/auth/verify` → `/telemetry/batch` → `POST /devices/:id/commands` → `POST /devices/:id/revoke`) across both `Asia/Kolkata` and `UTC` site timezones.
- Confirmed zero timezone drift in token expiry, session expiry, and UTC-pinned SQL functions (`SET timezone = 'UTC'`).
- Confirmed compiled `dist/server.js` runs strictly under `DATABASE_RUNTIME_URL` (`veyonix_runtime`) without `DATABASE_URL` migration-owner credentials injected into `env -i`.
