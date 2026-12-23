# 08 — Backend Architecture Review

**Mission ID:** `VEYONIX-T0B-RG-01`
**Stack:** Fastify `5.12.8`, Prisma `7.10.1`, PostgreSQL `18.6` (target `17`), Redis `8.0.6` (target `7`), BullMQ `5.79.3`, Awilix `10.0.2`, Zod `3.25.76`, Pino `9.14.0`, OpenTelemetry `0.302.0`
**Audit Date (UTC):** `2026-12-21`

---

## Executive Summary

The Fastify 5 modular monolith displays **strong security fundamentals**: fail-closed JWT + Redis session + DB session verification, organization-scoped RBAC with DB-verified `SUPER_ADMIN` checks, PostgreSQL RLS via `AsyncLocalStorage` transaction proxies (`bootstrap/prisma.ts`), Ed25519-only device auth, durable C2 command state guards, graceful shutdown (`server.ts`, `worker.ts`), and **0 circular import cycles** across `apps/backend/src/`.

However, deep architectural review uncovered **5 P1 defects** (`DEF-016` through `DEF-020`) and **2 P2 defects** (`DEF-021`, `DEF-022`) plus smaller operational gaps that must be addressed before staging/production traffic at 1,000–10,000 devices.

---

## Investigation Scope

- Static architecture & circular-dependency graph scan across all `apps/backend/src/**/*.ts` (excluding `generated/`).
- Auth/RBAC/Ops middleware audit (`authenticate.middleware.ts`, `requirePermission.middleware.ts`, `requireDeviceAuth.middleware.ts`, `ops-auth.middleware.ts`).
- Database pool, RLS proxy, and transactions (`bootstrap/prisma.ts`, `config/index.ts`, `config/redis.ts`).
- BullMQ queues & standalone worker runtime (`queues/index.ts`, `worker.ts`, `workers/worker-runtime.ts`).
- Domain controllers & repositories (`AgentApiController.ts`, `AdminDevicesController.ts`, `AdminPolicyController.ts`, `OrganizationsController.ts`, `analytics.controller.ts`, `analytics.prisma.repository.ts`, `AuditLogPublisher.ts`, `AssignRole.usecase.ts`, `RegisterUser.usecase.ts`, `RefreshTokens.usecase.ts`, `VerifyEmail.usecase.ts`).
- WebSocket gateway & Redis registry (`websocket/gateway.ts`, `websocket/redis-registry.adapter.ts`).

---

## Actual Findings

### 1. Architecture & Codebase Health Highlights

- **Circular dependencies:** **0 cycles** detected via Tarjan SCC graph analysis over all `apps/backend/src/**/*.ts` imports.
- **Route protection:** All identity, organization, policy, device, analytics, and ops (`/metrics`, `/system`) routes enforce explicit auth + RBAC/device/ops middleware; `notifications` (`routes/index.ts`) is an empty Phase 3 stub.
- **Fail-closed security:** `authenticate.middleware.ts`, `requirePermission.middleware.ts`, and `requireDeviceAuth.middleware.ts` fail closed (`503`) on Redis outage; `audit_logs` uses bare `INSERT` without `RETURNING *` (`AuditLogPublisher.ts:32-59`).
- **Backend static verification (2026-12-21T09:00:54Z):** `typecheck` exit `0`, `lint` exit `0` (with `DEF-011` warning on TS `5.9.3`), `format:check` exit `0`.

### 2. Critical & Significant Architectural Defects

| ID            | Sev    | Location                                                               | Finding & Impact                                                                                                                                                                                                                                                                                                                                                                                                                     |
| ------------- | ------ | ---------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **`DEF-016`** | **P1** | `config/index.ts:68`, `docker-compose.yml:122,158`                     | `DATABASE_URL` is required unconditionally even when `DATABASE_RUNTIME_URL` is configured, forcing runtime `api`/`worker` containers to hold migration-owner/superuser DB credentials in `process.env`.                                                                                                                                                                                                                              |
| **`DEF-017`** | **P1** | `bootstrap/prisma.ts:161-166`                                          | `new pg.Pool(...)` has **no `pool.on('error', ...)` handler** (idle connection drops can crash Node via unhandled `'error'` event), and omits `connectionTimeoutMillis`, `idleTimeoutMillis`, and PostgreSQL `statement_timeout`.                                                                                                                                                                                                    |
| **`DEF-018`** | **P1** | `workers/worker-runtime.ts:465-515`, `RegisterUser.usecase.ts:311-319` | BullMQ workers 4–8 (`ANALYTICS`, `EMAIL`, `NOTIFICATIONS`, `REPORTS`, `WEBHOOKS`) are **log-only no-op stubs**. Verification emails are never delivered, and **plaintext `verificationToken` is stored inside Redis BullMQ job payloads** (also logged via `{ to: job.data.to }`, leaking PII).                                                                                                                                      |
| **`DEF-019`** | **P1** | `analytics.prisma.repository.ts:8-79`                                  | `PrismaAnalyticsRepository` is actually an **unbounded in-memory array (`visits[]`/`usages[]`)**, not PostgreSQL! Causes OOM DoS under sustained agent ingestion, loses all data on restart, breaks multi-node consistency, and bypasses RLS.                                                                                                                                                                                        |
| **`DEF-020`** | **P1** | `AdminPolicyController.ts:160-195,157`                                 | `recompilePolicyTargets()` **silently skips `SITE`, `GROUP`, and `TENANT` targets** (only handles `DEVICE`, `ORGANIZATION`, `USER`), runs synchronous N+1 DB recompilation inside the interactive HTTP Prisma transaction (5s default timeout risk at 1k–10k devices), and writes `redisPolicyCache.setCompiledPolicy()` **before** DB transaction commit (stale/phantom cache on rollback).                                         |
| **`DEF-021`** | **P2** | `AgentApiController.ts:575-624`                                        | `ingestTelemetryBatch()` loops up to `500` metrics + `500` activity events performing **2 sequential SQL round-trips per item** (up to **2,000 sequential queries** inside one interactive Prisma transaction!). Will hit transaction timeout and saturate PG pools at scale; replace with bulk `UNNEST` CTE insert.                                                                                                                 |
| **`DEF-022`** | **P2** | `websocket/gateway.ts:238-284,437-454`                                 | (1) On connect, `connectionRegistry.registerAgent()` executes asynchronously without a Lua compare-and-set timestamp/generation check, so a slow async register from an older connection can briefly overwrite a fast reconnected socket's Redis routing key. (2) Liveness sweep fires unbatched concurrent async Redis/WS calls for **all** connected agents simultaneously (up to 10,000 simultaneous promises/commands per tick). |

### 3. Additional Backend Reliability & Security Notes

- **Unbounded query & skewed stats (`OrganizationsController.ts:193-220`):** `getDashboardStats()` loads _every_ org device into memory (no `groupBy`/`count`) and calculates `blockedActions` & `policyViolations` over only the latest `10` audit log rows (`take: 10`).
- **Command idempotency cross-device quirk (`AdminDevicesController.ts:268-280`):** `deviceCommand.findUnique({ organizationId, idempotencyKey })` returns the existing command even if the caller submitted the same key for a **different `deviceId`** — should return `409 Conflict` when `existing.deviceId !== device.id`.
- **Minor enumeration oracle (`AgentApiController.ts:274-287,321-334`):** Unknown devices return HTTP `401`, whereas revoked/suspended devices throw `DeviceSuspendedError` (different status/code), letting callers distinguish enrolled revoked UUIDs from unknown UUIDs.
- **Worker `close()` Redis safety (`worker-runtime.ts:568-582`):** Cleanly races `redis.quit()` with a 2s unref'd timeout before `redis.disconnect()`.
- **Missing `prisma` indexes:** See Report `04` §2 (`device_commands(status, expiresAt)`, `audit_logs(organizationId, createdAt DESC)`, `refresh_tokens(expiresAt)`, `sessions(expiresAt)`).
- **`DEF-011` (P3):** `packages/eslint-config` pins `@typescript-eslint@^7.0.0` + `eslint@8.57.0` against backend `typescript@5.9.3`, printing parser compatibility warning on every lint run.

---

## Evidence References

- Backend static checks: `steps/3476/output.txt` (`BE_TYPECHECK_EXIT=0`, `BE_LINT_EXIT=0`, `BE_FORMAT_EXIT=0`).
- Circular dependency scan: Python Tarjan SCC script (`BACKEND CIRCULAR DEPENDENCIES: 0 cycles`).
- Backend runtime test suite (`146/146` passed): `steps/3334/output.txt` (`2026-12-21T08:38:50Z`).

---

## Relevant Files and Source Locations

- `apps/backend/src/config/index.ts:68-71` (`DEF-016`)
- `apps/backend/src/bootstrap/prisma.ts:161-166` (`DEF-017`)
- `apps/backend/src/workers/worker-runtime.ts:465-515` (`DEF-018`)
- `apps/backend/src/modules/analytics/infrastructure/prisma/analytics.prisma.repository.ts:8-79` (`DEF-019`)
- `apps/backend/src/modules/policies/presentation/controllers/AdminPolicyController.ts:157-195` (`DEF-020`)
- `apps/backend/src/modules/devices/presentation/controllers/AgentApiController.ts:274-334,575-624` (`DEF-021`)
- `apps/backend/src/websocket/gateway.ts:238-284,437-454` (`DEF-022`)
- `apps/backend/src/modules/organizations/presentation/controllers/OrganizationsController.ts:193-220`
- `apps/backend/src/modules/devices/presentation/controllers/AdminDevicesController.ts:268-280`

---

## Commands Executed

```bash
pnpm --filter=@veyonix/backend typecheck     # exit 0
pnpm --filter=@veyonix/backend lint          # exit 0 (DEF-011 TS 5.9.3 warning)
pnpm --filter=@veyonix/backend format:check  # exit 0
python3 <Tarjan SCC circular dependency scan over apps/backend/src>  # 0 cycles
```

---

## Results

- Static quality: **PASS** (0 errors, 1 `DEF-011` warning).
- Circular dependencies: **0 cycles**.
- Architectural defects catalogued: **5 P1 (`DEF-016`–`DEF-020`) + 2 P2 (`DEF-021`–`DEF-022`) + 3 minor notes**.

---

## Limitations

- Load/stress benchmarking (1,000–10,000 concurrent WS agents / telemetry ingestion throughput) was not executed locally.
- Zero backend source files were modified per Section 12 policy (changes require explicit architectural/security approval).

---

## Recommendations

1. **P1 Sprint (next):** Fix `DEF-016` (drop owner `DATABASE_URL` from runtime), `DEF-017` (`pg.Pool` error listener + timeouts), `DEF-018` (wire SMTP/Resend email delivery & redact/encrypt token handling in Redis), `DEF-019` (persist analytics in PostgreSQL telemetry tables with RLS), and `DEF-020` (enqueue BullMQ `policy-sync` jobs post-commit instead of synchronous N+1 inside tx).
2. **P2 Hardening:** Convert `ingestTelemetryBatch` to bulk `UNNEST` (`DEF-021`), chunk WS liveness sweep & add Lua register guard (`DEF-022`), enforce `deviceId` match on command `idempotencyKey`, and replace `getDashboardStats` full fetch with SQL `COUNT`/`GROUP BY`.

---

## Acceptance Criteria

- [x] Full architectural review of Fastify 5 backend completed across all Section 8 dimensions.
- [x] Zero circular dependencies verified.
- [x] Every discovered defect backed by exact file/line references and concrete remediation guidance.
