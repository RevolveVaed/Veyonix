# PHASE 2A — 11: Real Server Startup & Graceful Shutdown Audit

**Files Inspected:** `apps/backend/src/server.ts`, `apps/backend/src/app.ts`, `apps/backend/src/bootstrap/container.ts`, `apps/backend/src/queues/index.ts`, `apps/backend/src/shared/events/event-bus.ts`, `apps/backend/src/modules/analytics/application/commands/LogTelemetry.handler.ts`, `apps/backend/Dockerfile`, `apps/backend/package.json`.

---

## 1. Real Compiled Server Execution Trace (`VERIFIED`)

```text
node dist/server.js  (package.json "start" & Dockerfile:72)
  │
  ├── [BLOCKER #1: CJS-01] dist/server.js MISSING after `pnpm clean && pnpm backend:build`
  │     because `tsconfig.tsbuildinfo` is not deleted by `rm -rf dist`!
  │
  ├── [BLOCKER #2: CJS-02] Even if emitted, dist/server.js executes `require("@config/index")`
  │     → IMMEDIATE CRASH: `Error: Cannot find module '@config/index'`!
  │
  ▼ (Once CJS-01 + CJS-02 are resolved — or under `tsx src/server.ts`):
  1. `import 'dotenv/config'` (server.ts:7) loads `.env`
  2. `import { env } from '@config/index'` (server.ts:10) parses `envSchema` via Zod;
     calls `process.exit(1)` immediately if any required env var is missing/invalid.
  3. `import { createApp } from './app'` triggers transitive module evaluation:
     container.ts → LogTelemetryHandler → event-bus.ts → queues/index.ts
     └── **SIDE EFFECT (`HIGH`):** Eagerly instantiates **8 BullMQ `Queue` objects**
         (`analytics`, `email`, `notifications`, `agent`, `reports`, `cleanup`,
          `policy-sync`, `webhooks`) opening Redis connections AT IMPORT TIME!
  4. `bootstrap()` calls `const app = await createApp()`:
     a. `fastify({...})` instantiates Fastify + Pino logger.
     b. `app.decorateRequest('user'|'device'|'deviceId', null)`.
     c. `await registerContainer(app)`:
        - `await prisma.$connect()` (BLOCKS & throws if PostgreSQL unreachable!)
        - `new Redis(redisUrl, { ...redisConfig, lazyConnect: false })` (NON-BLOCKING; does NOT await `'ready'`!)
        - Registers 48 Awilix bindings + `onRequest` scope hook + `onClose` hook (`prisma.$disconnect()`, `redis.disconnect()`).
     d. `app.addHook('onRequest', correlationMiddleware)`.
     e. `await registerPlugins(app)` (Helmet, CORS, RateLimit w/ Redis, WebSocket, Cookie, Multipart, Swagger, Swagger UI).
     f. `await registerRoutes(app)` (40 application routes + `/docs`).
     g. `app.setErrorHandler(errorHandler)`.
     h. `app.addHook('onClose', ...)` + `app.addHook('onResponse', ...)`.
  5. `setupGracefulShutdown(() => app.close())` registers `process.once('SIGTERM'|'SIGINT')`.
  6. `await app.listen({ port: env.APP_PORT, host: env.APP_HOST })`.
```

---

## 2. Failure & Signal Lifecycle Analysis (`VERIFIED` / `INFERRED`)

| Scenario                                         | Observed Code Behavior                                                                                                                                                                                                                                                            |                    Assessment                     | Risk / Recommendation                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| :----------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :-----------------------------------------------: | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **PostgreSQL unavailable at startup**            | `container.ts:99` `await prisma.$connect()` throws before `app.listen()` → unhandled rejection in `bootstrap()` → `process.on('unhandledRejection')` → `process.exit(1)`.                                                                                                         |              Fails fast (`VERIFIED`)              | **LOW:** Clean fail-fast, though `setupGracefulShutdown` hasn't run yet and 8 eager BullMQ queues may already be connecting.                                                                                                                                                                                                                                                                                                                                           |
| **Redis unavailable at startup**                 | `container.ts:102` `new Redis(..., { lazyConnect: false })` does NOT await `redis.ping()` or `'ready'`. `app.listen()` succeeds; `/health/ready` & `/health` return `503`; all authenticated endpoints fail closed with `503`.                                                    |     Degraded fail-closed startup (`VERIFIED`)     | **LOW-MEDIUM:** Acceptable for orchestrated restarts (K8s/Docker readiness probe keeps traffic off `/health/ready` returning `503`), and `retryStrategy` stops after 10 retries (`redis.ts:16-21`). Note: if Redis recovers _after_ 10 retries (~25s), `retryStrategy` returning `null` leaves Redis permanently disconnected until process restart! Document as operational caveat.                                                                                   |
| **Port already occupied (`EADDRINUSE`)**         | `server.ts:30-33`: `catch (error)` logs `fatal` and calls `process.exit(1)` WITHOUT calling `await app.close()`.                                                                                                                                                                  |       Partial leak before exit (`VERIFIED`)       | **LOW:** Process exits immediately, OS reclaims sockets, though PG connections close abruptly instead of graceful `prisma.$disconnect()`. Recommend `await app.close().catch(() => {})` before `process.exit(1)`.                                                                                                                                                                                                                                                      |
| **`SIGTERM` / `SIGINT` graceful shutdown**       | `server.ts:36-53`: `process.once(signal, () => { void stopFn().then(() => process.exit(0)).catch(() => process.exit(1)); })`. `app.close()` stops accepting new HTTP connections, drains in-flight requests, runs `onClose` hooks (`prisma.$disconnect()`, `redis.disconnect()`). |   **HIGH RISK ON BULLMQ HANDLES (`VERIFIED`)**    | **HIGH:** The 8 eagerly created BullMQ `Queue` instances in `src/queues/index.ts` are **NEVER closed** in `app.addHook('onClose')`! `server.ts` masks this via explicit `process.exit(0)`, but `app.close()` alone (in smoke tests or programmatic shutdown) can leave open TCP handles until `exit(0)` kills them. Recommend exporting `closeAllQueues()` in `src/queues/index.ts` and calling it in `container.ts`'s `onClose` hook (or making queue creation lazy). |
| **Duplicate shutdown signals (`SIGTERM` twice)** | `process.once('SIGTERM', ...)` handles first signal; a second `SIGTERM` during `app.close()` uses Node's default termination handler (hard kill without finishing drain!).                                                                                                        |         Minor hardening gap (`VERIFIED`)          | **LOW:** If `SIGINT` arrives while `SIGTERM` is already draining, `stopFn()` runs a second time concurrently! Use an `isShuttingDown` guard boolean + shutdown timeout watchdog (e.g., 10s).                                                                                                                                                                                                                                                                           |
| **Pending HTTP requests on `SIGTERM`**           | Fastify 5 `app.close()` calls Node `server.close()`, closes idle keep-alive sockets (`closeIdleConnections`), waits for active requests to finish, then runs `onClose`.                                                                                                           |        Improved in Fastify 5 (`INFERRED`)         | Verify with live smoke test sending an in-flight request + `SIGTERM`.                                                                                                                                                                                                                                                                                                                                                                                                  |
| **Dockerfile Healthcheck & PID 1**               | `Dockerfile:65-72`: Uses `dumb-init --` as PID 1 (properly forwards `SIGTERM` to `node` — note `sh -c "... && node dist/server.js"` spawns a subshell; use `exec node dist/server.js` so `SIGTERM` reaches `node` directly instead of `sh`!).                                     | **MEDIUM DEFECT (`VERIFIED` in `Dockerfile:72`)** | `Dockerfile:72` runs `sh -c "node -e \"require('@prisma/client')\" && node dist/server.js"` WITHOUT `exec`! Under `dumb-init`, `SIGTERM` goes to `sh` and `node` may NOT receive graceful shutdown cleanly unless `exec node dist/server.js` is used!                                                                                                                                                                                                                  |

---

## 3. Disposable Live HTTP Server Smoke-Test Procedure (For Phase 2A Execution)

_(Do NOT execute during this read-only investigation; execute in Phase 2A WP-10 once Fastify 5 and CJS-01/CJS-02 are applied.)_

1. Start isolated ephemeral PostgreSQL (`127.0.0.1:5439/veyonix_test`) and Redis (`127.0.0.1:6389`).
2. Clean & build compiled backend: `rm -rf apps/backend/dist apps/backend/tsconfig.tsbuildinfo && pnpm backend:build`.
3. Verify `apps/backend/dist/server.js` exists and resolves zero unresolved `@*` aliases.
4. Boot real server on ephemeral port (`APP_PORT=39199`, `APP_HOST=127.0.0.1`, `NODE_ENV=test`, `SWAGGER_ENABLED=true`, `DATABASE_URL=...veyonix_test`, `REDIS_URL=...:6389`, test JWT secrets):
   `node apps/backend/dist/server.js`
5. Assert real HTTP responses over TCP (using `node` `fetch`):
   - `GET http://127.0.0.1:39199/health/live` → `200` `{ status: 'alive' }` + `x-correlation-id` + Helmet `x-content-type-options: nosniff`
   - `GET http://127.0.0.1:39199/health/ready` → `200` `{ status: 'ready', checks: { postgresql: 'ok', redis: 'ok' } }`
   - `GET http://127.0.0.1:39199/docs/json` → `200` valid JSON with `openapi: '3.1.0'`
   - `GET http://127.0.0.1:39199/metrics` (unauthenticated) → `401`
6. Send `SIGTERM` to the server PID and assert:
   - Logs contain `"Shutdown signal received"`, `"PostgreSQL disconnected"`, `"Redis disconnected"`, `"Server stopped gracefully"`.
   - Process exits cleanly with **exit code `0`** within `< 3 seconds` (no hanging handles).
7. Stop ephemeral PG & Redis daemons cleanly.
