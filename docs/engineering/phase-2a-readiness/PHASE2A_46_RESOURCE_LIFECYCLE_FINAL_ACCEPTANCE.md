# PHASE 2A — 46: Resource Lifecycle & Shutdown Final Acceptance Review

**Inspected Source:** `apps/backend/src/queues/index.ts`, `apps/backend/src/websocket/workers/command-dispatcher.worker.ts`, `apps/backend/src/bootstrap/container.ts`, `apps/backend/src/server.ts`, `apps/backend/tests/e2e/platform/CompiledServerLifecycle.e2e.test.ts`, `precommit_verification.log` (`task-1461`).

---

## 1. Pre-Commit Defect Caught & Fixed (`PRE-03`)

Skeptical inspection of `apps/backend/src/server.ts` found two small gaps:

1. On `createApp()` failure (`app === null`), `await closeAllQueues().catch(() => {})` silently swallowed errors instead of logging them!
2. `process.on('unhandledRejection')` and `process.on('uncaughtException')` did not call `logger.flush()` before `process.exit(1)`.

Both were fixed in `src/server.ts`: `closeAllQueues()` errors/failures on startup abort are explicitly logged via `logger.error(...)`, and `logger.flush()` now runs before EVERY `process.exit(...)` path.

---

## 2. Verification of All 9 Lifecycle Acceptance Criteria (`VERIFIED`)

| Criterion                                                | Code Evidence                                                                                                                                                                                                                                                                                                                             |                Verification Result                |
| :------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :-----------------------------------------------: |
| **Identifiable owner per resource**                      | 8 BullMQ queues owned by `src/queues/index.ts` (`MANAGED_QUEUES`); Prisma & main `ioredis` owned by `container.ts`; future BullMQ `Worker` factory (`command-dispatcher.worker.ts`, unmounted) owned by separate worker runtime; per-request Awilix scope owned by `FastifyRequest` (`container.ts`); HTTP listener owned by `server.ts`. |                   **VERIFIED**                    |
| **Cleanup path per owned resource**                      | `container.ts` `onClose`: `closeAllQueues()` → `prisma.$disconnect()` → `redis.quit()` (2s timeout) + `redis.disconnect()`. `container.ts` `onResponse` + `onRequestAbort`: idempotent `disposeRequestScope()`. `server.ts` `bootstrap()` catch: `app.close()` (if created) OR `closeAllQueues()` (if `createApp()` threw).               |                   **VERIFIED**                    |
| **Queue closure idempotent & concurrency-safe**          | `queues/index.ts:89-127` checks `queuesClosed` & `activeClosePromise`, runs `Promise.allSettled` across all 8 queues, aggregates failures into `QueueShutdownReport`.                                                                                                                                                                     | **VERIFIED** (`Phase2APlatformHardening.test.ts`) |
| **Worker cleanup separately handled**                    | Static grep confirms 0 runtime worker instantiations in Phase 2A; `queues/index.ts:62-69` explicitly documents separate `await worker.close()` ownership for Phase 3 workers.                                                                                                                                                             |                   **VERIFIED**                    |
| **Cleanup failures not silently swallowed**              | `container.ts:242-254` logs `app.log.error` with every failing queue name & message; `server.ts:39-50` logs `logger.error` on listen/startup cleanup failures; `setupGracefulShutdown` `.catch()` logs `logger.error` and exits `1`.                                                                                                      |                   **VERIFIED**                    |
| **Startup failure closes already-created queues**        | `server.ts:40-49` closes all 8 eagerly instantiated BullMQ queues even if `createApp()` throws (e.g., PostgreSQL down at boot).                                                                                                                                                                                                           |                   **VERIFIED**                    |
| **Logger flushing before exit**                          | `logger.flush()` called before every `process.exit(0)` / `process.exit(1)` in `bootstrap()`, `setupGracefulShutdown()`, `unhandledRejection`, and `uncaughtException`.                                                                                                                                                                    |                   **VERIFIED**                    |
| **Duplicate signals do not trigger concurrent shutdown** | `setupGracefulShutdown()` sets `isShuttingDown = true` on first `SIGTERM`/`SIGINT` and logs + returns on subsequent signals (`T-22` sends two back-to-back `SIGTERM` signals and asserts exit `0`).                                                                                                                                       |               **VERIFIED** (`T-22`)               |
| **Watchdog does not conceal failed cleanup**             | `SHUTDOWN_TIMEOUT_MS = 10_000` (`forceExitTimer.unref()`) is cleared on normal completion/rejection and logs `logger.fatal('Graceful shutdown timed out — forcing process exit')` + `logger.flush()` + `process.exit(1)` if ever triggered.                                                                                               |                   **VERIFIED**                    |

---

## 3. Verification of Residual Connection Counts (`REDIS_CLIENTS_AFTER=1`, `PG_CONNS_AFTER=1`)

In `task-1461` (`precommit_verification.log`), immediately after `T-22` (`node dist/server.js` + duplicate `SIGTERM`) completed:

- **`REDIS_CLIENTS_AFTER=1`:** Measured via `redis-cli ... CLIENT LIST | wc -l`. The single `1` client is the `redis-cli` probe connection itself executing `CLIENT LIST` — proving **0 application Redis or BullMQ connections remained** (compared to `10` during active server execution = 1 probe + 1 main ioredis + 8 BullMQ queues).
- **`PG_CONNS_AFTER=1`:** Measured via `psql ... -tAc "SELECT count(*) FROM pg_stat_activity WHERE datname = 'veyonix_test';"`. The single `1` connection is the `psql` probe session itself executing the query — proving **0 Prisma pool connections remained** (compared to `3` during active server execution).
