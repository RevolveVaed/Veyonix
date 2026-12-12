# PHASE 2A — 00: Environment & Baseline Forensics

**Audit Date:** 2026-12-11
**Mode:** Strictly Read-Only Investigation (Zero tracked files modified)
**Repository:** `Vaedshukla/Veyonix-` (`/home/vaed/Desktop/Veyonix/Veyonix-`)

---

## 1. Git Baseline Verification (`VERIFIED`)

| Check                          | Command / Evidence           | Observed State                                                                           | Status     |
| :----------------------------- | :--------------------------- | :--------------------------------------------------------------------------------------- | :--------- |
| Current Branch                 | `git status -sb`             | `main` (`## main...origin/main [ahead 2]`)                                               | `VERIFIED` |
| Exact `HEAD`                   | `git rev-parse --short HEAD` | `43d011b` (`feat(backend): phase 1 control plane core repair and multi-tenant security`) | `VERIFIED` |
| Parent Checkpoint              | `git log -n 5 --oneline`     | `fe4de16` (`chore: phase 0 hygiene, baseline prisma migration, and safe test harness`)   | `VERIFIED` |
| Upstream Baseline              | `git log -n 5 --oneline`     | `fa43479` (`origin/main`, `origin/HEAD`) — 0 commits pushed                              | `VERIFIED` |
| Pre-Investigation Working Tree | `git status --short`         | Empty (0 modified, 0 untracked files prior to writing this dossier)                      | `VERIFIED` |
| `LICENSE` Integrity            | `git diff LICENSE`           | Empty (untouched)                                                                        | `VERIFIED` |

---

## 2. Verified Runtime & Toolchain Inventory

| Component                                    | Version / Value                                       | Evidence Source                                                     | Verification Status |
| :------------------------------------------- | :---------------------------------------------------- | :------------------------------------------------------------------ | :------------------ |
| Node.js                                      | `v22.24.0` (`linux x64`)                              | `node -v` (`/home/vaed/.local/bin/node`)                            | `VERIFIED`          |
| pnpm                                         | `9.15.9`                                              | `pnpm -v` (matches root `packageManager: "pnpm@9.15.9"`)            | `VERIFIED`          |
| TypeScript                                   | `5.9.3`                                               | `pnpm --filter=@veyonix/backend exec tsc -v`                        | `VERIFIED`          |
| Fastify                                      | `4.29.1` (manifest range `^4.28.0`)                   | `apps/backend/node_modules/fastify/package.json`                    | `VERIFIED`          |
| Prisma CLI                                   | `5.22.0` (manifest range `^5.14.0`)                   | `pnpm --filter=@veyonix/backend exec prisma -v`                     | `VERIFIED`          |
| `@prisma/client`                             | `5.22.0` (manifest range `^5.14.0`)                   | `apps/backend/node_modules/@prisma/client/package.json`             | `VERIFIED`          |
| Pino                                         | `9.14.0` (manifest range `^9.0.0`)                    | `apps/backend/node_modules/pino/package.json`                       | `VERIFIED`          |
| Awilix                                       | `10.0.2` (manifest range `^10.0.0`)                   | `apps/backend/node_modules/awilix/package.json`                     | `VERIFIED`          |
| ioredis                                      | `5.11.1` (direct), `5.10.1` (transitive via `bullmq`) | `apps/backend/node_modules/ioredis/package.json` & `pnpm-lock.yaml` | `VERIFIED`          |
| BullMQ                                       | `5.79.3` (manifest range `^5.7.0`)                    | `apps/backend/node_modules/bullmq/package.json`                     | `VERIFIED`          |
| Zod                                          | `3.25.76` (manifest range `^3.23.0`)                  | `apps/backend/node_modules/zod/package.json`                        | `VERIFIED`          |
| PostgreSQL (Disposable Test)                 | `18.6 (Debian 18.6-3)`                                | `/usr/lib/postgresql/18/bin/postgres --version`                     | `VERIFIED`          |
| Redis (Disposable Test)                      | `8.0.6`                                               | `redis-server --version`                                            | `VERIFIED`          |
| Docker                                       | **Not installed**                                     | `which docker` exited non-zero                                      | `VERIFIED`          |
| PostgreSQL 17 / Redis 7 Target Compatibility | Pending Docker availability                           | Host lacks Docker engine                                            | `BLOCKED`           |

---

## 3. Backend Codebase Inventory (`VERIFIED`)

| Category                                                 |             Count              | Key Paths                                                                                                                                                                          |
| :------------------------------------------------------- | :----------------------------: | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Backend TypeScript source files (`apps/backend/src`)     |            **179**             | `src/server.ts`, `src/app.ts`, `src/bootstrap/*`, `src/config/*`, `src/modules/*`, `src/presentation/*`, `src/queues/*`, `src/shared/*`, `src/websocket/*`                         |
| Backend test & helper files (`apps/backend/tests`)       |             **27**             | 8 unit test suites, 2 integration suites, 2 E2E suites, 15 helper/mock/factory/setup files                                                                                         |
| Prisma schema, migrations & seed (`apps/backend/prisma`) |             **6**              | `schema.prisma`, `seed.ts`, `migration_lock.toml`, 3 migration directories (`20261210000000`, `20261210180000`, `20261210190000`)                                                  |
| Backend root manifests & configs (`apps/backend/*`)      |             **9**              | `package.json`, `tsconfig.json`, `tsconfig.tsbuildinfo`, `.eslintrc.cjs`, `Dockerfile`, `.env.example`, `vitest.config.ts`, `vitest.integration.config.ts`, `vitest.e2e.config.ts` |
| Compiled `dist/` artifacts currently present             | **117 files (only 20 `.js`!)** | **CRITICAL ANOMALY:** `dist/server.js` is missing due to stale `tsconfig.tsbuildinfo` after `rm -rf dist` (see `PHASE2A_06` & `PHASE2A_11`).                                       |

### 3.1 Mounted Route Modules (`apps/backend/src/bootstrap/routes.ts`)

| Module                       | File                                                     | Prefix                                                                      |                             Mounted Routes                              |
| :--------------------------- | :------------------------------------------------------- | :-------------------------------------------------------------------------- | :---------------------------------------------------------------------: |
| Health                       | `src/modules/health/presentation/routes/index.ts`        | `/health`                                                                   |                                    4                                    |
| Metrics                      | `src/modules/metrics/presentation/routes/index.ts`       | `/metrics`                                                                  |                                    1                                    |
| System                       | `src/modules/system/presentation/routes/index.ts`        | `/system`                                                                   |                                    1                                    |
| Identity                     | `src/modules/identity/presentation/routes.ts`            | Self-prefixed (`/api/v1/auth/*`, `/api/v1/users/*`)                         |                                   10                                    |
| Organizations                | `src/modules/organizations/presentation/routes.ts`       | Self-prefixed (`/api/v1/organizations/*`)                                   |                                    7                                    |
| Devices & Agent              | `src/modules/devices/presentation/routes.ts`             | Self-prefixed (`/api/v1/agent/*`, `/api/v1/organizations/:orgId/devices/*`) |                                    7                                    |
| Policies                     | `src/modules/policies/presentation/routes/index.ts`      | `/api/v1/policies`                                                          |                                    8                                    |
| Analytics                    | `src/modules/analytics/presentation/routes/index.ts`     | `/api/v1/analytics`                                                         |                                    2                                    |
| Notifications                | `src/modules/notifications/presentation/routes/index.ts` | `/api/v1/notifications`                                                     |                            0 (Phase 3 stub)                             |
| **Total Application Routes** | —                                                        | —                                                                           | **40** (+ Swagger UI `/docs`, `/docs/json` when `SWAGGER_ENABLED=true`) |

### 3.2 Registered Fastify Plugins (`apps/backend/src/bootstrap/plugins.ts`)

1. `@fastify/helmet` (`11.1.1`) — Security headers & CSP
2. `@fastify/cors` (`9.0.1`) — Origin validation & credentials
3. `@fastify/rate-limit` (`9.1.0`) — Redis-backed global & per-route rate limiting
4. `@fastify/websocket` (`10.0.1`) — WebSocket server support (no WS routes mounted yet)
5. `@fastify/cookie` (`9.4.0`) — HttpOnly refresh cookie parsing/signing
6. `@fastify/multipart` (`8.3.1`) — Multipart upload support (no upload routes mounted yet)
7. `@fastify/swagger` (`8.15.0`) — OpenAPI 3.1.0 spec generation (`SWAGGER_ENABLED=true`)
8. `@fastify/swagger-ui` (`4.2.0`) — Swagger UI served at `/docs` (`SWAGGER_ENABLED=true`)
9. _(Unused in `package.json`)_ `@fastify/jwt` (`8.0.1`) — **0 imports anywhere in repository** (`VERIFIED`)

### 3.3 Global Fastify Hooks, Decorators & Error Handlers

- **Decorators:**
  - `app.decorateRequest('user', null)` — `src/app.ts:38`
  - `app.decorateRequest('device', null)` — `src/app.ts:39`
  - `app.decorateRequest('deviceId', null)` — `src/app.ts:40`
  - `app.decorate('container', container)` — `src/bootstrap/container.ts:205`
  - _(Unmounted)_ `app.decorate('wsRegistry', registry)` — `src/websocket/gateway.ts:174` (never called by `app.ts` or `plugins.ts`)
  - _(Missing `decorateRequest` calls for dynamic assignments)_ `request.container` (`container.ts:209`), `request.correlationId` (`correlation.middleware.ts:22`)
- **Hooks:**
  - `onRequest` #1: `container.ts:208` — per-request `container.createScope()` (callback-style `done()`)
  - `onRequest` #2: `app.ts:46` — `correlationMiddleware` (`async`)
  - `onClose` #1: `container.ts:214` — `prisma.$disconnect()` & `redis.disconnect()` (`async`)
  - `onClose` #2: `app.ts:58` — closing log (`async`)
  - `onResponse`: `app.ts:63` — structured request completion log using `reply.elapsedTime` (callback-style `done()`)
- **Error Handler:** `app.setErrorHandler(errorHandler)` — `src/app.ts:55` → `src/presentation/error-handler.ts:17`
- **Route PreHandlers:**
  - `authenticate` (`src/modules/identity/presentation/middlewares/authenticate.middleware.ts`)
  - `requireOrgScope` (`src/modules/identity/presentation/middlewares/requirePermission.middleware.ts`)
  - `requirePermission` (`src/modules/identity/presentation/middlewares/requirePermission.middleware.ts`)
  - `requireDeviceAuth` (`src/modules/devices/presentation/middlewares/requireDeviceAuth.middleware.ts`)
  - `requireOpsAccess` (`src/shared/guards/ops-auth.middleware.ts`)

### 3.4 Runtime Entry Points & DI Registrations

- **HTTP Entry Point:** `apps/backend/src/server.ts` → `createApp()` (`apps/backend/src/app.ts`)
- **DI Container:** `apps/backend/src/bootstrap/container.ts` — 48 registered Awilix tokens (`InjectionMode.PROXY`, with `.classic()` on all 16 positional-arg repositories/services, `aliasTo()` for identity aliases, `asFunction()` for `jwtTokenService` and `requireDeviceAuth`).
- **Controllers (9 active):** `AuthController`, `IdentityUsersController`, `OrganizationsController`, `AdminDevicesController`, `AgentApiController`, `AdminPolicyController`, `AgentPolicyController`, `AnalyticsController`, plus inline route handlers in `health`, `metrics`, `system`.
- **Unmounted / Deferred Modules:** `src/modules/notifications` (empty plugin), `src/websocket/gateway.ts` & `command-dispatcher.worker.ts` (Phase 3), `src/shared/events/bullmq-event-bus.ts` (Phase 3), `src/modules/policies/infrastructure/jobs/*` & `websockets/*` (Phase 3).
