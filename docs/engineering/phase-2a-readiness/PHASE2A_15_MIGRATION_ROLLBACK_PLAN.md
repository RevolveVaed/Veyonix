# PHASE 2A — 15: Migration & Rollback Plan (Fastify 4.29.1 → Fastify 5.12.8)

**Baseline Commit:** `43d011b` (`main`, parent `fe4de16`)
**Scope:** Backend HTTP framework upgrade ONLY (`fastify@4.29.1` → `fastify@^5.12.8` + compatible `@fastify/*` plugins + verified compatibility fixes).
**Explicitly Out of Scope:** Prisma 7 upgrade (Prisma stays frozen at `5.22.0`), ESM migration (backend stays CommonJS), PostgreSQL RLS, Rust Ed25519 cutover, BullMQ worker separation, frontend changes, `LICENSE` changes.

---

## 1. Zero-Database-Mutation Confirmation (`VERIFIED`)

- **Prisma Schema Changes:** **NONE** (`apps/backend/prisma/schema.prisma` unchanged).
- **Database Migrations:** **NONE** (`apps/backend/prisma/migrations/` unchanged; zero DDL/DML).
- **Prisma Versions Frozen:** `prisma` locked at `5.22.0`, `@prisma/client` locked at `5.22.0`.
- **Implication for Rollback:** Because Phase 2A touches zero database schemas, rows, or migrations, rollback is **100% stateless at the application/container/Git level** with zero database restore or down-migration risk.

---

## 2. Pre-Execution Decision Gates (Must Be Approved Before Starting)

Before modifying any tracked file during Phase 2A execution, confirm these three explicit user decisions:

1. **`@fastify/cookie` Target Version (`PLG-01 / CJS-03`):**
   - **Option A (Recommended — Zero ESM Risk):** Pin `@fastify/cookie` to `11.0.2` (uses pure-CJS `cookie@^1.0.0`, works across Node `>=20`).
   - **Option B (Latest — Node `>=22.12` Required):** Use `@fastify/cookie@^11.1.5` (uses pure-ESM `cookie@2.0.2` via Node 22.12+ unflagged `require(esm)`), raise `engines.node` to `>=22.12.0`, and gate on live `node -e "require('@fastify/cookie')"` verification.
2. **Include `CJS-01` + `CJS-02` Compiled-Server Build Fix in Phase 2A (`CRITICAL`):**
   - Today `apps/backend/dist/server.js` is missing after `clean && build` (`tsconfig.tsbuildinfo` not cleared) AND `tsc` emits unresolved `require("@config/index")` aliases that crash `node dist/server.js`.
   - **Recommended:** Fix `clean` (`rm -rf dist tsconfig.tsbuildinfo`) and add `tsc-alias` (devDependency) to `"build": "tsc && tsc-alias"` in `WP-03` so `T-22` (real compiled-server TCP startup + `SIGTERM` smoke test) can genuinely pass!
3. **Include `Dockerfile:72` `exec` Signal Fix & `LIFE-01` BullMQ `onClose` Cleanup:**
   - **Recommended:** Export `closeAllQueues()` from `src/queues/index.ts`, invoke it in `container.ts`'s `onClose` hook, and update `Dockerfile:72` to `exec node dist/server.js` so `SIGTERM` cleanly reaches Node PID 1 under `dumb-init`.

---

## 3. Exact Dependency & Plugin Upgrade Order

### 3.1 Single Atomic Manifest Edit (`apps/backend/package.json` ONLY)

Because Fastify 5 and its official plugins share mutually exclusive peer dependencies (`fastify@^5.0.0`), upgrading `fastify` and all 8 active `@fastify/*` plugins **together in one manifest step** (rather than half-upgraded intermediate states) prevents peer-resolution breakage.

| Action              | Package               | From (`43d011b`)     | To (Phase 2A)                                   | Justification                                                                                                |
| :------------------ | :-------------------- | :------------------- | :---------------------------------------------- | :----------------------------------------------------------------------------------------------------------- |
| **REMOVE**          | `@fastify/jwt`        | `^8.0.0` (`8.0.1`)   | _(removed)_                                     | 0 imports in repo; peer-incompatible with Fastify 5; removes 3 CRITICAL + 1 HIGH `fast-jwt` CVEs (`API-02`). |
| **UPGRADE**         | `fastify`             | `^4.28.0` (`4.29.1`) | `^5.12.8`                                       | Target LTS major; fixes HIGH `1112877`, MOD `1115367`, LOW `1112876`, HIGH `find-my-way` `1124273`.          |
| **UPGRADE**         | `@fastify/helmet`     | `^11.0.0` (`11.1.1`) | `^13.2.1`                                       | Fastify 5 peer, dual CJS `helmet@8.3.1`.                                                                     |
| **UPGRADE**         | `@fastify/cors`       | `^9.0.0` (`9.0.1`)   | `^11.4.3`                                       | Fastify 5 peer, dual CJS `toad-cache@3.7.4`.                                                                 |
| **UPGRADE**         | `@fastify/rate-limit` | `^9.0.0` (`9.1.0`)   | `^10.3.0`                                       | Fastify 5 peer, preserves Redis backing & `skipOnError: false`.                                              |
| **UPGRADE**         | `@fastify/websocket`  | `^10.0.0` (`10.0.1`) | `^11.3.8`                                       | Fastify 5 peer, upgrades `ws >= 8.23.0` fixing HIGH DoS `1251030`.                                           |
| **UPGRADE**         | `@fastify/cookie`     | `^9.0.0` (`9.4.0`)   | `11.0.2` _(Option A)_ OR `^11.1.5` _(Option B)_ | Fastify 5 peer; Option A avoids pure-ESM `cookie@2.0.2`.                                                     |
| **UPGRADE**         | `@fastify/multipart`  | `^8.0.0` (`8.3.1`)   | `^10.1.9`                                       | Fastify 5 peer, CJS, aligned with `fastify-plugin@^6`.                                                       |
| **UPGRADE**         | `@fastify/swagger`    | `^8.14.0` (`8.15.0`) | `^9.10.0`                                       | Fastify 5 peer, OpenAPI 3.1.0.                                                                               |
| **UPGRADE**         | `@fastify/swagger-ui` | `^4.0.0` (`4.2.0`)   | **`^6.1.5`** _(NOT `^5.x`!)_                    | Fastify 5 peer; pulls `@fastify/static@10.1.12` patching HIGH `1124286` & MOD `1124285`.                     |
| **OPTIONAL DEVDEP** | `tsc-alias`           | _(none)_             | _(exact pinned devDep if approved)_             | Rewrites `@*` aliases in compiled `dist/*.js` (`CJS-02`).                                                    |

### 3.2 Plugin Runtime Registration Order (`apps/backend/src/bootstrap/plugins.ts` & `src/app.ts`)

Maintain and harden the exact boot sequence (see `PHASE2A_05_PLUGIN_DEPENDENCY_GRAPH.md`):

1. `app.decorateRequest('user' | 'device' | 'deviceId' | 'container' | 'correlationId', ...)`
2. **`app.setErrorHandler(errorHandler)`** _(MOVED UP from `src/app.ts:55` BEFORE `registerPlugins` and `registerRoutes` so all child scopes inherit it unambiguously under Fastify 5 — `ENC-01`)_
3. `await registerContainer(app)` (`onRequest` scope creation, `onResponse` scope disposal, `onClose` Prisma + Redis + BullMQ queues)
4. `app.addHook('onRequest', correlationMiddleware)`
5. `await registerPlugins(app)` in strict order:
   1. `@fastify/helmet` (`13.2.1`)
   2. `@fastify/cors` (`11.4.3`) — before rate-limit so CORS preflights short-circuit cleanly
   3. `@fastify/rate-limit` (`10.3.0`) — Redis-backed, `skipOnError: false`
   4. `@fastify/websocket` (`11.3.8`)
   5. `@fastify/cookie` (`11.0.2` or `11.1.5`) — before routes so `request.cookies` is populated
   6. `@fastify/multipart` (`10.1.9`)
   7. `@fastify/swagger` (`9.10.0`) — **MUST** precede `swagger-ui` and `registerRoutes`
   8. `@fastify/swagger-ui` (`6.1.5`) — **MUST** precede `registerRoutes`
6. `await registerRoutes(app)` (all 40 application routes)
7. `app.addHook('onClose', ...)` + `app.addHook('onResponse', ...)`

---

## 4. Source Compatibility Changes Sequence

Apply in exact, minimal, auditable increments after dependency installation:

1. **Build & CJS Alias Hygiene (`CJS-01`, `CJS-02` — if approved):**
   - `apps/backend/package.json`: `"clean": "rm -rf dist tsconfig.tsbuildinfo"`, `"build": "tsc && tsc-alias"`.
2. **OpenAPI 3.1 & Schema Compatibility (`API-01 / SCH-01`, `SCH-02`, `SCH-05`):**
   - `apps/backend/src/modules/metrics/presentation/routes/index.ts:31`: Remove Swagger 2.0 `produces: ['text/plain']`.
   - `apps/backend/src/config/swagger.ts:53, 59-70`: Fix double `/api/v1` base server URL (`${env.APP_BASE_URL}`) and declare `AgentAuth` (or align `analytics/presentation/routes/index.ts:40` to `BearerAuth`) + correct rate-limit description (`15m`).
3. **HTTP 204 Protocol Compliance (`API-03`):**
   - `apps/backend/src/modules/analytics/presentation/controllers/analytics.controller.ts:45`: Replace `await reply.status(204).send(noContent())` with `await reply.status(204).send()`.
4. **Error Handler Encapsulation, CORS 500 Fix & Fastify 5 Types (`ENC-01`, `API-04`, `API-06`):**
   - `apps/backend/src/app.ts`: Move `app.setErrorHandler(errorHandler)` before `registerPlugins(app)` and `registerRoutes(app)`; hoist `import { uuidv7 } from 'uuidv7'` (`API-07`).
   - `apps/backend/src/bootstrap/plugins.ts:46`: Replace `callback(new Error('CORS policy: origin not allowed'), false)` with `callback(null, false)` (or typed `ForbiddenError` `403` per preference).
   - `apps/backend/src/presentation/error-handler.ts:18`: Verify/align `FastifyError` signature with `fastify@5` TypeScript definitions.
5. **Request Decorators & Container Scope Hygiene (`API-05 / DEC-01`):**
   - `apps/backend/src/app.ts` & `src/bootstrap/container.ts`: Pre-decorate `correlationId` (`''`) and `container` (`null` with strict typing); dispose `request.container` in `onResponse`; verify `decorateRequest('user'|'device'|'deviceId', null)` compiles cleanly under Fastify 5 strict TS.
6. **Graceful Shutdown & Container Signal Hygiene (`LIFE-01`, `LIFE-02`, `LIFE-03`):**
   - `apps/backend/src/queues/index.ts` & `src/bootstrap/container.ts`: Add `closeAllQueues()` and call it inside `onClose`.
   - `apps/backend/src/server.ts`: Call `await app.close().catch(() => {})` on `listen()` failure; add `isShuttingDown` duplicate-signal guard; replace raw `console.error` with Pino `logger.fatal`.
   - `apps/backend/Dockerfile:72`: Change `... && node dist/server.js` to `... && exec node dist/server.js`.

---

## 5. Lockfile Update & Clean Build Strategy

1. **Lockfile Strategy:**
   - Edit ONLY `apps/backend/package.json`.
   - Run `pnpm install` (workspace root) to update `pnpm-lock.yaml` deterministically.
   - Immediately audit `git diff pnpm-lock.yaml`:
     - Verify `prisma` stays `5.22.0` and `@prisma/client` stays `5.22.0`.
     - Verify ZERO frontend (`apps/frontend`), Rust (`apps/agent-rust`), `argon2`, `bullmq`, `ioredis`, or ESLint versions changed.
     - Verify `fast-jwt` and `@fastify/jwt` are **completely absent** from `pnpm-lock.yaml`.
     - Verify `@fastify/static` resolves to `>=10.1.12` and `ws` resolves to `>=8.23.0`.
   - Run `pnpm audit --prod` and record exact before/after CVE delta.
2. **Clean Build Sequence:**
   ```bash
   pnpm --filter=@veyonix/backend clean          # removes dist AND tsconfig.tsbuildinfo
   pnpm --filter=@veyonix/backend typecheck      # tsc --noEmit (zero errors)
   pnpm --filter=@veyonix/backend lint           # eslint (zero errors/warnings)
   pnpm --filter=@veyonix/backend build          # tsc && tsc-alias
   test -f apps/backend/dist/server.js           # assert entrypoint exists
   ! grep -rn 'require("@' apps/backend/dist/    # assert zero unresolved @* aliases
   ```
3. **Standalone CJS Load Gate (Before Tests):**
   ```bash
   node -e "for (const m of ['fastify','@fastify/cookie','@fastify/cors','@fastify/helmet','@fastify/multipart','@fastify/rate-limit','@fastify/swagger','@fastify/swagger-ui','@fastify/websocket']) { require(m); } console.log('ALL_CJS_OK');"
   ```

---

## 6. Test Execution & Runtime Smoke-Test Order

Execute sequentially against the **disposable test database** (`127.0.0.1:5439/veyonix_test`) and **disposable Redis** (`127.0.0.1:6389`) — NEVER against any non-disposable DB:

1. `pnpm --filter=@veyonix/backend prisma:validate` + `prisma migrate status` (confirm DB schema untouched, 3 migrations applied).
2. Unit tests: `pnpm --filter=@veyonix/backend test` (40/40 baseline).
3. Integration tests: `pnpm --filter=@veyonix/backend test:integration` (11/11 baseline).
4. Existing E2E + Phase 1 security tests: `pnpm --filter=@veyonix/backend test:e2e` (29/29 baseline).
5. New Phase 2A Fastify 5 compatibility, plugin, HTTP edge-case, OpenAPI, rate-limit fail-closed, and concurrency E2E tests (`T-01`..`T-21` → target **101+/101+ passing**).
6. Real compiled-server TCP listener + `SIGTERM` graceful shutdown smoke test (`T-22`, procedure in `PHASE2A_11_SERVER_LIFECYCLE_AUDIT.md` Section 3).
7. Reproducible Fastify 4 (`43d011b`) vs. Fastify 5 (`5.12.8`) latency & heap baseline comparison (`PHASE2A_12_PERFORMANCE_READINESS.md` Section 3).
8. `git diff --check`, `git diff LICENSE` (empty), and full diff audit confirming zero out-of-scope mutations.

---

## 7. Rollback Procedures (Zero History Rewriting)

> **Execution Note (2026-12-11):** Phase 2A was executed on dedicated local branch `phase-2a/fastify-5-migration` from `main` (`43d011b`) with **0 commits created** and **0 database migrations**. Returning cleanly to `43d011b` requires only `git checkout -- <files>` (or stashing/switching back to `main` without discarding work) + `pnpm install --frozen-lockfile`. Also note: rollback of `CJS-04` includes `packages/shared-config/package.json` and `packages/shared-types/package.json`, and rollback of targeted transitive security overrides includes root `package.json`.

### 7.1 Rollback Before Local Commit (Mid-Implementation Abort)

Restores the **exact Phase 1 dependency graph (`43d011b`)** cleanly:

```bash
git checkout -- apps/backend/package.json pnpm-lock.yaml apps/backend/src apps/backend/Dockerfile
rm -rf apps/backend/tests/e2e/platform/Fastify5Compatibility.e2e.test.ts
pnpm install --frozen-lockfile
rm -rf apps/backend/dist apps/backend/tsconfig.tsbuildinfo
pnpm --filter=@veyonix/backend build
pnpm --filter=@veyonix/backend test
```

Verify `git rev-parse --short HEAD` is `43d011b` and `git status --short` is clean.

### 7.2 Rollback After Local Checkpoint Commit (Before Push)

**NEVER** run `git reset --hard`, `git rebase`, or `git push --force`. Use a non-destructive revert commit:

```bash
git revert --no-edit <phase-2a-commit-sha>
pnpm install --frozen-lockfile
rm -rf apps/backend/dist apps/backend/tsconfig.tsbuildinfo
pnpm --filter=@veyonix/backend build && pnpm --filter=@veyonix/backend test
```

This preserves the full audit trail of `fe4de16` → `43d011b` → `<phase-2a-sha>` → `<revert-sha>` while restoring `fastify@4.29.1` and the exact Phase 1 `pnpm-lock.yaml` byte-for-byte.

### 7.3 Production / Staging Deployment Rollback

1. Because Phase 2A introduces **zero database migrations**, **zero Redis key-format changes** (`veyonix:rl:`, `session:`, `permissions:`, `revoked_device:` all unchanged), and **zero API wire-contract changes** (only fixing broken `204` body and broken CORS `500`), production rollback is an **instant container image rollback** to the previous Phase 1 immutable image digest.
2. Drain traffic from the Fastify 5 replica via load balancer (`/health/ready`), switch routing back to the Phase 1 image digest, and verify `/health/ready` returns `200`.

---

## 8. Deployment Compatibility & Post-Deployment Monitoring

- **Runtime Environment Requirements:**
  - Node.js `>=22.0.0` (or `>=22.12.0` if `@fastify/cookie@^11.1.5` is chosen; current `Dockerfile` uses `node:22-alpine` — verify exact `node -v` inside the built image during container build).
  - Verify `trustProxy` hop count (`src/app.ts:22` defaults to `1` in production): if deployed behind 2 proxies (e.g., CDN + ingress), document proxy hop count so `request.ip` rate-limiting does not collapse to the proxy IP.
  - Ensure `SWAGGER_ENABLED=false` in production (default in `config/index.ts:44` when `NODE_ENV=production`).
- **Mandatory Post-Deployment Monitors (First 24h After Fastify 5 Rollout):**
  1. HTTP `5xx` rate on `/api/v1/*`, `/health/ready`, `/metrics` (alert if `> 0.1%`).
  2. HTTP `429` & `503` rate from `@fastify/rate-limit@10` and `RedisSessionCache` (confirm rate-limiter works without false `503` spikes).
  3. Refresh-token rotation success/failure ratio (`POST /api/v1/auth/refresh` — catches any `@fastify/cookie@11` `Set-Cookie` / `Cookie` parsing regression).
  4. Telemetry ingestion `204` success rate (`POST /api/v1/analytics/telemetry`).
  5. Container RSS memory & `process_resident_memory_bytes` / `nodejs_heap_size_used_bytes` via `/metrics` (verify zero memory creep from `request.container` scopes or `toad-cache`).
  6. Graceful shutdown exit codes (`0` vs `137` SIGKILL) during rolling restarts (verifies `exec node dist/server.js` + `closeAllQueues()`).
