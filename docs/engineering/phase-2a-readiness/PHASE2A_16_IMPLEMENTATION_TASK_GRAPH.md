# PHASE 2A — 16: Implementation Task Graph (Work Package Breakdown)

**Purpose:** Decompose the eventual Phase 2A implementation into 12 small, independently verifiable work packages (`WP-01` through `WP-12`).
**Status:** **EXECUTED ON `phase-2a/fastify-5-migration` (2026-12-11)** — `WP-01` through `WP-11` **IMPLEMENTED & LOCALLY VERIFIED** (111/111 tests passing, 0 Fastify CVEs, compiled-server TCP/`SIGTERM` verified); `WP-12` **IMPLEMENTED & LOCALLY VERIFIED** with CI PG 17 / Redis 7 and Docker container build/`SIGTERM` pending CI/Docker execution (see `PHASE2A_25`–`PHASE2A_30`).

---

## 1. Implementation Dependency Graph (DAG)

```mermaid
flowchart TD
    WP01["WP-01: Baseline & Pre-Upgrade Perf Snapshot"]
    WP02["WP-02: Fastify 5 + Plugin Dependency Upgrade & Remove @fastify/jwt"]
    WP03["WP-03: CommonJS Build Fix (clean tsbuildinfo + tsc-alias) & CJS Load Gate"]
    WP04["WP-04: Request Decorators & Awilix Scope Disposal"]
    WP05["WP-05: JSON Schema Audit Fixes & HTTP 204 Telemetry Fix"]
    WP06["WP-06: OpenAPI 3.1 Fixes (/metrics produces, swagger.ts, AgentAuth)"]
    WP07["WP-07: Error Handler Encapsulation, CORS 500 Fix & Rate-Limit Verification"]
    WP08["WP-08: BullMQ onClose Cleanup, Server Shutdown & Dockerfile exec Fix"]
    WP09["WP-09: New Fastify 5 Platform, Security & Concurrency E2E Suite (T-01..T-21)"]
    WP10["WP-10: Real Compiled-Server TCP Startup & SIGTERM Smoke Test (T-22)"]
    WP11["WP-11: Post-Upgrade Performance & Memory Comparison"]
    WP12["WP-12: Full Verification Matrix, Security Audit & Diff Check"]

    WP01 --> WP02
    WP02 --> WP03
    WP03 --> WP04
    WP03 --> WP05
    WP03 --> WP06
    WP03 --> WP07
    WP03 --> WP08
    WP04 --> WP09
    WP05 --> WP09
    WP06 --> WP09
    WP07 --> WP09
    WP08 --> WP09
    WP08 --> WP10
    WP09 --> WP10
    WP10 --> WP11
    WP11 --> WP12
```

### Parallel vs. Sequential Classification

- **Strictly Sequential Spine:** `WP-01` → `WP-02` → `WP-03` → (`WP-04`..`WP-08`) → `WP-09` → `WP-10` → `WP-11` → `WP-12`.
- **Parallelizable Middle Band (Independent Source Modules after `WP-03` compiles):**
  - `WP-04` (`src/app.ts` decorators, `src/bootstrap/container.ts`, `src/shared/guards/correlation.middleware.ts`)
  - `WP-05` (`src/modules/analytics/presentation/controllers/analytics.controller.ts`)
  - `WP-06` (`src/modules/metrics/presentation/routes/index.ts`, `src/config/swagger.ts`, `src/modules/analytics/presentation/routes/index.ts`)
  - `WP-07` (`src/bootstrap/plugins.ts`, `src/presentation/error-handler.ts`, `src/app.ts` error-handler placement)
  - `WP-08` (`src/queues/index.ts`, `src/server.ts`, `Dockerfile`)
    _(Note: `WP-04` and `WP-07` both touch `src/app.ts` and should be applied cleanly in sequence or carefully merged.)_

---

## 2. Detailed Work Package Specifications

### `WP-01` — Pre-Upgrade Baseline & Disposable Environment Verification

- **Objective:** Confirm clean `43d011b` baseline, capture pre-upgrade `pnpm audit --prod` snapshot and Fastify 4.29.1 latency/heap baseline on disposable PG/Redis.
- **Dependencies:** None (User approval of Phase 2A plan + 3 decision gates).
- **Exact Files Changed:** None (read-only capture into scratch output).
- **Risks:** Running against non-disposable DB if env vars are misconfigured (mitigated by Phase 0 `assertSafeTestDatabase` guard + isolated port `5439`).
- **Preconditions:** `git status --short` clean (apart from approved dossier), `HEAD == 43d011b`, ephemeral PG (`5439`) & Redis (`6389`) running.
- **Implementation Steps:** Confirm `80/80` tests pass on Fastify `4.29.1`; record `p50/p95/p99` & heap metrics on `/health/live`, `/users/me`, `/policies/device/current` (`304`), `/devices`.
- **Tests:** Existing 80 tests.
- **Acceptance Criteria:** Baseline metrics saved; 80/80 passing; zero DB mutations outside `veyonix_test`.
- **Rollback:** N/A (read-only).

---

### `WP-02` — Fastify 5 Core & Official Plugin Upgrade + Remove Unused `@fastify/jwt`

- **Objective:** Upgrade `fastify` to `^5.12.8`, upgrade all 8 active `@fastify/*` plugins to verified Fastify 5 versions (specifically `@fastify/swagger-ui@^6.1.5` and approved `@fastify/cookie` target), and remove unused `@fastify/jwt`.
- **Dependencies:** `WP-01`.
- **Exact Files Changed:** `apps/backend/package.json`, `pnpm-lock.yaml`.
- **Risks:** Transitive lockfile drift (accidentally bumping Prisma 5 or unrelated packages); `cookie@2.0.2` pure-ESM incompatibility if `11.1.5` chosen without Node `>=22.12`.
- **Preconditions:** Approved `@fastify/cookie` decision (`11.0.2` vs `^11.1.5`).
- **Implementation Steps:** Update ONLY the 9 Fastify entries + remove `@fastify/jwt` in `apps/backend/package.json`; run `pnpm install`; audit `git diff pnpm-lock.yaml`.
- **Tests:** `pnpm audit --prod`, `pnpm ls --filter=@veyonix/backend --depth=1`, lockfile grep verifying `prisma@5.22.0` & `@prisma/client@5.22.0` unchanged and `fast-jwt` absent.
- **Acceptance Criteria:** Zero peer dependency warnings; `fast-jwt` removed; `@fastify/static >= 10.1.12`; `ws >= 8.23.0`; Prisma untouched.
- **Rollback:** `git checkout -- apps/backend/package.json pnpm-lock.yaml && pnpm install --frozen-lockfile`.

---

### `WP-03` — CommonJS Build Fix (`CJS-01` / `CJS-02`) & Standalone CJS Runtime Load Gate

- **Objective:** Eliminate the stale `tsconfig.tsbuildinfo` clean bug (`CJS-01`), resolve `@*` path aliases in compiled `dist/*.js` (`CJS-02`), and prove every Fastify 5 plugin loads cleanly via Node CJS `require()`.
- **Dependencies:** `WP-02`.
- **Exact Files Changed:** `apps/backend/package.json` (`"clean"`, `"build"`, optional `"tsc-alias"` devDep), `pnpm-lock.yaml`.
- **Risks:** `tsc-alias` mis-rewriting dynamic imports or non-alias scoped packages (`@fastify/*`, `@prisma/*`, `@veyonix/*`) — verify with `grep`.
- **Preconditions:** `WP-02` lockfile verified; user approval to fix `CJS-01`/`CJS-02` in Phase 2A.
- **Implementation Steps:** Update `"clean": "rm -rf dist tsconfig.tsbuildinfo"`; add `tsc-alias` devDep and `"build": "tsc && tsc-alias"`; run clean build + `node -e "require(...)"` load check on all 9 Fastify packages.
- **Tests:** `pnpm --filter=@veyonix/backend clean && build`; verify `dist/server.js` exists; verify `grep -rn 'require("@\(config\|modules\|shared\)/' apps/backend/dist/` returns 0 matches; run standalone CJS `require()` probe for `fastify` + all 8 plugins.
- **Acceptance Criteria:** Clean build emits full `dist/` including `dist/server.js`; zero unresolved internal aliases; all 9 Fastify packages pass CJS `require()` on Node `v22.24.0`.
- **Rollback:** Revert `apps/backend/package.json` & `pnpm-lock.yaml` to `WP-02` state.

---

### `WP-04` — Request Decorators, Strict Fastify 5 TS Types & Awilix Scope Disposal (`API-05`, `API-07`)

- **Objective:** Pre-decorate `request.container` and `request.correlationId` (eliminating V8 hidden-class deopt), ensure all `decorateRequest` calls satisfy Fastify 5 strict TypeScript overloads, dispose per-request Awilix scopes in `onResponse`, and hoist `require('uuidv7')` to a static import.
- **Dependencies:** `WP-03`.
- **Exact Files Changed:** `apps/backend/src/app.ts`, `apps/backend/src/bootstrap/container.ts`, `apps/backend/src/shared/guards/correlation.middleware.ts`.
- **Risks:** `request.container` nullable vs non-nullable TS type mismatch across routes calling `request.container.resolve(...)`.
- **Preconditions:** `WP-03` complete.
- **Implementation Steps:** Add `app.decorateRequest('correlationId', '')`; pre-decorate `container` cleanly (`null as unknown as ...` or typed getter); add `onResponse` `void request.container?.dispose()`; replace inline `require('uuidv7')` in `src/app.ts:32` with top-level `import { uuidv7 } from 'uuidv7'`.
- **Tests:** `pnpm --filter=@veyonix/backend typecheck` + `lint` + existing unit/E2E tests.
- **Acceptance Criteria:** Zero TS errors under `strictNullChecks: true`; zero ESLint warnings; zero `FST_ERR_DEC_*` runtime warnings.
- **Rollback:** `git checkout -- apps/backend/src/app.ts apps/backend/src/bootstrap/container.ts apps/backend/src/shared/guards/correlation.middleware.ts`.

---

### `WP-05` — HTTP 204 Telemetry Protocol Fix & Route Schema Audit (`API-03`)

- **Objective:** Fix RFC 9110 §15.3.5 violation where `POST /api/v1/analytics/telemetry` sends a non-empty JSON body with HTTP `204 No Content`, and verify the two JSON `response.200` schemas (`/health/live`, `/health/startup`) under `fast-json-stringify@7`.
- **Dependencies:** `WP-03`.
- **Exact Files Changed:** `apps/backend/src/modules/analytics/presentation/controllers/analytics.controller.ts`.
- **Risks:** Any caller expecting a JSON body on `204` (none exist; RFC forbids a body on 204 and clients fail to parse empty/stripped 204 bodies).
- **Preconditions:** `WP-03` complete.
- **Implementation Steps:** Change `analytics.controller.ts:45` from `await reply.status(204).send(noContent())` to `await reply.status(204).send()`; remove unused `noContent` import if unused in that file.
- **Tests:** `T-12` (`POST /api/v1/analytics/telemetry` returns `204` with `body === ''`), plus `/health/live` & `/health/startup` checks.
- **Acceptance Criteria:** `204` response has empty body; `/health/live` & `/health/startup` serialize cleanly with `fast-json-stringify@7`.
- **Rollback:** `git checkout -- apps/backend/src/modules/analytics/presentation/controllers/analytics.controller.ts`.

---

### `WP-06` — OpenAPI 3.1.0 & Swagger Compatibility Fixes (`API-01 / SCH-01`, `SCH-02`, `SCH-05`)

- **Objective:** Remove Swagger 2.0 `produces: ['text/plain']` from `/metrics`, align `AgentAuth` security scheme, fix double `/api/v1` base server URL in `swagger.ts`, and verify `@fastify/swagger@9` + `@fastify/swagger-ui@6` + `@fastify/helmet@13` work cleanly together.
- **Dependencies:** `WP-03`.
- **Exact Files Changed:** `apps/backend/src/modules/metrics/presentation/routes/index.ts`, `apps/backend/src/config/swagger.ts`, `apps/backend/src/modules/analytics/presentation/routes/index.ts`.
- **Risks:** Adding a `response.200` JSON schema to `/metrics` would break plain-text Prometheus serialization — **DO NOT** attach a JSON response schema that JSON-quotes Prometheus text; verify raw `# HELP` output. Do **NOT** touch the `LICENSE` file.
- **Preconditions:** `WP-03` complete.
- **Implementation Steps:** Remove `produces: ['text/plain']` from `metrics/presentation/routes/index.ts:31`; fix `servers[0].url` to `env.APP_BASE_URL` and rate-limit doc string in `swagger.ts`; register `AgentAuth` in `components.securitySchemes` (or standardize on `BearerAuth`).
- **Tests:** `T-02` (`GET /docs/json` returns `200` valid OpenAPI 3.1.0), `T-03` (`GET /docs` renders with Helmet v13), `T-21` (`GET /metrics` returns `200` `text/plain` unquoted Prometheus format).
- **Acceptance Criteria:** `/docs/json` produces valid OpenAPI `3.1.0` covering all 40 routes with zero Swagger warnings; `/metrics` returns exact Prometheus exposition format.
- **Rollback:** `git checkout -- apps/backend/src/modules/metrics/presentation/routes/index.ts apps/backend/src/config/swagger.ts apps/backend/src/modules/analytics/presentation/routes/index.ts`.

---

### `WP-07` — Error Handler Encapsulation, CORS 500 Fix & Rate-Limit v10 Verification (`ENC-01`, `API-04`, `API-06`)

- **Objective:** Move `app.setErrorHandler(errorHandler)` before plugin/route registration for clean Fastify 5 encapsulation inheritance, fix disallowed CORS origin returning HTTP `500` (`plugins.ts:46`), align `errorHandler` TS types, and verify `@fastify/rate-limit@10` (`429` envelope + `skipOnError: false` → `503`).
- **Dependencies:** `WP-03` (coordinate `src/app.ts` edit with `WP-04`).
- **Exact Files Changed:** `apps/backend/src/app.ts`, `apps/backend/src/bootstrap/plugins.ts`, `apps/backend/src/presentation/error-handler.ts`, optionally `apps/backend/src/config/logger.ts` (`body.newPassword`, `req.headers['x-api-key']` redaction).
- **Risks:** Changing CORS denial from `callback(new Error(...), false)` to `callback(null, false)` omits `Access-Control-Allow-Origin` (standard CORS) instead of rejecting non-browser clients with an error status — confirm desired behavior (`callback(null, false)` vs `403 ForbiddenError`).
- **Preconditions:** `WP-03` complete.
- **Implementation Steps:** Move `app.setErrorHandler(errorHandler)` above `await registerPlugins(app)` in `src/app.ts`; update `plugins.ts:46`; verify `error-handler.ts` compiles cleanly under `fastify@5`; test rate-limit `429` and Redis outage `503`.
- **Tests:** `T-05`, `T-06`, `T-09`, `T-10`, `T-11`, `T-14`, `T-15`, `T-21`.
- **Acceptance Criteria:** Disallowed CORS origin NEVER returns `500`; rate limit returns `429 AUTH_RATE_LIMIT_EXCEEDED`; Redis rate-limit outage fails closed with `503`; encapsulated route errors hit custom `errorHandler`.
- **Rollback:** `git checkout -- apps/backend/src/app.ts apps/backend/src/bootstrap/plugins.ts apps/backend/src/presentation/error-handler.ts`.

---

### `WP-08` — BullMQ `onClose` Cleanup, Server Lifecycle & `Dockerfile` `exec` Fix (`LIFE-01`, `LIFE-02`, `LIFE-03`)

- **Objective:** Close all 8 eagerly created BullMQ `Queue` connections during `app.close()`, harden `server.ts` graceful shutdown (duplicate signal guard, `app.close()` on listen error, Pino instead of `console.error`), and fix `Dockerfile:72` to `exec node dist/server.js`.
- **Dependencies:** `WP-03`.
- **Exact Files Changed:** `apps/backend/src/queues/index.ts`, `apps/backend/src/bootstrap/container.ts`, `apps/backend/src/server.ts`, `apps/backend/Dockerfile`.
- **Risks:** `queue.close()` throwing if Redis was never reachable during startup — wrap each queue close in `Promise.allSettled` with logging so `onClose` always completes cleanly.
- **Preconditions:** `WP-03` complete.
- **Implementation Steps:** Export `closeAllQueues()` from `src/queues/index.ts`; call `await closeAllQueues()` inside `container.ts` `onClose` hook; add `isShuttingDown` guard + shutdown timeout in `server.ts`; replace `console.error` with `logger.fatal`; add `exec` before `node dist/server.js` in `Dockerfile:72`.
- **Tests:** `T-22` (real TCP startup + `SIGTERM` exit `0` within 3 seconds).
- **Acceptance Criteria:** `app.close()` drains all Prisma, Redis, and BullMQ handles cleanly; process exits `0` on `SIGTERM` with zero dangling sockets.
- **Rollback:** `git checkout -- apps/backend/src/queues/index.ts apps/backend/src/bootstrap/container.ts apps/backend/src/server.ts apps/backend/Dockerfile`.

---

### `WP-09` — Phase 2A Fastify 5 Compatibility, Security & Concurrency E2E Test Suite (`T-01`..`T-21`)

- **Objective:** Implement the 21 automated `app.inject()` E2E tests designed in `PHASE2A_14_TEST_STRATEGY.md` covering all 8 plugins, OpenAPI 3.1, Helmet, CORS, cookies, HTTP edge cases, IPv6 & fail-closed rate limiting, ops token, and all 5 multi-tenant/device/Redis-outage concurrency scenarios.
- **Dependencies:** `WP-04`, `WP-05`, `WP-06`, `WP-07`, `WP-08`.
- **Exact Files Changed:** `apps/backend/tests/e2e/platform/Fastify5Compatibility.e2e.test.ts` (new file).
- **Risks:** Rate-limit Redis keys colliding across tests unless tests use distinct `remoteAddress` IPs or flush `veyonix:rl:*` on disposable Redis.
- **Preconditions:** Disposable PG (`5439/veyonix_test`) and Redis (`6389`) active.
- **Implementation Steps:** Author `Fastify5Compatibility.e2e.test.ts` covering `T-01`..`T-21`; run full unit (40) + integration (11) + E2E (29 + 21 = 50) suites (**101 total tests**).
- **Tests:** All 101 backend tests.
- **Acceptance Criteria:** 101/101 passing with 0 skipped, 0 unhandled rejections, 0 flaky concurrency runs across 3 consecutive executions.
- **Rollback:** Delete `apps/backend/tests/e2e/platform/Fastify5Compatibility.e2e.test.ts`.

---

### `WP-10` — Real Compiled-Server TCP Startup & `SIGTERM` Graceful Shutdown Verification (`T-22`)

- **Objective:** Prove the actual compiled production artifact (`node apps/backend/dist/server.js`) boots on a real TCP port against disposable PG & Redis, serves HTTP requests (`/health/live`, `/health/ready`, `/docs/json`, `/metrics`), and exits `0` cleanly on `SIGTERM`.
- **Dependencies:** `WP-08`, `WP-09`.
- **Exact Files Changed:** None (or optional CI smoke script if approved).
- **Risks:** Leaving a background test server bound to the ephemeral port if assertion fails — enforce `try / finally` `SIGKILL` cleanup in the harness.
- **Preconditions:** Clean build (`WP-03`) completed after `WP-04`..`WP-08`.
- **Implementation Steps:** Execute the 7-step procedure documented in `PHASE2A_11_SERVER_LIFECYCLE_AUDIT.md` Section 3.
- **Tests:** `T-22` real TCP & `SIGTERM` lifecycle check.
- **Acceptance Criteria:** `dist/server.js` starts with zero module errors; `/health/live`, `/health/ready`, `/docs/json` return `200`; `/metrics` unauthed returns `401`; `SIGTERM` produces graceful disconnect logs and exit code `0` in `< 3s`.
- **Rollback:** N/A (verification gate).

---

### `WP-11` — Post-Upgrade Performance & Memory Comparison

- **Objective:** Execute the identical zero-dependency Node 22 benchmark script from `WP-01` against Fastify `5.12.8` and compare `p50`/`p95`/`p99` latency, throughput, and RSS/heap delta against the Fastify `4.29.1` baseline.
- **Dependencies:** `WP-10`.
- **Exact Files Changed:** None (scratch measurement only).
- **Risks:** Host CPU noise skewing single-run comparisons — execute 3 runs after 100-request warmup and report median + environmental caveats honestly.
- **Preconditions:** `WP-01` baseline metrics recorded on identical host hardware.
- **Implementation Steps:** Run benchmark on `/health/live`, `/api/v1/users/me`, `/api/v1/policies/device/current` (`304`), `/api/v1/organizations/:orgId/devices`; check RSS/heap across 2,000 requests.
- **Tests:** Automated latency & heap comparison gate.
- **Acceptance Criteria:** `p95` latency regression `< 15%`; zero monotonic heap leak; environmental limitation (PG 18.6 / Redis 8.0.6, no Docker PG 17 / Redis 7) explicitly documented.
- **Rollback:** N/A (verification gate; triggers investigation if regression > 15%).

---

### `WP-12` — Final Verification Matrix, Security Diff Audit & Readiness Report for Commit Approval

- **Objective:** Execute the complete build/lint/typecheck/Prisma/test/audit/git verification matrix, prove zero out-of-scope edits, and present the Phase 2A completion report for explicit user approval before committing.
- **Dependencies:** `WP-11`.
- **Exact Files Changed:** None (verification & reporting).
- **Risks:** Overlooking untracked temporary files or subtle `pnpm-lock.yaml` side effects.
- **Preconditions:** `WP-01`..`WP-11` all passed.
- **Implementation Steps:**
  1. `pnpm --filter=@veyonix/backend clean && typecheck && lint && build`
  2. `pnpm --filter=@veyonix/backend prisma:validate` & `migrate status`
  3. Full unit + integration + E2E test suites + `T-22`
  4. `pnpm audit --prod` (verify CVE reduction)
  5. `git status --short`, `git diff --stat`, `git diff --check`, `git diff LICENSE` (empty), verify zero frontend/Rust/Prisma edits
- **Acceptance Criteria:** 100% green matrix; zero `LICENSE` changes; zero Prisma changes; zero GitHub push; user sign-off obtained before local checkpoint commit.
- **Rollback:** Full pre-commit rollback (`PHASE2A_15` Section 7.1).
