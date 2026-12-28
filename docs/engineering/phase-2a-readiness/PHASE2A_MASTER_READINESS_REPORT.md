# VEYONIX — PHASE 2A MASTER MIGRATION READINESS REPORT (Fastify 4.29.1 → Fastify 5.12.8)

**Date:** 2026-12-11
**Mode:** Strictly Read-Only Engineering Investigation (Zero tracked files modified; zero commits; zero GitHub pushes)
**Repository:** `Vaedshukla/Veyonix-` (`/home/vaed/Desktop/Veyonix/Veyonix-`)
**Git Baseline:** Branch `main` at commit `43d011b` (parent `fe4de16`, upstream `origin/main` at `fa43479`, ahead 2)
**Final Readiness Verdict (Pre-Execution):** `READY WITH CONDITIONS`
**Post-Audit Final Verdict (2026-12-11, branch `phase-2a/fastify-5-migration`):** **`VERIFIED LOCALLY, CI PENDING`** — All 12 work packages + post-implementation hardening audit complete; **115/115 distinct local tests passing** (48 unit, 11 integration, 55 E2E inject, 1 real compiled-server TCP + duplicate `SIGTERM` `T-22`); **0 Fastify-ecosystem production vulnerabilities** (`fast-copy@3.1.0` FIXED; `zod@3.25.76` `CVE-2023-54404` mitigated via `.max(500)` + pre-Zod guard `T-25`); **PG 17 / Redis 7 CI execution and Docker build/`SIGTERM` remain `BLOCKED / PENDING` locally**. See [PHASE2A_31_TASK_AND_BASELINE_AUDIT.md](PHASE2A_31_TASK_AND_BASELINE_AUDIT.md) through [PHASE2A_41_FINAL_PHASE2A_ACCEPTANCE.md](PHASE2A_41_FINAL_PHASE2A_ACCEPTANCE.md).

---

## 1. Executive Summary

This master dossier synthesizes an exhaustive, evidence-driven readiness audit of the Veyonix backend prior to upgrading its HTTP framework from **Fastify `4.29.1`** to **Fastify `5.12.8`** (Phase 2A), while strictly keeping **Prisma `5.22.0`**, **CommonJS**, **frontend**, **Rust agent**, and **`LICENSE`** unchanged.

**Core Engineering Conclusion:**

- The Veyonix backend's Fastify API surface is **clean and modular**, with **0 routes using Fastify AJV request schemas** (all 33 validated routes use Zod) and **no usage of removed Fastify 4 APIs** (`reply.getResponseTime`, `request.routerPath`, `loggerInstance` collision, or shared-reference `decorateRequest` defaults).
- Executing Phase 2A yields a **major immediate production security upgrade**: upgrading to `fastify@5.12.8`, `@fastify/swagger-ui@6.1.5` (pulling `@fastify/static@10.1.12`), `@fastify/websocket@11.3.8` (`ws >= 8.23.0`), and removing dead `@fastify/jwt@8.0.1` (`fast-jwt@4.0.5`) eliminates **4 CRITICAL, 6+ HIGH, and 4+ MODERATE/LOW CVEs** verified in `pnpm audit --prod`.
- However, this investigation uncovered **2 CRITICAL pre-existing compiled-server defects (`CJS-01`, `CJS-02`)**, **8 HIGH findings** (including a broken Swagger 2.0 `produces` keyword, an HTTP `500` CORS bug, an RFC-violating HTTP `204` JSON body, `@fastify/swagger-ui@5`'s vulnerable `@fastify/static@9` trap, `@fastify/cookie@11.1.5`'s pure-ESM `cookie@2.0.2` transitive dependency, 8 unclosed BullMQ queues, and unverified PG 17 / Redis 7 compatibility due to missing Docker), **7 MEDIUM**, and **5 LOW** findings.
- Because `CJS-01`/`CJS-02`, the `@fastify/cookie` CJS-vs-ESM version decision, and live Fastify 5 runtime verification gates must be explicitly approved and enforced during execution, the verdict is **`READY WITH CONDITIONS`** (not unconditional `READY FOR PHASE 2A IMPLEMENTATION`).

---

## 2. Verified Environment (`VERIFIED` / `BLOCKED`)

_(Full inventory: [PHASE2A_00_BASELINE.md](PHASE2A_00_BASELINE.md))_

| Component                                   | Verified Value                                        |   Status   |
| :------------------------------------------ | :---------------------------------------------------- | :--------: |
| Node.js / pnpm / TypeScript                 | `v22.24.0` / `9.15.9` / `5.9.3`                       | `VERIFIED` |
| Fastify / Prisma / `@prisma/client`         | `4.29.1` / `5.22.0` / `5.22.0`                        | `VERIFIED` |
| Pino / Awilix / ioredis / BullMQ / Zod      | `9.14.0` / `10.0.2` / `5.11.1` / `5.79.3` / `3.25.76` | `VERIFIED` |
| Disposable Local DB / Cache                 | PostgreSQL `18.6`, Redis `8.0.6`                      | `VERIFIED` |
| Docker & Target **PostgreSQL 17 / Redis 7** | Docker not installed on host                          | `BLOCKED`  |

---

## 3. Git Baseline Integrity (`VERIFIED`)

- `HEAD`: `43d011b` (`feat(backend): phase 1 control plane core repair and multi-tenant security`)
- Parent: `fe4de16` (`chore: phase 0 hygiene, baseline prisma migration, and safe test harness`)
- Upstream: `origin/main` at `fa43479` (`## main...origin/main [ahead 2]` — zero upstream pushes)
- Working tree prior to dossier creation: 100% clean; `LICENSE` untouched; zero tracked files modified during this audit.

---

## 4. Architecture Inventory (`VERIFIED`)

_(Full breakdown: [PHASE2A_00_BASELINE.md](PHASE2A_00_BASELINE.md))_

- **225 repository files inventoried/audited:** 179 backend source files (`apps/backend/src`), 27 test/helper files (`apps/backend/tests`), 6 Prisma files (`apps/backend/prisma`), 9 backend root configs/manifests, and 4 workspace/tsconfig manifests (`package.json`, `pnpm-lock.yaml`, `packages/tsconfig/{base,node}.json`).
- **40 mounted application HTTP routes** across 8 active route modules + 1 empty stub (`notifications`), plus `/docs` and `/docs/json` when `SWAGGER_ENABLED=true`.
- **9 Fastify plugins inspected:** 8 registered in `src/bootstrap/plugins.ts` + 1 unused `@fastify/jwt@8.0.1` in `apps/backend/package.json:35`.
- **48 Awilix DI bindings** in `src/bootstrap/container.ts`, 5 route preHandler guards, 2 `onRequest` hooks, 2 `onClose` hooks, 1 `onResponse` hook, 1 custom error handler (`src/presentation/error-handler.ts`).

---

## 5. Fastify API Surface Audit (`VERIFIED`)

_(Full line-by-line table: [PHASE2A_01_FASTIFY_API_AUDIT.md](PHASE2A_01_FASTIFY_API_AUDIT.md))_

- **Class A (Compatible):** 24 API patterns (`fastify({ logger })`, `listen({ port, host })`, `reply.elapsedTime`, `app.register`, `app.inject`, etc.).
- **Class B (Potentially Incompatible — 6):** Missing `decorateRequest('container')` & `('correlationId')`, strict Fastify 5 `decorateRequest` TS overloads, `errorHandler` TS narrowing & `@fastify/rate-limit@10` `errorResponseBuilder`, CORS `callback(new Error(...), false)` returning `500` (`API-04`), `reply.status(204).send(noContent())` sending JSON on `204` (`API-03`).
- **Class C (Definitely Incompatible — 2):** Swagger 2.0 `produces: ['text/plain']` (`metrics/presentation/routes/index.ts:31`, `API-01`), unused `@fastify/jwt@8.0.1` (`package.json:35`, `API-02`).
- **Class D (Requires Runtime Verification — 5):** `@fastify/cookie@11.1.5` pure-ESM `cookie@2.0.2`, `@fastify/helmet@13` + `@fastify/swagger-ui@6` CSP, `@fastify/rate-limit@10` per-route `config.rateLimit` & `skipOnError: false`, `onClose` with 8 BullMQ queues, `ops-auth.middleware.ts:50` `reply.sent`.
- **Class E (Dead/Unused — 2):** `@fastify/jwt` (`package.json:35`), unmounted `registerWebSocketGateway()` (`src/websocket/gateway.ts:168-181`, which STILL compiles under `tsc`!).

---

## 6. JSON Schema, Zod & OpenAPI 3.1 Audit (`VERIFIED`)

_(Full reports: [PHASE2A_02_JSON_SCHEMA_AUDIT.md](PHASE2A_02_JSON_SCHEMA_AUDIT.md), [PHASE2A_03_ROUTE_SCHEMA_MATRIX.csv](PHASE2A_03_ROUTE_SCHEMA_MATRIX.csv))_

- **Validation Architecture:** 33 of 40 routes validate input exclusively with **Zod (`3.25.76`)** inside controllers; **0 of 40 routes** pass `body`/`params`/`querystring`/`headers` to Fastify AJV; **2 of 40 routes** (`/health/live`, `/health/startup`) define valid JSON Schema `response.200` objects (Class A compatible with `fast-json-stringify@7`); **0** `$ref`, `$id`, `addSchema`, `nullable`, `oneOf`/`anyOf`/`allOf`, or `date-time` AJV schemas exist.
- **Concrete Defects Found:**
  - `SCH-01` (**HIGH**): `produces: ['text/plain']` on `GET /metrics` (`metrics/presentation/routes/index.ts:31`) violates OpenAPI 3.1.0 & `@fastify/swagger@9`.
  - `SCH-05` (**MEDIUM**): `swagger.ts:53` doubles `/api/v1` in `servers[0].url`; `swagger.ts:26` documents `60s` instead of `900s`; `SCH-04` warns not to mix partial JSON `body` schemas with `ajv.removeAdditional: 'all'` + Zod.
  - `SCH-02` (**LOW**): `analytics/presentation/routes/index.ts:40` references undeclared `AgentAuth` security scheme.

---

## 7. Plugin Compatibility Matrix & Dependency Graph (`VERIFIED` manifests / `UNVERIFIED` runtime)

_(Full reports: [PHASE2A_04_PLUGIN_COMPATIBILITY.md](PHASE2A_04_PLUGIN_COMPATIBILITY.md), [PHASE2A_05_PLUGIN_DEPENDENCY_GRAPH.md](PHASE2A_05_PLUGIN_DEPENDENCY_GRAPH.md))_

| Package               | Current  | Phase 2A Target                           | Key Verification Note                                                                                              |
| :-------------------- | :------- | :---------------------------------------- | :----------------------------------------------------------------------------------------------------------------- |
| `fastify`             | `4.29.1` | `^5.12.8`                                 | Native CJS; patches HIGH `1112877` & `find-my-way` `1124273`.                                                      |
| `@fastify/helmet`     | `11.1.1` | `^13.2.1`                                 | Dual CJS (`helmet@8.3.1`); verify CSP + Swagger UI.                                                                |
| `@fastify/cors`       | `9.0.1`  | `^11.4.3`                                 | Dual CJS (`toad-cache@3.7.4`); fix `plugins.ts:46` 500 bug.                                                        |
| `@fastify/rate-limit` | `9.1.0`  | `^10.3.0`                                 | Dual CJS; runtime-verify `429` `AppError` & `skipOnError: false` (`503`).                                          |
| `@fastify/websocket`  | `10.0.1` | `^11.3.8`                                 | Native CJS; upgrades `ws >= 8.23.0` (fixes HIGH `1251030`); check `gateway.ts` TS compile!                         |
| `@fastify/cookie`     | `9.4.0`  | **`11.0.2`** _(recommended)_ OR `^11.1.5` | `11.0.2` uses CJS `cookie@1.1.1`; `11.1.5` pulls **pure-ESM `cookie@2.0.2`** (Node `>=22.12` only).                |
| `@fastify/multipart`  | `8.3.1`  | `^10.1.9`                                 | Native CJS; aligned with `fastify-plugin@^6`.                                                                      |
| `@fastify/swagger`    | `8.15.0` | `^9.10.0`                                 | CJS; requires fixing `/metrics` `produces` (`SCH-01`).                                                             |
| `@fastify/swagger-ui` | `4.2.0`  | **`^6.1.5`** _(NOT `^5.x`!)_              | `5.x` stays on vulnerable `@fastify/static@9`; `6.1.5` pulls `@fastify/static@10.1.12` fixing `1124285`/`1124286`. |
| `@fastify/jwt`        | `8.0.1`  | **REMOVE**                                | Unused (0 imports); removes 3 CRITICAL + 1 HIGH `fast-jwt` CVEs.                                                   |

---

## 8. CommonJS & Compiled Runtime Audit (`VERIFIED` — 2 CRITICAL Findings)

_(Full report: [PHASE2A_06_COMMONJS_RUNTIME_AUDIT.md](PHASE2A_06_COMMONJS_RUNTIME_AUDIT.md))_

1. **`CJS-01` (`CRITICAL`, `VERIFIED`):** `packages/tsconfig/node.json:11` sets `"composite": true` emitting `apps/backend/tsconfig.tsbuildinfo`, while `apps/backend/package.json:23` runs `"clean": "rm -rf dist"` without deleting `tsconfig.tsbuildinfo`. Result: after `clean && backend:build`, only 20 of 179 `.js` files exist and **`apps/backend/dist/server.js` is MISSING**.
2. **`CJS-02` (`CRITICAL`, `VERIFIED`):** Compiled JS under `apps/backend/dist/` emits verbatim `require("@config/...")`, `require("@modules/...")`, `require("@shared/...")` with zero runtime alias resolver or build-time rewriter (`tsc-alias`). Running `node dist/server.js` immediately crashes with `MODULE_NOT_FOUND` (masked previously because Vitest and `tsx` resolve TS `paths` dynamically).
3. **`CJS-03` (`HIGH`, `VERIFIED` manifest):** `@fastify/cookie@11.1.5` depends on pure-ESM `cookie@2.0.2` (`ERR_REQUIRE_ESM` on Node `<22.12`); all other Fastify 5 core & target plugins are native or dual CJS.

---

## 9. Security Regression Map (`VERIFIED` code paths / `UNVERIFIED` Fastify 5 runtime)

_(Full map: [PHASE2A_07_SECURITY_REGRESSION_MAP.md](PHASE2A_07_SECURITY_REGRESSION_MAP.md))_

- Mapped all 4 security domains end-to-end (Authentication, Multi-Tenancy/RBAC, Device Identity/Revocation, Operational Endpoints & Fail-Closed Redis).
- **Highest-Priority Security Regression Vectors to Verify Under Fastify 5:**
  1. Moving `app.setErrorHandler(errorHandler)` BEFORE `registerPlugins`/`registerRoutes` (`ENC-01`) so encapsulated child scopes (`/api/v1/policies`, `/api/v1/analytics`) inherit error mapping cleanly.
  2. `@fastify/rate-limit@10` Redis failure path (`skipOnError: false` → `503`, `T-15` — untested today!).
  3. `@fastify/cookie@11` `HttpOnly` / `SameSite=Strict` / `Path=/api/v1/auth` refresh-cookie rotation (`T-07`, `T-08`).
  4. `ops-auth.middleware.ts:50` nested `await authenticate(request, reply)` + `reply.sent` check (`T-21`).
  5. CORS disallowed `Origin` fixed from `500` to clean denial (`API-04`, `T-06`).

---

## 10. Request Decorator & Concurrency Audit (`VERIFIED` / `UNVERIFIED` concurrency)

_(Full report: [PHASE2A_08_REQUEST_LIFECYCLE_AUDIT.md](PHASE2A_08_REQUEST_LIFECYCLE_AUDIT.md))_

- All existing `decorateRequest('user'|'device'|'deviceId', null)` calls use `null` (avoiding Fastify 5's `FST_ERR_DEC_REFERENCE_TYPE` throw on `{}`/`[]`).
- **Defects (`API-05 / DEC-01`, `MEDIUM`):** `request.container` and `request.correlationId` are dynamically assigned without `decorateRequest(...)` (V8 hidden-class deopt on 100% of requests), and `request.container.dispose()` is never called in `onResponse`.
- **Concurrency Gap (`TEST-01`, `MEDIUM`):** **0 of 80 tests** execute concurrent requests. Five mandatory concurrent scenarios (`T-16`..`T-20`) are specified in `PHASE2A_14_TEST_STRATEGY.md`.

---

## 11. Error Handling & Observability Audit (`VERIFIED`)

_(Full report: [PHASE2A_09_ERROR_OBSERVABILITY_AUDIT.md](PHASE2A_09_ERROR_OBSERVABILITY_AUDIT.md))_

- `AppError` subclasses, `ZodError` (`422`), Fastify 4xx parser errors (`400`/`413`/`415`), and Redis outages (`503`) all route through `src/presentation/error-handler.ts`, which suppresses `error.message` and `stack` when `NODE_ENV === 'production'`.
- Already uses Fastify 5's `reply.elapsedTime` (zero occurrences of removed `reply.getResponseTime()`).
- **Remaining Gaps:** `ERR-01` (`MEDIUM`: uncaught Prisma `P2002`/`P2025` not mapped), `OBS-01` (`LOW`: duplicate request-completed logs per request), `OBS-02` (`LOW`: Pino redaction misses `body.newPassword` and `req.headers['x-api-key']`; `server.ts:57` uses raw `console.error`).

---

## 12. HTTP Semantics & Edge-Case Matrix (`VERIFIED` / `UNVERIFIED`)

_(Full 25-row matrix: [PHASE2A_10_HTTP_EDGE_CASE_MATRIX.md](PHASE2A_10_HTTP_EDGE_CASE_MATRIX.md))_

- Evaluated all 24 prompt scenarios plus HTTP `204` framing (`25` total).
- **Two Concrete Bugs Identified:** Edge Case #12 (Unauthorized CORS `Origin` → HTTP `500`, `API-04`) and Edge Case #25 (`POST /api/v1/analytics/telemetry` returns non-empty JSON body on HTTP `204`, `API-03`).
- **Two Security Improvements Gained Directly from Fastify 5.12.8:** Tab-character `Content-Type` validation bypass patched (`1112877`) and `X-Forwarded-Proto`/`Host` spoofing patched (`1115367`).

---

## 13. Server Startup & Graceful Shutdown Audit (`VERIFIED`)

_(Full report: [PHASE2A_11_SERVER_LIFECYCLE_AUDIT.md](PHASE2A_11_SERVER_LIFECYCLE_AUDIT.md))_

- **`LIFE-01` (`HIGH`, `VERIFIED`):** Importing `LogTelemetryHandler → event-bus.ts → queues/index.ts` eagerly creates **8 BullMQ `Queue` Redis connections at module load time**, and none are closed in `container.ts`'s `onClose` hook.
- **`LIFE-02` (`MEDIUM`, `VERIFIED`):** `apps/backend/Dockerfile:72` runs `sh -c "... && node dist/server.js"` without `exec`, preventing direct `SIGTERM` delivery under `dumb-init`.
- **`LIFE-03` (`LOW`, `VERIFIED`):** `server.ts` exits on `listen()` failure without calling `app.close()`, and `setupGracefulShutdown` lacks a duplicate-signal guard and shutdown watchdog.
- Complete 7-step live compiled-server TCP & `SIGTERM` smoke-test procedure (`T-22`) documented in `PHASE2A_11`.

---

## 14. Performance & Resource Readiness (`INFERRED` / No Fabricated Numbers)

_(Full design: [PHASE2A_12_PERFORMANCE_READINESS.md](PHASE2A_12_PERFORMANCE_READINESS.md))_

- Zero synthetic benchmark figures fabricated.
- Identified 4 existing per-request resource inefficiencies (`request.container`/`correlationId` V8 deopt, duplicate request-completed log lines, inline `require('uuidv7')`, and 8 eager BullMQ Redis connections per API replica).
- Designed a zero-dependency Node 22 `perf_hooks` + `fetch` before/after benchmark (`WP-01` vs `WP-11`) across 4 representative paths (`/health/live`, `/users/me`, `/policies/device/current` `304`, `/devices`) with `< 15%` `p95` regression gate and zero monotonic heap growth check.

---

## 15. Dependency & Supply-Chain Risk Report (`VERIFIED`)

_(Full report: [PHASE2A_13_DEPENDENCY_RISK_REPORT.md](PHASE2A_13_DEPENDENCY_RISK_REPORT.md))_

- Baseline `pnpm audit --prod --json` across 587 prod dependencies: **5 Critical, 57 High, 30 Moderate, 5 Low**.
- Phase 2A directly resolves: **4 CRITICAL** (`fast-jwt` `1116194`/`1116255`/`1118995`, `cross-spawn` via `@fastify/static@7` `1250823`), **6+ HIGH** (`fastify` `1112877`, `find-my-way` `1124273`, `@fastify/static` `1124286`, `ws` `1251030`, `fast-uri` `1124064`/`1124065`, `fast-jwt` `1116107`, `brace-expansion`), plus **4+ MODERATE/LOW** advisories.
- Zero native `postinstall` scripts among upgraded Fastify packages; Prisma `5.22.0` remains strictly frozen.

---

## 16. Test Architecture & Proposed Additions (`VERIFIED`)

_(Full specification: [PHASE2A_14_TEST_STRATEGY.md](PHASE2A_14_TEST_STRATEGY.md))_

- Current **80 tests** (12 files): 40 unit (no Fastify), 11 integration (real PG, no Fastify), 29 E2E (`app.inject()`, real PG + Redis).
- **22 new tests designed (`T-01`..`T-22`):** covering all 17 prompt categories (`A`–`Q`), raising automated coverage to **101 in-process tests + 1 real compiled-server TCP/`SIGTERM` smoke test (`102` total)**.

---

## 17. Migration & Rollback Plan

_(Full runbook: [PHASE2A_15_MIGRATION_ROLLBACK_PLAN.md](PHASE2A_15_MIGRATION_ROLLBACK_PLAN.md))_

- Zero database migrations or Prisma schema changes → stateless, instant rollback at pre-commit (`git checkout` + `pnpm install --frozen-lockfile`), post-commit (`git revert` — zero history rewriting), and production container image digest levels.

---

## 18. Implementation Task Graph

_(Full DAG & 12 Work Packages: [PHASE2A_16_IMPLEMENTATION_TASK_GRAPH.md](PHASE2A_16_IMPLEMENTATION_TASK_GRAPH.md))_

- Decomposed into **`WP-01` through `WP-12`** with explicit dependency ordering, parallelizable middle work packages (`WP-04`..`WP-08`), exact file lists, acceptance criteria, and per-package rollback commands.

---

## 19. Independent Architectural Challenge Summary

_(Full adversarial review: [PHASE2A_17_INDEPENDENT_REVIEW.md](PHASE2A_17_INDEPENDENT_REVIEW.md))_

Highlighted 10 adversarial challenges (`REV-01`..`REV-11`), notably:

- Unmounted `src/websocket/gateway.ts` is still compiled by `tsc` and MUST be checked against `@fastify/websocket@11` types during `WP-02`.
- `src/config/redis.ts:16-21` `retryStrategy` returning `null` after 10 retries can leave API pods permanently `503` after a `>25s` Redis restart (operational risk documented).
- All plugin compatibility claims remain manifest-verified (`UNVERIFIED` at runtime) until executed in `WP-02`–`WP-10`.

---

## 20. Consolidated Finding Tally & Outstanding Blockers

### 20.1 Deduplicated Findings by Severity (22 Total)

- **CRITICAL (2):** `CJS-01` (missing `dist/server.js` after clean), `CJS-02` (unresolved `@*` aliases in compiled CJS JS).
- **HIGH (8):** `API-01/SCH-01` (`/metrics` `produces`), `API-02/DEP-01` (unused `@fastify/jwt` + 3 CRITICAL CVEs), `PLG-01/CJS-03` (`@fastify/cookie@11.1.5` pure-ESM `cookie@2.0.2`), `PLG-02/DEP-02` (`@fastify/swagger-ui@5` vulnerable `@fastify/static@9`), `API-04` (CORS `500`), `API-03` (`204` non-empty JSON body), `LIFE-01` (8 unclosed BullMQ queues), `ENV-01` (PG 17 / Redis 7 `BLOCKED` without Docker).
- **MEDIUM (7):** `ENC-01` (`setErrorHandler` order), `API-05/DEC-01` (`decorateRequest` & scope disposal), `API-06/RL-01` (`@fastify/rate-limit@10` & `ops-auth` `reply.sent` runtime verification), `LIFE-02` (`Dockerfile` missing `exec`), `ERR-01` (unmapped Prisma errors), `TEST-01` (missing concurrency/plugin/TCP tests), `SCH-05/04` (`swagger.ts` URL/doc drift & AJV `removeAdditional` caveat).
- **LOW (5):** `SCH-02` (`AgentAuth` scheme), `API-07` (inline `require('uuidv7')`), `OBS-01` (duplicate completion logs), `OBS-02` (`newPassword`/`x-api-key` redaction & `console.error`), `LIFE-03` (`listen()` failure cleanup & duplicate signal guard).

### 20.2 Outstanding Blockers & Pre-Execution Conditions (4)

1. **Decision Gate 1 (`CJS-01` / `CJS-02`, `CRITICAL`):** Approve fixing `apps/backend` `"clean"` (`rm -rf dist tsconfig.tsbuildinfo`) and adding `tsc-alias` to `"build"` in `WP-03` so `node dist/server.js` actually boots and passes `T-22`.
2. **Decision Gate 2 (`PLG-01 / CJS-03`, `HIGH`):** Approve `@fastify/cookie` target — **Option A (Recommended):** pin `11.0.2` (pure CJS `cookie@1.1.1`) vs **Option B:** `^11.1.5` (pure-ESM `cookie@2.0.2` requiring `engines.node >= 22.12.0` + runtime verification).
3. **Decision Gate 3 (Runtime Verification Mandate, `HIGH`):** Because this investigation was strictly read-only, all Fastify 5 runtime behaviors (`tsc --noEmit` including `src/websocket/gateway.ts`, CJS `require()` load check, `@fastify/rate-limit@10` `429`/`503`, `@fastify/helmet@13` + `@fastify/swagger-ui@6`, `T-01`..`T-22`) remain `UNVERIFIED` until Phase 2A execution gates pass.
4. **Environment Blocker (`ENV-01`, `HIGH / BLOCKED`):** Local verification runs on **PostgreSQL 18.6** and **Redis 8.0.6** (Docker is not installed). Target **PostgreSQL 17 and Redis 7** compatibility MUST remain marked **`UNVERIFIED`** until executed in Docker or CI prior to production rollout.

---

## 21. Final Readiness Verdict

> ### VERDICT: **`READY WITH CONDITIONS`**

**Phase 2A is NOT blocked by any architectural incompatibility with Fastify 5**, and upgrading delivers substantial security value. However, unconditional `READY FOR PHASE 2A IMPLEMENTATION` cannot be issued while `CJS-01`/`CJS-02`, the `@fastify/cookie` CJS-vs-ESM decision, and `ENV-01` (Docker PG 17 / Redis 7) remain open.

**Implementation may begin immediately upon user approval of:**

1. The exact target package list (explicitly confirming `@fastify/cookie@11.0.2` vs `^11.1.5`, `@fastify/swagger-ui@^6.1.5`, and removing `@fastify/jwt`).
2. Inclusion of `WP-03` (`clean` + `tsc-alias` fix for `CJS-01`/`CJS-02`) and `WP-08` (`closeAllQueues()` + `Dockerfile` `exec` fix for `LIFE-01`/`LIFE-02`).
3. Preferred CORS denial behavior for `API-04` (`callback(null, false)` standard CORS vs `403 AppError`).
4. Acceptance that local Phase 2A execution validates on PG 18.6 / Redis 8.0.6, keeping PG 17 / Redis 7 compatibility explicitly unverified until Docker becomes available.

---

## Complete Dossier Index (19 Artifacts in `docs/engineering/phase-2a-readiness/`)

1. `PHASE2A_00_BASELINE.md`
2. `PHASE2A_01_FASTIFY_API_AUDIT.md`
3. `PHASE2A_02_JSON_SCHEMA_AUDIT.md`
4. `PHASE2A_03_ROUTE_SCHEMA_MATRIX.csv`
5. `PHASE2A_04_PLUGIN_COMPATIBILITY.md`
6. `PHASE2A_05_PLUGIN_DEPENDENCY_GRAPH.md`
7. `PHASE2A_06_COMMONJS_RUNTIME_AUDIT.md`
8. `PHASE2A_07_SECURITY_REGRESSION_MAP.md`
9. `PHASE2A_08_REQUEST_LIFECYCLE_AUDIT.md`
10. `PHASE2A_09_ERROR_OBSERVABILITY_AUDIT.md`
11. `PHASE2A_10_HTTP_EDGE_CASE_MATRIX.md`
12. `PHASE2A_11_SERVER_LIFECYCLE_AUDIT.md`
13. `PHASE2A_12_PERFORMANCE_READINESS.md`
14. `PHASE2A_13_DEPENDENCY_RISK_REPORT.md`
15. `PHASE2A_14_TEST_STRATEGY.md`
16. `PHASE2A_15_MIGRATION_ROLLBACK_PLAN.md`
17. `PHASE2A_16_IMPLEMENTATION_TASK_GRAPH.md`
18. `PHASE2A_17_INDEPENDENT_REVIEW.md`
19. `PHASE2A_MASTER_READINESS_REPORT.md`
