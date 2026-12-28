# PHASE 2A — 17: Independent Architectural Challenge & Adversarial Review

**Reviewer Persona:** Independent Principal Architecture & Application Security Reviewer (did not author Phases 00–16).
**Mandate:** Attempt to **falsify** the readiness dossier's assumptions, expose unsupported version-label claims, uncover blind spots that could break production even if all tests pass, and assign explicit severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFORMATIONAL`) to every challenge.

---

## Challenge 1 — What Assumptions Are Currently Unsupported?

### Finding `REV-01` (`HIGH` — `UNVERIFIED`): "Only 29 of 80 Tests Exercise Fastify, and ZERO Exercise a Real Network Socket"

- **Falsification Attempt:** The Phase 1 baseline claims "80/80 backend tests passing" and the dossier treats that as a strong safety net. In reality, **51 of 80 tests (64%) never even instantiate Fastify** (40 unit tests call use cases directly with mocks; 11 integration tests call Prisma repositories directly). The remaining 29 E2E tests exclusively use `app.inject()` (`light-my-request`), which **bypasses Node's real HTTP parser, TCP socket keep-alive, `trustProxy` socket `remoteAddress` extraction, `app.listen()`, `SIGTERM` signal delivery, and real compiled `dist/server.js` execution**!
- **Consequence:** A broken `dist/server.js` (`CJS-01` + `CJS-02`), a broken `Dockerfile` `SIGTERM` handler (`LIFE-02`), a broken `CORS` origin callback (`API-04`), a broken OpenAPI `/docs/json` spec (`API-01`), and an RFC-violating HTTP `204` body (`API-03`) ALL slipped past an 80/80 green test suite.
- **Required Mitigation:** Phase 2A MUST NOT be declared complete until `T-01`..`T-21` AND `T-22` (real `node dist/server.js` TCP boot + HTTP `fetch` + `SIGTERM` exit `0`) pass end-to-end.

### Finding `REV-02` (`MEDIUM` — `INFERRED`): "Moving `setErrorHandler` Alone Does Not Guarantee Uniform `404` Error Envelopes"

- **Falsification Attempt:** The dossier emphasizes moving `app.setErrorHandler(errorHandler)` before plugin/route registration (`ENC-01`), which fixes thrown errors inside child scopes. However, `src/app.ts` **does NOT register `app.setNotFoundHandler(...)`**. Unmatched URLs and wrong HTTP methods (`PUT /api/v1/auth/login`) bypass `errorHandler` completely and return Fastify's raw default `{ message, error, statusCode }` instead of Veyonix's `{ success: false, error: { code, message } }` RFC 7807 envelope — AND bypass `rate-limit` on 404 routes unless explicitly configured (`@fastify/rate-limit` `addHook` on not-found behavior varies across versions!).
- **Required Mitigation:** Verify in `T-21` whether unmatched `404` routes are still rate-limited under `@fastify/rate-limit@10` (preventing unthrottled 404 scanning) and consciously decide whether to leave default `404` format untouched during Phase 2A to avoid breaking clients.

---

## Challenge 2 — Which Compatibility Claims Rely on Package Metadata Rather Than Runtime Verification?

### Finding `REV-03` (`HIGH` — `UNVERIFIED`): "Every Single Fastify 5 Plugin Runtime Compatibility Claim Is Currently Manifest-Only"

- **Falsification Attempt:** Because this dossier was strictly read-only, **ZERO lines of Veyonix code have ever compiled or executed against `fastify@5.12.8` or any upgraded `@fastify/*` plugin**. Claims that `fastify@5.12.8`, `@fastify/cors@11.4.3`, `@fastify/helmet@13.2.1`, `@fastify/rate-limit@10.3.0`, `@fastify/swagger@9.10.0`, `@fastify/swagger-ui@6.1.5`, `@fastify/multipart@10.1.9`, and `@fastify/websocket@11.3.8` "work in CommonJS" rest **solely on inspecting npm `package.json` manifests (`type`, `main`, `exports`)**, NOT on executing `require()` in Node 22 or compiling with TypeScript `5.9.3` (`moduleResolution: "Node16"`).
- **Specific Sub-Risks That Manifest Inspection Cannot Catch:**
  1. **Deep transitive ESM dependencies:** `json-schema-resolver@3`, `yaml@2`, `openapi-types@12`, or `@fastify/ajv-compiler@4` transitive deps could contain conditional ESM syntax or subtle CJS interop bugs under Node 22 `require()`.
  2. **TypeScript `Node16` declaration incompatibilities:** `FastifyError` / `setErrorHandler` / `decorateRequest` / `@fastify/rate-limit` `RouteShorthandOptions` (`config: { rateLimit: ... }`) type augmentations frequently shift between Fastify 4 and Fastify 5 `@types`.
  3. **`@fastify/rate-limit@10` + `ioredis@5.11.1` Lua script compatibility:** `@fastify/rate-limit@10` executes custom Redis Lua commands (`defineCommand`). Returning an `AppError` instance (rather than a plain object) from `errorResponseBuilder` MUST be proven at runtime not to wrap or swallow `statusCode: 429` or turn Redis outages (`skipOnError: false`) into `500` instead of `503`.
- **Required Mitigation:** Treat `WP-02` + `WP-03` standalone CJS load gate + `tsc --noEmit` + `T-01`..`T-22` as **mandatory empirical falsification gates**, not formalities.

---

## Challenge 3 — Which Security Guarantees Could Silently Regress Under Fastify 5?

### Finding `REV-04` (`HIGH` — `UNVERIFIED`): "`@fastify/rate-limit@10` Fail-Closed Redis Outage Path Has ZERO Test Coverage Today"

- **Falsification Attempt:** Phase 1 Security Test #8 in `Phase1Security.e2e.test.ts` spied on `redis.exists` and `redis.ping`, proving `RedisSessionCache` fails closed with `503`. It **NEVER tested what happens when `@fastify/rate-limit`'s Redis store fails** (which invokes `redis.rateLimit(...)` / `evalsha`, NOT `redis.exists`!). If `@fastify/rate-limit@10` changes how `skipOnError: false` formats or propagates Redis errors, an outage could either silently fail open (`200`) or leak raw Redis error strings in `500`!
- **Required Mitigation:** Implement `T-15` explicitly breaking the rate-limit Redis command path and asserting HTTP `503 SERVICE_UNAVAILABLE` with zero leaked connection strings.

### Finding `REV-05` (`MEDIUM` — `UNVERIFIED`): "Nested `preHandler` Delegation (`ops-auth.middleware.ts:50`) & `reply.sent` Semantics"

- **Falsification Attempt:** `requireOpsAccess` (`src/shared/guards/ops-auth.middleware.ts:50`) manually calls `await authenticate(request, reply)` inside another `async` `preHandler` and branches on `if (reply.sent || !request.user) return;`. Fastify 5 tightened async hook lifecycle checks around `reply.send()` vs returning `reply` from `async` hooks. If `authenticate` sends `401` and returns `undefined` while `requireOpsAccess` also returns `undefined`, Fastify 5 could either execute the `/metrics` handler after `401` (leaking metrics!) OR emit `FST_ERR_REP_ALREADY_SENT`.
- **Required Mitigation:** Explicitly verify unauthenticated `/metrics` and `/system` return `401` with ZERO `FST_ERR_REP_ALREADY_SENT` warnings in server logs and ZERO Prometheus payload leaked.

### Finding `REV-06` (`MEDIUM` — `VERIFIED`): "CORS Fix Direction — `callback(null, false)` vs Explicit `403` Rejection"

- **Falsification Attempt:** Changing `plugins.ts:46` from `callback(new Error(...), false)` to `callback(null, false)` fixes the `500` crash and follows browser CORS standards (browser blocks response read because `Access-Control-Allow-Origin` is omitted). However, remember that for state-changing **simple requests** or requests with cookies (Wait: `SameSite=Strict` protects the refresh cookie, and Bearer tokens aren't sent automatically by browsers), `callback(null, false)` STILL executes the route handler on the server! If the original author intended to abort disallowed browser origins before reaching the controller, `callback(new ForbiddenError(...), false)` (returning `403`) aborts execution cleanly without `500`.
- **Required Mitigation:** Decide explicitly in Phase 2A between standard CORS (`callback(null, false)` — idiomatic for REST APIs with Bearer JWT + `SameSite=Strict` cookies) vs hard `403` abort (`new AppError({ statusCode: 403 })`), and document the choice.

---

## Challenge 4 — Which Route Schemas or Code Paths Have NOT Been Fully Exercised?

### Finding `REV-07` (`MEDIUM` — `VERIFIED`): "Unmounted & Partially Exercised Code Paths Could Hide Deferred Fastify 5 Breaks"

- **Falsification Attempt:** All 40 mounted routes were inspected in `PHASE2A_03_ROUTE_SCHEMA_MATRIX.csv`. However, the following code paths exist in `apps/backend/src` and are **not mounted or not E2E-tested**:
  1. `src/websocket/gateway.ts:13-14, 168-181`: Unmounted today, still compiled by `tsc`! Direct inspection (`VERIFIED`) confirms it imports `type { WebSocket } from 'ws'` (not legacy `SocketStream`) and augments `FastifyInstance.wsRegistry`, so it avoids the `@fastify/websocket` `SocketStream` break — but its `declare module 'fastify'` augmentation must still pass `tsc --noEmit` against Fastify 5 types.
  2. `POST /api/v1/analytics/telemetry` and `GET /api/v1/analytics/devices/:deviceId/activity`: Zero E2E tests exist today (`T-12` fixes telemetry; activity endpoint also needs smoke verification).
  3. `POST /api/v1/organizations/:id/devices/:deviceId/assign` & `POST /api/v1/agent/heartbeat`: Minimal/no E2E coverage in Phase 1.
  4. `src/modules/notifications/presentation/routes/index.ts`: Empty plugin (0 routes).
  5. `SWAGGER_ENABLED=true` + `NODE_ENV=production` combined mode: Never tested together (`Helmet` production CSP + `Swagger UI` `staticCSP: true`).

---

## Challenge 5 — Which Plugins Have Ambiguous CommonJS Support?

### Finding `REV-08` (`HIGH` — `VERIFIED` manifest / `UNVERIFIED` runtime): "`@fastify/cookie@11.1.5` Quietly Crosses the CJS → Pure-ESM Boundary via `cookie@2.0.2`"

- **Falsification Attempt:** At first glance, `@fastify/cookie@11.1.5` declares `"type": "commonjs"` and `"main": "index.js"`, making it look 100% safe for CommonJS. Deep transitive inspection caught that `11.1.5` bumped `cookie` to `^2.0.0`, whose manifest is `"type": "module"` with **NO `"require"` export condition** and `"engines": { "node": ">=22" }`.
- **Why This Matters:**
  - Works ONLY on Node `>=22.12.0` (where synchronous `require(esm)` became unflagged) — and has NOT yet been runtime-tested with Veyonix's `tsx` / `vitest` / `node` toolchain!
  - Fails catastrophically with `ERR_REQUIRE_ESM` if any CI runner, developer laptop, or base image runs Node `20.x` or `22.0–22.11`.
  - **Counter-argument against `11.0.2`:** Pinning `11.0.2` avoids `cookie@2` completely (pure CJS `cookie@1.1.1`) and avoids any `require(esm)` edge case in `tsx`/Vitest/CJS during Phase 2A, deferring `cookie@2` cleanly to Phase 2B when the entire backend migrates to ESM!
- **Recommendation:** Strongly prefer **`@fastify/cookie@11.0.2`** (exact pin) for Phase 2A, unless the user explicitly wants `^11.1.5` with `engines.node >= 22.12.0` + verified `node` & `vitest` & `tsx` execution.

---

## Challenge 6 — Which Tests Are Insufficiently Realistic?

### Finding `REV-09` (`MEDIUM` — `VERIFIED`): "Disposable PG 18.6 + Redis 8.0.6 ≠ Target Production PG 17 + Redis 7, and Loopback ≠ Real Proxy Topology"

- **Falsification Attempt:**
  1. All local integration/E2E tests run against **PostgreSQL 18.6** and **Redis 8.0.6** because Docker is not installed (`ENV-01`). While Fastify 5 does not touch SQL semantics, Redis 8 vs Redis 7 Lua scripting behavior inside `@fastify/rate-limit@10` (`EVALSHA` / command flags) is **NOT verified on Redis 7**!
  2. All 29 E2E tests run with `NODE_ENV=test` (`trustProxy: false`, `SWAGGER_ENABLED` unset/default, `secure: false` cookies, `contentSecurityPolicy: false` in Helmet). None exercise `NODE_ENV=production` (`trustProxy: 1`, `secure: true` cookies, strict Helmet CSP, error-stack redaction).
- **Required Mitigation:** Add targeted assertions in `Fastify5Compatibility.e2e.test.ts` (or a dedicated prod-config unit/E2E test) covering `NODE_ENV=production` error-stack suppression and `trustProxy: 1` `X-Forwarded-For` parsing, and keep PG 17 / Redis 7 explicitly marked **`BLOCKED` / `UNVERIFIED`** until tested under Docker/CI.

---

## Challenge 7 — Which Migration Steps Could Create an Unrecoverable State?

### Finding `REV-10` (`LOW` — `VERIFIED`): "Zero Unrecoverable Steps Exist IF Strict Boundaries Are Enforced"

- **Falsification Attempt:** Could Phase 2A corrupt database state, Git history, or deployment rollbacks?
  - **Database:** Zero Prisma schema or migration edits → **zero risk** of unrecoverable DB drift.
  - **Git:** Local-only work on `main` ahead of `43d011b` with `git revert` (never `reset --hard` or force-push) → **100% reversible**.
  - **Only Real Footgun (`MEDIUM`):** Running `pnpm update` instead of editing only the 9 Fastify entries in `apps/backend/package.json` could unintentionally upgrade `prisma` to v6/v7 or bump `argon2`/`bullmq`/`ioredis`/`eslint`, polluting `pnpm-lock.yaml` with cross-phase mutations.
- **Required Mitigation:** Edit ONLY `apps/backend/package.json` explicitly, run `pnpm install` (never `pnpm update --latest`), and audit every changed block in `git diff pnpm-lock.yaml`.

---

## Challenge 8 — Which Dependencies Must Strictly NOT Be Changed?

### Finding `REV-11` (`INFORMATIONAL` — `VERIFIED`): "Strict Freeze List for Phase 2A"

Do **NOT** touch any of the following during Phase 2A:

- `prisma` (`5.22.0`) & `@prisma/client` (`5.22.0`) — reserved for Phase 2B.
- `zod` (`3.25.76`) — do NOT upgrade to Zod v4 (breaking API changes).
- `pino` (`9.14.0`) — already satisfies `fastify@5.12.8`'s `^9.14.0 || ^10.1.0`.
- `awilix` (`10.0.2`), `bullmq` (`5.79.3`), `ioredis` (`5.11.1`), `argon2`, `jsonwebtoken`, `prom-client`, `uuidv7`.
- `typescript` (`5.9.3`), `vitest`, `eslint` (`8.x`), `@typescript-eslint` (`7.x`).
- ALL `apps/frontend/*` and `apps/agent-rust/*` dependencies.

---

## Challenge 9 — What Is the Smallest Safe Implementation Sequence?

If the user wants the **absolute smallest safe cut** for Phase 2A (minimizing diff surface while guaranteeing production boot and zero security regression):

1. `WP-02` (Upgrade `fastify@^5.12.8` + 8 plugins using `@fastify/cookie@11.0.2` & `@fastify/swagger-ui@^6.1.5`; remove `@fastify/jwt`).
2. `WP-03` (Fix `clean` + `tsc-alias` so `node dist/server.js` actually boots — mandatory to verify real CJS runtime!).
3. Minimal mandatory Fastify 5 source fixes ONLY: `API-01` (`/metrics` `produces`), `API-03` (`204` empty body), `API-04` (CORS `500`), `ENC-01` (`setErrorHandler` order), `API-05` (`decorateRequest` TS fixes), `LIFE-01` (`closeAllQueues()`).
4. `WP-09` + `WP-10` (Run 80 existing + 22 new tests including real compiled `node dist/server.js` + `SIGTERM`).
   _(Pure cosmetic cleanups like `OBS-01` duplicate log suppression or `ERR-01` Prisma `P2002` mapping can safely be deferred if minimizing diff size is prioritized.)_

---

## Challenge 10 — What Could Unexpectedly Break Production Despite All Current Tests Passing?

|  #  | Production Failure Scenario                                                                         |   Severity   | Why Current Tests Wouldn't Catch It                                                                                                                                                                                         | Prevention Gate                                                                                                    |
| :-: | :-------------------------------------------------------------------------------------------------- | :----------: | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :----------------------------------------------------------------------------------------------------------------- |
|  1  | **Container Crash-Loop on Boot (`MODULE_NOT_FOUND: '@config/index'` or missing `dist/server.js`)**  | **CRITICAL** | Vitest & `tsx` resolve TS `paths` dynamically and never run `node dist/server.js` (`CJS-01`, `CJS-02`).                                                                                                                     | `WP-03` + `T-22` real compiled server boot.                                                                        |
|  2  | **Unmounted `src/websocket/gateway.ts` Module Augmentation Fails `tsc` Under Fastify 5**            |   **LOW**    | `gateway.ts` uses `WebSocket` from `ws` (`VERIFIED`, no `SocketStream`), but its `declare module 'fastify'` block is compiled by `tsc` despite being unmounted.                                                             | `pnpm --filter=@veyonix/backend typecheck && build`.                                                               |
|  3  | **Container `SIGKILL` (`137`) After 10–30s on Every Deploy / Rolling Restart**                      |   **HIGH**   | `Dockerfile:72` omits `exec` (`LIFE-02`) AND 8 BullMQ queues never close in `onClose` (`LIFE-01`); `app.inject()` never tests `SIGTERM`.                                                                                    | `WP-08` + `T-22` (`SIGTERM` exit `0` < 3s).                                                                        |
|  4  | **`node:22-alpine` Image Running Older Node `22.x` Fails with `ERR_REQUIRE_ESM` on `cookie@2.0.2`** |   **HIGH**   | Host runs `v22.24.0`, hiding `<22.12` incompatibility if an older cached `node:22-alpine` base image is used in CI/prod.                                                                                                    | Pin `@fastify/cookie@11.0.2` OR pin Docker base `node:22.24-alpine` + `engines.node >= 22.12.0`.                   |
|  5  | **Multi-Hop Reverse Proxy Collapses Rate-Limit Bucket to Proxy IP**                                 |  **MEDIUM**  | `trustProxy: 1` (`src/app.ts:22`) is untested under `NODE_ENV=test` (`false`). Behind CDN + Ingress (2 hops), all tenants share one rate-limit IP and get `429` locked out!                                                 | Make `TRUST_PROXY_HOPS` configurable/documented in prod runbook.                                                   |
|  6  | **Redis `retryStrategy` Permanently Gives Up After 10 Retries (~25s)**                              |  **MEDIUM**  | `src/config/redis.ts:16-21` returns `null` after `times > 10`! If Redis restarts for 30s in production, API pods stay permanently in `503` fail-closed lockout even AFTER Redis recovers, until every API pod is restarted! | Document as known operational risk (fixable in Phase 2B/hardening by capping backoff instead of returning `null`). |
|  7  | **Production `NODE_ENV=production` + `SWAGGER_ENABLED=true` Helmet CSP Blocks Swagger UI Assets**   |   **LOW**    | `plugins.ts:20` disables Helmet CSP in non-prod; `T-03` must verify both dev and prod CSP interactions (and prod should keep `SWAGGER_ENABLED=false`).                                                                      | `T-03` + deployment checklist.                                                                                     |
|  8  | **Redis 7 vs. Redis 8 Lua Script Subtlety in `@fastify/rate-limit@10`**                             |  **MEDIUM**  | Host only has Redis 8.0.6 (`ENV-01` `BLOCKED` without Docker).                                                                                                                                                              | Run E2E suite on Docker Redis 7 + PG 17 before any production deployment.                                          |
