# PHASE 2A — 04: Official Fastify Plugin Compatibility Investigation

**Evidence Basis:** Direct inspection of `apps/backend/node_modules/*/package.json`, `pnpm-lock.yaml`, `src/bootstrap/plugins.ts`, `pnpm audit --prod --json`, and live read-only npm registry manifest queries (`npm view <pkg>@<ver> --json`) executed on 2026-12-11.

---

## 1. Master Plugin Compatibility Matrix (`VERIFIED` from npm registry)

| Plugin                        | Installed (`pnpm-lock`) | Current Range | Recommended Phase 2A Target                                        | `type` / `main`           | `fastify-plugin` Dep                      | Key Transitive Deps                                                                                                                                                       | CJS on Node 22.24.0                                                | Security / Risk Notes                                                                                                                                                                                                                    |
| :---------------------------- | :---------------------- | :------------ | :----------------------------------------------------------------- | :------------------------ | :---------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | :----------------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **`fastify`**                 | `4.29.1`                | `^4.28.0`     | **`^5.12.8`** (`5.x`)                                              | `commonjs` / `fastify.js` | N/A                                       | `pino@^9.14.0 \|\| ^10.1.0`, `@fastify/ajv-compiler@^4.0.5`, `fast-json-stringify@^7.0.0`, `find-my-way@^9.10.0`, `light-my-request@^6.0.0`, `@fastify/proxy-addr@^5.0.0` | **YES** (`VERIFIED` manifest)                                      | Patches 1 HIGH (`1112877`), 1 MOD (`1115367`), 1 LOW (`1112876`) in `fastify@4.29.1` + HIGH `find-my-way@8.2.2` HTTP/2 DDoS (`1124273`).                                                                                                 |
| **`@fastify/cookie`**         | `9.4.0`                 | `^9.0.0`      | **`11.0.2`** _(safe CJS)_ OR **`^11.1.5`** _(Node `>=22.12` only)_ | `commonjs` / `index.js`   | `^5.0.0` (`11.0.2`) / `^6.0.0` (`11.1.5`) | `cookie@^1.0.0` (`11.0.2`, CJS) vs `cookie@^2.0.0` (`11.1.5`, **PURE ESM**, Node `>=22`)                                                                                  | **CONDITIONAL** (`11.1.5` relies on Node `>=22.12` `require(esm)`) | **HIGH DECISION POINT:** Pin `11.0.2` for universal CJS, OR adopt `^11.1.5` with explicit `node >=22.12.0` engine floor and runtime verification.                                                                                        |
| **`@fastify/cors`**           | `9.0.1`                 | `^9.0.0`      | **`^11.4.3`** (alt: `^10.1.0`)                                     | `commonjs` / `index.js`   | `^6.0.0` (`11.4.3`)                       | `toad-cache@^3.7.0` (dual CJS/ESM `exports.require`)                                                                                                                      | **YES** (`VERIFIED` manifest)                                      | Replaces `mnemonist@0.40.0` with `toad-cache@^3.7.0` (shared with `fastify@5` & `@fastify/rate-limit@10`). Fix `plugins.ts:46` `callback(new Error(...), false)` 500 bug!                                                                |
| **`@fastify/helmet`**         | `11.1.1`                | `^11.0.0`     | **`^13.2.1`**                                                      | `commonjs` / `index.js`   | `^6.0.0`                                  | `helmet@^8.0.0` (`8.3.1`, dual CJS/ESM `exports.require: ./index.cjs`, Node `>=18`)                                                                                       | **YES** (`VERIFIED` manifest)                                      | Verify Helmet v8 default headers + CSP with `@fastify/swagger-ui@6` `staticCSP: true`.                                                                                                                                                   |
| **`@fastify/multipart`**      | `8.3.1`                 | `^8.0.0`      | **`^10.1.9`** (alt: `^9.4.0`)                                      | `commonjs` / `index.js`   | `^6.0.0` (`10.1.9`)                       | `@fastify/busboy@^3.0.0`, `@fastify/error@^4.0.0`, `secure-json-parse@^4.0.0`, `@fastify/deepmerge@^3.0.0`                                                                | **YES** (`VERIFIED` manifest)                                      | Both `9.4.0` and `10.1.9` are CJS; `10.1.9` aligns with `fastify-plugin@^6.0.0` used by the other plugins.                                                                                                                               |
| **`@fastify/rate-limit`**     | `9.1.0`                 | `^9.0.0`      | **`^10.3.0`**                                                      | `commonjs` / `index.js`   | `^5.0.0`                                  | `@lukeed/ms@^2.0.2`, `toad-cache@^3.7.0`                                                                                                                                  | **YES** (`VERIFIED` manifest)                                      | Must verify at runtime: Redis backing (`ioredis`), `nameSpace: 'veyonix:rl:'`, `skipOnError: false` (`503`), `errorResponseBuilder` returning `AppError(429)`, per-route `config.rateLimit`.                                             |
| **`@fastify/swagger`**        | `8.15.0`                | `^8.14.0`     | **`^9.10.0`**                                                      | `commonjs` / `index.js`   | `^6.0.0`                                  | `rfdc@^1.3.1`, `yaml@^2.4.2`, `openapi-types@^12.1.3`, `json-schema-resolver@^3.0.0`                                                                                      | **YES** (`VERIFIED` manifest)                                      | Stricter OpenAPI 3.1.0 schema handling — requires fixing `produces: ['text/plain']` in `metrics/presentation/routes/index.ts:31`.                                                                                                        |
| **`@fastify/swagger-ui`**     | `4.2.0`                 | `^4.0.0`      | **`^6.1.5`** (**DO NOT use `^5.x`!**)                              | `commonjs` / `index.js`   | `^6.0.0`                                  | `@fastify/static@^10.1.0` (`10.1.12`, CJS), `rfdc`, `yaml`, `openapi-types`                                                                                               | **YES** (`VERIFIED` manifest)                                      | **CRITICAL VERSION TRAP:** `5.2.6` pulls `@fastify/static@^9.1.2`, which remains vulnerable to advisories `1124285` (patched `>=10.1.2`) and `1124286` (patched `>=10.1.1`). **`6.1.5`** pulls `@fastify/static@10.1.12`, patching BOTH! |
| **`@fastify/websocket`**      | `10.0.1`                | `^10.0.0`     | **`^11.3.8`**                                                      | `commonjs` / `index.js`   | `^6.0.0`                                  | `ws@^8.16.0` (resolves `>=8.23.0`), `duplexify@^4.1.3`                                                                                                                    | **YES** (`VERIFIED` manifest)                                      | Resolves `ws@8.21.0` HIGH DoS (`1251030`, patched `>=8.23.0`). Note v11 handler signature `(socket, req)` for future Phase 3 WS routes.                                                                                                  |
| **`@fastify/jwt`** _(UNUSED)_ | `8.0.1`                 | `^8.0.0`      | **REMOVE**                                                         | N/A                       | N/A                                       | Currently pulls `fast-jwt@4.0.5`                                                                                                                                          | N/A                                                                | **0 imports in repo** (`VERIFIED`). Removing eliminates **3 CRITICAL + 1 HIGH + 2 MODERATE** CVEs (`1116194`, `1116255`, `1118995`, `1116107`, `1103362`, `1116367`) and avoids a Fastify 5 peer mismatch.                               |

---

## 2. Per-Plugin Deep Investigation

### 2.1 `@fastify/cookie` (`9.4.0` → `11.0.2` or `11.1.5`)

- **Project Usage:** `src/bootstrap/plugins.ts:79-81` (`secret: env.JWT_ACCESS_SECRET`); `AuthController.ts` (`request.cookies['veyonix_refresh']`, `reply.setCookie`, `reply.clearCookie`).
- **Breaking / Subtle Changes:**
  - `11.1.5` upgraded `cookie` from `^1.0.0` to `^2.0.0` (`cookie@2.0.2` is pure ESM `"type": "module"` requiring Node `>=22`).
  - `cookie@2` tightened validation on cookie names/values/options (invalid `maxAge` / `path` types throw). In `AuthController.ts:27-33`, `COOKIE_OPTIONS` uses `{ httpOnly: true, secure: ..., sameSite: 'strict', path: '/api/v1/auth', maxAge: env.JWT_REFRESH_TTL }` (all valid integers/strings/booleans).
- **Security Implication:** `onRequest` hook parses `Cookie` header before route handlers; must remain registered before routes.
- **Regression Requirements:** Verify login sets `Set-Cookie: veyonix_refresh=...; Max-Age=...; Path=/api/v1/auth; HttpOnly; SameSite=Strict`, `/refresh` reads it, `/logout` clears it, and malformed `Cookie` headers do not crash the server (`500`).

### 2.2 `@fastify/cors` (`9.0.1` → `11.4.3`)

- **Project Usage:** `src/bootstrap/plugins.ts:34-52`.
- **Existing Defect Discovered (`HIGH`):** Line 46 calls `callback(new Error('CORS policy: origin not allowed'), false)`. Because this `Error` has no `statusCode`, `error-handler.ts` returns **HTTP 500** instead of refusing CORS cleanly!
- **Recommended Phase 2A Fix:** Return `callback(null, false)` (omits `Access-Control-Allow-Origin` per standard browser CORS semantics without generating false-positive 500 alerts) or pass a `403` `AppError` if explicit non-browser rejection is desired.
- **Regression Requirements:** Test `OPTIONS` preflight (allowed origin → `204` + `Access-Control-Allow-Origin` + `Access-Control-Allow-Credentials: true`), disallowed origin (no `Access-Control-Allow-Origin`, never `500`), missing `Origin` (server-to-server allowed).

### 2.3 `@fastify/helmet` (`11.1.1` → `13.2.1`)

- **Project Usage:** `src/bootstrap/plugins.ts:19-31` (`contentSecurityPolicy` enabled only in `production`; `crossOriginEmbedderPolicy: false`).
- **Runtime API Changes:** Wraps `helmet@8.3.1` (dual CJS/ESM). Default headers include `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Strict-Transport-Security`, `Referrer-Policy`, `Cross-Origin-Opener-Policy`.
- **Interaction Risk:** In production (`NODE_ENV=production`), `Helmet` CSP `scriptSrc: ["'self'"]` + `@fastify/swagger-ui@6` `staticCSP: true` must be verified together (and Swagger should normally have `SWAGGER_ENABLED=false` in production).
- **Regression Requirements:** Assert Helmet headers exist on `/health/live` and `/api/v1/*`, and `/docs` loads cleanly when `SWAGGER_ENABLED=true`.

### 2.4 `@fastify/rate-limit` (`9.1.0` → `10.3.0`)

- **Project Usage:** `src/bootstrap/plugins.ts:56-69`; per-route overrides in `identity/presentation/routes.ts:18` and `devices/presentation/routes.ts:34`.
- **Configuration Checks:**
  - `redis` (`ioredis` instance resolved from Awilix container)
  - `nameSpace: 'veyonix:rl:'`
  - `skipOnError: false` (critical fail-closed guarantee!)
  - `keyGenerator: (request) => request.ip || 'unknown'`
  - `errorResponseBuilder: (_request, context) => new AppError({ code: 'AUTH_RATE_LIMIT_EXCEEDED', message: ..., statusCode: 429 })`
- **Risk (`UNVERIFIED` until Fastify 5 runtime test):** Verify `@fastify/rate-limit@10` invokes `errorHandler` for `AppError` instances returned from `errorResponseBuilder` and emits HTTP `429` + `x-ratelimit-*` / `retry-after` headers, and verify Redis connection loss still produces HTTP `503` (never silently disabling rate limiting).

### 2.5 `@fastify/multipart` (`8.3.1` → `10.1.9`)

- **Project Usage:** `src/bootstrap/plugins.ts:84-89` (`limits: { fileSize: 50MB, files: 10 }`). No upload endpoints mounted yet.
- **Compatibility:** CJS (`type: commonjs`), `@fastify/busboy@^3.0.0`, `fastify-plugin@^6.0.0`.
- **Regression Requirements:** Verify plugin registers cleanly, `multipart/form-data` content-type parser does not break `application/json`, and oversized multipart bodies are bounded.

### 2.6 `@fastify/swagger` (`8.15.0` → `9.10.0`) & `@fastify/swagger-ui` (`4.2.0` → `6.1.5`)

- **Project Usage:** `src/bootstrap/plugins.ts:92-104`, `src/config/swagger.ts`.
- **Critical Compatibility Findings:**
  1. Must fix `produces: ['text/plain']` in `metrics/presentation/routes/index.ts:31` before `@fastify/swagger@9`.
  2. Must target `@fastify/swagger-ui@^6.1.5` (NOT `^5.2.6`) to pull `@fastify/static@10.1.12` and eliminate HIGH/MOD path traversal & auth-bypass CVEs (`1124285`, `1124286`).
  3. Registration order is already correct: `registerPlugins` registers `fastifySwagger` + `fastifySwaggerUi` BEFORE `registerRoutes(app)` (`src/app.ts:49-52`), which is mandatory so `@fastify/swagger` captures all mounted routes via `onRoute`.

### 2.7 `@fastify/websocket` (`10.0.1` → `11.3.8`)

- **Project Usage:** `src/bootstrap/plugins.ts:72-76`. No WS routes mounted in Phase 1/2A (`src/websocket/gateway.ts` is unmounted).
- **Compatibility Note for Phase 3:** `@fastify/websocket@11` passes `(socket: WebSocket, req: FastifyRequest)` directly to WS route handlers (the old `SocketStream` wrapper `{ socket }` from v8/v9 was already removed in v10).
- **Security Gain:** Upgrades `ws@8.21.0` → `>=8.23.0` patching HIGH automatic-pong memory exhaustion DoS (`1251030`).
