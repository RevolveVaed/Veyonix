# PHASE 2A — 06: CommonJS & Module System Forensics

**Constraint:** `apps/backend` MUST remain CommonJS during Phase 2A (ESM migration is deferred to Phase 2B alongside Prisma 7).

---

## 1. Current TypeScript & Node Module Configuration (`VERIFIED`)

| Setting                                   | Source File                       | Observed Value                                    | Effective Runtime Behavior                                                                              |
| :---------------------------------------- | :-------------------------------- | :------------------------------------------------ | :------------------------------------------------------------------------------------------------------ |
| Package `type`                            | `apps/backend/package.json`       | _(omitted)_                                       | Node defaults `.js` files to **CommonJS** (`require` / `module.exports`).                               |
| Root `package.json` `type`                | `/package.json`                   | _(omitted)_                                       | CommonJS default.                                                                                       |
| `tsconfig` `target` / `lib`               | `packages/tsconfig/node.json:5-6` | `ES2022`                                          | Modern Node 22 compatible JS syntax.                                                                    |
| `tsconfig` `module`                       | `packages/tsconfig/node.json:7`   | `Node16`                                          | With no `"type": "module"` in `package.json`, `tsc` emits **CommonJS** (`"use strict"; require(...)`).  |
| `tsconfig` `moduleResolution`             | `packages/tsconfig/node.json:8`   | `Node16`                                          | Respects `package.json` `"exports"` maps and `require` conditions during typechecking.                  |
| `tsconfig` `esModuleInterop`              | `packages/tsconfig/base.json:18`  | `true`                                            | Emits `__importDefault()` helpers for default imports of CJS modules (`import fastify from 'fastify'`). |
| `tsconfig` `allowSyntheticDefaultImports` | `packages/tsconfig/base.json`     | _(implicitly `true` via `esModuleInterop: true`)_ | Enabled.                                                                                                |
| `tsconfig` `composite`                    | `packages/tsconfig/node.json:11`  | `true`                                            | Generates `apps/backend/tsconfig.tsbuildinfo` (causes stale-build defect with `clean: rm -rf dist`!).   |
| `tsconfig` `paths`                        | `apps/backend/tsconfig.json:6-11` | `@/*`, `@modules/*`, `@config/*`, `@shared/*`     | **CRITICAL:** `tsc` does NOT rewrite path aliases in emitted `.js`!                                     |

---

## 2. CRITICAL Pre-Existing CommonJS Build & Runtime Defects (`VERIFIED`)

### Defect CJS-01 (`CRITICAL` — `VERIFIED`): Compiled `dist/server.js` Missing After `clean && build`

- **Evidence:**
  - `apps/backend/package.json:23` defines `"clean": "rm -rf dist"` (does NOT delete `tsconfig.tsbuildinfo`).
  - `packages/tsconfig/node.json:11` sets `"composite": true`, writing `apps/backend/tsconfig.tsbuildinfo` (148,746 bytes).
  - Direct filesystem inspection (`find apps/backend/dist -name '*.js' | wc -l`) after Phase 1 `clean && backend:build` proved only **20 `.js` files** were emitted out of **179 `.ts` source files**, and **`apps/backend/dist/server.js` DOES NOT EXIST**.
- **Impact:** `pnpm --filter=@veyonix/backend start` (`node dist/server.js`) and `apps/backend/Dockerfile:72` (`node dist/server.js`) cannot execute after a clean rebuild unless `tsconfig.tsbuildinfo` is deleted before `tsc` (or `tsc --build --force` / `"clean": "rm -rf dist tsconfig.tsbuildinfo"` is used).
- **Recommended Fix (Phase 2A Prerequisite / WP-03):** Update `apps/backend/package.json` `"clean"` to `rm -rf dist tsconfig.tsbuildinfo` (or disable `composite` in `apps/backend/tsconfig.json` if not referenced as a TS project reference).

### Defect CJS-02 (`CRITICAL` — `VERIFIED`): Unresolved TypeScript Path Aliases in Emitted CJS JS

- **Evidence:** Direct inspection of compiled `apps/backend/dist/modules/analytics/presentation/controllers/analytics.controller.js:6-8`:
  ```js
  const DeviceDomainError_1 = require('@modules/devices/domain/errors/DeviceDomainError');
  const envelope_1 = require('@shared/response/envelope');
  const DomainError_1 = require('@shared/errors/DomainError');
  ```
- **Analysis:** `tsc` emits TypeScript `paths` aliases verbatim into CJS `require()` calls. Neither `apps/backend/package.json` (`"start": "node dist/server.js"`) nor `apps/backend/Dockerfile:72` (`CMD ["sh", "-c", "node -e \"require('@prisma/client')\" && node dist/server.js"]`) registers a path-alias loader (`tsconfig-paths`) or rewrites aliases at build time (`tsc-alias`).
- **Why Phase 1 tests still passed:** Vitest (`vitest*.config.ts`) defines explicit `resolve.alias` mappings for `@`, `@config`, `@shared`, `@modules`, and `tsx` resolves `tsconfig.json` `paths` dynamically — neither executes `node dist/server.js`!
- **Impact:** Any real compiled-server smoke test (`node dist/server.js`) or Docker production container boot will **immediately crash at startup** with `Error: Cannot find module '@config/index'`.
- **Recommended Fix Options (for User Approval before Phase 2A implementation):**
  1. _(Recommended minimal, zero-runtime-overhead)_ Add `tsc-alias` as a devDependency and run `tsc && tsc-alias` in `apps/backend` `"build"` script (rewrites `@config/*`, `@modules/*`, `@shared/*`, `@/*` to exact relative CJS paths inside `dist/*.js` and `dist/*.d.ts`).
  2. _(Alternative)_ Migrate `@*` imports to Node native subpath imports (`#config/*` in `package.json` `"imports"`) or relative paths.

---

## 3. Fastify 5 & Plugin CommonJS / `ERR_REQUIRE_ESM` Matrix (`VERIFIED` from npm manifests)

| Package & Candidate Version  | Manifest `type` | Entry `main`    | `exports` Map                        | Transitive ESM-Only Packages                                                                                                                                                                                                                | `require()` Verdict on Node `v22.24.0`                                                             | `require()` Verdict on Node `20.x` / `<22.12` |
| :--------------------------- | :-------------- | :-------------- | :----------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | :------------------------------------------------------------------------------------------------- | :-------------------------------------------- |
| `fastify@5.12.8`             | `commonjs`      | `fastify.js`    | _(none)_                             | None (`pino@9.14.0`, `avvio@9`, `find-my-way@9`, `light-my-request@6`, `fast-json-stringify@7`, `@fastify/ajv-compiler@4`, `@fastify/proxy-addr@5` are all `commonjs`; `toad-cache@3.7.4` has explicit `exports.require: ./toad-cache.cjs`) | **SAFE (Native CJS)** (`VERIFIED` manifests)                                                       | **SAFE**                                      |
| `@fastify/cookie@11.0.2`     | `commonjs`      | `index.js`      | _(none)_                             | None (`cookie@1.1.1` is CJS; `fastify-plugin@5.1.0` is CJS)                                                                                                                                                                                 | **SAFE (Native CJS)** (`VERIFIED` manifests)                                                       | **SAFE**                                      |
| **`@fastify/cookie@11.1.5`** | `commonjs`      | `index.js`      | _(none)_                             | **`cookie@2.0.2` — PURE ESM (`"type": "module"`, `"exports": "./dist/index.js"`, NO `"require"` condition, `"engines": { "node": ">=22" }`)**                                                                                               | **WORKS VIA NODE 22.12+ `require(esm)` (`UNVERIFIED` at runtime — must execute live smoke test!)** | **FAILS (`ERR_REQUIRE_ESM`)**                 |
| `@fastify/cors@11.4.3`       | `commonjs`      | `index.js`      | _(none)_                             | `toad-cache@3.7.4` (has `exports.require: ./toad-cache.cjs`)                                                                                                                                                                                | **SAFE (Dual CJS)** (`VERIFIED` manifests)                                                         | **SAFE**                                      |
| `@fastify/helmet@13.2.1`     | `commonjs`      | `index.js`      | _(none)_                             | `helmet@8.3.1` (has `exports.require: ./index.cjs`, `node >=18`)                                                                                                                                                                            | **SAFE (Dual CJS)** (`VERIFIED` manifests)                                                         | **SAFE**                                      |
| `@fastify/multipart@10.1.9`  | `commonjs`      | `index.js`      | _(none)_                             | `@fastify/busboy@3`, `@fastify/error@4`, `secure-json-parse@4`, `@fastify/deepmerge@3`, `fastify-plugin@6` (all CJS)                                                                                                                        | **SAFE (Native CJS)** (`VERIFIED` manifests)                                                       | **SAFE**                                      |
| `@fastify/rate-limit@10.3.0` | `commonjs`      | `index.js`      | _(none)_                             | `@lukeed/ms@2`, `toad-cache@3.7.4` (dual CJS), `fastify-plugin@5`                                                                                                                                                                           | **SAFE (Dual CJS)** (`VERIFIED` manifests)                                                         | **SAFE**                                      |
| `@fastify/swagger@9.10.0`    | `commonjs`      | `index.js`      | _(none)_                             | `rfdc@1`, `yaml@2`, `openapi-types@12`, `json-schema-resolver@3`, `fastify-plugin@6`                                                                                                                                                        | **SAFE** (`INFERRED` — verify `yaml@2` & `json-schema-resolver@3` runtime `require()`)             | **SAFE** (`INFERRED`)                         |
| `@fastify/swagger-ui@6.1.5`  | `commonjs`      | `index.js`      | _(none)_                             | `@fastify/static@10.1.12` (CJS), `rfdc`, `yaml`, `openapi-types`, `fastify-plugin@6`                                                                                                                                                        | **SAFE** (`VERIFIED` `@fastify/static@10` CJS; verify runtime load)                                | **SAFE** (`INFERRED`)                         |
| `@fastify/websocket@11.3.8`  | `commonjs`      | `index.js`      | _(none)_                             | `ws@8`, `duplexify@4`, `fastify-plugin@6` (all CJS)                                                                                                                                                                                         | **SAFE (Native CJS)** (`VERIFIED` manifests)                                                       | **SAFE**                                      |
| Existing `zod@3.25.76`       | `module`        | `./index.cjs`   | Explicit `require: ./index.cjs`      | None                                                                                                                                                                                                                                        | **SAFE (Dual CJS)** (`VERIFIED` local manifest)                                                    | **SAFE**                                      |
| Existing `uuidv7@1.2.1`      | `module`        | `dist/index.js` | Explicit `require: ./dist/index.cjs` | None                                                                                                                                                                                                                                        | **SAFE (Dual CJS)** (`VERIFIED` local manifest)                                                    | **SAFE**                                      |

---

## 4. Inline `require()` & Default Export Interop Audit (`VERIFIED`)

1. **`src/app.ts:32`:** `const { uuidv7 } = require('uuidv7') as { uuidv7: () => string };` inside `genReqId()`.
   - Works because `uuidv7@1.2.1` provides `"exports": { "require": "./dist/index.cjs" }`.
   - Should be hoisted to top-level `import { uuidv7 } from 'uuidv7';` (matching `RegisterUser.usecase.ts:2` and `AgentApiController.ts:5`).
2. **Default Imports in `src/bootstrap/plugins.ts:3-10` and `src/app.ts:7`:**
   - All 8 plugin imports (`import fastifyCors from '@fastify/cors'`, etc.) rely on `esModuleInterop: true`, emitting `__importDefault(require("@fastify/..."))`.
   - With `moduleResolution: "Node16"` and `type: "commonjs"` on all `@fastify/*` packages, default exports resolve cleanly. Verify under `tsc --noEmit` AND live compiled CJS `node -e "require('./dist/app.js')"` once CJS-01/CJS-02 are resolved.
3. **Decision Required for `@fastify/cookie`:**
   - **Option A (`@fastify/cookie@11.0.2`):** Zero ESM-in-CJS risk anywhere (`cookie@1.1.1` is pure CJS); works on any Node `>=20`. Downside: stays on `cookie@1` instead of `cookie@2`.
   - **Option B (`@fastify/cookie@^11.1.5`):** Latest Fastify 5 release using `cookie@2.0.2`, relying on Node `>=22.12.0` unflagged `require(esm)`. Requires updating `engines.node` from `>=22.0.0` to `>=22.12.0` and proving `node -e "require('@fastify/cookie')"` succeeds on Node `v22.24.0` and Docker `node:22-alpine`.
