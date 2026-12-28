# PHASE 2A — 29: Final Dependency & Supply-Chain Verification Report

**Audit Date:** 2026-12-11
**Lockfile:** `pnpm-lock.yaml` (audited against Phase 1 backup from `43d011b`)

---

## 1. Exact Resolved Versions (`VERIFIED`)

| Package                                                     |                       Phase 1 (`43d011b`)                        |    Phase 2A Resolved    | Manifest Specifier | Notes                                                                 |
| :---------------------------------------------------------- | :--------------------------------------------------------------: | :---------------------: | :----------------- | :-------------------------------------------------------------------- |
| `fastify`                                                   |                             `4.29.1`                             |      **`5.12.8`**       | `5.12.8`           | Core HTTP framework upgraded                                          |
| `@fastify/cookie`                                           |                             `9.4.0`                              |      **`11.0.2`**       | `11.0.2`           | Pinned per Decision 3.3 → resolves pure-CJS `cookie@1.1.1`            |
| `@fastify/cors`                                             |                             `9.0.1`                              |      **`11.4.3`**       | `^11.1.0`          | Dual CJS (`toad-cache@3.7.4`)                                         |
| `@fastify/helmet`                                           |                             `11.1.1`                             |      **`13.2.1`**       | `^13.0.2`          | Dual CJS (`helmet@8.3.1`)                                             |
| `@fastify/multipart`                                        |                             `8.3.1`                              |      **`10.1.9`**       | `^10.0.0`          | Native CJS (`@fastify/busboy@3.2.7` via override)                     |
| `@fastify/rate-limit`                                       |                             `9.1.0`                              |      **`10.3.0`**       | `^10.3.0`          | Dual CJS (`toad-cache@3.7.4`), Redis fail-closed verified             |
| `@fastify/swagger`                                          |                             `8.15.0`                             |      **`9.10.0`**       | `^9.5.0`           | OpenAPI 3.1.0 (`fast-uri@3.1.9` via override)                         |
| `@fastify/swagger-ui`                                       |                             `4.2.0`                              |       **`6.1.5`**       | `6.1.5`            | Pinned per Decision 3.4 → resolves `@fastify/static@10.1.12`          |
| `@fastify/websocket`                                        |                             `10.0.1`                             |      **`11.3.8`**       | `^11.2.0`          | Native CJS (`ws@8.23.2` via override)                                 |
| `@fastify/jwt`                                              |                             `8.0.1`                              |       **REMOVED**       | _(removed)_        | Confirmed `0` imports repo-wide; removes `fast-jwt@4.0.5`             |
| `tsc-alias` _(devDep)_                                      |                             _(none)_                             |      **`1.8.17`**       | `1.8.17`           | Rewrites `@config/*`, `@modules/*`, `@shared/*`, `@/*` in `dist/*.js` |
| `prisma` / `@prisma/client`                                 |                       `5.22.0` / `5.22.0`                        | **`5.22.0` / `5.22.0`** | `^5.14.0`          | **FROZEN (zero change)**                                              |
| `pino` / `awilix` / `bullmq` / `ioredis` / `zod` / `argon2` | `9.14.0` / `10.0.2` / `5.79.3` / `5.11.1` / `3.25.76` / `0.41.x` |      **UNCHANGED**      | Unchanged          | **FROZEN (zero change)**                                              |

### Key Transitive Packages (`VERIFIED` in `pnpm-lock.yaml`)

- `@fastify/error`: unified to **`4.2.0`** (duplicate `3.4.1` eliminated)
- `@fastify/static`: `7.0.4` → **`10.1.12`**
- `find-my-way`: `8.2.2` → **`9.10.2`**
- `light-my-request`: `5.14.0` → **`6.8.3`** _(lazy-loaded ONLY by `app.inject()` in tests; depends on `cookie@2.0.2`, verified working on Node `v22.24.0` while production `server.ts` loads only `@fastify/cookie@11.0.2` → pure-CJS `cookie@1.1.1`!)_
- `helmet`: `7.2.0` → **`8.3.1`**
- `ws`: `8.21.0` → **`8.23.2`** _(via root `pnpm.overrides`)_
- `@fastify/busboy`: `3.2.0` → **`3.2.7`** _(via root `pnpm.overrides`)_
- `fast-uri`: `3.1.3` → **`3.1.9`** _(via root `pnpm.overrides`)_
- `fast-jwt`: **REMOVED (`0` occurrences in `pnpm-lock.yaml`)**

---

## 2. Production Security Audit Delta (`VERIFIED` via `pnpm audit --prod --json`)

| Metric                                              | Phase 1 Baseline (`43d011b`) |                                           Phase 2A Final                                           |        Delta        |
| :-------------------------------------------------- | :--------------------------: | :------------------------------------------------------------------------------------------------: | :-----------------: |
| **Critical**                                        |              5               |                **1** _(in `packages/eslint-config > eslint@8 > cross-spawn@7.0.6`)_                |    **-4 (-80%)**    |
| **High**                                            |              57              | **19** _(14 in `packages/eslint-config`, 4 in `apps/frontend > react-router`, 1 in `zod@3.25.76`)_ |   **-38 (-67%)**    |
| **Moderate**                                        |              30              |        **9** _(1 in `apps/backend > pino-pretty > fast-copy@3.0.2`; rest eslint/frontend)_         |   **-21 (-70%)**    |
| **Low**                                             |              5               |                                               **0**                                                |   **-5 (-100%)**    |
| **Total Workspace Prod Advisories**                 |            **97**            |                                               **29**                                               |   **-68 (-70%)**    |
| **Fastify 5 + All 8 Plugins + Fastify Transitives** |           **14+**            |                                               **0**                                                | **100% Remediated** |

### Remaining Non-Fastify Backend Advisories (Intentionally Deferred Outside Phase 2A)

1. **HIGH `1243066` — `zod@3.25.76`** (`apps/backend > @veyonix/shared-config > zod@3.25.76`): Frozen in Phase 2A to avoid Zod v4 breaking changes; schedule in Phase 2B/hardening.
2. **MODERATE `1241256` — `fast-copy@3.0.2`** (`apps/backend > pino-pretty@11.3.0 > fast-copy@3.0.2`): Dev-only transport (`NODE_ENV === 'development'`); schedule `pino-pretty` move to `devDependencies` or upgrade in Phase 2B.
3. **Out-of-Scope Workspace Packages:** `packages/eslint-config` (`eslint@8.57.1` → `cross-spawn`, `brace-expansion`, `js-yaml`) and `apps/frontend` (`react-router@7.18.1`) are intentionally untouched in Phase 2A.

---

## 3. Lifecycle Script & Engine Check (`VERIFIED`)

- Only root `"prepare": "husky"` executed on `pnpm install`; zero native `postinstall` build scripts were added by Fastify 5 or its plugins.
- Node engine requirement remains `>=22.0.0` (verified on `v22.24.0`). Note: `light-my-request@6.8.3` (used only in tests via `app.inject()`) pulls `cookie@2.0.2`, which requires Node `>=22.12.0` for CJS `require(esm)` — satisfied by Node `22.24.0` and CI `node:22`.
