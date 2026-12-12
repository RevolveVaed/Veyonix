# PHASE 2A — 54: Final Dependency & Lockfile Release Check

**Verification Timestamp:** `2026-12-12T01:23:35+05:30`
**Package Manager:** `pnpm@9.15.9` | **Node.js:** `v22.24.0`

---

## 1. Approved Phase 2A Dependency & Override Matrix (`VERIFIED`)

| Package                            | Manifest Specifier    | Exact Installed (`pnpm ls` / `pnpm why`)                                                               | Verification Status |
| :--------------------------------- | :-------------------- | :----------------------------------------------------------------------------------------------------- | :-----------------: |
| `fastify`                          | `5.12.8`              | **`5.12.8`**                                                                                           |    **VERIFIED**     |
| `@fastify/cookie`                  | `11.0.2`              | **`11.0.2`** (`cookie@1.1.1` pure CJS)                                                                 |    **VERIFIED**     |
| `@fastify/cors`                    | `^11.1.0`             | **`11.4.3`**                                                                                           |    **VERIFIED**     |
| `@fastify/helmet`                  | `^13.0.2`             | **`13.2.1`**                                                                                           |    **VERIFIED**     |
| `@fastify/multipart`               | `^10.0.0`             | **`10.1.9`**                                                                                           |    **VERIFIED**     |
| `@fastify/rate-limit`              | `^10.3.0`             | **`10.3.0`**                                                                                           |    **VERIFIED**     |
| `@fastify/swagger`                 | `^9.5.0`              | **`9.10.0`**                                                                                           |    **VERIFIED**     |
| `@fastify/swagger-ui`              | `6.1.5`               | **`6.1.5`** (`@fastify/static@10.1.12`)                                                                |    **VERIFIED**     |
| `@fastify/websocket`               | `^11.2.0`             | **`11.3.8`**                                                                                           |    **VERIFIED**     |
| `@fastify/jwt`                     | _(removed)_           | **ABSENT** (`0` refs in repo & lockfile)                                                               |    **VERIFIED**     |
| `tsc-alias` _(devDep)_             | `1.8.17`              | **`1.8.17`**                                                                                           |    **VERIFIED**     |
| `prisma` / `@prisma/client`        | `^5.14.0` / `^5.14.0` | **`5.22.0` / `5.22.0`** (**FROZEN**)                                                                   |    **VERIFIED**     |
| Override: `ws@^8.0.0`              | `^8.23.2`             | **`ws@8.23.2`** (no major jump)                                                                        |    **VERIFIED**     |
| Override: `@fastify/busboy@^3.0.0` | `^3.2.7`              | **`@fastify/busboy@3.2.7`** (no major jump)                                                            |    **VERIFIED**     |
| Override: `fast-uri@^3.0.0`        | `^3.1.9`              | **`fast-uri@3.1.9`** (strictly `3.x` for `3.x` consumers; `4.2.4` only where native `^4` requested)    |    **VERIFIED**     |
| Override: `fast-copy@^3.0.0`       | `^3.1.0`              | **`fast-copy@3.1.0`** (sole instance workspace-wide; zero vulnerable `3.0.2` remaining; no major jump) |    **VERIFIED**     |

---

## 2. Lockfile, Module System & Fresh Audit Checks (`VERIFIED`)

1. **Frozen-Lockfile Consistency:** `pnpm install --frozen-lockfile` succeeded in `965ms` with `"Lockfile is up to date, resolution step is skipped / Already up to date"` — zero manifest/lockfile mismatch and zero bytes changed in `pnpm-lock.yaml`.
2. **Workspace Package Exports (`CJS-04`):** Both `packages/shared-config/package.json` and `packages/shared-types/package.json` declare `"types"`, `"require"`, `"import"`, `"default"` pointing to `./dist/index.js` (`CommonJS`).
3. **Module System:** CommonJS preserved (`"type"` omitted in root and `apps/backend/package.json`; zero ESM migration introduced).
4. **Fresh Production Dependency Audit (`2026-12-12T01:23:35+05:30`, `554` prod deps, exit code `1`, `scratch/release_freeze_audit.json`):**
   - Counts: **1 Critical, 19 High, 8 Moderate, 0 Low (28 total)**.
   - **Fastify 5 + all 8 plugins + Fastify transitives:** **`0` vulnerabilities**.
   - **Backend (`apps/backend`):** **1** advisory — `1243066` (`zod@3.25.76` HIGH, `CVE-2023-54404`), status preserved strictly as **`ACCEPTED WITH MITIGATION`** (NOT claimed fixed; mitigated by `.max(500)` + pre-Zod array-length guard + `1 MiB` bodyLimit + `T-25`).
   - **`fast-copy` (`1241256`):** **`FIXED`** (`fast-copy@3.1.0`, absent from fresh audit).
   - **27 `OUT OF SCOPE` advisories:** `20` in `packages/eslint-config` + `7` in `apps/frontend` (`react-router@7.18.1`), all visible and accounted for.
