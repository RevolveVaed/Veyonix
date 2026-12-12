# PHASE 2A — 13: Dependency & Supply-Chain Risk Report

**Evidence Sources:** Direct inspection of `apps/backend/package.json`, root `package.json`, `pnpm-lock.yaml`, `pnpm audit --prod --json`, and live npm registry manifests (`npm view`).

---

## 1. Complete Fastify Upgrade Dependency Graph & Expected Lockfile Diff

### 1.1 Direct Dependencies Affected (`apps/backend/package.json` ONLY)

- **Upgraded (9 packages):** `fastify`, `@fastify/cookie`, `@fastify/cors`, `@fastify/helmet`, `@fastify/multipart`, `@fastify/rate-limit`, `@fastify/swagger`, `@fastify/swagger-ui`, `@fastify/websocket`.
- **Removed (1 unused package):** `@fastify/jwt` (`^8.0.0`, locked `8.0.1`).
- **Strictly Untouched (Frozen in Phase 2A):**
  - `prisma` (`^5.14.0` → locked `5.22.0`)
  - `@prisma/client` (`^5.14.0` → locked `5.22.0`)
  - `argon2`, `awilix`, `bullmq`, `dotenv`, `ioredis`, `jsonwebtoken`, `pino`, `pino-pretty`, `prom-client`, `uuidv7`, `zod`, `@veyonix/shared-config`, `@veyonix/shared-types`, and ALL `devDependencies` (except optional `tsc-alias` if approved to resolve CJS-02).

### 1.2 Expected Transitive Package Transitions (`VERIFIED` from npm manifests)

| Transitive Package                      | Current (`pnpm-lock.yaml`)                  | After Phase 2A                                                                                   | Impact / Risk                                                                                                                                                                                      |
| :-------------------------------------- | :------------------------------------------ | :----------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `fastify-plugin`                        | `4.5.1`                                     | `5.1.0` + `6.0.1` _(duplicate: `@fastify/rate-limit@10.3.0` uses `^5.0.0`, others use `^6.0.0`)_ | **LOW:** Both `5.1.0` and `6.0.1` are tiny metadata-tagging CJS helpers (`Symbol.for('skip-override')`); harmless coexistence in pnpm.                                                             |
| `@fastify/error`                        | `3.4.1` **AND** `4.2.0` _(duplicate)_       | Unified to **`4.x`**                                                                             | **POSITIVE:** Eliminates duplicate `3.4.1`.                                                                                                                                                        |
| `@fastify/ajv-compiler`                 | `3.6.0`                                     | `4.0.9`                                                                                          | Upgrades `fast-uri` chain; verify custom AJV options.                                                                                                                                              |
| `@fastify/fast-json-stringify-compiler` | `4.3.0`                                     | `5.x` (`fast-json-stringify@7.4.1`)                                                              | Upgrades `fast-json-stringify` from `5.16.1` → `7.4.1`.                                                                                                                                            |
| `find-my-way`                           | `8.2.2`                                     | `9.10.2`                                                                                         | Patches **HIGH** HTTP/2 DDoS (`1124273`), requires Node `>=20`.                                                                                                                                    |
| `light-my-request`                      | `5.14.0`                                    | `6.8.3`                                                                                          | Used by `app.inject()` in all 29+ E2E tests.                                                                                                                                                       |
| `@fastify/proxy-addr`                   | _(v4 used `proxy-addr`)_                    | `5.1.3`                                                                                          | Replaces legacy `proxy-addr`; fixes `X-Forwarded-*` handling.                                                                                                                                      |
| `@fastify/static`                       | `7.0.4` _(via `@fastify/swagger-ui@4.2.0`)_ | **`10.1.12`** _(via `@fastify/swagger-ui@6.1.5`)_                                                | Patches **HIGH** path-traversal route-guard bypass (`1124286`) & **MODERATE** non-canonical auth bypass (`1124285`)! _(Warning: `@fastify/swagger-ui@5` stays on vulnerable `@fastify/static@9`!)_ |
| `helmet`                                | `7.2.0`                                     | `8.3.1`                                                                                          | Dual CJS/ESM, Node `>=18`.                                                                                                                                                                         |
| `cookie`                                | `0.7.2` + `1.1.1` _(duplicate)_             | `1.1.1` _(if `@fastify/cookie@11.0.2`)_ OR `2.0.2` _(if `@fastify/cookie@11.1.5`)_               | **HIGH CJS/ENGINE NOTE:** `cookie@2.0.2` is **pure ESM** requiring Node `>=22` (and `>=22.12` for CJS `require(esm)`).                                                                             |
| `toad-cache`                            | _(new)_                                     | `3.7.4`                                                                                          | Dual CJS/ESM (`exports.require`), Node `>=20`. Shared by `fastify@5`, `@fastify/cors@11`, `@fastify/rate-limit@10`.                                                                                |
| `ws`                                    | `8.21.0`                                    | `>=8.23.0`                                                                                       | Patches **HIGH** unbounded automatic pong memory exhaustion DoS (`1251030`).                                                                                                                       |
| `fast-jwt`                              | `4.0.5` _(via unused `@fastify/jwt@8.0.1`)_ | **REMOVED**                                                                                      | Eliminates **3 CRITICAL + 1 HIGH + 2 MODERATE** advisories!                                                                                                                                        |
| `pino`                                  | `9.14.0`                                    | `9.14.0` (satisfies `fastify@5.12.8`'s `^9.14.0 \|\| ^10.1.0`)                                   | Zero change needed!                                                                                                                                                                                |

---

## 2. Production Security Audit Summary (`VERIFIED` via `pnpm audit --prod --json`)

Current baseline across 587 production dependencies: **5 Critical, 57 High, 30 Moderate, 5 Low**.

### Advisories Directly Eliminated by Phase 2A:

1. **`fast-jwt@4.0.5` (via removing unused `@fastify/jwt@8.0.1`):**
   - `1116194` (**CRITICAL**): JWT Algorithm Confusion via Whitespace-Prefixed RSA Public Key
   - `1116255` (**CRITICAL**): Cache Confusion via `cacheKeyBuilder` Collisions (Identity/Auth Mixup)
   - `1118995` (**CRITICAL**): JWT auth bypass via empty HMAC secret accepted by async key resolver
   - `1116107` (**HIGH**): Accepts unknown `crit` header extensions (RFC 7515 violation)
   - `1103362` (**MODERATE**) & `1116367` (**MODERATE**): `iss` validation & stateful RegExp DoS
2. **`fastify@4.29.1` (fixed in `fastify@5.12.8`):**
   - `1112877` (**HIGH**): Content-Type header tab character allows body validation bypass (patched `>=5.7.2`)
   - `1115367` (**MODERATE**): `request.protocol` and `request.host` spoofable via `X-Forwarded-Proto`/`Host` (patched `>=5.8.3`)
   - `1112876` (**LOW**): DoS via unbounded memory allocation in `sendWebStream` (patched `>=5.7.3`)
3. **`find-my-way@8.2.2` (fixed in `fastify@5.12.8` → `find-my-way@9.10.2`):**
   - `1124273` (**HIGH**): HTTP/2 DDoS (patched `>=9.7.0`)
4. **`@fastify/static@7.0.4` (fixed by `@fastify/swagger-ui@6.1.5` → `@fastify/static@10.1.12`):**
   - `1124286` (**HIGH**): Route guard bypass via path traversal (patched `>=10.1.1`)
   - `1124285` (**MODERATE**): Authorization bypass via non-canonical URL paths (patched `>=10.1.2`)
   - Also upgrades `glob`/`minimatch`/`brace-expansion`/`cross-spawn` chain beneath `@fastify/static@7` (`1250823` CRITICAL Windows command injection, `1123896`/`1130589` HIGH `brace-expansion` DoS).
5. **`ws@8.21.0` (fixed by `@fastify/websocket@11.3.8` resolving `ws >= 8.23.0`):**
   - `1251030` (**HIGH**): Memory exhaustion DoS via unbounded automatic pong responses.
6. **`fast-uri@2.4.0 / 3.1.3` (fixed via `@fastify/ajv-compiler@4.0.9` & `fast-json-stringify@7.4.1`):**
   - `1124064` & `1124065` (**HIGH**): Host confusion via literal backslash authority delimiter.

_(Note: Advisories in dev/lint tooling such as `packages/eslint-config > @typescript-eslint@7 > eslint@8 > glob@7` are outside Phase 2A scope and intentionally untouched.)_

---

## 3. Repository-Wide Audit of Unused `@fastify/jwt` (`VERIFIED`)

- Executed `grep -rn "@fastify/jwt" apps/backend/src apps/backend/tests apps/backend/package.json` AND workspace-wide search across `apps/` and `packages/`.
- **Result:** Single occurrence in the entire repository: `apps/backend/package.json:35` (`"@fastify/jwt": "^8.0.0"`). Zero imports, zero registrations, zero references in any source or test file.
- **Justification:** Removing `@fastify/jwt` is 100% justified — it is dead code that conflicts with Fastify 5 and injects 3 CRITICAL `fast-jwt` CVEs into the production dependency tree.

---

## 4. Duplicate Versions & Lifecycle Script Safety (`VERIFIED`)

- **Duplicate Versions in Current `pnpm-lock.yaml`:**
  - `ioredis`: `5.10.1` (via `bullmq`) & `5.11.1` (direct) — unchanged in Phase 2A; harmless.
  - `@fastify/error`: `3.4.1` & `4.2.0` — deduplicated to `4.x` by Phase 2A.
  - `ajv`: `6.15.0` (ESLint) & `8.20.0` (Fastify) — separate scopes; harmless.
- **Package Scripts & Lifecycle Hooks Audit (`package.json`):**
  - Root `"prepare": "husky"` runs on `pnpm install` (safe, idempotent; configures `.husky` git hooks without altering tracked files).
  - None of `fastify@5` or the 8 target `@fastify/*` packages ship native `postinstall` build scripts (unlike `argon2` or `prisma` which are NOT being upgraded).
  - Always run `pnpm install` with `--filter=@veyonix/backend` or inspect `git diff pnpm-lock.yaml` to ensure **zero unintended upgrades to `prisma`, `@prisma/client`, `argon2`, `bullmq`, `ioredis`, frontend, or eslint packages**.
