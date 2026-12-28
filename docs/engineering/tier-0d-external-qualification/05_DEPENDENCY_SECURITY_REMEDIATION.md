# 05 — Dependency Security Remediation (Workstream C)

**Status:** **`PASS` on High/Critical Production Gate** (`pnpm audit --prod --audit-level=high` exits **`0`** — **0 critical, 0 high**; **`3` moderate** remaining, down from `32` pre-Tier 0C and `6` post-Tier 0C).

---

## 1. Before / After Production Audit Summary

| Severity                               | Pre-Tier 0C | Post-Tier 0C | Post-Tier 0D |    Total Reduction |
| -------------------------------------- | ----------: | -----------: | -----------: | -----------------: |
| **Critical**                           |         `1` |          `0` |      **`0`** |       `-1 (-100%)` |
| **High**                               |        `21` |          `3` |      **`0`** |      `-21 (-100%)` |
| **Moderate**                           |        `10` |          `3` |      **`3`** |        `-7 (-70%)` |
| **Low / Info**                         |         `0` |          `0` |      **`0`** |                `0` |
| **Total (`--prod --audit-level=low`)** |    **`32`** |      **`6`** |      **`3`** | **`-29 (-90.6%)`** |

For full transparency (never hiding dev dependencies), `pnpm audit --audit-level=low` (including `devDependencies` such as ESLint 8 / Vitest 1 / Commitlint / Husky tooling) reports: `5 critical, 7 high, 18 moderate, 4 low` — zero of which are shipped in the production Docker runtime image (`Stage 4 prod-deps` runs `pnpm install --prod --frozen-lockfile --filter=@veyonix/backend...`).

---

## 2. Remediations Executed

### C1 — Controlled Zod v3 (`^3.23.0`) → Zod v4 (`^4.6.7`) Migration

- **Eliminated Advisory:** `GHSA-mrhx-c7xc-m3w5` (`zod <4.6.6`, High — sole runtime high advisory).
- **Inventory & Scope:**
  - `packages/shared-config/package.json`: Audited `src/` (`error-codes.ts`, `index.ts`) — zero Zod imports; removed unused `"zod": "^3.23.0"` dependency (and updated `apps/backend/Dockerfile` Stage 5 accordingly).
  - `apps/backend/package.json`: Upgraded `"zod": "^4.6.7"`.
  - Updated all 7 files using v3-only APIs across the 13 Zod consumer files:
    1. `apps/backend/src/config/index.ts`: Replaced `z.ZodIssueCode.custom` → `'custom'` (8 sites); `result.error.format()` → `z.treeifyError(result.error)`; refactored `envBoolean()` and `optionalEnvBoolean()` to explicit `.optional().transform(...)` after unit tests caught Zod v4 rejecting `z.union([z.undefined(), ...])` without `.optional()`.
    2. `apps/backend/src/modules/analytics/application/commands/LogTelemetry.command.ts`: `z.nativeEnum(PolicyAction)` → `z.enum(PolicyAction)`.
    3. `apps/backend/src/modules/devices/presentation/controllers/AdminDevicesController.ts`: `z.nativeEnum(CommandType)` → `z.enum(CommandType)` and `z.record(z.unknown())` → `z.record(z.string(), z.unknown())`.
    4. `apps/backend/src/modules/devices/presentation/controllers/AgentApiController.ts`: `z.record(z.unknown())` → `z.record(z.string(), z.unknown())` (3 sites).
    5. `apps/backend/src/modules/policies/presentation/controllers/AdminPolicyController.ts`: `z.record(z.unknown())` → `z.record(z.string(), z.unknown())` (2 sites).
    6. `apps/backend/src/modules/policies/application/dtos/policy.dto.ts`: `z.record(z.any())` → `z.record(z.string(), z.unknown())` (2 sites) and `z.nativeEnum(TargetType)` → `z.enum(TargetType)`.
    7. `apps/backend/src/websocket/gateway.ts`: `z.record(z.unknown())` → `z.record(z.string(), z.unknown())` (2 sites).
- **Verification:** Dedicated Zod v4 regression tests in `Tier0DZodAndMailQualification.test.ts` (malformed inputs, oversized collections, nested/nullable schemas, optional omission, `errorHandler` HTTP `422` RFC 7807 contract) + all `171/171` backend unit/integration/E2E tests pass.

### C2 — ESLint Dependency Classification (`packages/eslint-config`)

- **Root Cause:** `@veyonix/eslint-config` is consumed exclusively as a `devDependency` of `apps/backend`, yet declared all 6 lint packages under `"dependencies"`, causing `pnpm audit --prod` to classify ESLint 8's `glob@7.2.3` and `minimatch@9.0.9` as production dependencies.
- **Fix:** Converted `packages/eslint-config/package.json` to `peerDependencies` + `peerDependenciesMeta` (`optional: true`) per shareable-config convention, and explicitly declared the 6 lint packages in `apps/backend/package.json` `devDependencies`.
- **Result:** Cleared `glob@7.2.3` (`GHSA-c6wh-w8c3-cv3g`); `pnpm --filter=@veyonix/backend lint` passes with `0` errors and `0` warnings. _(Note: `pnpm audit --prod` still flags 2 `minimatch` paths under `packages/eslint-config` due to workspace peer resolution; migrating to ESLint 9 + `@typescript-eslint` v8 in a dedicated lint sprint will resolve both.)_

### C3 — Prisma Transitive Dependencies (`source-map-js`, `effect`, `mysql2`)

- Investigated why `effect@3.22.1` stalled during Tier 0C: `pnpm view effect dist.unpackedSize` revealed a **79 MB** unpacked package size (`79,001,483` bytes), which exceeded Tier 0C's 20s fetch timeout.
- Checked `prisma` dist-tags: `7.10.1` remains the latest Prisma 7 release (`8.0.0-rc.45` is an RC major, out of scope).
- Applied bounded same-major overrides in root `package.json`:
  - `"source-map-js@^1.0.0": "^1.2.2"` (resolved `1.3.0`, cleared `GHSA-68fv-2mgg-jv7q` High)
  - `"effect@^3.0.0": "^3.22.1"` (resolved cleanly with 120s fetch timeout, cleared `GHSA-7589-6fvf-x4pw` High)
  - `"mysql2@^3.0.0": "^3.25.0"` (resolved `3.27.0`, cleared newly published `GHSA-f763-mv98-7rv9` High under `prisma@7.10.1`)

---

## 3. Exact Remaining Production Advisories (`3` Moderate, `0` High, `0` Critical)

| Severity     | Package       | Vulnerable → Patched            | GHSA                  | Dependency Chain                                                                           | Runtime Exposure & Justification                                                                                                                                                           |
| ------------ | ------------- | ------------------------------- | --------------------- | ------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **moderate** | `minimatch`   | `>=7.0.0 <11.0.1` → `>=11.0.1`  | `GHSA-g3hv-75wg-m249` | `packages/eslint-config > @typescript-eslint/eslint-plugin@7.18.0 > ... > minimatch@9.0.9` | **None at runtime** — lint tooling only; requires ESLint 9 + `@typescript-eslint` v8 upgrade.                                                                                              |
| **moderate** | `minimatch`   | `>=7.4.0 <=11.0.7` → `>=11.0.8` | `GHSA-c859-jr93-m5j4` | `packages/eslint-config > @typescript-eslint/eslint-plugin@7.18.0 > ... > minimatch@9.0.9` | **None at runtime** — lint tooling only (same root cause).                                                                                                                                 |
| **moderate** | `cron-parser` | `<=5.10.0` → `>=5.10.1`         | `GHSA-r9w7-75q6-r884` | `apps/backend > bullmq@5.79.3 > cron-parser@4.9.0`                                         | **Low / Non-exposed** — newly published advisory; Veyonix does not accept user-supplied cron strings into BullMQ job schedulers. Requires BullMQ v6 major upgrade (deferred from Tier 0D). |

---

## 4. Verification Commands Executed

- `pnpm install --frozen-lockfile`: **PASS** (exit `0`)
- `pnpm audit --prod --audit-level=high`: **PASS** (exit `0`, 0 critical, 0 high)
- `pnpm -r typecheck`, `pnpm --filter=@veyonix/backend lint`, `pnpm --filter=@veyonix/backend format:check`, `pnpm -r build`: **PASS**
- Backend unit (`76/76`), integration (`23/23`), E2E (`72/72`), frontend runtime (`6/6`), Rust (`94/94`): **PASS**
