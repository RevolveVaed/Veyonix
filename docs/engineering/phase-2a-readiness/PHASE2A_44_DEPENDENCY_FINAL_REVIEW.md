# PHASE 2A — 44: Final Dependency Security Review (All 29 Original Advisories)

**Fresh Audit Timestamp:** `2026-12-11T22:45:54+05:30` (`pnpm@9.15.9`, `pnpm audit --prod --json`, exit code `1`, `553` prod deps scanned)
**Raw Evidence:** `/home/vaed/.gemini/antigravity/brain/f3160688-e2ba-4d83-9dfb-b60eb870825a/scratch/precommit_final_audit.json`
**Post-Audit Counts:** **1 Critical, 19 High, 8 Moderate, 0 Low (28 remaining; 1 FIXED out of 29 original; 0 in Fastify 5 core/plugins/transitives)**.

---

## 1. Critical Pre-Commit Audit Catch (`PRE-01`) — `fast-copy` & `fast-uri` SemVer Bounds Fixed (`VERIFIED`)

Skeptical lockfile inspection caught that our earlier `pnpm.overrides` used unbounded `>=` (`"fast-copy@^3.0.0": ">=3.1.0"`, `"fast-uri@^3.0.0": ">=3.1.9"`), which caused pnpm to resolve **major-version jumps** (`fast-copy@4.3.4` and `fast-uri@4.2.4` inside `3.x` consumers) while `PHASE2A_33` inaccurately stated `3.1.0`!

- **Corrected in root `package.json`:** Changed all 4 overrides to strict SemVer caret ranges (`^`):
  - `"ws@^8.0.0": "^8.23.2"` → resolves strictly to **`ws@8.23.2`** (`<9.0.0`)
  - `"@fastify/busboy@^3.0.0": "^3.2.7"` → resolves strictly to **`@fastify/busboy@3.2.7`** (`<4.0.0`)
  - `"fast-uri@^3.0.0": "^3.1.9"` → resolves strictly to **`fast-uri@3.1.9`** for `json-schema-resolver@3.0.0` & `ajv@8.20.0` (while `@fastify/ajv-compiler@4.0.9` / `fast-json-stringify@7.4.1` keep their native `fast-uri@4.2.4`)
  - `"fast-copy@^3.0.0": "^3.1.0"` → resolves strictly to **`fast-copy@3.1.0`** (`<4.0.0`)
- **`fast-copy` Verification (`1241256` / `GHSA-jggr-w7fw-pc2j`):**
  - `pnpm why fast-copy -r` confirms **exactly ONE instance** in the entire monorepo: `apps/backend > pino-pretty@11.3.0 > fast-copy@3.1.0`.
  - `grep -n "fast-copy@" pnpm-lock.yaml` confirms zero vulnerable `3.0.2` entries remain.
  - `1241256` is absent from `precommit_final_audit.json`. **Status: `FIXED` (`VERIFIED`).**

---

## 2. Zod `CVE-2023-54404` (`1243066` / `GHSA-mrhx-c7xc-m3w5`, HIGH) Analysis (`ACCEPTED WITH MITIGATION`)

- **Installed Version:** `zod@3.25.76` (direct in `apps/backend` and `packages/shared-config`; final Zod 3.x release; fixed ONLY in `>=4.6.6` breaking major).
- **Exact Advisory Mechanism:** Submitting a large invalid array to an **unbounded `z.array(...)`** causes `$ZodArray`'s `handleArrayResult` to accumulate an issue object per failing element without cap, risking OOM.
- **Exact Relationship Between Advisory & Mitigation (NOT Claimed Fixed):**
  - The vulnerable library (`zod@3.25.76`) remains installed, so **`CVE-2023-54404` is NOT fixed at the dependency level** — its status remains strictly **`ACCEPTED WITH MITIGATION`** until a dedicated Zod 4 migration.
  - Code-level audit of ALL Zod collection schemas (`z.array`, `z.tuple`, `z.set`, `z.map`, `z.record`) across `apps/backend/src` and `packages/shared-config/src` confirmed:
    1. Only **2 `z.array(...)` schemas** exist anywhere: `visits` and `appUsages` in `LogTelemetry.command.ts:6, 19`. Both are now capped with `.max(MAX_TELEMETRY_BATCH_SIZE)` (`500`).
    2. `AdminPolicyController.ts:31, 42` uses `z.record(z.unknown())` (value schema `z.unknown()` never fails per entry, so it cannot trigger per-element issue accumulation).
    3. `AnalyticsController.log()` runs an explicit pre-Zod guard checking `Array.isArray(rawBody?.visits) && rawBody.visits.length > 500` and `Array.isArray(rawBody?.appUsages) && rawBody.appUsages.length > 500` **before** calling `logTelemetrySchema.parse(request.body)`, rejecting oversized payloads with `422 VALIDATION_ERROR` (no internal info leaked). Non-array / non-object inputs safely bypass the array check and fail Zod cleanly with `422` (`T-25` verified all 3 cases: `visits` 501, `appUsages` 501, `"not-an-object"`).
    4. All routes are further bounded by Fastify's `1 MiB` `bodyLimit` (`T-11`) and `requireDeviceAuth` JWT authentication.

---

## 3. Supply-Chain & Reachability Review of the 27 `OUT OF SCOPE` Advisories

Rather than assuming dev/frontend packages are harmless, we separate **backend runtime reachability** from **CI / container / supply-chain risk**:

1. **20 Advisories in `packages/eslint-config` (1 CRITICAL `cross-spawn@7.0.6`, 14 HIGH `brace-expansion`/`js-yaml`/`cross-spawn`, 5 MODERATE `brace-expansion`/`minimatch`/`glob`):**
   - **Why flagged by `pnpm audit --prod`:** `packages/eslint-config/package.json` declares `eslint@8.57.1` and `@typescript-eslint@7.18.0` under `"dependencies"` (even though `apps/backend` consumes `@veyonix/eslint-config` as a `devDependency`).
   - **Backend Runtime Reachability:** **ZERO** — `node dist/server.js` never imports or executes ESLint.
   - **HONEST DOCKER / CI SUPPLY-CHAIN CAVEAT:** Because `apps/backend/Dockerfile` Stage 4 currently copies `/app/node_modules` from `builder` without `pnpm prune --prod`, `eslint@8`'s files ARE present on disk in `/app/node_modules/.pnpm` inside the Docker image (inactive, never loaded), AND GitHub Actions `lint` job executes `eslint@8` on Linux (`cross-spawn` `1250823` CRITICAL is Windows batch-file specific; Linux runners are unaffected by Windows `.bat` injection, though ESLint 8→9 + `pnpm prune --prod` in Docker should be scheduled cleanly post-Phase 2A).
2. **7 Advisories in `apps/frontend` (`react-router-dom@7.18.1 > react-router@7.18.1`: 4 HIGH, 3 MODERATE):**
   - **Backend Runtime & Docker Reachability:** **ZERO** — `apps/frontend` is completely separate (`Dockerfile` installs `--filter=@veyonix/backend...`, never installing `apps/frontend` packages).
   - **Frontend Scope:** Modifying `apps/frontend` is explicitly forbidden in Phase 2A; schedule `react-router-dom` upgrade in Phase 6 (Frontend Stabilization).

_(Full 29-row advisory ID/CVE/path register remains preserved in `PHASE2A_33_COMPLETE_DEPENDENCY_SECURITY_AUDIT.md`, with Row #23 `fast-copy` now confirmed strictly at `3.1.0` — `FIXED`.)_
