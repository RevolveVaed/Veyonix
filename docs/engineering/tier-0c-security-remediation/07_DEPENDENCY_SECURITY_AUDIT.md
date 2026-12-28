# 07 — Dependency Security Audit (Workstream F)

**Status:** **Investigated and partially fixed** (`32` → **`6`** advisories; **0 critical** remaining)

---

## 1. Summary of Improvement

| Metric                                        | Pre-Tier 0C Baseline | Post-Tier 0C Verified |           Change |
| --------------------------------------------- | -------------------: | --------------------: | ---------------: |
| Total (`pnpm audit --prod --audit-level=low`) |               **32** |                 **6** | **-26 (-81.3%)** |
| Critical                                      |                **1** |                 **0** |   **-1 (-100%)** |
| High                                          |               **21** |                 **3** | **-18 (-85.7%)** |
| Moderate                                      |               **10** |                 **3** |  **-7 (-70.0%)** |
| Low / Info                                    |                **0** |                 **0** |                0 |
| Dependencies Scanned                          |                    — |                 `735` |                — |

---

## 2. Changes Applied

1. **Root `package.json` (`pnpm.overrides` — all bounded with `^` to prevent major-version jumps):**
   - `"cross-spawn@^7.0.0": "^7.1.1"` (resolved `cross-spawn@7.1.2` — fixed after catching an initial `>=7.1.1` jump to pure-ESM `8.0.0` that broke `execa@8.0.1` in Vitest)
   - `"semver@^7.0.0": "^7.8.6"` (resolved `semver@7.8.6` — eliminated the `semver@7.8.5` advisory)
   - `"semver@^6.0.0": "^6.3.2"` (resolved `semver@6.3.2`)
   - `"brace-expansion@^1.0.0": "^1.1.21"` (resolved `brace-expansion@1.1.22`)
   - `"brace-expansion@^2.0.0": "^2.1.7"` (resolved `brace-expansion@2.1.8`)
   - `"js-yaml@^4.0.0": "^4.3.2"` (resolved `js-yaml@4.3.3`)
2. **`apps/frontend/package.json`:**
   - Upgraded `react-router-dom` to **`^7.18.4`**.
   - **Verified side effect:** All `apps/frontend` imports (`BrowserRouter`, `Routes`, `Route`, `Navigate`, `useNavigate`, `useLocation`, `useParams`) typecheck and build cleanly. Note: Vite production JS bundle increased from `270.30 kB` (`77.90 kB` gzip) to **`556.03 kB` (`137.58 kB` gzip)**, triggering Vite's 500 kB chunk-size warning (follow-up code-splitting recommended).
3. **Reverted Optional Overrides:**
   - Attempted `"source-map-js@^1.0.0": "^1.2.2"` and `"effect@^3.0.0": "^3.22.1"` to clear the 2 Prisma-CLI transitive highs. Both `pnpm install` attempts stalled downloading `effect@3.22.1`, so both optional overrides were reverted to keep `pnpm-lock.yaml` reproducible and clean.

---

## 3. Exact Residual Advisories (`6` total — `0` critical, `3` high, `3` moderate)

| Severity     | Package         | Vulnerable → Patched            | GHSA                  | Paths | Dependency Chain & Runtime Exposure                                                                                               | Status / Disposition                                                                                                                                                                                           |
| ------------ | --------------- | ------------------------------- | --------------------- | ----: | --------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **high**     | `zod`           | `<4.6.6` → `>=4.6.6`            | `GHSA-mrhx-c7xc-m3w5` |     3 | `apps/backend > zod@3.25.76`, `packages/shared-config > zod@3.25.76`                                                              | **Investigated and not fixed** — requires breaking major `zod` v3 → v4 migration across backend & shared-config; out of Tier 0C scope. Mitigated via bounded request payloads & field-length constraints.      |
| **high**     | `source-map-js` | `>=1.0.0 <1.2.2` → `>=1.2.2`    | `GHSA-68fv-2mgg-jv7q` |     1 | `apps/backend > @prisma/client@7.10.1 > prisma@7.10.1 > @prisma/config@7.10.1 > c12@3.3.4 > magicast@0.3.5 > source-map-js@1.2.1` | **Investigated and not fixed** — CLI/build-time config loader under `prisma@7.10.1`, not invoked on HTTP/WS request paths. Optional override stalled fetching `effect@3.22.1`.                                 |
| **high**     | `effect`        | `<=3.22.0` → `>=3.22.1`         | `GHSA-7589-6fvf-x4pw` |     1 | `apps/backend > @prisma/client@7.10.1 > prisma@7.10.1 > @prisma/config@7.10.1 > effect@3.20.0`                                    | **Investigated and not fixed** — CLI/config loader under `prisma@7.10.1`; two tarball download attempts stalled on this host. Retry override or upgrade Prisma when available.                                 |
| **moderate** | `minimatch`     | `>=7.0.0 <11.0.1` → `>=11.0.1`  | `GHSA-g3hv-75wg-m249` |     7 | `packages/eslint-config > @typescript-eslint/eslint-plugin@7.18.0 > ... > minimatch@9.0.9`                                        | **Investigated and not fixed** — lint/dev tooling only; appears in `--prod` because `packages/eslint-config/package.json` lists ESLint deps in `dependencies` instead of `devDependencies`/`peerDependencies`. |
| **moderate** | `minimatch`     | `>=7.4.0 <=11.0.7` → `>=11.0.8` | `GHSA-c859-jr93-m5j4` |     7 | `packages/eslint-config > @typescript-eslint/eslint-plugin@7.18.0 > ... > minimatch@9.0.9`                                        | **Investigated and not fixed** — lint/dev tooling only (same root cause as above).                                                                                                                             |
| **moderate** | `glob`          | `<=14.0.5` → `>=14.0.6`         | `GHSA-c6wh-w8c3-cv3g` |    14 | `packages/eslint-config > ... > eslint@8.57.1 > file-entry-cache > flat-cache > rimraf@3.0.2 > glob@7.2.3`                        | **Investigated and not fixed** — lint/dev tooling only; requires ESLint 9+ / flat config migration.                                                                                                            |

---

## 4. Verification & Follow-Up

- `pnpm install --frozen-lockfile --prefer-offline`: **PASS**
- All workspace typechecks, backend lint, format check, build, and all `164/164` backend automated tests: **PASS**.
- **Pre-existing unrelated warning:** `apps/backend` has `@types/react-dom 18.3.7` unmet peer `@types/react@^18.0.0: found 19.3.3`.
- **Recommended next steps (post-Tier 0C):**
  1. Schedule controlled `zod` v3 → v4 migration (clears the sole runtime `high` advisory).
  2. Move `packages/eslint-config` packages to `peerDependencies`/`devDependencies` and plan ESLint 9 + `@typescript-eslint` v8 upgrade (clears all `3` `moderate` advisories + TS 5.9.3 warning).
  3. Retry `source-map-js`/`effect` overrides or track next `prisma` 7.10.x patch release.
