# Tier 0M.5 — 10: Live Browser End-to-End Qualification (Workstream G)

**Mission ID:** `VEYONIX-T0M.5`  
**Workstream:** `G (Section 8)`  
**Date:** `2026-12-28`  
**Status:** **`PASS (10/10 Live Headless Chromium CDP Scenarios Passed; 0 Page Errors)`**  
**Release Classification:** `NOT FOR PRODUCTION DEPLOYMENT`

---

## 1. Environment & Version Numbers

| Component       | Exact Runtime Version / Configuration                                                                                                                                      |
| --------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Browser         | `/usr/bin/chromium` — **`Chrome/150.0.7871.181`** (Headless CDP over WebSocket)                                                                                            |
| Frontend Server | `Vite v6.3.5` (`http://localhost:5179`, proxying `/api` and `/ws` to `127.0.0.1:39301`)                                                                                    |
| Backend Server  | Compiled ESM `apps/backend/dist/server.js` (`NODE_ENV=production`, `PROCESS_ROLE=api`, `RLS_ENFORCE_RUNTIME_ROLE=true`, `DATABASE_URL` UNSET, `DATABASE_RUNTIME_URL` ONLY) |
| Database        | Ephemeral `PostgreSQL 18.6` (`13` migrations deployed, seeded via `prisma/seed.ts`)                                                                                        |
| Redis           | Hardened `Redis 8.0.6` (`infra/docker/redis/redis.conf`, `noeviction`, password auth)                                                                                      |
| Node.js / pnpm  | `v22.24.0` / `9.15.9`                                                                                                                                                      |

---

## 2. Why Existing Frontend Runtime Tests Do Not Replace Live Browser E2E

Audit of all 11 frontend pages (`Login`, `Register`, `VerifyEmail`, `Dashboard`, `Devices`, `Agents`, `AgentDetail`, `Policies`, `Reports`, `Settings`, `Student`) and `apps/frontend/tests/frontend-runtime.test.tsx` (`20/20` passing) shows that `frontend-runtime.test.tsx` executes Node SSR (`renderToStaticMarkup`) and mocked `fetch` unit assertions. It **cannot** verify:

- Real browser `HttpOnly; Secure; SameSite=Strict` cookie jar persistence and `document.cookie` isolation.
- Real Vite proxy `/api` routing, CORS headers, and `Sec-Fetch-Site` / `Origin` enforcement against compiled Fastify 5.
- Real React client-side routing (`BrowserRouter`), lazy-loaded chunk hydration (`Suspense`), DOM event handlers, and F5 reload recovery.
- Real PostgreSQL RLS queries and end-to-end API <-> UI payload contract alignment.

**Note on Playwright:** Neither `@playwright/test` nor Playwright browser binaries are installed in `node_modules` or `~/.cache/ms-playwright`. Rather than mutating `pnpm-lock.yaml` or downloading external binaries, Workstream G drove the host's real **`/usr/bin/chromium` (`150.0.7871.181`)** directly via Chrome DevTools Protocol (CDP) using the workspace's installed `ws` library against the live compiled production backend, live Vite proxy, ephemeral PostgreSQL `18.6`, and hardened Redis `8.0.6`.

---

## 3. Exact Execution Procedure & Live Scenarios Verified

Executed an ephemeral isolated stack (PG `18.6` port `55435`, hardened Redis `8.0.6` port `16382`, compiled `dist/server.js` port `39301`, Vite `5179`, Headless Chromium CDP `9229`) with `trap cleanup EXIT` and ran all 10 live browser scenarios (zero mocked backend endpoints, full RBAC enabled):

|   # | Scenario                                                                                            | Live DOM / CDP / Backend Verification                                                                                                                                                                                                                                                                                                                                     | Result   |
| --: | --------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------- |
|   1 | **Unauthenticated Route Guard**                                                                     | Navigated to `/dashboard` -> cleanly redirected to `/` (`#email` login form).                                                                                                                                                                                                                                                                                             | **PASS** |
|   2 | **Invalid Login Error State**                                                                       | Submitted wrong password for `admin@veyonix.com` -> real `401` banner rendered (`"The provided credentials are invalid."`).                                                                                                                                                                                                                                               | **PASS** |
|   3 | **Live Login + F1 Memory-Only Token & Cookie Verification**                                         | Logged in as `admin@veyonix.com` -> navigated to `/dashboard`; `localStorage` contained ONLY `[veyonix_auth_event, veyonix_session_active]` (ZERO JWTs, ZERO PII); `sessionStorage` empty; `document.cookie` excluded `veyonix_refresh`; CDP `Network.getAllCookies` proved `veyonix_refresh` has `httpOnly=true`, `sameSite=Strict`, `secure=true`, `path=/api/v1/auth`. | **PASS** |
|   4 | **F5 Hard Page Reload Recovery**                                                                    | Triggered `Page.reload({ ignoreCache: true })` on `/dashboard` -> rehydrated memory-only access JWT via `POST /api/v1/auth/refresh`, rendered live `Healthy Agents` and `Total Enrolled` with zero tokens in `localStorage`.                                                                                                                                              | **PASS** |
|   5 | **Organization, Hierarchy & User Management (`/settings`)**                                         | Verified live `veyonix-hq` (`ENTERPRISE`), created Site `Bengaluru Lab` (`POST /sites` `201`), created Device Group `Cohort-2026` (`POST /groups` `201`), invited `operator-e2e@veyonix.test` (`POST /invitations` `201`) and rendered single-use invitation token.                                                                                                       | **PASS** |
|   6 | **Device Inventory, Enrollment Token & Live Ed25519 Device (`/devices`, `/agents`, `/agents/:id`)** | Generated single-use token in `/devices`, enrolled real Ed25519 device `WIN11-E2E-TEST-01` (`01a2baaa-65c9-761c-ae0d-18299b71a50c`), sent heartbeat + telemetry batch, clicked Refresh -> verified `WIN11-E2E-TEST-01` rendered `healthy` in `/devices`, `/agents/:id` detail view, and `/agents`.                                                                        | **PASS** |
|   7 | **Policy Creation, Assignment & Live Compiler Preview (`/policies`)**                               | Created `ACTIVE` policy `Exam Lab Web Restriction` (`blockedDomains: ["distraction.example"]`, `blockedApps: ["calc.exe"]`), assigned to `ORGANIZATION` (`POST /assignments` `201`, `Active Assignments (1)`), ran `Preview Compiled Policy` for `WIN11-E2E-TEST-01` -> rendered real SHA-256 `5ed614a2ad5804e3...` and compiled JSON.                                    | **PASS** |
|   8 | **Analytics & Immutable Audit Trail (`/reports`)**                                                  | Verified live sanitized telemetry event (`distraction.example`) in `/reports`, switched to `Admin Audit Logs` tab -> verified PostgreSQL audit entries rendered.                                                                                                                                                                                                          | **PASS** |
|   9 | **Session Expiration / Missing Cookie Handling**                                                    | Removed `veyonix_refresh` via CDP `Network.deleteCookies` and reloaded -> fail-closed redirect to `/` with `veyonix_session_active` purged.                                                                                                                                                                                                                               | **PASS** |
|  10 | **Explicit Logout & Post-Logout Route Guard**                                                       | Re-logged in, clicked `Sign Out` -> redirected to `/`, `veyonix_refresh` cookie cleared, `veyonix_session_active` cleared, direct visit to `/dashboard` blocked and redirected to `/`.                                                                                                                                                                                    | **PASS** |

### Additional Runtime Checks Passed in Same Run

- `BROWSER_PAGE_ERRORS=0` (zero unhandled exceptions across all 10 scenarios).
- `COMPILED_BACKEND_SIGTERM_EXIT=0` (`"Server stopped gracefully"`).
- `COMPILED_BACKEND_LOG_REDACTION_OK=true` (zero DB/Redis/JWT secret leakage in `api.log`).

---

## 4. Minor Real-Browser UX Finding Discovered During Workstream G

Live browser execution uncovered a real UI notice race in `apps/frontend/src/pages/Policies.tsx:295-299`:

- `handleAssign()` calls `setNotice('Assigned policy to ORGANIZATION...')`, then immediately invokes `await handleSelectPolicy(selectedPolicy)`.
- `handleSelectPolicy()` (`Policies.tsx:181-183`) unconditionally calls `setNotice('')`, wiping the confirmation banner within ~15ms (even though the `POST /assignments` succeeds with `201` and `Active Assignments (1)` renders properly).
- Tracked as a low-severity UX cleanup item (`P2-2`) rather than broadening commit `e8c90ca` outside security scope.

---

## 5. Artifact Hashes & Limitations

- **Compiled Backend (`apps/backend/dist/server.js`) SHA-256:** `56ead5717a55edac3f587df86704669a7ac1685d29f17b422b257dd1a1df7457`
- **Frontend Production Build (`apps/frontend/dist/index.html`) SHA-256:** `1d2eef82c88341776f4aca7a7dd449025457ee265784bb466a03ad6accc14656`
- **Frontend Runtime Unit Tests:** `20/20` passed (`FRONTEND_RUNTIME_TESTS_PASSED=20`).
- **Limitations:**
  1. Multi-org switching was not tested interactively because the seeded `admin@veyonix.com` user belongs to a single organization (`veyonix-hq`), though cross-org isolation is verified in backend RLS/E2E tests.
  2. Live Chromium CDP E2E ran locally via an ephemeral script rather than a committed Playwright CI workflow job (adding `@playwright/test` to `pnpm-lock.yaml` + CI remains recommended for `P1-4` full CI automation).
  3. `/register`, `/verify-email`, and `/student` flows were verified via `frontend-runtime.test.tsx` (`20/20`) and backend E2E (`Auth.e2e.test.ts`), not interactively clicked in the 10-step admin Chromium run.
