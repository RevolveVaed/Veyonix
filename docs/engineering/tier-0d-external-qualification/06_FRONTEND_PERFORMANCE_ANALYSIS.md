# 06 — Frontend Performance Analysis & Runtime Qualification (Workstream D)

**Status:** **`PASS`** (Initial bundle reduced **-64.1%** vs regression, **0** Vite chunk warnings, **`6/6`** React 18 + React Router `7.18.8` runtime regression tests passing).

---

## 1. Forensic Root Cause of the `556.03 kB` Bundle Increase

Investigation of `apps/frontend/dist/assets/` uncovered the exact root cause of Tier 0C's reported `270.30 kB → 556.03 kB` bundle jump:

1. **Primary Cause (`T0D-FE-002`):** `apps/frontend/package.json` defined `"build": "vite build"` without pinning `NODE_ENV=production`. When a test or CI shell exported `NODE_ENV=test` before running `pnpm -r build`, React 18 (`react` / `react-dom`) and `react-router@7.18.8` resolved their **unminified development CJS builds** (`react-dom.development.js` ≈ +285 kB), inflating `index.js` from `270.30 kB` to `556.03 kB` (`137.58 kB` gzip) and triggering Vite's 500 kB chunk warning.
2. **Secondary Cause:** `apps/frontend/src/App.tsx` eagerly imported all 10 page components (`Login`, `Register`, `Student`, `Dashboard`, `Devices`, `Agents`, `AgentDetail`, `Policies`, `Reports`, `Settings`) into the single initial entry chunk and lacked both `<Suspense>` route splitting and an `ErrorBoundary`.
3. **Runtime Auth Bug (`T0D-FE-001`):** `AuthContext.tsx` derived `isAuthenticated` from non-reactive `Boolean(getAccessToken())`; when `client.ts` cleared storage on failed 401 silent refresh, `AuthProvider` did not re-render or redirect until a full browser reload.

---

## 2. Remediations Implemented

- **`apps/frontend/package.json`:** Changed `"build": "NODE_ENV=production vite build"` so production builds are immune to inherited `NODE_ENV=test` shell variables.
- **`apps/frontend/src/App.tsx`:**
  - Converted all 10 page imports to `React.lazy(...)` route chunks wrapped in `<Suspense fallback={<RouteLoadingFallback />}>`.
  - Added `RouteErrorBoundary` class component with user-visible recovery UI.
  - Exported `AppRoutes` cleanly so runtime tests can exercise real React Router v7 routes under `MemoryRouter`.
- **`apps/frontend/src/core/api/client.ts` & `apps/frontend/src/core/auth/AuthContext.tsx`:**
  - Added SSR/Node-safe `localStorage` and `import.meta.env` guards.
  - Added `subscribeAuthExpired()` notification inside `clearAuthStorage(true)` on failed 401 silent refresh, subscribed inside `AuthProvider` to clear `hasToken`/`user`/`organizationId` reactively.

---

## 3. Measured Before / After Bundle Comparison

| Measurement                     | Pre-Tier 0D (`NODE_ENV=test` leak) |  Pre-Tier 0D (eager prod) | Post-Tier 0D (split prod, even under `NODE_ENV=test`) |       Delta vs Regression |
| ------------------------------- | ---------------------------------: | ------------------------: | ----------------------------------------------------: | ------------------------: |
| Initial Entry JS (`index-*.js`) |                        `556.03 kB` |               `270.30 kB` |                                       **`199.83 kB`** | **`-356.20 kB (-64.1%)`** |
| Initial Entry JS (gzip)         |                        `137.58 kB` |                `77.90 kB` |                                        **`65.61 kB`** |  **`-71.97 kB (-52.3%)`** |
| CSS (`index-*.css`)             |          `32.66 kB` (`6.27 kB` gz) | `32.66 kB` (`6.27 kB` gz) |                         **`32.66 kB` (`6.27 kB` gz)** |                       `0` |
| Vite `>500 kB` Warning          |                      **Triggered** |                      None |                               **None (`0` warnings)** |              **Resolved** |
| Build Duration                  |                            `1.86s` |                   `1.60s` |                                           **`1.51s`** |                    Faster |

### Per-Route Lazy Chunks (Loaded Strictly On Demand)

| Route Chunk        |   Raw Size | Gzip Size |
| ------------------ | ---------: | --------: |
| `Login-*.js`       |  `3.15 kB` | `1.20 kB` |
| `Agents-*.js`      |  `4.08 kB` | `1.62 kB` |
| `Devices-*.js`     |  `6.09 kB` | `2.21 kB` |
| `Student-*.js`     |  `6.77 kB` | `1.95 kB` |
| `Dashboard-*.js`   |  `6.93 kB` | `2.55 kB` |
| `Policies-*.js`    |  `8.10 kB` | `2.47 kB` |
| `AgentDetail-*.js` |  `8.16 kB` | `2.22 kB` |
| `Reports-*.js`     |  `8.60 kB` | `2.57 kB` |
| `Register-*.js`    |  `9.01 kB` | `2.40 kB` |
| `Settings-*.js`    | `10.63 kB` | `2.22 kB` |

_(Confirmed `recharts` and unused `@radix-ui` primitives are completely tree-shaken out of the production build: `0` references in `dist/assets/`.)_

---

## 4. Frontend Runtime Regression Tests (`apps/frontend/tests/frontend-runtime.test.tsx`)

Executed against real React `18.3.1` + React Router `7.18.8` (`FRONTEND_RUNTIME_TESTS_PASSED=6`, exit `0`):

1. Public `/login` and `/register` routes render cleanly.
2. `ProtectedRoute` blocks unauthenticated access to `/dashboard`.
3. `ProtectedRoute` permits authenticated access and extracts nested `/agents/:id` (`dev-98765`) route parameter + renders `AgentDetail`.
4. `AppRoutes` lazy `<Suspense>` fallback and wildcard `*` route redirect mount cleanly under `MemoryRouter`.
5. `RouteErrorBoundary.getDerivedStateFromError` captures render failures and renders recovery alert UI.
6. `apiRequest` executes single-flight 401 silent refresh + retry on valid refresh, clears storage and fires `subscribeAuthExpired` on failed 401 refresh (`T0D-FE-001`), and surfaces typed `ApiError` on HTTP `500`.

_Note:_ Full headless browser Lighthouse / visual DOM E2E testing was **`NOT RUN`** (no browser binary / Playwright configured in workspace).
