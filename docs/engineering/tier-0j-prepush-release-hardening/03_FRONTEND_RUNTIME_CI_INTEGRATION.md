# 03 — Frontend Runtime CI Integration Report (Workstream B)

**Finding Addressed:** `T0I-CI-002` (Frontend Runtime CI Coverage Gap)  
**Modified Files:** `apps/frontend/package.json`, `pnpm-lock.yaml`, `.github/workflows/ci.yml`  
**Local Verification Status:** **`PASS` (`12/12`, Exit Code `0`)**

---

## 1. Root Cause & Dependency Boundary Fix

Previously, running `apps/frontend/tests/frontend-runtime.test.tsx` relied on an indirect hardcoded path into the backend workspace (`apps/backend/node_modules/.bin/tsx`), and `.github/workflows/ci.yml` job `build` executed only `frontend typecheck` and `frontend build` without running the runtime test suite.

### Implemented Solution

1. **`apps/frontend/package.json`:**
   - Added script: `"test:runtime": "tsx tests/frontend-runtime.test.tsx"`.
   - Declared `"tsx": "^4.11.0"` directly in `devDependencies` (matching `apps/backend/package.json`'s exact `^4.11.0` semver range).
2. **`pnpm-lock.yaml`:**
   - Updated cleanly with zero duplicate package versions (`grep -E "^\s*tsx@" pnpm-lock.yaml | sort -u` confirms single `tsx@4.23.0` entry, zero network downloads needed).
   - Verified `pnpm install --frozen-lockfile` succeeds cleanly (`1.0s`, exit code `0`).
3. **`.github/workflows/ci.yml` (`build` job):**
   - Added step `Run frontend runtime qualification tests` executing `pnpm --filter=@veyonix/frontend test:runtime` right after `Build backend & frontend`. Any test failure immediately fails `build` and blocks the downstream `docker` job.

---

## 2. Verified Runtime Test Coverage (`12 / 12` Passed — `task-4852`)

Executed via exact CI command `pnpm --filter=@veyonix/frontend test:runtime` (exit code `0`):

1. `Login` and `Register` public auth routes SSR cleanly.
2. `ProtectedRoute` blocks unauthenticated users on `/dashboard`, `/agents/:id`, `/student`.
3. `ProtectedRoute` allows authenticated users and extracts nested `/agents/:id` route parameter.
4. `AppRoutes` lazy boundary renders `Suspense` fallback cleanly for nested & wildcard routes.
5. `RouteErrorBoundary` captures render errors cleanly via `getDerivedStateFromError`.
6. `apiRequest` performs single-flight `401` silent refresh and notifies `AuthProvider` on session expiration (`T0D-FE-001`).
7. `Agents` and `AgentDetail` render live loading shells with zero hardcoded mock data (`T0F-A2`).
8. `Policies` renders live policy management UI with zero hardcoded mock policies (`T0F-A5`).
9. `Reports` renders live telemetry & audit views with zero hardcoded mock logs (`T0F-A7`).
10. `Settings` renders live Org, RBAC & Privacy settings with zero hardcoded Alpha strings (`T0F-A6`).
11. `Student`, `Dashboard`, and `Devices` render honestly without fabricated focus scores or mock arrays (`T0F-A2`).
12. `AuthContext.hasPermission` honors hierarchical scoped grants and explicit `DENY` overrides (`T0F-B`).
