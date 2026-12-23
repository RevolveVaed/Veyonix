# 07 — Frontend Engineering Assessment

**Document title:** Veyonix Tier 0B — Frontend Engineering Assessment
**Version:** 1.0.0
**Generation date:** 2026-12-21
**Scope:** Static typecheck, production Vite 6.3.5 build, dependency inspection, centralized API client & authentication flow audit, tenant-aware page integration, error/loading state review, and regression/mock-data inventory for `apps/frontend/`.

---

## Evidence References

- `task-3334` (`steps/3334/output.txt`, exit `0`, `2026-12-21T08:38:50Z`):
  - `pnpm --filter=@veyonix/frontend typecheck` (`tsc --noEmit`): **PASS** (`0` errors)
  - `pnpm --filter=@veyonix/frontend build` (`vite build`): **PASS** (`1628 modules transformed`, `dist/index.html` `0.44 kB`, `dist/assets/index-DehveLCd.css` `32.66 kB`, `dist/assets/index-D86k0TX5.js` `268.59 kB`, `built in 1.57s`).
- Source files inspected: `apps/frontend/package.json`, `apps/frontend/src/App.tsx`, `apps/frontend/src/core/api/client.ts`, `apps/frontend/src/core/auth/AuthContext.tsx`, `apps/frontend/src/services/api.ts`, `apps/frontend/src/services/authService.ts`, `apps/frontend/src/pages/{Login,Register,Dashboard,Devices,Policies,Agents,AgentDetail,Reports,Settings,Student}.tsx`.

---

## Findings

### 1. Build, Typecheck & Dependency Status

- React `18.3.1`, React Router `7.18.1`, Vite `6.3.5`, Tailwind CSS `4.3.2`, Radix UI primitives, `lucide-react`, `recharts`, TypeScript `^5.4.0` (resolved `5.9.3`).
- TypeScript `tsc --noEmit` and Vite production build both succeed cleanly with zero errors.
- API base URL derives from `import.meta.env.VITE_API_URL ?? ''` (same-origin reverse-proxy friendly; zero hardcoded backend ports in `core/api/client.ts` or `services/api.ts`).
- **Gap (P2):** `apps/frontend/package.json` defines no `lint` or `test` scripts — **zero automated frontend unit, component, or browser E2E tests exist.**

### 2. Page-by-Page Integration Audit

| Route         | Component         | Auth Guard             | Backend API Integration                                                                        | Loading / Error States                                     | Status / Findings                                                                                                                                                                                                                                   |
| ------------- | ----------------- | ---------------------- | ---------------------------------------------------------------------------------------------- | ---------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `/`, `/login` | `Login.tsx`       | Public                 | `POST /api/v1/auth/login` via `AuthContext.login`                                              | Spinner + `ApiError` banner                                | **Wired**                                                                                                                                                                                                                                           |
| `/register`   | `Register.tsx`    | Public                 | `POST /api/v1/auth/register` via `AuthContext.register`                                        | Spinner + validation + `ApiError` banner                   | **Wired — UX Drift (P2):** Message says `"Registration successful! Redirecting to sign in..."` without instructing user to verify email first (post-`IRA-009`, unverified login returns `403 EMAIL_NOT_VERIFIED`). No `/verify-email` route exists. |
| `/dashboard`  | `Dashboard.tsx`   | `ProtectedRoute`       | `GET /api/v1/organizations/:id/dashboard-stats` (30s poll)                                     | Spinner, `401` logout/redirect, error banner, empty states | **Wired** (tenant-scoped via `organizationId`).                                                                                                                                                                                                     |
| `/devices`    | `Devices.tsx`     | `ProtectedRoute`       | `GET /api/v1/organizations/:orgId/devices`, `POST /api/v1/organizations/:orgId/devices/tokens` | Spinner, `401` logout/redirect, error banner               | **Wired** (tenant-scoped).                                                                                                                                                                                                                          |
| `/policies`   | `Policies.tsx`    | `ProtectedRoute`       | **None** (`mockPolicies` + `alert()`/`confirm()`)                                              | N/A                                                        | **Mock / Unwired (P2)**                                                                                                                                                                                                                             |
| `/agents`     | `Agents.tsx`      | `ProtectedRoute`       | **None** (`mockAgents`)                                                                        | N/A                                                        | **Mock / Unwired (P2)**                                                                                                                                                                                                                             |
| `/agents/:id` | `AgentDetail.tsx` | `ProtectedRoute`       | **None** (`mockDecisions`, static Windows 11 Pro card)                                         | N/A                                                        | **Mock / Unwired (P2)**                                                                                                                                                                                                                             |
| `/reports`    | `Reports.tsx`     | `ProtectedRoute`       | **None** (`mockLogs`, local CSV export)                                                        | N/A                                                        | **Mock / Unwired (P2)**                                                                                                                                                                                                                             |
| `/settings`   | `Settings.tsx`    | `ProtectedRoute`       | **None** (`alert()`/`confirm()` stubs)                                                         | N/A                                                        | **Mock / Unwired (P2)**                                                                                                                                                                                                                             |
| `/student`    | `Student.tsx`     | **None (unprotected)** | **None** (`mockSessions`, logout just navigates to `/`)                                        | N/A                                                        | **Mock / Legacy Branding (P3):** Displays `"Project Alpha"` and is not wrapped in `ProtectedRoute`.                                                                                                                                                 |

### 3. Auth Flow & API Client Findings

- `core/api/client.ts` implements `credentials: 'include'` and single-flight silent `401` refresh against `POST /api/v1/auth/refresh`, clearing auth storage on refresh failure.
- **Finding (P2 — Type Drift):** `apps/frontend/src/services/api.ts:37-49` still types `registerUser()` as returning `Promise<AuthResponse>` (`{ accessToken: string; user: User }`), whereas the backend now returns `RegisterResultDto` (`{ requiresEmailVerification: true; accessToken: null; session: null; user }`) after `IRA-009`.
- **Finding (P3 — Token Storage):** `core/api/client.ts` persists `accessToken` in `localStorage` (`veyonix_access_token`), which exposes the short-lived JWT to any XSS vulnerability. Keeping `accessToken` strictly in memory and hydrating via the `HttpOnly` refresh cookie on boot is recommended for hardening.
- **Finding (P3 — React Effect Warning/Stale Closure):** `Dashboard.tsx` and `Devices.tsx` call `fetchDashboard`/`fetchDevices` in `useEffect(..., [])` with an empty dependency array; if `organizationId` changes across accounts in the same SPA session, a full refresh/re-mount is relied upon.

---

## Conclusion

The frontend compiles and bundles cleanly (`typecheck` + `vite build` exit `0`), and its core auth/dashboard/devices slice aligns with the backend API and `IRA-009` runtime behavior (verified in `task-3334` and `task-3254`). However, post-`IRA-009` email-verification UX/routing, `services/api.ts` typing, five mock-backed admin pages, legacy `"Project Alpha"` `/student` route, and lack of automated frontend tests must be addressed before full product readiness.

---

## Outstanding Actions

1. Update `Register.tsx` success messaging to direct users to verify their email, add a `/verify-email` route wired to `POST /api/v1/auth/verify-email`, and fix `registerUser()` return typing in `services/api.ts` (P2).
2. Wire `Policies`, `Agents`, `AgentDetail`, `Reports`, and `Settings` to real backend APIs and remove mock fixtures (P2).
3. Protect or remove `/student` and replace `"Project Alpha"` branding (P3).
4. Add frontend Vitest/Playwright smoke tests and migrate `accessToken` storage from `localStorage` to in-memory state (P2/P3).
