# 07 — Frontend Security and Functional Completeness (`DEF-005`–`DEF-010`)

**Mission ID:** `VEYONIX-T0B-RG-01`
**Defects Covered:** `DEF-005` (P2), `DEF-006` (P2 — **FIXED locally**), `DEF-007` (P2), `DEF-008` (P2), `DEF-009` (P3), `DEF-010` (P3)
**Audit Date (UTC):** `2026-12-21`

---

## Executive Summary

The React 18 / Vite 6 / TypeScript frontend builds cleanly (`1,628` modules, `268.59 kB` JS bundle, `tsc --noEmit` exit `0`) and integrates real authentication (`Login`, `Register`, `AuthContext`, `core/api/client.ts`) plus `Dashboard` and `Devices`. However, **post-`IRA-009` registration UX is incomplete (`DEF-005`), 5 admin pages still render mock data (`DEF-007`), zero automated frontend tests exist (`DEF-008`), an unauthenticated `/student` prototype with legacy `"Project Alpha"` branding remains exposed (`DEF-009`), and access tokens live in `localStorage` (`DEF-010`).**

During this mission, **`DEF-006` (stale `AuthResponse` return type for `registerUser()` in `apps/frontend/src/services/api.ts`) was fixed safely** and verified with `typecheck` + `vite build`.

---

## Investigation Scope

- Audited `apps/frontend/package.json`, `src/App.tsx`, `src/core/api/client.ts`, `src/core/auth/AuthContext.tsx`, `src/services/api.ts`, `src/services/authService.ts`, `src/pages/Register.tsx`, `src/pages/{Policies,Agents,AgentDetail,Reports,Settings,Student}.tsx`.
- Cross-checked frontend routes/calls against actual registered backend routes (`identity`, `organizations`, `devices`, `policies`, `analytics`, `notifications`).

---

## Actual Findings

### 1. `DEF-005` (P2 — OPEN): Incomplete Email-Verification End-to-End Flow

- `apps/frontend/src/pages/Register.tsx:86-87` displays `"Registration successful! Redirecting to sign in..."` and navigates to `/` after 1.5s without telling the user to verify their email address.
- `apps/frontend/src/App.tsx` has **no `/verify-email` route**.
- Backend exposes `POST /api/v1/auth/verify-email` (`apps/backend/src/modules/identity/presentation/routes.ts:104`, single-use atomic consumption, 24h TTL), **no resend-verification endpoint**, and the **BullMQ `EMAIL` worker (`worker-runtime.ts:477-483`) is a no-op stub (`DEF-018`)**, so real verification emails are never sent.

### 2. `DEF-006` (P2 — FIXED LOCALLY): Stale `AuthResponse` Type in `services/api.ts`

- **Root cause:** `RegisterUserUseCase` returns `RegisterResultDto` (`requiresEmailVerification: true, accessToken: null, session: null, user: { ..., isEmailVerified, lastLoginAt }`), while `services/api.ts:42-49` typed `registerUser()` as `Promise<AuthResponse>` (`accessToken: string`).
- **Fix applied:** Extended `User` with optional `isEmailVerified?: boolean; lastLoginAt?: string | null;`, added exported `RegisterResponse` matching `RegisterResultDto`, and updated `registerUser()` to return `Promise<RegisterResponse>`. Verified via `pnpm --filter=@veyonix/frontend typecheck && pnpm --filter=@veyonix/frontend build` (exit `0`).
- **Additional minor type drift observed:** `AuthContext.tsx:14-21` `AuthUser` omits `isEmailVerified`, and `AuthContext.tsx:100-107` `register()` discards the `RegisterResponse` return value (`Promise<void>`).

### 3. `DEF-007` (P2 — OPEN): 5 Mock-Backed Admin Pages Mapped to Backend APIs

| Frontend Page     | Lines | Mock Data Location                      | Actual Backend Endpoint(s)                                                                                                             | Status / Gap                                                                                   |
| ----------------- | ----: | --------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- |
| `Policies.tsx`    |   290 | `mockPolicies` (`L18, L101, L141`)      | `GET/POST /api/v1/policies`, `GET/PATCH/DELETE /api/v1/policies/:id`, `POST /:id/versions`, `POST /:id/assignments`                    | **Ready to wire** (note `DEF-020` for `SITE`/`GROUP`/`TENANT` recompile)                       |
| `Agents.tsx`      |   193 | `mockAgents` (`L21, L83`)               | `GET /api/v1/organizations/:orgId/devices`                                                                                             | **Ready to wire** (read-only list; consider pagination)                                        |
| `AgentDetail.tsx` |   215 | `mockDecisions` (`L17, L175`)           | `GET /api/v1/organizations/:orgId/devices/:deviceId/commands`, `POST .../commands`, `GET /api/v1/analytics/devices/:deviceId/activity` | **Partial** — activity endpoint is backed by in-memory `PrismaAnalyticsRepository` (`DEF-019`) |
| `Reports.tsx`     |   302 | `mockLogs` (`L19, L137-153`)            | `GET /api/v1/organizations/:orgId/dashboard-stats` (recent 10 audit rows only); `REPORTS` BullMQ worker is a stub (`DEF-018`)          | **Backend gap** — needs paginated org audit-log & telemetry report API                         |
| `Settings.tsx`    |   229 | Static local state (`api_refs = set()`) | `PATCH /api/v1/organizations/:id` only (no GET org-settings endpoint)                                                                  | **Backend gap** — needs `GET /api/v1/organizations/:id` settings DTO                           |

### 4. `DEF-008` (P2 — OPEN): Zero Automated Frontend Tests

- `apps/frontend/package.json` contains **zero** `test` or `lint` scripts and **no** `vitest`, `@testing-library/react`, `jsdom`, or `playwright` devDependencies (backend already uses `vitest@1.6.1`).
- **Minimum viable testing strategy (7 prioritized flows):**
  1. Registration (validation + `requiresEmailVerification` message)
  2. Login (error handling + unverified email `403` message)
  3. Email verification (`/verify-email?token=...` success, expired, invalid)
  4. Auth persistence & single-flight 401 silent refresh
  5. Protected routes (redirect to `/login` when unauthenticated)
  6. Tenant-aware dashboard stats rendering & empty/error states
  7. API error envelope mapping (`ApiError`)
- **Recommended tooling:** Vitest + React Testing Library + MSW (unit/component) + Playwright smoke suite against running backend (no test deps installed during this mission to keep lockfile untouched).

### 5. `DEF-009` (P3 — OPEN): Unauthenticated `/student` Route & Legacy `"Project Alpha"` Branding

- `apps/frontend/src/App.tsx:35` mounts `<Route path="/student" element={<Student />} />` **outside** `<ProtectedRoute>`.
- `apps/frontend/src/pages/Student.tsx` (`182` lines) renders `mockSessions` and displays legacy **`<h3>Project Alpha</h3>`** (`L40`).
- **Assessment:** Appears to be an abandoned pre-pivot prototype. Do not delete without product-owner sign-off; options are (a) remove route & file if unused, or (b) rebrand to Veyonix, gate behind `<ProtectedRoute>` + `EDUCATION` edition / student RBAC role, and wire real focus-mode API.

### 6. `DEF-010` (P3 — OPEN): `accessToken` Stored in `localStorage`

- `core/api/client.ts:33-47` persists `veyonix_access_token` (`15m` TTL default), `veyonix_user`, and `veyonix_org_id` in `localStorage`.
- Backend already sets refresh token as an `HttpOnly`, `SameSite=Strict`, `Secure` (in prod/staging), path-scoped (`/api/v1/auth`) cookie (`config/security.ts:34-43`).
- **Trade-offs & recommended migration proposal:**
  - _Current (`localStorage`):_ Any XSS payload can steal the 15m JWT; survives page reload without extra refresh call; works across tabs automatically.
  - _Target (In-memory `accessToken` + `HttpOnly` refresh cookie hydration):_ Eliminates direct `localStorage` token theft via XSS; requires one silent `POST /api/v1/auth/refresh` on boot (`AuthProvider` initializes `isLoading=true`), `BroadcastChannel('veyonix-auth')` for cross-tab login/logout sync, and strict CSP (`helmet` already enables CSP in prod/staging). CSRF is mitigated by `SameSite=Strict` + CORS origin check (`credentials: true`); add double-submit or `Origin` verification if `SameSite=Lax` is ever needed.

---

## Evidence References

- `DEF-006` verification: `pnpm --filter=@veyonix/frontend typecheck` + `vite build` (`1628` modules, `dist/assets/index-D86k0TX5.js` `268.59 kB`, `1.43s`, exit `0`).
- Route/page scan: `steps/3421/output.txt` + direct reads of `App.tsx`, `services/api.ts`, `Register.tsx`, `core/api/client.ts`, `AuthContext.tsx`, `authService.ts`, `security.ts`.

---

## Relevant Files and Source Locations

- `apps/frontend/src/services/api.ts:28-55` (`DEF-006` fixed)
- `apps/frontend/src/pages/Register.tsx:86-87` (`DEF-005`)
- `apps/frontend/src/App.tsx:35` (`DEF-009`)
- `apps/frontend/src/pages/Student.tsx:16,40` (`DEF-009`)
- `apps/frontend/src/pages/{Policies,Agents,AgentDetail,Reports,Settings}.tsx` (`DEF-007`)
- `apps/frontend/src/core/api/client.ts:33-123` (`DEF-010`)
- `apps/frontend/package.json` (`DEF-008`)

---

## Commands Executed

```bash
pnpm --filter=@veyonix/frontend typecheck   # FE_TYPECHECK_EXIT=0
pnpm --filter=@veyonix/frontend build       # FE_BUILD_EXIT=0 (1.43s)
```

---

## Results

- `DEF-006`: **Resolved locally** (TypeScript compile & Vite build green).
- `DEF-005`, `DEF-007`, `DEF-008`, `DEF-009`, `DEF-010`: **Documented & OPEN** (no fabricated API wiring or unrequested lockfile churn).

---

## Limitations

- No browser E2E runtime (Playwright/Cypress) is installed; UI flows were verified by static code review and compilation only.
- `pnpm audit --prod` flagged **`react-router` advisories (`7.18.1` via `react-router-dom@7.18.1`, patched `>=7.18.4`)** — see Report `09`.

---

## Recommendations

1. Fix `DEF-018` (`EMAIL` worker) + add `POST /api/v1/auth/verify-email/resend`, then add `/verify-email` route and update `Register.tsx` (`DEF-005`).
2. Wire `Policies.tsx` and `Agents.tsx` first (backend APIs ready), then add real DB-backed analytics/audit/settings APIs before wiring `AgentDetail.tsx`, `Reports.tsx`, and `Settings.tsx` (`DEF-007`).
3. Upgrade `react-router-dom` to `>=7.18.4` to clear high/moderate frontend advisories.
4. Add Vitest + RTL smoke tests for the 7 critical flows (`DEF-008`), decide `/student` fate (`DEF-009`), and migrate `accessToken` to memory (`DEF-010`).

---

## Acceptance Criteria

- [x] `DEF-005` through `DEF-010` thoroughly investigated against backend contracts.
- [x] `DEF-006` safely fixed and verified (`typecheck` + `vite build` exit `0`).
- [ ] `DEF-005`, `DEF-007`, `DEF-008` completed in Frontend Stabilization milestone.
- [ ] `DEF-009` and `DEF-010` resolved per product/security decision.
