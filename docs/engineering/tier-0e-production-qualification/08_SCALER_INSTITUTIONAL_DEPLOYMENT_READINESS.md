# 08 — Scaler Institutional Deployment Readiness Assessment

**Mission ID:** `VEYONIX-T0E-PRODUCTION-QUALIFICATION`  
**Workstream:** G — Scaler Institutional Deployment Readiness  
**Controlled Pilot Readiness (`5–10` Managed Test Devices):** **`CONDITIONAL — BLOCKED ON EXTERNAL GATES + LIMITED DASHBOARD UI`**  
**Full Institutional Deployment Readiness (`100–5,000` Devices):** **`NOT READY`**

---

## 1. Honest End-to-End Capability Audit (Backend vs Frontend vs Agent)

Tier 0E audited every backend route, RBAC permission, PostgreSQL RLS wrapper, and all **10 React dashboard pages** in `apps/frontend/src/pages/` to separate real production capabilities from legacy demo placeholders:

### 1.1 Backend Control Plane API Readiness

| Institutional Workflow                                      | Backend Status                       | Verified Endpoints & Controls                                                                                                                                                                                                                                                                                                                            |
| ----------------------------------------------------------- | ------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Organization / Tenant isolation                             | **READY**                            | Strict PostgreSQL `FORCE ROW LEVEL SECURITY` (`veyonix_runtime`), `withOrgContextForOrg` (including Tier 0E fix `T0E-BE-001` wrapping `inviteUser`, `assignRole`, `listMembers` in [OrganizationsController.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/modules/organizations/presentation/controllers/OrganizationsController.ts)). |
| Sites & Device Groups hierarchy                             | **READY**                            | Schema & backend APIs support Organization → Site → DeviceGroup → Device with cross-org trigger/RLS protection.                                                                                                                                                                                                                                          |
| Enrollment Token & Ed25519 Device Onboarding                | **READY (fixed `T0E-BE-002`)**       | Single-use SHA-256 token consumption (now UTC-safe on `Asia/Kolkata` clusters via `T0E-BE-002`), Ed25519 challenge-response auth, zero legacy shared-secret fallback.                                                                                                                                                                                    |
| Device Listing, Heartbeat Health & Revocation               | **READY**                            | `GET /api/v1/organizations/:orgId/devices` (returns `heartbeatStatus`: `healthy` / `degraded` / `offline` using `5m`/`15m` thresholds), `POST .../devices/:deviceId/revoke` (revokes DB + Redis cache + disconnects WebSocket).                                                                                                                          |
| Policy CRUD, Versioning, Compilation & Assignment           | **READY**                            | Full `/api/v1/policies` CRUD, versions, assignments, concurrency-safe compiler (`DEF-021`), SHA-256 policy hash sync to agent.                                                                                                                                                                                                                           |
| Persistent Telemetry & Analytics Queries                    | **READY (optimized `T0E-PERF-001`)** | Partitioned `telemetry_activity_events` + `telemetry_host_metrics` with cross-partition dedup (`45,771` eps HTTP burst) and RLS-enforced `PrismaAnalyticsRepository`.                                                                                                                                                                                    |
| Durable C2 Commands (`LOCK_DEVICE`, `REFRESH_POLICY`, etc.) | **PARTIAL**                          | Control plane durable queue + WS dispatch + REST polling fallback READY; agent supports **5 of 14** command types (`PING`, `GET_AGENT_STATUS`, `REFRESH_POLICY`, `SYNC_TELEMETRY`, `LOCK_DEVICE`) and rejects 9 as `UNSUPPORTED`.                                                                                                                        |
| Notifications Module                                        | **STUB**                             | [apps/backend/src/modules/notifications/presentation/routes/index.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/modules/notifications/presentation/routes/index.ts) is an empty stub (`// Notification routes — Phase 3`).                                                                                                             |

### 1.2 Critical Frontend Gap Discovered (`T0E-FE-002` — P1)

Auditing all 10 pages in `apps/frontend/src/pages/` revealed that **only 4 of 10 UI pages are wired to real backend APIs; 6 still display hardcoded mock arrays**:

| Page                                                                                                  | Live API Wired?                   | Tier 0E Status & Evidence                                                                                                                                                                                                                                     |
| ----------------------------------------------------------------------------------------------------- | --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [Login.tsx](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/frontend/src/pages/Login.tsx)             | **YES**                           | Real `/api/v1/auth/login` + cookie refresh + `AuthContext`.                                                                                                                                                                                                   |
| [Register.tsx](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/frontend/src/pages/Register.tsx)       | **YES**                           | Real `/api/v1/auth/register` + email verification handoff.                                                                                                                                                                                                    |
| [Dashboard.tsx](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/frontend/src/pages/Dashboard.tsx)     | **YES (fixed `T0E-FE-001`)**      | Wired to `/api/v1/organizations/:orgId/dashboard/stats`. Tier 0E fixed misleading status display: now renders real `healthyAgents` / `degradedAgents` / `offlineAgents` KPIs and per-device `heartbeatStatus` badges.                                         |
| [Devices.tsx](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/frontend/src/pages/Devices.tsx)         | **YES (fixed `T0E-FE-001`)**      | Wired to `/api/v1/organizations/:orgId/devices`. Tier 0E separated lifecycle `Status` vs real `Heartbeat` (`healthy`/`degraded`/`offline` — previously marked every `ACTIVE` device as `online`!) and added live **Revoke** action calling `POST .../revoke`. |
| [Agents.tsx](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/frontend/src/pages/Agents.tsx)           | **NO — MOCK DATA (`T0E-FE-002`)** | Hardcoded `mockAgents` (`LAPTOP-WIN-4872`, `LAPTOP-WIN-9023`). Zero backend calls.                                                                                                                                                                            |
| [AgentDetail.tsx](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/frontend/src/pages/AgentDetail.tsx) | **NO — MOCK DATA (`T0E-FE-002`)** | Hardcoded `mockDecisions` (`gaming.example.com`). Zero backend calls.                                                                                                                                                                                         |
| [Policies.tsx](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/frontend/src/pages/Policies.tsx)       | **NO — MOCK DATA (`T0E-FE-002`)** | Hardcoded `mockPolicies` despite full backend `/api/v1/policies` API existing!                                                                                                                                                                                |
| [Reports.tsx](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/frontend/src/pages/Reports.tsx)         | **NO — MOCK DATA (`T0E-FE-002`)** | Hardcoded `mockLogs`. Zero backend calls.                                                                                                                                                                                                                     |
| [Settings.tsx](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/frontend/src/pages/Settings.tsx)       | **NO — STATIC (`T0E-FE-002`)**    | Static form controls not persisted to backend.                                                                                                                                                                                                                |
| [Student.tsx](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/frontend/src/pages/Student.tsx)         | **NO — MOCK DATA (`T0E-FE-002`)** | Hardcoded `mockSessions`. Zero backend calls.                                                                                                                                                                                                                 |

**Honest Impact on Scaler Pilot:**

- For a **controlled 5–10 device technical pilot** operated by engineering/IT admins, device inventory, live heartbeat health, device revocation, and dashboard overview work end-to-end in the UI (`Dashboard` + `Devices`), while policy creation/assignment and enrollment token generation must currently be performed via the authenticated REST API (`curl`/admin scripts) or after wiring `Policies.tsx` and enrollment token UI.
- For **full institutional rollout** (campus operators, non-engineer IT staff), shipping `6` mocked pages in navigation is a **hard release blocker (`T0E-FE-002`)** — mocked pages must either be wired to the real backend APIs or hidden behind feature flags prior to institutional onboarding.

---

## 2. Institutional RBAC & Hierarchy Gap Analysis (`T0E-RBAC-001`)

Inspecting [prisma/seed.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/prisma/seed.ts) and [requirePermission.middleware.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/modules/identity/presentation/middlewares/requirePermission.middleware.ts):

- **Currently Implemented System Roles (4):** `SUPER_ADMIN`, `ORG_ADMIN`, `MEMBER` (default read-only), `STUDENT` (minimal).
- **Missing Institutional Scoped Roles (`T0E-RBAC-001`):** `SITE_ADMIN` (campus-scoped), `GROUP_ADMIN` (lab/cohort-scoped), `DEVICE_ADMIN`, `READ_ONLY_OPERATOR`, `SUPPORT_OPERATOR` are **not yet modeled or enforced at Site/Group scope** — permissions are evaluated at organization scope only.
- **Pilot Impact:** Acceptable for a single-organization 5–10 device IT pilot with 1–2 `ORG_ADMIN`s; **mandatory before multi-campus Scaler institutional rollout**.

---

## 3. Scaler-Specific Operational Checklist

| Capability                                                         | Pilot (`5–10` Lab Devices)                                        | Full Institution (`100–5,000` Devices)                 |
| ------------------------------------------------------------------ | ----------------------------------------------------------------- | ------------------------------------------------------ |
| Multi-tenant Education edition (`ProductEdition.EDUCATION`)        | **READY**                                                         | **READY**                                              |
| Non-UTC `Asia/Kolkata` timezone safety (`T0E-BE-002`)              | **READY (fixed in Tier 0E)**                                      | **READY**                                              |
| Windows Installer / MSI / Intune / GPO packaging                   | **MISSING** (manual CLI/PowerShell install only for pilot)        | **BLOCKER** (signed MSI + code-signing cert required)  |
| Code-signed Windows `veyonix-agent.exe`                            | **MISSING** (SmartScreen / Defender will warn on unsigned binary) | **BLOCKER** (EV/OV Authenticode code-signing required) |
| Full Dashboard UI (Policies, Reports, Enrollment Tokens, Commands) | **PARTIAL** (`Dashboard` + `Devices` live; 6 pages mocked)        | **BLOCKER (`T0E-FE-002`)**                             |
| Site/Group-scoped RBAC (`SITE_ADMIN`, `GROUP_ADMIN`)               | **DEFERRED** (1 `ORG_ADMIN` suffices)                             | **BLOCKER (`T0E-RBAC-001`)**                           |
| Offline resilience + reconnect catch-up                            | **IMPLEMENTED (Windows VM test `BLOCKED`)**                       | **Requires Windows VM + 15m soak verification**        |
| Device replacement / decommission / revocation runbook             | **READY** (`Revoke` button + API + WS termination)                | **READY** (add bulk CSV/Intune sync for scale)         |
