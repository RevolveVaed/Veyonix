# 02 — Independent Hierarchical RBAC & PostgreSQL RLS Security Audit

**Workstream:** A — Independent Hierarchical RBAC Security Audit  
**Status:** **`PASS` (5 P0/P1 Scope-Escape & TOCTOU Defects Discovered, Remediated & Adversarially E2E Verified)**

---

## 1. Audited Authorization Decision Flow

```text
HTTP Request
  ├── 1. authenticate.middleware.ts (JWT verify + fail-closed Redis session validity)
  ├── 2. requireOrgScope(param) (JWT orgId === route orgId unless DB-verified SUPER_ADMIN)
  ├── 3. requirePermission(perm, param)
  │        ├── Fail-closed Redis probe (HTTP 503 if Redis unreachable)
  │        └── Authoritative DB HierarchicalAuthorizationService.getUserScopeSummary()
  │              ├── Checks membership.isActive && user.isActive && !user.deletedAt && org.isActive
  │              ├── Excludes SITE_ADMIN/GROUP_ADMIN/DEVICE_OPERATOR from legacy org-wide UserRole
  │              ├── Evaluates explicit org-level DENY first
  │              └── Admits org ALLOW or matching scoped ALLOW to controller-level scope gate
  ├── 4. Controller / Service inside PostgreSQL withOrgContextForOrg(prisma, orgId)
  │        ├── SET LOCAL app.scope_mode='ORG', app.tenant_id, app.organization_id
  │        ├── FORCE ROW LEVEL SECURITY enforced under veyonix_runtime (NOSUPERUSER, NOBYPASSRLS)
  │        └── HierarchicalAuthorizationService.assertAccess() / buildDeviceScopeFilter()
  │              ├── Downward-only inheritance: ORG -> SITE -> GROUP -> DEVICE
  │              └── Explicit DENY at ANY matching scope overrides ALLOW unconditionally
  └── 5. Background Workers / WebSocket Gateway
           ├── WS /ws/v1/agent: Ed25519 JWT + fail-closed Redis revocation + DEVICE RLS
           └── BullMQ workers: resolveDeviceScope() verifies job orgId === DB device.organizationId
```

---

## 2. Adversarial Findings Discovered & Remediated

### `T0G-SEC-001` (P1) — Scoped Admin Information Leakage in `OrganizationsController.ts`

- **Root Cause:** `requirePermission` admitted `SITE_ADMIN`/`GROUP_ADMIN` onto `/dashboard-stats`, `/audit-logs`, `/sites`, `/groups`, and org-management routes without narrowing query results or asserting `ORGANIZATION` scope.
- **Impact:** A Site 1 admin could read Site 2's audit logs, org-wide 24h telemetry counts, sibling Sites/Groups, and org-wide `/scoped-roles`.
- **Remediation:**
  - Enforced `ORGANIZATION`-level `assertAccess` in `update`, `createInvitation`, `inviteUser`, `assignRole`, `listMembers`, `listScopedRoles`.
  - Scoped `getDashboardStats` (`telemetry24h`, `auditLogs`, `compiledPolicies`, `sitesCount`, `groupsCount`), `listAuditLogs`, `listSites`, and `listGroups` strictly to the caller's authorized Site/Group/Device hierarchy when caller lacks org-wide permission.
- **Verification:** [Tier0GReleaseQualification.e2e.test.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/tests/e2e/security/Tier0GReleaseQualification.e2e.test.ts) confirms Site 1 admin receives only `[site1Id]` from `/sites`, `[group1Id]` from `/groups`, zero Device 2 audit logs from `/audit-logs`, and `403` on `/scoped-roles`.

### `T0G-SEC-002` (P0) — Explicit `DENY` Bypass, Cross-Site Token Smuggling & Unassigned Detach in `AdminDevicesController.ts`

- **Root Cause:**
  1. `issueCommand` (lines 680–697) fell back to `devices.manage` whenever `canAccess('commands.execute')` returned `allowed: false` — even when `reason === 'EXPLICIT_DEVICE_DENY'`, allowing a `SITE_ADMIN` with an explicit `DENY` on `commands.execute` (via `SUPPORT_OPERATOR`) to execute commands anyway!
  2. `generateToken` (lines 183–196) accepted `{ groupId, siteId }` without checking `grp.siteId === siteId`, allowing a Group 1 admin to smuggle a cross-site binding into Site 2.
  3. `updateHierarchy` (line 480) skipped target scope checks when `dto.siteId === null`, allowing a `SITE_ADMIN` to detach a managed device into org-wide unassigned state.
  4. `getDevice` returned `recentActivity` from `telemetry_activity_events` without defense-in-depth sanitization or `TELEMETRY_READ_AUDITED`.
- **Remediation:** Explicit `DENY` (`reason.startsWith('EXPLICIT_')`) immediately throws `ForbiddenError` without fallback; `generateToken` validates `grp.siteId === siteId` and site scope; `siteId: null` asserts `ORGANIZATION`-level `devices.manage`; `getDevice` sanitizes activity and logs `TELEMETRY_READ_AUDITED`.
- **Verification:** Adversarial E2E confirms `403` on explicit `commands.execute` `DENY`, `403` on `{ groupId: group1Id, siteId: site2Id }` token smuggling, and `403` on `siteId: null` detach by Site 1 admin.

### `T0G-SEC-003` (P1) — Cross-Device Command Data Leak via Org-Wide `idempotencyKey`

- **Root Cause:** `issueCommand` deduplicated on `(organizationId, idempotencyKey)` without verifying `existing.deviceId === device.id`, allowing a Site 1 admin guessing/reusing Site 2's idempotency key to retrieve Site 2's command object & result payload.
- **Remediation:** Added strict `if (existing.deviceId !== device.id)` check throwing HTTP **`409 IDEMPOTENCY_KEY_CONFLICT`**.
- **Verification:** Adversarial E2E confirms Site 1 admin reusing Site 2's `idempotencyKey` on Device 1 receives `409`.

### `T0G-SEC-004` (P1) — TOCTOU Stale Legacy-Role Cache Window & Deactivated User Check

- **Root Cause:** `getUserScopeSummary` did not check `user.isActive && !user.deletedAt` or `organization.isActive && !organization.deletedAt`; `requirePermission.middleware.ts` evaluated `hasPermission` from 300s Redis-cached `permissions` before DB `summary`, allowing a revoked legacy `UserRole` to remain valid up to 5 minutes.
- **Remediation:** `getUserScopeSummary` now checks active/non-deleted status on `membership`, `user`, and `organization`; `requirePermission.middleware.ts` still probes Redis first (preserving fail-closed `503` on Redis outage) and computes `hasPermission` authoritatively from DB `summary`.
- **Verification:** Adversarial E2E deletes a logged-in admin's legacy `UserRole` directly in PostgreSQL without flushing Redis → next request returns `403` in `0ms`.

### `T0G-SEC-005` (P0) — `GROUP_ADMIN` Tampering with Organization-Wide Security Policies

- **Root Cause:** `AdminPolicyController` `updatePolicy`, `createVersion`, and `deletePolicy` relied solely on route-level `requirePermission('policies.manage')`, permitting a single-group `GROUP_ADMIN` to overwrite, disable, or delete an `ORGANIZATION`-assigned policy and recompile policies across the entire fleet.
- **Remediation:** Added `assertCanMutatePolicy` verifying either `ORGANIZATION`-level `policies.manage` or that every active assignment falls inside the caller's authorized scope (and unassigned policies belong to `createdBy === userId`).
- **Verification:** Adversarial E2E proves `GROUP_ADMIN` receives `403` on `PATCH`, `POST /versions`, and `DELETE` against an `ORGANIZATION`-assigned policy.

---

## 3. PostgreSQL RLS & Concurrent Pool Isolation Verification

- Executed direct SQL as `veyonix_runtime` (`rolsuper=f, rolbypassrls=f`):
  - `SELECT count(*) FROM scoped_role_assignments;` (no context) → **`0` rows**.
  - `CREATE TABLE should_fail_ddl (id int);` → **`RUNTIME_DDL_BLOCKED=PASS`** (`permission denied`).
- Executed 10 interleaved concurrent Org A / Org B transactions including deliberate rolled-back exceptions (`Tier0GReleaseQualification.e2e.test.ts` Workstream H): **zero cross-tenant context bleed** across pooled connections.
- Background Workers (`worker-runtime.ts`) and WebSocket Gateway (`gateway.ts`) independently verified: every BullMQ job cross-checks `resolveDeviceScope(prisma, deviceId).organizationId === job.data.organizationId` before entering `withOrgContext`; WS gateway executes inside `DEVICE` RLS scope with periodic revocation + JWT expiry sweeps.
