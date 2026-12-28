# 03 — Hierarchical RBAC Architecture & Verification (`T0E-RBAC-001` Closure)

**Workstream:** B — Hierarchical RBAC & Multi-Tenant Authorization  
**Status:** **`PASS` (Implemented, Migrated, Seeded & Adversarially E2E Verified)**

---

## 1. Scope Hierarchy & Precedence Model

Veyonix enforces a four-level authorization hierarchy anchored inside each organization:

```text
Organization  ──▶  Site  ──▶  DeviceGroup  ──▶  Device
```

### Core Security Invariants

1. **Single-Tenant Hard Boundary:** Every query executes inside PostgreSQL `withOrgContext` / `withOrgContextForOrg` with `FORCE ROW LEVEL SECURITY` enabled on `scoped_role_assignments`, `sites`, `device_groups`, `devices`, `policies`, and telemetry partitions under least-privilege `veyonix_runtime`.
2. **Downward-Only Inheritance:** An `ALLOW` grant at `ORGANIZATION` covers its `SITE`s, `GROUP`s, and `DEVICE`s; a `SITE` grant covers groups and devices assigned to that site; a `GROUP` grant covers devices in that group. Scope grants **never** escalate upward or sideways to unassigned devices or sibling sites/groups.
3. **Explicit `DENY` Precedence:** An active `RbacAssignmentEffect.DENY` assignment at any matching scope (e.g., `DEVICE`) overrides any `ALLOW` grant at `ORGANIZATION`, `SITE`, or `GROUP` (except platform `SUPER_ADMIN`).
4. **Database-Enforced Scope Integrity:** Migration 11 ([migration.sql](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/prisma/migrations/20261222020000_tier0f_hierarchical_rbac_and_privacy/migration.sql)) installs trigger `veyonix_validate_scoped_role_assignment()` on `scoped_role_assignments`, guaranteeing at the PostgreSQL layer that `scopeId` belongs to the exact same `organizationId` (for `ORGANIZATION`, `SITE`, `GROUP`, or `DEVICE`) and cannot reference another tenant's entity.
5. **Immediate Revocation & Reassignment Effect:** Revoking a `ScopedRoleAssignment` sets `revokedAt`/`revokedBy`, invalidates Redis permission cache, and writes `SCOPE_ROLE_REVOKED`. Reassigning a device's Site or Groups via `PATCH /api/v1/organizations/:orgId/devices/:deviceId/hierarchy` takes effect immediately on the next authorization check because device scope membership is resolved from PostgreSQL.

---

## 2. System Role & Permission Matrix (`prisma/seed.ts`)

| System Role              | Priority | Typical Scope                 | Key Granted Permissions                                                                                                                                                             | Explicit Restrictions                                                             |
| ------------------------ | -------: | ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------- |
| `SUPER_ADMIN`            |   `1000` | Platform                      | All 22 permissions                                                                                                                                                                  | Platform-wide superuser only                                                      |
| `ORG_ADMIN`              |    `800` | `ORGANIZATION`                | All 22 org permissions (`users.*`, `roles.*`, `organizations.*`, `sites.*`, `groups.*`, `devices.*`, `commands.execute`, `policies.*`, `analytics.read`, `audit.read`, `privacy.*`) | Strictly bounded to own `organizationId`                                          |
| `SITE_ADMIN`             |    `600` | `SITE`                        | `organizations.read`, `sites.read`, `groups.read/manage`, `devices.read/manage`, `commands.execute`, `policies.read/manage`, `analytics.read`, `audit.read`, `privacy.read/export`  | Cannot access other Sites, Unassigned Devices, or org-wide exports/erasures/roles |
| `GROUP_ADMIN`            |    `500` | `GROUP`                       | `organizations.read`, `sites.read`, `groups.read`, `devices.read/manage`, `commands.execute`, `policies.read/manage`, `analytics.read`                                              | Bounded strictly to assigned `DeviceGroup`(s)                                     |
| `DEVICE_OPERATOR`        |    `400` | `SITE`/`GROUP`/`DEVICE`       | `organizations.read`, `devices.read/manage`, `commands.execute`                                                                                                                     | Operational device management & commands only; no policy/privacy/role admin       |
| `SUPPORT_OPERATOR`       |    `300` | `SITE`/`GROUP`/`DEVICE`       | `organizations.read`, `sites.read`, `groups.read`, `devices.read`, `commands.execute`, `analytics.read`                                                                             | Diagnostic & support commands; cannot revoke devices or edit policies             |
| `READ_ONLY_OPERATOR`     |    `200` | `ORGANIZATION`/`SITE`/`GROUP` | `organizations.read`, `sites.read`, `groups.read`, `devices.read`, `policies.read`, `analytics.read`, `audit.read`, `privacy.read`                                                  | Zero mutating permissions (`403` on commands, revocations, edits)                 |
| `ORG_MEMBER` / `STUDENT` |    `100` | Self                          | `organizations.read`, `devices.read` (self-assigned via `/me`)                                                                                                                      | Cannot browse fleet or perform administrative actions                             |

---

## 3. Centralized Enforcement Architecture

- **Core Service:** [HierarchicalAuthorizationService.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/modules/identity/application/services/HierarchicalAuthorizationService.ts) exposes `checkAccess`, `assertAccess`, `buildDeviceScopeFilter`, `getUserScopeSummary`, `assignScopedRole`, and `revokeScopedRole`.
- **Middleware:** [requirePermission.middleware.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/modules/identity/presentation/middlewares/requirePermission.middleware.ts) evaluates both legacy org-level `UserRole` and `ScopedRoleAssignment` grants so scoped admins (`SITE_ADMIN`, `GROUP_ADMIN`) pass route entry guards while controller-level `assertAccess` / `buildDeviceScopeFilter` enforces exact target-resource boundaries.
- **Wired Controllers:**
  - [AdminDevicesController.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/modules/devices/presentation/controllers/AdminDevicesController.ts): filtered listing, single-device read, hierarchy update, enrollment token generation, command dispatch, command listing, device revocation.
  - [AdminPolicyController.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/modules/policies/presentation/controllers/AdminPolicyController.ts): scoped assignment verification & effective-policy preview authorization.
  - [OrganizationsController.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/modules/organizations/presentation/controllers/OrganizationsController.ts): Sites, Groups, Roles, Scoped-Role Assignments (`GET/POST/DELETE`), Dashboard stats, Audit logs.
  - [PrivacyGovernanceService.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/modules/privacy/application/PrivacyGovernanceService.ts): scopes privacy exports (`ORGANIZATION` requires org-wide `privacy.export`; `DEVICE` checks device-level `privacy.export`).
  - [UsersController.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/modules/identity/presentation/controllers/UsersController.ts): `/api/v1/users/me` returns live `scopeSummary` and `assignedDevices`.

---

## 4. Adversarial E2E Verification Results

Verified in [Tier0FProductization.e2e.test.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/tests/e2e/security/Tier0FProductization.e2e.test.ts) under `RLS_ENFORCE_RUNTIME_ROLE=true` (`veyonix_runtime`):

1. `SITE_ADMIN` (Site 1) lists **only** Device 1 (`[device1Id]`); `GET` Device 1 = `200`; `GET` Device 2 (Site 2) = **`403`**; `POST` command on Device 3 (Unassigned) = **`403`**.
2. `GROUP_ADMIN` (Group 1) lists **only** Device 1; `POST` command on Device 2 = **`403`**.
3. `READ_ONLY_OPERATOR` reads devices (`200`), blocked on command dispatch (**`403`**).
4. Explicit `DENY` override on Device 1 blocks `SITE_ADMIN` (**`403`**) despite active Site 1 `ALLOW`; revoking the `DENY` immediately restores `201` command dispatch.
5. Removing Device 1 from Group 1 (`PATCH /hierarchy`) immediately causes `GROUP_ADMIN` reads to return **`403`**.
6. `GET /api/v1/users/me` returns `scopeSummary.effectiveScopeLevel === 'SITE'` with exact `site1Id` grant.
7. Cross-organization Org B admin receives **`403`** on Org A `/sites`, `/scoped-roles`, `/privacy/retention-policies`, `/analytics/events`, and `/privacy/exports/:id/download`.
8. Audit ledger records `SCOPE_ROLE_ASSIGNED` and `SCOPE_ROLE_REVOKED`.
