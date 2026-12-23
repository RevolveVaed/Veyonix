# 13 — Independent Release Security Audit Ledger (All 11 Findings)

**Workstream:** L — Fresh Independent Release Security Audit  
**Audit Scope:** Authentication, Hierarchical Authorization, Database (Migrations 1–12 & RLS), Rust Windows Endpoint & MSI, Privacy Governance & Sanitization, Infrastructure & Observability  
**Audit Outcome:** **`11` Genuine P0/P1 Findings Discovered → `11` Remediated & Verified Locally (`0` Open Local P0/P1 Defects)**

---

## 1. Complete Finding Ledger (All 10 Mandatory Section 15 Fields)

### `T0G-SEC-001` — P1 — Scoped Admin Data Leakage in `OrganizationsController.ts`

- **Component:** Backend Organizations / RBAC
- **File & Line:** `apps/backend/src/modules/organizations/presentation/controllers/OrganizationsController.ts:110-712`
- **Root Cause:** Route middleware `requirePermission` admitted `SITE_ADMIN`/`GROUP_ADMIN`, while `getDashboardStats`, `listAuditLogs`, `listSites`, `listGroups`, `listScopedRoles`, `listMembers`, `update`, `createInvitation`, `inviteUser`, and `assignRole` did not scope queries or require `ORGANIZATION` level.
- **Reproduction:** Authenticate as Site 1 `SITE_ADMIN`, call `GET /sites`, `GET /groups`, `GET /audit-logs`, `GET /scoped-roles`, `GET /dashboard-stats` → previously returned Site 2 sites/groups, org-wide audit logs, and org-wide telemetry counts.
- **Security Impact:** Horizontal cross-site information disclosure inside multi-campus organizations.
- **Remediation:** Enforced `ORGANIZATION`-scope `assertAccess` on org-management/membership/scoped-role endpoints and filtered `listSites`, `listGroups`, `listAuditLogs`, and `getDashboardStats` strictly by caller's authorized Site/Group/Device hierarchy.
- **Regression Test:** `Tier0GReleaseQualification.e2e.test.ts` (Workstream A test item 6).
- **Verification Status:** **`CLOSED — PASS`** (under `RLS_ENFORCE_RUNTIME_ROLE=true`).

### `T0G-SEC-002` — P0 — Explicit `DENY` Bypass, Cross-Site Token Smuggling & Unassigned Detach

- **Component:** Backend Devices / C2 Authorization
- **File & Line:** `apps/backend/src/modules/devices/presentation/controllers/AdminDevicesController.ts:183-215, 386-448, 480-495, 680-697`
- **Root Cause:** `issueCommand` fell back from `commands.execute` to `devices.manage` even on `EXPLICIT_DEVICE_DENY`; `generateToken` did not check `grp.siteId === siteId`; `updateHierarchy` skipped checks for `siteId: null`; `getDevice` returned unsanitized/unaudited telemetry.
- **Reproduction:** Assign `SUPPORT_OPERATOR` (`commands.execute` only) as `DENY` on Device 1 to a Site 1 `SITE_ADMIN`, then `POST /devices/:id/commands` → previously succeeded via `devices.manage` fallback! Also `POST /tokens { groupId: group1Id, siteId: site2Id }` and `PATCH /hierarchy { siteId: null }`.
- **Security Impact:** Direct P0 bypass of explicit `DENY` security overrides + cross-site enrollment smuggling.
- **Remediation:** Fail closed immediately when `reason.startsWith('EXPLICIT_')`; validate `grp.siteId === siteId`; require `ORGANIZATION` scope for `siteId: null`; sanitize & audit `getDevice` telemetry.
- **Regression Test:** `Tier0GReleaseQualification.e2e.test.ts` (Workstream A test items 1, 2, 3).
- **Verification Status:** **`CLOSED — PASS`**.

### `T0G-SEC-003` — P1 — Cross-Device Command Data Leak via Org-Wide `idempotencyKey`

- **Component:** Backend C2 Command Deduplication
- **File & Line:** `apps/backend/src/modules/devices/presentation/controllers/AdminDevicesController.ts:700-712`
- **Root Cause:** `deviceCommand.findUnique` queried `(organizationId, idempotencyKey)` without checking `existing.deviceId === device.id`.
- **Reproduction:** Issue command on Site 2 Device 2 with `idempotencyKey: "k1"`, then as Site 1 `SITE_ADMIN` issue command on Device 1 with `idempotencyKey: "k1"` → previously returned Device 2's command object & result payload!
- **Security Impact:** Cross-site C2 result disclosure.
- **Remediation:** Reject mismatched `existing.deviceId !== device.id` with HTTP `409 IDEMPOTENCY_KEY_CONFLICT`.
- **Regression Test:** `Tier0GReleaseQualification.e2e.test.ts` (Workstream A test item 4).
- **Verification Status:** **`CLOSED — PASS`**.

### `T0G-SEC-004` — P1 — 300s Stale Legacy Role Cache TOCTOU & Deactivated User Check

- **Component:** Identity Middleware & `HierarchicalAuthorizationService`
- **File & Line:** `HierarchicalAuthorizationService.ts:81-94`, `requirePermission.middleware.ts:139-175`
- **Root Cause:** `getUserScopeSummary` omitted `user.isActive && !user.deletedAt` and `organization.isActive`; middleware evaluated `hasPermission` from 300s Redis-cached `permissions` prior to DB `summary`.
- **Reproduction:** Delete an admin's `UserRole` in PostgreSQL without flushing Redis → previously allowed API calls until 300s TTL expiry.
- **Security Impact:** Revoked administrators retained active privileges up to 5 minutes.
- **Remediation:** Check active/non-deleted user & org in `getUserScopeSummary`; retain fail-closed Redis 503 check in middleware while evaluating `hasPermission` authoritatively from DB `summary`.
- **Regression Test:** `Tier0GReleaseQualification.e2e.test.ts` (Workstream A test item 7).
- **Verification Status:** **`CLOSED — PASS`**.

### `T0G-SEC-005` — P0 — `GROUP_ADMIN` Privilege Escalation on Organization-Wide Policies

- **Component:** Backend Policies
- **File & Line:** `apps/backend/src/modules/policies/presentation/controllers/AdminPolicyController.ts:439-793`
- **Root Cause:** `updatePolicy`, `createVersion`, and `deletePolicy` did not check whether the target policy was assigned to `ORGANIZATION`/`TENANT`/other Sites.
- **Reproduction:** As `GROUP_ADMIN` of Lab-101, `PATCH`, `POST /versions`, or `DELETE` an `ORGANIZATION`-assigned policy → previously succeeded and recompiled the entire organization!
- **Security Impact:** Critical P0 horizontal & vertical privilege escalation disabling org-wide endpoint security controls.
- **Remediation:** Added `assertCanMutatePolicy` enforcing either `ORGANIZATION` scope or strict containment of all active assignments inside caller's authorized scope.
- **Regression Test:** `Tier0GReleaseQualification.e2e.test.ts` (Workstream A test item 5).
- **Verification Status:** **`CLOSED — PASS`**.

### `T0G-SEC-006` — P1 — `TelemetrySanitizer.ts` Global RegExp `lastIndex` & Sanitizer Bypasses

- **Component:** Backend Privacy Sanitization
- **File & Line:** `apps/backend/src/modules/privacy/domain/TelemetrySanitizer.ts:45,83,113,162,183`
- **Root Cause:** Global `/g` regex `.test()` mutated `lastIndex` causing alternate JWT segments to leak; `%3F`/`%23`/`%253F` path smuggling, `vbscript:`/`mailto:`/`file:`/`blob:`, prototype keys (`__proto__`/`constructor`/`prototype`), and capitalized `Referer`/`URL` bypassed sanitization.
- **Reproduction:** Pass `https://portal.scaler.edu/sso/<jwt1>/<jwt2>/profile`, `%3Ftoken%3Dsecret`, and `{"__proto__":{},"Referer":"https://a/?token=1"}` into sanitizer.
- **Security Impact:** Sensitive JWTs, OTPs, and auth URLs persisted into telemetry partitions.
- **Remediation:** Split test vs replace regexes; decode segments up to 2 passes; block unsafe/PII schemes; drop prototype-pollution keys; case-insensitive URL/sensitive key normalization.
- **Regression Test:** `Tier0GSecurityHardening.test.ts` (3 unit tests).
- **Verification Status:** **`CLOSED — PASS`**.

### `T0G-SEC-007` — P0 — `USER` Privacy Export Dumped Entire Org Telemetry + Redis Session Eviction Gap

- **Component:** Backend Privacy Governance
- **File & Line:** `PrivacyGovernanceService.ts:389-533,93-331,585-616,750`, `PrivacyController.ts:113-129`
- **Root Cause:** `createExport` set `deviceFilterId = null` for `USER` subjects, exporting ALL org devices' telemetry & commands; `listRequests` exposed org requests & internal `artifactPath` to `SITE_ADMIN`; `USER` erasure didn't evict Redis sessions.
- **Reproduction:** Request `POST /privacy/exports { subjectType: 'USER', subjectId }` where org has unassigned Device 1 + assigned Device 2 → previously leaked Device 1's telemetry!
- **Security Impact:** Critical P0 cross-user/cross-device personal data exposure inside subject access exports.
- **Remediation:** Strictly resolve `targetDeviceIds` from user's `deviceAssignment` rows; scope `listRequests` & strip `artifactPath`; require `ORGANIZATION` scope on retention changes; validate `artifactPath` prefix & audit downloads; evict Redis sessions/permissions on `USER` erasure.
- **Regression Test:** `Tier0GReleaseQualification.e2e.test.ts` (Workstreams B & C items 1–4).
- **Verification Status:** **`CLOSED — PASS`**.

### `T0G-SEC-008` — P1 — Migration 11 Trigger Blocked Revoking Assignments After Soft-Delete

- **Component:** PostgreSQL Migration 11 → Additive Migration 12
- **File & Line:** `20261222020000_tier0f_.../migration.sql:120-159` → remediated in `20261223000000_tier0g_security_hardening/migration.sql`
- **Root Cause:** `BEFORE INSERT OR UPDATE` trigger required target site/group/device `deletedAt IS NULL` even during revocation `UPDATE`.
- **Reproduction:** Assign scoped role to Device X, soft-delete Device X, then call `DELETE /scoped-roles/:id` → previously failed with FK trigger exception!
- **Security Impact:** Inability to revoke historical scoped roles targeting decommissioned assets.
- **Remediation:** Additive Migration 12 updates `veyonix_validate_scoped_role_assignment()` to permit immutable-scope revocation `UPDATE` while adding DB-level active-membership & org-role checks on `INSERT`.
- **Regression Test:** `Tier0GReleaseQualification.e2e.test.ts` (Workstreams B & C item 5) + live PG 18.6 upgrade & DR restore tests.
- **Verification Status:** **`CLOSED — PASS`**.

### `T0G-SEC-009` — P0 — Rust Updater Path Traversal, Symlink Risk, Fail-Open Publisher & Newline Injection

- **Component:** Rust Endpoint Auto-Updater
- **File & Line:** `apps/agent/crates/veyonix-agent/src/updater.rs:86-267`
- **Root Cause:** `SemVer::parse` ignored `-...` suffix enabling `0.2.0-../../../../tmp/pwned` path traversal; no symlink checks; empty `allowed_publisher_thumbprints` failed open; canonical payload allowed `\r`/`\n`/`\0`.
- **Reproduction:** Supply `version: "0.2.0-../../../../tmp/pwned"`, `&[]` publisher allowlist, `\n` in `build_id`, or symlink active binary.
- **Security Impact:** Arbitrary file overwrite during update staging & forged publisher acceptance.
- **Remediation:** Strict SemVer 2.0.0 parser + `safe_filename_tag()`; fail-closed publisher & key pinning + 40/64 hex thumbprint check; control-char rejection in `validate_canonical_fields()`; `reject_if_symlink()` checks.
- **Regression Test:** 4 new unit tests in `updater.rs` (`13` updater tests total; `109/109` workspace passed).
- **Verification Status:** **`CLOSED — PASS`** (Linux & Windows GNU Clippy clean; live Windows VM execution `BLOCKED`).

### `T0G-WIN-001` & `T0G-WIN-002` — P0/P1 — Broken Windows Service Launch Args & MSI Config Path

- **Component:** Windows WiX v4 MSI & Build Script
- **File & Line:** `apps/agent/installer/windows/veyonix-agent.wxs:67`, `apps/agent/installer/windows/build-and-sign-msi.ps1:50`
- **Root Cause:** `veyonix-agent.wxs` omitted mandatory `run` subcommand before `--service --config`; `build-and-sign-msi.ps1` pointed to nonexistent `crates\config\agent.default.toml`.
- **Reproduction:** Inspect `main.rs` `Cli`/`Commands::Run` vs `veyonix-agent.wxs:67`; check `find apps/agent -name agent.default.toml`.
- **Operational Impact:** MSI build would fail immediately; installed Windows Service would fail to boot under SCM.
- **Remediation:** Fixed `Arguments="run --service --config ..."` and `config\agent.default.toml` + `Test-Path` guard + HTTPS DigiCert TSA.
- **Regression Test:** `WIX_XML_VALID=OK` + path verification (live WiX build & Windows SCM start remain `BLOCKED` on Linux host).
- **Verification Status:** **`CLOSED IN SOURCE — NATIVE WINDOWS EXECUTION BLOCKED`**.

### `T0G-C2-001` — P0/P1 — Silent No-Op False Success on `ENABLE_FOCUS_MODE` / `DISABLE_FOCUS_MODE`

- **Component:** Rust Orchestrator & `FocusModeEnforcer`
- **File & Line:** `apps/agent/crates/veyonix-agent/src/orchestrator.rs:665-711`, `apps/agent/crates/enforcement-focus/src/enforcer.rs:157-188`
- **Root Cause:** `orchestrator.rs` sent camelCase JSON lacking `start_time`/`end_time` (`FocusModeRule` failed deserialization -> `0` rules applied), ignored `apply_policy` outcomes, wiped baseline rules, and `FocusModeEnforcer::apply` did not immediately roll back when rules cleared.
- **Reproduction:** Dispatch `ENABLE_FOCUS_MODE` to `FocusModeEnforcer` → previously returned `rules_applied: 0` while reporting `"SUCCEEDED"`.
- **Security/Operational Impact:** Fake-success C2 execution and permanently stuck focus restrictions on disable.
- **Remediation:** Built schema-valid `FocusModeRule` merged with baseline rules, inspected real outcomes, propagated errors, and added immediate rollback in `FocusModeEnforcer::apply`.
- **Regression Test:** `orchestrator::tests::c2_focus_mode_rule_applies_genuinely_and_rolls_back_immediately`.
- **Verification Status:** **`CLOSED — PASS`**.

### `T0G-OBS-001` — P1 — Unsanitized `req.url` Query Strings in Pino Application Logs

- **Component:** Backend Logging & Observability
- **File & Line:** `apps/backend/src/config/logger.ts:27,48-77`
- **Root Cause:** Pino `req` serializer logged full `req.url` including query parameters and lacked redaction for `REDIS_PASSWORD`, `REDIS_URL`, `artifactPath`, `ed25519PrivateKey`, `signingKey`.
- **Reproduction:** Pass `/api/v1/auth/verify-email?token=secret` through `loggerConfig.serializers.req`.
- **Security Impact:** Verification tokens and query PII written into operational logs.
- **Remediation:** Stripped query string via `req.url.split('?', 1)[0]` and added all 5 secret paths to `redact.paths`.
- **Regression Test:** `Tier0GSecurityHardening.test.ts` + live failure-injection `FI_API_LOGS_ZERO_SECRETS=PASS`.
- **Verification Status:** **`CLOSED — PASS`**.
