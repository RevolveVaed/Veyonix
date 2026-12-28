# 04 — Privacy Sanitization, Export, Erasure & Retention Lifecycle Audit

**Workstream:** C — Privacy Sanitization & Data Lifecycle Audit  
**Status:** **`PASS` (Technical Controls — 1 Critical P0 Export Leak + 1 High Sanitizer Bypass + Lifecycle Hardening Remediated & Verified)**  
**Institutional Legal Notice:** Technical controls below support India DPDP Act 2023 and institutional privacy governance, but **do not constitute legal certification**. Institutional privacy notices, consent records, and DPO sign-off remain `BLOCKED` external governance gates.

---

## 1. Independent Findings Discovered & Remediated

### `T0G-SEC-006` (P1) — `TelemetrySanitizer.ts` Regex State Bug & Bypass Vectors

- **Vulnerabilities Discovered:**
  1. **RegExp `/g` `lastIndex` State Bug:** `JWT_LIKE_REGEX` had `/g` and was invoked via `JWT_LIKE_REGEX.test(seg)` inside `sanitizeTelemetryUrl`, mutating `lastIndex` and leaking every second consecutive JWT path segment (`/sso/<jwt1>/<jwt2>`) verbatim!
  2. **Percent-Encoded & Double-Encoded Query Smuggling:** URLs containing `%3Ftoken%3Dsecret` or `%253Fcode%253Dsecret` in the path bypassed WHATWG `parsed.search` and persisted raw encoded secrets.
  3. **Unsafe/PII Schemes & Protocol-Relative URLs:** `vbscript:`, `blob:`, `file:`, `mailto:`, `tel:` were not blocked; `//host/path?secret=1` was inconsistently handled.
  4. **Prototype Pollution & Case-Sensitive URL Keys:** `__proto__`, `constructor`, and `prototype` keys were not stripped; `key === 'url' || key === 'referer'` missed `Referer`, `URL`, `Location`, `redirect_uri`; `pan`, `x-auth`, `credential`, `access_key` were missed.
- **Remediation ([TelemetrySanitizer.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/modules/privacy/domain/TelemetrySanitizer.ts)):** Separated non-global `JWT_LIKE_TEST_REGEX` from `JWT_LIKE_REPLACE_REGEX`; added up-to-2-pass segment decoding stripping smuggled `?`/`#`; blocked all 7 unsafe/PII schemes; handled protocol-relative URLs; stripped unpaired UTF-16 surrogates & NUL bytes; dropped prototype-pollution keys; normalized URL & sensitive keys case-insensitively.
- **Regression Proof:** [Tier0GSecurityHardening.test.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/tests/unit/security/Tier0GSecurityHardening.test.ts) (`4/4` unit tests passing).

### `T0G-SEC-007` (P0) — `USER` Export Leaked Entire Organization Telemetry + Lifecycle Hardening

- **Vulnerabilities Discovered:**
  1. **Critical P0 Data Leak:** In `PrivacyGovernanceService.createExport`, `const deviceFilterId = input.subjectType === 'DEVICE' ? input.subjectId : null;` caused `subjectType === 'USER'` to set `deviceFilterId = null`, querying **EVERY device's telemetry and commands in the entire organization** and packaging them into a single user's export file!
  2. **Scoped Request Leakage & Internal Path Exposure:** `PrivacyController.listRequests` returned org-wide `privacy_data_requests` (including internal server `artifactPath`) to `SITE_ADMIN` callers.
  3. **Retention Scope & Export Download Hardening:** `upsertRetentionPolicy`/`runRetention` did not assert `ORGANIZATION`-level `privacy.retention.manage`; `downloadExport` did not validate `artifactPath` prefix (`privacy-exports/<orgId>/`) or log `TELEMETRY_READ_AUDITED`.
  4. **Stale Redis Sessions After `USER` Erasure:** `executeErasure` revoked PostgreSQL sessions but did not evict active `session:<id>` and `permissions:<userId>:<orgId>` keys from Redis, leaving erased users' JWTs accepted until TTL expiry.
- **Remediation ([PrivacyGovernanceService.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/modules/privacy/application/PrivacyGovernanceService.ts), [PrivacyController.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/modules/privacy/presentation/controllers/PrivacyController.ts)):**
  - `USER` export now resolves strictly `deviceAssignment.findMany({ where: { organizationId, userId } })` and filters `telemetry_activity_events`, `telemetry_host_metrics`, and `device_commands` by `deviceId = ANY(targetDeviceIds)` (returning `[]` when user has 0 assigned devices).
  - `listRequests` filters by caller's authorized scope and strips `artifactPath` (exposing `hasArtifact: boolean`).
  - `upsertRetentionPolicy` & `runRetention` assert `ORGANIZATION`-level `privacy.retention.manage`.
  - `downloadExport` enforces `privacy-exports/${orgId}/` prefix + no `..`, enforces `expiresAt` with automatic purge on expiry, and logs `TELEMETRY_READ_AUDITED`.
  - `USER` erasure evicts all revoked `session:<id>`, `user:sessions:<userId>`, and `permissions:<userId>:<orgId>` keys from Redis immediately.
- **Regression Proof:** [Tier0GReleaseQualification.e2e.test.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/tests/e2e/security/Tier0GReleaseQualification.e2e.test.ts) proves:
  - `USER` export includes ONLY assigned Device 2 telemetry and **ZERO** Device 1 telemetry.
  - `SITE_ADMIN` `/privacy/requests` excludes Org/User requests and omits `artifactPath`.
  - Backdated expired export returns **`403`** and purges artifact on download.
  - `USER` erasure immediately causes erased user's active JWT to return **`401`** on `/api/v1/users/me`.

---

## 2. Verified Data Inventory & Backup Boundary

| Data Category              | Storage                      | Tenant Boundary             | Erasure Handling                                                 | Backup Boundary                                       |
| -------------------------- | ---------------------------- | --------------------------- | ---------------------------------------------------------------- | ----------------------------------------------------- |
| `TELEMETRY_ACTIVITY`       | Partitioned PG (`FORCE RLS`) | `organizationId`            | Deleted immediately (unless legal hold → `409`)                  | Immutable PITR WAL/snapshots expire per backup window |
| `TELEMETRY_HOST_METRICS`   | Partitioned PG (`FORCE RLS`) | `organizationId`            | Deleted immediately (unless legal hold → `409`)                  | Expires per backup retention window                   |
| `DEVICE_COMMANDS`          | PG (`FORCE RLS`)             | `organizationId`            | Deleted immediately for erased device                            | Expires per backup retention window                   |
| `SESSIONS` / `PERMISSIONS` | PG + Redis                   | `organizationId` / `userId` | Revoked in PG + evicted in Redis immediately                     | N/A (ephemeral Redis + expired PG sessions)           |
| `EXPORT_ARTIFACTS`         | Non-public `StorageProvider` | `privacy-exports/<orgId>/`  | Purged on subject erasure, 24h expiry, or retention run          | Never placed in public buckets                        |
| `AUDIT_LOGS`               | PG (`FORCE RLS`)             | `organizationId`            | Preserved for accountability (maintenance-only purge per policy) | Retained per institutional audit policy               |
