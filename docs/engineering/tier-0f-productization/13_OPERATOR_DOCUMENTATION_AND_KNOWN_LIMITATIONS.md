# 13 — Operator Documentation, Runbooks & Known Limitations Register

**Audience:** Institutional IT Administrators, Security Operators, DevOps Engineers  
**Scope:** Veyonix Control Plane (Fastify 5 + Prisma 7 + PostgreSQL RLS + Redis 7/8), React 18 Dashboard, and Windows Endpoint Agent

---

## 1. Quickstart Operator Guide

### 1.1 Database Credential Separation (Mandatory)

Veyonix separates database privileges into **three distinct PostgreSQL roles**:

1. **`veyonix` (Migration Owner):** Used **only** by the one-shot `migrator` container (`PROCESS_ROLE=migration`) during `prisma migrate deploy` and initial seeding. **Never** pass `DATABASE_URL` with owner credentials into API or Worker runtime containers.
2. **`veyonix_runtime` (`NOSUPERUSER`, `NOBYPASSRLS`):** Passed as `DATABASE_RUNTIME_URL` to API and Worker containers with `RLS_ENFORCE_RUNTIME_ROLE=true`. Every organization-scoped query runs inside `withOrgContext` / `withOrgContextForOrg`.
3. **`veyonix_maintenance`:** Passed as `DATABASE_MAINTENANCE_URL` exclusively to maintenance jobs that call `veyonix_ensure_telemetry_partitions` and `veyonix_drop_expired_telemetry_partition`.

### 1.2 Day-1 Institutional Onboarding Sequence

1. **Sign In & Verify Org Profile:** Log in as seeded `ORG_ADMIN` and inspect **Settings → Organization**.
2. **Create Sites & Device Groups:** Under **Settings → Sites & Groups**, create physical campuses/sites (e.g., `Bengaluru Campus`, timezone `Asia/Kolkata`) and logical device groups (`Lab-101`, `Faculty-Laptops`).
3. **Delegate Least-Privilege Operators:** Under **Settings → Hierarchical RBAC**, assign `SITE_ADMIN` (Site scope), `GROUP_ADMIN` (Group scope), `SUPPORT_OPERATOR`, or `READ_ONLY_OPERATOR`. Use explicit `DENY` assignments to exclude sensitive machines (e.g., exam proctoring servers) from broad Site grants.
4. **Configure Privacy Retention & Legal Holds:** Under **Settings → Data Privacy**, set institutional retention windows per category (`TELEMETRY_ACTIVITY`, `TELEMETRY_HOST_METRICS`, `DEVICE_COMMANDS`, `AUDIT_LOGS`, `EXPORT_ARTIFACTS`) and enable `Legal Hold` during incident investigations.
5. **Generate Pre-Bound Enrollment Tokens:** Under **Devices → Generate Enrollment Token**, bind tokens to the target Site and Group with tight `maxUses` and expiry.
6. **Deploy Signed Windows MSI:** Once signed via `apps/agent/installer/windows/build-and-sign-msi.ps1 -RequireSigning`, deploy silently through Intune/GPO:
   ```powershell
   msiexec /i VeyonixAgent-0.2.0-x64.msi /qn /l*v C:\Windows\Temp\veyonix-install.log `
     CONTROL_PLANE_URL="https://control.institution.edu" `
     ENROLLMENT_TOKEN="<token>"
   ```
7. **Author, Preview & Roll Out Policies:** Under **Policies**, author policies, run **Effective Policy Preview** against a canary device to inspect exact compiled JSON and SHA-256 hash, then assign to Group/Site/Org.
8. **Monitor, Audit & Export:** Use **Dashboard** and **Agents** for real-time health (`<=5m` Healthy / `5–15m` Degraded / `>15m` Offline), **Agent Detail** for capability-aware C2 commands and emergency **Revoke**, and **Reports** for sanitized telemetry review, audit logs, and scoped privacy exports.

---

## 2. Known Limitations Register (Honest Product Boundaries)

| ID        | Area                                          | Current Limitation                                                                                                                                                                                                                 | Operator Mitigation / Roadmap                                                                                                                                                                 |
| --------- | --------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **KL-01** | **C2 Quarantine & Shutdown**                  | `QUARANTINE_DEVICE`, `SHUTDOWN_AGENT`, `REFRESH_CERTIFICATE`, and `UPDATE_CONFIGURATION` are intentionally fail-closed (`422 UNSUPPORTED_CAPABILITY`, disabled in UI).                                                             | Use **Revoke Device** (`POST /revoke`) for immediate control-plane disconnect; kernel WFP quarantine requires a signed Windows filter driver + out-of-band recovery channel.                  |
| **KL-02** | **DNS-over-HTTPS (DoH) & Hosts Filtering**    | Website enforcement currently uses Defender-safe `hosts` replacement (`MoveFileExW` retry). Browsers configured with unmanaged DoH can bypass `hosts`.                                                                             | Pair with institutional GPO/Intune browser policy disabling unmanaged DoH until Phase 7 WFP kernel driver ships.                                                                              |
| **KL-03** | **Windows Native Runtime & MSI Signing**      | WiX v4 MSI manifest, PowerShell Authenticode script, and Rust `updater.rs` are complete and cross-checked, but have not yet executed on a live Windows 10/11 VM or with an institutional EV/OV code-signing certificate.           | Complete `EXT-04` and `EXT-05` before distributing MSI to pilot laptops.                                                                                                                      |
| **KL-04** | **Backup Erasure Boundary**                   | Subject erasure deletes live PostgreSQL rows immediately, while encrypted point-in-time backups expire automatically at the end of the backup retention window rather than being rewritten in place.                               | Document backup expiry window (e.g., 30 days) in institutional privacy notice (`backupExpiryNote` is recorded on every erasure request).                                                      |
| **KL-05** | **Legal Compliance vs Technical Controls**    | Veyonix provides URL/secret sanitization, read auditing, retention automation, legal hold, scoped export, and idempotent erasure, which **support** India DPDP Act 2023 obligations but do **not** constitute legal certification. | Require institutional legal counsel and DPO review prior to onboarding student/employee personal devices.                                                                                     |
| **KL-06** | **Shared Monthly Telemetry Partition Drops**  | `veyonix_drop_expired_telemetry_partition` refuses whole-partition `DROP TABLE` if **any** organization in that month has a legal hold or unexpired retention policy.                                                              | Per-organization retention is enforced via bounded RLS-scoped deletes (`POST /privacy/retention/run`); whole-partition drop acts as an automated cold-storage reclaimer once all orgs expire. |
| **KL-07** | **Moderate Transitive Prod Advisories (`3`)** | `0` critical and `0` high production advisories remain; `3` moderate transitive advisories remain in `pnpm audit --prod`.                                                                                                          | Track upstream releases in routine maintenance windows without forced major-version churn.                                                                                                    |
| **KL-08** | **Browser-Engine Frontend E2E**               | Frontend has `12/12` React SSR/runtime verification tests and `0` mock pages, but no headless Chromium/Playwright click-through suite yet.                                                                                         | Add Playwright E2E once staging Docker environment is live.                                                                                                                                   |
