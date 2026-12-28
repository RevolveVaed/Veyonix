# 09 — Data Privacy, Consent & Institutional Governance Review

**Mission ID:** `VEYONIX-T0E-PRODUCTION-QUALIFICATION`  
**Workstream:** G4 — Institutional Data Privacy, Governance & Compliance Review (India DPDP Act 2023 & Educational Context)

---

## 1. Exact Inventory of Collected Data (Verified Against Source Code)

To prevent unsubstantiated claims, every telemetry collector and database model was inspected directly:

| Data Category                                                                                                | Exact Source / Table                                                                                                                                                                                           | Currently Collected?                                      | Sensitivity & Purpose                                                                                                 |
| ------------------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| **Device Inventory & Identity**                                                                              | `devices` (`hostname`, `serialNumber`, `os`, `osVersion`, `architecture`, `lastIp`, `ed25519PublicKey`, `keyFingerprint`)                                                                                      | **YES**                                                   | Low–Moderate; operational endpoint identification and cryptographic authentication.                                   |
| **Host Resource Metrics**                                                                                    | `telemetry_host_metrics` + [collector.rs](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/agent/crates/telemetry/src/collector.rs) (`cpuPercent`, `memoryUsedMb`, `memoryTotalMb`, `diskFreeGb`, `uptimeSecs`) | **YES**                                                   | Low (non-personal operational telemetry); hardware health and capacity planning.                                      |
| **Activity / Enforcement Events**                                                                            | `telemetry_activity_events` (`eventType`, `action`, `target`, `payload`)                                                                                                                                       | **SCHEMA/API READY; AGENT NOT YET EMITTING BROWSER URLs** | **Moderate–High when enabled** (domain/URL targets & application names can reveal personal browsing/learning habits). |
| **User / Admin Identity**                                                                                    | `users`, `sessions`, `audit_logs` (`email`, `firstName`, `lastName`, Argon2id `passwordHash`, `ipAddress`, `userAgent`)                                                                                        | **YES**                                                   | Personal data (`PII`); required for admin authentication and non-repudiable audit trail.                              |
| **Intrusive Surveillance (Keystrokes, Screenshots, Webcam, Microphone, File Contents, TLS MITM Decryption)** | Audited across all 18 Rust crates & backend                                                                                                                                                                    | **NO — ABSENT FROM CODEBASE**                             | Explicitly **excluded** from Veyonix's architecture; MUST remain prohibited for institutional trust.                  |

---

## 2. India DPDP Act (2023) & Institutional Governance Controls

For an Indian educational institution (e.g., Scaler School of Technology / Scaler campuses), deploying endpoint management on **institution-owned lab/loaner Windows laptops** vs **BYOD student laptops** carries distinct legal and governance requirements:

1. **Device Ownership Scope (Mandatory Pilot Policy):**
   - **Controlled Pilot (`5–10` devices):** MUST enroll **institution-owned test/lab Windows machines ONLY** — zero personal student BYOD devices and zero real student accounts during pilot qualification.
   - **BYOD Restriction:** Veyonix's `LocalSystem` agent modifies `HKLM\...\USBSTOR` and `%SystemRoot%\System32\drivers\etc\hosts` and can terminate processes. It should **never** be deployed silently on student-owned personal laptops without explicit written consent, clear opt-out/uninstall disclosure, and Data Fiduciary governance approval.
2. **Notice & Transparency (DPDP Act Section 5):**
   - Provide an itemized plain-language notice to every managed endpoint user before activation specifying: what is collected (device metadata, host CPU/RAM, and if enabled, policy enforcement block events), what is **never** collected (keystrokes, screens, camera, personal files), retention periods, and the institutional Grievance Officer / IT Admin contact.
3. **Data Minimization & Retention Limits:**
   - **Implemented:** `TELEMETRY_DEDUP_RETENTION_DAYS=45` (`veyonix_cleanup_expired_records` via `veyonix_maintenance` with 24h cutoff floor and bounded batches).
   - **Gap to Implement Before Full Rollout (`T0E-PRIV-001`):**
     - Partition drop / archive schedule for `telemetry_activity_events` and `telemetry_host_metrics` (recommended default: **30 days** hot activity logs, **90 days** host metrics, **365 days** admin `audit_logs`).
     - Domain-only truncation option (strip URL query strings & path parameters before storing `target` in `telemetry_activity_events` so OAuth tokens, search queries, or student identifiers in URLs are never persisted!).
     - Self-service / admin API for **Data Principal erasure & export** (purge all `telemetry_activity_events` + `device_assignments` for a graduated/offboarded student or decommissioned device).
4. **Access Governance & Auditability:**
   - **Implemented:** Every admin action (`DEVICE_ENROLLED`, `DEVICE_REVOKED`, `POLICY_*`, `COMMAND_ISSUED`, `ROLE_ASSIGNED`, `INVITATION_CREATED`) writes to PostgreSQL `audit_logs` under strict multi-tenant RLS (`FORCE ROW LEVEL SECURITY` on `veyonix_runtime`).
   - **Gap Before Full Rollout:** Implement read-access audit logging for `telemetry_activity_events` queries (so any administrator inspecting a specific device's activity log creates an immutable audit record) and enforce Site/Group RBAC (`T0E-RBAC-001`).

---

## 3. Pre-Pilot Governance Gate Sign-Off

| Governance Requirement                                                                     | Pilot Status (5–10 Test Devices)                                 | Full Institutional Status                      |
| ------------------------------------------------------------------------------------------ | ---------------------------------------------------------------- | ---------------------------------------------- |
| Institution-owned test devices only (no real students)                                     | **MANDATORY PILOT RULE**                                         | Institutional device ownership policy required |
| No keylogging, screenshots, camera, or TLS MITM                                            | **VERIFIED ABSENT**                                              | **VERIFIED ABSENT**                            |
| Multi-tenant DB-enforced RLS (`veyonix_runtime`)                                           | **VERIFIED**                                                     | **VERIFIED**                                   |
| Admin action audit trail (`audit_logs`)                                                    | **VERIFIED**                                                     | **VERIFIED**                                   |
| Automated telemetry partition retention drop & URL query-string stripping (`T0E-PRIV-001`) | Acceptable to defer for 14-day pilot (manual wipe on pilot exit) | **REQUIRED BEFORE INSTITUTIONAL ROLLOUT**      |
| Telemetry read-access audit log + Data Principal deletion workflow                         | Deferred for test-only pilot                                     | **REQUIRED BEFORE INSTITUTIONAL ROLLOUT**      |
