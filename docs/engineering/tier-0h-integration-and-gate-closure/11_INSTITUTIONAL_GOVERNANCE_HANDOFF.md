# 11 — Institutional Legal Counsel & DPO Governance Handoff Package (`EXT-09`)

**Workstream:** I — Institutional Governance Preparation  
**Gate ID:** `EXT-09`  
**Status:** **`BLOCKED`** (Awaiting Formal Institutional Legal Counsel & Data Protection Officer Written Sign-Off)  
**Legal Disclaimer:** **Engineering controls documented herein do NOT constitute legal compliance or DPDP Act 2023 certification.** No student onboarding or collection of student endpoint telemetry may commence until institutional legal counsel and the DPO formally approve this package.

---

## 1. Control Classification Legend (Honest Separation of Responsibilities)

| Classification      | Meaning                                                                                       |
| ------------------- | --------------------------------------------------------------------------------------------- |
| **`IMPLEMENTED`**   | Technical control built in code/database and locally verified (`307/307` automated tests)     |
| **`OPERATIONAL`**   | Deployment configuration, secret custody, backup SOP, or operator workflow managed by IT Ops  |
| **`INSTITUTIONAL`** | Policy decision owned by the institution (retention days, acceptable-use policy, pilot scope) |
| **`LEGAL REVIEW`**  | Statutory interpretation, consent wording, lawful basis, and notice text owned by Legal/DPO   |
| **`UNVERIFIED`**    | External infrastructure or organizational obligation not yet executed/audited in staging      |

---

## 2. Complete Institutional Privacy & Governance Inventory (All 17 Mandatory Topics)

### 2.1 Data Inventory, Collection Purpose & Telemetry Categories (`IMPLEMENTED` / `INSTITUTIONAL`)

| Category                                             | Collected Fields                                                                                                | Stated Operational Purpose                                               | Explicitly NOT Collected                                                                                                   |
| ---------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------- |
| **User Identity**                                    | Name, institutional email, Argon2id password hash, verification status, org/site/group role bindings            | Administrator & member authentication and least-privilege authorization  | Personal phone, government IDs (Aadhaar/PAN), biometrics                                                                   |
| **Endpoint Inventory**                               | Hostname, OS/arch, serial number, agent version, Ed25519 public key, site/group assignment, heartbeat timestamp | Fleet health monitoring, zero-trust identity, policy targeting           | Local OS passwords, DPAPI master keys, raw user files                                                                      |
| **Activity Telemetry (`telemetry_activity_events`)** | Sanitized origin/path URL or app identifier, event type, policy action (`ALLOW`/`WARN`/`BLOCK`), UTC timestamp  | Policy enforcement verification & institutional security auditing        | **NO** keystrokes, screenshots, screen recording, webcam/mic, clipboard, URL query strings, URL fragments, or auth headers |
| **Host Posture Metrics (`telemetry_host_metrics`)**  | CPU %, RAM MB, disk free GB, uptime seconds                                                                     | Endpoint operational health diagnostics                                  | Personal behavioral content                                                                                                |
| **C2 Command Ledger (`device_commands`)**            | Command type, sanitized parameters, execution status, timestamps, redacted diagnostics                          | Auditable endpoint administration & recovery                             | Raw credentials, environment variables, private keys                                                                       |
| **Audit Logs (`audit_logs`)**                        | Actor ID, action enum, target ID, correlation ID, IP address, severity, UTC timestamp                           | Security accountability, non-repudiation, telemetry read-access auditing | Passwords, JWTs, query strings, raw secrets                                                                                |

### 2.2 Data Flows (`IMPLEMENTED`)

1. **Endpoint → Control Plane:** Windows Agent authenticates exclusively via Ed25519 challenge-response (`POST /api/v1/agent/auth/challenge` → `/verify`) over HTTPS/WSS (`TLS 1.2+`), sends heartbeats, polls/receives compiled policies, and uploads telemetry batches (`POST /api/v1/agent/telemetry/batch`).
2. **Pre-Storage Minimization:** Every inbound telemetry URL and JSON payload passes through [TelemetrySanitizer.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/modules/privacy/domain/TelemetrySanitizer.ts) **before** entering PostgreSQL, analytics responses, or exports.
3. **Storage & Isolation:** All tenant data resides in PostgreSQL with `FORCE ROW LEVEL SECURITY` enforced under least-privilege `veyonix_runtime` (`NOSUPERUSER`, `NOBYPASSRLS`). Redis holds strictly ephemeral session validity, rate limits, WS routing, and monotonic policy caches (zero plaintext verification tokens).

### 2.3 Data Minimization & URL Sanitization (`IMPLEMENTED`)

- Structural WHATWG `URL` parser strips `?query=...`, `#fragment`, `user:pass@`, percent-encoded/double-encoded query smuggling (`%3F`/`%23`/`%253F`), and opaque `>=24`-char hex/JWT path segments.
- Blocks `javascript:`, `data:`, `vbscript:`, `blob:`, `file:`, `mailto:`, `tel:` URIs.
- Recursively redacts case-insensitive sensitive keys (`password`, `secret`, `token`, `authorization`, `cookie`, `otp`, `pan`, `aadhaar`, `ssn`, `credential`, `api_key`, etc.), inline JWTs, and `Bearer`/`Basic` strings; drops `__proto__`/`constructor`/`prototype`.
- Pino HTTP logger strips raw query strings from `req.url` and redacts credential fields (`T0G-OBS-001`).

### 2.4 Retention Configuration (`IMPLEMENTED` Technical Defaults / `INSTITUTIONAL` Policy Decision)

- Configurable per organization per category (`organization_retention_policies`, `1..3650` days) with explicit `legalHold` override (`PUT /api/v1/organizations/:orgId/privacy/retention-policies`):
  - Technical defaults (NOT legal advice — institution MUST approve): `TELEMETRY_ACTIVITY: 30d`, `TELEMETRY_HOST_METRICS: 90d`, `DEVICE_COMMANDS: 90d`, `AUDIT_LOGS: 365d`, `EXPORT_ARTIFACTS: 7d`.
- Per-org retention execution (`POST /privacy/retention/execute`) supports `dryRun: true/false` and honors `legalHold` unconditionally.
- Whole monthly telemetry partition drops (`veyonix_drop_expired_telemetry_partition`) are restricted strictly to `veyonix_maintenance` and fail closed (`BLOCKED_POLICY_OR_HOLD`) unless **every** organization in the shared partition is past retention with zero legal holds.

### 2.5 Export Process (`IMPLEMENTED` / `OPERATIONAL`)

- Scoped `POST /privacy/exports` (`ORGANIZATION`, `DEVICE`, or `USER` subject — strictly filtered to that user's assigned devices per `T0G-SEC-007`), sanitized, stored in non-public `StorageProvider` under `privacy-exports/<orgId>/<id>.json` with 24-hour `expiresAt`.
- Authenticated download (`GET /privacy/exports/:id/download`) re-checks RBAC scope, validates prefix traversal boundary, enforces `expiresAt` (auto-purging expired artifacts), sends `cache-control: no-store`, and writes `TELEMETRY_READ_AUDITED`.

### 2.6 Erasure Process & Backup Expiry Boundary (`IMPLEMENTED` / `LEGAL REVIEW`)

- Legal-hold-checked `POST /privacy/erasures` (`DEVICE` or `USER` subject): returns `409 Conflict` (`BLOCKED_LEGAL_HOLD`) if any hold is active; supports `dryRun: true/false`; idempotent on retry; immediately deletes live PostgreSQL telemetry/metrics/commands/assignments, purges subject export artifacts, and revokes PostgreSQL + Redis sessions/permissions (`T0G-SEC-007`).
- **Explicit Backup Expiry Boundary (`LEGAL REVIEW` REQUIRED):** Live tables, caches, and export files are erased immediately; immutable encrypted PITR WAL archives and off-host snapshots are **NOT** rewritten in place and instead expire automatically at the end of the institutional backup retention window (e.g., 30 days). Any DR restore from a pre-erasure snapshot MUST replay the post-backup erasure ledger before restoring traffic.

### 2.7 Access-Control Matrix & Audit Trails (`IMPLEMENTED`)

- Four-level hierarchy (`Organization → Site → Group → Device`) with explicit `DENY` overrides (`SUPER_ADMIN`, `ORG_ADMIN`, `SITE_ADMIN`, `GROUP_ADMIN`, `DEVICE_OPERATOR`, `SUPPORT_OPERATOR`, `READ_ONLY_OPERATOR`, `ORG_MEMBER`/`STUDENT`), backed by DB trigger validation (`Migration 12`) and `FORCE RLS`.
- Immutable `audit_logs` records authentication, `SCOPE_ROLE_ASSIGNED/REVOKED`, `COMMAND_ISSUED/COMPLETED`, `POLICY_*`, `DEVICE_REVOKED`, `TELEMETRY_READ_AUDITED`, `PRIVACY_EXPORT_*`, `PRIVACY_ERASURE_*`, and `RETENTION_*`.

### 2.8 Administrator Responsibilities & Incident Response (`OPERATIONAL`)

- Administrators MUST separate `veyonix` (migration owner), `veyonix_runtime`, and `veyonix_maintenance` credentials, review `TELEMETRY_READ_AUDITED` logs periodically, enforce least-privilege Site/Group delegation, and follow the 10-scenario Incident Response Runbooks in Tier 0G Report 11.

### 2.9 Subprocessor Inventory (`INSTITUTIONAL` / `UNVERIFIED`)

| Infrastructure Role                                       | Deployment Model                                                                | Status                                                               |
| --------------------------------------------------------- | ------------------------------------------------------------------------------- | -------------------------------------------------------------------- |
| Control Plane Compute / PostgreSQL 17 / Redis 7           | Self-hosted institutional VM/cloud OR institutional managed cloud               | **`INSTITUTIONAL` decision (no third-party SaaS telemetry sharing)** |
| Transactional Email (SMTP / Resend)                       | Institutional SMTP relay OR Resend API (transactional verification emails only) | **`INSTITUTIONAL` choice (`EXT-06` `BLOCKED`)**                      |
| Off-Host Encrypted Backup Storage (S3 / GCS / Azure Blob) | Institutional encrypted bucket (KMS)                                            | **`INSTITUTIONAL` choice (`EXT-08` `NOT RUN`)**                      |
| Authenticode Code Signing Authority (EV/OV CA / HSM)      | Institutional code-signing CA                                                   | **`INSTITUTIONAL` choice (`EXT-05` `BLOCKED`)**                      |

### 2.10 Student Onboarding Controls & Privacy Notice Requirements (`LEGAL REVIEW` / `BLOCKED`)

- **Mandatory Pre-Onboarding Gates:**
  1. Formal institutional Privacy Notice disclosing exact data categories collected, retention windows, backup expiry window, contact details of the DPO / Grievance Officer, and rights to access/export/erasure.
  2. Documented lawful basis / verifiable consent mechanism (including parental/guardian consent if any enrolled learners are minors under India DPDP Act 2023 §9!).
  3. Institutional Acceptable Use Policy explicitly distinguishing institution-owned lab devices vs BYOD (BYOD student laptops are **strongly discouraged** for initial pilot; restrict pilot to `5–10` institution-owned lab test machines).
  4. Written sign-off from Institutional Legal Counsel & DPO before transitioning `EXT-09` from `BLOCKED` to `PASS`.
