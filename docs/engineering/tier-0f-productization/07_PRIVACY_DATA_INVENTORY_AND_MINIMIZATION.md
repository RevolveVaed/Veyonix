# 07 — Privacy Data Inventory, Minimization & Telemetry Sanitization (`T0E-PRIV-001`)

**Workstream:** E1 — Institutional Privacy Engineering & Data Minimization  
**Technical Controls Status:** **`PASS` (Implemented Pre-Storage & Unit + E2E Verified)**  
**Legal / Regulatory Compliance Notice:** Technical controls below support India DPDP Act 2023 and institutional privacy obligations, but **do not constitute legal certification**. Institutional privacy notices, consent records, Data Protection Officer (DPO) sign-off, and backup-retention legal policies remain organizational responsibilities.

---

## 1. Personal & Operational Data Inventory

| Data Category                | Tables / Storage                                                                             | Sensitivity                  | Minimization Control Implemented                                                                                                                                                                             |                                                                               Default Retention |
| ---------------------------- | -------------------------------------------------------------------------------------------- | ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------: |
| **Identity & Access**        | `users`, `sessions`, `refresh_tokens`, `organization_memberships`, `scoped_role_assignments` | Personal / Auth              | Argon2id password hashes, SHA-256 verification/refresh tokens, zero plaintext secrets returned in DTOs                                                                                                       |                                                         Account lifetime (sessions auto-expire) |
| **Endpoint Inventory**       | `devices`, `device_assignments`, `enrollment_tokens`                                         | Operational / Quasi-Personal | Ed25519 public key only (`deviceSecretHash` stripped from all API DTOs)                                                                                                                                      |                                                                                Device lifecycle |
| **Activity Telemetry**       | `telemetry_activity_events` (monthly partitioned, `FORCE RLS`)                               | **High (Behavioral)**        | **Pre-storage `TelemetrySanitizer`** strips URL query strings, URL fragments, URL userinfo (`user:pass@`), opaque hex/UUID-like path tokens, and recursively redacts sensitive JSON keys/JWTs/bearer headers |                                                            Configurable per org (`default 90d`) |
| **Host Posture Metrics**     | `telemetry_host_metrics` (monthly partitioned, `FORCE RLS`)                                  | Low / Operational            | Numeric CPU/RAM/disk/network metrics only; no keystrokes, screenshots, or clipboard contents                                                                                                                 |                                                            Configurable per org (`default 30d`) |
| **Durable Commands**         | `device_commands`                                                                            | Operational                  | Sanitized diagnostics (`COLLECT_DIAGNOSTICS` exports zero env vars/keys/tokens)                                                                                                                              |                                                            Configurable per org (`default 90d`) |
| **Audit Ledger**             | `audit_logs`                                                                                 | Security / Governance        | Records `TELEMETRY_READ_AUDITED`, `SCOPE_ROLE_ASSIGNED/REVOKED`, `PRIVACY_EXPORT_*`, `PRIVACY_ERASURE_*`, `RETENTION_*`                                                                                      | Configurable per org (`default 365d`, preserved on subject erasure as legal accountability log) |
| **Privacy Export Artifacts** | `privacy_data_requests` + `StorageProvider` (`privacy-exports/<orgId>/<id>.json`)            | Personal (Sanitized)         | Authenticated org+scope-verified download, `cache-control: no-store`, automatic 24-hour expiration metadata                                                                                                  |                                        Configurable (`default 7d` cleanup; download link `24h`) |

---

## 2. Pre-Storage Structural Sanitization ([TelemetrySanitizer.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/modules/privacy/domain/TelemetrySanitizer.ts))

Wired directly into **both** ingestion paths before persistence:

- [AgentApiController.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/modules/devices/presentation/controllers/AgentApiController.ts) (`ingestTelemetryBatch`)
- [LogTelemetry.handler.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/modules/analytics/application/commands/LogTelemetry.handler.ts)

### Sanitization Rules Verified in Unit & E2E Tests

1. **Structural WHATWG `URL` Parsing (Never Fragile Regex Alone):**
   - Strips `?query=...` and `#fragment` completely (eliminating OAuth codes, OTPs, password reset tokens, session IDs, PII search queries).
   - Strips embedded `username:password@` userinfo from URLs.
   - Redacts high-entropy hex/base64-like URL path segments (`>=24` hex/token chars → `[REDACTED_TOKEN]`).
2. **Recursive JSON Payload & Header Redaction:**
   - Case-insensitive key denylist (`authorization`, `cookie`, `set-cookie`, `password`, `passwd`, `secret`, `token`, `access_token`, `refresh_token`, `api_key`, `apikey`, `private_key`, `otp`, `ssn`, `aadhaar`, `pan`) replaced with `"[REDACTED]"`.
   - Embedded JWTs (`eyJ...`) and `Bearer <token>` values inside arbitrary string fields replaced with `"[REDACTED]"`.
   - Bounded recursion depth (`maxDepth = 8`) to prevent DoS via deeply nested JSON.
3. **Read-Access Auditing:**
   - Every call to `GET /api/v1/analytics/organizations/:orgId/events` writes an immutable `TELEMETRY_READ_AUDITED` record to `audit_logs` containing `actorId`, `organizationId`, `deviceId` filter, `ipAddress`, and `returnedCount`.

---

## 3. Automated Proof

- **Unit (`Tier0FProductization.test.ts`):** Verifies URL query/fragment/userinfo/hex-token stripping, recursive JSON secret redaction, JWT redaction, and safe preservation of benign fields (`durationMs`).
- **E2E (`Tier0FProductization.e2e.test.ts`):** Ingests `https://portal.scaler.edu/login?token=super_secret_999&otp=4433#access_token=xyz` with `{ authorization: "Bearer ...", password: "DoNotStorePassword" }` via live Ed25519 agent token → verifies stored & queried row has `target === "https://portal.scaler.edu/login"`, both payload keys equal `"[REDACTED]"`, exported JSON contains zero raw secrets, and `audit_logs` records `TELEMETRY_READ_AUDITED`.
