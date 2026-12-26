# Runbook 08 — Privacy Data Export, Subject Erasure & Legal Hold Operations

**System:** Veyonix Privacy Governance Module (`apps/backend/src/modules/privacy/`)
**Applicable Contexts:** Institutional Privacy Governance, Education Student/Device Data Rights, Enterprise Legal Discovery

---

## 1. Automated Telemetry Minimization Guarantees

Before telemetry persists to PostgreSQL, `TelemetrySanitizer` (`apps/backend/src/modules/privacy/domain/TelemetrySanitizer.ts`) enforces:

- Stripping URL query strings (`?...`), fragments (`#...`), and embedded basic-auth credentials (`user:pass@`) from all activity targets (`sanitizeTelemetryUrl`).
- Redacting sensitive payload keys (`token`, `secret`, `password`, `authorization`, `cookie`, `apiKey`, `credential`, `privateKey`, etc.) recursively inside JSON payloads (`sanitizeTelemetryPayload`).
- Veyonix **never** collects keystrokes, screenshots, audio/video recordings, personal document contents, or TLS-intercepted credentials.

---

## 2. Executing an Audited Data Export

Requires `privacy.export` permission (org-scoped or platform admin):

1. Request export via **Reports → Audited Privacy Export (JSON)** or API:
   ```bash
   curl -sS -X POST \
     -H "Authorization: Bearer ${ADMIN_JWT}" \
     -H "Content-Type: application/json" \
     -d '{
       "subjectType": "DEVICE",
       "subjectId": "'"${DEVICE_ID}"'",
       "categories": ["TELEMETRY_ACTIVITY", "TELEMETRY_HOST_METRICS", "DEVICE_COMMANDS"],
       "fromDate": "2026-12-01T00:00:00Z",
       "toDate": "2026-12-25T00:00:00Z"
     }' \
     "${APP_BASE_URL}/api/v1/organizations/${ORG_ID}/privacy/exports"
   ```
2. Download artifact using authenticated `GET /api/v1/organizations/${ORG_ID}/privacy/exports/${REQUEST_ID}/download` before the 24-hour expiration timestamp.
3. Verify audit log entry records requestor, subject, categories, date range, and download event.

---

## 3. Applying & Releasing a Legal Hold

Requires `privacy.retention.manage` (org-wide grant):

1. Set Legal Hold via **Settings → Data Privacy Retention & Legal Hold Governance** or API:
   ```bash
   curl -sS -X PUT \
     -H "Authorization: Bearer ${ADMIN_JWT}" \
     -H "Content-Type: application/json" \
     -d '{
       "category": "TELEMETRY_ACTIVITY",
       "retentionDays": 365,
       "legalHold": true,
       "legalHoldReason": "CASE-2026-0042 Litigation Preservation Notice"
     }' \
     "${APP_BASE_URL}/api/v1/organizations/${ORG_ID}/privacy/retention-policies"
   ```
2. Effect:
   - Organization-level retention sweeps skip held categories (`SKIPPED_LEGAL_HOLD`).
   - Shared monthly partition drop function (`veyonix_drop_expired_telemetry_partition`) checks ALL organizations represented in the partition and returns `BLOCKED_POLICY_OR_HOLD` if **even a single organization** has `legalHold = true` (`T0K-DB-001` / `T0F`).
   - Subject erasure requests affecting a held category fail closed with HTTP `409`.
3. Release Legal Hold ONLY with documented legal/compliance approval, updating `legalHold: false` and recording reason in audit trail.

---

## 4. Dry-Run Retention Verification

Before enabling automated retention enforcement for a new institution, execute a non-destructive dry run:

```bash
curl -sS -X POST \
  -H "Authorization: Bearer ${ADMIN_JWT}" \
  -H "Content-Type: application/json" \
  -d '{"dryRun": true}' \
  "${APP_BASE_URL}/api/v1/organizations/${ORG_ID}/privacy/retention/execute"
```

Inspect `eligibleCount` and `status` per category before running with `dryRun: false`.
