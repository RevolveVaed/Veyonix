# Runbook 07 — Tenant Offboarding, Data Export & Controlled Erasure

**System:** Veyonix Multi-Tenant Control Plane (PostgreSQL RLS + Privacy Governance)
**Audience:** Security / Compliance Operations + Platform Administrator

---

## 1. Pre-Offboarding Governance Verification

1. Obtain written offboarding authorization from the customer's designated organization owner / DPO.
2. Verify whether any **Legal Hold** is active on the organization:
   ```bash
   curl -sS -H "Authorization: Bearer ${ADMIN_JWT}" \
     "${APP_BASE_URL}/api/v1/organizations/${ORG_ID}/privacy/retention-policies"
   ```
   **STOP if `legalHold: true` on any data category.** Erasure MUST NOT proceed until legal counsel explicitly releases the hold and logs the release reason.
3. Generate final audited compliance export (`POST /api/v1/organizations/${ORG_ID}/privacy/exports`) covering `TELEMETRY_ACTIVITY`, `TELEMETRY_HOST_METRICS`, `DEVICE_COMMANDS`, and `AUDIT_LOGS` and deliver artifact to authorized customer contact before artifact expiration (24h).

---

## 2. Endpoint Disconnection & Credential Revocation

1. Revoke all active organization devices (`POST /api/v1/organizations/${ORG_ID}/devices/${DEVICE_ID}/revoke`) so every live WebSocket session closes with `4403` and no new telemetry or heartbeats are accepted.
2. Revoke all active unused enrollment tokens and pending organization invitations.
3. Deactivate all organization memberships (`organization_memberships."isActive" = false`) and revoke all active user sessions in `public."sessions"` (`"revokedAt" = NOW()`) belonging to that organization.
4. Provide customer IT team with Windows MSI uninstall instructions (using the installed ProductCode for `Veyonix Endpoint Agent`, `UpgradeCode = {9A6D4E2B-7F18-4C3B-B091-8D2E5E4F1201}` in `veyonix-agent.wxs`).

---

## 3. Data Erasure Execution

1. Execute subject-level erasure via the Privacy Governance API (`POST /api/v1/organizations/${ORG_ID}/privacy/erasures`), which accepts `subjectType: "DEVICE" | "USER"` (defaults to `dryRun: true`; review dry-run counts before passing `"dryRun": false`):
   - Respects active legal holds (fails closed with HTTP `409 LEGAL_HOLD_ACTIVE` if held).
   - Deletes subject-scoped telemetry (`telemetry_activity_events`, `telemetry_host_metrics`, `telemetry_batches`, `telemetry_event_dedup`), command history, and device/user bindings inside strict `ORG` RLS context (`veyonix_runtime`).
   - Records a permanent immutable `privacy_data_requests` completion record and `audit_logs` entry proving erasure scope, actor, and UTC timestamp.
   - Note: For full organization-level offboarding (beyond per-device and per-user subject erasures), archive/soft-delete organization policies, sites, groups, and the organization record via authorized administrative workflow once all subjects are erased and zero legal holds remain.
2. Clean up any tenant-specific object storage exports after the 24-hour download window expires (handled automatically by the BullMQ `cleanup` queue).
3. Verify zero active rows remain in tenant telemetry/device tables for `organizationId = $ORG_ID` via read-only owner-role verification query.

---

## 4. Backup Retention Disclosure

Inform the offboarding customer honestly that historical encrypted logical backups and PITR WAL archives age out strictly according to the platform backup retention schedule (see Runbook 01) and are never modified in place.
