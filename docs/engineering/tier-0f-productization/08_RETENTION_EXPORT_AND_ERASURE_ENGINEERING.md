# 08 — Retention Automation, Scoped Export, Erasure & Safe Partition Drop (`T0E-PRIV-001`)

**Workstream:** E2 — Data Lifecycle Governance Engineering  
**Technical Controls Status:** **`PASS` (Implemented, Migrated & Live E2E Verified Under `veyonix_runtime` + `veyonix_maintenance`)**

---

## 1. Schema & RLS Foundation (Migration 11)

[migration.sql](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/prisma/migrations/20261222020000_tier0f_hierarchical_rbac_and_privacy/migration.sql) adds two RLS-enforced tables (`ENABLE` + `FORCE ROW LEVEL SECURITY` scoped by `organizationId`):

- **`organization_retention_policies`:** Per-organization, per-`PrivacyDataCategory` retention window (`retentionDays`, clamped `1..3650`), `legalHold` boolean, `legalHoldReason`, `legalHoldSetBy`, `legalHoldSetAt`, `updatedBy`.
- **`privacy_data_requests`:** Immutable operational ledger of every `EXPORT`, `ERASURE`, and `RETENTION_RUN` request (`subjectType`, `subjectId`, `status`, `dryRun`, `reason`, `artifactKey`, `artifactExpiresAt`, `resultSummary`, `backupExpiryNote`, `requestedBy`).

---

## 2. Implemented Lifecycle Workflows ([PrivacyGovernanceService.ts](file:///home/vaed/Desktop/Veyonix/Veyonix-/apps/backend/src/modules/privacy/application/PrivacyGovernanceService.ts))

### A. Configurable Retention & Legal Hold

- `GET /api/v1/organizations/:orgId/privacy/retention-policies` — returns configured policies + explicit defaults (`TELEMETRY_ACTIVITY: 90d`, `TELEMETRY_HOST_METRICS: 30d`, `DEVICE_COMMANDS: 90d`, `AUDIT_LOGS: 365d`, `EXPORT_ARTIFACTS: 7d`).
- `PUT /api/v1/organizations/:orgId/privacy/retention-policies` — updates retention window and/or `legalHold`, records `RETENTION_POLICY_UPDATED`.
- `POST /api/v1/organizations/:orgId/privacy/retention/run` — supports `dryRun: true` (preview counts without deletion) and `dryRun: false` (bounded RLS-scoped deletion respecting per-category legal holds); records `RETENTION_RUN_EXECUTED`.

### B. Scoped Sanitized Data Export

- `POST /api/v1/organizations/:orgId/privacy/exports` — supports `ORGANIZATION`, `DEVICE`, or `USER` subjects; enforces hierarchical scope (`SITE_ADMIN` can export a Device in their Site, but receives **`403`** attempting an `ORGANIZATION`-wide export).
- Persists sanitized JSON artifact to `StorageProvider` (`privacy-exports/<orgId>/<id>.json`) with `artifactExpiresAt = now + 24h`, stripping all credential hashes, tokens, and raw secret fields.
- `GET /api/v1/organizations/:orgId/privacy/exports/:exportId/download` — re-validates authentication, organization membership, hierarchical scope, and expiration; returns `cache-control: no-store`. Cross-tenant Org B downloads fail closed with **`403`**.

### C. Idempotent Legal-Hold-Checked Erasure

- `POST /api/v1/organizations/:orgId/privacy/erasures` — checks active `legalHold` first: if any relevant category is under legal hold, records `BLOCKED_LEGAL_HOLD` and returns HTTP **`409 Conflict`** with `{ blockedByLegalHold: true }` without deleting a single row.
- Supports `dryRun: true` (counts affected telemetry, metrics, commands, and device/user PII) and `dryRun: false` (transactional RLS-scoped erasure, anonymizing PII while preserving immutable security `audit_logs` accountability).
- **Idempotency Proven:** Re-running erasure on an already erased subject succeeds cleanly with `0` remaining telemetry records.
- **Explicit Backup Boundary:** Every erasure response includes `backupExpiryNote` documenting honestly that live database rows are erased immediately while encrypted point-in-time backups expire automatically according to the institutional backup retention window (e.g., 30 days) and are never selectively mutated in place.

---

## 3. Maintenance-Only Partition Drop Guard (`veyonix_drop_expired_telemetry_partition`)

Because monthly telemetry partitions (`telemetry_activity_events_YYYY_MM`, `telemetry_host_metrics_YYYY_MM`) store rows across multiple tenants, careless `DROP TABLE` would violate another tenant's retention or legal hold. Migration 11 implements `veyonix_drop_expired_telemetry_partition(p_partition_name TEXT, p_grace_days INTEGER, p_dry_run BOOLEAN)`:

1. **Strict Role Isolation:** `REVOKE ALL FROM PUBLIC`, `REVOKE ALL FROM veyonix_runtime`, `GRANT EXECUTE TO veyonix_maintenance` ONLY. Verified in E2E: calling under `veyonix_runtime` throws PostgreSQL permission error!
2. **Regex Table Allowlist:** Strictly matches `^telemetry_(activity_events|host_metrics)_[0-9]{4}_[0-9]{2}$` (`p_partition_name = 'users'` throws exception, verified in E2E).
3. **UTC Timezone Pinning & Active-Window Guard:** `SET timezone = 'UTC'`; refuses to drop the current or future UTC month (`BLOCKED_ACTIVE_WINDOW`, verified in E2E).
4. **Advisory Lock & Multi-Tenant Legal-Hold Check:** Acquires `pg_advisory_xact_lock`, inspects every `organizationId` present in the target partition, and returns `BLOCKED_POLICY_OR_HOLD` if **any** organization in that partition has an active legal hold or an unexpired retention window. Only when 100% of present organizations have expired (or the partition is empty) does `p_dry_run = false` execute `DROP TABLE`.
