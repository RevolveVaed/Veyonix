# 04 — Analytics Repository Redesign (`DEF-019`)

**Status:** **Fixed and verified**

---

## 1. Root Cause

The prior `PrismaAnalyticsRepository` stored website visits and application usage in unbounded process-local in-memory arrays:

- Data was lost on every API restart and invisible across horizontally scaled replicas.
- Memory grew unboundedly under sustained endpoint telemetry ingestion (DoS/OOM risk).
- It bypassed PostgreSQL Row-Level Security completely, relying only on application-layer array filtering.

---

## 2. Implemented Redesign

- **Domain Interface (`apps/backend/src/modules/analytics/domain/repositories/analytics.repository.ts`):**
  - Added required `organizationId` on write inputs, optional keyset `cursor?: Date` on list methods, and `DeviceActivitySummary` (`totalVisits`, `blockedVisits`, `totalAppUsages`, `blockedAppUsages`).
- **Persistent RLS-Backed Repository (`apps/backend/src/modules/analytics/infrastructure/prisma/analytics.prisma.repository.ts`):**
  - Removed all in-memory arrays; persists directly into declaratively partitioned, RLS-enforced `telemetry_activity_events` (`WEBSITE_VISIT` and `APP_USAGE` event types).
  - **Fail-closed RLS guard (`assertRlsContext()`):** Every method checks `hasActiveRlsContext()` and immediately throws `ForbiddenError` if invoked outside `withOrgContext`, `withOrgContextForOrg`, or `withDeviceContext`.
  - **Bulk writes:** Parameterized PostgreSQL `UNNEST` inserts (1 SQL round-trip per batch).
  - **Bounded keyset pagination:** `clampPageSize()` enforces `1..200` rows (default `50`) with timestamp keyset cursor.
  - **SQL-side aggregation:** `getDeviceActivitySummary()` computes totals and blocked counts in PostgreSQL via `COUNT(*) FILTER (...)` rather than loading rows into Node.js memory.
- **Database Index (`20261221000000_tier0c_security_remediation/migration.sql`):**
  - Added composite index `telemetry_activity_events_org_dev_type_occurred_idx` on `("organizationId", "deviceId", "eventType", "occurredAt" DESC)`.
- **Command Handler & Controller (`LogTelemetry.handler.ts`, `analytics.controller.ts`):**
  - Passes `organizationId` on telemetry ingestion, wraps device ingestion in `withDeviceContext`, wraps admin reads in `withOrgContext`/`withOrgContextForOrg`, and returns `visitCursor`, `usageCursor`, `summary`, and pagination metadata.

---

## 3. Verification Evidence

- **Unit Tests (`Tier0CSecurityRemediation.test.ts`):** Verified fail-closed rejection when `hasActiveRlsContext()` is false.
- **Live PostgreSQL Integration Test (`PostgresRlsIsolation.test.ts` — `DEF-019`, executed as `veyonix_runtime` with `RLS_ENFORCE_RUNTIME_ROLE=true`):**
  - Calls outside RLS context fail closed with `ForbiddenError`.
  - Writes 3 website visits and 2 app usages under `DEVICE A1` RLS context.
  - Cross-tenant read under `ORG B` context via a fresh repository instance returns `[]` visits, `[]` usages, and `{ totalVisits: 0, blockedVisits: 0, totalAppUsages: 0, blockedAppUsages: 0 }`.
  - Read under `ORG A` context via a fresh repository instance confirms persistence, exact keyset pagination (`limit=2` returns newest 2 rows, `cursor` returns oldest 1 row), exact SQL-side aggregation (`totalVisits: 3, blockedVisits: 1, totalAppUsages: 2, blockedAppUsages: 1`), and zeroed summary for an empty device (`deviceA2Id`).
- **Residual Note:** High-volume load benchmarking (>10k concurrent telemetry events/sec) was **Not investigated** during Tier 0C.
