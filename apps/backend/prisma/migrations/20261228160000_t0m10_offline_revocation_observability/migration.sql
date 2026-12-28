-- ============================================================================
-- Veyonix T0M.10 — Offline Revocation & Trust Freshness Observability
-- (Migration 15 — Strictly Additive; Migrations 1–14 Remain Immutable)
--
-- Implements durable PostgreSQL schema and strict RLS isolation for DEF-030:
-- - Additive `IdentityAuditAction` values for trust freshness policies,
--   clock-rollback alerts, and post-offline trust synchronization events.
-- - Nullable trust-posture observability columns on `devices` (zero secrets).
-- - Organization-configurable `organization_trust_policies` table with
--   ENABLE/FORCE ROW LEVEL SECURITY and least-privilege grants.
-- ============================================================================

-- 1. Additive audit action enum values
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'TRUST_POLICY_UPDATED';
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'DEVICE_CLOCK_ROLLBACK_ALERT';
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'DEVICE_RECONNECTED_TRUST_SYNC';

-- 2. Nullable privacy-preserving trust-freshness observability columns on devices
ALTER TABLE public."devices"
  ADD COLUMN IF NOT EXISTS "trustBundleVersion" INTEGER,
  ADD COLUMN IF NOT EXISTS "trustBundleSyncedAt" TIMESTAMP(3),
  ADD COLUMN IF NOT EXISTS "trustBundleStatus" TEXT,
  ADD COLUMN IF NOT EXISTS "lastPolicySequence" INTEGER,
  ADD COLUMN IF NOT EXISTS "clockRollbackDetectedAt" TIMESTAMP(3),
  ADD COLUMN IF NOT EXISTS "lastOfflineDurationSecs" INTEGER,
  ADD COLUMN IF NOT EXISTS "lastReconnectedAt" TIMESTAMP(3);

CREATE INDEX IF NOT EXISTS "devices_organizationId_trustBundleStatus_idx"
  ON public."devices" ("organizationId", "trustBundleStatus");

-- 3. Organization-configurable offline trust-freshness & alerting policy (DEF-030)
CREATE TABLE IF NOT EXISTS public."organization_trust_policies" (
  "id" UUID NOT NULL DEFAULT gen_random_uuid(),
  "tenantId" UUID,
  "organizationId" UUID NOT NULL,
  "maxTrustBundleStalenessHours" INTEGER DEFAULT 720,
  "offlineAlertThresholdHours" INTEGER NOT NULL DEFAULT 72,
  "checkinExpectedIntervalMins" INTEGER NOT NULL DEFAULT 60,
  "enforceStaleBundleExpiry" BOOLEAN NOT NULL DEFAULT false,
  "escalationSeverity" TEXT NOT NULL DEFAULT 'WARNING',
  "updatedBy" UUID,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

  CONSTRAINT "organization_trust_policies_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "organization_trust_policies_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES public."organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "organization_trust_policies_max_stale_chk"
    CHECK ("maxTrustBundleStalenessHours" IS NULL OR "maxTrustBundleStalenessHours" >= 1),
  CONSTRAINT "organization_trust_policies_offline_alert_chk"
    CHECK ("offlineAlertThresholdHours" >= 1),
  CONSTRAINT "organization_trust_policies_checkin_chk"
    CHECK ("checkinExpectedIntervalMins" >= 1),
  CONSTRAINT "organization_trust_policies_severity_chk"
    CHECK ("escalationSeverity" IN ('INFO', 'WARNING', 'CRITICAL'))
);

CREATE UNIQUE INDEX IF NOT EXISTS "organization_trust_policies_organizationId_key"
  ON public."organization_trust_policies" ("organizationId");
CREATE INDEX IF NOT EXISTS "organization_trust_policies_tenantId_organizationId_idx"
  ON public."organization_trust_policies" ("tenantId", "organizationId");

DROP TRIGGER IF EXISTS trg_organization_trust_policies_sync_tenant ON public."organization_trust_policies";
CREATE TRIGGER trg_organization_trust_policies_sync_tenant
  BEFORE INSERT OR UPDATE ON public."organization_trust_policies"
  FOR EACH ROW EXECUTE FUNCTION public.veyonix_sync_tenant_id();

ALTER TABLE public."organization_trust_policies" ENABLE ROW LEVEL SECURITY;
ALTER TABLE public."organization_trust_policies" FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS organization_trust_policies_org_isolation ON public."organization_trust_policies";
CREATE POLICY organization_trust_policies_org_isolation ON public."organization_trust_policies"
  FOR ALL TO veyonix_app
  USING (public.veyonix_rls_org_match("tenantId", "organizationId"))
  WITH CHECK (public.veyonix_rls_org_match("tenantId", "organizationId"));

REVOKE ALL ON TABLE public."organization_trust_policies" FROM PUBLIC, veyonix_app, veyonix_runtime, veyonix_maintenance;
GRANT SELECT, INSERT, UPDATE ON TABLE public."organization_trust_policies" TO veyonix_app;
