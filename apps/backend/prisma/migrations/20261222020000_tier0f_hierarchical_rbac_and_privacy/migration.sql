-- ============================================================================
-- Veyonix Tier 0F — Hierarchical RBAC (Org -> Site -> Group -> Device) &
-- Privacy Governance (Retention Policies, Export & Erasure Requests,
-- Authorized Partition Lifecycle)
-- ============================================================================

-- 1. Extend IdentityAuditAction enum (strictly additive)
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'SCOPE_ROLE_ASSIGNED';
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'SCOPE_ROLE_REVOKED';
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'PRIVACY_EXPORT_REQUESTED';
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'PRIVACY_EXPORT_COMPLETED';
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'PRIVACY_ERASURE_REQUESTED';
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'PRIVACY_ERASURE_COMPLETED';
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'RETENTION_POLICY_UPDATED';
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'RETENTION_RUN_EXECUTED';
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'TELEMETRY_READ_AUDITED';

-- 2. New Hierarchical RBAC & Privacy Enums
DO $$ BEGIN
  CREATE TYPE "RbacScopeType" AS ENUM ('ORGANIZATION', 'SITE', 'GROUP', 'DEVICE');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
  CREATE TYPE "RbacAssignmentEffect" AS ENUM ('ALLOW', 'DENY');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
  CREATE TYPE "PrivacyDataCategory" AS ENUM (
    'TELEMETRY_ACTIVITY',
    'TELEMETRY_HOST_METRICS',
    'DEVICE_COMMANDS',
    'AUDIT_LOGS',
    'EXPORT_ARTIFACTS'
  );
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
  CREATE TYPE "PrivacyRequestType" AS ENUM ('EXPORT', 'ERASURE', 'RETENTION_RUN');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
  CREATE TYPE "PrivacySubjectType" AS ENUM ('USER', 'DEVICE', 'ORGANIZATION');
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

DO $$ BEGIN
  CREATE TYPE "PrivacyRequestStatus" AS ENUM (
    'PENDING',
    'DRY_RUN',
    'APPROVED',
    'RUNNING',
    'COMPLETED',
    'FAILED',
    'BLOCKED_LEGAL_HOLD'
  );
EXCEPTION WHEN duplicate_object THEN NULL; END $$;

-- 3. Hierarchical Scoped Role Assignments Table
CREATE TABLE IF NOT EXISTS "scoped_role_assignments" (
  "id" UUID NOT NULL DEFAULT gen_random_uuid(),
  "tenantId" UUID,
  "organizationId" UUID NOT NULL,
  "userId" UUID NOT NULL,
  "roleId" UUID NOT NULL,
  "scopeType" "RbacScopeType" NOT NULL,
  "scopeId" UUID NOT NULL,
  "effect" "RbacAssignmentEffect" NOT NULL DEFAULT 'ALLOW',
  "assignedBy" UUID NOT NULL,
  "revokedAt" TIMESTAMP(3),
  "revokedBy" UUID,
  "revokedReason" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "scoped_role_assignments_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "scoped_role_assignments_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "scoped_role_assignments_userId_fkey"
    FOREIGN KEY ("userId") REFERENCES "users"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "scoped_role_assignments_roleId_fkey"
    FOREIGN KEY ("roleId") REFERENCES "roles"("id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE INDEX IF NOT EXISTS "scoped_role_assignments_tenantId_organizationId_idx"
  ON "scoped_role_assignments" ("tenantId", "organizationId");
CREATE INDEX IF NOT EXISTS "scoped_role_assignments_org_user_revoked_idx"
  ON "scoped_role_assignments" ("organizationId", "userId", "revokedAt");
CREATE INDEX IF NOT EXISTS "scoped_role_assignments_org_scope_idx"
  ON "scoped_role_assignments" ("organizationId", "scopeType", "scopeId");
CREATE UNIQUE INDEX IF NOT EXISTS "scoped_role_assignments_active_unique_idx"
  ON "scoped_role_assignments" ("organizationId", "userId", "roleId", "scopeType", "scopeId", "effect")
  WHERE "revokedAt" IS NULL;

-- Scope integrity trigger: ensures scopeId strictly belongs to organizationId and syncs tenantId
CREATE OR REPLACE FUNCTION veyonix_validate_scoped_role_assignment()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
SET timezone = 'UTC'
AS $$
DECLARE
  v_tenant_id UUID;
  v_exists BOOLEAN;
BEGIN
  SELECT o."tenantId" INTO v_tenant_id
  FROM "organizations" o
  WHERE o."id" = NEW."organizationId" AND o."deletedAt" IS NULL;

  IF v_tenant_id IS NULL THEN
    RAISE EXCEPTION 'Invalid or deleted organizationId % for scoped_role_assignment', NEW."organizationId"
      USING ERRCODE = '23503';
  END IF;

  NEW."tenantId" := v_tenant_id;

  IF NEW."scopeType" = 'ORGANIZATION' THEN
    IF NEW."scopeId" <> NEW."organizationId" THEN
      RAISE EXCEPTION 'ORGANIZATION scopeId must match organizationId'
        USING ERRCODE = '23514';
    END IF;
  ELSIF NEW."scopeType" = 'SITE' THEN
    SELECT EXISTS(
      SELECT 1 FROM "sites" s
      WHERE s."id" = NEW."scopeId" AND s."organizationId" = NEW."organizationId" AND s."deletedAt" IS NULL
    ) INTO v_exists;
    IF NOT v_exists THEN
      RAISE EXCEPTION 'SITE scopeId % does not belong to organizationId %', NEW."scopeId", NEW."organizationId"
        USING ERRCODE = '23503';
    END IF;
  ELSIF NEW."scopeType" = 'GROUP' THEN
    SELECT EXISTS(
      SELECT 1 FROM "device_groups" g
      WHERE g."id" = NEW."scopeId" AND g."organizationId" = NEW."organizationId" AND g."deletedAt" IS NULL
    ) INTO v_exists;
    IF NOT v_exists THEN
      RAISE EXCEPTION 'GROUP scopeId % does not belong to organizationId %', NEW."scopeId", NEW."organizationId"
        USING ERRCODE = '23503';
    END IF;
  ELSIF NEW."scopeType" = 'DEVICE' THEN
    SELECT EXISTS(
      SELECT 1 FROM "devices" d
      WHERE d."id" = NEW."scopeId" AND d."organizationId" = NEW."organizationId" AND d."deletedAt" IS NULL
    ) INTO v_exists;
    IF NOT v_exists THEN
      RAISE EXCEPTION 'DEVICE scopeId % does not belong to organizationId %', NEW."scopeId", NEW."organizationId"
        USING ERRCODE = '23503';
    END IF;
  END IF;

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION veyonix_validate_scoped_role_assignment() FROM PUBLIC;

DROP TRIGGER IF EXISTS trg_validate_scoped_role_assignment ON "scoped_role_assignments";
CREATE TRIGGER trg_validate_scoped_role_assignment
  BEFORE INSERT OR UPDATE ON "scoped_role_assignments"
  FOR EACH ROW
  EXECUTE FUNCTION veyonix_validate_scoped_role_assignment();

ALTER TABLE "scoped_role_assignments" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "scoped_role_assignments" FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS rls_scoped_role_assignments_org ON "scoped_role_assignments";
CREATE POLICY rls_scoped_role_assignments_org ON "scoped_role_assignments"
  USING (veyonix_rls_org_match("tenantId", "organizationId"))
  WITH CHECK (veyonix_rls_org_match("tenantId", "organizationId"));

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "scoped_role_assignments" TO veyonix_app;

-- 4. Organization Retention Policies Table
CREATE TABLE IF NOT EXISTS "organization_retention_policies" (
  "id" UUID NOT NULL DEFAULT gen_random_uuid(),
  "tenantId" UUID,
  "organizationId" UUID NOT NULL,
  "category" "PrivacyDataCategory" NOT NULL,
  "retentionDays" INTEGER NOT NULL CHECK ("retentionDays" >= 1 AND "retentionDays" <= 3650),
  "legalHold" BOOLEAN NOT NULL DEFAULT false,
  "legalHoldReason" TEXT,
  "legalHoldSetBy" UUID,
  "updatedBy" UUID,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "organization_retention_policies_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "organization_retention_policies_org_category_key" UNIQUE ("organizationId", "category"),
  CONSTRAINT "organization_retention_policies_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE INDEX IF NOT EXISTS "organization_retention_policies_tenant_org_idx"
  ON "organization_retention_policies" ("tenantId", "organizationId");

DROP TRIGGER IF EXISTS trg_sync_tenant_retention_policies ON "organization_retention_policies";
CREATE TRIGGER trg_sync_tenant_retention_policies
  BEFORE INSERT OR UPDATE ON "organization_retention_policies"
  FOR EACH ROW
  EXECUTE FUNCTION veyonix_sync_tenant_id();

ALTER TABLE "organization_retention_policies" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "organization_retention_policies" FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS rls_retention_policies_org ON "organization_retention_policies";
CREATE POLICY rls_retention_policies_org ON "organization_retention_policies"
  USING (veyonix_rls_org_match("tenantId", "organizationId"))
  WITH CHECK (veyonix_rls_org_match("tenantId", "organizationId"));

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "organization_retention_policies" TO veyonix_app;

-- 5. Privacy Data Requests (Export / Erasure / Retention Audit Ledger)
CREATE TABLE IF NOT EXISTS "privacy_data_requests" (
  "id" UUID NOT NULL DEFAULT gen_random_uuid(),
  "tenantId" UUID,
  "organizationId" UUID NOT NULL,
  "requestType" "PrivacyRequestType" NOT NULL,
  "subjectType" "PrivacySubjectType" NOT NULL,
  "subjectId" UUID NOT NULL,
  "scopeType" "RbacScopeType" NOT NULL DEFAULT 'ORGANIZATION',
  "scopeId" UUID NOT NULL,
  "status" "PrivacyRequestStatus" NOT NULL DEFAULT 'PENDING',
  "categories" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  "dryRun" BOOLEAN NOT NULL DEFAULT false,
  "requestedBy" UUID NOT NULL,
  "approvedBy" UUID,
  "resultSummary" JSONB,
  "artifactPath" TEXT,
  "expiresAt" TIMESTAMP(3),
  "errorMessage" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "completedAt" TIMESTAMP(3),
  CONSTRAINT "privacy_data_requests_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "privacy_data_requests_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE INDEX IF NOT EXISTS "privacy_data_requests_tenant_org_idx"
  ON "privacy_data_requests" ("tenantId", "organizationId");
CREATE INDEX IF NOT EXISTS "privacy_data_requests_org_type_created_idx"
  ON "privacy_data_requests" ("organizationId", "requestType", "createdAt");
CREATE INDEX IF NOT EXISTS "privacy_data_requests_org_subject_idx"
  ON "privacy_data_requests" ("organizationId", "subjectType", "subjectId");

DROP TRIGGER IF EXISTS trg_sync_tenant_privacy_requests ON "privacy_data_requests";
CREATE TRIGGER trg_sync_tenant_privacy_requests
  BEFORE INSERT OR UPDATE ON "privacy_data_requests"
  FOR EACH ROW
  EXECUTE FUNCTION veyonix_sync_tenant_id();

ALTER TABLE "privacy_data_requests" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "privacy_data_requests" FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS rls_privacy_data_requests_org ON "privacy_data_requests";
CREATE POLICY rls_privacy_data_requests_org ON "privacy_data_requests"
  USING (veyonix_rls_org_match("tenantId", "organizationId"))
  WITH CHECK (veyonix_rls_org_match("tenantId", "organizationId"));

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "privacy_data_requests" TO veyonix_app;

-- 6. Authorized, Advisory-Locked Partition Lifecycle Procedure (veyonix_maintenance ONLY)
-- Allows safe monthly partition drop ONLY when:
--   1. Executed by veyonix_maintenance with SET LOCAL app.maintenance_authorized = 'true'
--   2. Partition name strictly matches telemetry_(activity_events|host_metrics)_YYYY_MM
--   3. Partition upper month boundary is strictly older than every tenant's configured
--      retentionDays (default floor: p_default_retention_days) AND zero organizations with
--      rows in that partition have legalHold = true.
CREATE OR REPLACE FUNCTION veyonix_drop_expired_telemetry_partition(
  p_partition_name TEXT,
  p_default_retention_days INTEGER DEFAULT 90,
  p_dry_run BOOLEAN DEFAULT true
)
RETURNS TABLE(
  "partitionName" TEXT,
  "action" TEXT,
  "reason" TEXT,
  "affectedOrgCount" BIGINT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
SET timezone = 'UTC'
AS $$
DECLARE
  v_parent TEXT;
  v_category "PrivacyDataCategory";
  v_year INTEGER;
  v_month INTEGER;
  v_upper_bound TIMESTAMPTZ;
  v_lock_acquired BOOLEAN;
  v_org_count BIGINT := 0;
  v_blocked_orgs BIGINT := 0;
  v_exists BOOLEAN := false;
BEGIN
  IF current_setting('app.maintenance_authorized', true) IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'Maintenance authorization context is required.'
      USING ERRCODE = '42501';
  END IF;

  IF p_default_retention_days IS NULL OR p_default_retention_days < 1 OR p_default_retention_days > 3650 THEN
    RAISE EXCEPTION 'p_default_retention_days must be between 1 and 3650.'
      USING ERRCODE = '22023';
  END IF;

  IF p_partition_name IS NULL OR p_partition_name !~ '^telemetry_(activity_events|host_metrics)_[0-9]{4}_[0-9]{2}$' THEN
    RAISE EXCEPTION 'Invalid partition name % (allowlisted monthly telemetry partitions only).', p_partition_name
      USING ERRCODE = '22023';
  END IF;

  IF p_partition_name LIKE 'telemetry_activity_events_%' THEN
    v_parent := 'telemetry_activity_events';
    v_category := 'TELEMETRY_ACTIVITY'::"PrivacyDataCategory";
  ELSE
    v_parent := 'telemetry_host_metrics';
    v_category := 'TELEMETRY_HOST_METRICS'::"PrivacyDataCategory";
  END IF;

  v_year := substring(p_partition_name FROM '_([0-9]{4})_[0-9]{2}$')::INTEGER;
  v_month := substring(p_partition_name FROM '_([0-9]{2})$')::INTEGER;
  IF v_month < 1 OR v_month > 12 THEN
    RAISE EXCEPTION 'Invalid partition month in %.', p_partition_name USING ERRCODE = '22023';
  END IF;

  v_upper_bound := (make_timestamptz(v_year, v_month, 1, 0, 0, 0, 'UTC') + INTERVAL '1 month');

  -- Prevent concurrent partition lifecycle collisions
  SELECT pg_try_advisory_xact_lock(hashtextextended('veyonix_partition_retention', 0)) INTO v_lock_acquired;
  IF NOT v_lock_acquired THEN
    RETURN QUERY SELECT p_partition_name, 'SKIPPED_LOCKED', 'Another retention worker holds the partition lock', 0::BIGINT;
    RETURN;
  END IF;

  -- Confirm table exists and is genuinely a child partition of the expected parent
  SELECT EXISTS(
    SELECT 1
    FROM pg_inherits i
    JOIN pg_class c ON c.oid = i.inhrelid
    JOIN pg_class p ON p.oid = i.inhparent
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public' AND p.relname = v_parent AND c.relname = p_partition_name
  ) INTO v_exists;

  IF NOT v_exists THEN
    RETURN QUERY SELECT p_partition_name, 'NOT_FOUND', 'Partition does not exist or is not attached to parent', 0::BIGINT;
    RETURN;
  END IF;

  -- Never drop the current or future month partition
  IF v_upper_bound > date_trunc('month', NOW()) THEN
    RETURN QUERY SELECT p_partition_name, 'BLOCKED_ACTIVE_WINDOW', 'Cannot drop active or future telemetry partition', 0::BIGINT;
    RETURN;
  END IF;

  -- Inspect distinct organizations inside this partition and check legalHold / retentionDays
  EXECUTE format(
    'SELECT count(DISTINCT t."organizationId"), ' ||
    'count(DISTINCT t."organizationId") FILTER (WHERE COALESCE(rp."legalHold", false) = true OR $1 > (NOW() - make_interval(days => COALESCE(rp."retentionDays", $2)))) ' ||
    'FROM %I t ' ||
    'LEFT JOIN "organization_retention_policies" rp ON rp."organizationId" = t."organizationId" AND rp."category" = $3',
    p_partition_name
  ) INTO v_org_count, v_blocked_orgs USING v_upper_bound, p_default_retention_days, v_category;

  IF v_blocked_orgs > 0 THEN
    RETURN QUERY SELECT
      p_partition_name,
      'BLOCKED_POLICY_OR_HOLD',
      format('%s organization(s) in shared partition still within retention window or under legal hold; use org-scoped deletion instead', v_blocked_orgs),
      v_org_count;
    RETURN;
  END IF;

  -- Also respect default floor when partition is completely empty
  IF v_org_count = 0 AND v_upper_bound > (NOW() - make_interval(days => p_default_retention_days)) THEN
    RETURN QUERY SELECT
      p_partition_name,
      'BLOCKED_DEFAULT_RETENTION',
      format('Empty partition still within default %s-day retention window', p_default_retention_days),
      0::BIGINT;
    RETURN;
  END IF;

  IF p_dry_run THEN
    RETURN QUERY SELECT
      p_partition_name,
      'DRY_RUN_ELIGIBLE',
      'Partition is eligible for safe detach/drop across all contained organizations',
      v_org_count;
    RETURN;
  END IF;

  EXECUTE format('DROP TABLE IF EXISTS public.%I', p_partition_name);

  RETURN QUERY SELECT
    p_partition_name,
    'DROPPED',
    'Expired telemetry partition safely dropped after verifying zero legal holds and all org retention windows',
    v_org_count;
END;
$$;

REVOKE ALL ON FUNCTION veyonix_drop_expired_telemetry_partition(TEXT, INTEGER, BOOLEAN)
  FROM PUBLIC, veyonix_app, veyonix_runtime;
GRANT EXECUTE ON FUNCTION veyonix_drop_expired_telemetry_partition(TEXT, INTEGER, BOOLEAN)
  TO veyonix_maintenance;
