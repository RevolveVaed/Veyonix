-- ============================================================================
-- Phase 2B Additive Migration:
--   1. Hierarchy: sites, device_groups, device_group_memberships, organization_features
--   2. Ed25519 Device Identity & Revocation columns
--   3. Durable PostgreSQL C2: device_commands
--   4. Partitioned Telemetry + Cross-Partition Idempotency Ledgers:
--      telemetry_batches, telemetry_event_dedup,
--      telemetry_host_metrics (PARTITION BY RANGE),
--      telemetry_activity_events (PARTITION BY RANGE)
--   5. Signed Agent Releases & Staged Rollouts
--   6. Authoritative tenantId sync trigger + Strict Fail-Closed PostgreSQL RLS
--      (ENABLE + FORCE ROW LEVEL SECURITY, ORG vs explicit TENANT_ADMIN scope)
-- ============================================================================

-- 1. Extend existing enums additively
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'COMMAND_ISSUED';
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'COMMAND_COMPLETED';
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'SITE_CREATED';
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'GROUP_CREATED';
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'RELEASE_PUBLISHED';

ALTER TYPE "PolicyTargetType" ADD VALUE IF NOT EXISTS 'TENANT';
ALTER TYPE "PolicyTargetType" ADD VALUE IF NOT EXISTS 'SITE';

-- 2. New enums for durable C2
CREATE TYPE "CommandStatus" AS ENUM (
  'PENDING',
  'DELIVERED',
  'ACKNOWLEDGED',
  'SUCCEEDED',
  'FAILED',
  'EXPIRED',
  'CANCELLED'
);

CREATE TYPE "CommandType" AS ENUM (
  'GET_AGENT_STATUS',
  'REFRESH_POLICY',
  'SYNC_TELEMETRY',
  'ENABLE_FOCUS_MODE',
  'DISABLE_FOCUS_MODE',
  'RESTART_AGENT',
  'LOCK_DEVICE',
  'QUARANTINE_DEVICE',
  'COLLECT_DIAGNOSTICS',
  'UPDATE_AGENT'
);

-- 3. Additive columns on existing tables
ALTER TABLE "organizations"
  ADD COLUMN IF NOT EXISTS "settings" JSONB;

ALTER TABLE "enrollment_tokens"
  ADD COLUMN IF NOT EXISTS "siteId" UUID,
  ADD COLUMN IF NOT EXISTS "groupId" UUID;

ALTER TABLE "devices"
  ADD COLUMN IF NOT EXISTS "tenantId" UUID,
  ADD COLUMN IF NOT EXISTS "siteId" UUID,
  ADD COLUMN IF NOT EXISTS "osVersion" TEXT,
  ADD COLUMN IF NOT EXISTS "ed25519PublicKey" TEXT,
  ADD COLUMN IF NOT EXISTS "keyFingerprint" TEXT,
  ADD COLUMN IF NOT EXISTS "keyVersion" INTEGER NOT NULL DEFAULT 1,
  ADD COLUMN IF NOT EXISTS "revokedAt" TIMESTAMP(3),
  ADD COLUMN IF NOT EXISTS "revokedReason" TEXT,
  ADD COLUMN IF NOT EXISTS "lastPolicyHash" TEXT,
  ADD COLUMN IF NOT EXISTS "lastIp" TEXT,
  ADD COLUMN IF NOT EXISTS "latestMetrics" JSONB;

ALTER TABLE "policies"
  ADD COLUMN IF NOT EXISTS "tenantId" UUID;

ALTER TABLE "compiled_policies"
  ADD COLUMN IF NOT EXISTS "tenantId" UUID,
  ADD COLUMN IF NOT EXISTS "organizationId" UUID,
  ADD COLUMN IF NOT EXISTS "payloadSha256" TEXT,
  ADD COLUMN IF NOT EXISTS "compilerVersion" TEXT NOT NULL DEFAULT '1.0.0';

-- Safe additive backfill of tenantId / organizationId on existing rows
UPDATE "devices" d
SET "tenantId" = o."tenantId"
FROM "organizations" o
WHERE d."organizationId" = o."id" AND d."tenantId" IS NULL;

UPDATE "policies" p
SET "tenantId" = o."tenantId"
FROM "organizations" o
WHERE p."organizationId" = o."id" AND p."tenantId" IS NULL;

UPDATE "compiled_policies" cp
SET "organizationId" = d."organizationId",
    "tenantId" = d."tenantId"
FROM "devices" d
WHERE cp."deviceId" = d."id"
  AND (cp."organizationId" IS NULL OR cp."tenantId" IS NULL);

-- 4. Hierarchy tables: sites, device_groups, device_group_memberships, organization_features
CREATE TABLE "sites" (
  "id" UUID NOT NULL DEFAULT gen_random_uuid(),
  "tenantId" UUID,
  "organizationId" UUID NOT NULL,
  "name" TEXT NOT NULL,
  "code" TEXT,
  "timezone" TEXT NOT NULL DEFAULT 'UTC',
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  "deletedAt" TIMESTAMP(3),
  CONSTRAINT "sites_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "sites_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE TABLE "device_groups" (
  "id" UUID NOT NULL DEFAULT gen_random_uuid(),
  "tenantId" UUID,
  "organizationId" UUID NOT NULL,
  "siteId" UUID,
  "parentGroupId" UUID,
  "name" TEXT NOT NULL,
  "groupType" TEXT NOT NULL DEFAULT 'GENERAL',
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  "deletedAt" TIMESTAMP(3),
  CONSTRAINT "device_groups_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "device_groups_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "device_groups_siteId_fkey" FOREIGN KEY ("siteId") REFERENCES "sites"("id") ON DELETE SET NULL ON UPDATE CASCADE,
  CONSTRAINT "device_groups_parentGroupId_fkey" FOREIGN KEY ("parentGroupId") REFERENCES "device_groups"("id") ON DELETE SET NULL ON UPDATE CASCADE
);

CREATE TABLE "device_group_memberships" (
  "deviceId" UUID NOT NULL,
  "groupId" UUID NOT NULL,
  "addedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "device_group_memberships_pkey" PRIMARY KEY ("deviceId", "groupId"),
  CONSTRAINT "device_group_memberships_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "devices"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "device_group_memberships_groupId_fkey" FOREIGN KEY ("groupId") REFERENCES "device_groups"("id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE TABLE "organization_features" (
  "id" UUID NOT NULL DEFAULT gen_random_uuid(),
  "tenantId" UUID,
  "organizationId" UUID NOT NULL,
  "featureKey" TEXT NOT NULL,
  "enabled" BOOLEAN NOT NULL DEFAULT true,
  "config" JSONB,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "organization_features_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "organization_features_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- Link devices.siteId -> sites.id
ALTER TABLE "devices"
  ADD CONSTRAINT "devices_siteId_fkey" FOREIGN KEY ("siteId") REFERENCES "sites"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- 5. Durable Commands table (PostgreSQL source of truth)
CREATE TABLE "device_commands" (
  "id" UUID NOT NULL DEFAULT gen_random_uuid(),
  "tenantId" UUID,
  "organizationId" UUID NOT NULL,
  "deviceId" UUID NOT NULL,
  "issuedByUserId" UUID,
  "type" "CommandType" NOT NULL,
  "payload" JSONB,
  "status" "CommandStatus" NOT NULL DEFAULT 'PENDING',
  "idempotencyKey" TEXT,
  "expiresAt" TIMESTAMP(3) NOT NULL,
  "deliveredAt" TIMESTAMP(3),
  "ackedAt" TIMESTAMP(3),
  "completedAt" TIMESTAMP(3),
  "resultPayload" JSONB,
  "errorCode" TEXT,
  "errorMessage" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "device_commands_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "device_commands_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "device_commands_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "devices"("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- 6. Cross-Partition Telemetry Idempotency Ledgers
CREATE TABLE "telemetry_batches" (
  "deviceId" UUID NOT NULL,
  "batchId" UUID NOT NULL,
  "tenantId" UUID,
  "organizationId" UUID NOT NULL,
  "receivedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "acceptedCount" INTEGER NOT NULL DEFAULT 0,
  "duplicateCount" INTEGER NOT NULL DEFAULT 0,
  CONSTRAINT "telemetry_batches_pkey" PRIMARY KEY ("deviceId", "batchId"),
  CONSTRAINT "telemetry_batches_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "devices"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "telemetry_batches_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE TABLE "telemetry_event_dedup" (
  "deviceId" UUID NOT NULL,
  "eventId" UUID NOT NULL,
  "occurredAt" TIMESTAMP(3) NOT NULL,
  "ingestedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "telemetry_event_dedup_pkey" PRIMARY KEY ("deviceId", "eventId"),
  CONSTRAINT "telemetry_event_dedup_deviceId_fkey" FOREIGN KEY ("deviceId") REFERENCES "devices"("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- 7. Declaratively Range-Partitioned Telemetry Tables (partitioned by server ingestedAt)
CREATE TABLE "telemetry_host_metrics" (
  "eventId" UUID NOT NULL,
  "tenantId" UUID,
  "organizationId" UUID NOT NULL,
  "deviceId" UUID NOT NULL,
  "occurredAt" TIMESTAMP(3) NOT NULL,
  "ingestedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "cpuPercent" DOUBLE PRECISION,
  "memoryUsedMb" DOUBLE PRECISION,
  "memoryTotalMb" DOUBLE PRECISION,
  "diskFreeGb" DOUBLE PRECISION,
  "uptimeSecs" BIGINT,
  "payload" JSONB,
  CONSTRAINT "telemetry_host_metrics_pkey" PRIMARY KEY ("deviceId", "eventId", "ingestedAt")
) PARTITION BY RANGE ("ingestedAt");

CREATE TABLE "telemetry_host_metrics_2026_12"
  PARTITION OF "telemetry_host_metrics"
  FOR VALUES FROM ('2026-12-01 00:00:00') TO ('2027-01-01 00:00:00');

CREATE TABLE "telemetry_host_metrics_2027_01"
  PARTITION OF "telemetry_host_metrics"
  FOR VALUES FROM ('2027-01-01 00:00:00') TO ('2027-02-01 00:00:00');

CREATE TABLE "telemetry_host_metrics_default"
  PARTITION OF "telemetry_host_metrics" DEFAULT;

CREATE TABLE "telemetry_activity_events" (
  "eventId" UUID NOT NULL,
  "tenantId" UUID,
  "organizationId" UUID NOT NULL,
  "deviceId" UUID NOT NULL,
  "occurredAt" TIMESTAMP(3) NOT NULL,
  "ingestedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "eventType" TEXT NOT NULL,
  "action" TEXT NOT NULL,
  "target" TEXT,
  "payload" JSONB,
  CONSTRAINT "telemetry_activity_events_pkey" PRIMARY KEY ("deviceId", "eventId", "ingestedAt")
) PARTITION BY RANGE ("ingestedAt");

CREATE TABLE "telemetry_activity_events_2026_12"
  PARTITION OF "telemetry_activity_events"
  FOR VALUES FROM ('2026-12-01 00:00:00') TO ('2027-01-01 00:00:00');

CREATE TABLE "telemetry_activity_events_2027_01"
  PARTITION OF "telemetry_activity_events"
  FOR VALUES FROM ('2027-01-01 00:00:00') TO ('2027-02-01 00:00:00');

CREATE TABLE "telemetry_activity_events_default"
  PARTITION OF "telemetry_activity_events" DEFAULT;

-- 8. Agent Releases & Staged Rollouts
CREATE TABLE "agent_releases" (
  "id" UUID NOT NULL DEFAULT gen_random_uuid(),
  "version" TEXT NOT NULL,
  "channel" TEXT NOT NULL DEFAULT 'stable',
  "os" TEXT NOT NULL DEFAULT 'windows',
  "arch" TEXT NOT NULL DEFAULT 'x86_64',
  "artifactUrl" TEXT NOT NULL,
  "sha256" TEXT NOT NULL,
  "ed25519Signature" TEXT NOT NULL,
  "minUpgradeVersion" TEXT,
  "mandatory" BOOLEAN NOT NULL DEFAULT false,
  "releasedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "agent_releases_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "device_update_rollouts" (
  "id" UUID NOT NULL DEFAULT gen_random_uuid(),
  "tenantId" UUID,
  "organizationId" UUID NOT NULL,
  "targetType" "PolicyTargetType" NOT NULL,
  "targetId" UUID NOT NULL,
  "releaseId" UUID NOT NULL,
  "status" TEXT NOT NULL DEFAULT 'ACTIVE',
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "device_update_rollouts_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "device_update_rollouts_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "device_update_rollouts_releaseId_fkey" FOREIGN KEY ("releaseId") REFERENCES "agent_releases"("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- 9. Indexes & Unique Constraints
CREATE UNIQUE INDEX "devices_ed25519PublicKey_key" ON "devices"("ed25519PublicKey");
CREATE UNIQUE INDEX "devices_keyFingerprint_key" ON "devices"("keyFingerprint");
CREATE INDEX "devices_tenantId_organizationId_idx" ON "devices"("tenantId", "organizationId");
CREATE INDEX "devices_siteId_idx" ON "devices"("siteId");

CREATE INDEX "sites_tenantId_organizationId_idx" ON "sites"("tenantId", "organizationId");
CREATE INDEX "sites_organizationId_idx" ON "sites"("organizationId");

CREATE INDEX "device_groups_tenantId_organizationId_idx" ON "device_groups"("tenantId", "organizationId");
CREATE INDEX "device_groups_organizationId_idx" ON "device_groups"("organizationId");
CREATE INDEX "device_groups_siteId_idx" ON "device_groups"("siteId");

CREATE INDEX "device_group_memberships_groupId_idx" ON "device_group_memberships"("groupId");

CREATE UNIQUE INDEX "organization_features_organizationId_featureKey_key" ON "organization_features"("organizationId", "featureKey");
CREATE INDEX "organization_features_tenantId_organizationId_idx" ON "organization_features"("tenantId", "organizationId");

CREATE INDEX "policies_tenantId_organizationId_idx" ON "policies"("tenantId", "organizationId");
CREATE INDEX "compiled_policies_tenantId_organizationId_idx" ON "compiled_policies"("tenantId", "organizationId");

CREATE UNIQUE INDEX "device_commands_organizationId_idempotencyKey_key" ON "device_commands"("organizationId", "idempotencyKey");
CREATE INDEX "device_commands_tenantId_organizationId_idx" ON "device_commands"("tenantId", "organizationId");
CREATE INDEX "device_commands_deviceId_status_expiresAt_idx" ON "device_commands"("deviceId", "status", "expiresAt");

CREATE INDEX "telemetry_batches_tenantId_organizationId_idx" ON "telemetry_batches"("tenantId", "organizationId");
CREATE INDEX "telemetry_event_dedup_ingestedAt_idx" ON "telemetry_event_dedup"("ingestedAt");

CREATE INDEX "telemetry_host_metrics_org_device_occurred_idx" ON "telemetry_host_metrics"("organizationId", "deviceId", "occurredAt" DESC);
CREATE INDEX "telemetry_activity_events_org_device_occurred_idx" ON "telemetry_activity_events"("organizationId", "deviceId", "occurredAt" DESC);

CREATE UNIQUE INDEX "agent_releases_version_channel_os_arch_key" ON "agent_releases"("version", "channel", "os", "arch");
CREATE INDEX "device_update_rollouts_tenantId_organizationId_idx" ON "device_update_rollouts"("tenantId", "organizationId");
CREATE INDEX "device_update_rollouts_releaseId_idx" ON "device_update_rollouts"("releaseId");

-- 10. Authoritative tenantId synchronization trigger (prevents missing or spoofed tenantId)
CREATE OR REPLACE FUNCTION veyonix_sync_tenant_id()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  expected_tenant UUID;
BEGIN
  IF NEW."organizationId" IS NOT NULL THEN
    SELECT "tenantId" INTO expected_tenant
    FROM "organizations"
    WHERE "id" = NEW."organizationId";

    IF expected_tenant IS NULL THEN
      RAISE EXCEPTION 'Invalid organizationId %: organization not found', NEW."organizationId"
        USING ERRCODE = '23503';
    END IF;

    IF NEW."tenantId" IS NULL THEN
      NEW."tenantId" := expected_tenant;
    ELSIF NEW."tenantId" <> expected_tenant THEN
      RAISE EXCEPTION 'tenantId % does not match organization % tenant %', NEW."tenantId", NEW."organizationId", expected_tenant
        USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION veyonix_sync_compiled_policy_scope()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  dev_org UUID;
  dev_tenant UUID;
BEGIN
  SELECT "organizationId", "tenantId" INTO dev_org, dev_tenant
  FROM "devices"
  WHERE "id" = NEW."deviceId";

  IF dev_org IS NOT NULL THEN
    IF NEW."organizationId" IS NULL THEN
      NEW."organizationId" := dev_org;
    END IF;
    IF NEW."tenantId" IS NULL THEN
      NEW."tenantId" := dev_tenant;
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

CREATE TRIGGER trg_sync_tenant_sites BEFORE INSERT OR UPDATE ON "sites" FOR EACH ROW EXECUTE FUNCTION veyonix_sync_tenant_id();
CREATE TRIGGER trg_sync_tenant_device_groups BEFORE INSERT OR UPDATE ON "device_groups" FOR EACH ROW EXECUTE FUNCTION veyonix_sync_tenant_id();
CREATE TRIGGER trg_sync_tenant_org_features BEFORE INSERT OR UPDATE ON "organization_features" FOR EACH ROW EXECUTE FUNCTION veyonix_sync_tenant_id();
CREATE TRIGGER trg_sync_tenant_devices BEFORE INSERT OR UPDATE ON "devices" FOR EACH ROW EXECUTE FUNCTION veyonix_sync_tenant_id();
CREATE TRIGGER trg_sync_tenant_policies BEFORE INSERT OR UPDATE ON "policies" FOR EACH ROW EXECUTE FUNCTION veyonix_sync_tenant_id();
CREATE TRIGGER trg_sync_scope_compiled_policies BEFORE INSERT OR UPDATE ON "compiled_policies" FOR EACH ROW EXECUTE FUNCTION veyonix_sync_compiled_policy_scope();
CREATE TRIGGER trg_sync_tenant_device_commands BEFORE INSERT OR UPDATE ON "device_commands" FOR EACH ROW EXECUTE FUNCTION veyonix_sync_tenant_id();
CREATE TRIGGER trg_sync_tenant_telemetry_batches BEFORE INSERT OR UPDATE ON "telemetry_batches" FOR EACH ROW EXECUTE FUNCTION veyonix_sync_tenant_id();
CREATE TRIGGER trg_sync_tenant_telemetry_host_metrics BEFORE INSERT OR UPDATE ON "telemetry_host_metrics" FOR EACH ROW EXECUTE FUNCTION veyonix_sync_tenant_id();
CREATE TRIGGER trg_sync_tenant_telemetry_activity_events BEFORE INSERT OR UPDATE ON "telemetry_activity_events" FOR EACH ROW EXECUTE FUNCTION veyonix_sync_tenant_id();
CREATE TRIGGER trg_sync_tenant_update_rollouts BEFORE INSERT OR UPDATE ON "device_update_rollouts" FOR EACH ROW EXECUTE FUNCTION veyonix_sync_tenant_id();

-- 11. Strict Fail-Closed PostgreSQL Row-Level Security (RLS)
-- Missing app.tenant_id, missing app.scope_mode, or ORG mode with missing
-- app.organization_id ALWAYS evaluates FALSE (0 rows visible, writes rejected).
DO $$
DECLARE
  tbl TEXT;
  rls_tables TEXT[] := ARRAY[
    'sites',
    'device_groups',
    'organization_features',
    'devices',
    'policies',
    'compiled_policies',
    'device_commands',
    'telemetry_batches',
    'telemetry_host_metrics',
    'telemetry_activity_events',
    'device_update_rollouts'
  ];
BEGIN
  FOREACH tbl IN ARRAY rls_tables LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
    EXECUTE format('DROP POLICY IF EXISTS %I ON %I', tbl || '_strict_isolation', tbl);
    EXECUTE format($policy$
      CREATE POLICY %I ON %I
        USING (
          "tenantId" = NULLIF(current_setting('app.tenant_id', true), '')::uuid
          AND (
            (
              current_setting('app.scope_mode', true) = 'ORG'
              AND "organizationId" = NULLIF(current_setting('app.organization_id', true), '')::uuid
            )
            OR (
              current_setting('app.scope_mode', true) = 'TENANT_ADMIN'
              AND current_setting('app.tenant_admin_authorized', true) = 'true'
            )
          )
        )
        WITH CHECK (
          "tenantId" = NULLIF(current_setting('app.tenant_id', true), '')::uuid
          AND "organizationId" = NULLIF(current_setting('app.organization_id', true), '')::uuid
          AND current_setting('app.scope_mode', true) IN ('ORG', 'TENANT_ADMIN')
        )
    $policy$, tbl || '_strict_isolation', tbl);
  END LOOP;
END $$;

-- 12. Idempotent non-superuser runtime role (NOSUPERUSER NOBYPASSRLS)
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veyonix_app') THEN
    CREATE ROLE veyonix_app NOLOGIN NOSUPERUSER NOBYPASSRLS;
  END IF;
EXCEPTION
  WHEN insufficient_privilege THEN
    NULL;
END $$;

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veyonix_app') THEN
    GRANT USAGE ON SCHEMA public TO veyonix_app;
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO veyonix_app;
    GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO veyonix_app;
    ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO veyonix_app;
  END IF;
EXCEPTION
  WHEN insufficient_privilege THEN
    NULL;
END $$;
