-- ============================================================================
-- Tier 0 Remediation (IRA-001):
--   1. Provision dedicated non-superuser, NOBYPASSRLS login role `veyonix_runtime`
--      with zero DDL privileges and zero access to `_prisma_migrations`
--   2. Standardize fail-closed ORG, TENANT_ADMIN, and DEVICE RLS predicates
--   3. Expand ENABLE + FORCE ROW LEVEL SECURITY to 7 additional tenant tables:
--      policy_versions, device_assignments, device_group_memberships,
--      telemetry_event_dedup, enrollment_tokens, invitations, audit_logs
--      (total: 19 tenant-scoped RLS tables)
--   4. Provide narrowly scoped SECURITY DEFINER boundary functions strictly for
--      pre-auth lookup, atomic enrollment token consumption, and scheduled cleanup
-- ============================================================================

-- 1. Roles & Least-Privilege Runtime Permissions
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veyonix_app') THEN
    CREATE ROLE veyonix_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veyonix_runtime') THEN
    CREATE ROLE veyonix_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS INHERIT;
  ELSE
    ALTER ROLE veyonix_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS INHERIT;
  END IF;

  GRANT veyonix_app TO veyonix_runtime;
END $$;

GRANT USAGE ON SCHEMA public TO veyonix_app;
REVOKE CREATE ON SCHEMA public FROM veyonix_app, veyonix_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO veyonix_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO veyonix_app;

ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO veyonix_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO veyonix_app;

DO $$
BEGIN
  IF to_regclass('public."_prisma_migrations"') IS NOT NULL THEN
    REVOKE ALL ON TABLE public."_prisma_migrations" FROM veyonix_app, veyonix_runtime;
  END IF;
END $$;

-- 2. Canonical Fail-Closed RLS Predicate Functions
CREATE OR REPLACE FUNCTION veyonix_rls_org_match(row_tenant UUID, row_org UUID)
RETURNS BOOLEAN
LANGUAGE SQL
STABLE
AS $$
  SELECT
    (
      current_setting('app.scope_mode', true) = 'ORG'
      AND nullif(current_setting('app.organization_id', true), '') IS NOT NULL
      AND row_org = nullif(current_setting('app.organization_id', true), '')::uuid
      AND (
        nullif(current_setting('app.tenant_id', true), '') IS NULL
        OR row_tenant = nullif(current_setting('app.tenant_id', true), '')::uuid
      )
    )
    OR (
      current_setting('app.scope_mode', true) = 'TENANT_ADMIN'
      AND current_setting('app.tenant_admin_authorized', true) = 'true'
      AND nullif(current_setting('app.tenant_id', true), '') IS NOT NULL
      AND row_tenant = nullif(current_setting('app.tenant_id', true), '')::uuid
    );
$$;

CREATE OR REPLACE FUNCTION veyonix_rls_device_match(row_tenant UUID, row_org UUID, row_device UUID)
RETURNS BOOLEAN
LANGUAGE SQL
STABLE
AS $$
  SELECT
    current_setting('app.scope_mode', true) = 'DEVICE'
    AND nullif(current_setting('app.organization_id', true), '') IS NOT NULL
    AND nullif(current_setting('app.device_id', true), '') IS NOT NULL
    AND row_org = nullif(current_setting('app.organization_id', true), '')::uuid
    AND row_device = nullif(current_setting('app.device_id', true), '')::uuid
    AND (
      nullif(current_setting('app.tenant_id', true), '') IS NULL
      OR row_tenant = nullif(current_setting('app.tenant_id', true), '')::uuid
    );
$$;

-- 3. Additive Scope Columns & Backfills for 7 Newly RLS-Protected Tables

-- 3a. policy_versions
ALTER TABLE "policy_versions"
  ADD COLUMN IF NOT EXISTS "tenantId" UUID,
  ADD COLUMN IF NOT EXISTS "organizationId" UUID;

UPDATE "policy_versions" pv
SET "organizationId" = p."organizationId",
    "tenantId" = COALESCE(p."tenantId", o."tenantId")
FROM "policies" p
JOIN "organizations" o ON o."id" = p."organizationId"
WHERE pv."policyId" = p."id";

CREATE INDEX IF NOT EXISTS "policy_versions_tenantId_organizationId_idx"
  ON "policy_versions"("tenantId", "organizationId");

-- 3b. device_assignments
ALTER TABLE "device_assignments"
  ADD COLUMN IF NOT EXISTS "tenantId" UUID,
  ADD COLUMN IF NOT EXISTS "organizationId" UUID;

UPDATE "device_assignments" da
SET "organizationId" = d."organizationId",
    "tenantId" = COALESCE(d."tenantId", o."tenantId")
FROM "devices" d
JOIN "organizations" o ON o."id" = d."organizationId"
WHERE da."deviceId" = d."id";

CREATE INDEX IF NOT EXISTS "device_assignments_tenantId_organizationId_idx"
  ON "device_assignments"("tenantId", "organizationId");

-- 3c. device_group_memberships
ALTER TABLE "device_group_memberships"
  ADD COLUMN IF NOT EXISTS "tenantId" UUID,
  ADD COLUMN IF NOT EXISTS "organizationId" UUID;

UPDATE "device_group_memberships" dgm
SET "organizationId" = d."organizationId",
    "tenantId" = COALESCE(d."tenantId", o."tenantId")
FROM "devices" d
JOIN "organizations" o ON o."id" = d."organizationId"
WHERE dgm."deviceId" = d."id";

CREATE INDEX IF NOT EXISTS "device_group_memberships_tenantId_organizationId_idx"
  ON "device_group_memberships"("tenantId", "organizationId");

-- 3d. telemetry_event_dedup
ALTER TABLE "telemetry_event_dedup"
  ADD COLUMN IF NOT EXISTS "tenantId" UUID,
  ADD COLUMN IF NOT EXISTS "organizationId" UUID;

UPDATE "telemetry_event_dedup" ted
SET "organizationId" = d."organizationId",
    "tenantId" = COALESCE(d."tenantId", o."tenantId")
FROM "devices" d
JOIN "organizations" o ON o."id" = d."organizationId"
WHERE ted."deviceId" = d."id";

CREATE INDEX IF NOT EXISTS "telemetry_event_dedup_tenantId_organizationId_idx"
  ON "telemetry_event_dedup"("tenantId", "organizationId");

-- 3e. enrollment_tokens
ALTER TABLE "enrollment_tokens"
  ADD COLUMN IF NOT EXISTS "tenantId" UUID;

UPDATE "enrollment_tokens" et
SET "tenantId" = o."tenantId"
FROM "organizations" o
WHERE et."organizationId" = o."id";

CREATE INDEX IF NOT EXISTS "enrollment_tokens_tenantId_organizationId_idx"
  ON "enrollment_tokens"("tenantId", "organizationId");

-- 3f. invitations
ALTER TABLE "invitations"
  ADD COLUMN IF NOT EXISTS "tenantId" UUID;

UPDATE "invitations" i
SET "tenantId" = o."tenantId"
FROM "organizations" o
WHERE i."organizationId" = o."id";

CREATE INDEX IF NOT EXISTS "invitations_tenantId_organizationId_idx"
  ON "invitations"("tenantId", "organizationId");

-- 3g. audit_logs
ALTER TABLE "audit_logs"
  ADD COLUMN IF NOT EXISTS "tenantId" UUID;

UPDATE "audit_logs" al
SET "tenantId" = o."tenantId"
FROM "organizations" o
WHERE al."organizationId" = o."id"
  AND al."organizationId" IS NOT NULL;

CREATE INDEX IF NOT EXISTS "audit_logs_tenantId_organizationId_idx"
  ON "audit_logs"("tenantId", "organizationId");

-- 4. Authoritative Scope-Sync & Cross-Tenant Guard Triggers

CREATE OR REPLACE FUNCTION veyonix_sync_policy_version_scope()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  pol_org UUID;
  pol_tenant UUID;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF OLD."policyId" IS DISTINCT FROM NEW."policyId"
       OR OLD."organizationId" IS DISTINCT FROM NEW."organizationId"
       OR OLD."tenantId" IS DISTINCT FROM NEW."tenantId" THEN
      RAISE EXCEPTION 'Cannot move policy_versions across policy, organization, or tenant boundaries'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  SELECT p."organizationId", COALESCE(p."tenantId", o."tenantId")
  INTO pol_org, pol_tenant
  FROM "policies" p
  JOIN "organizations" o ON o."id" = p."organizationId"
  WHERE p."id" = NEW."policyId";

  IF pol_org IS NULL THEN
    RAISE EXCEPTION 'Invalid policyId % for policy_versions', NEW."policyId"
      USING ERRCODE = '23503';
  END IF;

  IF NEW."organizationId" IS NULL THEN
    NEW."organizationId" := pol_org;
  ELSIF NEW."organizationId" <> pol_org THEN
    RAISE EXCEPTION 'policy_versions.organizationId % does not match policy organization %', NEW."organizationId", pol_org
      USING ERRCODE = '42501';
  END IF;

  IF NEW."tenantId" IS NULL THEN
    NEW."tenantId" := pol_tenant;
  ELSIF NEW."tenantId" <> pol_tenant THEN
    RAISE EXCEPTION 'policy_versions.tenantId % does not match policy tenant %', NEW."tenantId", pol_tenant
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION veyonix_sync_device_owned_scope()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  dev_org UUID;
  dev_tenant UUID;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF OLD."deviceId" IS DISTINCT FROM NEW."deviceId"
       OR OLD."organizationId" IS DISTINCT FROM NEW."organizationId"
       OR OLD."tenantId" IS DISTINCT FROM NEW."tenantId" THEN
      RAISE EXCEPTION 'Cannot move device-owned record across device, organization, or tenant boundaries'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  SELECT d."organizationId", COALESCE(d."tenantId", o."tenantId")
  INTO dev_org, dev_tenant
  FROM "devices" d
  JOIN "organizations" o ON o."id" = d."organizationId"
  WHERE d."id" = NEW."deviceId";

  IF dev_org IS NULL THEN
    RAISE EXCEPTION 'Invalid deviceId %', NEW."deviceId"
      USING ERRCODE = '23503';
  END IF;

  IF NEW."organizationId" IS NULL THEN
    NEW."organizationId" := dev_org;
  ELSIF NEW."organizationId" <> dev_org THEN
    RAISE EXCEPTION 'organizationId % does not match device organization %', NEW."organizationId", dev_org
      USING ERRCODE = '42501';
  END IF;

  IF NEW."tenantId" IS NULL THEN
    NEW."tenantId" := dev_tenant;
  ELSIF NEW."tenantId" <> dev_tenant THEN
    RAISE EXCEPTION 'tenantId % does not match device tenant %', NEW."tenantId", dev_tenant
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION veyonix_validate_device_group_membership_scope()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  dev_org UUID;
  dev_tenant UUID;
  grp_org UUID;
  grp_tenant UUID;
BEGIN
  SELECT d."organizationId", COALESCE(d."tenantId", o."tenantId")
  INTO dev_org, dev_tenant
  FROM "devices" d
  JOIN "organizations" o ON o."id" = d."organizationId"
  WHERE d."id" = NEW."deviceId"
    AND d."deletedAt" IS NULL;

  SELECT g."organizationId", COALESCE(g."tenantId", o."tenantId")
  INTO grp_org, grp_tenant
  FROM "device_groups" g
  JOIN "organizations" o ON o."id" = g."organizationId"
  WHERE g."id" = NEW."groupId"
    AND g."deletedAt" IS NULL;

  IF dev_org IS NULL OR grp_org IS NULL THEN
    RAISE EXCEPTION 'Device or group does not exist for device_group_memberships'
      USING ERRCODE = '23503';
  END IF;

  IF dev_org <> grp_org OR dev_tenant <> grp_tenant THEN
    RAISE EXCEPTION 'Cross-organization device_group_memberships rejected (device org %, group org %)', dev_org, grp_org
      USING ERRCODE = '42501';
  END IF;

  IF NEW."organizationId" IS NULL THEN
    NEW."organizationId" := dev_org;
  ELSIF NEW."organizationId" <> dev_org THEN
    RAISE EXCEPTION 'device_group_memberships.organizationId % does not match device organization %', NEW."organizationId", dev_org
      USING ERRCODE = '42501';
  END IF;

  IF NEW."tenantId" IS NULL THEN
    NEW."tenantId" := dev_tenant;
  ELSIF NEW."tenantId" <> dev_tenant THEN
    RAISE EXCEPTION 'device_group_memberships.tenantId % does not match device tenant %', NEW."tenantId", dev_tenant
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION veyonix_sync_optional_org_tenant_id()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  expected_tenant UUID;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF OLD."organizationId" IS DISTINCT FROM NEW."organizationId"
       OR (OLD."tenantId" IS NOT NULL AND OLD."tenantId" IS DISTINCT FROM NEW."tenantId") THEN
      RAISE EXCEPTION 'Cannot mutate audit_logs organizationId or tenantId'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  IF NEW."organizationId" IS NOT NULL THEN
    SELECT "tenantId" INTO expected_tenant
    FROM "organizations"
    WHERE "id" = NEW."organizationId";

    IF expected_tenant IS NULL THEN
      RAISE EXCEPTION 'Invalid audit_logs.organizationId %', NEW."organizationId"
        USING ERRCODE = '23503';
    END IF;

    IF NEW."tenantId" IS NULL THEN
      NEW."tenantId" := expected_tenant;
    ELSIF NEW."tenantId" <> expected_tenant THEN
      RAISE EXCEPTION 'audit_logs.tenantId % does not match organization tenant %', NEW."tenantId", expected_tenant
        USING ERRCODE = '42501';
    END IF;
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_policy_versions_scope ON "policy_versions";
CREATE TRIGGER trg_policy_versions_scope
  BEFORE INSERT OR UPDATE ON "policy_versions"
  FOR EACH ROW EXECUTE FUNCTION veyonix_sync_policy_version_scope();

DROP TRIGGER IF EXISTS trg_device_assignments_scope ON "device_assignments";
CREATE TRIGGER trg_device_assignments_scope
  BEFORE INSERT OR UPDATE ON "device_assignments"
  FOR EACH ROW EXECUTE FUNCTION veyonix_sync_device_owned_scope();

DROP TRIGGER IF EXISTS trg_device_group_memberships_scope ON "device_group_memberships";
CREATE TRIGGER trg_device_group_memberships_scope
  BEFORE INSERT OR UPDATE ON "device_group_memberships"
  FOR EACH ROW EXECUTE FUNCTION veyonix_validate_device_group_membership_scope();

DROP TRIGGER IF EXISTS trg_telemetry_event_dedup_scope ON "telemetry_event_dedup";
CREATE TRIGGER trg_telemetry_event_dedup_scope
  BEFORE INSERT OR UPDATE ON "telemetry_event_dedup"
  FOR EACH ROW EXECUTE FUNCTION veyonix_sync_device_owned_scope();

DROP TRIGGER IF EXISTS trg_enrollment_tokens_sync_tenant ON "enrollment_tokens";
CREATE TRIGGER trg_enrollment_tokens_sync_tenant
  BEFORE INSERT OR UPDATE ON "enrollment_tokens"
  FOR EACH ROW EXECUTE FUNCTION veyonix_sync_tenant_id();

DROP TRIGGER IF EXISTS trg_invitations_sync_tenant ON "invitations";
CREATE TRIGGER trg_invitations_sync_tenant
  BEFORE INSERT OR UPDATE ON "invitations"
  FOR EACH ROW EXECUTE FUNCTION veyonix_sync_tenant_id();

DROP TRIGGER IF EXISTS trg_audit_logs_sync_tenant ON "audit_logs";
CREATE TRIGGER trg_audit_logs_sync_tenant
  BEFORE INSERT OR UPDATE ON "audit_logs"
  FOR EACH ROW EXECUTE FUNCTION veyonix_sync_optional_org_tenant_id();

-- 5. Enable & FORCE RLS on the 7 Newly Protected Tables

-- 5a. policy_versions
ALTER TABLE "policy_versions" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "policy_versions" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS policy_versions_tenant_isolation ON "policy_versions";
CREATE POLICY policy_versions_tenant_isolation ON "policy_versions"
  FOR ALL TO veyonix_app
  USING (veyonix_rls_org_match("tenantId", "organizationId"))
  WITH CHECK (veyonix_rls_org_match("tenantId", "organizationId"));

-- 5b. enrollment_tokens
ALTER TABLE "enrollment_tokens" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "enrollment_tokens" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS enrollment_tokens_tenant_isolation ON "enrollment_tokens";
CREATE POLICY enrollment_tokens_tenant_isolation ON "enrollment_tokens"
  FOR ALL TO veyonix_app
  USING (veyonix_rls_org_match("tenantId", "organizationId"))
  WITH CHECK (veyonix_rls_org_match("tenantId", "organizationId"));

-- 5c. invitations
ALTER TABLE "invitations" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "invitations" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS invitations_tenant_isolation ON "invitations";
CREATE POLICY invitations_tenant_isolation ON "invitations"
  FOR ALL TO veyonix_app
  USING (veyonix_rls_org_match("tenantId", "organizationId"))
  WITH CHECK (veyonix_rls_org_match("tenantId", "organizationId"));

-- 5d. device_assignments
ALTER TABLE "device_assignments" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "device_assignments" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS device_assignments_org_all ON "device_assignments";
CREATE POLICY device_assignments_org_all ON "device_assignments"
  FOR ALL TO veyonix_app
  USING (veyonix_rls_org_match("tenantId", "organizationId"))
  WITH CHECK (veyonix_rls_org_match("tenantId", "organizationId"));
DROP POLICY IF EXISTS device_assignments_device_select ON "device_assignments";
CREATE POLICY device_assignments_device_select ON "device_assignments"
  FOR SELECT TO veyonix_app
  USING (veyonix_rls_device_match("tenantId", "organizationId", "deviceId"));

-- 5e. device_group_memberships
ALTER TABLE "device_group_memberships" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "device_group_memberships" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS device_group_memberships_org_all ON "device_group_memberships";
CREATE POLICY device_group_memberships_org_all ON "device_group_memberships"
  FOR ALL TO veyonix_app
  USING (veyonix_rls_org_match("tenantId", "organizationId"))
  WITH CHECK (veyonix_rls_org_match("tenantId", "organizationId"));
DROP POLICY IF EXISTS device_group_memberships_device_select ON "device_group_memberships";
CREATE POLICY device_group_memberships_device_select ON "device_group_memberships"
  FOR SELECT TO veyonix_app
  USING (veyonix_rls_device_match("tenantId", "organizationId", "deviceId"));

-- 5f. telemetry_event_dedup
ALTER TABLE "telemetry_event_dedup" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "telemetry_event_dedup" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS telemetry_event_dedup_org_all ON "telemetry_event_dedup";
CREATE POLICY telemetry_event_dedup_org_all ON "telemetry_event_dedup"
  FOR ALL TO veyonix_app
  USING (veyonix_rls_org_match("tenantId", "organizationId"))
  WITH CHECK (veyonix_rls_org_match("tenantId", "organizationId"));
DROP POLICY IF EXISTS telemetry_event_dedup_device_select ON "telemetry_event_dedup";
CREATE POLICY telemetry_event_dedup_device_select ON "telemetry_event_dedup"
  FOR SELECT TO veyonix_app
  USING (veyonix_rls_device_match("tenantId", "organizationId", "deviceId"));
DROP POLICY IF EXISTS telemetry_event_dedup_device_insert ON "telemetry_event_dedup";
CREATE POLICY telemetry_event_dedup_device_insert ON "telemetry_event_dedup"
  FOR INSERT TO veyonix_app
  WITH CHECK (veyonix_rls_device_match("tenantId", "organizationId", "deviceId"));

-- 5g. audit_logs (append-only for active org/device/system-auth events; strict org-scoped SELECT)
ALTER TABLE "audit_logs" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "audit_logs" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_logs_select_isolation ON "audit_logs";
CREATE POLICY audit_logs_select_isolation ON "audit_logs"
  FOR SELECT TO veyonix_app
  USING (veyonix_rls_org_match("tenantId", "organizationId"));
DROP POLICY IF EXISTS audit_logs_insert_isolation ON "audit_logs";
CREATE POLICY audit_logs_insert_isolation ON "audit_logs"
  FOR INSERT TO veyonix_app
  WITH CHECK (
    "organizationId" IS NULL
    OR veyonix_rls_org_match("tenantId", "organizationId")
    OR (
      current_setting('app.scope_mode', true) = 'DEVICE'
      AND nullif(current_setting('app.organization_id', true), '') IS NOT NULL
      AND "organizationId" = nullif(current_setting('app.organization_id', true), '')::uuid
    )
  );

-- 6. Upgrade Device-Accessible Existing RLS Tables to Support Least-Privilege DEVICE Scope

-- 6a. devices (DEVICE may only SELECT/UPDATE its own row; never INSERT/DELETE)
DROP POLICY IF EXISTS devices_device_select ON "devices";
CREATE POLICY devices_device_select ON "devices"
  FOR SELECT TO veyonix_app
  USING (veyonix_rls_device_match("tenantId", "organizationId", "id"));
DROP POLICY IF EXISTS devices_device_update ON "devices";
CREATE POLICY devices_device_update ON "devices"
  FOR UPDATE TO veyonix_app
  USING (veyonix_rls_device_match("tenantId", "organizationId", "id"))
  WITH CHECK (veyonix_rls_device_match("tenantId", "organizationId", "id"));

-- 6b. compiled_policies (DEVICE may only SELECT its own compiled policies)
DROP POLICY IF EXISTS compiled_policies_device_select ON "compiled_policies";
CREATE POLICY compiled_policies_device_select ON "compiled_policies"
  FOR SELECT TO veyonix_app
  USING (veyonix_rls_device_match("tenantId", "organizationId", "deviceId"));

-- 6c. device_commands (DEVICE may only SELECT/UPDATE its own commands)
DROP POLICY IF EXISTS device_commands_device_select ON "device_commands";
CREATE POLICY device_commands_device_select ON "device_commands"
  FOR SELECT TO veyonix_app
  USING (veyonix_rls_device_match("tenantId", "organizationId", "deviceId"));
DROP POLICY IF EXISTS device_commands_device_update ON "device_commands";
CREATE POLICY device_commands_device_update ON "device_commands"
  FOR UPDATE TO veyonix_app
  USING (veyonix_rls_device_match("tenantId", "organizationId", "deviceId"))
  WITH CHECK (veyonix_rls_device_match("tenantId", "organizationId", "deviceId"));

-- 6d. telemetry_batches (DEVICE may only SELECT/INSERT its own batches)
DROP POLICY IF EXISTS telemetry_batches_device_select ON "telemetry_batches";
CREATE POLICY telemetry_batches_device_select ON "telemetry_batches"
  FOR SELECT TO veyonix_app
  USING (veyonix_rls_device_match("tenantId", "organizationId", "deviceId"));
DROP POLICY IF EXISTS telemetry_batches_device_insert ON "telemetry_batches";
CREATE POLICY telemetry_batches_device_insert ON "telemetry_batches"
  FOR INSERT TO veyonix_app
  WITH CHECK (veyonix_rls_device_match("tenantId", "organizationId", "deviceId"));

-- 6e. telemetry_host_metrics (DEVICE may only SELECT/INSERT its own metrics)
DROP POLICY IF EXISTS telemetry_host_metrics_device_select ON "telemetry_host_metrics";
CREATE POLICY telemetry_host_metrics_device_select ON "telemetry_host_metrics"
  FOR SELECT TO veyonix_app
  USING (veyonix_rls_device_match("tenantId", "organizationId", "deviceId"));
DROP POLICY IF EXISTS telemetry_host_metrics_device_insert ON "telemetry_host_metrics";
CREATE POLICY telemetry_host_metrics_device_insert ON "telemetry_host_metrics"
  FOR INSERT TO veyonix_app
  WITH CHECK (veyonix_rls_device_match("tenantId", "organizationId", "deviceId"));

-- 6f. telemetry_activity_events (DEVICE may only SELECT/INSERT its own events)
DROP POLICY IF EXISTS telemetry_activity_events_device_select ON "telemetry_activity_events";
CREATE POLICY telemetry_activity_events_device_select ON "telemetry_activity_events"
  FOR SELECT TO veyonix_app
  USING (veyonix_rls_device_match("tenantId", "organizationId", "deviceId"));
DROP POLICY IF EXISTS telemetry_activity_events_device_insert ON "telemetry_activity_events";
CREATE POLICY telemetry_activity_events_device_insert ON "telemetry_activity_events"
  FOR INSERT TO veyonix_app
  WITH CHECK (veyonix_rls_device_match("tenantId", "organizationId", "deviceId"));

-- 6g. device_update_rollouts (DEVICE read-only within own org)
DROP POLICY IF EXISTS device_update_rollouts_device_select ON "device_update_rollouts";
CREATE POLICY device_update_rollouts_device_select ON "device_update_rollouts"
  FOR SELECT TO veyonix_app
  USING (
    current_setting('app.scope_mode', true) = 'DEVICE'
    AND nullif(current_setting('app.organization_id', true), '') IS NOT NULL
    AND "organizationId" = nullif(current_setting('app.organization_id', true), '')::uuid
  );

-- 7. Narrowly Scoped SECURITY DEFINER Boundary Functions (Pre-Auth / Enrollment / Maintenance)

CREATE OR REPLACE FUNCTION veyonix_resolve_device_scope(p_device_id UUID)
RETURNS TABLE(
  "id" UUID,
  "organizationId" UUID,
  "tenantId" UUID,
  "status" TEXT,
  "ed25519PublicKey" TEXT,
  "deletedAt" TIMESTAMPTZ
)
LANGUAGE SQL
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT
    d."id",
    d."organizationId",
    COALESCE(d."tenantId", o."tenantId") AS "tenantId",
    d."status"::TEXT,
    d."ed25519PublicKey",
    d."deletedAt"
  FROM "devices" d
  JOIN "organizations" o ON o."id" = d."organizationId"
  WHERE d."id" = p_device_id
  LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION veyonix_consume_enrollment_token(p_token_hash TEXT)
RETURNS TABLE(
  "tokenId" UUID,
  "organizationId" UUID,
  "tenantId" UUID,
  "siteId" UUID,
  "groupId" UUID,
  "createdBy" UUID
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  rec RECORD;
BEGIN
  SELECT
    et."id",
    et."organizationId",
    COALESCE(et."tenantId", o."tenantId") AS tenant_id,
    et."siteId",
    et."groupId",
    et."createdBy",
    et."expiresAt",
    et."uses",
    et."maxUses",
    o."isActive" AS org_active,
    o."deletedAt" AS org_deleted
  INTO rec
  FROM "enrollment_tokens" et
  JOIN "organizations" o ON o."id" = et."organizationId"
  WHERE et."tokenHash" = p_token_hash
  FOR UPDATE OF et;

  IF NOT FOUND THEN
    RETURN;
  END IF;

  IF rec.org_active IS NOT TRUE OR rec.org_deleted IS NOT NULL THEN
    RETURN;
  END IF;

  IF rec."expiresAt" <= NOW() OR rec."uses" >= rec."maxUses" THEN
    RETURN;
  END IF;

  UPDATE "enrollment_tokens"
  SET "uses" = "uses" + 1
  WHERE "id" = rec."id";

  RETURN QUERY SELECT
    rec."id",
    rec."organizationId",
    rec.tenant_id,
    rec."siteId",
    rec."groupId",
    rec."createdBy";
END;
$$;

CREATE OR REPLACE FUNCTION veyonix_lookup_invitation_by_hash(p_token_hash TEXT)
RETURNS TABLE(
  "id" UUID,
  "organizationId" UUID,
  "tenantId" UUID,
  "email" TEXT,
  "normalizedEmail" TEXT,
  "roleId" UUID,
  "expiresAt" TIMESTAMPTZ,
  "acceptedAt" TIMESTAMPTZ
)
LANGUAGE SQL
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT
    i."id",
    i."organizationId",
    COALESCE(i."tenantId", o."tenantId") AS "tenantId",
    i."email",
    i."normalizedEmail",
    i."roleId",
    i."expiresAt",
    i."acceptedAt"
  FROM "invitations" i
  JOIN "organizations" o ON o."id" = i."organizationId"
  WHERE i."tokenHash" = p_token_hash
  LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION veyonix_resolve_policy_scope(p_policy_id UUID)
RETURNS TABLE(
  "policyId" UUID,
  "organizationId" UUID,
  "tenantId" UUID
)
LANGUAGE SQL
SECURITY DEFINER
SET search_path = public
AS $$
  SELECT
    p."id" AS "policyId",
    p."organizationId",
    COALESCE(p."tenantId", o."tenantId") AS "tenantId"
  FROM "policies" p
  JOIN "organizations" o ON o."id" = p."organizationId"
  WHERE p."id" = p_policy_id
    AND p."deletedAt" IS NULL
  LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION veyonix_cleanup_expired_records(p_dedup_cutoff TIMESTAMPTZ)
RETURNS TABLE(
  "expiredCommands" BIGINT,
  "prunedDedup" BIGINT
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_expired BIGINT := 0;
  v_pruned BIGINT := 0;
BEGIN
  UPDATE "device_commands"
  SET "status" = 'EXPIRED'::"CommandStatus",
      "completedAt" = NOW(),
      "updatedAt" = NOW()
  WHERE "status" IN ('PENDING'::"CommandStatus", 'DELIVERED'::"CommandStatus")
    AND "expiresAt" < NOW();
  GET DIAGNOSTICS v_expired = ROW_COUNT;

  DELETE FROM "telemetry_event_dedup"
  WHERE "ingestedAt" < p_dedup_cutoff;
  GET DIAGNOSTICS v_pruned = ROW_COUNT;

  RETURN QUERY SELECT v_expired, v_pruned;
END;
$$;

GRANT EXECUTE ON FUNCTION veyonix_rls_org_match(UUID, UUID) TO veyonix_app;
GRANT EXECUTE ON FUNCTION veyonix_rls_device_match(UUID, UUID, UUID) TO veyonix_app;
GRANT EXECUTE ON FUNCTION veyonix_resolve_device_scope(UUID) TO veyonix_app;
GRANT EXECUTE ON FUNCTION veyonix_consume_enrollment_token(TEXT) TO veyonix_app;
GRANT EXECUTE ON FUNCTION veyonix_lookup_invitation_by_hash(TEXT) TO veyonix_app;
GRANT EXECUTE ON FUNCTION veyonix_resolve_policy_scope(UUID) TO veyonix_app;
GRANT EXECUTE ON FUNCTION veyonix_cleanup_expired_records(TIMESTAMPTZ) TO veyonix_app;
