-- ============================================================================
-- Tier 0 Remediation (IRA-002):
--   1. Add tenantId & organizationId scope columns to policy_assignments
--   2. Harden veyonix_sync_compiled_policy_scope() to reject mismatched scope
--   3. Harden veyonix_sync_tenant_id() to prevent cross-tenant scope mutation
--   4. Add veyonix_validate_policy_assignment_scope() trigger validating
--      TENANT / ORGANIZATION / SITE / GROUP / DEVICE / USER ownership atomically
--   5. Enable & FORCE Row-Level Security on policy_assignments
-- ============================================================================

-- 1. Additive tenant/organization scope columns on policy_assignments
ALTER TABLE "policy_assignments"
  ADD COLUMN IF NOT EXISTS "tenantId" UUID,
  ADD COLUMN IF NOT EXISTS "organizationId" UUID;

UPDATE "policy_assignments" pa
SET "organizationId" = p."organizationId",
    "tenantId" = COALESCE(p."tenantId", o."tenantId")
FROM "policies" p
JOIN "organizations" o ON o."id" = p."organizationId"
WHERE pa."policyId" = p."id";

DO $$
DECLARE
  orphan_count BIGINT;
BEGIN
  SELECT COUNT(*) INTO orphan_count
  FROM "policy_assignments"
  WHERE "organizationId" IS NULL;

  IF orphan_count > 0 THEN
    RAISE EXCEPTION 'IRA-002 migration aborted: % orphaned policy_assignments without valid policy/organization', orphan_count
      USING ERRCODE = '23503';
  END IF;
END $$;

CREATE INDEX IF NOT EXISTS "policy_assignments_tenantId_organizationId_idx"
  ON "policy_assignments"("tenantId", "organizationId");
CREATE INDEX IF NOT EXISTS "policy_assignments_organizationId_idx"
  ON "policy_assignments"("organizationId");

-- 2. Harden veyonix_sync_tenant_id(): auto-populate NULL tenantId, reject mismatches AND cross-tenant moves
CREATE OR REPLACE FUNCTION veyonix_sync_tenant_id()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  expected_tenant UUID;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF OLD."organizationId" IS DISTINCT FROM NEW."organizationId" THEN
      RAISE EXCEPTION 'Cannot move record across organizations (% -> %)', OLD."organizationId", NEW."organizationId"
        USING ERRCODE = '42501';
    END IF;
    IF OLD."tenantId" IS NOT NULL AND NEW."tenantId" IS DISTINCT FROM OLD."tenantId" THEN
      RAISE EXCEPTION 'Cannot move record across tenants (% -> %)', OLD."tenantId", NEW."tenantId"
        USING ERRCODE = '42501';
    END IF;
  END IF;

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

-- 3. Harden veyonix_sync_compiled_policy_scope(): reject spoofed org/tenant & cross-tenant updates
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
  IF TG_OP = 'UPDATE' THEN
    IF OLD."deviceId" IS DISTINCT FROM NEW."deviceId"
       OR OLD."organizationId" IS DISTINCT FROM NEW."organizationId"
       OR OLD."tenantId" IS DISTINCT FROM NEW."tenantId" THEN
      RAISE EXCEPTION 'Cannot reassign compiled_policies across device, organization, or tenant boundaries'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  SELECT d."organizationId", COALESCE(d."tenantId", o."tenantId")
  INTO dev_org, dev_tenant
  FROM "devices" d
  JOIN "organizations" o ON o."id" = d."organizationId"
  WHERE d."id" = NEW."deviceId"
    AND d."deletedAt" IS NULL;

  IF dev_org IS NULL THEN
    RAISE EXCEPTION 'Invalid deviceId %: active device not found', NEW."deviceId"
      USING ERRCODE = '23503';
  END IF;

  IF NEW."organizationId" IS NULL THEN
    NEW."organizationId" := dev_org;
  ELSIF NEW."organizationId" <> dev_org THEN
    RAISE EXCEPTION 'compiled_policies.organizationId % does not match device % organization %', NEW."organizationId", NEW."deviceId", dev_org
      USING ERRCODE = '42501';
  END IF;

  IF NEW."tenantId" IS NULL THEN
    NEW."tenantId" := dev_tenant;
  ELSIF NEW."tenantId" <> dev_tenant THEN
    RAISE EXCEPTION 'compiled_policies.tenantId % does not match device % tenant %', NEW."tenantId", NEW."deviceId", dev_tenant
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END;
$$;

-- 4. Authoritative policy_assignments scope & target-ownership trigger
CREATE OR REPLACE FUNCTION veyonix_validate_policy_assignment_scope()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  p_org UUID;
  p_tenant UUID;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF OLD."policyId" IS DISTINCT FROM NEW."policyId"
       OR (OLD."organizationId" IS NOT NULL AND OLD."organizationId" IS DISTINCT FROM NEW."organizationId")
       OR (OLD."tenantId" IS NOT NULL AND OLD."tenantId" IS DISTINCT FROM NEW."tenantId") THEN
      RAISE EXCEPTION 'Cannot move policy_assignment across policy, organization, or tenant boundaries'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  SELECT p."organizationId", COALESCE(p."tenantId", o."tenantId")
  INTO p_org, p_tenant
  FROM "policies" p
  JOIN "organizations" o ON o."id" = p."organizationId"
  WHERE p."id" = NEW."policyId"
    AND p."deletedAt" IS NULL;

  IF p_org IS NULL THEN
    RAISE EXCEPTION 'Invalid policyId %: active policy not found', NEW."policyId"
      USING ERRCODE = '23503';
  END IF;

  IF NEW."organizationId" IS NULL THEN
    NEW."organizationId" := p_org;
  ELSIF NEW."organizationId" <> p_org THEN
    RAISE EXCEPTION 'policy_assignments.organizationId % does not match policy % organization %', NEW."organizationId", NEW."policyId", p_org
      USING ERRCODE = '42501';
  END IF;

  IF NEW."tenantId" IS NULL THEN
    NEW."tenantId" := p_tenant;
  ELSIF NEW."tenantId" <> p_tenant THEN
    RAISE EXCEPTION 'policy_assignments.tenantId % does not match policy % tenant %', NEW."tenantId", NEW."policyId", p_tenant
      USING ERRCODE = '42501';
  END IF;

  -- Enforce strict hierarchy ownership for every PolicyTargetType
  IF NEW."targetType" = 'ORGANIZATION' THEN
    IF NEW."targetId" <> p_org THEN
      RAISE EXCEPTION 'Cross-organization policy_assignment rejected: target organization % != policy organization %', NEW."targetId", p_org
        USING ERRCODE = '42501';
    END IF;
  ELSIF NEW."targetType" = 'TENANT' THEN
    IF p_tenant IS NULL OR NEW."targetId" <> p_tenant THEN
      RAISE EXCEPTION 'Cross-tenant policy_assignment rejected: target tenant % != policy tenant %', NEW."targetId", p_tenant
        USING ERRCODE = '42501';
    END IF;
  ELSIF NEW."targetType" = 'SITE' THEN
    IF NOT EXISTS (
      SELECT 1 FROM "sites" s
      WHERE s."id" = NEW."targetId"
        AND s."organizationId" = p_org
        AND s."deletedAt" IS NULL
    ) THEN
      RAISE EXCEPTION 'Cross-organization or invalid SITE target % for organization %', NEW."targetId", p_org
        USING ERRCODE = '42501';
    END IF;
  ELSIF NEW."targetType" = 'GROUP' THEN
    IF NOT EXISTS (
      SELECT 1 FROM "device_groups" g
      LEFT JOIN "sites" s ON g."siteId" = s."id"
      WHERE g."id" = NEW."targetId"
        AND g."organizationId" = p_org
        AND g."deletedAt" IS NULL
        AND (g."siteId" IS NULL OR (s."organizationId" = p_org AND s."deletedAt" IS NULL))
    ) THEN
      RAISE EXCEPTION 'Cross-organization or invalid GROUP target % for organization %', NEW."targetId", p_org
        USING ERRCODE = '42501';
    END IF;
  ELSIF NEW."targetType" = 'DEVICE' THEN
    IF NOT EXISTS (
      SELECT 1 FROM "devices" d
      LEFT JOIN "sites" s ON d."siteId" = s."id"
      WHERE d."id" = NEW."targetId"
        AND d."organizationId" = p_org
        AND d."deletedAt" IS NULL
        AND (d."siteId" IS NULL OR (s."organizationId" = p_org AND s."deletedAt" IS NULL))
    ) THEN
      RAISE EXCEPTION 'Cross-organization or invalid DEVICE target % for organization %', NEW."targetId", p_org
        USING ERRCODE = '42501';
    END IF;
  ELSIF NEW."targetType" = 'USER' THEN
    IF NOT EXISTS (
      SELECT 1 FROM "organization_memberships" m
      WHERE m."userId" = NEW."targetId"
        AND m."organizationId" = p_org
        AND m."isActive" = true
    ) THEN
      RAISE EXCEPTION 'Cross-organization or invalid USER target % for organization %', NEW."targetId", p_org
        USING ERRCODE = '42501';
    END IF;
  END IF;

  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_validate_policy_assignment_scope ON "policy_assignments";
CREATE TRIGGER trg_validate_policy_assignment_scope
  BEFORE INSERT OR UPDATE ON "policy_assignments"
  FOR EACH ROW
  EXECUTE FUNCTION veyonix_validate_policy_assignment_scope();

-- 5. Enable & FORCE strict Row-Level Security on policy_assignments
ALTER TABLE "policy_assignments" ENABLE ROW LEVEL SECURITY;
ALTER TABLE "policy_assignments" FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS "policy_assignments_strict_isolation" ON "policy_assignments";
CREATE POLICY "policy_assignments_strict_isolation" ON "policy_assignments"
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
  );
