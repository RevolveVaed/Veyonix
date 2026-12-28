-- ============================================================================
-- Veyonix Tier 0G — Security Audit Remediation (Additive Migration 12)
--
-- Fixes T0G-SEC-008 without mutating historical Migration 11:
-- 1. Allows revoking (`UPDATE ... SET revokedAt = NOW()`) an existing
--    scoped_role_assignment even if the referenced site/group/device was
--    subsequently soft-deleted (provided immutable identity/scope columns
--    remain unchanged).
-- 2. Enforces at the database layer on INSERT or scope-changing UPDATE that:
--    - `userId` holds an organization_memberships record in `organizationId`
--    - `roleId`, when org-specific (`organizationId IS NOT NULL`), belongs
--      strictly to `organizationId` and is not soft-deleted.
-- ============================================================================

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
  -- Allow revocation-only UPDATE on existing records even if target site/group/device
  -- was later soft-deleted, provided immutable scope/org/user/role/effect columns do not change.
  IF TG_OP = 'UPDATE'
     AND NEW."revokedAt" IS NOT NULL
     AND NEW."organizationId" = OLD."organizationId"
     AND NEW."userId" = OLD."userId"
     AND NEW."roleId" = OLD."roleId"
     AND NEW."scopeType" = OLD."scopeType"
     AND NEW."scopeId" = OLD."scopeId"
     AND NEW."effect" = OLD."effect" THEN
    NEW."tenantId" := OLD."tenantId";
    RETURN NEW;
  END IF;

  SELECT o."tenantId" INTO v_tenant_id
  FROM "organizations" o
  WHERE o."id" = NEW."organizationId" AND o."deletedAt" IS NULL;

  IF v_tenant_id IS NULL THEN
    RAISE EXCEPTION 'Invalid or deleted organizationId % for scoped_role_assignment', NEW."organizationId"
      USING ERRCODE = '23503';
  END IF;

  NEW."tenantId" := v_tenant_id;

  -- Verify user belongs to target organization
  SELECT EXISTS(
    SELECT 1 FROM "organization_memberships" m
    WHERE m."userId" = NEW."userId"
      AND m."organizationId" = NEW."organizationId"
      AND m."isActive" = true
  ) INTO v_exists;
  IF NOT v_exists THEN
    RAISE EXCEPTION 'User % does not hold an active membership in organizationId %', NEW."userId", NEW."organizationId"
      USING ERRCODE = '23503';
  END IF;

  -- Verify role is either system-wide or belongs to the same organization
  SELECT EXISTS(
    SELECT 1 FROM "roles" r
    WHERE r."id" = NEW."roleId"
      AND r."deletedAt" IS NULL
      AND (r."organizationId" IS NULL OR r."organizationId" = NEW."organizationId")
  ) INTO v_exists;
  IF NOT v_exists THEN
    RAISE EXCEPTION 'Role % is invalid, deleted, or belongs to another organization', NEW."roleId"
      USING ERRCODE = '23503';
  END IF;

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

REVOKE ALL ON FUNCTION veyonix_validate_scoped_role_assignment() FROM PUBLIC, veyonix_app, veyonix_runtime;
