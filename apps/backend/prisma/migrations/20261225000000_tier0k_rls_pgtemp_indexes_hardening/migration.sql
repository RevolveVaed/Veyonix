-- ============================================================================
-- Veyonix Tier 0K — Additive Database Security, RLS, pg_temp & Index Hardening
-- (Migration 13 — Strictly Additive; Migrations 1–12 Remain Immutable)
--
-- Remediates:
-- - T0K-DB-001 (P0): Revoke TEMP on database & pin search_path = pg_catalog, public, pg_temp
--                    across all SECURITY DEFINER functions; schema-qualify table lookups.
-- - T0K-DB-003 (P1): Prevent cross-tenant audit_logs injection (NULL orgId with spoofed tenantId).
-- - T0K-DB-004 (P1): Revoke runtime DML on read-only catalog tables (permissions, role_permissions, agent_releases).
-- - T0K-DB-005 (P1): Unify fail-closed RLS predicates across all 22 tables (non-null app.tenant_id,
--                    TO veyonix_app, fix TENANT_ADMIN writes on Group 1 tables).
-- - T0K-DB-007 (P1): Enable veyonix_maintenance (with maintenance_authorized='true') to call
--                    veyonix_create_telemetry_partition for upcoming monthly partition provisioning.
-- - T0K-DB-008 (P1): Add hot-path composite, partial, and conditional pg_trgm GIN indexes.
-- - T0K-DB-009 (P2): Pin timezone = 'UTC' on veyonix_lookup_invitation_by_hash & veyonix_resolve_device_scope.
-- - T0K-DB-010 (P2): Guard devices.siteId / device_groups.siteId cross-org references & org active check on invitations.
-- - T0K-DB-011 (P3): Expand veyonix_verify_telemetry_partitions() to check PUBLIC & veyonix_maintenance privileges.
-- - T0K-REDIS-003 (P1): Add non-secret delivery tracking & HKDF tokenNonce to password_resets.
-- ============================================================================

-- 1. T0K-DB-001 (P0): Revoke TEMP privilege on current database so non-owner roles cannot shadow public tables in pg_temp
DO $$
BEGIN
  EXECUTE format(
    'REVOKE TEMP ON DATABASE %I FROM PUBLIC, veyonix_app, veyonix_runtime, veyonix_maintenance',
    current_database()
  );
END $$;

-- 2. T0K-DB-004 (P1): Revoke runtime write privileges on platform catalog tables (runtime retains SELECT only)
REVOKE INSERT, UPDATE, DELETE, TRUNCATE
  ON TABLE public."permissions", public."role_permissions", public."agent_releases"
  FROM veyonix_app, veyonix_runtime;

-- 3. T0K-DB-005 (P1): Strengthen canonical RLS predicate functions (strict non-null app.tenant_id in ALL modes)
CREATE OR REPLACE FUNCTION public.veyonix_rls_org_match(row_tenant UUID, row_org UUID)
RETURNS BOOLEAN
LANGUAGE SQL
STABLE
SET search_path = pg_catalog, public, pg_temp
AS $$
  SELECT
    (
      current_setting('app.scope_mode', true) = 'ORG'
      AND nullif(current_setting('app.tenant_id', true), '') IS NOT NULL
      AND nullif(current_setting('app.organization_id', true), '') IS NOT NULL
      AND row_tenant = nullif(current_setting('app.tenant_id', true), '')::uuid
      AND row_org = nullif(current_setting('app.organization_id', true), '')::uuid
    )
    OR (
      current_setting('app.scope_mode', true) = 'TENANT_ADMIN'
      AND current_setting('app.tenant_admin_authorized', true) = 'true'
      AND nullif(current_setting('app.tenant_id', true), '') IS NOT NULL
      AND row_tenant = nullif(current_setting('app.tenant_id', true), '')::uuid
    );
$$;

CREATE OR REPLACE FUNCTION public.veyonix_rls_device_match(row_tenant UUID, row_org UUID, row_device UUID)
RETURNS BOOLEAN
LANGUAGE SQL
STABLE
SET search_path = pg_catalog, public, pg_temp
AS $$
  SELECT
    current_setting('app.scope_mode', true) = 'DEVICE'
    AND nullif(current_setting('app.tenant_id', true), '') IS NOT NULL
    AND nullif(current_setting('app.organization_id', true), '') IS NOT NULL
    AND nullif(current_setting('app.device_id', true), '') IS NOT NULL
    AND row_tenant = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND row_org = nullif(current_setting('app.organization_id', true), '')::uuid
    AND row_device = nullif(current_setting('app.device_id', true), '')::uuid;
$$;

-- 4. T0K-DB-005 (P1): Unify Group 1 (12 tables) & Group 3 (3 tables) policies onto strict veyonix_rls_org_match TO veyonix_app
DO $$
DECLARE
  tbl TEXT;
  pol TEXT;
BEGIN
  -- Group 1 tables originally using *_strict_isolation TO PUBLIC
  FOREACH tbl IN ARRAY ARRAY[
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
    'device_update_rollouts',
    'policy_assignments'
  ] LOOP
    pol := tbl || '_strict_isolation';
    EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', pol, tbl);
    EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', tbl || '_org_isolation', tbl);
    EXECUTE format(
      'CREATE POLICY %I ON public.%I FOR ALL TO veyonix_app ' ||
      'USING (public.veyonix_rls_org_match("tenantId", "organizationId")) ' ||
      'WITH CHECK (public.veyonix_rls_org_match("tenantId", "organizationId"))',
      tbl || '_org_isolation',
      tbl
    );
  END LOOP;

  -- Group 3 tables (Migration 11) originally TO PUBLIC -> scope strictly TO veyonix_app
  FOREACH tbl IN ARRAY ARRAY[
    'scoped_role_assignments',
    'organization_retention_policies',
    'privacy_data_requests'
  ] LOOP
    pol := tbl || '_org_isolation';
    EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', pol, tbl);
    EXECUTE format(
      'CREATE POLICY %I ON public.%I FOR ALL TO veyonix_app ' ||
      'USING (public.veyonix_rls_org_match("tenantId", "organizationId")) ' ||
      'WITH CHECK (public.veyonix_rls_org_match("tenantId", "organizationId"))',
      pol,
      tbl
    );
  END LOOP;
END $$;

-- Tighten device_update_rollouts_device_select to enforce tenantId as well
DROP POLICY IF EXISTS device_update_rollouts_device_select ON public."device_update_rollouts";
CREATE POLICY device_update_rollouts_device_select ON public."device_update_rollouts"
  FOR SELECT TO veyonix_app
  USING (
    current_setting('app.scope_mode', true) = 'DEVICE'
    AND nullif(current_setting('app.tenant_id', true), '') IS NOT NULL
    AND nullif(current_setting('app.organization_id', true), '') IS NOT NULL
    AND "tenantId" = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND "organizationId" = nullif(current_setting('app.organization_id', true), '')::uuid
  );

-- 5. T0K-DB-003 (P1): Prevent cross-tenant audit log injection into victim TENANT_ADMIN views
CREATE OR REPLACE FUNCTION public.veyonix_sync_optional_org_tenant_id()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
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

  IF NEW."organizationId" IS NULL THEN
    -- System/pre-auth audit events without organizationId MUST NOT carry a forged tenantId
    NEW."tenantId" := NULL;
    RETURN NEW;
  END IF;

  SELECT "tenantId" INTO expected_tenant
  FROM public."organizations"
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

  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.veyonix_sync_optional_org_tenant_id() FROM PUBLIC, veyonix_app, veyonix_runtime;

DROP POLICY IF EXISTS audit_logs_insert_isolation ON public."audit_logs";
CREATE POLICY audit_logs_insert_isolation ON public."audit_logs"
  FOR INSERT TO veyonix_app
  WITH CHECK (
    ("organizationId" IS NULL AND "tenantId" IS NULL)
    OR public.veyonix_rls_org_match("tenantId", "organizationId")
    OR (
      current_setting('app.scope_mode', true) = 'DEVICE'
      AND nullif(current_setting('app.tenant_id', true), '') IS NOT NULL
      AND nullif(current_setting('app.organization_id', true), '') IS NOT NULL
      AND "tenantId" = nullif(current_setting('app.tenant_id', true), '')::uuid
      AND "organizationId" = nullif(current_setting('app.organization_id', true), '')::uuid
    )
  );

-- 6. T0K-DB-001 (P0) & T0K-DB-009 (P2): Harden ALL SECURITY DEFINER functions with pg_catalog, public, pg_temp & UTC timezone
CREATE OR REPLACE FUNCTION public.veyonix_drop_expired_telemetry_partition(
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
SET search_path = pg_catalog, public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
  v_parent TEXT;
  v_category public."PrivacyDataCategory";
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
    v_category := 'TELEMETRY_ACTIVITY'::public."PrivacyDataCategory";
  ELSE
    v_parent := 'telemetry_host_metrics';
    v_category := 'TELEMETRY_HOST_METRICS'::public."PrivacyDataCategory";
  END IF;

  v_year := substring(p_partition_name FROM '_([0-9]{4})_[0-9]{2}$')::INTEGER;
  v_month := substring(p_partition_name FROM '_([0-9]{2})$')::INTEGER;
  IF v_month < 1 OR v_month > 12 THEN
    RAISE EXCEPTION 'Invalid partition month in %.', p_partition_name USING ERRCODE = '22023';
  END IF;

  v_upper_bound := (make_timestamptz(v_year, v_month, 1, 0, 0, 0, 'UTC') + INTERVAL '1 month');

  SELECT pg_try_advisory_xact_lock(hashtextextended('veyonix_partition_retention', 0)) INTO v_lock_acquired;
  IF NOT v_lock_acquired THEN
    RETURN QUERY SELECT p_partition_name, 'SKIPPED_LOCKED', 'Another retention worker holds the partition lock', 0::BIGINT;
    RETURN;
  END IF;

  SELECT EXISTS(
    SELECT 1
    FROM pg_catalog.pg_inherits i
    JOIN pg_catalog.pg_class c ON c.oid = i.inhrelid
    JOIN pg_catalog.pg_class p ON p.oid = i.inhparent
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public' AND p.relname = v_parent AND c.relname = p_partition_name
  ) INTO v_exists;

  IF NOT v_exists THEN
    RETURN QUERY SELECT p_partition_name, 'NOT_FOUND', 'Partition does not exist or is not attached to parent', 0::BIGINT;
    RETURN;
  END IF;

  IF v_upper_bound > date_trunc('month', NOW()) THEN
    RETURN QUERY SELECT p_partition_name, 'BLOCKED_ACTIVE_WINDOW', 'Cannot drop active or future telemetry partition', 0::BIGINT;
    RETURN;
  END IF;

  -- T0K-DB-001: Strictly schema-qualify public.%I and public."organization_retention_policies"
  EXECUTE format(
    'SELECT count(DISTINCT t."organizationId"), ' ||
    'count(DISTINCT t."organizationId") FILTER (WHERE COALESCE(rp."legalHold", false) = true OR $1 > (NOW() - make_interval(days => COALESCE(rp."retentionDays", $2)))) ' ||
    'FROM public.%I t ' ||
    'LEFT JOIN public."organization_retention_policies" rp ON rp."organizationId" = t."organizationId" AND rp."category" = $3',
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

REVOKE ALL ON FUNCTION public.veyonix_drop_expired_telemetry_partition(TEXT, INTEGER, BOOLEAN)
  FROM PUBLIC, veyonix_app, veyonix_runtime;
GRANT EXECUTE ON FUNCTION public.veyonix_drop_expired_telemetry_partition(TEXT, INTEGER, BOOLEAN)
  TO veyonix_maintenance;

-- Harden veyonix_validate_scoped_role_assignment with schema-qualified references & safe search_path
CREATE OR REPLACE FUNCTION public.veyonix_validate_scoped_role_assignment()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
  v_tenant_id UUID;
  v_exists BOOLEAN;
BEGIN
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
  FROM public."organizations" o
  WHERE o."id" = NEW."organizationId" AND o."deletedAt" IS NULL;

  IF v_tenant_id IS NULL THEN
    RAISE EXCEPTION 'Invalid or deleted organizationId % for scoped_role_assignment', NEW."organizationId"
      USING ERRCODE = '23503';
  END IF;

  NEW."tenantId" := v_tenant_id;

  SELECT EXISTS(
    SELECT 1 FROM public."organization_memberships" m
    WHERE m."userId" = NEW."userId"
      AND m."organizationId" = NEW."organizationId"
      AND m."isActive" = true
  ) INTO v_exists;
  IF NOT v_exists THEN
    RAISE EXCEPTION 'User % does not hold an active membership in organizationId %', NEW."userId", NEW."organizationId"
      USING ERRCODE = '23503';
  END IF;

  SELECT EXISTS(
    SELECT 1 FROM public."roles" r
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
      SELECT 1 FROM public."sites" s
      WHERE s."id" = NEW."scopeId" AND s."organizationId" = NEW."organizationId" AND s."deletedAt" IS NULL
    ) INTO v_exists;
    IF NOT v_exists THEN
      RAISE EXCEPTION 'SITE scopeId % does not belong to organizationId %', NEW."scopeId", NEW."organizationId"
        USING ERRCODE = '23503';
    END IF;
  ELSIF NEW."scopeType" = 'GROUP' THEN
    SELECT EXISTS(
      SELECT 1 FROM public."device_groups" g
      WHERE g."id" = NEW."scopeId" AND g."organizationId" = NEW."organizationId" AND g."deletedAt" IS NULL
    ) INTO v_exists;
    IF NOT v_exists THEN
      RAISE EXCEPTION 'GROUP scopeId % does not belong to organizationId %', NEW."scopeId", NEW."organizationId"
        USING ERRCODE = '23503';
    END IF;
  ELSIF NEW."scopeType" = 'DEVICE' THEN
    SELECT EXISTS(
      SELECT 1 FROM public."devices" d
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

REVOKE ALL ON FUNCTION public.veyonix_validate_scoped_role_assignment() FROM PUBLIC, veyonix_app, veyonix_runtime;

-- T0K-DB-009 & T0K-DB-010: Harden veyonix_lookup_invitation_by_hash (UTC + active org check + safe search_path)
CREATE OR REPLACE FUNCTION public.veyonix_lookup_invitation_by_hash(p_token_hash TEXT)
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
SET search_path = pg_catalog, public, pg_temp
SET timezone = 'UTC'
AS $$
  SELECT
    i."id",
    i."organizationId",
    i."tenantId",
    i."email",
    i."normalizedEmail",
    i."roleId",
    (i."expiresAt" AT TIME ZONE 'UTC') AS "expiresAt",
    (i."acceptedAt" AT TIME ZONE 'UTC') AS "acceptedAt"
  FROM public."invitations" i
  JOIN public."organizations" o ON o."id" = i."organizationId"
  WHERE i."tokenHash" = p_token_hash
    AND o."isActive" = true
    AND o."deletedAt" IS NULL
  LIMIT 1;
$$;

REVOKE ALL ON FUNCTION public.veyonix_lookup_invitation_by_hash(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.veyonix_lookup_invitation_by_hash(TEXT) TO veyonix_app;

-- T0K-DB-009: Pin UTC timezone and safe search_path on veyonix_resolve_device_scope
ALTER FUNCTION public.veyonix_resolve_device_scope(UUID)
  SET search_path = pg_catalog, public, pg_temp
  SET timezone = 'UTC';

-- T0K-DB-011: Expand veyonix_verify_telemetry_partitions() to also verify PUBLIC & veyonix_maintenance privileges
CREATE OR REPLACE FUNCTION public.veyonix_verify_telemetry_partitions()
RETURNS TABLE(
  "parentTable" TEXT,
  "childPartition" TEXT,
  "rlsEnabled" BOOLEAN,
  "rlsForced" BOOLEAN,
  "policyCount" BIGINT,
  "runtimeHasDml" BOOLEAN,
  "appHasDml" BOOLEAN
)
LANGUAGE SQL
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
  SELECT
    parent.relname::TEXT AS "parentTable",
    child.relname::TEXT AS "childPartition",
    child.relrowsecurity AS "rlsEnabled",
    child.relforcerowsecurity AS "rlsForced",
    (SELECT count(*) FROM pg_catalog.pg_policy p WHERE p.polrelid = child.oid) AS "policyCount",
    has_table_privilege('veyonix_runtime', child.oid, 'SELECT,INSERT,UPDATE,DELETE') AS "runtimeHasDml",
    has_table_privilege('veyonix_app', child.oid, 'SELECT,INSERT,UPDATE,DELETE') AS "appHasDml"
  FROM pg_catalog.pg_inherits inh
  JOIN pg_catalog.pg_class child ON child.oid = inh.inhrelid
  JOIN pg_catalog.pg_class parent ON parent.oid = inh.inhparent
  JOIN pg_catalog.pg_namespace ns ON ns.oid = child.relnamespace
  WHERE ns.nspname = 'public'
    AND parent.relname IN ('telemetry_host_metrics', 'telemetry_activity_events')
    AND (
      NOT child.relrowsecurity
      OR NOT child.relforcerowsecurity
      OR (SELECT count(*) FROM pg_catalog.pg_policy p WHERE p.polrelid = child.oid) < 3
      OR has_table_privilege('veyonix_runtime', child.oid, 'SELECT,INSERT,UPDATE,DELETE')
      OR has_table_privilege('veyonix_app', child.oid, 'SELECT,INSERT,UPDATE,DELETE')
      OR has_table_privilege('public', child.oid, 'SELECT,INSERT,UPDATE,DELETE')
      OR has_table_privilege('veyonix_maintenance', child.oid, 'SELECT,INSERT,UPDATE,DELETE')
    )
  ORDER BY parent.relname, child.relname;
$$;

REVOKE ALL ON FUNCTION public.veyonix_verify_telemetry_partitions() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.veyonix_verify_telemetry_partitions() TO veyonix_app, veyonix_maintenance;

-- Pin safe search_path = pg_catalog, public, pg_temp across all remaining SECURITY DEFINER functions
DO $$
DECLARE
  fn_sig TEXT;
BEGIN
  FOREACH fn_sig IN ARRAY ARRAY[
    'public.veyonix_sync_tenant_id()',
    'public.veyonix_sync_compiled_policy_scope()',
    'public.veyonix_validate_policy_assignment_scope()',
    'public.veyonix_sync_policy_version_scope()',
    'public.veyonix_sync_device_owned_scope()',
    'public.veyonix_validate_device_group_membership_scope()',
    'public.veyonix_harden_telemetry_partitions()',
    'public.veyonix_ddl_harden_telemetry_partitions()',
    'public.veyonix_consume_enrollment_token(text)',
    'public.veyonix_cleanup_expired_records(timestamp with time zone, integer)',
    'public.veyonix_create_telemetry_partition(text, text, timestamp with time zone, timestamp with time zone)'
  ] LOOP
    IF to_regprocedure(fn_sig) IS NOT NULL THEN
      EXECUTE format('ALTER FUNCTION %s SET search_path = pg_catalog, public, pg_temp', fn_sig);
    END IF;
  END LOOP;
END $$;

-- 7. T0K-DB-007 (P1): Controlled maintenance wrapper so veyonix_maintenance can safely provision upcoming monthly partitions
CREATE OR REPLACE FUNCTION public.veyonix_maintenance_ensure_telemetry_partition(
  p_parent_table TEXT,
  p_year INTEGER,
  p_month INTEGER
)
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
  v_partition_name TEXT;
  v_start_ts TIMESTAMPTZ;
  v_end_ts TIMESTAMPTZ;
BEGIN
  IF current_setting('app.maintenance_authorized', true) IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'Maintenance authorization context is required.'
      USING ERRCODE = '42501';
  END IF;

  IF p_parent_table NOT IN ('telemetry_host_metrics', 'telemetry_activity_events') THEN
    RAISE EXCEPTION 'Invalid telemetry parent table %.', p_parent_table
      USING ERRCODE = '22023';
  END IF;

  IF p_year IS NULL OR p_year < 2025 OR p_year > 2100 OR p_month IS NULL OR p_month < 1 OR p_month > 12 THEN
    RAISE EXCEPTION 'Invalid telemetry partition year/month: %/%', p_year, p_month
      USING ERRCODE = '22023';
  END IF;

  v_partition_name := format('%s_%s_%s', p_parent_table, to_char(p_year, 'FM0000'), to_char(p_month, 'FM00'));
  IF to_regclass(format('public.%I', v_partition_name)) IS NOT NULL THEN
    PERFORM public.veyonix_harden_telemetry_partitions();
    RETURN v_partition_name;
  END IF;
  v_start_ts := make_timestamptz(p_year, p_month, 1, 0, 0, 0, 'UTC');
  v_end_ts := v_start_ts + INTERVAL '1 month';

  RETURN public.veyonix_create_telemetry_partition(p_parent_table, v_partition_name, v_start_ts, v_end_ts);
END;
$$;

REVOKE ALL ON FUNCTION public.veyonix_maintenance_ensure_telemetry_partition(TEXT, INTEGER, INTEGER)
  FROM PUBLIC, veyonix_app, veyonix_runtime;
GRANT EXECUTE ON FUNCTION public.veyonix_maintenance_ensure_telemetry_partition(TEXT, INTEGER, INTEGER)
  TO veyonix_maintenance;

-- 8. T0K-DB-010 (P2): Enforce cross-org siteId integrity on devices & device_groups at DB trigger layer
CREATE OR REPLACE FUNCTION public.veyonix_validate_site_org_scope()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
  v_site_org UUID;
BEGIN
  IF NEW."siteId" IS NOT NULL THEN
    SELECT s."organizationId" INTO v_site_org
    FROM public."sites" s
    WHERE s."id" = NEW."siteId";

    IF v_site_org IS NULL OR v_site_org <> NEW."organizationId" THEN
      RAISE EXCEPTION 'siteId % does not belong to organizationId %', NEW."siteId", NEW."organizationId"
        USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.veyonix_validate_site_org_scope() FROM PUBLIC, veyonix_app, veyonix_runtime;

DROP TRIGGER IF EXISTS trg_devices_validate_site_scope ON public."devices";
CREATE TRIGGER trg_devices_validate_site_scope
  BEFORE INSERT OR UPDATE OF "siteId", "organizationId" ON public."devices"
  FOR EACH ROW EXECUTE FUNCTION public.veyonix_validate_site_org_scope();

DROP TRIGGER IF EXISTS trg_device_groups_validate_site_scope ON public."device_groups";
CREATE TRIGGER trg_device_groups_validate_site_scope
  BEFORE INSERT OR UPDATE OF "siteId", "organizationId" ON public."device_groups"
  FOR EACH ROW EXECUTE FUNCTION public.veyonix_validate_site_org_scope();

-- 9. T0K-REDIS-003 (P1): Add non-secret HKDF derivation & delivery tracking columns to password_resets
ALTER TABLE public."password_resets"
  ADD COLUMN IF NOT EXISTS "tokenNonce" TEXT,
  ADD COLUMN IF NOT EXISTS "deliveryStatus" TEXT NOT NULL DEFAULT 'PENDING',
  ADD COLUMN IF NOT EXISTS "deliveryAttempts" INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS "deliveredAt" TIMESTAMP(3),
  ADD COLUMN IF NOT EXISTS "lastError" TEXT;

CREATE INDEX IF NOT EXISTS "password_resets_deliveryStatus_createdAt_idx"
  ON public."password_resets" ("deliveryStatus", "createdAt")
  WHERE "usedAt" IS NULL;

CREATE INDEX IF NOT EXISTS "email_verifications_deliveryStatus_createdAt_idx"
  ON public."email_verifications" ("deliveryStatus", "createdAt")
  WHERE "usedAt" IS NULL;

-- 10. T0K-DB-008 (P1): Hot-Path Composite, Partial & Trigram Indexes
CREATE INDEX IF NOT EXISTS "compiled_policies_deviceId_version_desc_idx"
  ON public."compiled_policies" ("deviceId", "version" DESC);

CREATE INDEX IF NOT EXISTS "compiled_policies_org_device_version_desc_idx"
  ON public."compiled_policies" ("organizationId", "deviceId", "version" DESC);

CREATE INDEX IF NOT EXISTS "telemetry_activity_events_org_occurredAt_desc_idx"
  ON public."telemetry_activity_events" ("organizationId", "occurredAt" DESC);

CREATE INDEX IF NOT EXISTS "telemetry_host_metrics_org_occurredAt_desc_idx"
  ON public."telemetry_host_metrics" ("organizationId", "occurredAt" DESC);

CREATE INDEX IF NOT EXISTS "device_commands_org_device_createdAt_desc_idx"
  ON public."device_commands" ("organizationId", "deviceId", "createdAt" DESC);

CREATE INDEX IF NOT EXISTS "device_commands_org_status_createdAt_idx"
  ON public."device_commands" ("organizationId", "status", "createdAt");

CREATE INDEX IF NOT EXISTS "devices_org_createdAt_active_idx"
  ON public."devices" ("organizationId", "createdAt" DESC)
  WHERE "deletedAt" IS NULL;

CREATE INDEX IF NOT EXISTS "devices_org_site_active_idx"
  ON public."devices" ("organizationId", "siteId")
  WHERE "deletedAt" IS NULL;

CREATE INDEX IF NOT EXISTS "devices_org_lastSeenAt_active_idx"
  ON public."devices" ("organizationId", "lastSeenAt")
  WHERE "deletedAt" IS NULL;

CREATE INDEX IF NOT EXISTS "audit_logs_org_action_createdAt_desc_idx"
  ON public."audit_logs" ("organizationId", "action", "createdAt" DESC);

CREATE INDEX IF NOT EXISTS "audit_logs_org_target_createdAt_desc_idx"
  ON public."audit_logs" ("organizationId", "targetId", "createdAt" DESC);

CREATE INDEX IF NOT EXISTS "audit_logs_org_actor_createdAt_desc_idx"
  ON public."audit_logs" ("organizationId", "actorId", "createdAt" DESC);

CREATE INDEX IF NOT EXISTS "policy_assignments_org_target_idx"
  ON public."policy_assignments" ("organizationId", "targetType", "targetId");

CREATE INDEX IF NOT EXISTS "policy_assignments_org_policy_idx"
  ON public."policy_assignments" ("organizationId", "policyId");

CREATE INDEX IF NOT EXISTS "policies_org_status_active_idx"
  ON public."policies" ("organizationId", "status")
  WHERE "deletedAt" IS NULL;

CREATE INDEX IF NOT EXISTS "sessions_user_lastActive_active_idx"
  ON public."sessions" ("userId", "lastActiveAt" DESC)
  WHERE "revokedAt" IS NULL;

CREATE INDEX IF NOT EXISTS "sessions_org_user_active_idx"
  ON public."sessions" ("organizationId", "userId")
  WHERE "revokedAt" IS NULL;

CREATE INDEX IF NOT EXISTS "refresh_tokens_family_active_idx"
  ON public."refresh_tokens" ("familyId")
  WHERE "revokedAt" IS NULL;

CREATE INDEX IF NOT EXISTS "refresh_tokens_user_active_idx"
  ON public."refresh_tokens" ("userId")
  WHERE "revokedAt" IS NULL;

CREATE INDEX IF NOT EXISTS "scoped_role_assignments_org_createdAt_desc_idx"
  ON public."scoped_role_assignments" ("organizationId", "createdAt" DESC);

CREATE INDEX IF NOT EXISTS "privacy_data_requests_org_createdAt_desc_idx"
  ON public."privacy_data_requests" ("organizationId", "createdAt" DESC);

CREATE INDEX IF NOT EXISTS "privacy_data_requests_org_expiresAt_artifact_idx"
  ON public."privacy_data_requests" ("organizationId", "expiresAt")
  WHERE "artifactPath" IS NOT NULL;

-- Conditional pg_trgm GIN indexes for fast device substring search (ILIKE '%q%')
DO $$
BEGIN
  BEGIN
    CREATE EXTENSION IF NOT EXISTS "pg_trgm";
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;

  IF EXISTS (SELECT 1 FROM pg_catalog.pg_extension WHERE extname = 'pg_trgm') THEN
    CREATE INDEX IF NOT EXISTS "devices_hostname_trgm_idx"
      ON public."devices" USING GIN ("hostname" gin_trgm_ops);
    CREATE INDEX IF NOT EXISTS "devices_serialNumber_trgm_idx"
      ON public."devices" USING GIN ("serialNumber" gin_trgm_ops);
  END IF;
END $$;
