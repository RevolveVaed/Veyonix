-- ============================================================================
-- Tier 0B Remediation (IRA-001):
--   1. Provision dedicated non-superuser maintenance role `veyonix_maintenance`
--      so the public API runtime role (`veyonix_runtime`) has ZERO global
--      cleanup authority
--   2. Close direct RLS bypass on all telemetry child partitions (existing and
--      future): ENABLE + FORCE ROW LEVEL SECURITY, attach strict ORG/DEVICE
--      policies, AND REVOKE direct table privileges on every child partition
--      from PUBLIC, veyonix_app, veyonix_runtime, and veyonix_maintenance
--   3. Install reusable partition hardening procedure + best-effort DDL event
--      trigger so newly created/attached telemetry partitions inherit identical
--      protections automatically
--   4. REVOKE default PUBLIC EXECUTE privileges from ALL `veyonix_*` functions
--      (boundary functions, RLS helpers, and trigger functions)
--   5. DROP unused SECURITY DEFINER function `veyonix_resolve_policy_scope`
--   6. Replace `veyonix_cleanup_expired_records` with bounded, maintenance-only,
--      explicitly authorized cleanup rejecting NULL, future, and <24h cutoffs
--   7. Reinforce append-only `audit_logs` by revoking UPDATE/DELETE/TRUNCATE
-- ============================================================================

-- 1. Provision strictly isolated least-privilege `veyonix_maintenance` role
--    (separate from API `veyonix_runtime` and NOT a member of `veyonix_app`:
--     zero direct tenant table access, zero DDL, ONLY EXECUTE on bounded cleanup)
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veyonix_maintenance') THEN
    CREATE ROLE veyonix_maintenance LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
  ELSE
    ALTER ROLE veyonix_maintenance LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOINHERIT;
  END IF;
END $$;

REVOKE veyonix_app FROM veyonix_maintenance;
REVOKE CREATE ON SCHEMA public FROM veyonix_maintenance;
GRANT USAGE ON SCHEMA public TO veyonix_maintenance;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM veyonix_maintenance;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM veyonix_maintenance;

DO $$
BEGIN
  IF to_regclass('public."_prisma_migrations"') IS NOT NULL THEN
    REVOKE ALL ON TABLE public."_prisma_migrations" FROM veyonix_maintenance;
  END IF;
END $$;

-- Reinforce append-only audit_logs at the SQL privilege layer
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public."audit_logs"
  FROM PUBLIC, veyonix_app, veyonix_runtime, veyonix_maintenance;

-- 2. Reusable Telemetry Child-Partition Hardening Procedure
--    Applies BOTH:
--      (a) REVOKE ALL direct DML privileges on child partitions (queries MUST go
--          through the RLS-enforced parent partitioned table)
--      (b) ENABLE + FORCE ROW LEVEL SECURITY + matching ORG/DEVICE policies on
--          every child partition as defense-in-depth
CREATE OR REPLACE FUNCTION veyonix_harden_telemetry_partitions()
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  rec RECORD;
  hardened_count INTEGER := 0;
BEGIN
  FOR rec IN
    SELECT
      child.oid AS child_oid,
      child.relname AS child_name,
      parent.relname AS parent_name
    FROM pg_inherits inh
    JOIN pg_class child ON child.oid = inh.inhrelid
    JOIN pg_class parent ON parent.oid = inh.inhparent
    JOIN pg_namespace ns ON ns.oid = child.relnamespace
    WHERE ns.nspname = 'public'
      AND parent.relname IN ('telemetry_host_metrics', 'telemetry_activity_events')
      AND child.relkind IN ('r', 'p')
  LOOP
    -- Defense layer 1: Enable & FORCE RLS directly on the child partition
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', rec.child_name);
    EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', rec.child_name);

    EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', rec.child_name || '_org_all', rec.child_name);
    EXECUTE format($pol$
      CREATE POLICY %I ON public.%I
        FOR ALL TO veyonix_app
        USING (veyonix_rls_org_match("tenantId", "organizationId"))
        WITH CHECK (veyonix_rls_org_match("tenantId", "organizationId"))
    $pol$, rec.child_name || '_org_all', rec.child_name);

    EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', rec.child_name || '_device_select', rec.child_name);
    EXECUTE format($pol$
      CREATE POLICY %I ON public.%I
        FOR SELECT TO veyonix_app
        USING (veyonix_rls_device_match("tenantId", "organizationId", "deviceId"))
    $pol$, rec.child_name || '_device_select', rec.child_name);

    EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', rec.child_name || '_device_insert', rec.child_name);
    EXECUTE format($pol$
      CREATE POLICY %I ON public.%I
        FOR INSERT TO veyonix_app
        WITH CHECK (veyonix_rls_device_match("tenantId", "organizationId", "deviceId"))
    $pol$, rec.child_name || '_device_insert', rec.child_name);

    -- Defense layer 2: Revoke direct table privileges on the child partition
    -- (PostgreSQL evaluates privileges on the parent partitioned table during
    -- parent queries, so parent SELECT/INSERT continue working while direct
    -- queries against child partitions fail immediately with SQLSTATE 42501.)
    EXECUTE format(
      'REVOKE ALL ON TABLE public.%I FROM PUBLIC, veyonix_app, veyonix_runtime, veyonix_maintenance',
      rec.child_name
    );

    hardened_count := hardened_count + 1;
  END LOOP;

  RETURN hardened_count;
END;
$$;

REVOKE ALL ON FUNCTION veyonix_harden_telemetry_partitions() FROM PUBLIC;

-- Immediately harden all existing telemetry child partitions
SELECT veyonix_harden_telemetry_partitions();

-- 3. Automatic DDL Event Trigger so future CREATE TABLE ... PARTITION OF / ATTACH PARTITION
--    on telemetry tables cannot silently become exposed (best-effort if non-superuser on managed PG)
CREATE OR REPLACE FUNCTION veyonix_ddl_harden_telemetry_partitions()
RETURNS event_trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_touches_telemetry BOOLEAN := false;
BEGIN
  -- Guard against re-entrant ALTER TABLE executed by veyonix_harden_telemetry_partitions()
  IF current_setting('veyonix.in_partition_hardening', true) = '1' THEN
    RETURN;
  END IF;

  SELECT EXISTS (
    SELECT 1
    FROM pg_event_trigger_ddl_commands() cmd
    JOIN pg_inherits inh
      ON inh.inhrelid = cmd.objid OR inh.inhparent = cmd.objid
    JOIN pg_class parent ON parent.oid = inh.inhparent
    JOIN pg_namespace ns ON ns.oid = parent.relnamespace
    WHERE ns.nspname = 'public'
      AND parent.relname IN ('telemetry_host_metrics', 'telemetry_activity_events')
  )
  INTO v_touches_telemetry;

  IF NOT v_touches_telemetry THEN
    RETURN;
  END IF;

  PERFORM set_config('veyonix.in_partition_hardening', '1', true);
  BEGIN
    PERFORM veyonix_harden_telemetry_partitions();
  EXCEPTION
    WHEN OTHERS THEN
      PERFORM set_config('veyonix.in_partition_hardening', '0', true);
      RAISE;
  END;
  PERFORM set_config('veyonix.in_partition_hardening', '0', true);
END;
$$;

REVOKE ALL ON FUNCTION veyonix_ddl_harden_telemetry_partitions() FROM PUBLIC;

DO $$
BEGIN
  DROP EVENT TRIGGER IF EXISTS trg_veyonix_harden_telemetry_partitions;
  CREATE EVENT TRIGGER trg_veyonix_harden_telemetry_partitions
    ON ddl_command_end
    WHEN TAG IN ('CREATE TABLE', 'ALTER TABLE')
    EXECUTE FUNCTION veyonix_ddl_harden_telemetry_partitions();
EXCEPTION
  WHEN insufficient_privilege THEN
    -- Managed PostgreSQL without superuser DDL event-trigger privileges must
    -- invoke veyonix_harden_telemetry_partitions() after creating partitions.
    NULL;
END $$;

-- 4. Drop unused SECURITY DEFINER policy scope oracle (zero callers in codebase)
DROP FUNCTION IF EXISTS veyonix_resolve_policy_scope(UUID);

-- 5. Harden pre-auth SECURITY DEFINER input validation & revoke ALL default PUBLIC EXECUTE grants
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
  IF p_token_hash IS NULL OR length(trim(p_token_hash)) < 32 THEN
    RETURN;
  END IF;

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
  WHERE p_token_hash IS NOT NULL
    AND length(trim(p_token_hash)) >= 32
    AND i."tokenHash" = p_token_hash
  LIMIT 1;
$$;

-- 6. Replace `veyonix_cleanup_expired_records` with bounded, maintenance-only, explicitly authorized cleanup
DROP FUNCTION IF EXISTS veyonix_cleanup_expired_records(TIMESTAMPTZ);

CREATE OR REPLACE FUNCTION veyonix_cleanup_expired_records(
  p_dedup_cutoff TIMESTAMPTZ,
  p_batch_limit INTEGER DEFAULT 10000
)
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
  v_max_allowed_cutoff TIMESTAMPTZ := NOW() - INTERVAL '1 day';
BEGIN
  -- Explicit transaction-local maintenance authorization flag required
  IF current_setting('app.maintenance_authorized', true) IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'Maintenance authorization required for veyonix_cleanup_expired_records'
      USING ERRCODE = '42501';
  END IF;

  -- Reject NULL cutoff
  IF p_dedup_cutoff IS NULL THEN
    RAISE EXCEPTION 'p_dedup_cutoff must not be NULL'
      USING ERRCODE = '22004';
  END IF;

  -- Reject future or <24h cutoff timestamps so active deduplication rows cannot be wiped
  IF p_dedup_cutoff > v_max_allowed_cutoff THEN
    RAISE EXCEPTION 'p_dedup_cutoff (%) exceeds maximum safe cutoff (%): must be at least 24 hours in the past',
      p_dedup_cutoff, v_max_allowed_cutoff
      USING ERRCODE = '22023';
  END IF;

  -- Enforce bounded batch size
  IF p_batch_limit IS NULL OR p_batch_limit < 1 OR p_batch_limit > 50000 THEN
    RAISE EXCEPTION 'p_batch_limit (%) must be between 1 and 50000', p_batch_limit
      USING ERRCODE = '22023';
  END IF;

  -- Bounded batch expiration of overdue PENDING/DELIVERED commands
  WITH target_cmds AS (
    SELECT ctid
    FROM "device_commands"
    WHERE "status" IN ('PENDING'::"CommandStatus", 'DELIVERED'::"CommandStatus")
      AND "expiresAt" < NOW()
    LIMIT p_batch_limit
    FOR UPDATE SKIP LOCKED
  )
  UPDATE "device_commands" dc
  SET "status" = 'EXPIRED'::"CommandStatus",
      "completedAt" = NOW(),
      "updatedAt" = NOW()
  FROM target_cmds
  WHERE dc.ctid = target_cmds.ctid;
  GET DIAGNOSTICS v_expired = ROW_COUNT;

  -- Bounded batch pruning of historical telemetry_event_dedup rows
  WITH target_dedup AS (
    SELECT ctid
    FROM "telemetry_event_dedup"
    WHERE "ingestedAt" < p_dedup_cutoff
    LIMIT p_batch_limit
    FOR UPDATE SKIP LOCKED
  )
  DELETE FROM "telemetry_event_dedup" d
  USING target_dedup
  WHERE d.ctid = target_dedup.ctid;
  GET DIAGNOSTICS v_pruned = ROW_COUNT;

  RETURN QUERY SELECT v_expired, v_pruned;
END;
$$;

-- 7. Explicitly REVOKE default PUBLIC EXECUTE from ALL Veyonix functions
--    and grant ONLY minimum required EXECUTE privileges
REVOKE ALL ON FUNCTION veyonix_rls_org_match(UUID, UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION veyonix_rls_device_match(UUID, UUID, UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION veyonix_resolve_device_scope(UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION veyonix_consume_enrollment_token(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION veyonix_lookup_invitation_by_hash(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION veyonix_cleanup_expired_records(TIMESTAMPTZ, INTEGER)
  FROM PUBLIC, veyonix_app, veyonix_runtime;

-- Trigger functions (fired automatically by PostgreSQL; no direct EXECUTE needed by PUBLIC/app)
REVOKE ALL ON FUNCTION veyonix_sync_tenant_id() FROM PUBLIC;
REVOKE ALL ON FUNCTION veyonix_sync_compiled_policy_scope() FROM PUBLIC;
REVOKE ALL ON FUNCTION veyonix_validate_policy_assignment_scope() FROM PUBLIC;
REVOKE ALL ON FUNCTION veyonix_sync_policy_version_scope() FROM PUBLIC;
REVOKE ALL ON FUNCTION veyonix_sync_device_owned_scope() FROM PUBLIC;
REVOKE ALL ON FUNCTION veyonix_validate_device_group_membership_scope() FROM PUBLIC;
REVOKE ALL ON FUNCTION veyonix_sync_optional_org_tenant_id() FROM PUBLIC;

-- Minimum required EXECUTE grants
GRANT EXECUTE ON FUNCTION veyonix_rls_org_match(UUID, UUID) TO veyonix_app;
GRANT EXECUTE ON FUNCTION veyonix_rls_device_match(UUID, UUID, UUID) TO veyonix_app;
GRANT EXECUTE ON FUNCTION veyonix_resolve_device_scope(UUID) TO veyonix_app;
GRANT EXECUTE ON FUNCTION veyonix_consume_enrollment_token(TEXT) TO veyonix_app;
GRANT EXECUTE ON FUNCTION veyonix_lookup_invitation_by_hash(TEXT) TO veyonix_app;
GRANT EXECUTE ON FUNCTION veyonix_cleanup_expired_records(TIMESTAMPTZ, INTEGER) TO veyonix_maintenance;
