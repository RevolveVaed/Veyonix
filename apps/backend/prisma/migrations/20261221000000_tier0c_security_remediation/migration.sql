-- ============================================================================
-- Tier 0C Security Remediation Migration (20261221000000)
--   1. DEF-018: Email verification hardening columns (organization binding,
--      HKDF derivation nonce, delivery status tracking — zero plaintext tokens)
--   2. DEF-019 / Ops: Composite indexes for analytics queries, command expiry
--      cleanup, and dashboard audit-log queries
--   3. DEF-004: Zero-exposure atomic telemetry partition provisioning function
--      (creates detached, revokes default privileges, enables/forces RLS,
--       attaches policies, verifies catalog state, ONLY THEN attaches) and
--      read-only partition security verification function
-- ============================================================================

-- 1. DEF-018: Additive email_verifications hardening columns
ALTER TABLE "email_verifications"
  ADD COLUMN IF NOT EXISTS "organizationId" UUID,
  ADD COLUMN IF NOT EXISTS "tokenNonce" TEXT,
  ADD COLUMN IF NOT EXISTS "deliveryStatus" TEXT NOT NULL DEFAULT 'PENDING',
  ADD COLUMN IF NOT EXISTS "deliveryAttempts" INTEGER NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS "deliveredAt" TIMESTAMP(3),
  ADD COLUMN IF NOT EXISTS "lastError" TEXT;

CREATE INDEX IF NOT EXISTS "email_verifications_organizationId_idx"
  ON "email_verifications"("organizationId");

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conname = 'email_verifications_organizationId_fkey'
  ) THEN
    ALTER TABLE "email_verifications"
      ADD CONSTRAINT "email_verifications_organizationId_fkey"
      FOREIGN KEY ("organizationId")
      REFERENCES "organizations"("id")
      ON DELETE SET NULL
      ON UPDATE CASCADE;
  END IF;
END $$;

-- 2. DEF-019 & operational performance indexes (all additive)
CREATE INDEX IF NOT EXISTS "telemetry_activity_events_org_dev_type_occurred_idx"
  ON "telemetry_activity_events"("organizationId", "deviceId", "eventType", "occurredAt" DESC);

CREATE INDEX IF NOT EXISTS "device_commands_status_expiresAt_idx"
  ON "device_commands"("status", "expiresAt");

CREATE INDEX IF NOT EXISTS "audit_logs_organizationId_createdAt_idx"
  ON "audit_logs"("organizationId", "createdAt" DESC);

-- 3. DEF-004: Zero-exposure atomic telemetry partition provisioning function
--    Managed PostgreSQL platforms without superuser DDL event-trigger privileges
--    MUST call this function (as migration owner) to provision future partitions.
--    Security invariant: a new child table is created detached, locked down with
--    REVOKE ALL + ENABLE/FORCE RLS + 3 canonical policies, and verified against
--    pg_class/pg_policy/has_table_privilege BEFORE being attached to the parent.
CREATE OR REPLACE FUNCTION veyonix_create_telemetry_partition(
  p_parent_table TEXT,
  p_partition_name TEXT,
  p_range_start TIMESTAMPTZ,
  p_range_end TIMESTAMPTZ
)
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_oid OID;
  v_rls_enabled BOOLEAN;
  v_rls_forced BOOLEAN;
  v_policy_count BIGINT;
  v_rt_has_dml BOOLEAN;
  v_app_has_dml BOOLEAN;
  v_pub_has_dml BOOLEAN;
  v_start_ts TIMESTAMP(3);
  v_end_ts TIMESTAMP(3);
BEGIN
  IF p_parent_table NOT IN ('telemetry_host_metrics', 'telemetry_activity_events') THEN
    RAISE EXCEPTION 'Invalid telemetry parent table: %', p_parent_table
      USING ERRCODE = '22023';
  END IF;

  IF p_partition_name IS NULL
     OR p_partition_name !~ '^(telemetry_host_metrics|telemetry_activity_events)_[0-9]{4}_[0-9]{2}$'
     OR left(p_partition_name, length(p_parent_table) + 1) <> p_parent_table || '_' THEN
    RAISE EXCEPTION 'Invalid telemetry partition name % for parent %', p_partition_name, p_parent_table
      USING ERRCODE = '22023';
  END IF;

  IF p_range_start IS NULL OR p_range_end IS NULL OR p_range_end <= p_range_start THEN
    RAISE EXCEPTION 'Invalid partition bounds: range_end must be strictly greater than range_start'
      USING ERRCODE = '22023';
  END IF;

  v_start_ts := (p_range_start AT TIME ZONE 'UTC')::TIMESTAMP(3);
  v_end_ts   := (p_range_end   AT TIME ZONE 'UTC')::TIMESTAMP(3);

  -- Step A: Create detached staging table matching parent structure & indexes
  EXECUTE format(
    'CREATE TABLE public.%I (LIKE public.%I INCLUDING DEFAULTS INCLUDING CONSTRAINTS INCLUDING INDEXES)',
    p_partition_name,
    p_parent_table
  );

  -- Step B: Immediately revoke default-privilege DML grants before attaching
  EXECUTE format(
    'REVOKE ALL ON TABLE public.%I FROM PUBLIC, veyonix_app, veyonix_runtime, veyonix_maintenance',
    p_partition_name
  );

  -- Step C: Enable & FORCE RLS directly on the detached partition table
  EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', p_partition_name);
  EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', p_partition_name);

  EXECUTE format(
    'DROP POLICY IF EXISTS %I ON public.%I',
    p_partition_name || '_org_all',
    p_partition_name
  );
  EXECUTE format($pol$
    CREATE POLICY %I ON public.%I
      FOR ALL TO veyonix_app
      USING (veyonix_rls_org_match("tenantId", "organizationId"))
      WITH CHECK (veyonix_rls_org_match("tenantId", "organizationId"))
  $pol$, p_partition_name || '_org_all', p_partition_name);

  EXECUTE format(
    'DROP POLICY IF EXISTS %I ON public.%I',
    p_partition_name || '_device_select',
    p_partition_name
  );
  EXECUTE format($pol$
    CREATE POLICY %I ON public.%I
      FOR SELECT TO veyonix_app
      USING (veyonix_rls_device_match("tenantId", "organizationId", "deviceId"))
  $pol$, p_partition_name || '_device_select', p_partition_name);

  EXECUTE format(
    'DROP POLICY IF EXISTS %I ON public.%I',
    p_partition_name || '_device_insert',
    p_partition_name
  );
  EXECUTE format($pol$
    CREATE POLICY %I ON public.%I
      FOR INSERT TO veyonix_app
      WITH CHECK (veyonix_rls_device_match("tenantId", "organizationId", "deviceId"))
  $pol$, p_partition_name || '_device_insert', p_partition_name);

  -- Step D: Verify effective catalog security posture BEFORE attaching
  SELECT
    c.oid,
    c.relrowsecurity,
    c.relforcerowsecurity,
    (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid),
    has_table_privilege('veyonix_runtime', c.oid, 'SELECT,INSERT,UPDATE,DELETE'),
    has_table_privilege('veyonix_app', c.oid, 'SELECT,INSERT,UPDATE,DELETE'),
    has_table_privilege('public', c.oid, 'SELECT,INSERT,UPDATE,DELETE')
  INTO
    v_oid,
    v_rls_enabled,
    v_rls_forced,
    v_policy_count,
    v_rt_has_dml,
    v_app_has_dml,
    v_pub_has_dml
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public'
    AND c.relname = p_partition_name;

  IF v_oid IS NULL
     OR NOT v_rls_enabled
     OR NOT v_rls_forced
     OR v_policy_count < 3
     OR v_rt_has_dml
     OR v_app_has_dml
     OR v_pub_has_dml THEN
    RAISE EXCEPTION 'Partition % failed pre-attach security verification (rls=%, force=%, policies=%, rt_dml=%, app_dml=%, pub_dml=%)',
      p_partition_name, v_rls_enabled, v_rls_forced, v_policy_count, v_rt_has_dml, v_app_has_dml, v_pub_has_dml
      USING ERRCODE = '42501';
  END IF;

  -- Step E: Attach ONLY after hardening & verification succeed
  EXECUTE format(
    'ALTER TABLE public.%I ATTACH PARTITION public.%I FOR VALUES FROM (%L) TO (%L)',
    p_parent_table,
    p_partition_name,
    v_start_ts,
    v_end_ts
  );

  RETURN p_partition_name;
END;
$$;

REVOKE ALL ON FUNCTION veyonix_create_telemetry_partition(TEXT, TEXT, TIMESTAMPTZ, TIMESTAMPTZ)
  FROM PUBLIC, veyonix_app, veyonix_runtime, veyonix_maintenance;

-- 4. DEF-004: Read-only verification helper returning ONLY exposed/unhardened child partitions
--    (0 rows returned == all telemetry child partitions properly hardened)
CREATE OR REPLACE FUNCTION veyonix_verify_telemetry_partitions()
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
SET search_path = public
AS $$
  SELECT
    parent.relname::TEXT AS "parentTable",
    child.relname::TEXT AS "childPartition",
    child.relrowsecurity AS "rlsEnabled",
    child.relforcerowsecurity AS "rlsForced",
    (SELECT count(*) FROM pg_policy p WHERE p.polrelid = child.oid) AS "policyCount",
    has_table_privilege('veyonix_runtime', child.oid, 'SELECT,INSERT,UPDATE,DELETE') AS "runtimeHasDml",
    has_table_privilege('veyonix_app', child.oid, 'SELECT,INSERT,UPDATE,DELETE') AS "appHasDml"
  FROM pg_inherits inh
  JOIN pg_class child ON child.oid = inh.inhrelid
  JOIN pg_class parent ON parent.oid = inh.inhparent
  JOIN pg_namespace ns ON ns.oid = child.relnamespace
  WHERE ns.nspname = 'public'
    AND parent.relname IN ('telemetry_host_metrics', 'telemetry_activity_events')
    AND (
      NOT child.relrowsecurity
      OR NOT child.relforcerowsecurity
      OR (SELECT count(*) FROM pg_policy p WHERE p.polrelid = child.oid) < 3
      OR has_table_privilege('veyonix_runtime', child.oid, 'SELECT,INSERT,UPDATE,DELETE')
      OR has_table_privilege('veyonix_app', child.oid, 'SELECT,INSERT,UPDATE,DELETE')
    )
  ORDER BY parent.relname, child.relname;
$$;

REVOKE ALL ON FUNCTION veyonix_verify_telemetry_partitions() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION veyonix_verify_telemetry_partitions() TO veyonix_app, veyonix_maintenance;

-- 5. Emit explicit operator warning if automatic DDL event trigger is absent (managed PG)
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_event_trigger WHERE evtname = 'trg_veyonix_harden_telemetry_partitions'
  ) THEN
    RAISE WARNING 'DEF-004: Event trigger trg_veyonix_harden_telemetry_partitions is absent. Provision all future telemetry partitions exclusively via veyonix_create_telemetry_partition(...).';
  END IF;
END $$;
