-- ============================================================================
-- Veyonix T0M.9 — Administrative Policy Rollback & Trust Lifecycle
-- (Migration 14 — Strictly Additive; Migrations 1–13 Remain Immutable)
--
-- Implements durable PostgreSQL schema, strict RLS isolation, and least-privilege
-- append-only SQL grants for:
-- - DEF-021: Administrative policy rollback (`policy_versions` provenance,
--            `compiled_policies` effectivePolicyVersion + rollbackMetadata,
--            append-only `policy_rollbacks` table).
-- - DEF-022: Versioned trust-bundle & signing-key lifecycle (`policy_trust_keys`,
--            append-only `signed_trust_bundles` table).
-- ============================================================================

-- 1. Additive audit action enum values
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'POLICY_ROLLED_BACK';
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'TRUST_BUNDLE_PUBLISHED';
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'TRUST_KEY_ROTATED';
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'TRUST_KEY_REVOKED';
ALTER TYPE "IdentityAuditAction" ADD VALUE IF NOT EXISTS 'TRUST_ANCHOR_PROVISIONED';

-- 2. Trust lifecycle enums (idempotent creation)
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'TrustKeyRole') THEN
    CREATE TYPE "TrustKeyRole" AS ENUM ('TRUST_ANCHOR', 'POLICY_SIGNING');
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'TrustKeyStatus') THEN
    CREATE TYPE "TrustKeyStatus" AS ENUM ('ACTIVE', 'NEXT', 'RETIRED', 'REVOKED');
  END IF;
END $$;

-- 3. Additive rollback provenance columns on policy_versions & compiled_policies
ALTER TABLE public."policy_versions"
  ADD COLUMN IF NOT EXISTS "isRollback" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS "rollbackFromVersionNumber" INTEGER,
  ADD COLUMN IF NOT EXISTS "rollbackTargetVersionNumber" INTEGER,
  ADD COLUMN IF NOT EXISTS "rollbackTargetVersionId" UUID,
  ADD COLUMN IF NOT EXISTS "rollbackReason" TEXT;

ALTER TABLE public."compiled_policies"
  ADD COLUMN IF NOT EXISTS "effectivePolicyVersion" INTEGER,
  ADD COLUMN IF NOT EXISTS "rollbackMetadata" JSONB;

-- 4. Append-only immutable administrative rollback ledger (DEF-021)
CREATE TABLE IF NOT EXISTS public."policy_rollbacks" (
  "id" UUID NOT NULL DEFAULT gen_random_uuid(),
  "tenantId" UUID,
  "organizationId" UUID NOT NULL,
  "policyId" UUID NOT NULL,
  "actorId" UUID NOT NULL,
  "previousVersionNumber" INTEGER NOT NULL,
  "targetVersionNumber" INTEGER NOT NULL,
  "targetVersionId" UUID NOT NULL,
  "resultingVersionNumber" INTEGER NOT NULL,
  "resultingVersionId" UUID NOT NULL,
  "affectedDeviceCount" INTEGER NOT NULL DEFAULT 0,
  "maxCompiledSequence" INTEGER NOT NULL DEFAULT 0,
  "reason" TEXT NOT NULL,
  "idempotencyKey" TEXT,
  "requestHash" TEXT,
  "envelopeKeyId" TEXT NOT NULL,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

  CONSTRAINT "policy_rollbacks_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "policy_rollbacks_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES public."organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "policy_rollbacks_policyId_fkey"
    FOREIGN KEY ("policyId") REFERENCES public."policies"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "policy_rollbacks_target_lt_prev_chk"
    CHECK ("targetVersionNumber" < "previousVersionNumber"),
  CONSTRAINT "policy_rollbacks_resulting_gt_prev_chk"
    CHECK ("resultingVersionNumber" > "previousVersionNumber"),
  CONSTRAINT "policy_rollbacks_reason_nonempty_chk"
    CHECK (length(btrim("reason")) > 0)
);

CREATE UNIQUE INDEX IF NOT EXISTS "policy_rollbacks_organizationId_idempotencyKey_key"
  ON public."policy_rollbacks" ("organizationId", "idempotencyKey");
CREATE INDEX IF NOT EXISTS "policy_rollbacks_tenantId_organizationId_idx"
  ON public."policy_rollbacks" ("tenantId", "organizationId");
CREATE INDEX IF NOT EXISTS "policy_rollbacks_organizationId_policyId_createdAt_idx"
  ON public."policy_rollbacks" ("organizationId", "policyId", "createdAt" DESC);

DROP TRIGGER IF EXISTS trg_policy_rollbacks_sync_tenant ON public."policy_rollbacks";
CREATE TRIGGER trg_policy_rollbacks_sync_tenant
  BEFORE INSERT OR UPDATE ON public."policy_rollbacks"
  FOR EACH ROW EXECUTE FUNCTION public.veyonix_sync_tenant_id();

ALTER TABLE public."policy_rollbacks" ENABLE ROW LEVEL SECURITY;
ALTER TABLE public."policy_rollbacks" FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS policy_rollbacks_select_isolation ON public."policy_rollbacks";
CREATE POLICY policy_rollbacks_select_isolation ON public."policy_rollbacks"
  FOR SELECT TO veyonix_app
  USING (public.veyonix_rls_org_match("tenantId", "organizationId"));

DROP POLICY IF EXISTS policy_rollbacks_insert_isolation ON public."policy_rollbacks";
CREATE POLICY policy_rollbacks_insert_isolation ON public."policy_rollbacks"
  FOR INSERT TO veyonix_app
  WITH CHECK (public.veyonix_rls_org_match("tenantId", "organizationId"));

REVOKE ALL ON TABLE public."policy_rollbacks" FROM PUBLIC, veyonix_app, veyonix_runtime, veyonix_maintenance;
GRANT SELECT, INSERT ON TABLE public."policy_rollbacks" TO veyonix_app;

-- 5. Organization-scoped public trust key inventory (DEF-022 — public keys ONLY, never private keys)
CREATE TABLE IF NOT EXISTS public."policy_trust_keys" (
  "id" UUID NOT NULL DEFAULT gen_random_uuid(),
  "tenantId" UUID,
  "organizationId" UUID NOT NULL,
  "keyId" TEXT NOT NULL,
  "role" "TrustKeyRole" NOT NULL,
  "publicKeyHex" TEXT NOT NULL,
  "keyFingerprint" TEXT NOT NULL,
  "status" "TrustKeyStatus" NOT NULL DEFAULT 'ACTIVE',
  "notBefore" TIMESTAMP(3),
  "notAfter" TIMESTAMP(3),
  "revokedAt" TIMESTAMP(3),
  "revocationReason" TEXT,
  "createdBy" UUID NOT NULL,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updatedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

  CONSTRAINT "policy_trust_keys_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "policy_trust_keys_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES public."organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "policy_trust_keys_pubkey_hex_chk"
    CHECK ("publicKeyHex" ~ '^[0-9a-f]{64}$'),
  CONSTRAINT "policy_trust_keys_fingerprint_hex_chk"
    CHECK ("keyFingerprint" ~ '^[0-9a-f]{64}$')
);

CREATE UNIQUE INDEX IF NOT EXISTS "policy_trust_keys_organizationId_keyId_key"
  ON public."policy_trust_keys" ("organizationId", "keyId");
CREATE INDEX IF NOT EXISTS "policy_trust_keys_tenantId_organizationId_idx"
  ON public."policy_trust_keys" ("tenantId", "organizationId");
CREATE INDEX IF NOT EXISTS "policy_trust_keys_organizationId_role_status_idx"
  ON public."policy_trust_keys" ("organizationId", "role", "status");

DROP TRIGGER IF EXISTS trg_policy_trust_keys_sync_tenant ON public."policy_trust_keys";
CREATE TRIGGER trg_policy_trust_keys_sync_tenant
  BEFORE INSERT OR UPDATE ON public."policy_trust_keys"
  FOR EACH ROW EXECUTE FUNCTION public.veyonix_sync_tenant_id();

ALTER TABLE public."policy_trust_keys" ENABLE ROW LEVEL SECURITY;
ALTER TABLE public."policy_trust_keys" FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS policy_trust_keys_org_isolation ON public."policy_trust_keys";
CREATE POLICY policy_trust_keys_org_isolation ON public."policy_trust_keys"
  FOR ALL TO veyonix_app
  USING (public.veyonix_rls_org_match("tenantId", "organizationId"))
  WITH CHECK (public.veyonix_rls_org_match("tenantId", "organizationId"));

REVOKE ALL ON TABLE public."policy_trust_keys" FROM PUBLIC, veyonix_app, veyonix_runtime, veyonix_maintenance;
GRANT SELECT, INSERT, UPDATE ON TABLE public."policy_trust_keys" TO veyonix_app;

-- 6. Append-only versioned signed trust bundle ledger (DEF-022 — durable PostgreSQL source of truth)
CREATE TABLE IF NOT EXISTS public."signed_trust_bundles" (
  "id" UUID NOT NULL DEFAULT gen_random_uuid(),
  "tenantId" UUID,
  "organizationId" UUID NOT NULL,
  "bundleVersion" INTEGER NOT NULL,
  "issuerKeyId" TEXT NOT NULL,
  "payloadSha256" TEXT NOT NULL,
  "envelopeJson" JSONB NOT NULL,
  "issuedAt" TIMESTAMP(3) NOT NULL,
  "expiresAt" TIMESTAMP(3),
  "publishedBy" UUID NOT NULL,
  "changeSummary" TEXT,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

  CONSTRAINT "signed_trust_bundles_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "signed_trust_bundles_organizationId_fkey"
    FOREIGN KEY ("organizationId") REFERENCES public."organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "signed_trust_bundles_version_pos_chk"
    CHECK ("bundleVersion" >= 1),
  CONSTRAINT "signed_trust_bundles_sha256_chk"
    CHECK ("payloadSha256" ~ '^[0-9a-f]{64}$')
);

CREATE UNIQUE INDEX IF NOT EXISTS "signed_trust_bundles_organizationId_bundleVersion_key"
  ON public."signed_trust_bundles" ("organizationId", "bundleVersion");
CREATE INDEX IF NOT EXISTS "signed_trust_bundles_tenantId_organizationId_idx"
  ON public."signed_trust_bundles" ("tenantId", "organizationId");
CREATE INDEX IF NOT EXISTS "signed_trust_bundles_organizationId_bundleVersion_desc_idx"
  ON public."signed_trust_bundles" ("organizationId", "bundleVersion" DESC);

DROP TRIGGER IF EXISTS trg_signed_trust_bundles_sync_tenant ON public."signed_trust_bundles";
CREATE TRIGGER trg_signed_trust_bundles_sync_tenant
  BEFORE INSERT OR UPDATE ON public."signed_trust_bundles"
  FOR EACH ROW EXECUTE FUNCTION public.veyonix_sync_tenant_id();

ALTER TABLE public."signed_trust_bundles" ENABLE ROW LEVEL SECURITY;
ALTER TABLE public."signed_trust_bundles" FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS signed_trust_bundles_org_select ON public."signed_trust_bundles";
CREATE POLICY signed_trust_bundles_org_select ON public."signed_trust_bundles"
  FOR SELECT TO veyonix_app
  USING (public.veyonix_rls_org_match("tenantId", "organizationId"));

DROP POLICY IF EXISTS signed_trust_bundles_org_insert ON public."signed_trust_bundles";
CREATE POLICY signed_trust_bundles_org_insert ON public."signed_trust_bundles"
  FOR INSERT TO veyonix_app
  WITH CHECK (public.veyonix_rls_org_match("tenantId", "organizationId"));

DROP POLICY IF EXISTS signed_trust_bundles_device_select ON public."signed_trust_bundles";
CREATE POLICY signed_trust_bundles_device_select ON public."signed_trust_bundles"
  FOR SELECT TO veyonix_app
  USING (
    current_setting('app.scope_mode', true) = 'DEVICE'
    AND nullif(current_setting('app.tenant_id', true), '') IS NOT NULL
    AND nullif(current_setting('app.organization_id', true), '') IS NOT NULL
    AND "tenantId" = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND "organizationId" = nullif(current_setting('app.organization_id', true), '')::uuid
  );

REVOKE ALL ON TABLE public."signed_trust_bundles" FROM PUBLIC, veyonix_app, veyonix_runtime, veyonix_maintenance;
GRANT SELECT, INSERT ON TABLE public."signed_trust_bundles" TO veyonix_app;
