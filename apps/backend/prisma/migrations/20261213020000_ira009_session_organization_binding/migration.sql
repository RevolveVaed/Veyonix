-- ============================================================================
-- Tier 0 Remediation (IRA-009):
--   Bind sessions to their authenticated organizationId so refresh token
--   rotation preserves exact organization scope across multi-org memberships.
-- ============================================================================

ALTER TABLE "sessions"
  ADD COLUMN IF NOT EXISTS "organizationId" UUID;

CREATE INDEX IF NOT EXISTS "sessions_organizationId_idx"
  ON "sessions"("organizationId");

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conname = 'sessions_organizationId_fkey'
  ) THEN
    ALTER TABLE "sessions"
      ADD CONSTRAINT "sessions_organizationId_fkey"
      FOREIGN KEY ("organizationId")
      REFERENCES "organizations"("id")
      ON DELETE SET NULL
      ON UPDATE CASCADE;
  END IF;
END $$;
