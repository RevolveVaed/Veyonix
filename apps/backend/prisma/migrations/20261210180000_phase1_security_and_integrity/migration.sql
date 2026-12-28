-- Pre-migration data integrity guard: fail loudly before mutating schema if orphaned
-- devices or enrollment_tokens reference nonexistent organizations. Never silently
-- delete or modify existing records.
DO $$
DECLARE
    orphaned_devices_count BIGINT;
    orphaned_tokens_count BIGINT;
BEGIN
    SELECT COUNT(*) INTO orphaned_devices_count
    FROM "devices" d
    LEFT JOIN "organizations" o ON o."id" = d."organizationId"
    WHERE o."id" IS NULL;

    SELECT COUNT(*) INTO orphaned_tokens_count
    FROM "enrollment_tokens" t
    LEFT JOIN "organizations" o ON o."id" = t."organizationId"
    WHERE o."id" IS NULL;

    IF orphaned_devices_count > 0 OR orphaned_tokens_count > 0 THEN
        RAISE EXCEPTION USING
            ERRCODE = '23503',
            MESSAGE = format(
                'Phase 1 migration aborted: orphaned organizationId references detected (devices=%s, enrollment_tokens=%s).',
                orphaned_devices_count,
                orphaned_tokens_count
            ),
            HINT = 'Inspect and remediate orphaned rows in "devices" and "enrollment_tokens" referencing missing "organizations"."id" records before re-running prisma migrate deploy. No rows were modified or deleted.';
    END IF;
END $$;

-- AlterEnum
-- This migration adds more than one value to an enum.
-- With PostgreSQL versions 11 and earlier, this is not possible
-- in a single migration. This can be worked around by creating
-- multiple migrations, each migration adding only one value to
-- the enum.


ALTER TYPE "IdentityAuditAction" ADD VALUE 'ORGANIZATION_CREATED';
ALTER TYPE "IdentityAuditAction" ADD VALUE 'ORGANIZATION_UPDATED';
ALTER TYPE "IdentityAuditAction" ADD VALUE 'INVITATION_CREATED';
ALTER TYPE "IdentityAuditAction" ADD VALUE 'DEVICE_ENROLLED';
ALTER TYPE "IdentityAuditAction" ADD VALUE 'DEVICE_REVOKED';
ALTER TYPE "IdentityAuditAction" ADD VALUE 'POLICY_CREATED';
ALTER TYPE "IdentityAuditAction" ADD VALUE 'POLICY_UPDATED';
ALTER TYPE "IdentityAuditAction" ADD VALUE 'POLICY_ASSIGNED';
ALTER TYPE "IdentityAuditAction" ADD VALUE 'POLICY_DELETED';

-- AlterTable
ALTER TABLE "refresh_tokens" ADD COLUMN     "sessionId" UUID;

-- AlterTable
ALTER TABLE "users" ADD COLUMN     "failedLoginAttempts" INTEGER NOT NULL DEFAULT 0,
ADD COLUMN     "lockedUntil" TIMESTAMP(3);

-- CreateTable
CREATE TABLE "invitations" (
    "id" UUID NOT NULL DEFAULT gen_random_uuid(),
    "organizationId" UUID NOT NULL,
    "email" TEXT NOT NULL,
    "normalizedEmail" TEXT NOT NULL,
    "roleId" UUID,
    "tokenHash" TEXT NOT NULL,
    "invitedBy" UUID NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "acceptedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "invitations_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "invitations_tokenHash_key" ON "invitations"("tokenHash");

-- CreateIndex
CREATE INDEX "invitations_organizationId_idx" ON "invitations"("organizationId");

-- CreateIndex
CREATE INDEX "invitations_normalizedEmail_idx" ON "invitations"("normalizedEmail");

-- CreateIndex
CREATE INDEX "refresh_tokens_sessionId_idx" ON "refresh_tokens"("sessionId");

-- AddForeignKey
ALTER TABLE "refresh_tokens" ADD CONSTRAINT "refresh_tokens_sessionId_fkey" FOREIGN KEY ("sessionId") REFERENCES "sessions"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "invitations" ADD CONSTRAINT "invitations_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "invitations" ADD CONSTRAINT "invitations_roleId_fkey" FOREIGN KEY ("roleId") REFERENCES "roles"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "devices" ADD CONSTRAINT "devices_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "enrollment_tokens" ADD CONSTRAINT "enrollment_tokens_organizationId_fkey" FOREIGN KEY ("organizationId") REFERENCES "organizations"("id") ON DELETE CASCADE ON UPDATE CASCADE;
