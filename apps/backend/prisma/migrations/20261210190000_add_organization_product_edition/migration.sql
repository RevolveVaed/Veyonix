-- CreateEnum
CREATE TYPE "ProductEdition" AS ENUM ('EDUCATION', 'ENTERPRISE');

-- AlterTable
ALTER TABLE "organizations" ADD COLUMN "productEdition" "ProductEdition" NOT NULL DEFAULT 'ENTERPRISE';

-- Backfill legacy educational organization subtypes non-destructively
UPDATE "organizations"
SET "productEdition" = 'EDUCATION'
WHERE "type" IN ('SCHOOL', 'SCHOOL_DISTRICT');
