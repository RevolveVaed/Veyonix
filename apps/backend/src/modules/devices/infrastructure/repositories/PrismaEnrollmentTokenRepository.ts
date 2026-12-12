import type { PrismaClient, EnrollmentToken, Prisma } from '@/generated/prisma/client';

export interface IEnrollmentTokenRepository {
  findByTokenHash(hash: string): Promise<EnrollmentToken | null>;
  consumeByTokenHash(hash: string): Promise<EnrollmentToken | null>;
  create(data: Prisma.EnrollmentTokenUncheckedCreateInput): Promise<EnrollmentToken>;
  update(id: string, data: Prisma.EnrollmentTokenUncheckedUpdateInput): Promise<EnrollmentToken>;
}

export class PrismaEnrollmentTokenRepository implements IEnrollmentTokenRepository {
  constructor(private readonly prisma: PrismaClient) {}

  async findByTokenHash(hash: string): Promise<EnrollmentToken | null> {
    return this.prisma.enrollmentToken.findUnique({ where: { tokenHash: hash } });
  }

  /**
   * Atomically consumes a single use of an enrollment token in PostgreSQL,
   * eliminating TOCTOU race conditions on maxUses and expiresAt.
   */
  async consumeByTokenHash(hash: string): Promise<EnrollmentToken | null> {
    const rows = await this.prisma.$queryRaw<EnrollmentToken[]>`
      UPDATE "enrollment_tokens"
      SET "uses" = "uses" + 1
      WHERE "tokenHash" = ${hash}
        AND "uses" < "maxUses"
        AND "expiresAt" > NOW()
      RETURNING *
    `;
    return rows[0] ?? null;
  }

  async create(data: Prisma.EnrollmentTokenUncheckedCreateInput): Promise<EnrollmentToken> {
    return this.prisma.enrollmentToken.create({ data });
  }

  async update(
    id: string,
    data: Prisma.EnrollmentTokenUncheckedUpdateInput,
  ): Promise<EnrollmentToken> {
    return this.prisma.enrollmentToken.update({ where: { id }, data });
  }
}
