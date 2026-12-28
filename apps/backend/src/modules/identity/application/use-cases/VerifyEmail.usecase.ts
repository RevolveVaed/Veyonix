import { PrismaClient } from '@/generated/prisma/client';
import type { IUserRepository } from '../../domain/repositories/IUserRepository';
import type { IAuditLogger } from '../../domain/services/IAuditLogger';
import type { ITokenService } from '../../domain/services/ITokenService';
import { InvalidTokenError } from '../../domain/errors/IdentityDomainError';

export interface VerifyEmailDeps {
  userRepository: IUserRepository;
  auditLogger: IAuditLogger;
  tokenService: ITokenService;
  prisma: PrismaClient;
}

export interface VerifyEmailContext {
  correlationId?: string | null;
  organizationId?: string | null;
}

export class VerifyEmailUseCase {
  constructor(private readonly deps: VerifyEmailDeps) {}

  async execute(rawToken: string, ctx: VerifyEmailContext = {}): Promise<void> {
    const tokenHash = this.deps.tokenService.hashToken(rawToken);
    const now = new Date();

    // Atomically consume the verification token and mark the user verified inside one transaction
    const verified = await this.deps.prisma.$transaction(async (tx) => {
      const record = await tx.emailVerification.findUnique({
        where: { tokenHash },
      });

      if (!record || record.usedAt || record.expiresAt <= now) {
        throw new InvalidTokenError();
      }

      // DEF-018: Enforce explicit organization binding when present
      if (
        ctx.organizationId &&
        record.organizationId &&
        record.organizationId !== ctx.organizationId
      ) {
        throw new InvalidTokenError();
      }

      if (record.organizationId) {
        const membership = await tx.organizationMembership.findFirst({
          where: {
            userId: record.userId,
            organizationId: record.organizationId,
            isActive: true,
            organization: { isActive: true, deletedAt: null },
          },
          select: { id: true },
        });
        if (!membership) {
          throw new InvalidTokenError();
        }
      }

      const consumed = await tx.emailVerification.updateMany({
        where: {
          id: record.id,
          usedAt: null,
          expiresAt: { gt: now },
        },
        data: { usedAt: now },
      });

      if (consumed.count !== 1) {
        throw new InvalidTokenError();
      }

      const updatedUser = await tx.user.updateMany({
        where: { id: record.userId, deletedAt: null },
        data: { isEmailVerified: true },
      });

      if (updatedUser.count !== 1) {
        throw new InvalidTokenError();
      }

      return { userId: record.userId, organizationId: record.organizationId };
    });

    await this.deps.auditLogger.log({
      action: 'EMAIL_VERIFIED',
      actorId: verified.userId,
      targetId: verified.userId,
      organizationId: verified.organizationId ?? null,
      source: 'WEB',
      severity: 'INFO',
      correlationId: ctx.correlationId,
    });
  }
}
