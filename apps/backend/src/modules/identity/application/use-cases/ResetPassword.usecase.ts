import type { PrismaClient } from '@/generated/prisma/client';
import type { IUserRepository } from '../../domain/repositories/IUserRepository';
import type { ISessionRepository } from '../../domain/repositories/ISessionRepository';
import type { IRefreshTokenRepository } from '../../domain/repositories/IRefreshTokenRepository';
import type { IPasswordHasher } from '../../domain/services/IPasswordHasher';
import type { IAuditLogger } from '../../domain/services/IAuditLogger';
import type { ITokenService } from '../../domain/services/ITokenService';
import type { RedisSessionCache } from '../../infrastructure/services/RedisSessionCache';
import { SecurePassword } from '../../domain/value-objects/SecurePassword';
import { InvalidTokenError } from '../../domain/errors/IdentityDomainError';

export interface ResetPasswordDeps {
  userRepository: IUserRepository;
  sessionRepository: ISessionRepository;
  refreshTokenRepository?: IRefreshTokenRepository;
  sessionCache?: RedisSessionCache;
  passwordHasher: IPasswordHasher;
  auditLogger: IAuditLogger;
  tokenService: ITokenService;
  prisma: PrismaClient;
}

export interface ResetPasswordContext {
  correlationId?: string | null;
  ipAddress?: string | null;
}

export class ResetPasswordUseCase {
  constructor(private readonly deps: ResetPasswordDeps) {}

  async execute(
    rawToken: string,
    newPassword: string,
    ctx: ResetPasswordContext = {},
  ): Promise<void> {
    // 1. Validate password strength
    SecurePassword.create(newPassword);

    // 2. Hash new password BEFORE opening DB transaction so Argon2 CPU time never holds DB locks
    const tokenHash = this.deps.tokenService.hashToken(rawToken);
    const newHash = await this.deps.passwordHasher.hash(newPassword);
    const now = new Date();

    // 3. T0K-BE-015 / T0K-DB-010: Atomically consume token, verify active user, update password,
    //    and revoke all DB sessions/refresh tokens inside a single transaction (eliminates TOCTOU race).
    const resetUserId = await this.deps.prisma.$transaction(async (tx) => {
      const record = await tx.passwordReset.findUnique({
        where: { tokenHash },
      });
      if (!record || record.usedAt || record.expiresAt <= now) {
        throw new InvalidTokenError();
      }

      const consumed = await tx.passwordReset.updateMany({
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

      const userRow = await tx.user.findFirst({
        where: { id: record.userId, deletedAt: null },
        select: { id: true, isActive: true },
      });
      if (!userRow || !userRow.isActive) {
        throw new InvalidTokenError();
      }

      await tx.user.update({
        where: { id: userRow.id },
        data: {
          passwordHash: newHash,
          failedLoginAttempts: 0,
          lockedUntil: null,
          updatedAt: now,
        },
      });

      await tx.session.updateMany({
        where: { userId: userRow.id, revokedAt: null },
        data: { revokedAt: now, revokedReason: 'PASSWORD_RESET' },
      });

      await tx.refreshToken.updateMany({
        where: { userId: userRow.id, revokedAt: null },
        data: { revokedAt: now },
      });

      return userRow.id;
    });

    // 4. Post-commit Redis session eviction (outside PG transaction)
    if (this.deps.sessionCache) {
      await this.deps.sessionCache.invalidateAllUserSessions(resetUserId);
    }

    // 5. Audit log
    await this.deps.auditLogger.log({
      action: 'PASSWORD_CHANGED',
      actorId: resetUserId,
      targetId: resetUserId,
      source: 'WEB',
      severity: 'WARNING',
      correlationId: ctx.correlationId,
      ipAddress: ctx.ipAddress,
    });
  }
}
