import type { PrismaClient } from '@/generated/prisma/client';
import type { IUserRepository } from '../../domain/repositories/IUserRepository';
import type { IRefreshTokenRepository } from '../../domain/repositories/IRefreshTokenRepository';
import type { ISessionRepository } from '../../domain/repositories/ISessionRepository';
import type { IRoleRepository } from '../../domain/repositories/IRoleRepository';
import type { ITokenService } from '../../domain/services/ITokenService';
import type { IAuditLogger } from '../../domain/services/IAuditLogger';
import { RefreshTokenEntity } from '../../domain/entities/RefreshToken.entity';
import {
  InvalidRefreshTokenError,
  RefreshTokenFamilyCompromisedError,
} from '../../domain/errors/IdentityDomainError';
import type { RefreshResultDto } from '../dtos/auth.dto';

export interface RefreshTokensDeps {
  userRepository: IUserRepository;
  refreshTokenRepository: IRefreshTokenRepository;
  sessionRepository: ISessionRepository;
  roleRepository?: IRoleRepository;
  tokenService: ITokenService;
  auditLogger: IAuditLogger;
  prisma?: Pick<PrismaClient, 'organizationMembership'>;
  config: { jwtRefreshTtlSeconds: number; organizationId?: string };
}

export interface RefreshTokensContext {
  ipAddress?: string | null;
  userAgent?: string | null;
  correlationId?: string | null;
}

export class RefreshTokensUseCase {
  constructor(private readonly deps: RefreshTokensDeps) {}

  async execute(
    rawToken: string,
    ctx: RefreshTokensContext = {},
  ): Promise<{ result: RefreshResultDto; newRefreshToken: string; userId: string }> {
    // 1. Hash the incoming token to look up in DB
    const tokenHash = this.deps.tokenService.hashToken(rawToken);
    const existingToken = await this.deps.refreshTokenRepository.findByTokenHash(tokenHash);

    if (!existingToken) {
      throw new InvalidRefreshTokenError();
    }

    // 2. Detect reuse attack (token already used or revoked)
    if (existingToken.isUsed() || existingToken.isRevoked()) {
      await this.deps.refreshTokenRepository.revokeFamily(existingToken.familyId);
      await this.deps.sessionRepository.revokeAllForUser(
        existingToken.userId,
        'REFRESH_TOKEN_REUSE_DETECTED',
      );
      await this.deps.auditLogger.log({
        action: 'SESSION_REVOKED',
        actorId: existingToken.userId,
        targetId: existingToken.userId,
        source: 'SYSTEM',
        severity: 'CRITICAL',
        correlationId: ctx.correlationId,
        ipAddress: ctx.ipAddress,
        details: {
          reason: 'REFRESH_TOKEN_REUSE_DETECTED',
          familyId: existingToken.familyId,
        },
      });
      throw new RefreshTokenFamilyCompromisedError(existingToken.userId);
    }

    // 3. Check expiry
    if (existingToken.isExpired()) {
      throw new InvalidRefreshTokenError();
    }

    // 4. Lookup user
    const user = await this.deps.userRepository.findById(existingToken.userId);
    if (!user || !user.isActive) {
      throw new InvalidRefreshTokenError();
    }

    // 5. Validate the EXACT session bound to this refresh token
    let session = existingToken.sessionId
      ? await this.deps.sessionRepository.findById(existingToken.sessionId)
      : null;

    if (!existingToken.sessionId) {
      // Legacy fallback only for tokens issued before sessionId column existed
      const sessions = await this.deps.sessionRepository.findActiveByUserId(user.id);
      session = sessions[0] ?? null;
    }

    if (!session || session.userId !== user.id || !session.isValid()) {
      await this.deps.refreshTokenRepository.revokeFamily(existingToken.familyId);
      throw new InvalidRefreshTokenError();
    }

    // 6. Mark old token as used (rotation)
    await this.deps.refreshTokenRepository.markUsed(existingToken.id);

    // 7. Touch session last active
    await this.deps.sessionRepository.updateLastActive(session.id);

    // 8. Resolve real organizationId and primaryRole from active membership
    let orgId = this.deps.config.organizationId ?? '';
    if (this.deps.prisma) {
      const membership = await this.deps.prisma.organizationMembership.findFirst({
        where: {
          userId: user.id,
          isActive: true,
          organization: { isActive: true, deletedAt: null },
        },
        select: { organizationId: true },
        orderBy: { createdAt: 'asc' },
      });
      if (membership?.organizationId) {
        orgId = membership.organizationId;
      }
    }

    let primaryRole = 'MEMBER';
    if (orgId && this.deps.roleRepository?.getRolesForUserInOrganization) {
      const roles = await this.deps.roleRepository.getRolesForUserInOrganization(user.id, orgId);
      if (roles.length > 0 && roles[0]) {
        primaryRole = roles[0].name;
      }
    }

    // 9. Issue new Access Token
    const accessToken = this.deps.tokenService.generateAccessToken({
      sub: user.id,
      sessionId: session.id,
      email: user.email,
      role: primaryRole,
      orgId,
    });

    // 10. Issue new Refresh Token (rotation — same familyId & sessionId, incremented counter)
    const newRawToken = this.deps.tokenService.generateRefreshToken();
    const newHash = this.deps.tokenService.hashToken(newRawToken);
    const rtExpiresAt = new Date();
    rtExpiresAt.setSeconds(rtExpiresAt.getSeconds() + this.deps.config.jwtRefreshTtlSeconds);

    const newRefreshTokenEntity = RefreshTokenEntity.create({
      userId: user.id,
      sessionId: session.id,
      tokenHash: newHash,
      familyId: existingToken.familyId,
      rotatedFromTokenId: existingToken.id,
      rotationCounter: existingToken.rotationCounter + 1,
      expiresAt: rtExpiresAt,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
    });
    await this.deps.refreshTokenRepository.create(newRefreshTokenEntity);

    return {
      result: {
        accessToken,
        session: {
          id: session.id,
          createdAt: session.createdAt.toISOString(),
          expiresAt: session.expiresAt.toISOString(),
          deviceName: session.deviceName,
          ipAddress: session.ipAddress,
        },
      },
      newRefreshToken: newRawToken,
      userId: user.id,
    };
  }
}
