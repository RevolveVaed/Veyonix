import type { PrismaClient } from '@/generated/prisma/client';
import type { IUserRepository } from '../../domain/repositories/IUserRepository';
import type { IRefreshTokenRepository } from '../../domain/repositories/IRefreshTokenRepository';
import type { ISessionRepository } from '../../domain/repositories/ISessionRepository';
import type { IRoleRepository } from '../../domain/repositories/IRoleRepository';
import type { ITokenService } from '../../domain/services/ITokenService';
import type { IAuditLogger } from '../../domain/services/IAuditLogger';
import { RefreshTokenEntity } from '../../domain/entities/RefreshToken.entity';
import {
  EmailNotVerifiedError,
  InvalidRefreshTokenError,
  RefreshTokenFamilyCompromisedError,
} from '../../domain/errors/IdentityDomainError';
import type { RedisSessionCache } from '../../infrastructure/services/RedisSessionCache';
import type { RefreshResultDto } from '../dtos/auth.dto';

export interface RefreshTokensDeps {
  userRepository: IUserRepository;
  refreshTokenRepository: IRefreshTokenRepository;
  sessionRepository: ISessionRepository;
  roleRepository?: IRoleRepository;
  sessionCache?: RedisSessionCache;
  tokenService: ITokenService;
  auditLogger: IAuditLogger;
  prisma?: Pick<PrismaClient, 'organizationMembership'> &
    Partial<Pick<PrismaClient, '$transaction'>>;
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

    const triggerReuseCompromise = async (): Promise<never> => {
      await this.deps.refreshTokenRepository.revokeFamily(existingToken.familyId);
      await this.deps.sessionRepository.revokeAllForUser(
        existingToken.userId,
        'REFRESH_TOKEN_REUSE_DETECTED',
      );
      if (this.deps.sessionCache) {
        await this.deps.sessionCache.invalidateAllUserSessions(existingToken.userId);
      }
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
    };

    // 2. Detect reuse attack (token already used or revoked)
    if (existingToken.isUsed() || existingToken.isRevoked()) {
      await triggerReuseCompromise();
    }

    // 3. Check expiry
    if (existingToken.isExpired()) {
      throw new InvalidRefreshTokenError();
    }

    // 4. Lookup user
    const user = await this.deps.userRepository.findById(existingToken.userId);
    if (!user || !user.isActive) {
      await this.deps.refreshTokenRepository.revokeFamily(existingToken.familyId);
      if (existingToken.sessionId) {
        await this.deps.sessionRepository.revoke(existingToken.sessionId, 'ACCOUNT_INACTIVE');
        if (this.deps.sessionCache) {
          await this.deps.sessionCache.invalidateSession(
            existingToken.sessionId,
            existingToken.userId,
          );
        }
      }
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

    // IRA-009 defense-in-depth: NEVER rotate or issue access tokens for an unverified email
    if (!user.isEmailVerified) {
      await this.deps.refreshTokenRepository.revokeFamily(existingToken.familyId);
      if (session) {
        await this.deps.sessionRepository.revoke(session.id, 'EMAIL_NOT_VERIFIED');
        if (this.deps.sessionCache) {
          await this.deps.sessionCache.invalidateSession(session.id, user.id);
        }
      }
      await this.deps.auditLogger.log({
        action: 'SESSION_REVOKED',
        actorId: user.id,
        targetId: user.id,
        source: 'SYSTEM',
        severity: 'WARNING',
        correlationId: ctx.correlationId,
        ipAddress: ctx.ipAddress,
        details: {
          reason: 'EMAIL_NOT_VERIFIED_REFRESH_ATTEMPT',
          familyId: existingToken.familyId,
          sessionId: session?.id ?? null,
        },
      });
      throw new EmailNotVerifiedError();
    }

    if (!session || session.userId !== user.id || !session.isValid()) {
      await this.deps.refreshTokenRepository.revokeFamily(existingToken.familyId);
      if (session) {
        await this.deps.sessionRepository.revoke(session.id, 'INVALID_SESSION');
        if (this.deps.sessionCache) {
          await this.deps.sessionCache.invalidateSession(session.id, user.id);
        }
      }
      throw new InvalidRefreshTokenError();
    }

    // Prepare rotated refresh token material ahead of the atomic DB transaction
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

    // 6-8. Execute atomic consume + membership verification + session touch + new refresh token creation
    let orgId = session.organizationId ?? this.deps.config.organizationId ?? '';

    if (this.deps.prisma && typeof this.deps.prisma.$transaction === 'function') {
      const boundSession = session;
      const txOutcome = await this.deps.prisma.$transaction(async (tx) => {
        const now = new Date();

        // Atomically consume old refresh token (only 1 concurrent caller wins)
        const consumed = await tx.refreshToken.updateMany({
          where: {
            id: existingToken.id,
            usedAt: null,
            revokedAt: null,
          },
          data: { usedAt: now },
        });
        if (consumed.count !== 1) {
          return { status: 'REUSE_DETECTED' as const };
        }

        // Verify bound organization membership atomically before issuing rotated credentials
        let resolvedOrgId = boundSession.organizationId ?? this.deps.config.organizationId ?? '';
        if (boundSession.organizationId) {
          const boundMembership = await tx.organizationMembership.findFirst({
            where: {
              userId: user.id,
              organizationId: boundSession.organizationId,
              isActive: true,
              organization: { isActive: true, deletedAt: null },
            },
            select: { organizationId: true },
          });
          if (!boundMembership) {
            await tx.refreshToken.updateMany({
              where: { familyId: existingToken.familyId, revokedAt: null },
              data: { revokedAt: now },
            });
            await tx.session.update({
              where: { id: boundSession.id },
              data: { revokedAt: now, revokedReason: 'MEMBERSHIP_REVOKED' },
            });
            return { status: 'MEMBERSHIP_REVOKED' as const };
          }
          resolvedOrgId = boundMembership.organizationId;
        } else {
          const membership = await tx.organizationMembership.findFirst({
            where: {
              userId: user.id,
              isActive: true,
              organization: { isActive: true, deletedAt: null },
            },
            select: { organizationId: true },
            orderBy: { createdAt: 'asc' },
          });
          if (membership?.organizationId) {
            resolvedOrgId = membership.organizationId;
          }
        }

        // Touch session lastActiveAt and persist rotated refresh token in the SAME transaction
        await tx.session.update({
          where: { id: boundSession.id },
          data: { lastActiveAt: now },
        });

        const rtProps = newRefreshTokenEntity.toPlainObject();
        await tx.refreshToken.create({
          data: {
            id: rtProps.id,
            userId: rtProps.userId,
            sessionId: rtProps.sessionId,
            tokenHash: rtProps.tokenHash,
            familyId: rtProps.familyId,
            rotatedFromTokenId: rtProps.rotatedFromTokenId,
            rotationCounter: rtProps.rotationCounter,
            expiresAt: rtProps.expiresAt,
            userAgent: rtProps.userAgent,
            ipAddress: rtProps.ipAddress,
          },
        });

        return { status: 'ROTATED' as const, orgId: resolvedOrgId };
      });

      if (txOutcome.status === 'REUSE_DETECTED') {
        return await triggerReuseCompromise();
      }
      if (txOutcome.status === 'MEMBERSHIP_REVOKED') {
        if (this.deps.sessionCache) {
          await this.deps.sessionCache.invalidateSession(session.id, user.id);
        }
        throw new InvalidRefreshTokenError();
      }
      orgId = txOutcome.orgId;
    } else {
      // Pure unit-test repository fallback (no Prisma client)
      if (this.deps.refreshTokenRepository.consumeIfUnused) {
        const consumed = await this.deps.refreshTokenRepository.consumeIfUnused(existingToken.id);
        if (!consumed) {
          await triggerReuseCompromise();
        }
      } else {
        await this.deps.refreshTokenRepository.markUsed(existingToken.id);
      }

      if (this.deps.prisma && session.organizationId) {
        const boundMembership = await this.deps.prisma.organizationMembership.findFirst({
          where: {
            userId: user.id,
            organizationId: session.organizationId,
            isActive: true,
            organization: { isActive: true, deletedAt: null },
          },
          select: { organizationId: true },
        });
        if (!boundMembership) {
          await this.deps.refreshTokenRepository.revokeFamily(existingToken.familyId);
          await this.deps.sessionRepository.revoke(session.id, 'MEMBERSHIP_REVOKED');
          if (this.deps.sessionCache) {
            await this.deps.sessionCache.invalidateSession(session.id, user.id);
          }
          throw new InvalidRefreshTokenError();
        }
        orgId = boundMembership.organizationId;
      }

      await this.deps.sessionRepository.updateLastActive(session.id);
      await this.deps.refreshTokenRepository.create(newRefreshTokenEntity);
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
