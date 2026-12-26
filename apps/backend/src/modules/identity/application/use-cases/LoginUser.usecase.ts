import type { PrismaClient } from '@/generated/prisma/client';
import type { IUserRepository } from '../../domain/repositories/IUserRepository';
import type { ISessionRepository } from '../../domain/repositories/ISessionRepository';
import type { IRefreshTokenRepository } from '../../domain/repositories/IRefreshTokenRepository';
import type { IRoleRepository } from '../../domain/repositories/IRoleRepository';
import type { IPasswordHasher } from '../../domain/services/IPasswordHasher';
import type { ITokenService } from '../../domain/services/ITokenService';
import type { IAuditLogger } from '../../domain/services/IAuditLogger';
import { SessionEntity } from '../../domain/entities/Session.entity';
import { RefreshTokenEntity } from '../../domain/entities/RefreshToken.entity';
import { NormalizedEmail } from '../../domain/value-objects/NormalizedEmail';
import {
  InvalidCredentialsError,
  AccountLockedError,
  AccountInactiveError,
  EmailNotVerifiedError,
} from '../../domain/errors/IdentityDomainError';
import type { LoginUserDto, AuthResultDto } from '../dtos/auth.dto';

export interface LoginUserContext {
  ipAddress?: string | null;
  userAgent?: string | null;
  correlationId?: string | null;
}

export interface LoginUserDeps {
  userRepository: IUserRepository;
  sessionRepository: ISessionRepository;
  refreshTokenRepository: IRefreshTokenRepository;
  roleRepository: IRoleRepository;
  passwordHasher: IPasswordHasher;
  tokenService: ITokenService;
  auditLogger: IAuditLogger;
  prisma?: Pick<PrismaClient, 'organizationMembership'>;
  config: {
    jwtRefreshTtlSeconds: number;
    rememberMeTtlSeconds: number;
    organizationId?: string;
  };
}

// Precomputed Argon2id dummy hash used to equalize login latency when email does not exist (T0K-BE-015)
const DUMMY_PASSWORD_HASH =
  '$argon2id$v=19$m=65536,t=3,p=4$c2FsdHNhbHRzYWx0c2FsdA$1n6pG1v4N7xL6a9c8b5e3f2d0a1c4b6e8f0a2c4d6e8';

export class LoginUserUseCase {
  constructor(private readonly deps: LoginUserDeps) {}

  async execute(
    dto: LoginUserDto,
    ctx: LoginUserContext = {},
  ): Promise<{ result: AuthResultDto; refreshToken: string }> {
    const normalizedEmail = NormalizedEmail.create(dto.email);

    // 1. Lookup user by normalized email
    const user = await this.deps.userRepository.findByNormalizedEmail(normalizedEmail.value);

    if (!user) {
      // Mitigate email-existence timing oracle by performing dummy password verification
      await this.deps.passwordHasher.verify(dto.password, DUMMY_PASSWORD_HASH).catch(() => false);
      await this.deps.auditLogger.log({
        action: 'LOGIN_FAILED',
        source: 'WEB',
        severity: 'WARNING',
        correlationId: ctx.correlationId,
        ipAddress: ctx.ipAddress,
        details: { reason: 'USER_NOT_FOUND' },
      });
      throw new InvalidCredentialsError();
    }

    // 2. Check account lockout
    if (user.isLocked()) {
      throw new AccountLockedError(user.lockedUntil!);
    }

    // 3. Check account active
    if (!user.isActive) {
      throw new AccountInactiveError();
    }

    // 4. Verify password
    const isValid = await this.deps.passwordHasher.verify(dto.password, user.passwordHash);
    if (!isValid) {
      const lockState = await this.deps.userRepository.incrementFailedLoginAttempts(user.id);
      await this.deps.auditLogger.log({
        action: 'LOGIN_FAILED',
        actorId: user.id,
        source: 'WEB',
        severity: lockState.lockedUntil ? 'CRITICAL' : 'WARNING',
        correlationId: ctx.correlationId,
        ipAddress: ctx.ipAddress,
        details: {
          reason: 'INVALID_PASSWORD',
          failedAttempts: lockState.failedAttempts,
          lockedUntil: lockState.lockedUntil?.toISOString() ?? null,
        },
      });
      if (lockState.lockedUntil) {
        throw new AccountLockedError(lockState.lockedUntil);
      }
      throw new InvalidCredentialsError();
    }

    // 5. Check email verified
    if (!user.isEmailVerified) {
      throw new EmailNotVerifiedError();
    }

    // 6. Reset failed attempts on successful login
    await this.deps.userRepository.resetFailedLoginAttempts(user.id);

    // 7. Resolve active organization membership & real primary role
    let orgId = dto.organizationId ?? this.deps.config.organizationId ?? '';
    if (this.deps.prisma) {
      const membership = await this.deps.prisma.organizationMembership.findFirst({
        where: {
          userId: user.id,
          isActive: true,
          organization: { isActive: true, deletedAt: null },
          ...(dto.organizationId ? { organizationId: dto.organizationId } : {}),
        },
        select: { organizationId: true },
        orderBy: { createdAt: 'asc' },
      });

      if (dto.organizationId && !membership) {
        throw new InvalidCredentialsError();
      }
      if (membership?.organizationId) {
        orgId = membership.organizationId;
      } else {
        // T0K-BE-007: Reject login for non-SUPER_ADMIN users with zero active organization memberships
        const isSuperAdmin = this.deps.roleRepository.isSuperAdmin
          ? await this.deps.roleRepository.isSuperAdmin(user.id)
          : false;
        if (!isSuperAdmin) {
          throw new AccountInactiveError();
        }
      }
    }

    let primaryRole = 'MEMBER';
    if (orgId && this.deps.roleRepository.getRolesForUserInOrganization) {
      const roles = await this.deps.roleRepository.getRolesForUserInOrganization(user.id, orgId);
      if (roles.length > 0 && roles[0]) {
        primaryRole = roles[0].name;
      }
    }

    // 8. Create Session
    const ttlSeconds = dto.rememberMe
      ? this.deps.config.rememberMeTtlSeconds
      : this.deps.config.jwtRefreshTtlSeconds;

    const sessionExpiresAt = new Date();
    sessionExpiresAt.setSeconds(sessionExpiresAt.getSeconds() + ttlSeconds);

    const session = SessionEntity.create({
      userId: user.id,
      organizationId: orgId || null,
      expiresAt: sessionExpiresAt,
      ipAddress: ctx.ipAddress,
      deviceName: dto.deviceName,
      deviceType: dto.deviceType,
      platform: dto.platform,
      browser: dto.browser,
    });
    const savedSession = await this.deps.sessionRepository.create(session);

    // 9. Generate Access Token with real orgId & primaryRole
    const accessToken = this.deps.tokenService.generateAccessToken({
      sub: user.id,
      sessionId: savedSession.id,
      email: user.email,
      role: primaryRole,
      orgId,
    });

    // 10. Generate and hash Refresh Token bound to this session
    const rawRefreshToken = this.deps.tokenService.generateRefreshToken();
    const tokenHash = this.deps.tokenService.hashToken(rawRefreshToken);

    const rtExpiresAt = new Date();
    rtExpiresAt.setSeconds(rtExpiresAt.getSeconds() + ttlSeconds);

    const refreshToken = RefreshTokenEntity.create({
      userId: user.id,
      sessionId: savedSession.id,
      tokenHash,
      expiresAt: rtExpiresAt,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
    });
    await this.deps.refreshTokenRepository.create(refreshToken);

    // 11. Audit log
    await this.deps.auditLogger.log({
      action: 'LOGIN_SUCCESS',
      actorId: user.id,
      targetId: user.id,
      organizationId: orgId || null,
      source: 'WEB',
      severity: 'INFO',
      correlationId: ctx.correlationId,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
    });

    return {
      result: {
        accessToken,
        user: {
          id: user.id,
          email: user.email,
          firstName: user.firstName,
          lastName: user.lastName,
          isEmailVerified: user.isEmailVerified,
          lastLoginAt: user.lastLoginAt?.toISOString() ?? null,
          organizationId: orgId,
          role: primaryRole,
        },
        session: {
          id: savedSession.id,
          createdAt: savedSession.createdAt.toISOString(),
          expiresAt: savedSession.expiresAt.toISOString(),
          deviceName: savedSession.deviceName,
          ipAddress: savedSession.ipAddress,
        },
      },
      refreshToken: rawRefreshToken,
    };
  }
}
