import type { PrismaClient } from '@/generated/prisma/client';
import { uuidv7 } from 'uuidv7';
import type { IUserRepository } from '../../domain/repositories/IUserRepository';
import type { IRoleRepository } from '../../domain/repositories/IRoleRepository';
import type { ISessionRepository } from '../../domain/repositories/ISessionRepository';
import type { IRefreshTokenRepository } from '../../domain/repositories/IRefreshTokenRepository';
import type { IPasswordHasher } from '../../domain/services/IPasswordHasher';
import type { ITokenService } from '../../domain/services/ITokenService';
import type { IAuditLogger } from '../../domain/services/IAuditLogger';
import { UserEntity } from '../../domain/entities/User.entity';
import { SessionEntity } from '../../domain/entities/Session.entity';
import { RefreshTokenEntity } from '../../domain/entities/RefreshToken.entity';
import { NormalizedEmail } from '../../domain/value-objects/NormalizedEmail';
import { SecurePassword } from '../../domain/value-objects/SecurePassword';
import {
  EmailAlreadyExistsError,
  InvalidInvitationError,
  InvitationRequiredError,
} from '../../domain/errors/IdentityDomainError';
import type { RegisterUserDto, AuthResultDto } from '../dtos/auth.dto';
import { UserRegisteredEvent } from '../../domain/events/UserRegisteredEvent';

export interface RegisterUserContext {
  ipAddress?: string | null;
  userAgent?: string | null;
  correlationId?: string | null;
}

export interface RegisterUserDeps {
  userRepository: IUserRepository;
  roleRepository: IRoleRepository;
  sessionRepository: ISessionRepository;
  refreshTokenRepository: IRefreshTokenRepository;
  passwordHasher: IPasswordHasher;
  tokenService: ITokenService;
  auditLogger: IAuditLogger;
  prisma?: PrismaClient;
  config: { jwtRefreshTtlSeconds: number; jwtAccessTtlSeconds: number };
}

export class RegisterUserUseCase {
  constructor(private readonly deps: RegisterUserDeps) {}

  async execute(
    dto: RegisterUserDto,
    ctx: RegisterUserContext = {},
  ): Promise<{
    result: AuthResultDto;
    refreshToken: string;
    verificationToken: string;
    event: UserRegisteredEvent;
  }> {
    // 1. Validate and normalize the email
    const normalizedEmail = NormalizedEmail.create(dto.email);

    // 2. Validate password strength
    SecurePassword.create(dto.password);

    // 3. Enforce secure organization onboarding — NEVER allow joining an arbitrary organizationId
    if (dto.organizationId && !dto.invitationToken) {
      throw new InvitationRequiredError(
        'Cannot register directly into an existing organization without a valid invitation token.',
      );
    }

    if (!dto.invitationToken && !dto.organizationName) {
      throw new InvitationRequiredError(
        'Registration requires either a valid invitationToken or an organizationName to create a new organization.',
      );
    }

    // 4. Check email uniqueness
    const existing = await this.deps.userRepository.findByNormalizedEmail(normalizedEmail.value);
    if (existing) {
      throw new EmailAlreadyExistsError(dto.email);
    }

    // 5. Validate invitation upfront (if registering via invitation)
    let resolvedOrganizationId = '';
    let invitationId: string | null = null;
    let invitedRoleId: string | null = null;
    let primaryRoleName = 'MEMBER';

    if (dto.invitationToken) {
      if (!this.deps.prisma) {
        throw new InvalidInvitationError('Invitation verification is unavailable.');
      }

      const tokenHash = this.deps.tokenService.hashToken(dto.invitationToken);
      const invitation = await this.deps.prisma.invitation.findUnique({
        where: { tokenHash },
        include: {
          organization: { select: { id: true, isActive: true, deletedAt: true } },
          role: { select: { id: true, name: true, deletedAt: true } },
        },
      });

      if (
        !invitation ||
        invitation.acceptedAt !== null ||
        invitation.expiresAt < new Date() ||
        invitation.normalizedEmail !== normalizedEmail.value ||
        !invitation.organization.isActive ||
        invitation.organization.deletedAt !== null
      ) {
        throw new InvalidInvitationError();
      }

      // If caller also sent organizationId, it must match the invitation's organization
      if (dto.organizationId && dto.organizationId !== invitation.organizationId) {
        throw new InvalidInvitationError(
          'Invitation does not belong to the specified organization.',
        );
      }

      resolvedOrganizationId = invitation.organizationId;
      invitationId = invitation.id;
      if (
        invitation.role &&
        invitation.role.deletedAt === null &&
        invitation.role.name !== 'SUPER_ADMIN'
      ) {
        invitedRoleId = invitation.role.id;
        primaryRoleName = invitation.role.name;
      } else {
        const defaultRole =
          (await this.deps.roleRepository.findDefaultForOrganization(resolvedOrganizationId)) ??
          (await this.deps.roleRepository.findSystemRole('MEMBER'));
        if (
          defaultRole &&
          defaultRole.name !== 'SUPER_ADMIN' &&
          defaultRole.name !== 'TENANT_ADMIN'
        ) {
          invitedRoleId = defaultRole.id;
          primaryRoleName = defaultRole.name;
        }
      }
    }

    // 6. Hash the password
    const passwordHash = await this.deps.passwordHasher.hash(dto.password);

    // 7. Create the User entity
    const user = UserEntity.create({
      email: dto.email,
      normalizedEmail: normalizedEmail.value,
      passwordHash,
      firstName: dto.firstName,
      lastName: dto.lastName,
      isActive: true,
      isEmailVerified: false,
    });

    const savedUser = await this.deps.userRepository.create(user);

    // 8. Create isolated Tenant + Organization for self-signup OR attach invited membership
    if (dto.organizationName && !dto.invitationToken) {
      if (this.deps.prisma) {
        const baseSlug = dto.organizationName
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, '-')
          .replace(/^-|-$/g, '')
          .slice(0, 48);
        const suffix = uuidv7().slice(-8);
        const slug = `${baseSlug || 'org'}-${suffix}`;

        const tenant = await this.deps.prisma.tenant.create({
          data: {
            id: uuidv7(),
            name: dto.organizationName,
            slug: `t-${slug}`,
            isActive: true,
          },
        });

        const resolvedEdition =
          dto.productEdition ??
          (dto.organizationType === 'SCHOOL' || dto.organizationType === 'SCHOOL_DISTRICT'
            ? 'EDUCATION'
            : 'ENTERPRISE');
        const resolvedOrgType =
          dto.organizationType ?? (resolvedEdition === 'EDUCATION' ? 'SCHOOL' : 'ENTERPRISE');

        const org = await this.deps.prisma.organization.create({
          data: {
            id: uuidv7(),
            tenantId: tenant.id,
            name: dto.organizationName,
            slug,
            type: resolvedOrgType,
            productEdition: resolvedEdition,
            isActive: true,
          },
        });

        resolvedOrganizationId = org.id;

        const membership = await this.deps.prisma.organizationMembership.create({
          data: {
            id: uuidv7(),
            userId: savedUser.id,
            organizationId: org.id,
            isActive: true,
          },
        });

        const orgAdminRole = await this.deps.roleRepository.findSystemRole('ORG_ADMIN');
        if (orgAdminRole) {
          await this.deps.prisma.userRole.create({
            data: { membershipId: membership.id, roleId: orgAdminRole.id },
          });
          primaryRoleName = orgAdminRole.name;
        } else {
          primaryRoleName = 'ORG_ADMIN';
        }
      } else {
        // Unit test mode without Prisma instance
        resolvedOrganizationId = uuidv7();
        primaryRoleName = 'ORG_ADMIN';
      }
    } else if (invitationId && this.deps.prisma) {
      const membership = await this.deps.prisma.organizationMembership.create({
        data: {
          id: uuidv7(),
          userId: savedUser.id,
          organizationId: resolvedOrganizationId,
          isActive: true,
        },
      });

      if (invitedRoleId) {
        await this.deps.prisma.userRole.create({
          data: { membershipId: membership.id, roleId: invitedRoleId },
        });
      }

      await this.deps.prisma.invitation.update({
        where: { id: invitationId },
        data: { acceptedAt: new Date() },
      });
    }

    // 9. Generate and persist Email Verification token (24h expiry)
    const verificationToken = this.deps.tokenService.generateRefreshToken();
    const verificationTokenHash = this.deps.tokenService.hashToken(verificationToken);
    if (this.deps.prisma) {
      const verificationExpiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);
      await this.deps.prisma.emailVerification.create({
        data: {
          userId: savedUser.id,
          tokenHash: verificationTokenHash,
          expiresAt: verificationExpiresAt,
        },
      });
    }

    // 10. Create an initial Session
    const sessionExpiresAt = new Date();
    sessionExpiresAt.setSeconds(
      sessionExpiresAt.getSeconds() + this.deps.config.jwtRefreshTtlSeconds,
    );

    const session = SessionEntity.create({
      userId: savedUser.id,
      expiresAt: sessionExpiresAt,
      ipAddress: ctx.ipAddress,
    });
    const savedSession = await this.deps.sessionRepository.create(session);

    // 11. Generate tokens bound to the new session
    const accessToken = this.deps.tokenService.generateAccessToken({
      sub: savedUser.id,
      sessionId: savedSession.id,
      email: savedUser.email,
      role: primaryRoleName,
      orgId: resolvedOrganizationId,
    });

    const rawRefreshToken = this.deps.tokenService.generateRefreshToken();
    const tokenHash = this.deps.tokenService.hashToken(rawRefreshToken);

    const refreshTokenExpiresAt = new Date();
    refreshTokenExpiresAt.setSeconds(
      refreshTokenExpiresAt.getSeconds() + this.deps.config.jwtRefreshTtlSeconds,
    );

    const refreshTokenEntity = RefreshTokenEntity.create({
      userId: savedUser.id,
      sessionId: savedSession.id,
      tokenHash,
      expiresAt: refreshTokenExpiresAt,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
    });
    await this.deps.refreshTokenRepository.create(refreshTokenEntity);

    // 12. Emit domain event
    const event = new UserRegisteredEvent(
      savedUser.id,
      savedUser.email,
      resolvedOrganizationId,
      ctx.correlationId,
    );

    // 13. Audit log
    await this.deps.auditLogger.log({
      action: 'USER_CREATED',
      actorId: savedUser.id,
      targetId: savedUser.id,
      organizationId: resolvedOrganizationId || null,
      source: 'WEB',
      severity: 'INFO',
      correlationId: ctx.correlationId,
      ipAddress: ctx.ipAddress,
      userAgent: ctx.userAgent,
      details: { email: savedUser.email, onboardingMode: invitationId ? 'INVITATION' : 'NEW_ORG' },
    });

    return {
      result: {
        accessToken,
        user: {
          id: savedUser.id,
          email: savedUser.email,
          firstName: savedUser.firstName,
          lastName: savedUser.lastName,
          isEmailVerified: savedUser.isEmailVerified,
          lastLoginAt: null,
          organizationId: resolvedOrganizationId,
          role: primaryRoleName,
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
      verificationToken,
      event,
    };
  }
}
