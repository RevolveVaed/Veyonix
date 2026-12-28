import type { PrismaClient } from '@/generated/prisma/client';
import { uuidv7 } from 'uuidv7';
import { lookupInvitationByHash, runInOrgRlsOnTx } from '@/bootstrap/prisma';
import { dispatchEmailVerification } from '@/queues';
import {
  deriveVerificationToken,
  generateVerificationNonce,
  hashVerificationToken,
} from '../../infrastructure/services/VerificationTokenService';
import type { IUserRepository } from '../../domain/repositories/IUserRepository';
import type { IRoleRepository } from '../../domain/repositories/IRoleRepository';
import type { ISessionRepository } from '../../domain/repositories/ISessionRepository';
import type { IRefreshTokenRepository } from '../../domain/repositories/IRefreshTokenRepository';
import type { IPasswordHasher } from '../../domain/services/IPasswordHasher';
import type { ITokenService } from '../../domain/services/ITokenService';
import type { IAuditLogger } from '../../domain/services/IAuditLogger';
import { UserEntity } from '../../domain/entities/User.entity';
import { NormalizedEmail } from '../../domain/value-objects/NormalizedEmail';
import { SecurePassword } from '../../domain/value-objects/SecurePassword';
import {
  EmailAlreadyExistsError,
  InvalidInvitationError,
  InvitationRequiredError,
} from '../../domain/errors/IdentityDomainError';
import type { RegisterUserDto, RegisterResultDto } from '../dtos/auth.dto';
import { UserRegisteredEvent } from '../../domain/events/UserRegisteredEvent';

export interface RegisterUserContext {
  ipAddress?: string | null;
  userAgent?: string | null;
  correlationId?: string | null;
}

export interface RegisterUserDeps {
  userRepository: IUserRepository;
  roleRepository: IRoleRepository;
  sessionRepository?: ISessionRepository;
  refreshTokenRepository?: IRefreshTokenRepository;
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
    result: RegisterResultDto;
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
    let resolvedTenantId = '';
    let invitationId: string | null = null;
    let invitedRoleId: string | null = null;
    let primaryRoleName = 'MEMBER';

    if (dto.invitationToken) {
      if (!this.deps.prisma) {
        throw new InvalidInvitationError('Invitation verification is unavailable.');
      }

      const tokenHash = this.deps.tokenService.hashToken(dto.invitationToken);
      const invitation = await lookupInvitationByHash(this.deps.prisma, tokenHash);

      if (
        !invitation ||
        invitation.acceptedAt !== null ||
        invitation.expiresAt < new Date() ||
        invitation.normalizedEmail !== normalizedEmail.value
      ) {
        throw new InvalidInvitationError();
      }

      const invitedOrg = await this.deps.prisma.organization.findFirst({
        where: { id: invitation.organizationId, isActive: true, deletedAt: null },
        select: { id: true, tenantId: true },
      });
      if (!invitedOrg) {
        throw new InvalidInvitationError();
      }

      // If caller also sent organizationId, it must match the invitation's organization
      if (dto.organizationId && dto.organizationId !== invitation.organizationId) {
        throw new InvalidInvitationError(
          'Invitation does not belong to the specified organization.',
        );
      }

      resolvedOrganizationId = invitation.organizationId;
      resolvedTenantId = invitedOrg.tenantId;
      invitationId = invitation.id;

      const invitedRole = invitation.roleId
        ? await this.deps.prisma.role.findFirst({
            where: { id: invitation.roleId, deletedAt: null },
            select: { id: true, name: true },
          })
        : null;

      if (invitedRole && invitedRole.name !== 'SUPER_ADMIN') {
        invitedRoleId = invitedRole.id;
        primaryRoleName = invitedRole.name;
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

    // 7. Create unverified user + org/membership/invitation + email verification token atomically.
    //    IRA-009: NEVER issue an active Session, RefreshToken, or accessToken prior to email verification.
    const user = UserEntity.create({
      email: dto.email,
      normalizedEmail: normalizedEmail.value,
      passwordHash,
      firstName: dto.firstName,
      lastName: dto.lastName,
      isActive: true,
      isEmailVerified: false,
    });

    const verificationId = uuidv7();
    const verificationNonce = generateVerificationNonce();
    let verificationToken = '';
    let savedUser: UserEntity;

    if (this.deps.prisma) {
      const orgAdminRole =
        dto.organizationName && !dto.invitationToken
          ? await this.deps.roleRepository.findSystemRole('ORG_ADMIN')
          : null;

      const txResult = await this.deps.prisma.$transaction(async (tx) => {
        const userProps = user.toPlainObject();
        const createdUserRow = await tx.user.create({
          data: {
            id: userProps.id,
            email: userProps.email,
            normalizedEmail: userProps.normalizedEmail,
            passwordHash: userProps.passwordHash,
            firstName: userProps.firstName,
            lastName: userProps.lastName,
            isActive: userProps.isActive,
            isEmailVerified: userProps.isEmailVerified,
          },
        });
        const txUser = UserEntity.reconstitute({
          id: createdUserRow.id,
          email: createdUserRow.email,
          normalizedEmail: createdUserRow.normalizedEmail,
          passwordHash: createdUserRow.passwordHash,
          firstName: createdUserRow.firstName,
          lastName: createdUserRow.lastName,
          isActive: createdUserRow.isActive,
          isEmailVerified: createdUserRow.isEmailVerified,
          failedLoginAttempts: createdUserRow.failedLoginAttempts,
          lockedUntil: createdUserRow.lockedUntil,
          lastLoginAt: createdUserRow.lastLoginAt,
          version: createdUserRow.version,
          createdAt: createdUserRow.createdAt,
          updatedAt: createdUserRow.updatedAt,
          deletedAt: createdUserRow.deletedAt,
        });

        let txOrgId = resolvedOrganizationId;
        let txRoleName = primaryRoleName;

        if (dto.organizationName && !dto.invitationToken) {
          const baseSlug = dto.organizationName
            .toLowerCase()
            .replace(/[^a-z0-9]+/g, '-')
            .replace(/^-|-$/g, '')
            .slice(0, 48);
          const suffix = uuidv7().slice(-8);
          const slug = `${baseSlug || 'org'}-${suffix}`;

          const tenant = await tx.tenant.create({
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

          const org = await tx.organization.create({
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

          txOrgId = org.id;

          const membership = await tx.organizationMembership.create({
            data: {
              id: uuidv7(),
              userId: txUser.id,
              organizationId: org.id,
              isActive: true,
            },
          });

          if (orgAdminRole) {
            await tx.userRole.create({
              data: { membershipId: membership.id, roleId: orgAdminRole.id },
            });
            txRoleName = orgAdminRole.name;
          } else {
            txRoleName = 'ORG_ADMIN';
          }
        } else if (invitationId) {
          const membership = await tx.organizationMembership.create({
            data: {
              id: uuidv7(),
              userId: txUser.id,
              organizationId: txOrgId,
              isActive: true,
            },
          });

          if (invitedRoleId) {
            await tx.userRole.create({
              data: { membershipId: membership.id, roleId: invitedRoleId },
            });
          }

          await runInOrgRlsOnTx(
            tx,
            { tenantId: resolvedTenantId, organizationId: txOrgId },
            async (rlsTx) => {
              const accepted = await rlsTx.invitation.updateMany({
                where: { id: invitationId, acceptedAt: null },
                data: { acceptedAt: new Date() },
              });
              if (accepted.count !== 1) {
                throw new InvalidInvitationError();
              }
            },
          );
        }

        const verificationExpiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000);
        const derivedToken = deriveVerificationToken({
          verificationId,
          userId: txUser.id,
          organizationId: txOrgId || null,
          nonce: verificationNonce,
        });
        const verificationTokenHash = hashVerificationToken(derivedToken);

        await tx.emailVerification.create({
          data: {
            id: verificationId,
            userId: txUser.id,
            organizationId: txOrgId || null,
            tokenHash: verificationTokenHash,
            tokenNonce: verificationNonce,
            deliveryStatus: 'PENDING',
            expiresAt: verificationExpiresAt,
          },
        });

        return { txUser, txOrgId, txRoleName, derivedToken };
      });

      savedUser = txResult.txUser;
      resolvedOrganizationId = txResult.txOrgId;
      primaryRoleName = txResult.txRoleName;
      verificationToken = txResult.derivedToken;

      // DEF-018: Enqueue ONLY non-secret identifiers (ZERO plaintext verification token or email in Redis)
      await dispatchEmailVerification({
        emailVerificationId: verificationId,
        userId: savedUser.id,
        organizationId: resolvedOrganizationId || null,
        correlationId: ctx.correlationId,
      }).catch(() => undefined);
    } else {
      // Unit test mode without Prisma instance
      savedUser = await this.deps.userRepository.create(user);
      if (dto.organizationName && !dto.invitationToken) {
        resolvedOrganizationId = uuidv7();
        primaryRoleName = 'ORG_ADMIN';
      }
      verificationToken = deriveVerificationToken({
        verificationId,
        userId: savedUser.id,
        organizationId: resolvedOrganizationId || null,
        nonce: verificationNonce,
      });
    }

    // 8. Emit domain event
    const event = new UserRegisteredEvent(
      savedUser.id,
      savedUser.email,
      resolvedOrganizationId,
      ctx.correlationId,
    );

    // 9. Audit log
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
      details: {
        email: savedUser.email,
        onboardingMode: invitationId ? 'INVITATION' : 'NEW_ORG',
        requiresEmailVerification: true,
      },
    });

    return {
      result: {
        requiresEmailVerification: true,
        accessToken: null,
        session: null,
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
      },
      verificationToken,
      event,
    };
  }
}
