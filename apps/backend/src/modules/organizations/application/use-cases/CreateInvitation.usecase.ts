import type { PrismaClient } from '@/generated/prisma/client';
import { uuidv7 } from 'uuidv7';
import type { IOrganizationRepository } from '../../domain/repositories/IOrganizationRepository';
import type { IRoleRepository } from '../../../identity/domain/repositories/IRoleRepository';
import type { ITokenService } from '../../../identity/domain/services/ITokenService';
import type { IAuditLogger } from '../../../identity/domain/services/IAuditLogger';
import { NormalizedEmail } from '../../../identity/domain/value-objects/NormalizedEmail';
import {
  InsufficientPermissionsError,
  OrganizationInactiveError,
  OrganizationNotFoundError,
  RoleNotFoundError,
} from '../../domain/errors/OrganizationDomainError';
import type { CreateInvitationDto, InvitationResultDto } from '../dtos/organization.dto';

export interface CreateInvitationDeps {
  prisma: PrismaClient;
  organizationRepository: IOrganizationRepository;
  roleRepository: IRoleRepository;
  tokenService: ITokenService;
  auditLogger: IAuditLogger;
}

export interface CreateInvitationContext {
  actorId: string;
  organizationId: string;
  correlationId?: string | null;
  ipAddress?: string | null;
}

export class CreateInvitationUseCase {
  constructor(private readonly deps: CreateInvitationDeps) {}

  async execute(
    dto: CreateInvitationDto,
    ctx: CreateInvitationContext,
  ): Promise<InvitationResultDto> {
    const org = await this.deps.organizationRepository.findById(ctx.organizationId);
    if (!org) throw new OrganizationNotFoundError(ctx.organizationId);
    if (!org.isActive) throw new OrganizationInactiveError();

    const normalizedEmail = NormalizedEmail.create(dto.email);

    let resolvedRoleId: string | null = dto.roleId ?? null;
    if (resolvedRoleId) {
      const role = await this.deps.roleRepository.findById(resolvedRoleId);
      if (!role) throw new RoleNotFoundError();
      if (role.organizationId !== null && role.organizationId !== ctx.organizationId) {
        throw new InsufficientPermissionsError(
          'Cannot invite with a role belonging to another organization.',
        );
      }

      const isSuperAdmin = this.deps.roleRepository.isSuperAdmin
        ? await this.deps.roleRepository.isSuperAdmin(ctx.actorId)
        : false;

      if (!isSuperAdmin) {
        if (role.name === 'SUPER_ADMIN') {
          throw new InsufficientPermissionsError(
            'Only a system SUPER_ADMIN may issue a SUPER_ADMIN invitation.',
          );
        }
        if (this.deps.roleRepository.getRolesForUserInOrganization) {
          const actorRoles = await this.deps.roleRepository.getRolesForUserInOrganization(
            ctx.actorId,
            ctx.organizationId,
          );
          const actorMaxPriority = actorRoles.reduce((max, r) => Math.max(max, r.priority), -1);
          if (actorMaxPriority < 0 || role.priority > actorMaxPriority) {
            throw new InsufficientPermissionsError(
              'You cannot invite a user with a role of higher privilege than your own.',
            );
          }
        }
      }
    } else {
      const defaultRole =
        (await this.deps.roleRepository.findDefaultForOrganization(ctx.organizationId)) ??
        (await this.deps.roleRepository.findSystemRole('MEMBER'));
      resolvedRoleId = defaultRole?.id ?? null;
    }

    const rawToken = this.deps.tokenService.generateRefreshToken();
    const tokenHash = this.deps.tokenService.hashToken(rawToken);
    const expiresAt = new Date(Date.now() + dto.expiresInHours * 60 * 60 * 1000);

    const record = await this.deps.prisma.invitation.create({
      data: {
        id: uuidv7(),
        organizationId: ctx.organizationId,
        email: dto.email,
        normalizedEmail: normalizedEmail.value,
        roleId: resolvedRoleId,
        tokenHash,
        invitedBy: ctx.actorId,
        expiresAt,
      },
    });

    await this.deps.auditLogger.log({
      action: 'INVITATION_CREATED',
      actorId: ctx.actorId,
      targetId: record.id,
      organizationId: ctx.organizationId,
      source: 'WEB',
      severity: 'INFO',
      correlationId: ctx.correlationId,
      ipAddress: ctx.ipAddress,
      details: { email: dto.email, roleId: resolvedRoleId },
    });

    return {
      id: record.id,
      organizationId: record.organizationId,
      email: record.email,
      roleId: record.roleId,
      invitationToken: rawToken,
      expiresAt: record.expiresAt.toISOString(),
      createdAt: record.createdAt.toISOString(),
    };
  }
}
