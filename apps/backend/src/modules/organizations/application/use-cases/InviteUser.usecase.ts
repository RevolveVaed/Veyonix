import type { IOrganizationRepository } from '../../domain/repositories/IOrganizationRepository';
import type { IMembershipRepository } from '../../domain/repositories/IMembershipRepository';
import type { IRoleRepository } from '../../../identity/domain/repositories/IRoleRepository';
import type { IAuditLogger } from '../../../identity/domain/services/IAuditLogger';
import type { RedisSessionCache } from '../../../identity/infrastructure/services/RedisSessionCache';
import { OrganizationMembershipEntity } from '../../domain/entities/OrganizationMembership.entity';
import { UserJoinedOrganizationEvent } from '../../domain/events/UserJoinedOrganizationEvent';
import {
  InsufficientPermissionsError,
  OrganizationNotFoundError,
  OrganizationInactiveError,
  MembershipAlreadyExistsError,
  RoleNotFoundError,
} from '../../domain/errors/OrganizationDomainError';
import type { InviteUserDto, MembershipResultDto } from '../dtos/organization.dto';

export interface InviteUserDeps {
  organizationRepository: IOrganizationRepository;
  membershipRepository: IMembershipRepository;
  auditLogger: IAuditLogger;
  roleRepository?: IRoleRepository;
  sessionCache?: RedisSessionCache;
}

export interface InviteUserContext {
  actorId: string;
  correlationId?: string | null;
  ipAddress?: string | null;
}

export class InviteUserUseCase {
  constructor(private readonly deps: InviteUserDeps) {}

  async execute(
    dto: InviteUserDto,
    ctx: InviteUserContext,
  ): Promise<{ result: MembershipResultDto; event: UserJoinedOrganizationEvent }> {
    // 0. T0K-BE-001 (P0): Prevent cross-tenant unconsented membership injection by non-SUPER_ADMIN actors.
    //    Adding an existing userId directly without invitation acceptance is restricted to platform SUPER_ADMIN.
    if (this.deps.roleRepository?.isSuperAdmin) {
      const actorIsSuperAdmin = await this.deps.roleRepository.isSuperAdmin(ctx.actorId);
      if (!actorIsSuperAdmin) {
        throw new InsufficientPermissionsError(
          'Direct membership creation by userId is restricted to platform SUPER_ADMIN. Use organization invitations instead.',
        );
      }
    }

    // 1. Validate organization exists and is active
    const org = await this.deps.organizationRepository.findById(dto.organizationId);
    if (!org) throw new OrganizationNotFoundError(dto.organizationId);
    if (!org.isActive) throw new OrganizationInactiveError();

    // 2. Guard against duplicate active memberships
    const existing = await this.deps.membershipRepository.findByUserAndOrganization(
      dto.userId,
      dto.organizationId,
    );
    if (existing?.isActive) throw new MembershipAlreadyExistsError();

    // 3. Validate requested initial role (prevent cross-org role leak or privilege escalation)
    if (dto.roleId && this.deps.roleRepository) {
      const role = await this.deps.roleRepository.findById(dto.roleId);
      if (!role) throw new RoleNotFoundError();
      if (role.organizationId !== null && role.organizationId !== dto.organizationId) {
        throw new InsufficientPermissionsError(
          'Cannot assign a role belonging to another organization.',
        );
      }

      const isSuperAdmin = this.deps.roleRepository.isSuperAdmin
        ? await this.deps.roleRepository.isSuperAdmin(ctx.actorId)
        : false;

      if (!isSuperAdmin) {
        if (role.name === 'SUPER_ADMIN') {
          throw new InsufficientPermissionsError(
            'Only a system SUPER_ADMIN may assign the SUPER_ADMIN role.',
          );
        }
        if (this.deps.roleRepository.getRolesForUserInOrganization) {
          const actorRoles = await this.deps.roleRepository.getRolesForUserInOrganization(
            ctx.actorId,
            dto.organizationId,
          );
          const actorMaxPriority = actorRoles.reduce((max, r) => Math.max(max, r.priority), -1);
          if (actorMaxPriority < 0 || role.priority > actorMaxPriority) {
            throw new InsufficientPermissionsError(
              'You cannot assign a role with higher privilege than your own.',
            );
          }
        }
      }
    }

    // 4. Create or reactivate the membership (avoids P2002 collision on previously deactivated members)
    let saved: OrganizationMembershipEntity;
    if (existing && !existing.isActive) {
      existing.activate();
      saved = await this.deps.membershipRepository.update(existing);
    } else {
      const membership = OrganizationMembershipEntity.create({
        userId: dto.userId,
        organizationId: dto.organizationId,
      });
      saved = await this.deps.membershipRepository.create(membership);
    }

    // 5. Assign initial role if provided
    if (dto.roleId) {
      await this.deps.membershipRepository.assignRole(saved.id, dto.roleId);
      if (this.deps.sessionCache) {
        await this.deps.sessionCache.invalidatePermissions(dto.userId, dto.organizationId);
      }
    }

    // 6. Emit audit record
    await this.deps.auditLogger.log({
      action: 'ROLE_ASSIGNED',
      actorId: ctx.actorId,
      targetId: dto.userId,
      organizationId: dto.organizationId,
      source: 'WEB',
      severity: 'INFO',
      correlationId: ctx.correlationId,
      ipAddress: ctx.ipAddress,
    });

    const event = new UserJoinedOrganizationEvent(
      dto.userId,
      dto.organizationId,
      saved.id,
      ctx.correlationId,
    );

    const roles = dto.roleId ? await this.deps.membershipRepository.getRoles(saved.id) : [];

    return {
      result: {
        id: saved.id,
        userId: saved.userId,
        organizationId: saved.organizationId,
        isActive: saved.isActive,
        roles,
        createdAt: saved.createdAt.toISOString(),
      },
      event,
    };
  }
}
