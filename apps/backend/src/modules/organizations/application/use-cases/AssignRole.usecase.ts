import type { IMembershipRepository } from '../../domain/repositories/IMembershipRepository';
import type { IRoleRepository } from '../../../identity/domain/repositories/IRoleRepository';
import type { IAuditLogger } from '../../../identity/domain/services/IAuditLogger';
import type { RedisSessionCache } from '../../../identity/infrastructure/services/RedisSessionCache';
import {
  InsufficientPermissionsError,
  MembershipNotFoundError,
  RoleNotFoundError,
} from '../../domain/errors/OrganizationDomainError';

export interface AssignRoleDeps {
  membershipRepository: IMembershipRepository;
  roleRepository: IRoleRepository;
  auditLogger: IAuditLogger;
  sessionCache?: RedisSessionCache;
}

export interface AssignRoleContext {
  actorId: string;
  organizationId: string;
  correlationId?: string | null;
  ipAddress?: string | null;
}

export class AssignRoleUseCase {
  constructor(private readonly deps: AssignRoleDeps) {}

  async execute(membershipId: string, roleId: string, ctx: AssignRoleContext): Promise<void> {
    // 1. Validate membership exists, is active, and belongs strictly to the target organization
    const membership = await this.deps.membershipRepository.findById(membershipId);
    if (!membership || !membership.isActive || membership.organizationId !== ctx.organizationId) {
      throw new MembershipNotFoundError();
    }

    // 2. Validate the role exists and belongs to this organization (or is a system role)
    const role = await this.deps.roleRepository.findById(roleId);
    if (!role) throw new RoleNotFoundError();

    if (role.organizationId !== null && role.organizationId !== ctx.organizationId) {
      throw new InsufficientPermissionsError(
        'Cannot assign a role belonging to another organization.',
      );
    }

    // 3. Enforce privilege-escalation boundaries (DB-verified, never trusting JWT claims alone)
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
          ctx.organizationId,
        );
        const actorMaxPriority = actorRoles.reduce((max, r) => Math.max(max, r.priority), -1);
        if (actorMaxPriority < 0 || role.priority > actorMaxPriority) {
          throw new InsufficientPermissionsError(
            'You cannot assign a role with higher privilege than your own.',
          );
        }
      }
    }

    // 4. Assign the role
    await this.deps.membershipRepository.assignRole(membershipId, roleId);

    // 5. Invalidate cached org-scoped permissions for the target user
    if (this.deps.sessionCache) {
      await this.deps.sessionCache.invalidatePermissions(membership.userId, ctx.organizationId);
    }

    // 6. Emit audit record
    await this.deps.auditLogger.log({
      action: 'ROLE_ASSIGNED',
      actorId: ctx.actorId,
      targetId: membership.userId,
      organizationId: ctx.organizationId,
      source: 'WEB',
      severity: 'INFO',
      correlationId: ctx.correlationId,
      ipAddress: ctx.ipAddress,
      details: { roleId, roleName: role.name },
    });
  }
}
