import type {
  Prisma,
  PrismaClient,
  RbacAssignmentEffect,
  RbacScopeType,
} from '@/generated/prisma/client';
import { ForbiddenError, NotFoundError } from '@shared/errors/DomainError';
import type { IRoleRepository } from '../../domain/repositories/IRoleRepository';
import type { RedisSessionCache } from '../../infrastructure/services/RedisSessionCache';
import type { IAuditLogger } from '../../domain/services/IAuditLogger';

export type ScopeTarget =
  | { type: 'ORGANIZATION'; organizationId: string }
  | { type: 'SITE'; organizationId: string; siteId: string }
  | { type: 'GROUP'; organizationId: string; groupId: string; siteId?: string | null }
  | {
      type: 'DEVICE';
      organizationId: string;
      deviceId: string;
      siteId?: string | null;
      groupIds?: string[];
    };

export interface ScopedGrantRecord {
  id: string;
  roleId: string;
  roleName: string;
  scopeType: RbacScopeType;
  scopeId: string;
  effect: RbacAssignmentEffect;
  permissions: string[];
  revokedAt: string | null;
}

export interface UserScopeSummary {
  isSuperAdmin: boolean;
  organizationId: string;
  membershipActive: boolean;
  orgPermissions: string[];
  deniedOrgPermissions: string[];
  scopedGrants: ScopedGrantRecord[];
  effectiveScopeLevel: 'PLATFORM' | 'ORGANIZATION' | 'SITE' | 'GROUP' | 'DEVICE' | 'NONE';
}

function permissionMatches(grantedKey: string, requiredKey: string): boolean {
  if (grantedKey === requiredKey) return true;
  if (grantedKey.endsWith('.*')) {
    const prefix = grantedKey.slice(0, -2);
    return requiredKey.startsWith(`${prefix}.`);
  }
  return false;
}

/**
 * Centralized Hierarchical Authorization Service (`Organization -> Site -> Group -> Device`).
 *
 * Security invariants:
 * - Never trusts browser-supplied organization/site/group IDs without DB verification.
 * - Explicit `DENY` assignments always take precedence over `ALLOW` at any matching scope
 *   (except platform-level `SUPER_ADMIN`).
 * - Lower-level grants (`SITE`, `GROUP`, `DEVICE`) NEVER inherit upward or sideways across
 *   sibling sites/groups or unassigned devices.
 * - Revoked assignments (`revokedAt IS NOT NULL`) and inactive memberships are excluded
 *   immediately on every evaluation.
 */
export class HierarchicalAuthorizationService {
  constructor(
    private readonly deps: {
      prisma: PrismaClient;
      roleRepository: IRoleRepository;
      sessionCache: RedisSessionCache;
      auditLogger: IAuditLogger;
    },
  ) {}

  async getUserScopeSummary(userId: string, organizationId: string): Promise<UserScopeSummary> {
    const isSuperAdmin = this.deps.roleRepository.isSuperAdmin
      ? await this.deps.roleRepository.isSuperAdmin(userId)
      : false;

    const membership = await this.deps.prisma.organizationMembership.findUnique({
      where: { userId_organizationId: { userId, organizationId } },
      include: {
        user: { select: { isActive: true, deletedAt: true } },
        organization: { select: { isActive: true, deletedAt: true } },
        roles: {
          include: {
            role: {
              include: { permissions: { include: { permission: true } } },
            },
          },
        },
      },
    });

    const membershipActive = Boolean(
      membership?.isActive &&
      membership.user?.isActive &&
      !membership.user?.deletedAt &&
      membership.organization?.isActive &&
      !membership.organization?.deletedAt,
    );

    if (isSuperAdmin) {
      return {
        isSuperAdmin: true,
        organizationId,
        membershipActive: true,
        orgPermissions: ['*.*'],
        deniedOrgPermissions: [],
        scopedGrants: [],
        effectiveScopeLevel: 'PLATFORM',
      };
    }

    if (!membershipActive) {
      return {
        isSuperAdmin: false,
        organizationId,
        membershipActive: false,
        orgPermissions: [],
        deniedOrgPermissions: [],
        scopedGrants: [],
        effectiveScopeLevel: 'NONE',
      };
    }

    const legacyOrgPerms = new Set<string>();
    for (const ur of membership?.roles ?? []) {
      if (ur.role.deletedAt) continue;
      // Scoped role templates (SITE_ADMIN, GROUP_ADMIN, DEVICE_OPERATOR) must only grant
      // via explicit ScopedRoleAssignment unless bound to ORGANIZATION scope explicitly.
      if (
        ur.role.name === 'SITE_ADMIN' ||
        ur.role.name === 'GROUP_ADMIN' ||
        ur.role.name === 'DEVICE_OPERATOR'
      ) {
        continue;
      }
      for (const rp of ur.role.permissions) {
        legacyOrgPerms.add(rp.permission.key);
      }
    }

    const activeAssignments = await this.deps.prisma.scopedRoleAssignment.findMany({
      where: {
        organizationId,
        userId,
        revokedAt: null,
      },
      include: {
        role: {
          include: { permissions: { include: { permission: true } } },
        },
      },
      orderBy: { createdAt: 'asc' },
    });

    const deniedOrgPerms = new Set<string>();
    const scopedGrants: ScopedGrantRecord[] = [];

    for (const assignment of activeAssignments) {
      if (assignment.role.deletedAt) continue;
      const keys = assignment.role.permissions.map((rp) => rp.permission.key);
      scopedGrants.push({
        id: assignment.id,
        roleId: assignment.roleId,
        roleName: assignment.role.name,
        scopeType: assignment.scopeType,
        scopeId: assignment.scopeId,
        effect: assignment.effect,
        permissions: keys,
        revokedAt: assignment.revokedAt ? assignment.revokedAt.toISOString() : null,
      });

      if (assignment.scopeType === 'ORGANIZATION' && assignment.scopeId === organizationId) {
        if (assignment.effect === 'DENY') {
          for (const k of keys) deniedOrgPerms.add(k);
        } else {
          for (const k of keys) legacyOrgPerms.add(k);
        }
      }
    }

    // Remove explicitly denied org-level permissions
    const orgPermissions = Array.from(legacyOrgPerms).filter(
      (k) => !Array.from(deniedOrgPerms).some((d) => permissionMatches(d, k)),
    );

    let effectiveScopeLevel: UserScopeSummary['effectiveScopeLevel'] = 'NONE';
    if (orgPermissions.length > 0) {
      effectiveScopeLevel = 'ORGANIZATION';
    } else if (scopedGrants.some((g) => g.effect === 'ALLOW' && g.scopeType === 'SITE')) {
      effectiveScopeLevel = 'SITE';
    } else if (scopedGrants.some((g) => g.effect === 'ALLOW' && g.scopeType === 'GROUP')) {
      effectiveScopeLevel = 'GROUP';
    } else if (scopedGrants.some((g) => g.effect === 'ALLOW' && g.scopeType === 'DEVICE')) {
      effectiveScopeLevel = 'DEVICE';
    }

    return {
      isSuperAdmin: false,
      organizationId,
      membershipActive: true,
      orgPermissions,
      deniedOrgPermissions: Array.from(deniedOrgPerms),
      scopedGrants,
      effectiveScopeLevel,
    };
  }

  /**
   * Resolves a device's authoritative hierarchy (siteId + groupIds + groupSiteIds) from PostgreSQL
   * inside the active RLS transaction, never trusting client-supplied IDs.
   */
  async resolveDeviceHierarchy(
    organizationId: string,
    deviceId: string,
  ): Promise<{
    id: string;
    siteId: string | null;
    groupIds: string[];
    groupSiteIds: string[];
  } | null> {
    const device = await this.deps.prisma.device.findFirst({
      where: { id: deviceId, organizationId, deletedAt: null },
      select: {
        id: true,
        siteId: true,
        groupMemberships: {
          where: { group: { deletedAt: null } },
          select: { groupId: true, group: { select: { siteId: true } } },
        },
      },
    });
    if (!device) return null;
    const groupSiteIds = Array.from(
      new Set(
        device.groupMemberships
          .map((m) => m.group?.siteId ?? null)
          .filter((s): s is string => Boolean(s)),
      ),
    );
    return {
      id: device.id,
      siteId: device.siteId,
      groupIds: device.groupMemberships.map((m) => m.groupId),
      groupSiteIds,
    };
  }

  /**
   * Pure synchronous evaluation of a pre-loaded `UserScopeSummary` against a resolved target.
   * Eliminates N+1 DB queries in list endpoints while guaranteeing explicit DENY precedence
   * at every matching scope (including SITE/GROUP/DEVICE denies over ORGANIZATION allows).
   */
  evaluateSummaryForTarget(
    summary: UserScopeSummary,
    permissionKey: string,
    target: {
      type: 'ORGANIZATION' | 'SITE' | 'GROUP' | 'DEVICE';
      organizationId: string;
      siteId?: string | null;
      siteIds?: string[];
      groupSiteIds?: string[];
      groupIds?: string[];
      deviceId?: string | null;
    },
  ): { allowed: boolean; reason: string } {
    if (summary.isSuperAdmin) {
      return { allowed: true, reason: 'PLATFORM_SUPER_ADMIN' };
    }
    if (!summary.membershipActive) {
      return { allowed: false, reason: 'INACTIVE_OR_MISSING_MEMBERSHIP' };
    }

    if (summary.deniedOrgPermissions.some((k) => permissionMatches(k, permissionKey))) {
      return { allowed: false, reason: 'EXPLICIT_ORG_DENY' };
    }

    const effectiveSiteIds = new Set<string>();
    if (target.siteId) effectiveSiteIds.add(target.siteId);
    for (const sid of target.siteIds ?? []) {
      if (sid) effectiveSiteIds.add(sid);
    }
    for (const sid of target.groupSiteIds ?? []) {
      if (sid) effectiveSiteIds.add(sid);
    }
    const targetGroupIds = target.groupIds ?? [];
    const targetDeviceId = target.deviceId ?? null;

    const grantAppliesToTarget = (grant: ScopedGrantRecord): boolean => {
      if (!grant.permissions.some((k) => permissionMatches(k, permissionKey))) {
        return false;
      }
      switch (grant.scopeType) {
        case 'ORGANIZATION':
          return grant.scopeId === target.organizationId;
        case 'SITE':
          return effectiveSiteIds.has(grant.scopeId);
        case 'GROUP':
          return targetGroupIds.includes(grant.scopeId);
        case 'DEVICE':
          return targetDeviceId !== null && grant.scopeId === targetDeviceId;
      }
    };

    // 1. Explicit DENY at any applicable scope wins unconditionally
    for (const grant of summary.scopedGrants) {
      if (grant.effect === 'DENY' && grantAppliesToTarget(grant)) {
        return { allowed: false, reason: `EXPLICIT_${grant.scopeType}_DENY` };
      }
    }

    // 2. Organization-level ALLOW inherits downward to Site / Group / Device
    if (summary.orgPermissions.some((k) => permissionMatches(k, permissionKey))) {
      return { allowed: true, reason: 'ORGANIZATION_ALLOW' };
    }

    // 3. Matching scoped ALLOW (SITE -> GROUP -> DEVICE downward only)
    for (const grant of summary.scopedGrants) {
      if (grant.effect === 'ALLOW' && grantAppliesToTarget(grant)) {
        return { allowed: true, reason: `${grant.scopeType}_ALLOW` };
      }
    }

    return { allowed: false, reason: 'NO_MATCHING_SCOPE_GRANT' };
  }

  /**
   * Evaluates whether `userId` holds `permissionKey` for `target` under strict
   * `Organization -> Site -> Group -> Device` hierarchy with explicit DENY precedence.
   */
  async canAccess(
    userId: string,
    permissionKey: string,
    target: ScopeTarget,
  ): Promise<{ allowed: boolean; reason: string }> {
    const summary = await this.getUserScopeSummary(userId, target.organizationId);
    if (summary.isSuperAdmin) {
      return { allowed: true, reason: 'PLATFORM_SUPER_ADMIN' };
    }
    if (!summary.membershipActive) {
      return { allowed: false, reason: 'INACTIVE_OR_MISSING_MEMBERSHIP' };
    }

    // Check explicit org-wide DENY first
    if (summary.deniedOrgPermissions.some((k) => permissionMatches(k, permissionKey))) {
      return { allowed: false, reason: 'EXPLICIT_ORG_DENY' };
    }

    // Resolve concrete hierarchy scope IDs for the target
    let targetSiteId: string | null = null;
    let targetSiteIds: string[] = [];
    let targetGroupIds: string[] = [];
    let targetDeviceId: string | null = null;

    if (target.type === 'SITE') {
      targetSiteId = target.siteId;
    } else if (target.type === 'GROUP') {
      targetGroupIds = [target.groupId];
      if (target.siteId !== undefined) {
        targetSiteId = target.siteId;
      } else {
        const grp = await this.deps.prisma.deviceGroup.findFirst({
          where: { id: target.groupId, organizationId: target.organizationId, deletedAt: null },
          select: { siteId: true },
        });
        if (!grp) {
          return { allowed: false, reason: 'GROUP_NOT_IN_ORGANIZATION' };
        }
        targetSiteId = grp.siteId;
      }
    } else if (target.type === 'DEVICE') {
      targetDeviceId = target.deviceId;
      if (target.siteId !== undefined && target.groupIds !== undefined) {
        targetSiteId = target.siteId;
        targetGroupIds = target.groupIds;
        if (!targetSiteId && targetGroupIds.length > 0) {
          const grps = await this.deps.prisma.deviceGroup.findMany({
            where: {
              id: { in: targetGroupIds },
              organizationId: target.organizationId,
              deletedAt: null,
            },
            select: { siteId: true },
          });
          targetSiteIds = grps.map((g) => g.siteId).filter((s): s is string => Boolean(s));
        }
      } else {
        const hierarchy = await this.resolveDeviceHierarchy(target.organizationId, target.deviceId);
        if (!hierarchy) {
          return { allowed: false, reason: 'DEVICE_NOT_IN_ORGANIZATION' };
        }
        targetSiteId = hierarchy.siteId;
        targetGroupIds = hierarchy.groupIds;
        targetSiteIds = hierarchy.groupSiteIds;
      }
    }

    return this.evaluateSummaryForTarget(summary, permissionKey, {
      type: target.type,
      organizationId: target.organizationId,
      siteId: targetSiteId,
      siteIds: targetSiteIds,
      groupIds: targetGroupIds,
      deviceId: targetDeviceId,
    });
  }

  async assertAccess(userId: string, permissionKey: string, target: ScopeTarget): Promise<void> {
    const decision = await this.canAccess(userId, permissionKey, target);
    if (!decision.allowed) {
      throw new ForbiddenError(
        `Access denied for '${permissionKey}' on ${target.type} scope (${decision.reason}).`,
      );
    }
  }

  /**
   * Builds a Prisma `DeviceWhereInput` filter restricting list/analytics queries
   * strictly to devices within the user's authorized hierarchical scope while
   * excluding any explicitly denied site/group/device scopes.
   */
  async buildDeviceScopeFilter(
    userId: string,
    organizationId: string,
    permissionKey: string,
  ): Promise<{ unrestricted: boolean; impossible: boolean; where: Prisma.DeviceWhereInput }> {
    const summary = await this.getUserScopeSummary(userId, organizationId);
    if (summary.isSuperAdmin) {
      return { unrestricted: true, impossible: false, where: { organizationId, deletedAt: null } };
    }
    if (!summary.membershipActive) {
      return { unrestricted: false, impossible: true, where: { id: { in: [] } } };
    }
    if (summary.deniedOrgPermissions.some((k) => permissionMatches(k, permissionKey))) {
      return { unrestricted: false, impossible: true, where: { id: { in: [] } } };
    }

    const deniedSiteIds: string[] = [];
    const deniedGroupIds: string[] = [];
    const deniedDeviceIds: string[] = [];
    const allowedSiteIds: string[] = [];
    const allowedGroupIds: string[] = [];
    const allowedDeviceIds: string[] = [];

    for (const grant of summary.scopedGrants) {
      if (!grant.permissions.some((k) => permissionMatches(k, permissionKey))) continue;
      if (grant.effect === 'DENY') {
        if (grant.scopeType === 'SITE') deniedSiteIds.push(grant.scopeId);
        if (grant.scopeType === 'GROUP') deniedGroupIds.push(grant.scopeId);
        if (grant.scopeType === 'DEVICE') deniedDeviceIds.push(grant.scopeId);
      } else {
        if (grant.scopeType === 'SITE') allowedSiteIds.push(grant.scopeId);
        if (grant.scopeType === 'GROUP') allowedGroupIds.push(grant.scopeId);
        if (grant.scopeType === 'DEVICE') allowedDeviceIds.push(grant.scopeId);
      }
    }

    const notFilters: Prisma.DeviceWhereInput[] = [];
    if (deniedDeviceIds.length > 0) notFilters.push({ id: { in: deniedDeviceIds } });
    if (deniedSiteIds.length > 0) {
      notFilters.push({ siteId: { in: deniedSiteIds } });
      notFilters.push({
        groupMemberships: {
          some: { group: { siteId: { in: deniedSiteIds }, deletedAt: null } },
        },
      });
    }
    if (deniedGroupIds.length > 0) {
      notFilters.push({ groupMemberships: { some: { groupId: { in: deniedGroupIds } } } });
    }

    const hasOrgAllow = summary.orgPermissions.some((k) => permissionMatches(k, permissionKey));
    if (hasOrgAllow) {
      return {
        unrestricted: notFilters.length === 0,
        impossible: false,
        where: {
          organizationId,
          deletedAt: null,
          ...(notFilters.length > 0 ? { NOT: notFilters } : {}),
        },
      };
    }

    const orFilters: Prisma.DeviceWhereInput[] = [];
    if (allowedSiteIds.length > 0) orFilters.push({ siteId: { in: allowedSiteIds } });
    if (allowedGroupIds.length > 0) {
      orFilters.push({ groupMemberships: { some: { groupId: { in: allowedGroupIds } } } });
    }
    if (allowedDeviceIds.length > 0) orFilters.push({ id: { in: allowedDeviceIds } });

    if (orFilters.length === 0) {
      return { unrestricted: false, impossible: true, where: { id: { in: [] } } };
    }

    return {
      unrestricted: false,
      impossible: false,
      where: {
        organizationId,
        deletedAt: null,
        OR: orFilters,
        ...(notFilters.length > 0 ? { NOT: notFilters } : {}),
      },
    };
  }

  /**
   * Assigns a hierarchical scoped role to an active organization member.
   * Caller must hold `roles.manage` at the target scope (or org-wide).
   */
  async assignScopedRole(input: {
    actorId: string;
    organizationId: string;
    userId: string;
    roleId: string;
    scopeType: RbacScopeType;
    scopeId: string;
    effect?: RbacAssignmentEffect;
    correlationId?: string | null;
    ipAddress?: string | null;
  }) {
    const role = await this.deps.prisma.role.findFirst({
      where: {
        id: input.roleId,
        deletedAt: null,
        OR: [{ organizationId: null }, { organizationId: input.organizationId }],
      },
      select: { id: true, name: true, priority: true },
    });
    if (!role) {
      throw new NotFoundError(`Role '${input.roleId}' not found.`);
    }

    const actorSuper = this.deps.roleRepository.isSuperAdmin
      ? await this.deps.roleRepository.isSuperAdmin(input.actorId)
      : false;

    if (!actorSuper) {
      if (role.name === 'SUPER_ADMIN' || role.name === 'TENANT_ADMIN') {
        throw new ForbiddenError(`Only a platform SUPER_ADMIN may assign the ${role.name} role.`);
      }

      // Enforce role priority ceiling across both legacy org roles and active ORG-scoped ALLOW grants (T0K-BE-005)
      let actorMaxPriority = -1;
      if (this.deps.roleRepository.getRolesForUserInOrganization) {
        const legacyRoles = await this.deps.roleRepository.getRolesForUserInOrganization(
          input.actorId,
          input.organizationId,
        );
        for (const r of legacyRoles) {
          if (r.name === 'SITE_ADMIN' || r.name === 'GROUP_ADMIN' || r.name === 'DEVICE_OPERATOR') {
            continue;
          }
          actorMaxPriority = Math.max(actorMaxPriority, r.priority);
        }
      }
      const actorOrgScoped = await this.deps.prisma.scopedRoleAssignment.findMany({
        where: {
          organizationId: input.organizationId,
          userId: input.actorId,
          scopeType: 'ORGANIZATION',
          scopeId: input.organizationId,
          effect: 'ALLOW',
          revokedAt: null,
        },
        include: { role: { select: { priority: true, deletedAt: true } } },
      });
      for (const a of actorOrgScoped) {
        if (!a.role.deletedAt) {
          actorMaxPriority = Math.max(actorMaxPriority, a.role.priority);
        }
      }

      if (actorMaxPriority < 0 || role.priority > actorMaxPriority) {
        throw new ForbiddenError('You cannot assign a role with higher privilege than your own.');
      }
    }

    const membership = await this.deps.prisma.organizationMembership.findUnique({
      where: {
        userId_organizationId: { userId: input.userId, organizationId: input.organizationId },
      },
      select: { isActive: true },
    });
    if (!membership || !membership.isActive) {
      throw new ForbiddenError(
        'Target user must hold an active membership in this organization before receiving scoped roles.',
      );
    }

    // Verify scope target exists strictly inside organizationId
    if (input.scopeType === 'ORGANIZATION' && input.scopeId !== input.organizationId) {
      throw new ForbiddenError('ORGANIZATION scopeId must match the target organizationId.');
    }
    if (input.scopeType === 'SITE') {
      const site = await this.deps.prisma.site.findFirst({
        where: { id: input.scopeId, organizationId: input.organizationId, deletedAt: null },
        select: { id: true },
      });
      if (!site) throw new NotFoundError(`Site '${input.scopeId}' not found.`);
    }
    if (input.scopeType === 'GROUP') {
      const grp = await this.deps.prisma.deviceGroup.findFirst({
        where: { id: input.scopeId, organizationId: input.organizationId, deletedAt: null },
        select: { id: true },
      });
      if (!grp) throw new NotFoundError(`DeviceGroup '${input.scopeId}' not found.`);
    }
    if (input.scopeType === 'DEVICE') {
      const dev = await this.deps.prisma.device.findFirst({
        where: { id: input.scopeId, organizationId: input.organizationId, deletedAt: null },
        select: { id: true },
      });
      if (!dev) throw new NotFoundError(`Device '${input.scopeId}' not found.`);
    }

    const created = await this.deps.prisma.scopedRoleAssignment.create({
      data: {
        organizationId: input.organizationId,
        userId: input.userId,
        roleId: role.id,
        scopeType: input.scopeType,
        scopeId: input.scopeId,
        effect: input.effect ?? 'ALLOW',
        assignedBy: input.actorId,
      },
      include: { role: { select: { id: true, name: true } } },
    });

    await this.deps.auditLogger.log({
      action: 'SCOPE_ROLE_ASSIGNED',
      actorId: input.actorId,
      targetId: created.id,
      organizationId: input.organizationId,
      source: 'WEB',
      severity: 'INFO',
      correlationId: input.correlationId ?? null,
      ipAddress: input.ipAddress ?? null,
      details: {
        userId: input.userId,
        roleId: role.id,
        roleName: role.name,
        scopeType: input.scopeType,
        scopeId: input.scopeId,
        effect: created.effect,
      },
    });

    await this.deps.sessionCache
      .invalidatePermissions(input.userId, input.organizationId)
      .catch(() => undefined);

    return created;
  }

  async revokeScopedRole(input: {
    actorId: string;
    organizationId: string;
    assignmentId: string;
    reason?: string;
    correlationId?: string | null;
    ipAddress?: string | null;
  }) {
    const existing = await this.deps.prisma.scopedRoleAssignment.findFirst({
      where: {
        id: input.assignmentId,
        organizationId: input.organizationId,
        revokedAt: null,
      },
      include: { role: { select: { name: true } } },
    });
    if (!existing) {
      throw new NotFoundError(`ScopedRoleAssignment '${input.assignmentId}' not found.`);
    }

    const updated = await this.deps.prisma.scopedRoleAssignment.update({
      where: { id: existing.id },
      data: {
        revokedAt: new Date(),
        revokedBy: input.actorId,
        revokedReason: input.reason ?? 'REVOKED_BY_ADMIN',
      },
    });

    await this.deps.auditLogger.log({
      action: 'SCOPE_ROLE_REVOKED',
      actorId: input.actorId,
      targetId: existing.id,
      organizationId: input.organizationId,
      source: 'WEB',
      severity: 'WARNING',
      correlationId: input.correlationId ?? null,
      ipAddress: input.ipAddress ?? null,
      details: {
        userId: existing.userId,
        roleName: existing.role.name,
        scopeType: existing.scopeType,
        scopeId: existing.scopeId,
        reason: input.reason ?? 'REVOKED_BY_ADMIN',
      },
    });

    await this.deps.sessionCache
      .invalidatePermissions(existing.userId, input.organizationId)
      .catch(() => undefined);

    return updated;
  }
}
