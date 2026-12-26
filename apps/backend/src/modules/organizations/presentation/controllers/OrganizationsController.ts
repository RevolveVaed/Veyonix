import { classifyDeviceHeartbeat } from '@config/agent';
import { withOrgContextForOrg } from '@/bootstrap/prisma';
import type { FastifyRequest, FastifyReply } from 'fastify';
import {
  IdentityAuditAction,
  type PrismaClient,
  type RbacAssignmentEffect,
  type RbacScopeType,
} from '@/generated/prisma/client';
import { z } from 'zod';
import {
  CreateOrganizationSchema,
  UpdateOrganizationSchema,
  InviteUserSchema,
  CreateInvitationSchema,
  AssignRoleSchema,
  ListMembersSchema,
} from '../../application/dtos/organization.dto';
import { InsufficientPermissionsError } from '../../domain/errors/OrganizationDomainError';
import type { CreateOrganizationUseCase } from '../../application/use-cases/CreateOrganization.usecase';
import type { UpdateOrganizationUseCase } from '../../application/use-cases/UpdateOrganization.usecase';
import type { InviteUserUseCase } from '../../application/use-cases/InviteUser.usecase';
import type { CreateInvitationUseCase } from '../../application/use-cases/CreateInvitation.usecase';
import type { AssignRoleUseCase } from '../../application/use-cases/AssignRole.usecase';
import type { ListOrganizationMembersUseCase } from '../../application/use-cases/ListOrganizationMembers.usecase';
import type { IRoleRepository } from '../../../identity/domain/repositories/IRoleRepository';
import type { IAuditLogger } from '../../../identity/domain/services/IAuditLogger';
import type { HierarchicalAuthorizationService } from '../../../identity/application/services/HierarchicalAuthorizationService';
import type { RedisSessionCache } from '../../../identity/infrastructure/services/RedisSessionCache';

const OrgIdParamSchema = z.object({ id: z.string().uuid() });
const ScopedAssignmentParamSchema = z.object({
  id: z.string().uuid(),
  assignmentId: z.string().uuid(),
});
const CreateSiteBodySchema = z.object({
  name: z.string().min(2).max(120).trim(),
  code: z.string().max(32).trim().optional().nullable(),
  timezone: z.string().min(2).max(64).default('UTC'),
});
const CreateGroupBodySchema = z.object({
  name: z.string().min(2).max(120).trim(),
  siteId: z.string().uuid().optional().nullable(),
  groupType: z.string().min(2).max(64).default('GENERAL'),
});
const AssignScopedRoleBodySchema = z.object({
  userId: z.string().uuid(),
  roleId: z.string().uuid(),
  scopeType: z.enum(['ORGANIZATION', 'SITE', 'GROUP', 'DEVICE']),
  scopeId: z.string().uuid(),
  effect: z.enum(['ALLOW', 'DENY']).default('ALLOW'),
});
const RevokeScopedRoleBodySchema = z.object({
  reason: z.string().max(255).optional(),
});
const AuditLogQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(200).default(50),
  action: z.enum(IdentityAuditAction).optional(),
});

export interface OrganizationsControllerDeps {
  prisma: PrismaClient;
  roleRepository: IRoleRepository;
  auditLogger: IAuditLogger;
  hierarchicalAuth: HierarchicalAuthorizationService;
  sessionCache?: RedisSessionCache;
  createOrganizationUseCase: CreateOrganizationUseCase;
  updateOrganizationUseCase: UpdateOrganizationUseCase;
  inviteUserUseCase: InviteUserUseCase;
  createInvitationUseCase: CreateInvitationUseCase;
  assignRoleUseCase: AssignRoleUseCase;
  listOrganizationMembersUseCase: ListOrganizationMembersUseCase;
}

/**
 * Thin Fastify controller for the Organizations module.
 */
export class OrganizationsController {
  constructor(private readonly deps: OrganizationsControllerDeps) {}

  async create(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }

    const dto = CreateOrganizationSchema.parse(request.body);

    // Ensure non-SUPER_ADMIN callers can only create organizations inside their own tenant
    const isSuperAdmin = this.deps.roleRepository.isSuperAdmin
      ? await this.deps.roleRepository.isSuperAdmin(request.user.id)
      : false;
    if (!isSuperAdmin) {
      if (!request.user.organizationId) {
        throw new InsufficientPermissionsError(
          'An active organization context is required to create an organization.',
        );
      }
      // T0K-BE-005: Require ORGANIZATION-level organizations.manage (never allow SITE/GROUP/DEVICE scoped grants to spawn orgs)
      await withOrgContextForOrg(this.deps.prisma, request.user.organizationId, () =>
        this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'organizations.manage', {
          type: 'ORGANIZATION',
          organizationId: request.user!.organizationId,
        }),
      );
      const callerOrg = await this.deps.prisma.organization.findFirst({
        where: { id: request.user.organizationId, deletedAt: null },
        select: { tenantId: true },
      });
      if (!callerOrg || callerOrg.tenantId !== dto.tenantId) {
        throw new InsufficientPermissionsError(
          'You cannot create an organization inside another tenant.',
        );
      }
    }

    const { result } = await this.deps.createOrganizationUseCase.execute(dto, {
      actorId: request.user.id,
      correlationId: (request.headers['x-correlation-id'] as string) ?? null,
      ipAddress: request.ip,
    });
    await reply.status(201).send({ success: true, data: result });
  }

  async update(
    request: FastifyRequest<{ Params: { id: string } }>,
    reply: FastifyReply,
  ): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }

    const { id } = OrgIdParamSchema.parse(request.params);
    const dto = UpdateOrganizationSchema.parse(request.body);
    await withOrgContextForOrg(this.deps.prisma, id, () =>
      this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'organizations.manage', {
        type: 'ORGANIZATION',
        organizationId: id,
      }),
    );
    const result = await this.deps.updateOrganizationUseCase.execute(id, dto, {
      actorId: request.user.id,
      tenantId: undefined,
      correlationId: (request.headers['x-correlation-id'] as string) ?? null,
      ipAddress: request.ip,
    });
    await reply.status(200).send({ success: true, data: result });
  }

  async createInvitation(
    request: FastifyRequest<{ Params: { id: string } }>,
    reply: FastifyReply,
  ): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }

    const { id } = OrgIdParamSchema.parse(request.params);
    const dto = CreateInvitationSchema.parse(request.body);
    const result = await withOrgContextForOrg(this.deps.prisma, id, async () => {
      await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'users.write', {
        type: 'ORGANIZATION',
        organizationId: id,
      });
      return this.deps.createInvitationUseCase.execute(dto, {
        actorId: request.user!.id,
        organizationId: id,
        correlationId: (request.headers['x-correlation-id'] as string) ?? null,
        ipAddress: request.ip,
      });
    });
    await reply.status(201).send({ success: true, data: result });
  }

  async inviteUser(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }

    // T0K-BE-001 (P0): Restrict direct userId membership creation strictly to platform SUPER_ADMIN
    // to prevent cross-tenant unconsented membership injection & subsequent PII exfiltration.
    const isSuperAdmin = this.deps.roleRepository.isSuperAdmin
      ? await this.deps.roleRepository.isSuperAdmin(request.user.id)
      : false;
    if (!isSuperAdmin) {
      throw new InsufficientPermissionsError(
        'Direct membership creation by userId is restricted to platform SUPER_ADMIN. Use organization invitations instead.',
      );
    }

    const dto = InviteUserSchema.parse(request.body);
    const { result } = await withOrgContextForOrg(
      this.deps.prisma,
      dto.organizationId,
      async () => {
        await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'users.write', {
          type: 'ORGANIZATION',
          organizationId: dto.organizationId,
        });
        return this.deps.inviteUserUseCase.execute(dto, {
          actorId: request.user!.id,
          correlationId: (request.headers['x-correlation-id'] as string) ?? null,
          ipAddress: request.ip,
        });
      },
    );
    await reply.status(201).send({ success: true, data: result });
  }

  async assignRole(
    request: FastifyRequest<{ Params: { id: string } }>,
    reply: FastifyReply,
  ): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }

    const { id } = OrgIdParamSchema.parse(request.params);
    const dto = AssignRoleSchema.parse(request.body);
    await withOrgContextForOrg(this.deps.prisma, id, async () => {
      await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'roles.manage', {
        type: 'ORGANIZATION',
        organizationId: id,
      });
      return this.deps.assignRoleUseCase.execute(dto.membershipId, dto.roleId, {
        actorId: request.user!.id,
        organizationId: id,
        correlationId: (request.headers['x-correlation-id'] as string) ?? null,
        ipAddress: request.ip,
      });
    });
    await reply.status(200).send({ success: true, data: null });
  }

  async listMembers(
    request: FastifyRequest<{ Params: { id: string }; Querystring: Record<string, string> }>,
    reply: FastifyReply,
  ): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }

    const { id } = OrgIdParamSchema.parse(request.params);
    const dto = ListMembersSchema.parse({ organizationId: id, ...request.query });
    const results = await withOrgContextForOrg(this.deps.prisma, id, async () => {
      await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'users.read', {
        type: 'ORGANIZATION',
        organizationId: id,
      });
      return this.deps.listOrganizationMembersUseCase.execute(dto);
    });
    await reply.status(200).send({ success: true, data: results });
  }

  async getDashboardStats(
    request: FastifyRequest<{ Params: { id: string } }>,
    reply: FastifyReply,
  ): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }

    const { id: orgId } = OrgIdParamSchema.parse(request.params);

    const {
      devices,
      auditLogs,
      policyCount,
      compiledCount,
      telemetry24h,
      sitesCount,
      groupsCount,
    } = await withOrgContextForOrg(this.deps.prisma, orgId, async () => {
      const scopeFilter = await this.deps.hierarchicalAuth.buildDeviceScopeFilter(
        request.user!.id,
        orgId,
        'devices.read',
      );
      const orgDevices = scopeFilter.impossible
        ? []
        : await this.deps.prisma.device.findMany({
            where: scopeFilter.where,
            select: {
              id: true,
              siteId: true,
              hostname: true,
              status: true,
              agentVersion: true,
              lastPolicyHash: true,
              lastSeenAt: true,
              site: { select: { name: true, deletedAt: true } },
            },
            orderBy: { createdAt: 'desc' },
            take: 2000,
          });

      const since24h = new Date(Date.now() - 86_400_000);
      const ingestPruneFloor = new Date(since24h.getTime() - 86_400_000);
      const allowedDeviceIds = orgDevices.map((d) => d.id);
      const isOrgScoped = scopeFilter.unrestricted;

      // T0K-BE-002: ALWAYS enforce audit.read permission explicitly (never derive audit access from devices.read!)
      const orgAuditAllowed = await this.deps.hierarchicalAuth.canAccess(
        request.user!.id,
        'audit.read',
        {
          type: 'ORGANIZATION',
          organizationId: orgId,
        },
      );
      let auditAllowedDeviceIds: string[] = [];
      let canReadScopedAudit = false;
      if (!orgAuditAllowed.allowed) {
        const auditScopeFilter = await this.deps.hierarchicalAuth.buildDeviceScopeFilter(
          request.user!.id,
          orgId,
          'audit.read',
        );
        if (!auditScopeFilter.impossible) {
          canReadScopedAudit = true;
          auditAllowedDeviceIds = (
            await this.deps.prisma.device.findMany({
              where: auditScopeFilter.where,
              select: { id: true },
              take: 2000,
            })
          ).map((d) => d.id);
        }
      }

      const visibleSiteIds = isOrgScoped
        ? null
        : Array.from(
            new Set(orgDevices.map((d) => d.siteId).filter((s): s is string => Boolean(s))),
          );

      const [orgAuditLogs, totalPolicies, compiledPolicies, telRows, sitesCnt, groupsCnt] =
        await Promise.all([
          orgAuditAllowed.allowed
            ? this.deps.prisma.auditLog.findMany({
                where: { organizationId: orgId },
                orderBy: { createdAt: 'desc' },
                take: 15,
              })
            : canReadScopedAudit
              ? this.deps.prisma.auditLog.findMany({
                  where: {
                    organizationId: orgId,
                    OR: [
                      { actorId: request.user!.id },
                      ...(auditAllowedDeviceIds.length > 0
                        ? [{ targetId: { in: auditAllowedDeviceIds } }]
                        : []),
                    ],
                  },
                  orderBy: { createdAt: 'desc' },
                  take: 15,
                })
              : Promise.resolve([]),
          this.deps.prisma.policy.count({
            where: { organizationId: orgId, deletedAt: null },
          }),
          // T0K-DB-008: Push DISTINCT ON to PostgreSQL instead of transferring every historical compiled_policies row to Node.js
          allowedDeviceIds.length === 0 && !isOrgScoped
            ? Promise.resolve([] as Array<{ deviceId: string; policyHash: string }>)
            : isOrgScoped
              ? this.deps.prisma.$queryRaw<Array<{ deviceId: string; policyHash: string }>>`
                  SELECT DISTINCT ON ("deviceId") "deviceId", "policyHash"
                  FROM "compiled_policies"
                  WHERE "organizationId" = ${orgId}::uuid
                  ORDER BY "deviceId", "version" DESC
                `
              : this.deps.prisma.$queryRaw<Array<{ deviceId: string; policyHash: string }>>`
                  SELECT DISTINCT ON ("deviceId") "deviceId", "policyHash"
                  FROM "compiled_policies"
                  WHERE "organizationId" = ${orgId}::uuid
                    AND "deviceId" = ANY(${allowedDeviceIds}::uuid[])
                  ORDER BY "deviceId", "version" DESC
                `,
          isOrgScoped
            ? this.deps.prisma.$queryRaw<Array<{ cnt: bigint }>>`
                SELECT count(*)::bigint AS cnt
                FROM "telemetry_activity_events"
                WHERE "organizationId" = ${orgId}::uuid
                  AND "ingestedAt" >= ${ingestPruneFloor}
                  AND "occurredAt" >= ${since24h}
              `
            : allowedDeviceIds.length > 0
              ? this.deps.prisma.$queryRaw<Array<{ cnt: bigint }>>`
                  SELECT count(*)::bigint AS cnt
                  FROM "telemetry_activity_events"
                  WHERE "organizationId" = ${orgId}::uuid
                    AND "deviceId" = ANY(${allowedDeviceIds}::uuid[])
                    AND "ingestedAt" >= ${ingestPruneFloor}
                    AND "occurredAt" >= ${since24h}
                `
              : Promise.resolve([{ cnt: 0n }]),
          isOrgScoped
            ? this.deps.prisma.site.count({ where: { organizationId: orgId, deletedAt: null } })
            : Promise.resolve(visibleSiteIds?.length ?? 0),
          isOrgScoped
            ? this.deps.prisma.deviceGroup.count({
                where: { organizationId: orgId, deletedAt: null },
              })
            : allowedDeviceIds.length > 0
              ? this.deps.prisma.deviceGroup.count({
                  where: {
                    organizationId: orgId,
                    deletedAt: null,
                    memberships: { some: { deviceId: { in: allowedDeviceIds } } },
                  },
                })
              : Promise.resolve(0),
        ]);

      return {
        devices: orgDevices,
        auditLogs: orgAuditLogs,
        policyCount: totalPolicies,
        compiledCount: compiledPolicies,
        telemetry24h: Number(telRows[0]?.cnt ?? 0n),
        sitesCount: sitesCnt,
        groupsCount: groupsCnt,
      };
    });

    const nowMs = Date.now();
    const totalDevices = devices.length;
    const activeDevices = devices.filter((d) => d.status === 'ACTIVE').length;
    const compiledHashByDevice = new Map(compiledCount.map((c) => [c.deviceId, c.policyHash]));
    const classifiedDevices = devices.map((d) => {
      const expectedHash = compiledHashByDevice.get(d.id) ?? null;
      return {
        id: d.id,
        name: d.hostname,
        status: d.status.toLowerCase(),
        heartbeatStatus: classifyDeviceHeartbeat(d.lastSeenAt, nowMs),
        agentVersion: d.agentVersion,
        siteName: d.site && !d.site.deletedAt ? d.site.name : null,
        policyInSync: expectedHash ? d.lastPolicyHash === expectedHash : null,
        lastSeen: d.lastSeenAt ? d.lastSeenAt.toISOString() : null,
      };
    });
    const healthyAgents = classifiedDevices.filter((d) => d.heartbeatStatus === 'healthy').length;
    const degradedAgents = classifiedDevices.filter((d) => d.heartbeatStatus === 'degraded').length;
    const offlineAgents = classifiedDevices.filter((d) => d.heartbeatStatus === 'offline').length;

    const agentVersions: Record<string, number> = {};
    for (const d of devices) {
      const ver = d.agentVersion || 'unknown';
      agentVersions[ver] = (agentVersions[ver] ?? 0) + 1;
    }

    const syncedDevices = classifiedDevices.filter((d) => d.policyInSync === true).length;
    const outOfSyncDevices = classifiedDevices.filter((d) => d.policyInSync === false).length;

    const operationalWarnings: string[] = [];
    if (offlineAgents > 0) {
      operationalWarnings.push(
        `${offlineAgents} enrolled device(s) have missed heartbeat threshold (>15m).`,
      );
    }
    if (degradedAgents > 0) {
      operationalWarnings.push(
        `${degradedAgents} enrolled device(s) are degraded (5–15m since last heartbeat).`,
      );
    }
    if (outOfSyncDevices > 0) {
      operationalWarnings.push(
        `${outOfSyncDevices} device(s) have a policy hash mismatch with latest compiled policy.`,
      );
    }

    const blockedActions = auditLogs.filter(
      (log) => log.action === 'SESSION_REVOKED' || log.action === 'LOGIN_FAILED',
    ).length;
    const policyViolations = auditLogs.filter(
      (log) => log.severity === 'CRITICAL' || log.severity === 'WARNING',
    ).length;

    await reply.status(200).send({
      success: true,
      data: {
        stats: {
          activeAgents: activeDevices,
          healthyAgents,
          degradedAgents,
          offlineAgents,
          policyViolations,
          blockedActions,
          totalMonitored: totalDevices,
          totalPolicies: policyCount,
          syncedPolicyDevices: syncedDevices,
          outOfSyncPolicyDevices: outOfSyncDevices,
          telemetryEvents24h: telemetry24h,
          sitesCount,
          groupsCount,
        },
        agentVersions,
        operationalWarnings,
        devices: classifiedDevices,
        recentActivity: auditLogs.map((log) => ({
          id: log.id,
          timestamp: log.createdAt.toISOString(),
          device: log.ipAddress || 'SYSTEM',
          action: log.action,
          category:
            log.severity === 'CRITICAL'
              ? 'blocked'
              : log.severity === 'WARNING'
                ? 'warned'
                : 'allowed',
          details: `${log.action} severity ${log.severity}: ${JSON.stringify(log.details || {})}`,
        })),
      },
    });
  }

  async getOrganization(
    request: FastifyRequest<{ Params: { id: string } }>,
    reply: FastifyReply,
  ): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }
    const { id } = OrgIdParamSchema.parse(request.params);
    const org = await withOrgContextForOrg(this.deps.prisma, id, () =>
      this.deps.prisma.organization.findFirst({
        where: { id, deletedAt: null },
        select: {
          id: true,
          tenantId: true,
          name: true,
          slug: true,
          type: true,
          productEdition: true,
          settings: true,
          isActive: true,
          createdAt: true,
          updatedAt: true,
        },
      }),
    );
    if (!org) {
      await reply
        .status(404)
        .send({ success: false, error: { code: 'NOT_FOUND', message: 'Organization not found.' } });
      return;
    }
    await reply.status(200).send({ success: true, data: org });
  }

  async listSites(
    request: FastifyRequest<{ Params: { id: string } }>,
    reply: FastifyReply,
  ): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }
    const { id } = OrgIdParamSchema.parse(request.params);
    const sites = await withOrgContextForOrg(this.deps.prisma, id, async () => {
      const [orgSites, summary] = await Promise.all([
        this.deps.prisma.site.findMany({
          where: { organizationId: id, deletedAt: null },
          include: {
            _count: {
              select: {
                devices: { where: { deletedAt: null } },
                deviceGroups: { where: { deletedAt: null } },
              },
            },
          },
          orderBy: { name: 'asc' },
          take: 200,
        }),
        this.deps.hierarchicalAuth.getUserScopeSummary(request.user!.id, id),
      ]);

      // T0K-BE-004: Always evaluate EVERY site against explicit DENY overrides (never short-circuit on org allow),
      // and only derive parent-site visibility from GROUP grants holding `sites.read` (never overriding explicit DENY).
      const allowedGroupIds = summary.scopedGrants
        .filter(
          (g) =>
            g.effect === 'ALLOW' &&
            g.scopeType === 'GROUP' &&
            g.permissions.some((p) => p === 'sites.read' || p === 'sites.*'),
        )
        .map((g) => g.scopeId);
      const groupSites =
        allowedGroupIds.length > 0
          ? new Set(
              (
                await this.deps.prisma.deviceGroup.findMany({
                  where: { id: { in: allowedGroupIds }, organizationId: id, deletedAt: null },
                  select: { siteId: true },
                })
              )
                .map((g) => g.siteId)
                .filter((s): s is string => Boolean(s)),
            )
          : new Set<string>();

      return orgSites.filter((site) => {
        const decision = this.deps.hierarchicalAuth.evaluateSummaryForTarget(
          summary,
          'sites.read',
          { type: 'SITE', organizationId: id, siteId: site.id },
        );
        if (decision.allowed) return true;
        if (decision.reason.startsWith('EXPLICIT_')) return false;
        return groupSites.has(site.id);
      });
    });
    await reply.status(200).send({ success: true, data: sites });
  }

  async createSite(
    request: FastifyRequest<{ Params: { id: string } }>,
    reply: FastifyReply,
  ): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }
    const { id } = OrgIdParamSchema.parse(request.params);
    const dto = CreateSiteBodySchema.parse(request.body);
    const created = await withOrgContextForOrg(this.deps.prisma, id, async () => {
      await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'sites.manage', {
        type: 'ORGANIZATION',
        organizationId: id,
      });
      const site = await this.deps.prisma.site.create({
        data: {
          organizationId: id,
          name: dto.name,
          code: dto.code ?? null,
          timezone: dto.timezone,
        },
      });
      await this.deps.auditLogger.log({
        action: 'SITE_CREATED',
        actorId: request.user!.id,
        targetId: site.id,
        organizationId: id,
        source: 'WEB',
        severity: 'INFO',
        correlationId: (request.headers['x-correlation-id'] as string) ?? null,
        ipAddress: request.ip,
        details: { name: site.name, timezone: site.timezone },
      });
      return site;
    });
    await reply.status(201).send({ success: true, data: created });
  }

  async listGroups(
    request: FastifyRequest<{ Params: { id: string } }>,
    reply: FastifyReply,
  ): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }
    const { id } = OrgIdParamSchema.parse(request.params);
    const groups = await withOrgContextForOrg(this.deps.prisma, id, async () => {
      const [orgGroups, summary] = await Promise.all([
        this.deps.prisma.deviceGroup.findMany({
          where: { organizationId: id, deletedAt: null },
          include: {
            site: { select: { id: true, name: true, deletedAt: true } },
            _count: { select: { memberships: { where: { device: { deletedAt: null } } } } },
          },
          orderBy: { name: 'asc' },
          take: 200,
        }),
        this.deps.hierarchicalAuth.getUserScopeSummary(request.user!.id, id),
      ]);

      // T0K-BE-004: Always evaluate EVERY group against explicit SITE/GROUP DENY overrides
      // in memory using the single loaded summary (eliminates 3N N+1 loop AND DENY bypass).
      return orgGroups
        .filter(
          (grp) =>
            this.deps.hierarchicalAuth.evaluateSummaryForTarget(summary, 'groups.read', {
              type: 'GROUP',
              organizationId: id,
              siteId: grp.siteId,
              groupIds: [grp.id],
            }).allowed,
        )
        .map((grp) => ({
          ...grp,
          site: grp.site && !grp.site.deletedAt ? { id: grp.site.id, name: grp.site.name } : null,
        }));
    });
    await reply.status(200).send({ success: true, data: groups });
  }

  async createGroup(
    request: FastifyRequest<{ Params: { id: string } }>,
    reply: FastifyReply,
  ): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }
    const { id } = OrgIdParamSchema.parse(request.params);
    const dto = CreateGroupBodySchema.parse(request.body);
    const created = await withOrgContextForOrg(this.deps.prisma, id, async () => {
      if (dto.siteId) {
        const site = await this.deps.prisma.site.findFirst({
          where: { id: dto.siteId, organizationId: id, deletedAt: null },
          select: { id: true },
        });
        if (!site) {
          throw new InsufficientPermissionsError(
            'Target site does not belong to this organization.',
          );
        }
        await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'groups.manage', {
          type: 'SITE',
          organizationId: id,
          siteId: site.id,
        });
      } else {
        await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'groups.manage', {
          type: 'ORGANIZATION',
          organizationId: id,
        });
      }
      const grp = await this.deps.prisma.deviceGroup.create({
        data: {
          organizationId: id,
          siteId: dto.siteId ?? null,
          name: dto.name,
          groupType: dto.groupType,
        },
      });
      await this.deps.auditLogger.log({
        action: 'GROUP_CREATED',
        actorId: request.user!.id,
        targetId: grp.id,
        organizationId: id,
        source: 'WEB',
        severity: 'INFO',
        correlationId: (request.headers['x-correlation-id'] as string) ?? null,
        ipAddress: request.ip,
        details: { name: grp.name, siteId: grp.siteId, groupType: grp.groupType },
      });
      return grp;
    });
    await reply.status(201).send({ success: true, data: created });
  }

  async listRoles(
    request: FastifyRequest<{ Params: { id: string } }>,
    reply: FastifyReply,
  ): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }
    const { id } = OrgIdParamSchema.parse(request.params);
    const roles = await withOrgContextForOrg(this.deps.prisma, id, () =>
      this.deps.prisma.role.findMany({
        where: { deletedAt: null, OR: [{ organizationId: null }, { organizationId: id }] },
        include: { permissions: { include: { permission: { select: { key: true } } } } },
        orderBy: { priority: 'desc' },
      }),
    );
    await reply.status(200).send({
      success: true,
      data: roles.map((r) => ({
        id: r.id,
        name: r.name,
        description: r.description,
        isSystem: r.isSystem,
        priority: r.priority,
        permissions: r.permissions.map((p) => p.permission.key),
      })),
    });
  }

  async listScopedRoles(
    request: FastifyRequest<{ Params: { id: string } }>,
    reply: FastifyReply,
  ): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }
    const { id } = OrgIdParamSchema.parse(request.params);
    const rows = await withOrgContextForOrg(this.deps.prisma, id, async () => {
      await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'roles.read', {
        type: 'ORGANIZATION',
        organizationId: id,
      });
      return this.deps.prisma.scopedRoleAssignment.findMany({
        where: { organizationId: id },
        include: {
          role: { select: { id: true, name: true } },
          user: { select: { id: true, email: true, firstName: true, lastName: true } },
        },
        orderBy: { createdAt: 'desc' },
        take: 200,
      });
    });
    await reply.status(200).send({ success: true, data: rows });
  }

  async assignScopedRole(
    request: FastifyRequest<{ Params: { id: string } }>,
    reply: FastifyReply,
  ): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }
    const { id } = OrgIdParamSchema.parse(request.params);
    const dto = AssignScopedRoleBodySchema.parse(request.body);
    const created = await withOrgContextForOrg(this.deps.prisma, id, async () => {
      await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'roles.manage', {
        type: 'ORGANIZATION',
        organizationId: id,
      });
      return this.deps.hierarchicalAuth.assignScopedRole({
        actorId: request.user!.id,
        organizationId: id,
        userId: dto.userId,
        roleId: dto.roleId,
        scopeType: dto.scopeType as RbacScopeType,
        scopeId: dto.scopeId,
        effect: dto.effect as RbacAssignmentEffect,
        correlationId: (request.headers['x-correlation-id'] as string) ?? null,
        ipAddress: request.ip,
      });
    });
    await this.deps.sessionCache?.invalidatePermissions(dto.userId, id).catch(() => undefined);
    await reply.status(201).send({ success: true, data: created });
  }

  async revokeScopedRole(
    request: FastifyRequest<{ Params: { id: string; assignmentId: string } }>,
    reply: FastifyReply,
  ): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }
    const { id, assignmentId } = ScopedAssignmentParamSchema.parse(request.params);
    const dto = RevokeScopedRoleBodySchema.parse(request.body ?? {});
    const revoked = await withOrgContextForOrg(this.deps.prisma, id, async () => {
      await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'roles.manage', {
        type: 'ORGANIZATION',
        organizationId: id,
      });
      return this.deps.hierarchicalAuth.revokeScopedRole({
        actorId: request.user!.id,
        organizationId: id,
        assignmentId,
        reason: dto.reason,
        correlationId: (request.headers['x-correlation-id'] as string) ?? null,
        ipAddress: request.ip,
      });
    });
    await this.deps.sessionCache?.invalidatePermissions(revoked.userId, id).catch(() => undefined);
    await reply.status(200).send({ success: true, data: revoked });
  }

  async listAuditLogs(
    request: FastifyRequest<{ Params: { id: string } }>,
    reply: FastifyReply,
  ): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }
    const { id } = OrgIdParamSchema.parse(request.params);
    const query = AuditLogQuerySchema.parse(request.query ?? {});
    const logs = await withOrgContextForOrg(this.deps.prisma, id, async () => {
      const orgAuditAllowed = await this.deps.hierarchicalAuth.canAccess(
        request.user!.id,
        'audit.read',
        { type: 'ORGANIZATION', organizationId: id },
      );
      if (orgAuditAllowed.allowed) {
        return this.deps.prisma.auditLog.findMany({
          where: {
            organizationId: id,
            ...(query.action ? { action: query.action as never } : {}),
          },
          orderBy: { createdAt: 'desc' },
          take: query.limit,
        });
      }
      // T0G-SEC-001: Scoped admins only see audit records for devices in their authorized scope or their own actions
      const scopeFilter = await this.deps.hierarchicalAuth.buildDeviceScopeFilter(
        request.user!.id,
        id,
        'audit.read',
      );
      const allowedDeviceIds = scopeFilter.impossible
        ? []
        : (
            await this.deps.prisma.device.findMany({
              where: scopeFilter.where,
              select: { id: true },
            })
          ).map((d) => d.id);
      return this.deps.prisma.auditLog.findMany({
        where: {
          organizationId: id,
          ...(query.action ? { action: query.action as never } : {}),
          OR: [
            { actorId: request.user!.id },
            ...(allowedDeviceIds.length > 0 ? [{ targetId: { in: allowedDeviceIds } }] : []),
          ],
        },
        orderBy: { createdAt: 'desc' },
        take: query.limit,
      });
    });
    await reply.status(200).send({ success: true, data: logs });
  }
}
