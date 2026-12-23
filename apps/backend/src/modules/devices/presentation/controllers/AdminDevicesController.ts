import * as crypto from 'node:crypto';
import type { FastifyRequest, FastifyReply } from 'fastify';
import type Redis from 'ioredis';
import {
  CommandStatus,
  CommandType,
  type Device,
  type Prisma,
  type PrismaClient,
} from '@/generated/prisma/client';
import { z } from 'zod';
import { env } from '@config/index';
import { classifyDeviceHeartbeat, type DeviceHeartbeatStatus } from '@config/agent';
import { withOrgContextForOrg } from '@/bootstrap/prisma';
import { dispatchAgentCommand } from '@/queues';
import { RedisConnectionRegistry } from '@/websocket/redis-registry.adapter';
import { AppError } from '@shared/errors/AppError';
import { ForbiddenError } from '@shared/errors/DomainError';
import { veyonixMetrics } from '../../../metrics/metrics.registry';
import type { IDeviceRepository } from '../../infrastructure/repositories/PrismaDeviceRepository';
import type { IEnrollmentTokenRepository } from '../../infrastructure/repositories/PrismaEnrollmentTokenRepository';
import type { IDeviceAssignmentRepository } from '../../infrastructure/repositories/PrismaDeviceAssignmentRepository';
import type { IMembershipRepository } from '../../../organizations/domain/repositories/IMembershipRepository';
import type { RedisSessionCache } from '../../../identity/infrastructure/services/RedisSessionCache';
import type { IAuditLogger } from '../../../identity/domain/services/IAuditLogger';
import type { HierarchicalAuthorizationService } from '../../../identity/application/services/HierarchicalAuthorizationService';
import { DeviceNotFoundError } from '../../domain/errors/DeviceDomainError';
import { MembershipNotFoundError } from '../../../organizations/domain/errors/OrganizationDomainError';
import { C2_COMMAND_CAPABILITIES, isCommandDispatchable } from '../../domain/c2-capabilities';
import {
  sanitizeTelemetryPayload,
  sanitizeTelemetryUrl,
} from '../../../privacy/domain/TelemetrySanitizer';

const OrgParamsSchema = z.object({ orgId: z.string().uuid() });
const DeviceParamsSchema = z.object({ orgId: z.string().uuid(), deviceId: z.string().uuid() });
const GenerateTokenBodySchema = z.object({
  maxUses: z.coerce.number().int().min(1).max(1000).optional().default(1),
  expiresInDays: z.coerce.number().int().min(1).max(90).optional().default(1),
  siteId: z.string().uuid().optional(),
  groupId: z.string().uuid().optional(),
});
const ListDevicesQuerySchema = z.object({
  q: z.string().max(128).optional(),
  status: z.string().max(32).optional(),
  heartbeatStatus: z.enum(['healthy', 'degraded', 'offline']).optional(),
  siteId: z.string().uuid().optional(),
  groupId: z.string().uuid().optional(),
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(200).default(50),
  paginated: z.enum(['true', 'false']).optional(),
});
const UpdateHierarchyBodySchema = z.object({
  siteId: z.string().uuid().nullable().optional(),
  groupIds: z.array(z.string().uuid()).max(20).optional(),
});
const AssignDeviceBodySchema = z.object({
  userId: z.string().uuid(),
});
const IssueCommandBodySchema = z.object({
  type: z.enum(CommandType),
  payload: z.record(z.string(), z.unknown()).optional().default({}),
  idempotencyKey: z.string().min(1).max(128).optional(),
  ttlSecs: z.coerce.number().int().min(30).max(86400).optional(),
});

export interface PublicDeviceDto {
  id: string;
  organizationId: string;
  siteId: string | null;
  siteName?: string | null;
  groups?: Array<{ id: string; name: string }>;
  hostname: string;
  serialNumber: string | null;
  os: string;
  osVersion: string | null;
  architecture: string;
  status: string;
  publicKey: string | null;
  ed25519PublicKey: string | null;
  keyFingerprint: string | null;
  keyVersion: number;
  lastPolicyHash: string | null;
  revokedAt: string | null;
  agentVersion: string;
  enrollmentStatus: string;
  enrollmentMethod: string;
  heartbeatStatus: DeviceHeartbeatStatus;
  latestMetrics: unknown;
  lastSeenAt: string;
  createdAt: string;
  updatedAt: string;
}

type DeviceWithHierarchy = Device & {
  site?: { id: string; name: string } | null;
  groupMemberships?: Array<{ group: { id: string; name: string } }>;
};

/**
 * Strips all sensitive credential fields (specifically `deviceSecretHash`)
 * before returning device data in API responses.
 */
function toPublicDeviceDto(device: DeviceWithHierarchy): PublicDeviceDto {
  return {
    id: device.id,
    organizationId: device.organizationId,
    siteId: device.siteId,
    ...(device.site !== undefined ? { siteName: device.site?.name ?? null } : {}),
    ...(device.groupMemberships !== undefined
      ? { groups: device.groupMemberships.map((m) => ({ id: m.group.id, name: m.group.name })) }
      : {}),
    hostname: device.hostname,
    serialNumber: device.serialNumber,
    os: device.os,
    osVersion: device.osVersion,
    architecture: device.architecture,
    status: device.status,
    publicKey: device.publicKey,
    ed25519PublicKey: device.ed25519PublicKey,
    keyFingerprint: device.keyFingerprint,
    keyVersion: device.keyVersion,
    lastPolicyHash: device.lastPolicyHash,
    revokedAt: device.revokedAt ? device.revokedAt.toISOString() : null,
    agentVersion: device.agentVersion,
    enrollmentStatus: device.enrollmentStatus,
    enrollmentMethod: device.enrollmentMethod,
    heartbeatStatus: classifyDeviceHeartbeat(device.lastSeenAt),
    latestMetrics: device.latestMetrics ?? null,
    lastSeenAt: device.lastSeenAt.toISOString(),
    createdAt: device.createdAt.toISOString(),
    updatedAt: device.updatedAt.toISOString(),
  };
}

export interface AdminDevicesControllerDeps {
  prisma: PrismaClient;
  redis: Redis;
  deviceRepository: IDeviceRepository;
  enrollmentTokenRepository: IEnrollmentTokenRepository;
  deviceAssignmentRepository: IDeviceAssignmentRepository;
  membershipRepository: IMembershipRepository;
  sessionCache: RedisSessionCache;
  auditLogger: IAuditLogger;
  hierarchicalAuth: HierarchicalAuthorizationService;
}

export class AdminDevicesController {
  constructor(private readonly deps: AdminDevicesControllerDeps) {}

  async getCapabilities(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }
    OrgParamsSchema.parse(request.params);
    await reply.status(200).send({
      success: true,
      data: C2_COMMAND_CAPABILITIES,
    });
  }

  async generateToken(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const { orgId } = OrgParamsSchema.parse(request.params);
    const { maxUses, expiresInDays, siteId, groupId } = GenerateTokenBodySchema.parse(
      request.body ?? {},
    );

    const tokenRaw = crypto.randomBytes(32).toString('hex');
    const tokenHash = crypto.createHash('sha256').update(tokenRaw).digest('hex');

    const expiresAt = new Date();
    expiresAt.setDate(expiresAt.getDate() + expiresInDays);

    const token = await withOrgContextForOrg(this.deps.prisma, orgId, async () => {
      if (groupId) {
        const grp = await this.deps.prisma.deviceGroup.findFirst({
          where: { id: groupId, organizationId: orgId, deletedAt: null },
          select: { id: true, siteId: true },
        });
        if (!grp) {
          throw new ForbiddenError('Target group does not belong to this organization.');
        }
        // T0G-SEC-002: Prevent cross-site token smuggling when both groupId and siteId are supplied
        if (siteId && grp.siteId && grp.siteId !== siteId) {
          throw new ForbiddenError('Target group does not belong to the specified site.');
        }
        if (siteId && !grp.siteId) {
          const site = await this.deps.prisma.site.findFirst({
            where: { id: siteId, organizationId: orgId, deletedAt: null },
            select: { id: true },
          });
          if (!site) {
            throw new ForbiddenError('Target site does not belong to this organization.');
          }
          await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'devices.manage', {
            type: 'SITE',
            organizationId: orgId,
            siteId: site.id,
          });
        }
        await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'devices.manage', {
          type: 'GROUP',
          organizationId: orgId,
          groupId: grp.id,
          siteId: grp.siteId,
        });
      } else if (siteId) {
        const site = await this.deps.prisma.site.findFirst({
          where: { id: siteId, organizationId: orgId, deletedAt: null },
          select: { id: true },
        });
        if (!site) {
          throw new ForbiddenError('Target site does not belong to this organization.');
        }
        await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'devices.manage', {
          type: 'SITE',
          organizationId: orgId,
          siteId: site.id,
        });
      } else {
        await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'devices.manage', {
          type: 'ORGANIZATION',
          organizationId: orgId,
        });
      }

      return this.deps.prisma.enrollmentToken.create({
        data: {
          organizationId: orgId,
          siteId: siteId ?? null,
          groupId: groupId ?? null,
          tokenHash,
          expiresAt,
          maxUses,
          createdBy: request.user!.id,
        },
      });
    });

    await reply.status(201).send({
      success: true,
      data: {
        id: token.id,
        token: tokenRaw,
        siteId: token.siteId,
        groupId: token.groupId,
        maxUses: token.maxUses,
        expiresAt: token.expiresAt.toISOString(),
      },
    });
  }

  async listDevices(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const { orgId } = OrgParamsSchema.parse(request.params);
    const query = ListDevicesQuerySchema.parse(request.query ?? {});

    const result = await withOrgContextForOrg(this.deps.prisma, orgId, async () => {
      const scopeFilter = await this.deps.hierarchicalAuth.buildDeviceScopeFilter(
        request.user!.id,
        orgId,
        'devices.read',
      );
      if (scopeFilter.impossible) {
        return { devices: [] as PublicDeviceDto[], total: 0 };
      }

      const andClauses: Prisma.DeviceWhereInput[] = [scopeFilter.where];
      if (query.status) {
        andClauses.push({ status: query.status.toUpperCase() as Device['status'] });
      }
      if (query.siteId) {
        andClauses.push({ siteId: query.siteId });
      }
      if (query.groupId) {
        andClauses.push({ groupMemberships: { some: { groupId: query.groupId } } });
      }
      if (query.q && query.q.trim()) {
        const needle = query.q.trim();
        andClauses.push({
          OR: [
            { hostname: { contains: needle, mode: 'insensitive' } },
            { os: { contains: needle, mode: 'insensitive' } },
            { serialNumber: { contains: needle, mode: 'insensitive' } },
            { agentVersion: { contains: needle, mode: 'insensitive' } },
          ],
        });
      }

      const rows = await this.deps.prisma.device.findMany({
        where: { AND: andClauses },
        include: {
          site: { select: { id: true, name: true } },
          groupMemberships: { include: { group: { select: { id: true, name: true } } } },
        },
        orderBy: { createdAt: 'desc' },
      });

      let mapped = rows.map(toPublicDeviceDto);
      if (query.heartbeatStatus) {
        mapped = mapped.filter((d) => d.heartbeatStatus === query.heartbeatStatus);
      }

      const total = mapped.length;
      if (query.paginated === 'true') {
        const offset = (query.page - 1) * query.limit;
        mapped = mapped.slice(offset, offset + query.limit);
      }

      return { devices: mapped, total };
    });

    if (query.paginated === 'true') {
      await reply.status(200).send({
        success: true,
        data: {
          devices: result.devices,
          pagination: {
            page: query.page,
            limit: query.limit,
            total: result.total,
            totalPages: Math.max(1, Math.ceil(result.total / query.limit)),
          },
        },
      });
      return;
    }

    await reply.status(200).send({
      success: true,
      data: result.devices,
    });
  }

  async getDevice(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const { orgId, deviceId } = DeviceParamsSchema.parse(request.params);

    const detail = await withOrgContextForOrg(this.deps.prisma, orgId, async () => {
      const device = await this.deps.prisma.device.findFirst({
        where: { id: deviceId, organizationId: orgId, deletedAt: null },
        include: {
          site: { select: { id: true, name: true } },
          groupMemberships: { include: { group: { select: { id: true, name: true } } } },
          assignments: {
            where: { removedAt: null },
            orderBy: { assignedAt: 'desc' },
            take: 5,
            select: { id: true, userId: true, assignedAt: true },
          },
        },
      });
      if (!device) {
        throw new DeviceNotFoundError(deviceId);
      }

      await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'devices.read', {
        type: 'DEVICE',
        organizationId: orgId,
        deviceId: device.id,
        siteId: device.siteId,
        groupIds: device.groupMemberships.map((m) => m.groupId),
      });

      const [compiledPolicy, recentCommands, recentActivity] = await Promise.all([
        this.deps.prisma.compiledPolicy.findFirst({
          where: { deviceId: device.id, organizationId: orgId },
          orderBy: { version: 'desc' },
          select: {
            id: true,
            version: true,
            policyHash: true,
            compiledAt: true,
            configuration: true,
          },
        }),
        this.deps.prisma.deviceCommand.findMany({
          where: { deviceId: device.id, organizationId: orgId },
          orderBy: { createdAt: 'desc' },
          take: 25,
        }),
        this.deps.prisma.$queryRaw<
          Array<{
            eventId: string;
            occurredAt: Date;
            eventType: string;
            action: string;
            target: string | null;
            payload: unknown;
          }>
        >`
          SELECT "eventId", "occurredAt", "eventType", "action", "target", "payload"
          FROM "telemetry_activity_events"
          WHERE "organizationId" = ${orgId}::uuid AND "deviceId" = ${device.id}::uuid
          ORDER BY "occurredAt" DESC
          LIMIT 25
        `,
      ]);

      const connectionRegistry = new RedisConnectionRegistry({ redis: this.deps.redis });
      const activeNode = await connectionRegistry.getAgentNode(device.id).catch(() => null);

      // T0G-SEC-002: Audit telemetry activity reads on device detail and apply defense-in-depth sanitization
      if (recentActivity.length > 0) {
        await this.deps.auditLogger
          .log({
            action: 'TELEMETRY_READ_AUDITED',
            actorId: request.user!.id,
            targetId: device.id,
            organizationId: orgId,
            source: 'WEB',
            severity: 'INFO',
            correlationId: (request.headers['x-correlation-id'] as string) ?? null,
            ipAddress: request.ip,
            details: { endpoint: 'getDevice', returnedCount: recentActivity.length },
          })
          .catch(() => undefined);
      }

      return {
        device: toPublicDeviceDto(device),
        connectedOverWs: Boolean(activeNode),
        compiledPolicy: compiledPolicy
          ? {
              id: compiledPolicy.id,
              version: compiledPolicy.version,
              policyHash: compiledPolicy.policyHash,
              compiledAt: compiledPolicy.compiledAt.toISOString(),
              inSyncWithAgent:
                Boolean(device.lastPolicyHash) &&
                device.lastPolicyHash === compiledPolicy.policyHash,
              configuration: compiledPolicy.configuration,
            }
          : null,
        assignments: device.assignments.map((a) => ({
          id: a.id,
          userId: a.userId,
          assignedAt: a.assignedAt.toISOString(),
        })),
        recentCommands: recentCommands.map((c) => ({
          id: c.id,
          type: c.type,
          status: c.status,
          errorCode: c.errorCode,
          errorMessage: c.errorMessage,
          resultPayload: c.resultPayload,
          createdAt: c.createdAt.toISOString(),
          ackedAt: c.ackedAt?.toISOString() ?? null,
          completedAt: c.completedAt?.toISOString() ?? null,
          expiresAt: c.expiresAt.toISOString(),
        })),
        recentActivity: recentActivity.map((ev) => ({
          id: ev.eventId,
          timestamp: ev.occurredAt.toISOString(),
          eventType: ev.eventType,
          action: ev.action,
          target: ev.target ? sanitizeTelemetryUrl(ev.target).sanitizedUrl : null,
          payload: sanitizeTelemetryPayload(ev.payload),
        })),
        capabilities: C2_COMMAND_CAPABILITIES,
      };
    });

    await reply.status(200).send({ success: true, data: detail });
  }

  async updateHierarchy(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const { orgId, deviceId } = DeviceParamsSchema.parse(request.params);
    const dto = UpdateHierarchyBodySchema.parse(request.body ?? {});

    const updated = await withOrgContextForOrg(this.deps.prisma, orgId, async () => {
      const hierarchy = await this.deps.hierarchicalAuth.resolveDeviceHierarchy(orgId, deviceId);
      if (!hierarchy) {
        throw new DeviceNotFoundError(deviceId);
      }

      await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'devices.manage', {
        type: 'DEVICE',
        organizationId: orgId,
        deviceId: hierarchy.id,
        siteId: hierarchy.siteId,
        groupIds: hierarchy.groupIds,
      });

      if (dto.siteId === null) {
        // T0G-SEC-002: Detaching a device from its Site into org-level unassigned requires ORGANIZATION scope
        await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'devices.manage', {
          type: 'ORGANIZATION',
          organizationId: orgId,
        });
      } else if (dto.siteId !== undefined) {
        const site = await this.deps.prisma.site.findFirst({
          where: { id: dto.siteId, organizationId: orgId, deletedAt: null },
          select: { id: true },
        });
        if (!site) {
          throw new ForbiddenError('Target site does not belong to this organization.');
        }
        await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'devices.manage', {
          type: 'SITE',
          organizationId: orgId,
          siteId: site.id,
        });
      }

      if (dto.groupIds !== undefined) {
        for (const gid of dto.groupIds) {
          const grp = await this.deps.prisma.deviceGroup.findFirst({
            where: { id: gid, organizationId: orgId, deletedAt: null },
            select: { id: true, siteId: true },
          });
          if (!grp) {
            throw new ForbiddenError(`Target group '${gid}' does not belong to this organization.`);
          }
          await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'devices.manage', {
            type: 'GROUP',
            organizationId: orgId,
            groupId: grp.id,
            siteId: grp.siteId,
          });
        }
      }

      if (dto.siteId !== undefined) {
        await this.deps.prisma.device.update({
          where: { id: deviceId },
          data: { siteId: dto.siteId },
        });
      }

      if (dto.groupIds !== undefined) {
        await this.deps.prisma.deviceGroupMembership.deleteMany({
          where: { deviceId },
        });
        for (const gid of Array.from(new Set(dto.groupIds))) {
          await this.deps.prisma.deviceGroupMembership.create({
            data: { deviceId, groupId: gid },
          });
        }
      }

      const refreshed = await this.deps.prisma.device.findFirst({
        where: { id: deviceId, organizationId: orgId },
        include: {
          site: { select: { id: true, name: true } },
          groupMemberships: { include: { group: { select: { id: true, name: true } } } },
        },
      });
      return toPublicDeviceDto(refreshed!);
    });

    await reply.status(200).send({ success: true, data: updated });
  }

  async assignDevice(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const { orgId, deviceId } = DeviceParamsSchema.parse(request.params);
    const { userId } = AssignDeviceBodySchema.parse(request.body);

    const assignment = await withOrgContextForOrg(this.deps.prisma, orgId, async () => {
      const hierarchy = await this.deps.hierarchicalAuth.resolveDeviceHierarchy(orgId, deviceId);
      if (!hierarchy) {
        throw new DeviceNotFoundError(deviceId);
      }
      await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'devices.manage', {
        type: 'DEVICE',
        organizationId: orgId,
        deviceId: hierarchy.id,
        siteId: hierarchy.siteId,
        groupIds: hierarchy.groupIds,
      });

      const membership = await this.deps.membershipRepository.findByUserAndOrganization(
        userId,
        orgId,
      );
      if (!membership || !membership.isActive) {
        throw new MembershipNotFoundError();
      }

      return this.deps.deviceAssignmentRepository.create({
        deviceId: hierarchy.id,
        userId,
        assignedBy: request.user!.id,
      });
    });

    await reply.status(201).send({ success: true, data: assignment });
  }

  async revokeDevice(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const { orgId, deviceId } = DeviceParamsSchema.parse(request.params);
    const { device, revoked } = await withOrgContextForOrg(this.deps.prisma, orgId, async () => {
      const found = await this.deps.deviceRepository.findByIdInOrganization(deviceId, orgId);
      if (!found) {
        throw new DeviceNotFoundError(deviceId);
      }

      await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'devices.manage', {
        type: 'DEVICE',
        organizationId: orgId,
        deviceId: found.id,
      });

      const updated = await this.deps.deviceRepository.revoke(found.id);
      await this.deps.auditLogger.log({
        action: 'DEVICE_REVOKED',
        actorId: request.user!.id,
        targetId: found.id,
        organizationId: orgId,
        source: 'WEB',
        severity: 'WARNING',
        correlationId: (request.headers['x-correlation-id'] as string) ?? null,
        ipAddress: request.ip,
        details: { hostname: found.hostname },
      });
      return { device: found, revoked: updated };
    });

    await this.deps.sessionCache.markDeviceRevoked(device.id);
    // Broadcast forced WebSocket disconnect across all API nodes
    await this.deps.redis
      .publish(
        RedisConnectionRegistry.getBroadcastChannel(),
        JSON.stringify({ type: 'session.revoke', deviceId: device.id, reason: 'DEVICE_REVOKED' }),
      )
      .catch(() => undefined);

    await reply.status(200).send({
      success: true,
      data: toPublicDeviceDto(revoked),
    });
  }

  async issueCommand(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const { orgId, deviceId } = DeviceParamsSchema.parse(request.params);
    const dto = IssueCommandBodySchema.parse(request.body);

    // T0F-C4: Explicitly reject UNSUPPORTED or UNSAFE_TO_ENABLE commands (never queue fake-success no-ops)
    const { dispatchable, spec } = isCommandDispatchable(dto.type);
    if (!dispatchable) {
      throw new AppError({
        code: 'UNSUPPORTED_CAPABILITY',
        message:
          spec?.limitationNote ??
          `Command '${dto.type}' is not supported or is disabled by safety policy.`,
        statusCode: 422,
        details: [
          {
            capability: dto.type,
            classification: spec?.classification ?? 'UNSUPPORTED',
            retryable: false,
          },
        ],
      });
    }

    const ttlSecs = dto.ttlSecs ?? env.AGENT_COMMAND_DEFAULT_TTL_SECS;
    const expiresAt = new Date(Date.now() + ttlSecs * 1000);

    const result = await withOrgContextForOrg(this.deps.prisma, orgId, async () => {
      const device = await this.deps.deviceRepository.findByIdInOrganization(deviceId, orgId);
      if (!device) {
        throw new DeviceNotFoundError(deviceId);
      }

      // Enforce hierarchical RBAC on exact DEVICE scope
      // T0G-SEC-002: Explicit DENY on requiredPermission MUST fail closed immediately and NEVER fall back!
      const requiredPerm = spec?.requiredPermission ?? 'devices.manage';
      const hasCommandsExec = await this.deps.hierarchicalAuth.canAccess(
        request.user!.id,
        requiredPerm,
        {
          type: 'DEVICE',
          organizationId: orgId,
          deviceId: device.id,
        },
      );
      if (!hasCommandsExec.allowed) {
        if (hasCommandsExec.reason.startsWith('EXPLICIT_')) {
          throw new ForbiddenError(
            `Access denied for '${requiredPerm}' on DEVICE scope (${hasCommandsExec.reason}).`,
          );
        }
        // Fallback to devices.manage ONLY when no explicit DENY matched (legacy ORG_ADMIN compat)
        await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'devices.manage', {
          type: 'DEVICE',
          organizationId: orgId,
          deviceId: device.id,
        });
      }

      // Idempotency key deduplication (T0G-SEC-003: prevent cross-device leak when reusing key on different device)
      if (dto.idempotencyKey) {
        const existing = await this.deps.prisma.deviceCommand.findUnique({
          where: {
            organizationId_idempotencyKey: {
              organizationId: orgId,
              idempotencyKey: dto.idempotencyKey,
            },
          },
        });
        if (existing) {
          if (existing.deviceId !== device.id) {
            throw new AppError({
              code: 'IDEMPOTENCY_KEY_CONFLICT',
              message:
                'This idempotencyKey is already bound to a command targeting a different device.',
              statusCode: 409,
            });
          }
          return { deduplicated: true as const, device, command: existing };
        }
      }

      // PostgreSQL is the durable source of truth — always persist BEFORE attempting Redis dispatch
      const created = await this.deps.prisma.deviceCommand.create({
        data: {
          organizationId: orgId,
          deviceId: device.id,
          issuedByUserId: request.user!.id,
          type: dto.type,
          payload: dto.payload as Prisma.InputJsonValue,
          status: CommandStatus.PENDING,
          idempotencyKey: dto.idempotencyKey ?? null,
          expiresAt,
        },
      });

      await this.deps.auditLogger.log({
        action: 'COMMAND_ISSUED',
        actorId: request.user!.id,
        targetId: device.id,
        organizationId: orgId,
        source: 'WEB',
        severity: spec?.auditSeverity ?? 'INFO',
        correlationId: (request.headers['x-correlation-id'] as string) ?? null,
        ipAddress: request.ip,
        details: { commandId: created.id, type: created.type },
      });

      return { deduplicated: false as const, device, command: created };
    });

    if (result.deduplicated) {
      await reply.status(200).send({ success: true, data: result.command });
      return;
    }

    const { device, command } = result;
    veyonixMetrics.commandsIssuedTotal.inc({ type: dto.type, status: 'PENDING' });

    const connectionRegistry = new RedisConnectionRegistry({ redis: this.deps.redis });
    const nodeAddress = await connectionRegistry.getAgentNode(device.id).catch(() => null);
    if (nodeAddress) {
      await this.deps.redis
        .publish(
          RedisConnectionRegistry.getNodeChannel(nodeAddress),
          JSON.stringify({
            type: 'command.dispatch',
            deviceId: device.id,
            payload: {
              commandId: command.id,
              type: command.type,
              payload: command.payload ?? {},
              expiresAt: command.expiresAt.toISOString(),
            },
          }),
        )
        .catch(() => undefined);
    } else {
      await dispatchAgentCommand({
        organizationId: orgId,
        deviceId: device.id,
        commandId: command.id,
        type: command.type,
        payload: command.payload,
      }).catch(() => undefined);
    }

    await reply.status(201).send({ success: true, data: command });
  }

  async listCommands(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const { orgId, deviceId } = DeviceParamsSchema.parse(request.params);
    const commands = await withOrgContextForOrg(this.deps.prisma, orgId, async () => {
      const device = await this.deps.deviceRepository.findByIdInOrganization(deviceId, orgId);
      if (!device) {
        throw new DeviceNotFoundError(deviceId);
      }

      await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'devices.read', {
        type: 'DEVICE',
        organizationId: orgId,
        deviceId: device.id,
      });

      return this.deps.prisma.deviceCommand.findMany({
        where: { organizationId: orgId, deviceId: device.id },
        orderBy: { createdAt: 'desc' },
        take: 100,
      });
    });

    await reply.status(200).send({ success: true, data: commands });
  }
}
