import type { FastifyRequest, FastifyReply } from 'fastify';
import type { PrismaClient } from '@/generated/prisma/client';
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

const OrgIdParamSchema = z.object({ id: z.string().uuid() });

export interface OrganizationsControllerDeps {
  prisma: PrismaClient;
  roleRepository: IRoleRepository;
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
      const callerOrg = request.user.organizationId
        ? await this.deps.prisma.organization.findFirst({
            where: { id: request.user.organizationId, deletedAt: null },
            select: { tenantId: true },
          })
        : null;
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
    const result = await this.deps.createInvitationUseCase.execute(dto, {
      actorId: request.user.id,
      organizationId: id,
      correlationId: (request.headers['x-correlation-id'] as string) ?? null,
      ipAddress: request.ip,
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

    const dto = InviteUserSchema.parse(request.body);
    const { result } = await this.deps.inviteUserUseCase.execute(dto, {
      actorId: request.user.id,
      correlationId: (request.headers['x-correlation-id'] as string) ?? null,
      ipAddress: request.ip,
    });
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
    await this.deps.assignRoleUseCase.execute(dto.membershipId, dto.roleId, {
      actorId: request.user.id,
      organizationId: id,
      correlationId: (request.headers['x-correlation-id'] as string) ?? null,
      ipAddress: request.ip,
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
    const results = await this.deps.listOrganizationMembersUseCase.execute(dto);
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

    const devices = await this.deps.prisma.device.findMany({
      where: { organizationId: orgId, deletedAt: null },
      select: {
        id: true,
        hostname: true,
        status: true,
        lastSeenAt: true,
      },
    });

    const totalDevices = devices.length;
    const activeDevices = devices.filter((d) => d.status === 'ACTIVE').length;

    const auditLogs = await this.deps.prisma.auditLog.findMany({
      where: { organizationId: orgId },
      orderBy: { createdAt: 'desc' },
      take: 10,
    });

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
          policyViolations,
          blockedActions,
          totalMonitored: totalDevices,
        },
        devices: devices.map((d) => ({
          id: d.id,
          name: d.hostname,
          status: d.status.toLowerCase(),
          lastSeen: d.lastSeenAt ? d.lastSeenAt.toISOString() : null,
        })),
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
}
