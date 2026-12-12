import * as crypto from 'node:crypto';
import type { FastifyRequest, FastifyReply } from 'fastify';
import type { PrismaClient, Prisma, PolicyTargetType } from '@/generated/prisma/client';
import { z } from 'zod';
import type { PrismaPolicyRepository } from '../../infrastructure/prisma/PrismaPolicyRepository';
import type { PrismaPolicyAssignmentRepository } from '../../infrastructure/prisma/PrismaPolicyAssignmentRepository';
import type { PrismaCompiledPolicyRepository } from '../../infrastructure/prisma/PrismaCompiledPolicyRepository';
import type { RedisPolicyCache } from '../../infrastructure/redis/RedisPolicyCache';
import type {
  PolicyCompilerService,
  ApplicablePolicy,
} from '../../domain/services/PolicyCompilerService';
import { TargetType } from '../../domain/entities/PolicyAssignment.entity';
import { PolicyNotFoundError } from '../../domain/errors/PolicyDomainError';
import type { IDeviceRepository } from '../../../devices/infrastructure/repositories/PrismaDeviceRepository';
import { DeviceNotFoundError } from '../../../devices/domain/errors/DeviceDomainError';
import type { IMembershipRepository } from '../../../organizations/domain/repositories/IMembershipRepository';
import {
  InsufficientPermissionsError,
  MembershipNotFoundError,
} from '../../../organizations/domain/errors/OrganizationDomainError';
import type { IAuditLogger } from '../../../identity/domain/services/IAuditLogger';

const PolicyIdParamsSchema = z.object({ id: z.string().uuid() });

const CreatePolicyBodySchema = z.object({
  name: z.string().min(2).max(200).trim(),
  description: z.string().max(1000).trim().optional().nullable(),
  category: z.string().min(2).max(100).trim().default('SECURITY'),
  status: z.enum(['DRAFT', 'ACTIVE', 'ARCHIVED']).optional().default('ACTIVE'),
  configuration: z.record(z.unknown()).default({}),
});

const UpdatePolicyBodySchema = z.object({
  name: z.string().min(2).max(200).trim().optional(),
  description: z.string().max(1000).trim().optional().nullable(),
  category: z.string().min(2).max(100).trim().optional(),
  status: z.enum(['DRAFT', 'ACTIVE', 'ARCHIVED']).optional(),
});

const CreatePolicyVersionBodySchema = z.object({
  configuration: z.record(z.unknown()),
});

const AssignPolicyBodySchema = z.object({
  targetType: z.enum(['TENANT', 'ORGANIZATION', 'SITE', 'GROUP', 'USER', 'DEVICE']),
  targetId: z.string().uuid(),
  priority: z.coerce.number().int().min(0).max(1000).optional().default(0),
});

function mapPrismaTargetType(targetType: PolicyTargetType): TargetType {
  switch (targetType) {
    case 'TENANT':
      return TargetType.GLOBAL;
    case 'ORGANIZATION':
      return TargetType.ORG;
    case 'SITE':
      return TargetType.SITE;
    case 'GROUP':
      return TargetType.GROUP;
    case 'USER':
      return TargetType.USER;
    case 'DEVICE':
      return TargetType.DEVICE;
  }
}

function stableJsonStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableJsonStringify(item)).join(',')}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
    a.localeCompare(b),
  );
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${stableJsonStringify(v)}`).join(',')}}`;
}

export interface AdminPolicyControllerDeps {
  prisma: PrismaClient;
  policyRepository: PrismaPolicyRepository;
  policyAssignmentRepository: PrismaPolicyAssignmentRepository;
  compiledPolicyRepository: PrismaCompiledPolicyRepository;
  redisPolicyCache: RedisPolicyCache;
  policyCompilerService: PolicyCompilerService;
  deviceRepository: IDeviceRepository;
  membershipRepository: IMembershipRepository;
  auditLogger: IAuditLogger;
}

export class AdminPolicyController {
  constructor(private readonly deps: AdminPolicyControllerDeps) {}

  private requireOrgId(request: FastifyRequest): string {
    if (!request.user?.organizationId) {
      throw new InsufficientPermissionsError('An active organization context is required.');
    }
    return request.user.organizationId;
  }

  private async compilePolicyForDevice(deviceId: string, organizationId: string): Promise<void> {
    const activeAssignment = await this.deps.prisma.deviceAssignment.findFirst({
      where: { deviceId, removedAt: null },
      orderBy: { assignedAt: 'desc' },
      select: { userId: true },
    });

    const assignments = await this.deps.policyAssignmentRepository.findApplicableForDevice(
      deviceId,
      organizationId,
      activeAssignment?.userId ?? null,
    );

    const applicable: ApplicablePolicy[] = [];
    for (const assignment of assignments) {
      const latestVersion = assignment.policy.versions[0];
      if (!latestVersion) continue;
      applicable.push({
        assignment: {
          id: assignment.id,
          policyId: assignment.policyId,
          targetType: mapPrismaTargetType(assignment.targetType),
          targetId: assignment.targetId,
          priority: assignment.priority,
          createdAt: assignment.createdAt,
        },
        version: {
          id: latestVersion.id,
          policyId: latestVersion.policyId,
          versionNumber: latestVersion.versionNumber,
          payload: (latestVersion.configuration as Record<string, unknown>) ?? {},
          createdBy: latestVersion.createdBy,
          createdAt: latestVersion.createdAt,
        },
      });
    }

    const compiledConfig = this.deps.policyCompilerService.compile(applicable);
    const canonical = stableJsonStringify(compiledConfig);
    const policyHash = crypto.createHash('sha256').update(canonical).digest('hex');

    const previous = await this.deps.compiledPolicyRepository.findByDeviceId(deviceId);
    const nextVersion = (previous?.version ?? 0) + 1;

    const saved = await this.deps.compiledPolicyRepository.create({
      deviceId,
      policyHash,
      configuration: compiledConfig as Prisma.InputJsonValue,
      version: nextVersion,
    });

    await this.deps.redisPolicyCache.setCompiledPolicy(deviceId, saved);
  }

  private async recompilePolicyTargets(policyId: string, organizationId: string): Promise<void> {
    const assignments = await this.deps.policyAssignmentRepository.findByPolicyId(policyId);
    const deviceIds = new Set<string>();

    for (const assignment of assignments) {
      if (assignment.targetType === 'DEVICE') {
        const device = await this.deps.deviceRepository.findByIdInOrganization(
          assignment.targetId,
          organizationId,
        );
        if (device) deviceIds.add(device.id);
      } else if (
        assignment.targetType === 'ORGANIZATION' &&
        assignment.targetId === organizationId
      ) {
        const orgDevices = await this.deps.deviceRepository.findByOrganizationId(organizationId);
        for (const d of orgDevices) deviceIds.add(d.id);
      } else if (assignment.targetType === 'USER') {
        const userAssignments = await this.deps.prisma.deviceAssignment.findMany({
          where: { userId: assignment.targetId, removedAt: null },
          select: { deviceId: true },
        });
        for (const ua of userAssignments) {
          const device = await this.deps.deviceRepository.findByIdInOrganization(
            ua.deviceId,
            organizationId,
          );
          if (device) deviceIds.add(device.id);
        }
      }
    }

    for (const deviceId of deviceIds) {
      await this.compilePolicyForDevice(deviceId, organizationId);
    }
  }

  async createPolicy(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const orgId = this.requireOrgId(request);
    const dto = CreatePolicyBodySchema.parse(request.body);

    const policy = await this.deps.policyRepository.createWithInitialVersion({
      organizationId: orgId,
      name: dto.name,
      description: dto.description ?? null,
      category: dto.category,
      status: dto.status,
      configuration: dto.configuration as Prisma.InputJsonValue,
      createdBy: request.user.id,
    });

    await this.deps.auditLogger.log({
      action: 'POLICY_CREATED',
      actorId: request.user.id,
      targetId: policy.id,
      organizationId: orgId,
      source: 'WEB',
      severity: 'INFO',
      correlationId: (request.headers['x-correlation-id'] as string) ?? null,
      ipAddress: request.ip,
      details: { name: policy.name, category: policy.category },
    });

    await reply.status(201).send({ success: true, data: policy });
  }

  async listPolicies(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const orgId = this.requireOrgId(request);
    const policies = await this.deps.policyRepository.findByOrganizationId(orgId);
    await reply.status(200).send({ success: true, data: policies });
  }

  async getPolicy(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const orgId = this.requireOrgId(request);
    const { id } = PolicyIdParamsSchema.parse(request.params);

    const policy = await this.deps.policyRepository.findByIdInOrganization(id, orgId);
    if (!policy) {
      throw new PolicyNotFoundError(id);
    }

    await reply.status(200).send({ success: true, data: policy });
  }

  async updatePolicy(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const orgId = this.requireOrgId(request);
    const { id } = PolicyIdParamsSchema.parse(request.params);
    const dto = UpdatePolicyBodySchema.parse(request.body);

    const existing = await this.deps.policyRepository.findByIdInOrganization(id, orgId);
    if (!existing) {
      throw new PolicyNotFoundError(id);
    }

    const updated = await this.deps.policyRepository.update(existing.id, {
      ...(dto.name !== undefined ? { name: dto.name } : {}),
      ...(dto.description !== undefined ? { description: dto.description } : {}),
      ...(dto.category !== undefined ? { category: dto.category } : {}),
      ...(dto.status !== undefined ? { status: dto.status } : {}),
    });

    await this.deps.auditLogger.log({
      action: 'POLICY_UPDATED',
      actorId: request.user.id,
      targetId: updated.id,
      organizationId: orgId,
      source: 'WEB',
      severity: 'INFO',
      correlationId: (request.headers['x-correlation-id'] as string) ?? null,
      ipAddress: request.ip,
      details: dto,
    });

    await this.recompilePolicyTargets(updated.id, orgId);

    await reply.status(200).send({ success: true, data: updated });
  }

  async createVersion(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const orgId = this.requireOrgId(request);
    const { id } = PolicyIdParamsSchema.parse(request.params);
    const dto = CreatePolicyVersionBodySchema.parse(request.body);

    const existing = await this.deps.policyRepository.findByIdInOrganization(id, orgId);
    if (!existing) {
      throw new PolicyNotFoundError(id);
    }

    const version = await this.deps.policyRepository.createVersion(
      existing.id,
      dto.configuration as Prisma.InputJsonValue,
      request.user.id,
    );

    await this.deps.auditLogger.log({
      action: 'POLICY_UPDATED',
      actorId: request.user.id,
      targetId: existing.id,
      organizationId: orgId,
      source: 'WEB',
      severity: 'INFO',
      correlationId: (request.headers['x-correlation-id'] as string) ?? null,
      ipAddress: request.ip,
      details: { versionNumber: version.versionNumber },
    });

    await this.recompilePolicyTargets(existing.id, orgId);

    await reply.status(201).send({ success: true, data: version });
  }

  async assignPolicy(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const orgId = this.requireOrgId(request);
    const { id } = PolicyIdParamsSchema.parse(request.params);
    const dto = AssignPolicyBodySchema.parse(request.body);

    const existing = await this.deps.policyRepository.findByIdInOrganization(id, orgId);
    if (!existing) {
      throw new PolicyNotFoundError(id);
    }

    // Enforce cross-tenant isolation on the target entity
    if (dto.targetType === 'ORGANIZATION' && dto.targetId !== orgId) {
      throw new InsufficientPermissionsError('Cannot assign a policy to another organization.');
    }
    if (dto.targetType === 'DEVICE') {
      const device = await this.deps.deviceRepository.findByIdInOrganization(dto.targetId, orgId);
      if (!device) {
        throw new DeviceNotFoundError(dto.targetId);
      }
    }
    if (dto.targetType === 'USER') {
      const membership = await this.deps.membershipRepository.findByUserAndOrganization(
        dto.targetId,
        orgId,
      );
      if (!membership || !membership.isActive) {
        throw new MembershipNotFoundError();
      }
    }

    const assignment = await this.deps.policyAssignmentRepository.create({
      policyId: existing.id,
      targetType: dto.targetType,
      targetId: dto.targetId,
      priority: dto.priority,
      assignedBy: request.user.id,
    });

    await this.deps.auditLogger.log({
      action: 'POLICY_ASSIGNED',
      actorId: request.user.id,
      targetId: existing.id,
      organizationId: orgId,
      source: 'WEB',
      severity: 'INFO',
      correlationId: (request.headers['x-correlation-id'] as string) ?? null,
      ipAddress: request.ip,
      details: { targetType: dto.targetType, targetId: dto.targetId, priority: dto.priority },
    });

    await this.recompilePolicyTargets(existing.id, orgId);

    await reply.status(201).send({ success: true, data: assignment });
  }

  async deletePolicy(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const orgId = this.requireOrgId(request);
    const { id } = PolicyIdParamsSchema.parse(request.params);

    const existing = await this.deps.policyRepository.findByIdInOrganization(id, orgId);
    if (!existing) {
      throw new PolicyNotFoundError(id);
    }

    await this.deps.policyRepository.delete(existing.id);

    await this.deps.auditLogger.log({
      action: 'POLICY_DELETED',
      actorId: request.user.id,
      targetId: existing.id,
      organizationId: orgId,
      source: 'WEB',
      severity: 'WARNING',
      correlationId: (request.headers['x-correlation-id'] as string) ?? null,
      ipAddress: request.ip,
      details: { name: existing.name },
    });

    await this.recompilePolicyTargets(existing.id, orgId);

    await reply.status(200).send({ success: true, data: { id: existing.id, deleted: true } });
  }
}
