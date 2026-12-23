import * as crypto from 'node:crypto';
import type { FastifyRequest, FastifyReply } from 'fastify';
import type {
  CompiledPolicy,
  PrismaClient,
  Prisma,
  PolicyTargetType,
} from '@/generated/prisma/client';
import { z } from 'zod';
import { withOrgContextForOrg } from '@/bootstrap/prisma';
import { dispatchPolicySync } from '@/queues';
import type { PrismaPolicyRepository } from '../../infrastructure/prisma/PrismaPolicyRepository';
import type {
  PolicyAssignmentWithLatestVersion,
  PrismaPolicyAssignmentRepository,
} from '../../infrastructure/prisma/PrismaPolicyAssignmentRepository';
import type { PrismaCompiledPolicyRepository } from '../../infrastructure/prisma/PrismaCompiledPolicyRepository';
import type { RedisPolicyCache } from '../../infrastructure/redis/RedisPolicyCache';
import type {
  PolicyCompilerService,
  ApplicablePolicy,
} from '../../domain/services/PolicyCompilerService';
import { TargetType } from '../../domain/entities/PolicyAssignment.entity';
import { PolicyDomainError, PolicyNotFoundError } from '../../domain/errors/PolicyDomainError';
import type { IDeviceRepository } from '../../../devices/infrastructure/repositories/PrismaDeviceRepository';
import { DeviceNotFoundError } from '../../../devices/domain/errors/DeviceDomainError';
import type { IMembershipRepository } from '../../../organizations/domain/repositories/IMembershipRepository';
import {
  InsufficientPermissionsError,
  MembershipNotFoundError,
} from '../../../organizations/domain/errors/OrganizationDomainError';
import type { IAuditLogger } from '../../../identity/domain/services/IAuditLogger';
import type { HierarchicalAuthorizationService } from '../../../identity/application/services/HierarchicalAuthorizationService';

const MAX_SYNC_RECOMPILE_DEVICES = 100;

const PolicyIdParamsSchema = z.object({ id: z.string().uuid() });

const CreatePolicyBodySchema = z.object({
  name: z.string().min(2).max(200).trim(),
  description: z.string().max(1000).trim().optional().nullable(),
  category: z.string().min(2).max(100).trim().default('SECURITY'),
  status: z.enum(['DRAFT', 'ACTIVE', 'ARCHIVED']).optional().default('ACTIVE'),
  configuration: z.record(z.string(), z.unknown()).default({}),
});

const UpdatePolicyBodySchema = z.object({
  name: z.string().min(2).max(200).trim().optional(),
  description: z.string().max(1000).trim().optional().nullable(),
  category: z.string().min(2).max(100).trim().optional(),
  status: z.enum(['DRAFT', 'ACTIVE', 'ARCHIVED']).optional(),
});

const CreatePolicyVersionBodySchema = z.object({
  configuration: z.record(z.string(), z.unknown()),
});

const AssignPolicyBodySchema = z.object({
  targetType: z.enum(['TENANT', 'ORGANIZATION', 'SITE', 'GROUP', 'USER', 'DEVICE']),
  targetId: z.string().uuid(),
  priority: z.coerce.number().int().min(0).max(1000).optional().default(0),
  // Accepted solely so forged client organizationId values are explicitly rejected with 403.
  organizationId: z.string().uuid().optional(),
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

interface RecompileBatchResult {
  compiledPolicies: CompiledPolicy[];
  asyncDeviceIds: string[];
  policyId: string;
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
  hierarchicalAuth?: HierarchicalAuthorizationService;
}

export class AdminPolicyController {
  constructor(private readonly deps: AdminPolicyControllerDeps) {}

  private requireOrgId(request: FastifyRequest): string {
    if (!request.user?.organizationId) {
      throw new InsufficientPermissionsError('An active organization context is required.');
    }
    return request.user.organizationId;
  }

  private assignmentMatchesDevice(
    assignment: PolicyAssignmentWithLatestVersion,
    device: {
      id: string;
      organizationId: string;
      tenantId: string | null;
      siteId: string | null;
      groupIds: Set<string>;
      assignedUserId: string | null;
    },
  ): boolean {
    switch (assignment.targetType) {
      case 'TENANT':
        return device.tenantId !== null && assignment.targetId === device.tenantId;
      case 'ORGANIZATION':
        return assignment.targetId === device.organizationId;
      case 'SITE':
        return device.siteId !== null && assignment.targetId === device.siteId;
      case 'GROUP':
        return device.groupIds.has(assignment.targetId);
      case 'USER':
        return device.assignedUserId !== null && assignment.targetId === device.assignedUserId;
      case 'DEVICE':
        return assignment.targetId === device.id;
    }
  }

  /**
   * Resolves and compiles affected devices for ALL 6 target types (TENANT, ORGANIZATION,
   * SITE, GROUP, USER, DEVICE) inside the active RLS transaction WITHOUT touching Redis.
   * Cache updates happen strictly AFTER the PostgreSQL transaction commits.
   */
  private async recompilePolicyTargetsInTx(
    tx: Prisma.TransactionClient,
    policyId: string,
    organizationId: string,
    tenantId: string,
    extraTarget?: { targetType: PolicyTargetType; targetId: string },
  ): Promise<RecompileBatchResult> {
    const policyAssignments = await tx.policyAssignment.findMany({
      where: { policyId, organizationId },
      select: { targetType: true, targetId: true },
    });
    const targets = extraTarget ? [...policyAssignments, extraTarget] : policyAssignments;
    if (targets.length === 0) {
      return { compiledPolicies: [], asyncDeviceIds: [], policyId };
    }

    const deviceOrFilters: Prisma.DeviceWhereInput[] = [];
    let matchesWholeOrg = false;
    const siteIds = new Set<string>();
    const groupIds = new Set<string>();
    const userIds = new Set<string>();
    const directDeviceIds = new Set<string>();

    for (const target of targets) {
      switch (target.targetType) {
        case 'ORGANIZATION':
          if (target.targetId === organizationId) {
            matchesWholeOrg = true;
          }
          break;
        case 'TENANT':
          if (target.targetId === tenantId) {
            matchesWholeOrg = true;
          }
          break;
        case 'SITE':
          siteIds.add(target.targetId);
          break;
        case 'GROUP':
          groupIds.add(target.targetId);
          break;
        case 'USER':
          userIds.add(target.targetId);
          break;
        case 'DEVICE':
          directDeviceIds.add(target.targetId);
          break;
      }
    }

    if (!matchesWholeOrg) {
      if (directDeviceIds.size > 0) {
        deviceOrFilters.push({ id: { in: Array.from(directDeviceIds) } });
      }
      if (siteIds.size > 0) {
        deviceOrFilters.push({ siteId: { in: Array.from(siteIds) } });
      }
      if (groupIds.size > 0) {
        deviceOrFilters.push({
          groupMemberships: { some: { groupId: { in: Array.from(groupIds) } } },
        });
      }
      if (userIds.size > 0) {
        deviceOrFilters.push({
          assignments: { some: { userId: { in: Array.from(userIds) }, removedAt: null } },
        });
      }
      if (deviceOrFilters.length === 0) {
        return { compiledPolicies: [], asyncDeviceIds: [], policyId };
      }
    }

    // Single set-based query for all affected devices (zero N+1)
    const targetDevices = await tx.device.findMany({
      where: {
        organizationId,
        deletedAt: null,
        ...(matchesWholeOrg ? {} : { OR: deviceOrFilters }),
      },
      orderBy: { id: 'asc' },
      select: {
        id: true,
        organizationId: true,
        tenantId: true,
        siteId: true,
        groupMemberships: { select: { groupId: true } },
        assignments: {
          where: { removedAt: null },
          orderBy: { assignedAt: 'desc' },
          take: 1,
          select: { userId: true },
        },
      },
    });

    if (targetDevices.length === 0) {
      return { compiledPolicies: [], asyncDeviceIds: [], policyId };
    }

    // Large fleets offload to BullMQ policy-sync worker after DB commit
    if (targetDevices.length > MAX_SYNC_RECOMPILE_DEVICES) {
      return {
        compiledPolicies: [],
        asyncDeviceIds: targetDevices.map((d) => d.id),
        policyId,
      };
    }

    // Single bulk query for all active org policy assignments + latest version (zero N+1)
    const allActiveAssignments =
      await this.deps.policyAssignmentRepository.findAllActiveForOrganization(organizationId);

    const compiledPolicies: CompiledPolicy[] = [];

    for (const dev of targetDevices) {
      // Deterministic per-device advisory lock (sorted by id above) serializes concurrent compiles
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${dev.id}))`;

      const devScope = {
        id: dev.id,
        organizationId: dev.organizationId,
        tenantId: dev.tenantId ?? tenantId,
        siteId: dev.siteId,
        groupIds: new Set(dev.groupMemberships.map((m) => m.groupId)),
        assignedUserId: dev.assignments[0]?.userId ?? null,
      };

      const applicable: ApplicablePolicy[] = [];
      for (const assignment of allActiveAssignments) {
        if (!this.assignmentMatchesDevice(assignment, devScope)) continue;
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

      const previous = await this.deps.compiledPolicyRepository.findByDeviceId(dev.id);
      const nextVersion = (previous?.version ?? 0) + 1;

      const saved = await this.deps.compiledPolicyRepository.create({
        deviceId: dev.id,
        organizationId: dev.organizationId,
        tenantId: dev.tenantId ?? tenantId,
        policyHash,
        payloadSha256: policyHash,
        configuration: compiledConfig as Prisma.InputJsonValue,
        version: nextVersion,
      });

      compiledPolicies.push(saved);
    }

    return { compiledPolicies, asyncDeviceIds: [], policyId };
  }

  /**
   * Publishes compiled policies to Redis ONLY AFTER the PostgreSQL transaction has committed.
   * Uses atomic version-monotonic Lua script so older compilations cannot roll back newer versions.
   */
  private async publishPostCommitCache(
    organizationId: string,
    batch: RecompileBatchResult,
  ): Promise<void> {
    for (const compiled of batch.compiledPolicies) {
      try {
        await this.deps.redisPolicyCache.setCompiledPolicyIfNewer(compiled.deviceId, compiled);
      } catch {
        // Safe degradation: invalidate stale cache entry so agent reads authoritative PostgreSQL row
        await this.deps.redisPolicyCache.invalidate(compiled.deviceId).catch(() => undefined);
      }
    }

    for (const deviceId of batch.asyncDeviceIds) {
      await this.deps.redisPolicyCache.invalidate(deviceId).catch(() => undefined);
      await dispatchPolicySync({
        organizationId,
        deviceId,
        policyIds: [batch.policyId],
        reason: 'POLICY_UPDATED',
      }).catch(() => undefined);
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

    const policy = await withOrgContextForOrg(this.deps.prisma, orgId, async () => {
      const created = await this.deps.policyRepository.createWithInitialVersion({
        organizationId: orgId,
        name: dto.name,
        description: dto.description ?? null,
        category: dto.category,
        status: dto.status,
        configuration: dto.configuration as Prisma.InputJsonValue,
        createdBy: request.user!.id,
      });

      await this.deps.auditLogger.log({
        action: 'POLICY_CREATED',
        actorId: request.user!.id,
        targetId: created.id,
        organizationId: orgId,
        source: 'WEB',
        severity: 'INFO',
        correlationId: (request.headers['x-correlation-id'] as string) ?? null,
        ipAddress: request.ip,
        details: { name: created.name, category: created.category },
      });

      return created;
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
    const policies = await withOrgContextForOrg(this.deps.prisma, orgId, () =>
      this.deps.policyRepository.findByOrganizationId(orgId),
    );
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

    const policy = await withOrgContextForOrg(this.deps.prisma, orgId, () =>
      this.deps.policyRepository.findByIdInOrganization(id, orgId),
    );
    if (!policy) {
      throw new PolicyNotFoundError(id);
    }

    await reply.status(200).send({ success: true, data: policy });
  }

  /**
   * T0G-SEC-005: Prevents SITE_ADMIN / GROUP_ADMIN callers from modifying, versioning,
   * or deleting policies that are assigned to ORGANIZATION/TENANT/USER scopes, sibling
   * sites/groups, or created by another administrator outside their scope.
   */
  private async assertCanMutatePolicy(
    tx: Prisma.TransactionClient,
    userId: string,
    orgId: string,
    policy: { id: string; createdBy?: string | null },
  ): Promise<void> {
    if (!this.deps.hierarchicalAuth) return;

    const orgAllowed = await this.deps.hierarchicalAuth.canAccess(userId, 'policies.manage', {
      type: 'ORGANIZATION',
      organizationId: orgId,
    });
    if (orgAllowed.allowed) {
      return;
    }

    const activeAssignments = await tx.policyAssignment.findMany({
      where: { policyId: policy.id, organizationId: orgId },
      select: { targetType: true, targetId: true },
    });

    if (activeAssignments.length === 0) {
      if (policy.createdBy && policy.createdBy === userId) {
        return;
      }
      throw new InsufficientPermissionsError(
        'Only an organization-scoped administrator or the policy creator may modify an unassigned policy.',
      );
    }

    for (const assignment of activeAssignments) {
      if (
        assignment.targetType === 'ORGANIZATION' ||
        assignment.targetType === 'TENANT' ||
        assignment.targetType === 'USER'
      ) {
        throw new InsufficientPermissionsError(
          `Policy has a ${assignment.targetType}-level assignment outside your authorized scope.`,
        );
      }
      if (assignment.targetType === 'SITE') {
        await this.deps.hierarchicalAuth.assertAccess(userId, 'policies.manage', {
          type: 'SITE',
          organizationId: orgId,
          siteId: assignment.targetId,
        });
      } else if (assignment.targetType === 'GROUP') {
        await this.deps.hierarchicalAuth.assertAccess(userId, 'policies.manage', {
          type: 'GROUP',
          organizationId: orgId,
          groupId: assignment.targetId,
        });
      } else if (assignment.targetType === 'DEVICE') {
        await this.deps.hierarchicalAuth.assertAccess(userId, 'policies.manage', {
          type: 'DEVICE',
          organizationId: orgId,
          deviceId: assignment.targetId,
        });
      }
    }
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

    const { updated, cacheBatch } = await withOrgContextForOrg(
      this.deps.prisma,
      orgId,
      async (tx, rlsCtx) => {
        const existing = await this.deps.policyRepository.findByIdInOrganization(id, orgId);
        if (!existing) {
          throw new PolicyNotFoundError(id);
        }
        const initialVersion = await tx.policyVersion.findFirst({
          where: { policyId: existing.id },
          orderBy: { versionNumber: 'asc' },
          select: { createdBy: true },
        });
        await this.assertCanMutatePolicy(tx, request.user!.id, orgId, {
          id: existing.id,
          createdBy: initialVersion?.createdBy ?? null,
        });

        const next = await this.deps.policyRepository.update(existing.id, {
          ...(dto.name !== undefined ? { name: dto.name } : {}),
          ...(dto.description !== undefined ? { description: dto.description } : {}),
          ...(dto.category !== undefined ? { category: dto.category } : {}),
          ...(dto.status !== undefined ? { status: dto.status } : {}),
        });

        await this.deps.auditLogger.log({
          action: 'POLICY_UPDATED',
          actorId: request.user!.id,
          targetId: next.id,
          organizationId: orgId,
          source: 'WEB',
          severity: 'INFO',
          correlationId: (request.headers['x-correlation-id'] as string) ?? null,
          ipAddress: request.ip,
          details: dto,
        });

        const batch = await this.recompilePolicyTargetsInTx(tx, next.id, orgId, rlsCtx.tenantId);
        return { updated: next, cacheBatch: batch };
      },
    );

    // DEF-020: Publish cache strictly AFTER DB transaction commits
    await this.publishPostCommitCache(orgId, cacheBatch);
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

    const { version, cacheBatch } = await withOrgContextForOrg(
      this.deps.prisma,
      orgId,
      async (tx, rlsCtx) => {
        const existing = await this.deps.policyRepository.findByIdInOrganization(id, orgId);
        if (!existing) {
          throw new PolicyNotFoundError(id);
        }
        const initialVersion = await tx.policyVersion.findFirst({
          where: { policyId: existing.id },
          orderBy: { versionNumber: 'asc' },
          select: { createdBy: true },
        });
        await this.assertCanMutatePolicy(tx, request.user!.id, orgId, {
          id: existing.id,
          createdBy: initialVersion?.createdBy ?? null,
        });

        // DEF-020: Serialize concurrent version creations for the same policy
        // so sequential versionNumber increments never race into HTTP 409 collisions.
        await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${`policy-version:${existing.id}`}, 0))`;

        const createdVersion = await this.deps.policyRepository.createVersion(
          existing.id,
          dto.configuration as Prisma.InputJsonValue,
          request.user!.id,
        );

        await this.deps.auditLogger.log({
          action: 'POLICY_UPDATED',
          actorId: request.user!.id,
          targetId: existing.id,
          organizationId: orgId,
          source: 'WEB',
          severity: 'INFO',
          correlationId: (request.headers['x-correlation-id'] as string) ?? null,
          ipAddress: request.ip,
          details: { versionNumber: createdVersion.versionNumber },
        });

        const batch = await this.recompilePolicyTargetsInTx(
          tx,
          existing.id,
          orgId,
          rlsCtx.tenantId,
        );
        return { version: createdVersion, cacheBatch: batch };
      },
    );

    await this.publishPostCommitCache(orgId, cacheBatch);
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

    if (dto.organizationId && dto.organizationId !== orgId) {
      throw new InsufficientPermissionsError(
        'Cannot assign a policy using a forged or mismatched organizationId.',
      );
    }

    const { assignment, cacheBatch } = await withOrgContextForOrg(
      this.deps.prisma,
      orgId,
      async (tx, rlsCtx) => {
        const existing = await tx.policy.findFirst({
          where: { id, organizationId: orgId, deletedAt: null },
          select: { id: true, organizationId: true, tenantId: true },
        });
        if (!existing) {
          throw new PolicyNotFoundError(id);
        }

        switch (dto.targetType) {
          case 'ORGANIZATION': {
            if (dto.targetId !== orgId) {
              throw new InsufficientPermissionsError(
                'Cannot assign a policy to another organization.',
              );
            }
            if (this.deps.hierarchicalAuth) {
              await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'policies.manage', {
                type: 'ORGANIZATION',
                organizationId: orgId,
              });
            }
            break;
          }
          case 'TENANT': {
            if (dto.targetId !== rlsCtx.tenantId) {
              throw new InsufficientPermissionsError('Cannot assign a policy to another tenant.');
            }
            if (this.deps.hierarchicalAuth) {
              await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'policies.manage', {
                type: 'ORGANIZATION',
                organizationId: orgId,
              });
            }
            break;
          }
          case 'SITE': {
            const site = await tx.site.findFirst({
              where: { id: dto.targetId, organizationId: orgId, deletedAt: null },
              select: { id: true },
            });
            if (!site) {
              throw new PolicyDomainError(
                'POLICY_TARGET_NOT_FOUND',
                `Target site '${dto.targetId}' was not found in this organization.`,
                404,
              );
            }
            if (this.deps.hierarchicalAuth) {
              await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'policies.manage', {
                type: 'SITE',
                organizationId: orgId,
                siteId: site.id,
              });
            }
            break;
          }
          case 'GROUP': {
            const group = await tx.deviceGroup.findFirst({
              where: { id: dto.targetId, organizationId: orgId, deletedAt: null },
              select: { id: true, siteId: true },
            });
            if (!group) {
              throw new PolicyDomainError(
                'POLICY_TARGET_NOT_FOUND',
                `Target device group '${dto.targetId}' was not found in this organization.`,
                404,
              );
            }
            if (group.siteId) {
              const groupSite = await tx.site.findFirst({
                where: { id: group.siteId, organizationId: orgId, deletedAt: null },
                select: { id: true },
              });
              if (!groupSite) {
                throw new PolicyDomainError(
                  'POLICY_TARGET_INVALID',
                  'Target device group references an invalid or cross-organization site.',
                  403,
                );
              }
            }
            if (this.deps.hierarchicalAuth) {
              await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'policies.manage', {
                type: 'GROUP',
                organizationId: orgId,
                groupId: group.id,
                siteId: group.siteId,
              });
            }
            break;
          }
          case 'DEVICE': {
            const device = await tx.device.findFirst({
              where: { id: dto.targetId, organizationId: orgId, deletedAt: null },
              select: { id: true, siteId: true },
            });
            if (!device) {
              throw new DeviceNotFoundError(dto.targetId);
            }
            if (device.siteId) {
              const devSite = await tx.site.findFirst({
                where: { id: device.siteId, organizationId: orgId, deletedAt: null },
                select: { id: true },
              });
              if (!devSite) {
                throw new PolicyDomainError(
                  'POLICY_TARGET_INVALID',
                  'Target device references an invalid or cross-organization site.',
                  403,
                );
              }
            }
            if (this.deps.hierarchicalAuth) {
              await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'policies.manage', {
                type: 'DEVICE',
                organizationId: orgId,
                deviceId: device.id,
              });
            }
            break;
          }
          case 'USER': {
            const membership = await tx.organizationMembership.findUnique({
              where: { userId_organizationId: { userId: dto.targetId, organizationId: orgId } },
              select: { isActive: true },
            });
            if (!membership || !membership.isActive) {
              throw new MembershipNotFoundError();
            }
            if (this.deps.hierarchicalAuth) {
              await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'policies.manage', {
                type: 'ORGANIZATION',
                organizationId: orgId,
              });
            }
            break;
          }
        }

        const createdAssignment = await tx.policyAssignment.create({
          data: {
            tenantId: rlsCtx.tenantId,
            organizationId: orgId,
            policyId: existing.id,
            targetType: dto.targetType,
            targetId: dto.targetId,
            priority: dto.priority,
            assignedBy: request.user!.id,
          },
        });

        await this.deps.auditLogger.log({
          action: 'POLICY_ASSIGNED',
          actorId: request.user!.id,
          targetId: id,
          organizationId: orgId,
          source: 'WEB',
          severity: 'INFO',
          correlationId: (request.headers['x-correlation-id'] as string) ?? null,
          ipAddress: request.ip,
          details: { targetType: dto.targetType, targetId: dto.targetId, priority: dto.priority },
        });

        const batch = await this.recompilePolicyTargetsInTx(tx, id, orgId, rlsCtx.tenantId, {
          targetType: dto.targetType,
          targetId: dto.targetId,
        });
        return { assignment: createdAssignment, cacheBatch: batch };
      },
    );

    await this.publishPostCommitCache(orgId, cacheBatch);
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

    const { deletedId, cacheBatch } = await withOrgContextForOrg(
      this.deps.prisma,
      orgId,
      async (tx, rlsCtx) => {
        const existing = await this.deps.policyRepository.findByIdInOrganization(id, orgId);
        if (!existing) {
          throw new PolicyNotFoundError(id);
        }
        const initialVersion = await tx.policyVersion.findFirst({
          where: { policyId: existing.id },
          orderBy: { versionNumber: 'asc' },
          select: { createdBy: true },
        });
        await this.assertCanMutatePolicy(tx, request.user!.id, orgId, {
          id: existing.id,
          createdBy: initialVersion?.createdBy ?? null,
        });

        await this.deps.policyRepository.delete(existing.id);

        await this.deps.auditLogger.log({
          action: 'POLICY_DELETED',
          actorId: request.user!.id,
          targetId: existing.id,
          organizationId: orgId,
          source: 'WEB',
          severity: 'WARNING',
          correlationId: (request.headers['x-correlation-id'] as string) ?? null,
          ipAddress: request.ip,
          details: { name: existing.name },
        });

        const batch = await this.recompilePolicyTargetsInTx(
          tx,
          existing.id,
          orgId,
          rlsCtx.tenantId,
        );
        return { deletedId: existing.id, cacheBatch: batch };
      },
    );

    await this.publishPostCommitCache(orgId, cacheBatch);
    await reply.status(200).send({ success: true, data: { id: deletedId, deleted: true } });
  }

  /**
   * POST /api/v1/policies/preview
   * Compiles the real effective policy for a target device (without mutating DB/cache)
   * so admins can preview effective rules before publishing or assigning.
   */
  async previewDevicePolicy(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const orgId = this.requireOrgId(request);
    const { deviceId } = z.object({ deviceId: z.string().uuid() }).parse(request.body);

    const preview = await withOrgContextForOrg(this.deps.prisma, orgId, async (tx, rlsCtx) => {
      const dev = await tx.device.findFirst({
        where: { id: deviceId, organizationId: orgId, deletedAt: null },
        select: {
          id: true,
          hostname: true,
          organizationId: true,
          tenantId: true,
          siteId: true,
          lastPolicyHash: true,
          groupMemberships: { select: { groupId: true } },
          assignments: {
            where: { removedAt: null },
            orderBy: { assignedAt: 'desc' },
            take: 1,
            select: { userId: true },
          },
        },
      });
      if (!dev) {
        throw new DeviceNotFoundError(deviceId);
      }

      if (this.deps.hierarchicalAuth) {
        await this.deps.hierarchicalAuth.assertAccess(request.user!.id, 'policies.read', {
          type: 'DEVICE',
          organizationId: orgId,
          deviceId: dev.id,
          siteId: dev.siteId,
          groupIds: dev.groupMemberships.map((m) => m.groupId),
        });
      }

      const allActiveAssignments =
        await this.deps.policyAssignmentRepository.findAllActiveForOrganization(orgId);
      const devScope = {
        id: dev.id,
        organizationId: dev.organizationId,
        tenantId: dev.tenantId ?? rlsCtx.tenantId,
        siteId: dev.siteId,
        groupIds: new Set(dev.groupMemberships.map((m) => m.groupId)),
        assignedUserId: dev.assignments[0]?.userId ?? null,
      };

      const applicable: ApplicablePolicy[] = [];
      const matchedPolicyIds: string[] = [];
      for (const assignment of allActiveAssignments) {
        if (!this.assignmentMatchesDevice(assignment, devScope)) continue;
        const latestVersion = assignment.policy.versions[0];
        if (!latestVersion) continue;
        matchedPolicyIds.push(assignment.policyId);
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

      return {
        deviceId: dev.id,
        hostname: dev.hostname,
        matchedPoliciesCount: applicable.length,
        matchedPolicyIds,
        policyHash,
        inSyncWithAgent: Boolean(dev.lastPolicyHash) && dev.lastPolicyHash === policyHash,
        compiledConfiguration: compiledConfig,
      };
    });

    await reply.status(200).send({ success: true, data: preview });
  }
}
