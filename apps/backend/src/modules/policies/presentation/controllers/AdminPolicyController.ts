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
import {
  canonicalJsonStringify,
  computePolicyConfigurationHash,
} from '../../infrastructure/crypto/PolicyEnvelopeCrypto';
import {
  PolicySigningUnavailableError,
  type PolicySigningService,
} from '../../infrastructure/crypto/PolicySigningService';
import type {
  CompiledPolicyRollbackMetadata,
  PolicyRollbackAuthorization,
  SignedPolicyEnvelope,
} from '@veyonix/shared-types';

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

const RollbackPolicyBodySchema = z
  .object({
    targetVersionNumber: z.coerce.number().int().positive().optional(),
    targetVersionId: z.string().uuid().optional(),
    reason: z.string().trim().min(3, 'Rollback reason must be at least 3 characters.').max(1000),
    idempotencyKey: z.string().trim().min(8).max(128).optional(),
    // Accepted solely so forged client organizationId values are explicitly rejected with 403.
    organizationId: z.string().uuid().optional(),
  })
  .refine((data) => data.targetVersionNumber !== undefined || data.targetVersionId !== undefined, {
    message: 'Either targetVersionNumber or targetVersionId must be provided.',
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
  return canonicalJsonStringify(value);
}

interface RecompileRollbackContext {
  rollbackId: string;
  policyId: string;
  targetPolicyVersion: number;
  previousPolicyVersion: number;
  targetVersionId: string;
  reason: string;
  actorId: string;
  rolledBackAt: string;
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
  policySigningService?: PolicySigningService;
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
    rollbackContext?: RecompileRollbackContext,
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
      // Deterministic 64-bit per-device advisory lock (sorted by id above) serializes concurrent compiles (T0K-DB-010)
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${`device-policy:${dev.id}`}, 0))`;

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
      // T0K-DB-008: Skip inserting redundant identical compiled_policies rows when effective hash is unchanged
      // (NEVER skip during an explicit administrative rollback so monotonic sequence & rollback provenance advance).
      if (!rollbackContext && previous && previous.policyHash === policyHash) {
        compiledPolicies.push(previous);
        continue;
      }
      const nextSequence = (previous?.version ?? 0) + 1;
      const effectivePolicyVersion = rollbackContext
        ? rollbackContext.targetPolicyVersion
        : nextSequence;
      const rollbackMetadata: CompiledPolicyRollbackMetadata | null = rollbackContext
        ? {
            rollbackId: rollbackContext.rollbackId,
            policyId: rollbackContext.policyId,
            targetPolicyVersion: rollbackContext.targetPolicyVersion,
            previousPolicyVersion: rollbackContext.previousPolicyVersion,
            targetVersionId: rollbackContext.targetVersionId,
            reason: rollbackContext.reason,
            actorId: rollbackContext.actorId,
            rolledBackAt: rollbackContext.rolledBackAt,
          }
        : null;

      const saved = await this.deps.compiledPolicyRepository.create({
        deviceId: dev.id,
        organizationId: dev.organizationId,
        tenantId: dev.tenantId ?? tenantId,
        policyHash,
        payloadSha256: policyHash,
        configuration: compiledConfig as Prisma.InputJsonValue,
        version: nextSequence,
        effectivePolicyVersion,
        rollbackMetadata: rollbackMetadata
          ? (rollbackMetadata as unknown as Prisma.InputJsonValue)
          : undefined,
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

  /**
   * T0K-BE-003: Evaluates hierarchical `policies.read` visibility for a policy,
   * preventing scoped SITE/GROUP/DEVICE admins from reading sibling-scope or
   * org-wide policies and honoring explicit DENY overrides.
   */
  private async filterReadablePolicies<
    T extends {
      id: string;
      versions: Array<{ createdBy: string }>;
      assignments: Array<{ targetType: PolicyTargetType; targetId: string }>;
    },
  >(tx: Prisma.TransactionClient, userId: string, orgId: string, policies: T[]): Promise<T[]> {
    if (!this.deps.hierarchicalAuth || policies.length === 0) {
      return policies;
    }

    const summary = await this.deps.hierarchicalAuth.getUserScopeSummary(userId, orgId);
    if (summary.isSuperAdmin) {
      return policies;
    }
    if (!summary.membershipActive) {
      return [];
    }

    const orgDecision = this.deps.hierarchicalAuth.evaluateSummaryForTarget(
      summary,
      'policies.read',
      { type: 'ORGANIZATION', organizationId: orgId },
    );
    const hasScopedReadDenies = summary.scopedGrants.some(
      (g) =>
        g.effect === 'DENY' &&
        g.permissions.some((k) => k === 'policies.read' || k === 'policies.*'),
    );

    if (orgDecision.allowed && !hasScopedReadDenies) {
      return policies;
    }

    // Batch-resolve siteIds for any GROUP and DEVICE assignments referenced by these policies
    const allGroupIds = new Set<string>();
    const allDeviceIds = new Set<string>();
    for (const p of policies) {
      for (const a of p.assignments) {
        if (a.targetType === 'GROUP') allGroupIds.add(a.targetId);
        if (a.targetType === 'DEVICE') allDeviceIds.add(a.targetId);
      }
    }

    const [groups, devices, initialCreators] = await Promise.all([
      allGroupIds.size > 0
        ? tx.deviceGroup.findMany({
            where: { id: { in: Array.from(allGroupIds) }, organizationId: orgId, deletedAt: null },
            select: { id: true, siteId: true },
          })
        : Promise.resolve([]),
      allDeviceIds.size > 0
        ? tx.device.findMany({
            where: { id: { in: Array.from(allDeviceIds) }, organizationId: orgId, deletedAt: null },
            select: {
              id: true,
              siteId: true,
              groupMemberships: {
                where: { group: { deletedAt: null } },
                select: { groupId: true, group: { select: { siteId: true } } },
              },
            },
          })
        : Promise.resolve([]),
      tx.policyVersion.findMany({
        where: { policyId: { in: policies.map((p) => p.id) }, versionNumber: 1 },
        select: { policyId: true, createdBy: true },
      }),
    ]);

    const groupSiteById = new Map(groups.map((g) => [g.id, g.siteId]));
    const deviceById = new Map(devices.map((d) => [d.id, d]));
    const creatorByPolicyId = new Map(initialCreators.map((v) => [v.policyId, v.createdBy]));

    const visible: T[] = [];
    for (const policy of policies) {
      if (policy.assignments.length === 0) {
        if (orgDecision.allowed) {
          visible.push(policy);
          continue;
        }
        const creator =
          creatorByPolicyId.get(policy.id) ??
          policy.versions[policy.versions.length - 1]?.createdBy;
        if (creator && creator === userId) {
          visible.push(policy);
        }
        continue;
      }

      // Every assignment target on the policy must be readable by the caller (prevents sibling-scope & DENY leakage)
      let allAssignmentsReadable = true;
      for (const a of policy.assignments) {
        if (
          a.targetType === 'ORGANIZATION' ||
          a.targetType === 'TENANT' ||
          a.targetType === 'USER'
        ) {
          if (!orgDecision.allowed) {
            allAssignmentsReadable = false;
            break;
          }
        } else if (a.targetType === 'SITE') {
          const dec = this.deps.hierarchicalAuth.evaluateSummaryForTarget(
            summary,
            'policies.read',
            { type: 'SITE', organizationId: orgId, siteId: a.targetId },
          );
          if (!dec.allowed) {
            allAssignmentsReadable = false;
            break;
          }
        } else if (a.targetType === 'GROUP') {
          const dec = this.deps.hierarchicalAuth.evaluateSummaryForTarget(
            summary,
            'policies.read',
            {
              type: 'GROUP',
              organizationId: orgId,
              siteId: groupSiteById.get(a.targetId) ?? null,
              groupIds: [a.targetId],
            },
          );
          if (!dec.allowed) {
            allAssignmentsReadable = false;
            break;
          }
        } else if (a.targetType === 'DEVICE') {
          const dev = deviceById.get(a.targetId);
          const groupSiteIds = dev
            ? dev.groupMemberships
                .map((m) => m.group?.siteId ?? null)
                .filter((s): s is string => Boolean(s))
            : [];
          const dec = this.deps.hierarchicalAuth.evaluateSummaryForTarget(
            summary,
            'policies.read',
            {
              type: 'DEVICE',
              organizationId: orgId,
              deviceId: a.targetId,
              siteId: dev?.siteId ?? null,
              siteIds: groupSiteIds,
              groupIds: dev ? dev.groupMemberships.map((m) => m.groupId) : [],
            },
          );
          if (!dec.allowed) {
            allAssignmentsReadable = false;
            break;
          }
        }
      }
      if (allAssignmentsReadable) {
        visible.push(policy);
      }
    }

    return visible;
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
    const policies = await withOrgContextForOrg(this.deps.prisma, orgId, async (tx) => {
      const rows = await this.deps.policyRepository.findByOrganizationId(orgId);
      return this.filterReadablePolicies(tx, request.user!.id, orgId, rows);
    });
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

    const policy = await withOrgContextForOrg(this.deps.prisma, orgId, async (tx) => {
      const found = await this.deps.policyRepository.findByIdInOrganization(id, orgId);
      if (!found) {
        throw new PolicyNotFoundError(id);
      }
      const allowed = await this.filterReadablePolicies(tx, request.user!.id, orgId, [found]);
      if (allowed.length === 0) {
        throw new InsufficientPermissionsError(
          'You do not have permission to view this policy within your assigned scope.',
        );
      }
      return found;
    });

    await reply.status(200).send({ success: true, data: policy });
  }

  /**
   * T0G-SEC-005 & T0K-BE-003: Prevents SITE_ADMIN / GROUP_ADMIN callers from modifying,
   * versioning, assigning, or deleting policies that are assigned to ORGANIZATION/TENANT/USER
   * scopes, sibling sites/groups, or created by another administrator outside their scope.
   */
  private async assertCanMutatePolicy(
    tx: Prisma.TransactionClient,
    userId: string,
    orgId: string,
    policy: { id: string; createdBy?: string | null },
  ): Promise<void> {
    if (!this.deps.hierarchicalAuth) return;

    const summary = await this.deps.hierarchicalAuth.getUserScopeSummary(userId, orgId);
    const orgAllowed = this.deps.hierarchicalAuth.evaluateSummaryForTarget(
      summary,
      'policies.manage',
      {
        type: 'ORGANIZATION',
        organizationId: orgId,
      },
    );
    const hasScopedManageDenies = summary.scopedGrants.some(
      (g) =>
        g.effect === 'DENY' &&
        g.permissions.some((k) => k === 'policies.manage' || k === 'policies.*'),
    );
    if (orgAllowed.allowed && !hasScopedManageDenies) {
      return;
    }

    const activeAssignments = await tx.policyAssignment.findMany({
      where: { policyId: policy.id, organizationId: orgId },
      select: { targetType: true, targetId: true },
    });

    if (activeAssignments.length === 0) {
      if (orgAllowed.allowed || (policy.createdBy && policy.createdBy === userId)) {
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
        if (!orgAllowed.allowed) {
          throw new InsufficientPermissionsError(
            `Policy has a ${assignment.targetType}-level assignment outside your authorized scope.`,
          );
        }
        continue;
      }
      if (assignment.targetType === 'SITE') {
        const decision = this.deps.hierarchicalAuth.evaluateSummaryForTarget(
          summary,
          'policies.manage',
          { type: 'SITE', organizationId: orgId, siteId: assignment.targetId },
        );
        if (!decision.allowed) {
          throw new InsufficientPermissionsError(
            `Access denied for 'policies.manage' on SITE scope (${decision.reason}).`,
          );
        }
      } else if (assignment.targetType === 'GROUP') {
        const grp = await tx.deviceGroup.findFirst({
          where: { id: assignment.targetId, organizationId: orgId, deletedAt: null },
          select: { siteId: true },
        });
        const decision = this.deps.hierarchicalAuth.evaluateSummaryForTarget(
          summary,
          'policies.manage',
          {
            type: 'GROUP',
            organizationId: orgId,
            siteId: grp?.siteId ?? null,
            groupIds: [assignment.targetId],
          },
        );
        if (!decision.allowed) {
          throw new InsufficientPermissionsError(
            `Access denied for 'policies.manage' on GROUP scope (${decision.reason}).`,
          );
        }
      } else if (assignment.targetType === 'DEVICE') {
        const hierarchy = await this.deps.hierarchicalAuth.resolveDeviceHierarchy(
          orgId,
          assignment.targetId,
        );
        const decision = this.deps.hierarchicalAuth.evaluateSummaryForTarget(
          summary,
          'policies.manage',
          {
            type: 'DEVICE',
            organizationId: orgId,
            deviceId: assignment.targetId,
            siteId: hierarchy?.siteId ?? null,
            siteIds: hierarchy?.groupSiteIds ?? [],
            groupIds: hierarchy?.groupIds ?? [],
          },
        );
        if (!decision.allowed) {
          throw new InsufficientPermissionsError(
            `Access denied for 'policies.manage' on DEVICE scope (${decision.reason}).`,
          );
        }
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

  /**
   * POST /api/v1/policies/:id/rollback (DEF-021)
   *
   * Performs a non-destructive, transactionally safe, audited administrative rollback
   * to a historical policy version. Preserves monotonic anti-replay sequences, verifies
   * Ed25519 signing BEFORE PostgreSQL commit (zero partial writes on signing failure),
   * enforces idempotency keys, and records immutable rollback + audit entries.
   */
  async rollbackPolicy(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const orgId = this.requireOrgId(request);
    const { id } = PolicyIdParamsSchema.parse(request.params);
    const dto = RollbackPolicyBodySchema.parse(request.body);

    if (dto.organizationId && dto.organizationId !== orgId) {
      throw new InsufficientPermissionsError(
        'Cannot roll back a policy using a forged or mismatched organizationId.',
      );
    }

    const headerIdempotencyKey =
      typeof request.headers['idempotency-key'] === 'string'
        ? request.headers['idempotency-key'].trim()
        : undefined;
    if (
      headerIdempotencyKey !== undefined &&
      (headerIdempotencyKey.length < 8 || headerIdempotencyKey.length > 128)
    ) {
      throw new PolicyDomainError(
        'VALIDATION_ERROR',
        'Idempotency-Key header must be between 8 and 128 characters.',
        422,
      );
    }
    const idempotencyKey = dto.idempotencyKey ?? headerIdempotencyKey ?? null;

    if (!this.deps.policySigningService || !this.deps.policySigningService.isAvailable()) {
      throw new PolicySigningUnavailableError(
        'Policy signing service is unavailable; administrative rollback aborted without state mutation.',
      );
    }
    const signingService = this.deps.policySigningService;

    const txResult = await withOrgContextForOrg(this.deps.prisma, orgId, async (tx, rlsCtx) => {
      const existing = await tx.policy.findFirst({
        where: { id, organizationId: orgId, deletedAt: null },
        select: { id: true, name: true, organizationId: true, tenantId: true, status: true },
      });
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

      // Acquire the EXACT same advisory lock as createVersion() to prevent concurrent
      // policy update vs rollback sequence/version races.
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${`policy-version:${existing.id}`}, 0))`;

      // Resolve target historical policy version strictly inside this policy
      const targetVersion = await tx.policyVersion.findFirst({
        where: {
          policyId: existing.id,
          ...(dto.targetVersionId ? { id: dto.targetVersionId } : {}),
          ...(dto.targetVersionNumber !== undefined
            ? { versionNumber: dto.targetVersionNumber }
            : {}),
        },
      });
      if (!targetVersion) {
        throw new PolicyDomainError(
          'POLICY_VERSION_NOT_FOUND',
          'Target policy version was not found for this policy.',
          404,
        );
      }

      const requestHash = crypto
        .createHash('sha256')
        .update(
          canonicalJsonStringify({
            policyId: existing.id,
            targetVersionId: targetVersion.id,
            targetVersionNumber: targetVersion.versionNumber,
            reason: dto.reason,
          }),
        )
        .digest('hex');

      // Explicit idempotency replay / conflict check
      if (idempotencyKey) {
        const priorRollback = await tx.policyRollback.findUnique({
          where: {
            organizationId_idempotencyKey: {
              organizationId: orgId,
              idempotencyKey,
            },
          },
        });
        if (priorRollback) {
          if (priorRollback.requestHash !== requestHash) {
            throw new PolicyDomainError(
              'ROLLBACK_IDEMPOTENCY_CONFLICT',
              'Idempotency key was already used for a different rollback target or reason.',
              409,
            );
          }
          return {
            idempotentReplay: true as const,
            rollbackRecord: priorRollback,
            signedEnvelopes: [] as Array<{
              deviceId: string;
              sequence: number;
              policyVersion: number;
              policyHash: string;
              envelope: SignedPolicyEnvelope;
            }>,
            cacheBatch: { compiledPolicies: [], asyncDeviceIds: [], policyId: existing.id },
          };
        }
      }

      const latestVersion = await tx.policyVersion.findFirst({
        where: { policyId: existing.id },
        orderBy: { versionNumber: 'desc' },
      });
      if (!latestVersion) {
        throw new PolicyDomainError(
          'POLICY_VERSION_NOT_FOUND',
          'Policy has no existing version history to roll back from.',
          404,
        );
      }

      if (targetVersion.versionNumber >= latestVersion.versionNumber) {
        throw new PolicyDomainError(
          'INVALID_ROLLBACK_TARGET',
          `Rollback target version (${targetVersion.versionNumber}) must be strictly older than current version (${latestVersion.versionNumber}).`,
          400,
        );
      }

      const resultingVersionNumber = latestVersion.versionNumber + 1;
      const rollbackId = crypto.randomUUID();
      const rolledBackAt = new Date().toISOString();

      // Non-destructive rollback: append a new PolicyVersion copying the historical configuration
      const resultingVersion = await tx.policyVersion.create({
        data: {
          policyId: existing.id,
          versionNumber: resultingVersionNumber,
          configuration: targetVersion.configuration as Prisma.InputJsonValue,
          createdBy: request.user!.id,
          isRollback: true,
          rollbackFromVersionNumber: latestVersion.versionNumber,
          rollbackTargetVersionNumber: targetVersion.versionNumber,
          rollbackTargetVersionId: targetVersion.id,
          rollbackReason: dto.reason,
        },
      });

      await tx.policy.update({
        where: { id: existing.id },
        data: { updatedAt: new Date() },
      });

      const batch = await this.recompilePolicyTargetsInTx(
        tx,
        existing.id,
        orgId,
        rlsCtx.tenantId,
        undefined,
        {
          rollbackId,
          policyId: existing.id,
          targetPolicyVersion: targetVersion.versionNumber,
          previousPolicyVersion: latestVersion.versionNumber,
          targetVersionId: targetVersion.id,
          reason: dto.reason,
          actorId: request.user!.id,
          rolledBackAt,
        },
      );

      // Pre-commit cryptographic signing gate (DEF-021):
      // Sign all resulting compiled policies (or an org-scoped verification envelope when
      // 0 devices are currently assigned) INSIDE the transaction so any signing failure
      // aborts the entire PostgreSQL transaction with zero partial state changes.
      const signedEnvelopes: Array<{
        deviceId: string;
        sequence: number;
        policyVersion: number;
        policyHash: string;
        envelope: SignedPolicyEnvelope;
      }> = [];
      let envelopeKeyId: string | null = null;

      const rollbackAuth: PolicyRollbackAuthorization = {
        targetPolicyVersion: targetVersion.versionNumber,
        reason: dto.reason,
      };

      if (batch.compiledPolicies.length > 0) {
        for (const compiled of batch.compiledPolicies) {
          const configObj = (compiled.configuration ?? {}) as Record<string, unknown>;
          const compiledAtIso =
            compiled.compiledAt instanceof Date
              ? compiled.compiledAt.toISOString()
              : new Date(compiled.compiledAt).toISOString();
          const signed = signingService.signDevicePolicy({
            policyId: compiled.id,
            policyVersion: compiled.effectivePolicyVersion ?? targetVersion.versionNumber,
            sequence: compiled.version,
            organizationId: orgId,
            deviceId: compiled.deviceId,
            configuration: configObj,
            compiledAt: compiledAtIso,
            rollback: rollbackAuth,
          });
          envelopeKeyId = signed.envelope.keyId;
          signedEnvelopes.push({
            deviceId: compiled.deviceId,
            sequence: compiled.version,
            policyVersion: compiled.effectivePolicyVersion ?? targetVersion.versionNumber,
            policyHash: signed.policyHash,
            envelope: signed.envelope,
          });
        }
      } else {
        const targetConfig = (targetVersion.configuration ?? {}) as Record<string, unknown>;
        const orgSigned = signingService.signOrganizationPolicy({
          policyId: existing.id,
          policyVersion: targetVersion.versionNumber,
          sequence: resultingVersionNumber,
          organizationId: orgId,
          configuration: targetConfig,
          compiledAt: rolledBackAt,
          rollback: rollbackAuth,
        });
        envelopeKeyId = orgSigned.envelope.keyId;
      }

      if (!envelopeKeyId) {
        throw new PolicySigningUnavailableError();
      }

      const maxCompiledSequence = batch.compiledPolicies.reduce(
        (max, c) => Math.max(max, c.version),
        resultingVersionNumber,
      );
      const affectedDeviceCount = batch.compiledPolicies.length + batch.asyncDeviceIds.length;

      const rollbackRecord = await tx.policyRollback.create({
        data: {
          id: rollbackId,
          tenantId: rlsCtx.tenantId,
          organizationId: orgId,
          policyId: existing.id,
          actorId: request.user!.id,
          previousVersionNumber: latestVersion.versionNumber,
          targetVersionNumber: targetVersion.versionNumber,
          targetVersionId: targetVersion.id,
          resultingVersionNumber,
          resultingVersionId: resultingVersion.id,
          affectedDeviceCount,
          maxCompiledSequence,
          reason: dto.reason,
          idempotencyKey,
          requestHash,
          envelopeKeyId,
        },
      });

      const targetConfigHash = computePolicyConfigurationHash(
        (targetVersion.configuration ?? {}) as Record<string, unknown>,
      );

      await this.deps.auditLogger.log({
        action: 'POLICY_ROLLED_BACK',
        actorId: request.user!.id,
        targetId: existing.id,
        organizationId: orgId,
        source: 'WEB',
        severity: 'WARNING',
        correlationId: (request.headers['x-correlation-id'] as string) ?? null,
        ipAddress: request.ip,
        details: {
          rollbackId: rollbackRecord.id,
          policyId: existing.id,
          previousVersionNumber: latestVersion.versionNumber,
          targetVersionNumber: targetVersion.versionNumber,
          targetVersionId: targetVersion.id,
          resultingVersionNumber,
          resultingVersionId: resultingVersion.id,
          targetConfigurationSha256: targetConfigHash,
          affectedDeviceCount,
          maxCompiledSequence,
          envelopeKeyId,
          reason: dto.reason,
        },
      });

      return {
        idempotentReplay: false as const,
        rollbackRecord,
        signedEnvelopes,
        cacheBatch: batch,
      };
    });

    if (!txResult.idempotentReplay) {
      await this.publishPostCommitCache(orgId, txResult.cacheBatch);
    }

    const rec = txResult.rollbackRecord;
    await reply.status(txResult.idempotentReplay ? 200 : 201).send({
      success: true,
      data: {
        rollbackId: rec.id,
        idempotentReplay: txResult.idempotentReplay,
        policyId: rec.policyId,
        organizationId: rec.organizationId,
        actorId: rec.actorId,
        previousVersionNumber: rec.previousVersionNumber,
        targetVersionNumber: rec.targetVersionNumber,
        targetVersionId: rec.targetVersionId,
        resultingVersionNumber: rec.resultingVersionNumber,
        resultingVersionId: rec.resultingVersionId,
        reason: rec.reason,
        affectedDeviceCount: rec.affectedDeviceCount,
        maxCompiledSequence: rec.maxCompiledSequence,
        envelopeKeyId: rec.envelopeKeyId,
        signedEnvelopes: txResult.signedEnvelopes,
        createdAt: rec.createdAt.toISOString(),
      },
    });
  }

  /**
   * GET /api/v1/policies/:id/rollbacks (DEF-021)
   * Returns the immutable administrative rollback history for a policy in caller's org.
   */
  async listRollbacks(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const orgId = this.requireOrgId(request);
    const { id } = PolicyIdParamsSchema.parse(request.params);

    const rollbacks = await withOrgContextForOrg(this.deps.prisma, orgId, async (tx) => {
      const found = await this.deps.policyRepository.findByIdInOrganization(id, orgId);
      if (!found) {
        throw new PolicyNotFoundError(id);
      }
      const allowed = await this.filterReadablePolicies(tx, request.user!.id, orgId, [found]);
      if (allowed.length === 0) {
        throw new InsufficientPermissionsError(
          'You do not have permission to view rollback history for this policy within your assigned scope.',
        );
      }
      return tx.policyRollback.findMany({
        where: { policyId: found.id, organizationId: orgId },
        orderBy: { createdAt: 'desc' },
        take: 100,
      });
    });

    await reply.status(200).send({ success: true, data: rollbacks });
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

        // T0K-BE-003: Verify caller is authorized to mutate this policy BEFORE attaching a new scope
        // (closes T0G-SEC-005 bypass where a SITE_ADMIN hijacks an unassigned ORG_ADMIN policy).
        const initialVersion = await tx.policyVersion.findFirst({
          where: { policyId: existing.id },
          orderBy: { versionNumber: 'asc' },
          select: { createdBy: true },
        });
        await this.assertCanMutatePolicy(tx, request.user!.id, orgId, {
          id: existing.id,
          createdBy: initialVersion?.createdBy ?? null,
        });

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
