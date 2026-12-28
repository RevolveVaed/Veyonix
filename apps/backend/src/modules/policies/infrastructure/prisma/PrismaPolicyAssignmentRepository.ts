import type {
  PrismaClient,
  PolicyAssignment,
  PolicyTargetType,
  PolicyVersion,
} from '@/generated/prisma/client';

export type PolicyAssignmentWithLatestVersion = PolicyAssignment & {
  policy: {
    id: string;
    organizationId: string;
    status: string;
    deletedAt: Date | null;
    versions: PolicyVersion[];
  };
};

export interface DevicePolicyScope {
  deviceId: string;
  organizationId: string;
  tenantId?: string | null;
  siteId?: string | null;
  groupIds?: string[];
  assignedUserId?: string | null;
}

export class PrismaPolicyAssignmentRepository {
  constructor(private readonly prisma: PrismaClient) {}

  async create(data: Omit<PolicyAssignment, 'id' | 'createdAt'>): Promise<PolicyAssignment> {
    return this.prisma.policyAssignment.create({ data });
  }

  async findByPolicyId(policyId: string): Promise<PolicyAssignment[]> {
    return this.prisma.policyAssignment.findMany({ where: { policyId } });
  }

  async findByTarget(targetType: PolicyTargetType, targetId: string): Promise<PolicyAssignment[]> {
    return this.prisma.policyAssignment.findMany({ where: { targetType, targetId } });
  }

  /**
   * Loads all active policy assignments and their latest versions for an organization
   * in a single query (eliminates N+1 recompilation queries — DEF-020).
   */
  async findAllActiveForOrganization(
    organizationId: string,
  ): Promise<PolicyAssignmentWithLatestVersion[]> {
    return this.prisma.policyAssignment.findMany({
      where: {
        organizationId,
        policy: {
          organizationId,
          deletedAt: null,
          status: 'ACTIVE',
        },
      },
      include: {
        policy: {
          select: {
            id: true,
            organizationId: true,
            status: true,
            deletedAt: true,
            versions: {
              orderBy: { versionNumber: 'desc' },
              take: 1,
            },
          },
        },
      },
    });
  }

  /**
   * Finds all active policy assignments scoped strictly to `organizationId`
   * applicable to a device across ALL 6 hierarchy target types:
   * TENANT, ORGANIZATION, SITE, GROUP, USER, DEVICE.
   */
  async findApplicableForDevice(
    deviceId: string,
    organizationId: string,
    assignedUserId?: string | null,
    scope?: Omit<DevicePolicyScope, 'deviceId' | 'organizationId' | 'assignedUserId'>,
  ): Promise<PolicyAssignmentWithLatestVersion[]> {
    const targetOrClauses: Array<{
      targetType: PolicyTargetType;
      targetId: string | { in: string[] };
    }> = [
      { targetType: 'ORGANIZATION', targetId: organizationId },
      { targetType: 'DEVICE', targetId: deviceId },
    ];
    if (scope?.tenantId) {
      targetOrClauses.push({ targetType: 'TENANT', targetId: scope.tenantId });
    }
    if (scope?.siteId) {
      targetOrClauses.push({ targetType: 'SITE', targetId: scope.siteId });
    }
    if (scope?.groupIds && scope.groupIds.length > 0) {
      targetOrClauses.push({ targetType: 'GROUP', targetId: { in: scope.groupIds } });
    }
    if (assignedUserId) {
      targetOrClauses.push({ targetType: 'USER', targetId: assignedUserId });
    }

    return this.prisma.policyAssignment.findMany({
      where: {
        OR: targetOrClauses.map((clause) =>
          typeof clause.targetId === 'string'
            ? { targetType: clause.targetType, targetId: clause.targetId }
            : { targetType: clause.targetType, targetId: clause.targetId },
        ),
        policy: {
          organizationId,
          deletedAt: null,
          status: 'ACTIVE',
        },
      },
      include: {
        policy: {
          select: {
            id: true,
            organizationId: true,
            status: true,
            deletedAt: true,
            versions: {
              orderBy: { versionNumber: 'desc' },
              take: 1,
            },
          },
        },
      },
    });
  }

  async delete(id: string): Promise<PolicyAssignment> {
    return this.prisma.policyAssignment.delete({ where: { id } });
  }
}
