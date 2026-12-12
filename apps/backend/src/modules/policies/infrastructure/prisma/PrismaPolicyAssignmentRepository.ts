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
   * Finds all active policy assignments scoped strictly to `organizationId`
   * applicable to a given device (organization-level, assigned user-level, and device-level).
   */
  async findApplicableForDevice(
    deviceId: string,
    organizationId: string,
    assignedUserId?: string | null,
  ): Promise<PolicyAssignmentWithLatestVersion[]> {
    const targetOrClauses: Array<{ targetType: PolicyTargetType; targetId: string }> = [
      { targetType: 'ORGANIZATION', targetId: organizationId },
      { targetType: 'DEVICE', targetId: deviceId },
    ];
    if (assignedUserId) {
      targetOrClauses.push({ targetType: 'USER', targetId: assignedUserId });
    }

    return this.prisma.policyAssignment.findMany({
      where: {
        OR: targetOrClauses,
        policy: {
          organizationId,
          deletedAt: null,
          status: { not: 'ARCHIVED' },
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
