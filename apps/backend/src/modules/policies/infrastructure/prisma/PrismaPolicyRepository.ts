import type {
  PrismaClient,
  Policy,
  PolicyVersion,
  PolicyAssignment,
  Prisma,
} from '@/generated/prisma/client';

export type PolicyWithRelations = Policy & {
  versions: PolicyVersion[];
  assignments: PolicyAssignment[];
};

export interface CreatePolicyWithVersionInput {
  organizationId: string;
  name: string;
  description: string | null;
  category: string;
  status: string;
  configuration: Prisma.InputJsonValue;
  createdBy: string;
}

export class PrismaPolicyRepository {
  constructor(private readonly prisma: PrismaClient) {}

  async create(
    data: Omit<Policy, 'id' | 'createdAt' | 'updatedAt' | 'deletedAt'>,
  ): Promise<Policy> {
    return this.prisma.policy.create({ data });
  }

  async createWithInitialVersion(
    input: CreatePolicyWithVersionInput,
  ): Promise<PolicyWithRelations> {
    return this.prisma.$transaction(async (tx) => {
      const policy = await tx.policy.create({
        data: {
          organizationId: input.organizationId,
          name: input.name,
          description: input.description,
          category: input.category,
          status: input.status,
          versions: {
            create: {
              versionNumber: 1,
              configuration: input.configuration,
              createdBy: input.createdBy,
            },
          },
        },
        include: {
          versions: { orderBy: { versionNumber: 'desc' } },
          assignments: { orderBy: { createdAt: 'desc' } },
        },
      });
      return policy;
    });
  }

  async findById(id: string): Promise<PolicyWithRelations | null> {
    return this.prisma.policy.findFirst({
      where: { id, deletedAt: null },
      include: {
        versions: { orderBy: { versionNumber: 'desc' } },
        assignments: { orderBy: { createdAt: 'desc' } },
      },
    });
  }

  async findByIdInOrganization(
    id: string,
    organizationId: string,
  ): Promise<PolicyWithRelations | null> {
    return this.prisma.policy.findFirst({
      where: { id, organizationId, deletedAt: null },
      include: {
        versions: { orderBy: { versionNumber: 'desc' }, take: 50 },
        assignments: { orderBy: { createdAt: 'desc' }, take: 200 },
      },
    });
  }

  async findByOrganizationId(organizationId: string): Promise<PolicyWithRelations[]> {
    return this.prisma.policy.findMany({
      where: { organizationId, deletedAt: null },
      include: {
        versions: { orderBy: { versionNumber: 'desc' }, take: 1 },
        assignments: { orderBy: { createdAt: 'desc' }, take: 200 },
      },
      orderBy: { createdAt: 'desc' },
      take: 200,
    });
  }

  async update(id: string, data: Prisma.PolicyUpdateInput): Promise<PolicyWithRelations> {
    return this.prisma.policy.update({
      where: { id },
      data,
      include: {
        versions: { orderBy: { versionNumber: 'desc' } },
        assignments: { orderBy: { createdAt: 'desc' } },
      },
    });
  }

  async createVersion(
    policyId: string,
    configuration: Prisma.InputJsonValue,
    createdBy: string,
  ): Promise<PolicyVersion> {
    return this.prisma.$transaction(async (tx) => {
      const latest = await tx.policyVersion.findFirst({
        where: { policyId },
        orderBy: { versionNumber: 'desc' },
        select: { versionNumber: true },
      });
      const nextVersionNumber = (latest?.versionNumber ?? 0) + 1;
      const version = await tx.policyVersion.create({
        data: {
          policyId,
          versionNumber: nextVersionNumber,
          configuration,
          createdBy,
        },
      });
      await tx.policy.update({
        where: { id: policyId },
        data: { updatedAt: new Date() },
      });
      return version;
    });
  }

  async getLatestVersion(policyId: string): Promise<PolicyVersion | null> {
    return this.prisma.policyVersion.findFirst({
      where: { policyId },
      orderBy: { versionNumber: 'desc' },
    });
  }

  async delete(id: string): Promise<Policy> {
    return this.prisma.policy.update({
      where: { id },
      data: { deletedAt: new Date(), status: 'ARCHIVED' },
    });
  }
}
