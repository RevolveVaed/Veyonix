import type { PrismaClient, CompiledPolicy, Prisma } from '@/generated/prisma/client';

export class PrismaCompiledPolicyRepository {
  constructor(private readonly prisma: PrismaClient) {}

  async create(data: Prisma.CompiledPolicyUncheckedCreateInput): Promise<CompiledPolicy> {
    return this.prisma.compiledPolicy.create({ data });
  }

  async findByDeviceId(deviceId: string): Promise<CompiledPolicy | null> {
    return this.prisma.compiledPolicy.findFirst({
      where: { deviceId },
      orderBy: [{ version: 'desc' }, { compiledAt: 'desc' }],
    });
  }

  async delete(id: string): Promise<CompiledPolicy> {
    return this.prisma.compiledPolicy.delete({ where: { id } });
  }
}
