import type { PrismaClient, Device, Prisma } from '@/generated/prisma/client';
import { DeviceStatus } from '@/generated/prisma/client';

export interface IDeviceRepository {
  findById(id: string): Promise<Device | null>;
  findByIdInOrganization(id: string, organizationId: string): Promise<Device | null>;
  findByOrganizationId(organizationId: string): Promise<Device[]>;
  create(data: Prisma.DeviceUncheckedCreateInput): Promise<Device>;
  update(id: string, data: Prisma.DeviceUncheckedUpdateInput): Promise<Device>;
  revoke(id: string): Promise<Device>;
}

export class PrismaDeviceRepository implements IDeviceRepository {
  constructor(private readonly prisma: PrismaClient) {}

  async findById(id: string): Promise<Device | null> {
    return this.prisma.device.findFirst({ where: { id, deletedAt: null } });
  }

  async findByIdInOrganization(id: string, organizationId: string): Promise<Device | null> {
    return this.prisma.device.findFirst({
      where: { id, organizationId, deletedAt: null },
    });
  }

  async findByOrganizationId(organizationId: string): Promise<Device[]> {
    return this.prisma.device.findMany({
      where: { organizationId, deletedAt: null },
      orderBy: { createdAt: 'desc' },
      take: 500,
    });
  }

  async create(data: Prisma.DeviceUncheckedCreateInput): Promise<Device> {
    return this.prisma.device.create({ data });
  }

  async update(id: string, data: Prisma.DeviceUncheckedUpdateInput): Promise<Device> {
    return this.prisma.device.update({ where: { id }, data });
  }

  async revoke(id: string): Promise<Device> {
    const now = new Date();
    return this.prisma.device.update({
      where: { id },
      data: { status: DeviceStatus.REVOKED, revokedAt: now, updatedAt: now },
    });
  }
}
