import type { PrismaClient, DeviceAssignment, Prisma } from '@/generated/prisma/client';

export interface IDeviceAssignmentRepository {
  create(data: Prisma.DeviceAssignmentUncheckedCreateInput): Promise<DeviceAssignment>;
}

export class PrismaDeviceAssignmentRepository implements IDeviceAssignmentRepository {
  constructor(private readonly prisma: PrismaClient) {}

  async create(data: Prisma.DeviceAssignmentUncheckedCreateInput): Promise<DeviceAssignment> {
    return this.prisma.deviceAssignment.create({ data });
  }
}
