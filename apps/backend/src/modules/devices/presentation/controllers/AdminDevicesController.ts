import * as crypto from 'node:crypto';
import type { FastifyRequest, FastifyReply } from 'fastify';
import type { Device } from '@/generated/prisma/client';
import { z } from 'zod';
import type { IDeviceRepository } from '../../infrastructure/repositories/PrismaDeviceRepository';
import type { IEnrollmentTokenRepository } from '../../infrastructure/repositories/PrismaEnrollmentTokenRepository';
import type { IDeviceAssignmentRepository } from '../../infrastructure/repositories/PrismaDeviceAssignmentRepository';
import type { IMembershipRepository } from '../../../organizations/domain/repositories/IMembershipRepository';
import type { RedisSessionCache } from '../../../identity/infrastructure/services/RedisSessionCache';
import type { IAuditLogger } from '../../../identity/domain/services/IAuditLogger';
import { DeviceNotFoundError } from '../../domain/errors/DeviceDomainError';
import { MembershipNotFoundError } from '../../../organizations/domain/errors/OrganizationDomainError';

const OrgParamsSchema = z.object({ orgId: z.string().uuid() });
const DeviceParamsSchema = z.object({ orgId: z.string().uuid(), deviceId: z.string().uuid() });
const GenerateTokenBodySchema = z.object({
  maxUses: z.coerce.number().int().min(1).max(1000).optional().default(1),
  expiresInDays: z.coerce.number().int().min(1).max(90).optional().default(1),
});
const AssignDeviceBodySchema = z.object({
  userId: z.string().uuid(),
});

export interface PublicDeviceDto {
  id: string;
  organizationId: string;
  hostname: string;
  serialNumber: string | null;
  os: string;
  architecture: string;
  status: string;
  publicKey: string | null;
  agentVersion: string;
  enrollmentStatus: string;
  enrollmentMethod: string;
  lastSeenAt: string;
  createdAt: string;
  updatedAt: string;
}

/**
 * Strips all sensitive credential fields (specifically `deviceSecretHash`)
 * before returning device data in API responses.
 */
function toPublicDeviceDto(device: Device): PublicDeviceDto {
  return {
    id: device.id,
    organizationId: device.organizationId,
    hostname: device.hostname,
    serialNumber: device.serialNumber,
    os: device.os,
    architecture: device.architecture,
    status: device.status,
    publicKey: device.publicKey,
    agentVersion: device.agentVersion,
    enrollmentStatus: device.enrollmentStatus,
    enrollmentMethod: device.enrollmentMethod,
    lastSeenAt: device.lastSeenAt.toISOString(),
    createdAt: device.createdAt.toISOString(),
    updatedAt: device.updatedAt.toISOString(),
  };
}

export interface AdminDevicesControllerDeps {
  deviceRepository: IDeviceRepository;
  enrollmentTokenRepository: IEnrollmentTokenRepository;
  deviceAssignmentRepository: IDeviceAssignmentRepository;
  membershipRepository: IMembershipRepository;
  sessionCache: RedisSessionCache;
  auditLogger: IAuditLogger;
}

export class AdminDevicesController {
  constructor(private readonly deps: AdminDevicesControllerDeps) {}

  async generateToken(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const { orgId } = OrgParamsSchema.parse(request.params);
    const { maxUses, expiresInDays } = GenerateTokenBodySchema.parse(request.body ?? {});

    const tokenRaw = crypto.randomBytes(32).toString('hex');
    const tokenHash = crypto.createHash('sha256').update(tokenRaw).digest('hex');

    const expiresAt = new Date();
    expiresAt.setDate(expiresAt.getDate() + expiresInDays);

    const token = await this.deps.enrollmentTokenRepository.create({
      organizationId: orgId,
      tokenHash,
      expiresAt,
      maxUses,
      createdBy: request.user.id,
    });

    await reply.status(201).send({
      success: true,
      data: {
        id: token.id,
        token: tokenRaw,
        maxUses: token.maxUses,
        expiresAt: token.expiresAt.toISOString(),
      },
    });
  }

  async listDevices(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const { orgId } = OrgParamsSchema.parse(request.params);
    const devices = await this.deps.deviceRepository.findByOrganizationId(orgId);
    await reply.status(200).send({
      success: true,
      data: devices.map(toPublicDeviceDto),
    });
  }

  async assignDevice(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const { orgId, deviceId } = DeviceParamsSchema.parse(request.params);
    const { userId } = AssignDeviceBodySchema.parse(request.body);

    const device = await this.deps.deviceRepository.findByIdInOrganization(deviceId, orgId);
    if (!device) {
      throw new DeviceNotFoundError(deviceId);
    }

    const membership = await this.deps.membershipRepository.findByUserAndOrganization(
      userId,
      orgId,
    );
    if (!membership || !membership.isActive) {
      throw new MembershipNotFoundError();
    }

    const assignment = await this.deps.deviceAssignmentRepository.create({
      deviceId: device.id,
      userId,
      assignedBy: request.user.id,
    });

    await reply.status(201).send({ success: true, data: assignment });
  }

  async revokeDevice(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const { orgId, deviceId } = DeviceParamsSchema.parse(request.params);
    const device = await this.deps.deviceRepository.findByIdInOrganization(deviceId, orgId);
    if (!device) {
      throw new DeviceNotFoundError(deviceId);
    }

    const revoked = await this.deps.deviceRepository.revoke(device.id);
    await this.deps.sessionCache.markDeviceRevoked(device.id);

    await this.deps.auditLogger.log({
      action: 'DEVICE_REVOKED',
      actorId: request.user.id,
      targetId: device.id,
      organizationId: orgId,
      source: 'WEB',
      severity: 'WARNING',
      correlationId: (request.headers['x-correlation-id'] as string) ?? null,
      ipAddress: request.ip,
      details: { hostname: device.hostname },
    });

    await reply.status(200).send({
      success: true,
      data: toPublicDeviceDto(revoked),
    });
  }
}
