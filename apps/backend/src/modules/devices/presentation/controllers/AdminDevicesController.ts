import * as crypto from 'node:crypto';
import type { FastifyRequest, FastifyReply } from 'fastify';
import type Redis from 'ioredis';
import {
  CommandStatus,
  CommandType,
  type Device,
  type Prisma,
  type PrismaClient,
} from '@/generated/prisma/client';
import { z } from 'zod';
import { env } from '@config/index';
import { dispatchAgentCommand } from '@/queues';
import { RedisConnectionRegistry } from '@/websocket/redis-registry.adapter';
import { veyonixMetrics } from '../../../metrics/metrics.registry';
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
const IssueCommandBodySchema = z.object({
  type: z.nativeEnum(CommandType),
  payload: z.record(z.unknown()).optional().default({}),
  idempotencyKey: z.string().min(1).max(128).optional(),
  ttlSecs: z.coerce.number().int().min(30).max(86400).optional(),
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
  ed25519PublicKey: string | null;
  keyFingerprint: string | null;
  keyVersion: number;
  lastPolicyHash: string | null;
  revokedAt: string | null;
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
    ed25519PublicKey: device.ed25519PublicKey,
    keyFingerprint: device.keyFingerprint,
    keyVersion: device.keyVersion,
    lastPolicyHash: device.lastPolicyHash,
    revokedAt: device.revokedAt ? device.revokedAt.toISOString() : null,
    agentVersion: device.agentVersion,
    enrollmentStatus: device.enrollmentStatus,
    enrollmentMethod: device.enrollmentMethod,
    lastSeenAt: device.lastSeenAt.toISOString(),
    createdAt: device.createdAt.toISOString(),
    updatedAt: device.updatedAt.toISOString(),
  };
}

export interface AdminDevicesControllerDeps {
  prisma: PrismaClient;
  redis: Redis;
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
    // Broadcast forced WebSocket disconnect across all API nodes
    await this.deps.redis
      .publish(
        RedisConnectionRegistry.getBroadcastChannel(),
        JSON.stringify({ type: 'session.revoke', deviceId: device.id, reason: 'DEVICE_REVOKED' }),
      )
      .catch(() => undefined);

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

  async issueCommand(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const { orgId, deviceId } = DeviceParamsSchema.parse(request.params);
    const dto = IssueCommandBodySchema.parse(request.body);

    const device = await this.deps.deviceRepository.findByIdInOrganization(deviceId, orgId);
    if (!device) {
      throw new DeviceNotFoundError(deviceId);
    }

    // Idempotency key deduplication
    if (dto.idempotencyKey) {
      const existing = await this.deps.prisma.deviceCommand.findUnique({
        where: {
          organizationId_idempotencyKey: {
            organizationId: orgId,
            idempotencyKey: dto.idempotencyKey,
          },
        },
      });
      if (existing) {
        await reply.status(200).send({ success: true, data: existing });
        return;
      }
    }

    const ttlSecs = dto.ttlSecs ?? env.AGENT_COMMAND_DEFAULT_TTL_SECS;
    const expiresAt = new Date(Date.now() + ttlSecs * 1000);

    // PostgreSQL is the durable source of truth — always persist BEFORE attempting Redis dispatch
    const command = await this.deps.prisma.deviceCommand.create({
      data: {
        organizationId: orgId,
        deviceId: device.id,
        issuedByUserId: request.user.id,
        type: dto.type,
        payload: dto.payload as Prisma.InputJsonValue,
        status: CommandStatus.PENDING,
        idempotencyKey: dto.idempotencyKey ?? null,
        expiresAt,
      },
    });

    veyonixMetrics.commandsIssuedTotal.inc({ type: dto.type, status: 'PENDING' });

    // Best-effort async dispatch via BullMQ + direct node Pub/Sub if device is connected
    const connectionRegistry = new RedisConnectionRegistry({ redis: this.deps.redis });
    const nodeAddress = await connectionRegistry.getAgentNode(device.id).catch(() => null);
    if (nodeAddress) {
      await this.deps.redis
        .publish(
          RedisConnectionRegistry.getNodeChannel(nodeAddress),
          JSON.stringify({
            type: 'command.dispatch',
            deviceId: device.id,
            payload: {
              commandId: command.id,
              type: command.type,
              payload: command.payload ?? {},
              expiresAt: command.expiresAt.toISOString(),
            },
          }),
        )
        .catch(() => undefined);
    } else {
      await dispatchAgentCommand({
        deviceId: device.id,
        commandId: command.id,
        type: command.type,
        payload: command.payload,
      }).catch(() => undefined);
    }

    await this.deps.auditLogger.log({
      action: 'COMMAND_ISSUED',
      actorId: request.user.id,
      targetId: device.id,
      organizationId: orgId,
      source: 'WEB',
      severity: 'INFO',
      correlationId: (request.headers['x-correlation-id'] as string) ?? null,
      ipAddress: request.ip,
      details: { commandId: command.id, type: command.type },
    });

    await reply.status(201).send({ success: true, data: command });
  }

  async listCommands(request: FastifyRequest, reply: FastifyReply): Promise<void> {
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

    const commands = await this.deps.prisma.deviceCommand.findMany({
      where: { organizationId: orgId, deviceId: device.id },
      orderBy: { createdAt: 'desc' },
      take: 100,
    });

    await reply.status(200).send({ success: true, data: commands });
  }
}
