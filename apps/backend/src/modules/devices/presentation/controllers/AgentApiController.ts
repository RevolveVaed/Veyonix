import * as crypto from 'node:crypto';
import type { FastifyRequest, FastifyReply } from 'fastify';
import { DeviceStatus, EnrollmentStatus, EnrollmentMethod } from '@/generated/prisma/client';
import { z } from 'zod';
import { uuidv7 } from 'uuidv7';
import type { IDeviceRepository } from '../../infrastructure/repositories/PrismaDeviceRepository';
import type { IEnrollmentTokenRepository } from '../../infrastructure/repositories/PrismaEnrollmentTokenRepository';
import type { JwtTokenService } from '../../../identity/infrastructure/services/JwtTokenService';
import type { IAuditLogger } from '../../../identity/domain/services/IAuditLogger';
import {
  DeviceSuspendedError,
  InvalidEnrollmentTokenError,
} from '../../domain/errors/DeviceDomainError';

const AgentEnrollSchema = z
  .object({
    enrollmentToken: z.string().min(16).max(512).optional(),
    rawToken: z.string().min(16).max(512).optional(),
    hostname: z.string().min(1).max(255).trim(),
    os: z.string().min(1).max(128).trim(),
    architecture: z.string().min(1).max(64).trim(),
    agentVersion: z.string().min(1).max(64).trim(),
    serialNumber: z.string().max(128).trim().optional(),
  })
  .refine((d) => Boolean(d.enrollmentToken || d.rawToken), {
    message: 'enrollmentToken is required',
  });

const AgentAuthSchema = z.object({
  deviceId: z.string().uuid(),
  deviceSecret: z.string().min(16).max(512),
});

export interface AgentApiControllerDeps {
  deviceRepository: IDeviceRepository;
  enrollmentTokenRepository: IEnrollmentTokenRepository;
  tokenService: JwtTokenService;
  auditLogger: IAuditLogger;
}

export class AgentApiController {
  constructor(private readonly deps: AgentApiControllerDeps) {}

  async enroll(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    const dto = AgentEnrollSchema.parse(request.body);
    const rawToken = dto.enrollmentToken ?? dto.rawToken ?? '';
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');

    // Atomically validate expiry + maxUses and increment usage count
    const consumedToken = await this.deps.enrollmentTokenRepository.consumeByTokenHash(tokenHash);
    if (!consumedToken) {
      throw new InvalidEnrollmentTokenError();
    }

    const deviceSecret = crypto.randomBytes(32).toString('hex');
    const deviceSecretHash = crypto.createHash('sha256').update(deviceSecret).digest('hex');

    const device = await this.deps.deviceRepository.create({
      id: uuidv7(),
      organizationId: consumedToken.organizationId,
      hostname: dto.hostname,
      serialNumber: dto.serialNumber ?? null,
      os: dto.os,
      architecture: dto.architecture,
      status: DeviceStatus.ACTIVE,
      publicKey: null,
      deviceSecretHash,
      agentVersion: dto.agentVersion,
      enrollmentStatus: EnrollmentStatus.COMPLETED,
      enrollmentMethod: EnrollmentMethod.MANUAL,
      lastSeenAt: new Date(),
    });

    await this.deps.auditLogger.log({
      action: 'DEVICE_ENROLLED',
      targetId: device.id,
      organizationId: device.organizationId,
      source: 'AGENT',
      severity: 'INFO',
      correlationId: (request.headers['x-correlation-id'] as string) ?? null,
      ipAddress: request.ip,
      details: { hostname: device.hostname, os: device.os, agentVersion: device.agentVersion },
    });

    await reply.status(201).send({
      success: true,
      data: {
        deviceId: device.id,
        organizationId: device.organizationId,
        deviceSecret,
      },
    });
  }

  async auth(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    const dto = AgentAuthSchema.parse(request.body);
    const device = await this.deps.deviceRepository.findById(dto.deviceId);

    if (!device) {
      await reply.status(401).send({
        success: false,
        error: { code: 'INVALID_CREDENTIALS', message: 'Invalid device credentials.' },
      });
      return;
    }

    if (device.status !== DeviceStatus.ACTIVE) {
      throw new DeviceSuspendedError(device.id);
    }

    const secretHash = crypto.createHash('sha256').update(dto.deviceSecret).digest('hex');
    const expectedBuf = Buffer.from(device.deviceSecretHash, 'utf8');
    const actualBuf = Buffer.from(secretHash, 'utf8');

    const isMatch =
      expectedBuf.length === actualBuf.length && crypto.timingSafeEqual(expectedBuf, actualBuf);

    if (!isMatch) {
      await reply.status(401).send({
        success: false,
        error: { code: 'INVALID_CREDENTIALS', message: 'Invalid device credentials.' },
      });
      return;
    }

    const token = this.deps.tokenService.generateAgentToken({
      sub: device.id,
      orgId: device.organizationId,
      type: 'device',
    });

    await reply.status(200).send({
      success: true,
      data: {
        accessToken: token,
        token,
      },
    });
  }

  async heartbeat(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.device) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Device authentication required.' },
      });
      return;
    }

    const now = new Date();
    await this.deps.deviceRepository.update(request.device.id, { lastSeenAt: now });
    await reply.status(200).send({
      success: true,
      data: { status: 'ok', timestamp: now.toISOString() },
    });
  }
}
