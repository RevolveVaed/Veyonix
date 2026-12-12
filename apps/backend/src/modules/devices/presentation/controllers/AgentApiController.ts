import * as crypto from 'node:crypto';
import type { FastifyRequest, FastifyReply } from 'fastify';
import type Redis from 'ioredis';
import {
  CommandStatus,
  DeviceStatus,
  EnrollmentMethod,
  EnrollmentStatus,
  type Prisma,
  type PrismaClient,
} from '@/generated/prisma/client';
import { z } from 'zod';
import { uuidv7 } from 'uuidv7';

import { env } from '@config/index';
import { AppError } from '@shared/errors/AppError';
import { ServiceUnavailableError } from '@shared/errors/DomainError';
import type { IDeviceRepository } from '../../infrastructure/repositories/PrismaDeviceRepository';
import type { IEnrollmentTokenRepository } from '../../infrastructure/repositories/PrismaEnrollmentTokenRepository';
import type { JwtTokenService } from '../../../identity/infrastructure/services/JwtTokenService';
import type { RedisSessionCache } from '../../../identity/infrastructure/services/RedisSessionCache';
import type { IAuditLogger } from '../../../identity/domain/services/IAuditLogger';
import type { PrismaCompiledPolicyRepository } from '../../../policies/infrastructure/prisma/PrismaCompiledPolicyRepository';
import type { RedisPolicyCache } from '../../../policies/infrastructure/redis/RedisPolicyCache';
import { veyonixMetrics } from '../../../metrics/metrics.registry';
import {
  DeviceSuspendedError,
  InvalidEnrollmentTokenError,
} from '../../domain/errors/DeviceDomainError';
import {
  parseEd25519PublicKey,
  verifyEd25519ChallengeSignature,
} from '../../infrastructure/crypto/ed25519';

const MAX_TELEMETRY_BATCH = env.TELEMETRY_MAX_BATCH_SIZE;

const AgentEnrollSchema = z
  .object({
    enrollmentToken: z.string().min(16).max(512).optional(),
    rawToken: z.string().min(16).max(512).optional(),
    hostname: z.string().min(1).max(255).trim(),
    os: z.string().min(1).max(128).trim(),
    osVersion: z.string().max(128).trim().optional(),
    architecture: z.string().min(1).max(64).trim(),
    agentVersion: z.string().min(1).max(64).trim(),
    serialNumber: z.string().max(128).trim().optional(),
    ed25519PublicKey: z.string().min(32).max(512),
  })
  .refine((d) => Boolean(d.enrollmentToken || d.rawToken), {
    message: 'enrollmentToken is required',
  });

const AgentChallengeSchema = z.object({
  deviceId: z.string().uuid(),
});

const AgentVerifySchema = z.object({
  deviceId: z.string().uuid(),
  challengeId: z.string().min(8).max(128),
  signature: z.string().min(64).max(256),
});

const HeartbeatBodySchema = z
  .object({
    agentVersion: z.string().max(64).optional(),
    policyHash: z.string().max(128).optional(),
    status: z.string().max(64).optional(),
    uptimeSecs: z.number().nonnegative().optional(),
    metrics: z
      .object({
        cpuPercent: z.number().min(0).max(100).optional(),
        memoryUsedMb: z.number().nonnegative().optional(),
        memoryTotalMb: z.number().nonnegative().optional(),
        diskFreeGb: z.number().nonnegative().optional(),
      })
      .optional(),
    activeModules: z.array(z.string().max(64)).max(32).optional(),
  })
  .optional();

const TelemetryBatchSchema = z.object({
  batchId: z.string().uuid(),
  hostMetrics: z
    .array(
      z.object({
        eventId: z.string().uuid(),
        occurredAt: z.coerce.date(),
        cpuPercent: z.number().min(0).max(100).optional(),
        memoryUsedMb: z.number().nonnegative().optional(),
        memoryTotalMb: z.number().nonnegative().optional(),
        diskFreeGb: z.number().nonnegative().optional(),
        uptimeSecs: z.number().int().nonnegative().optional(),
        payload: z.record(z.unknown()).optional(),
      }),
    )
    .max(MAX_TELEMETRY_BATCH)
    .default([]),
  activityEvents: z
    .array(
      z.object({
        eventId: z.string().uuid(),
        occurredAt: z.coerce.date(),
        eventType: z.string().min(1).max(64),
        action: z.string().min(1).max(64),
        target: z.string().max(1024).optional(),
        payload: z.record(z.unknown()).optional(),
      }),
    )
    .max(MAX_TELEMETRY_BATCH)
    .default([]),
});

const PendingCommandsQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(100).default(20),
});

const CommandIdParamsSchema = z.object({
  commandId: z.string().uuid(),
});

const CommandAckBodySchema = z
  .object({
    receivedAt: z.coerce.date().optional(),
  })
  .optional();

const CommandResultBodySchema = z.object({
  status: z.enum(['SUCCEEDED', 'FAILED']),
  completedAt: z.coerce.date().optional(),
  resultPayload: z.record(z.unknown()).optional(),
  errorCode: z.string().max(64).optional(),
  errorMessage: z.string().max(1024).optional(),
});

const UpdateCheckQuerySchema = z.object({
  channel: z.string().min(1).max(32).default('stable'),
  os: z.string().min(1).max(32).default('windows'),
  arch: z.string().min(1).max(32).default('x86_64'),
  currentVersion: z.string().min(1).max(64).default('0.0.0'),
});

export interface AgentApiControllerDeps {
  prisma: PrismaClient;
  redis: Redis;
  deviceRepository: IDeviceRepository;
  enrollmentTokenRepository: IEnrollmentTokenRepository;
  tokenService: JwtTokenService;
  sessionCache: RedisSessionCache;
  auditLogger: IAuditLogger;
  compiledPolicyRepository: PrismaCompiledPolicyRepository;
  redisPolicyCache: RedisPolicyCache;
}

export class AgentApiController {
  constructor(private readonly deps: AgentApiControllerDeps) {}

  private challengeKey(challengeId: string): string {
    return `${env.REDIS_KEY_PREFIX}agent:challenge:${challengeId}`;
  }

  /**
   * POST /api/v1/agent/enroll — Ed25519-only device enrollment (no shared secrets).
   */
  async enroll(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    const dto = AgentEnrollSchema.parse(request.body);
    const parsedKey = parseEd25519PublicKey(dto.ed25519PublicKey);
    const rawToken = dto.enrollmentToken ?? dto.rawToken ?? '';
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');

    // Atomically validate expiry + maxUses and increment usage count
    const consumedToken = await this.deps.enrollmentTokenRepository.consumeByTokenHash(tokenHash);
    if (!consumedToken) {
      throw new InvalidEnrollmentTokenError();
    }

    const device = await this.deps.deviceRepository.create({
      id: uuidv7(),
      organizationId: consumedToken.organizationId,
      siteId: consumedToken.siteId ?? null,
      hostname: dto.hostname,
      serialNumber: dto.serialNumber ?? null,
      os: dto.os,
      osVersion: dto.osVersion ?? null,
      architecture: dto.architecture,
      status: DeviceStatus.ACTIVE,
      publicKey: parsedKey.canonicalHex,
      ed25519PublicKey: parsedKey.canonicalHex,
      keyFingerprint: parsedKey.fingerprintSha256,
      keyVersion: 1,
      deviceSecretHash: 'ed25519-only',
      agentVersion: dto.agentVersion,
      enrollmentStatus: EnrollmentStatus.COMPLETED,
      enrollmentMethod: EnrollmentMethod.MANUAL,
      lastIp: request.ip,
      lastSeenAt: new Date(),
    });

    if (consumedToken.groupId) {
      await this.deps.prisma.deviceGroupMembership
        .create({ data: { deviceId: device.id, groupId: consumedToken.groupId } })
        .catch(() => undefined);
    }

    await this.deps.auditLogger.log({
      action: 'DEVICE_ENROLLED',
      targetId: device.id,
      organizationId: device.organizationId,
      source: 'AGENT',
      severity: 'INFO',
      correlationId: (request.headers['x-correlation-id'] as string) ?? null,
      ipAddress: request.ip,
      details: {
        hostname: device.hostname,
        os: device.os,
        agentVersion: device.agentVersion,
        authMode: 'ed25519',
        keyFingerprint: parsedKey.fingerprintSha256,
      },
    });

    await reply.status(201).send({
      success: true,
      data: {
        deviceId: device.id,
        tenantId: device.tenantId,
        organizationId: device.organizationId,
        siteId: device.siteId,
        keyFingerprint: parsedKey.fingerprintSha256,
        heartbeatIntervalSecs: Math.max(5, Math.round(env.AGENT_HEARTBEAT_INTERVAL_MS / 1000)),
        policySyncIntervalSecs: env.AGENT_POLICY_SYNC_INTERVAL_SECS,
        telemetryFlushIntervalSecs: env.AGENT_TELEMETRY_FLUSH_INTERVAL_SECS,
      },
    });
  }

  /**
   * POST /api/v1/agent/auth/challenge — Issues a single-use Redis challenge nonce (fail-closed).
   */
  async authChallenge(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    const dto = AgentChallengeSchema.parse(request.body);
    const device = await this.deps.deviceRepository.findById(dto.deviceId);

    if (!device || !device.ed25519PublicKey) {
      veyonixMetrics.authFailuresTotal.inc({ kind: 'agent', reason: 'unknown_device' });
      await reply.status(401).send({
        success: false,
        error: { code: 'INVALID_CREDENTIALS', message: 'Invalid device credentials.' },
      });
      return;
    }

    const revokedInCache = await this.deps.sessionCache.isDeviceRevoked(device.id);
    if (revokedInCache || device.status !== DeviceStatus.ACTIVE) {
      veyonixMetrics.authFailuresTotal.inc({ kind: 'agent', reason: 'device_revoked' });
      throw new DeviceSuspendedError(device.id);
    }

    const challengeId = uuidv7();
    const nonce = crypto.randomBytes(32).toString('hex');
    const ttlSecs = env.AGENT_AUTH_CHALLENGE_TTL_SECS;
    const expiresAt = new Date(Date.now() + ttlSecs * 1000);

    try {
      await this.deps.redis.setex(
        this.challengeKey(challengeId),
        ttlSecs,
        JSON.stringify({ deviceId: device.id, nonce }),
      );
    } catch {
      throw new ServiceUnavailableError('Agent authentication store is temporarily unavailable.');
    }

    await reply.status(200).send({
      success: true,
      data: {
        challengeId,
        nonce,
        expiresAt: expiresAt.toISOString(),
      },
    });
  }

  /**
   * POST /api/v1/agent/auth/verify — Atomically consumes challenge (`GETDEL`) and verifies Ed25519 signature.
   */
  async authVerify(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    const dto = AgentVerifySchema.parse(request.body);
    const device = await this.deps.deviceRepository.findById(dto.deviceId);

    if (!device || !device.ed25519PublicKey) {
      veyonixMetrics.authFailuresTotal.inc({ kind: 'agent', reason: 'unknown_device' });
      await reply.status(401).send({
        success: false,
        error: { code: 'INVALID_CREDENTIALS', message: 'Invalid device credentials.' },
      });
      return;
    }

    const revokedInCache = await this.deps.sessionCache.isDeviceRevoked(device.id);
    if (revokedInCache || device.status !== DeviceStatus.ACTIVE) {
      veyonixMetrics.authFailuresTotal.inc({ kind: 'agent', reason: 'device_revoked' });
      throw new DeviceSuspendedError(device.id);
    }

    let rawChallenge: string | null;
    try {
      rawChallenge = await this.deps.redis.getdel(this.challengeKey(dto.challengeId));
    } catch {
      throw new ServiceUnavailableError('Agent authentication store is temporarily unavailable.');
    }

    if (!rawChallenge) {
      veyonixMetrics.authFailuresTotal.inc({
        kind: 'agent',
        reason: 'challenge_expired_or_replayed',
      });
      await reply.status(401).send({
        success: false,
        error: {
          code: 'INVALID_CREDENTIALS',
          message: 'Authentication challenge expired, invalid, or already used.',
        },
      });
      return;
    }

    const parsedChallenge = JSON.parse(rawChallenge) as { deviceId: string; nonce: string };
    if (parsedChallenge.deviceId !== device.id) {
      veyonixMetrics.authFailuresTotal.inc({ kind: 'agent', reason: 'challenge_device_mismatch' });
      await reply.status(401).send({
        success: false,
        error: { code: 'INVALID_CREDENTIALS', message: 'Challenge does not match device.' },
      });
      return;
    }

    const validSignature = verifyEd25519ChallengeSignature({
      publicKey: device.ed25519PublicKey,
      deviceId: device.id,
      challengeId: dto.challengeId,
      nonce: parsedChallenge.nonce,
      signature: dto.signature,
    });

    if (!validSignature) {
      veyonixMetrics.authFailuresTotal.inc({ kind: 'agent', reason: 'invalid_ed25519_signature' });
      await reply.status(401).send({
        success: false,
        error: { code: 'INVALID_CREDENTIALS', message: 'Invalid Ed25519 signature.' },
      });
      return;
    }

    const accessToken = this.deps.tokenService.generateAgentToken({
      sub: device.id,
      orgId: device.organizationId,
      type: 'device',
    });
    const expiresAt = new Date(Date.now() + env.JWT_AGENT_TTL * 1000);

    await reply.status(200).send({
      success: true,
      data: {
        accessToken,
        expiresAt: expiresAt.toISOString(),
      },
    });
  }

  /**
   * POST /api/v1/agent/heartbeat — Updates live device posture and signals pending commands/policy/updates.
   */
  async heartbeat(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.device) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Device authentication required.' },
      });
      return;
    }

    const dto = HeartbeatBodySchema.parse(request.body ?? undefined);
    const now = new Date();

    await this.deps.deviceRepository.update(request.device.id, {
      lastSeenAt: now,
      lastIp: request.ip,
      ...(dto?.agentVersion ? { agentVersion: dto.agentVersion } : {}),
      ...(dto?.policyHash ? { lastPolicyHash: dto.policyHash } : {}),
      ...(dto?.metrics ? { latestMetrics: dto.metrics as Prisma.InputJsonValue } : {}),
    });

    const [latestCompiled, pendingCount] = await Promise.all([
      this.deps.compiledPolicyRepository.findByDeviceId(request.device.id),
      this.deps.prisma.deviceCommand.count({
        where: {
          deviceId: request.device.id,
          status: { in: [CommandStatus.PENDING, CommandStatus.DELIVERED] },
          expiresAt: { gt: now },
        },
      }),
    ]);

    await reply.status(200).send({
      success: true,
      data: {
        status: 'ok',
        serverTime: now.toISOString(),
        timestamp: now.toISOString(),
        latestPolicyHash: latestCompiled?.policyHash ?? null,
        hasPendingCommands: pendingCount > 0,
        updateAvailable: false,
      },
    });
  }

  /**
   * GET /api/v1/agent/policy — Conditional ETag / If-None-Match compiled policy fetch.
   */
  async getPolicy(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.device) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Device authentication required.' },
      });
      return;
    }

    const deviceId = request.device.id;
    let compiled = await this.deps.redisPolicyCache.getCompiledPolicy(deviceId).catch(() => null);
    if (!compiled) {
      compiled = await this.deps.compiledPolicyRepository.findByDeviceId(deviceId);
      if (compiled) {
        await this.deps.redisPolicyCache
          .setCompiledPolicy(deviceId, compiled)
          .catch(() => undefined);
      }
    }

    const hash = compiled?.policyHash ?? 'empty';
    const etag = `"${hash}"`;
    const ifNoneMatch = request.headers['if-none-match'];
    if (ifNoneMatch === etag || ifNoneMatch === hash) {
      await reply.status(304).send();
      return;
    }

    void reply.header('ETag', etag);
    await reply.status(200).send({
      success: true,
      data: {
        version: compiled?.version ?? 0,
        hash,
        compiledAt: compiled
          ? new Date(compiled.compiledAt).toISOString()
          : new Date().toISOString(),
        modules: (compiled?.configuration ?? {}) as Record<string, unknown>,
      },
    });
  }

  /**
   * POST /api/v1/agent/telemetry/batch — Cross-partition idempotent telemetry ingestion.
   */
  async ingestTelemetryBatch(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.device) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Device authentication required.' },
      });
      return;
    }

    // Pre-Zod length guard (mitigates CVE-2023-54404 before Zod $ZodArray iterates)
    const rawBody = request.body as
      | {
          hostMetrics?: unknown;
          activityEvents?: unknown;
        }
      | null
      | undefined;
    if (
      (Array.isArray(rawBody?.hostMetrics) && rawBody.hostMetrics.length > MAX_TELEMETRY_BATCH) ||
      (Array.isArray(rawBody?.activityEvents) &&
        rawBody.activityEvents.length > MAX_TELEMETRY_BATCH)
    ) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        message: `Telemetry batch size must not exceed ${MAX_TELEMETRY_BATCH} items per collection.`,
        statusCode: 422,
      });
    }

    const dto = TelemetryBatchSchema.parse(request.body);
    const deviceId = request.device.id;
    const organizationId = request.device.organizationId;

    const result = await this.deps.prisma.$transaction(async (tx) => {
      // O(1) batch-level retry short-circuit
      const existingBatch = await tx.telemetryBatch.findUnique({
        where: { deviceId_batchId: { deviceId, batchId: dto.batchId } },
      });
      if (existingBatch) {
        const totalInBatch = dto.hostMetrics.length + dto.activityEvents.length;
        return {
          batchId: dto.batchId,
          acceptedCount: 0,
          duplicateCount: totalInBatch,
        };
      }

      let acceptedCount = 0;
      let duplicateCount = 0;

      for (const m of dto.hostMetrics) {
        const claimed = await tx.$queryRaw<Array<{ eventId: string }>>`
          INSERT INTO "telemetry_event_dedup" ("deviceId", "eventId", "occurredAt")
          VALUES (${deviceId}::uuid, ${m.eventId}::uuid, ${m.occurredAt})
          ON CONFLICT ("deviceId", "eventId") DO NOTHING
          RETURNING "eventId"
        `;
        if (claimed.length === 0) {
          duplicateCount += 1;
          continue;
        }
        await tx.$executeRaw`
          INSERT INTO "telemetry_host_metrics" (
            "eventId", "organizationId", "deviceId", "occurredAt",
            "cpuPercent", "memoryUsedMb", "memoryTotalMb", "diskFreeGb", "uptimeSecs", "payload"
          )
          VALUES (
            ${m.eventId}::uuid, ${organizationId}::uuid, ${deviceId}::uuid, ${m.occurredAt},
            ${m.cpuPercent ?? null}, ${m.memoryUsedMb ?? null}, ${m.memoryTotalMb ?? null},
            ${m.diskFreeGb ?? null}, ${m.uptimeSecs ?? null},
            ${m.payload ? JSON.stringify(m.payload) : null}::jsonb
          )
        `;
        acceptedCount += 1;
      }

      for (const ev of dto.activityEvents) {
        const claimed = await tx.$queryRaw<Array<{ eventId: string }>>`
          INSERT INTO "telemetry_event_dedup" ("deviceId", "eventId", "occurredAt")
          VALUES (${deviceId}::uuid, ${ev.eventId}::uuid, ${ev.occurredAt})
          ON CONFLICT ("deviceId", "eventId") DO NOTHING
          RETURNING "eventId"
        `;
        if (claimed.length === 0) {
          duplicateCount += 1;
          continue;
        }
        await tx.$executeRaw`
          INSERT INTO "telemetry_activity_events" (
            "eventId", "organizationId", "deviceId", "occurredAt",
            "eventType", "action", "target", "payload"
          )
          VALUES (
            ${ev.eventId}::uuid, ${organizationId}::uuid, ${deviceId}::uuid, ${ev.occurredAt},
            ${ev.eventType}, ${ev.action}, ${ev.target ?? null},
            ${ev.payload ? JSON.stringify(ev.payload) : null}::jsonb
          )
        `;
        acceptedCount += 1;
      }

      await tx.telemetryBatch.create({
        data: {
          deviceId,
          batchId: dto.batchId,
          organizationId,
          acceptedCount,
          duplicateCount,
        },
      });

      return { batchId: dto.batchId, acceptedCount, duplicateCount };
    });

    if (result.acceptedCount > 0) {
      veyonixMetrics.telemetryEventsIngestedTotal.inc(
        { outcome: 'accepted' },
        result.acceptedCount,
      );
    }
    if (result.duplicateCount > 0) {
      veyonixMetrics.telemetryEventsIngestedTotal.inc(
        { outcome: 'duplicate' },
        result.duplicateCount,
      );
    }

    await reply.status(200).send({ success: true, data: result });
  }

  /**
   * GET /api/v1/agent/commands/pending — REST polling fallback for durable PG commands.
   */
  async getPendingCommands(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.device) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Device authentication required.' },
      });
      return;
    }

    const { limit } = PendingCommandsQuerySchema.parse(request.query ?? {});
    const now = new Date();
    const commands = await this.deps.prisma.deviceCommand.findMany({
      where: {
        deviceId: request.device.id,
        status: { in: [CommandStatus.PENDING, CommandStatus.DELIVERED] },
        expiresAt: { gt: now },
      },
      orderBy: { createdAt: 'asc' },
      take: limit,
    });

    await reply.status(200).send({
      success: true,
      data: {
        commands: commands.map((c) => ({
          commandId: c.id,
          type: c.type,
          payload: c.payload ?? {},
          issuedAt: c.createdAt.toISOString(),
          expiresAt: c.expiresAt.toISOString(),
        })),
      },
    });
  }

  /**
   * POST /api/v1/agent/commands/:commandId/ack — Idempotent agent command acknowledgement.
   */
  async ackCommand(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.device) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Device authentication required.' },
      });
      return;
    }

    const { commandId } = CommandIdParamsSchema.parse(request.params);
    const body = CommandAckBodySchema.parse(request.body ?? undefined);
    const existing = await this.deps.prisma.deviceCommand.findFirst({
      where: { id: commandId, deviceId: request.device.id },
    });
    if (!existing) {
      throw new AppError({
        code: 'NOT_FOUND',
        message: `Command ${commandId} not found for this device.`,
        statusCode: 404,
      });
    }

    if (existing.status === CommandStatus.PENDING || existing.status === CommandStatus.DELIVERED) {
      const updated = await this.deps.prisma.deviceCommand.update({
        where: { id: existing.id },
        data: {
          status: CommandStatus.ACKNOWLEDGED,
          ackedAt: body?.receivedAt ?? new Date(),
        },
      });
      await reply.status(200).send({
        success: true,
        data: { commandId: updated.id, status: updated.status },
      });
      return;
    }

    await reply.status(200).send({
      success: true,
      data: { commandId: existing.id, status: existing.status },
    });
  }

  /**
   * POST /api/v1/agent/commands/:commandId/result — Durable command completion report.
   */
  async reportCommandResult(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.device) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Device authentication required.' },
      });
      return;
    }

    const { commandId } = CommandIdParamsSchema.parse(request.params);
    const dto = CommandResultBodySchema.parse(request.body);
    const existing = await this.deps.prisma.deviceCommand.findFirst({
      where: { id: commandId, deviceId: request.device.id },
    });
    if (!existing) {
      throw new AppError({
        code: 'NOT_FOUND',
        message: `Command ${commandId} not found for this device.`,
        statusCode: 404,
      });
    }

    const completedAt = dto.completedAt ?? new Date();
    const updated = await this.deps.prisma.deviceCommand.update({
      where: { id: existing.id },
      data: {
        status: dto.status === 'SUCCEEDED' ? CommandStatus.SUCCEEDED : CommandStatus.FAILED,
        completedAt,
        ...(dto.resultPayload ? { resultPayload: dto.resultPayload as Prisma.InputJsonValue } : {}),
        ...(dto.errorCode ? { errorCode: dto.errorCode } : {}),
        ...(dto.errorMessage ? { errorMessage: dto.errorMessage } : {}),
      },
    });

    const latencySeconds = Math.max(
      0,
      (completedAt.getTime() - existing.createdAt.getTime()) / 1000,
    );
    veyonixMetrics.commandsLatencySeconds.observe({ type: existing.type }, latencySeconds);

    await this.deps.auditLogger.log({
      action: 'COMMAND_COMPLETED',
      targetId: existing.deviceId,
      organizationId: existing.organizationId,
      source: 'AGENT',
      severity: dto.status === 'SUCCEEDED' ? 'INFO' : 'WARNING',
      details: { commandId: existing.id, type: existing.type, status: updated.status },
    });

    await reply.status(200).send({
      success: true,
      data: { commandId: updated.id, status: updated.status },
    });
  }

  /**
   * GET /api/v1/agent/updates/check — Checks signed agent releases for channel/os/arch.
   */
  async checkUpdates(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.device) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Device authentication required.' },
      });
      return;
    }

    const query = UpdateCheckQuerySchema.parse(request.query ?? {});
    const latest = await this.deps.prisma.agentRelease.findFirst({
      where: { channel: query.channel, os: query.os, arch: query.arch },
      orderBy: { releasedAt: 'desc' },
    });

    if (!latest || latest.version === query.currentVersion) {
      await reply.status(200).send({
        success: true,
        data: { updateAvailable: false },
      });
      return;
    }

    await reply.status(200).send({
      success: true,
      data: {
        updateAvailable: true,
        release: {
          version: latest.version,
          artifactUrl: latest.artifactUrl,
          sha256: latest.sha256,
          ed25519Signature: latest.ed25519Signature,
          mandatory: latest.mandatory,
        },
      },
    });
  }
}
