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
import {
  consumeEnrollmentTokenAtomic,
  resolveDeviceScope,
  runInOrgRlsOnTx,
  withDeviceContext,
} from '@/bootstrap/prisma';
import { AppError } from '@shared/errors/AppError';
import { ServiceUnavailableError } from '@shared/errors/DomainError';
import type { IDeviceRepository } from '../../infrastructure/repositories/PrismaDeviceRepository';
import type { IEnrollmentTokenRepository } from '../../infrastructure/repositories/PrismaEnrollmentTokenRepository';
import type { JwtTokenService } from '../../../identity/infrastructure/services/JwtTokenService';
import type { RedisSessionCache } from '../../../identity/infrastructure/services/RedisSessionCache';
import type { IAuditLogger } from '../../../identity/domain/services/IAuditLogger';
import type { PrismaCompiledPolicyRepository } from '../../../policies/infrastructure/prisma/PrismaCompiledPolicyRepository';
import type { RedisPolicyCache } from '../../../policies/infrastructure/redis/RedisPolicyCache';
import {
  PolicySigningUnavailableError,
  type PolicySigningService,
} from '../../../policies/infrastructure/crypto/PolicySigningService';
import { computePolicyConfigurationHash } from '../../../policies/infrastructure/crypto/PolicyEnvelopeCrypto';
import { createRequestSigningSignal } from '../../../policies/infrastructure/crypto/request-abort-signal';
import type {
  CachedSignedTrustBundle,
  RedisTrustBundleCache,
} from '../../../policies/infrastructure/redis/RedisTrustBundleCache';
import type {
  CompiledPolicyRollbackMetadata,
  PolicyRollbackAuthorization,
  SignedTrustBundleEnvelope,
} from '@veyonix/shared-types';
import { veyonixMetrics } from '../../../metrics/metrics.registry';
import {
  DeviceSuspendedError,
  InvalidEnrollmentTokenError,
} from '../../domain/errors/DeviceDomainError';
import {
  parseEd25519PublicKey,
  verifyEd25519ChallengeSignature,
} from '../../infrastructure/crypto/ed25519';
import {
  ACKABLE_COMMAND_STATUSES,
  NON_TERMINAL_COMMAND_STATUSES,
  isTerminalCommandStatus,
} from '../../domain/command-state';
import {
  sanitizeTelemetryPayload,
  sanitizeTelemetryUrl,
} from '../../../privacy/domain/TelemetrySanitizer';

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

const TrustPostureHeartbeatSchema = z.object({
  bundleVersion: z.number().int().nonnegative().max(1_000_000).optional(),
  lastTrustSyncAt: z.string().datetime({ offset: true }).optional(),
  trustBundleStatus: z.enum([
    'FRESH',
    'AUTHENTIC_STALE',
    'EXPIRED_BY_POLICY',
    'INVALID',
    'REVOKED',
    'UNAVAILABLE',
    'UNPROVISIONED',
  ]),
  policySequence: z.number().int().nonnegative().max(1_000_000_000).optional(),
  offlineDurationSecs: z.number().int().nonnegative().max(315_360_000).optional(),
  clockRollbackDetected: z.boolean().default(false),
  reconnectedAfterOffline: z.boolean().default(false),
  revokedKeyCount: z.number().int().nonnegative().max(10_000).optional(),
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
    trustPosture: TrustPostureHeartbeatSchema.optional(),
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
        payload: z.record(z.string(), z.unknown()).optional(),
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
        payload: z.record(z.string(), z.unknown()).optional(),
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
  resultPayload: z.record(z.string(), z.unknown()).optional(),
  errorCode: z.string().max(64).optional(),
  errorMessage: z.string().max(1024).optional(),
});

const UpdateCheckQuerySchema = z.object({
  channel: z.string().min(1).max(32).default('stable'),
  os: z.string().min(1).max(32).default('windows'),
  arch: z.string().min(1).max(32).default('x86_64'),
  currentVersion: z.string().min(1).max(64).default('0.0.0'),
});

/**
 * Compares two SemVer strings (`MAJOR.MINOR.PATCH[-prerelease]`).
 * Returns >0 if `a > b`, 0 if equal, <0 if `a < b`.
 */
function compareSemver(a: string, b: string): number {
  const parse = (raw: string) => {
    const clean = raw.trim().replace(/^v/i, '').split('+', 1)[0] ?? '0.0.0';
    const [core, pre] = clean.split('-', 2);
    const parts = (core ?? '0.0.0').split('.').map((n) => Number.parseInt(n, 10) || 0);
    return {
      major: parts[0] ?? 0,
      minor: parts[1] ?? 0,
      patch: parts[2] ?? 0,
      pre: pre ?? '',
    };
  };
  const va = parse(a);
  const vb = parse(b);
  if (va.major !== vb.major) return va.major - vb.major;
  if (va.minor !== vb.minor) return va.minor - vb.minor;
  if (va.patch !== vb.patch) return va.patch - vb.patch;
  if (va.pre === vb.pre) return 0;
  if (!va.pre) return 1; // stable > prerelease
  if (!vb.pre) return -1;
  return va.pre.localeCompare(vb.pre);
}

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
  policySigningService: PolicySigningService;
  redisTrustBundleCache?: RedisTrustBundleCache;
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

    // Atomically consume enrollment token + create enrolled device inside an ORG RLS transaction
    const device = await this.deps.prisma.$transaction(async (tx) => {
      const consumedToken = await consumeEnrollmentTokenAtomic(tx, tokenHash);
      if (!consumedToken) {
        throw new InvalidEnrollmentTokenError();
      }

      return runInOrgRlsOnTx(
        tx,
        { tenantId: consumedToken.tenantId, organizationId: consumedToken.organizationId },
        async () => {
          const created = await this.deps.deviceRepository.create({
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
            const validGroup = await this.deps.prisma.deviceGroup.findFirst({
              where: {
                id: consumedToken.groupId,
                organizationId: consumedToken.organizationId,
                deletedAt: null,
              },
              select: { id: true },
            });
            if (validGroup) {
              await this.deps.prisma.deviceGroupMembership.create({
                data: { deviceId: created.id, groupId: validGroup.id },
              });
            }
          }

          await this.deps.auditLogger.log({
            action: 'DEVICE_ENROLLED',
            targetId: created.id,
            organizationId: created.organizationId,
            source: 'AGENT',
            severity: 'INFO',
            correlationId: (request.headers['x-correlation-id'] as string) ?? null,
            ipAddress: request.ip,
            details: {
              hostname: created.hostname,
              os: created.os,
              agentVersion: created.agentVersion,
              authMode: 'ed25519',
              keyFingerprint: parsedKey.fingerprintSha256,
            },
          });

          return created;
        },
      );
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
    const device = await resolveDeviceScope(this.deps.prisma, dto.deviceId);

    if (!device || device.deletedAt || !device.ed25519PublicKey) {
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
    const device = await resolveDeviceScope(this.deps.prisma, dto.deviceId);

    if (!device || device.deletedAt || !device.ed25519PublicKey) {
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
    const device = request.device;

    const { latestCompiled, pendingCount, latestTrustBundleVersion } = await withDeviceContext(
      this.deps.prisma,
      {
        tenantId: device.tenantId,
        organizationId: device.organizationId,
        deviceId: device.id,
      },
      async (tx) => {
        const tp = dto?.trustPosture;
        await this.deps.deviceRepository.update(device.id, {
          lastSeenAt: now,
          lastIp: request.ip,
          ...(dto?.agentVersion ? { agentVersion: dto.agentVersion } : {}),
          ...(dto?.policyHash ? { lastPolicyHash: dto.policyHash } : {}),
          ...(dto?.metrics ? { latestMetrics: dto.metrics as Prisma.InputJsonValue } : {}),
          ...(tp
            ? {
                trustBundleStatus: tp.trustBundleStatus,
                ...(tp.bundleVersion !== undefined ? { trustBundleVersion: tp.bundleVersion } : {}),
                ...(tp.lastTrustSyncAt
                  ? { trustBundleSyncedAt: new Date(tp.lastTrustSyncAt) }
                  : {}),
                ...(tp.policySequence !== undefined
                  ? { lastPolicySequence: tp.policySequence }
                  : {}),
                ...(tp.offlineDurationSecs !== undefined
                  ? { lastOfflineDurationSecs: tp.offlineDurationSecs }
                  : {}),
                ...(tp.clockRollbackDetected ? { clockRollbackDetectedAt: now } : {}),
                ...(tp.reconnectedAfterOffline ? { lastReconnectedAt: now } : {}),
              }
            : {}),
        });

        if (tp?.clockRollbackDetected) {
          await this.deps.auditLogger.log({
            action: 'DEVICE_CLOCK_ROLLBACK_ALERT',
            actorId: null,
            targetId: device.id,
            organizationId: device.organizationId,
            source: 'AGENT',
            severity: 'WARNING',
            ipAddress: request.ip,
            details: {
              deviceId: device.id,
              trustBundleVersion: tp.bundleVersion ?? null,
              trustBundleStatus: tp.trustBundleStatus,
              policySequence: tp.policySequence ?? null,
            },
          });
        }
        if (tp?.reconnectedAfterOffline) {
          await this.deps.auditLogger.log({
            action: 'DEVICE_RECONNECTED_TRUST_SYNC',
            actorId: null,
            targetId: device.id,
            organizationId: device.organizationId,
            source: 'AGENT',
            severity: 'INFO',
            ipAddress: request.ip,
            details: {
              deviceId: device.id,
              trustBundleVersion: tp.bundleVersion ?? null,
              trustBundleStatus: tp.trustBundleStatus,
              offlineDurationSecs: tp.offlineDurationSecs ?? null,
            },
          });
        }

        const [compiled, pending, latestBundle] = await Promise.all([
          this.deps.compiledPolicyRepository.findByDeviceId(device.id),
          this.deps.prisma.deviceCommand.count({
            where: {
              deviceId: device.id,
              status: { in: [CommandStatus.PENDING, CommandStatus.DELIVERED] },
              expiresAt: { gt: now },
            },
          }),
          tx.signedTrustBundle.findFirst({
            where: { organizationId: device.organizationId },
            orderBy: { bundleVersion: 'desc' },
            select: { bundleVersion: true },
          }),
        ]);
        return {
          latestCompiled: compiled,
          pendingCount: pending,
          latestTrustBundleVersion: latestBundle?.bundleVersion ?? null,
        };
      },
    );

    await reply.status(200).send({
      success: true,
      data: {
        status: 'ok',
        serverTime: now.toISOString(),
        timestamp: now.toISOString(),
        latestPolicyHash: latestCompiled?.policyHash ?? null,
        latestTrustBundleVersion,
        hasPendingCommands: pendingCount > 0,
        updateAvailable: false,
      },
    });
  }

  /**
   * GET /api/v1/agent/policy — Signed policy envelope delivery (VEYONIX-POLICY-ENVELOPE-V1)
   * with conditional ETag / If-None-Match caching. Fails closed (503) if signing is unavailable.
   */
  async getPolicy(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.device) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Device authentication required.' },
      });
      return;
    }

    // Fail closed immediately when policy signing key is unavailable — never fall back to unsigned
    if (!this.deps.policySigningService.isAvailable()) {
      throw new PolicySigningUnavailableError();
    }

    const device = request.device;
    const deviceId = device.id;
    let compiled = await this.deps.redisPolicyCache
      .getCompiledPolicy(deviceId, device.organizationId)
      .catch(() => null);
    if (!compiled) {
      compiled = await withDeviceContext(
        this.deps.prisma,
        {
          tenantId: device.tenantId,
          organizationId: device.organizationId,
          deviceId,
        },
        () => this.deps.compiledPolicyRepository.findByDeviceId(deviceId),
      );
      if (compiled) {
        await this.deps.redisPolicyCache
          .setCompiledPolicy(deviceId, compiled)
          .catch(() => undefined);
      }
    }

    // Defense-in-depth cross-organization isolation check before signing
    if (compiled && compiled.organizationId && compiled.organizationId !== device.organizationId) {
      throw new AppError({
        code: 'CROSS_TENANT_POLICY_MISMATCH',
        message: 'Compiled policy does not belong to the authenticated device organization.',
        statusCode: 403,
      });
    }

    const configuration = (compiled?.configuration ?? {}) as Record<string, unknown>;
    const hash = computePolicyConfigurationHash(configuration);
    const etag = `"${hash}"`;
    const ifNoneMatch = request.headers['if-none-match'];
    const normalizedClientHash =
      typeof ifNoneMatch === 'string'
        ? ifNoneMatch.replace(/^W\//, '').replace(/^"|"$/g, '')
        : null;
    if (normalizedClientHash && normalizedClientHash === hash) {
      void reply.header('ETag', etag);
      await reply.status(304).send();
      return;
    }

    const sequence = compiled?.version ?? 0;
    const effectivePolicyVersion = compiled?.effectivePolicyVersion ?? sequence;
    const compiledAtIso = compiled
      ? new Date(compiled.compiledAt).toISOString()
      : new Date().toISOString();
    const policyId = compiled?.id ?? `empty:${deviceId}`;

    let rollbackAuth: PolicyRollbackAuthorization | undefined;
    const rawRollback = compiled?.rollbackMetadata;
    if (rawRollback && typeof rawRollback === 'object' && !Array.isArray(rawRollback)) {
      const meta = rawRollback as Partial<CompiledPolicyRollbackMetadata>;
      if (
        typeof meta.targetPolicyVersion === 'number' &&
        Number.isSafeInteger(meta.targetPolicyVersion) &&
        meta.targetPolicyVersion >= 0 &&
        typeof meta.reason === 'string' &&
        meta.reason.trim().length > 0
      ) {
        rollbackAuth = {
          targetPolicyVersion: meta.targetPolicyVersion,
          reason: meta.reason.trim(),
        };
      }
    }

    const signingSignal = createRequestSigningSignal(request, reply);
    let envelope: Awaited<ReturnType<PolicySigningService['signDevicePolicy']>>['envelope'];
    let policyHash: string;
    try {
      const signed = await this.deps.policySigningService.signDevicePolicy(
        {
          policyId,
          policyVersion: effectivePolicyVersion,
          sequence,
          organizationId: device.organizationId,
          deviceId,
          configuration,
          compiledAt: compiledAtIso,
          ...(rollbackAuth ? { rollback: rollbackAuth } : {}),
        },
        {
          signal: signingSignal.signal,
          correlationId: signingSignal.correlationId,
        },
      );
      envelope = signed.envelope;
      policyHash = signed.policyHash;
    } finally {
      signingSignal.cleanup();
    }

    void reply.header('ETag', `"${policyHash}"`);
    await reply.status(200).send({
      success: true,
      data: {
        version: effectivePolicyVersion,
        sequence,
        hash: policyHash,
        compiledAt: compiledAtIso,
        modules: configuration,
        ...(rollbackAuth ? { rollback: rollbackAuth } : {}),
        envelope,
      },
    });
  }

  /**
   * GET /api/v1/agent/trust-bundle — Authenticated delivery of the latest durable
   * signed `VEYONIX-TRUST-BUNDLE-V1` envelope for this device's organization (DEF-022).
   * PostgreSQL is authoritative; Redis is an optional invalidatable read-through cache.
   */
  async getTrustBundle(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.device) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Device authentication required.' },
      });
      return;
    }

    const device = request.device;
    let bundle: CachedSignedTrustBundle | null = null;
    if (this.deps.redisTrustBundleCache) {
      bundle = await this.deps.redisTrustBundleCache
        .getLatest(device.organizationId)
        .catch(() => null);
    }

    if (!bundle) {
      const dbBundle = await withDeviceContext(
        this.deps.prisma,
        {
          tenantId: device.tenantId,
          organizationId: device.organizationId,
          deviceId: device.id,
        },
        (tx) =>
          tx.signedTrustBundle.findFirst({
            where: { organizationId: device.organizationId },
            orderBy: { bundleVersion: 'desc' },
          }),
      );
      if (dbBundle) {
        bundle = {
          id: dbBundle.id,
          organizationId: dbBundle.organizationId,
          bundleVersion: dbBundle.bundleVersion,
          issuerKeyId: dbBundle.issuerKeyId,
          payloadSha256: dbBundle.payloadSha256,
          envelope: dbBundle.envelopeJson as unknown as SignedTrustBundleEnvelope,
          issuedAt: dbBundle.issuedAt.toISOString(),
          expiresAt: dbBundle.expiresAt ? dbBundle.expiresAt.toISOString() : null,
        };
        if (this.deps.redisTrustBundleCache) {
          await this.deps.redisTrustBundleCache
            .setLatestIfNewer(device.organizationId, bundle)
            .catch(() => undefined);
        }
      }
    }

    if (!bundle) {
      await reply.status(404).send({
        success: false,
        error: {
          code: 'TRUST_BUNDLE_NOT_FOUND',
          message: 'No signed trust bundle has been published for this organization.',
        },
      });
      return;
    }

    if (bundle.organizationId !== device.organizationId) {
      throw new AppError({
        code: 'CROSS_TENANT_TRUST_BUNDLE_MISMATCH',
        message: 'Trust bundle does not belong to the authenticated device organization.',
        statusCode: 403,
      });
    }

    const etagToken = `v${bundle.bundleVersion}:${bundle.payloadSha256}`;
    const etag = `"${etagToken}"`;
    const ifNoneMatch = request.headers['if-none-match'];
    const normalizedClientEtag =
      typeof ifNoneMatch === 'string'
        ? ifNoneMatch.replace(/^W\//, '').replace(/^"|"$/g, '')
        : null;
    void reply.header('ETag', etag);

    if (normalizedClientEtag && normalizedClientEtag === etagToken) {
      await reply.status(304).send();
      return;
    }

    await reply.status(200).send({
      success: true,
      data: {
        id: bundle.id,
        organizationId: bundle.organizationId,
        bundleVersion: bundle.bundleVersion,
        issuerKeyId: bundle.issuerKeyId,
        payloadSha256: bundle.payloadSha256,
        issuedAt: bundle.issuedAt,
        expiresAt: bundle.expiresAt,
        envelope: bundle.envelope,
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
    const device = request.device;
    const deviceId = device.id;
    const organizationId = device.organizationId;

    const result = await withDeviceContext(
      this.deps.prisma,
      {
        tenantId: device.tenantId,
        organizationId,
        deviceId,
      },
      async (tx) => {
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

        // T0E-PERF-001: Bulk UNNEST dedup + insert (2 SQL round-trips per collection instead of 2N).
        if (dto.hostMetrics.length > 0) {
          const seenMetricIds = new Set<string>();
          const uniqueMetrics: typeof dto.hostMetrics = [];
          for (const m of dto.hostMetrics) {
            if (seenMetricIds.has(m.eventId)) continue;
            seenMetricIds.add(m.eventId);
            uniqueMetrics.push(m);
          }

          const metricEventIds = uniqueMetrics.map((m) => m.eventId);
          const metricOccurredAts = uniqueMetrics.map((m) => m.occurredAt);
          const claimedMetricRows = await tx.$queryRaw<Array<{ eventId: string }>>`
            INSERT INTO "telemetry_event_dedup" ("deviceId", "eventId", "occurredAt")
            SELECT ${deviceId}::uuid, d.event_id, d.occurred_at
            FROM UNNEST(${metricEventIds}::uuid[], ${metricOccurredAts}::timestamp[]) AS d(event_id, occurred_at)
            ON CONFLICT ("deviceId", "eventId") DO NOTHING
            RETURNING "eventId"
          `;
          const claimedMetricSet = new Set(claimedMetricRows.map((r) => r.eventId));
          const claimedMetrics = uniqueMetrics.filter((m) => claimedMetricSet.has(m.eventId));

          if (claimedMetrics.length > 0) {
            await tx.$executeRaw`
              INSERT INTO "telemetry_host_metrics" (
                "eventId", "organizationId", "deviceId", "occurredAt",
                "cpuPercent", "memoryUsedMb", "memoryTotalMb", "diskFreeGb", "uptimeSecs", "payload"
              )
              SELECT
                t.event_id,
                ${organizationId}::uuid,
                ${deviceId}::uuid,
                t.occurred_at,
                t.cpu_percent,
                t.memory_used_mb,
                t.memory_total_mb,
                t.disk_free_gb,
                t.uptime_secs,
                t.payload::jsonb
              FROM UNNEST(
                ${claimedMetrics.map((m) => m.eventId)}::uuid[],
                ${claimedMetrics.map((m) => m.occurredAt)}::timestamp[],
                ${claimedMetrics.map((m) => m.cpuPercent ?? null)}::double precision[],
                ${claimedMetrics.map((m) => m.memoryUsedMb ?? null)}::double precision[],
                ${claimedMetrics.map((m) => m.memoryTotalMb ?? null)}::double precision[],
                ${claimedMetrics.map((m) => m.diskFreeGb ?? null)}::double precision[],
                ${claimedMetrics.map((m) => m.uptimeSecs ?? null)}::bigint[],
                ${claimedMetrics.map((m) => {
                  const clean = sanitizeTelemetryPayload(m.payload);
                  return clean ? JSON.stringify(clean) : null;
                })}::text[]
              ) AS t(event_id, occurred_at, cpu_percent, memory_used_mb, memory_total_mb, disk_free_gb, uptime_secs, payload)
            `;
          }
          acceptedCount += claimedMetrics.length;
          duplicateCount += dto.hostMetrics.length - claimedMetrics.length;
        }

        if (dto.activityEvents.length > 0) {
          const seenEventIds = new Set<string>();
          const uniqueEvents: typeof dto.activityEvents = [];
          for (const ev of dto.activityEvents) {
            if (seenEventIds.has(ev.eventId)) continue;
            seenEventIds.add(ev.eventId);
            uniqueEvents.push(ev);
          }

          const evIds = uniqueEvents.map((ev) => ev.eventId);
          const evOccurredAts = uniqueEvents.map((ev) => ev.occurredAt);
          const claimedEventRows = await tx.$queryRaw<Array<{ eventId: string }>>`
            INSERT INTO "telemetry_event_dedup" ("deviceId", "eventId", "occurredAt")
            SELECT ${deviceId}::uuid, d.event_id, d.occurred_at
            FROM UNNEST(${evIds}::uuid[], ${evOccurredAts}::timestamp[]) AS d(event_id, occurred_at)
            ON CONFLICT ("deviceId", "eventId") DO NOTHING
            RETURNING "eventId"
          `;
          const claimedEventSet = new Set(claimedEventRows.map((r) => r.eventId));
          const claimedEvents = uniqueEvents.filter((ev) => claimedEventSet.has(ev.eventId));

          if (claimedEvents.length > 0) {
            await tx.$executeRaw`
              INSERT INTO "telemetry_activity_events" (
                "eventId", "organizationId", "deviceId", "occurredAt",
                "eventType", "action", "target", "payload"
              )
              SELECT
                t.event_id,
                ${organizationId}::uuid,
                ${deviceId}::uuid,
                t.occurred_at,
                t.event_type,
                t.action,
                t.target,
                t.payload::jsonb
              FROM UNNEST(
                ${claimedEvents.map((ev) => ev.eventId)}::uuid[],
                ${claimedEvents.map((ev) => ev.occurredAt)}::timestamp[],
                ${claimedEvents.map((ev) => ev.eventType)}::text[],
                ${claimedEvents.map((ev) => ev.action)}::text[],
                ${claimedEvents.map((ev) => (ev.target ? sanitizeTelemetryUrl(ev.target).sanitizedUrl : null))}::text[],
                ${claimedEvents.map((ev) => {
                  const clean = sanitizeTelemetryPayload(ev.payload);
                  return clean ? JSON.stringify(clean) : null;
                })}::text[]
              ) AS t(event_id, occurred_at, event_type, action, target, payload)
            `;
          }
          acceptedCount += claimedEvents.length;
          duplicateCount += dto.activityEvents.length - claimedEvents.length;
        }

        // T0K-BE-016: Idempotent batch record insert (eliminates 409 P2002 on concurrent retries)
        await tx.$executeRaw`
          INSERT INTO "telemetry_batches" (
            "organizationId", "deviceId", "batchId", "acceptedCount", "duplicateCount", "receivedAt"
          )
          VALUES (
            ${organizationId}::uuid,
            ${deviceId}::uuid,
            ${dto.batchId}::uuid,
            ${acceptedCount},
            ${duplicateCount},
            NOW()
          )
          ON CONFLICT ("deviceId", "batchId") DO NOTHING
        `;

        return { batchId: dto.batchId, acceptedCount, duplicateCount };
      },
    );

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
    const device = request.device;
    const commands = await withDeviceContext(
      this.deps.prisma,
      {
        tenantId: device.tenantId,
        organizationId: device.organizationId,
        deviceId: device.id,
      },
      () =>
        this.deps.prisma.deviceCommand.findMany({
          where: {
            deviceId: device.id,
            status: { in: [CommandStatus.PENDING, CommandStatus.DELIVERED] },
            expiresAt: { gt: now },
          },
          orderBy: { createdAt: 'asc' },
          take: limit,
        }),
    );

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
    CommandAckBodySchema.parse(request.body ?? undefined);
    const device = request.device;

    const ackResult = await withDeviceContext(
      this.deps.prisma,
      {
        tenantId: device.tenantId,
        organizationId: device.organizationId,
        deviceId: device.id,
      },
      async () => {
        const existing = await this.deps.prisma.deviceCommand.findFirst({
          where: { id: commandId, deviceId: device.id },
        });
        if (!existing) {
          throw new AppError({
            code: 'NOT_FOUND',
            message: `Command ${commandId} not found for this device.`,
            statusCode: 404,
          });
        }

        const now = new Date();
        if (existing.expiresAt <= now) {
          throw new AppError({
            code: 'COMMAND_EXPIRED',
            message: `Command ${commandId} has expired and can no longer be acknowledged.`,
            statusCode: 409,
          });
        }

        const updated = await this.deps.prisma.deviceCommand.updateMany({
          where: {
            id: existing.id,
            deviceId: device.id,
            status: { in: [...ACKABLE_COMMAND_STATUSES] },
            expiresAt: { gt: now },
          },
          data: {
            status: CommandStatus.ACKNOWLEDGED,
            ackedAt: now,
          },
        });

        if (updated.count === 1) {
          return { commandId: existing.id, status: CommandStatus.ACKNOWLEDGED };
        }

        const latest = await this.deps.prisma.deviceCommand.findFirst({
          where: { id: existing.id, deviceId: device.id },
          select: { id: true, status: true },
        });
        return { commandId: existing.id, status: latest?.status ?? existing.status };
      },
    );

    await reply.status(200).send({
      success: true,
      data: ackResult,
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
    const device = request.device;
    const completedAt = new Date();

    const { existing, updated } = await withDeviceContext(
      this.deps.prisma,
      {
        tenantId: device.tenantId,
        organizationId: device.organizationId,
        deviceId: device.id,
      },
      async () => {
        const found = await this.deps.prisma.deviceCommand.findFirst({
          where: { id: commandId, deviceId: device.id },
        });
        if (!found) {
          throw new AppError({
            code: 'NOT_FOUND',
            message: `Command ${commandId} not found for this device.`,
            statusCode: 404,
          });
        }

        if (isTerminalCommandStatus(found.status)) {
          throw new AppError({
            code: 'COMMAND_ALREADY_FINALIZED',
            message: `Command ${commandId} is already in terminal state ${found.status}.`,
            statusCode: 409,
          });
        }

        // T0K-BE-008: Enforce expiresAt on command result submission
        if (found.expiresAt <= completedAt) {
          throw new AppError({
            code: 'COMMAND_EXPIRED',
            message: `Command ${commandId} has expired and can no longer be finalized.`,
            statusCode: 409,
          });
        }

        const nextStatus =
          dto.status === 'SUCCEEDED' ? CommandStatus.SUCCEEDED : CommandStatus.FAILED;
        const sanitizedResult = dto.resultPayload
          ? sanitizeTelemetryPayload(dto.resultPayload)
          : null;

        const conditionalUpdate = await this.deps.prisma.deviceCommand.updateMany({
          where: {
            id: found.id,
            deviceId: device.id,
            status: { in: [...NON_TERMINAL_COMMAND_STATUSES] },
            expiresAt: { gt: completedAt },
          },
          data: {
            status: nextStatus,
            completedAt,
            ...(sanitizedResult ? { resultPayload: sanitizedResult as Prisma.InputJsonValue } : {}),
            ...(dto.errorCode ? { errorCode: dto.errorCode } : {}),
            ...(dto.errorMessage ? { errorMessage: dto.errorMessage } : {}),
          },
        });

        if (conditionalUpdate.count === 0) {
          throw new AppError({
            code: 'COMMAND_ALREADY_FINALIZED',
            message: `Command ${commandId} was already finalized concurrently.`,
            statusCode: 409,
          });
        }

        await this.deps.auditLogger.log({
          action: 'COMMAND_COMPLETED',
          targetId: found.deviceId,
          organizationId: found.organizationId,
          source: 'AGENT',
          severity: dto.status === 'SUCCEEDED' ? 'INFO' : 'WARNING',
          details: { commandId: found.id, type: found.type, status: nextStatus },
        });

        return { existing: found, updated: { id: found.id, status: nextStatus } };
      },
    );

    const latencySeconds = Math.max(
      0,
      (completedAt.getTime() - existing.createdAt.getTime()) / 1000,
    );
    veyonixMetrics.commandsLatencySeconds.observe({ type: existing.type }, latencySeconds);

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

    if (!latest || compareSemver(latest.version, query.currentVersion) <= 0) {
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
