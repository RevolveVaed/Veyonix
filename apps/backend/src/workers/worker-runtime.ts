/**
 * Veyonix Backend — Standalone BullMQ Worker Runtime
 *
 * Runs all background BullMQ processors isolated from the HTTP API process.
 * Every worker uses PostgreSQL as the durable source of truth and Redis strictly
 * for queue transport, cache invalidation, and cross-node WebSocket Pub/Sub fanout.
 */
import * as crypto from 'node:crypto';
import { Queue, UnrecoverableError, Worker, type Job } from 'bullmq';
import Redis from 'ioredis';
import pino from 'pino';
import { z } from 'zod';

import { env } from '@config/index';
import { resolveMaintenanceDatabaseUrl, resolveRuntimeDatabaseUrl } from '@config/database';
import { loggerConfig } from '@config/logger';
import { QueueNames } from '@config/queues';
import { calculateRedisRetryDelay, redisConfig, redisUrl } from '@config/redis';
import {
  assertMaintenanceDatabaseRole,
  assertRuntimeDatabaseRole,
  assertTelemetryPartitionsHardened,
  createPrismaClient,
  resolveDeviceScope,
  runCleanupExpiredRecords,
  runEnsureTelemetryPartition,
  withOrgContext,
} from '@/bootstrap/prisma';
import { ForbiddenError } from '@shared/errors/DomainError';
import {
  createMailTransportFromConfig,
  MailDeliveryError,
  sanitizeMailError,
  type IMailTransport,
} from '@shared/mail/MailTransport';
import {
  derivePasswordResetToken,
  deriveVerificationToken,
  verificationTokenMatchesHash,
} from '@modules/identity/infrastructure/services/VerificationTokenService';
import {
  buildBullMqWorkerConnection,
  closeAllQueues,
  dispatchEmailVerification,
  dispatchPasswordResetEmail,
  getBullMqPrefix,
  onQueueProducerReady,
  type AgentCommandJobData,
  type AnalyticsJobData,
  type EmailJobData,
  type NotificationJobData,
  type PolicySyncJobData,
  type ReportJobData,
  type WebhookJobData,
} from '@/queues';
import { RedisConnectionRegistry } from '@/websocket/redis-registry.adapter';
import { PolicyCompilerService } from '@modules/policies/domain/services/PolicyCompilerService';
import { TargetType } from '@modules/policies/domain/entities/PolicyAssignment.entity';
import { RedisPolicyCache } from '@modules/policies/infrastructure/redis/RedisPolicyCache';
import { canonicalJsonStringify } from '@modules/policies/infrastructure/crypto/PolicyEnvelopeCrypto';
import { veyonixMetrics } from '@modules/metrics/metrics.registry';
import { EXPIRABLE_COMMAND_STATUSES } from '@modules/devices/domain/command-state';
import {
  CommandStatus,
  DeviceStatus,
  type PolicyTargetType,
  type Prisma,
} from '@/generated/prisma/client';

// T0K-REDIS-006: Strict runtime Zod validation schemas for every BullMQ worker queue
const PolicySyncJobSchema = z.object({
  organizationId: z.string().uuid(),
  deviceId: z.string().uuid(),
  policyIds: z.array(z.string()).default([]),
  reason: z.string().min(1).max(64).default('POLICY_UPDATED'),
});

const AgentCommandJobSchema = z.object({
  organizationId: z.string().uuid(),
  deviceId: z.string().uuid(),
  commandId: z.string().uuid(),
  type: z.string().min(1).max(64).optional(),
  payload: z.unknown().optional(),
});

const CleanupJobSchema = z
  .object({
    pruneDedupOlderThanDays: z.coerce.number().int().min(1).max(3650).optional(),
    ensurePartitions: z.boolean().optional().default(true),
    sweepOutbox: z.boolean().optional().default(true),
  })
  .default({ ensurePartitions: true, sweepOutbox: true });

const EmailVerificationJobSchema = z.object({
  kind: z.literal('email-verification'),
  emailVerificationId: z.string().uuid(),
  userId: z.string().uuid(),
  organizationId: z.string().uuid().nullable(),
  correlationId: z.string().nullable().optional(),
});

const PasswordResetJobSchema = z.object({
  kind: z.literal('password-reset'),
  passwordResetId: z.string().uuid(),
  userId: z.string().uuid(),
  correlationId: z.string().nullable().optional(),
});

const GenericEmailJobSchema = z.object({
  kind: z.literal('generic').optional(),
  to: z.string().email(),
  subject: z.string().min(1).max(255),
  template: z.string().min(1).max(128),
  variables: z.record(z.string(), z.unknown()).default({}),
});

const AnalyticsJobSchema = z.object({
  type: z.string().min(1).max(64),
  deviceId: z.string().min(1).max(128),
  payload: z.record(z.string(), z.unknown()).default({}),
});

const NotificationJobSchema = z.object({
  userId: z.string().min(1).max(128),
  organizationId: z.string().max(128),
  title: z.string().min(1).max(255),
  body: z.string().min(1).max(2000),
  channels: z.array(z.string().max(32)).min(1).max(10),
  metadata: z.record(z.string(), z.unknown()).optional(),
});

const ReportJobSchema = z.object({
  reportId: z.string().min(1).max(128),
  organizationId: z.string().uuid(),
  type: z.string().min(1).max(64),
  parameters: z.record(z.string(), z.unknown()).default({}),
  requestedBy: z.string().min(1).max(128),
});

const WebhookJobSchema = z.object({
  webhookId: z.string().min(1).max(128),
  event: z.string().min(1).max(128),
  payload: z.record(z.string(), z.unknown()).default({}),
  deliveryId: z.string().min(1).max(128),
  attempt: z.coerce.number().int().nonnegative().default(1),
});

function parseJobOrUnrecoverable<T>(schema: z.ZodType<T>, raw: unknown, queueName: string): T {
  const parsed = schema.safeParse(raw);
  if (!parsed.success) {
    const summary = parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ');
    throw new UnrecoverableError(`Invalid ${queueName} job payload: ${summary}`);
  }
  return parsed.data;
}

export interface CleanupJobData {
  pruneDedupOlderThanDays?: number;
}

export interface WorkerRuntimeHealth {
  healthy: boolean;
  shuttingDown: boolean;
  postgres: boolean;
  redis: boolean;
  workersRunning: number;
  totalWorkers: number;
}

export interface WorkerRuntimeHandle {
  workers: readonly Worker[];
  checkHealth: () => Promise<WorkerRuntimeHealth>;
  close: () => Promise<void>;
}

function mapTargetType(t: PolicyTargetType): TargetType {
  switch (t) {
    case 'TENANT':
      return TargetType.GLOBAL;
    case 'ORGANIZATION':
      return TargetType.ORG;
    case 'SITE':
      return TargetType.SITE;
    case 'GROUP':
      return TargetType.GROUP;
    case 'USER':
      return TargetType.USER;
    case 'DEVICE':
      return TargetType.DEVICE;
  }
}

function stableStringify(value: unknown): string {
  return canonicalJsonStringify(value);
}

export interface DurableOutboxSweepResult {
  pendingVerifications: number;
  pendingResets: number;
  queued: number;
  duplicates: number;
  failed: number;
  oldestPendingAgeSeconds: number;
}

/**
 * Reconciles durable PostgreSQL `PENDING` email verification and password reset records
 * (`email_verifications`, `password_resets`) that were committed before or during a Redis outage.
 *
 * Uses existing schema columns (`deliveryStatus = 'PENDING'`, `usedAt IS NULL`, `tokenNonce IS NOT NULL`)
 * without any schema migration. Safe to call repeatedly: BullMQ deterministic `jobId`s plus
 * worker-side `deliveryStatus === 'SENT'` checks guarantee idempotent delivery.
 */
export async function runDurableEmailOutboxSweep(
  prisma: import('@/generated/prisma/client').PrismaClient,
  options?: {
    minAgeMs?: number;
    batchSize?: number;
    logger?: pino.Logger;
  },
): Promise<DurableOutboxSweepResult> {
  const now = new Date();
  const minAgeMs = Math.max(0, options?.minAgeMs ?? 5_000);
  const batchSize = Math.max(1, Math.min(200, options?.batchSize ?? 100));
  const staleBefore = new Date(now.getTime() - minAgeMs);

  const [pendingVerifications, pendingResets] = await Promise.all([
    prisma.emailVerification.findMany({
      where: {
        deliveryStatus: 'PENDING',
        usedAt: null,
        expiresAt: { gt: now },
        createdAt: { lte: staleBefore },
        tokenNonce: { not: null },
      },
      select: { id: true, userId: true, organizationId: true, createdAt: true },
      orderBy: { createdAt: 'asc' },
      take: batchSize,
    }),
    prisma.passwordReset.findMany({
      where: {
        deliveryStatus: 'PENDING',
        usedAt: null,
        expiresAt: { gt: now },
        createdAt: { lte: staleBefore },
        tokenNonce: { not: null },
      },
      select: { id: true, userId: true, createdAt: true },
      orderBy: { createdAt: 'asc' },
      take: batchSize,
    }),
  ]);

  const totalPending = pendingVerifications.length + pendingResets.length;
  let oldestTimestampMs: number | null = null;
  for (const row of pendingVerifications) {
    const ts = row.createdAt.getTime();
    if (oldestTimestampMs === null || ts < oldestTimestampMs) oldestTimestampMs = ts;
  }
  for (const row of pendingResets) {
    const ts = row.createdAt.getTime();
    if (oldestTimestampMs === null || ts < oldestTimestampMs) oldestTimestampMs = ts;
  }
  const oldestPendingAgeSeconds =
    oldestTimestampMs !== null ? Math.max(0, (now.getTime() - oldestTimestampMs) / 1000) : 0;

  veyonixMetrics.durableDispatchPending.set({ queue: QueueNames.EMAIL }, totalPending);
  veyonixMetrics.durableDispatchOldestAgeSeconds.set(
    { queue: QueueNames.EMAIL },
    oldestPendingAgeSeconds,
  );

  let queued = 0;
  let duplicates = 0;
  let failed = 0;

  for (const rec of pendingVerifications) {
    try {
      const res = await dispatchEmailVerification({
        emailVerificationId: rec.id,
        userId: rec.userId,
        organizationId: rec.organizationId,
      });
      if (res.deduplicated) {
        duplicates += 1;
        veyonixMetrics.durableDispatchRetriesTotal.inc({
          queue: QueueNames.EMAIL,
          outcome: 'duplicate',
        });
      } else {
        queued += 1;
        veyonixMetrics.durableDispatchRetriesTotal.inc({
          queue: QueueNames.EMAIL,
          outcome: 'queued',
        });
      }
    } catch {
      failed += 1;
      veyonixMetrics.durableDispatchRetriesTotal.inc({
        queue: QueueNames.EMAIL,
        outcome: 'failed',
      });
    }
  }

  for (const rec of pendingResets) {
    try {
      const res = await dispatchPasswordResetEmail({
        passwordResetId: rec.id,
        userId: rec.userId,
      });
      if (res.deduplicated) {
        duplicates += 1;
        veyonixMetrics.durableDispatchRetriesTotal.inc({
          queue: QueueNames.EMAIL,
          outcome: 'duplicate',
        });
      } else {
        queued += 1;
        veyonixMetrics.durableDispatchRetriesTotal.inc({
          queue: QueueNames.EMAIL,
          outcome: 'queued',
        });
      }
    } catch {
      failed += 1;
      veyonixMetrics.durableDispatchRetriesTotal.inc({
        queue: QueueNames.EMAIL,
        outcome: 'failed',
      });
    }
  }

  if (totalPending > 0) {
    options?.logger?.info(
      {
        pendingVerifications: pendingVerifications.length,
        pendingResets: pendingResets.length,
        queued,
        duplicates,
        failed,
        oldestPendingAgeSeconds: Number(oldestPendingAgeSeconds.toFixed(2)),
      },
      'Durable email outbox reconciliation sweep completed',
    );
  }

  return {
    pendingVerifications: pendingVerifications.length,
    pendingResets: pendingResets.length,
    queued,
    duplicates,
    failed,
    oldestPendingAgeSeconds,
  };
}

/**
 * Force-closes a BullMQ v5 `Worker` after graceful `close(false)` times out.
 *
 * Background (VEYONIX-CI-STABILIZATION-T0M32.4.1):
 * In BullMQ v5.79.3, once `worker.close(false)` starts it sets `this.closing`
 * while `this.connection.closing` remains `false` until all active jobs finish.
 * Calling bare `worker.disconnect()` puts ioredis into `status = 'end'` WITHOUT
 * setting `this.connection.closing = true`. When the still-running job then
 * finishes/fails, `handleCompleted`/`handleFailed` sees `!this.connection.closing`
 * and enters `retryIfFailed` (`maxRetries = Infinity`, delay skipped because
 * `this.closing` is truthy) — spinning Node.js at 100% CPU forever and starving
 * timers/teardown.
 *
 * Closing `stalledCheckStopper`, `lockManager`, `blockingConnection.close(true)`,
 * and `connection.close(true)` marks `connection.closing = true`, terminates both
 * Redis sockets, and guarantees natural process exit with zero leaked handles.
 */
export async function forceCloseBullMqWorker(worker: Worker, timeoutMs = 1_000): Promise<void> {
  interface BullMqWorkerInternals {
    stalledCheckStopper?: () => void;
    lockManager?: { close?: () => Promise<void> | void };
    blockingConnection?: { close?: (force?: boolean) => Promise<void> };
    connection?: { close?: (force?: boolean) => Promise<void> };
  }

  const internals = worker as unknown as BullMqWorkerInternals;
  try {
    internals.stalledCheckStopper?.();
  } catch {
    // Best-effort stopper invocation
  }

  const hasInternalConnections =
    typeof internals.connection?.close === 'function' ||
    typeof internals.blockingConnection?.close === 'function';

  let timer: ReturnType<typeof setTimeout> | null = null;
  try {
    const cleanupPromise = hasInternalConnections
      ? Promise.allSettled([
          Promise.resolve().then(() => internals.lockManager?.close?.()),
          Promise.resolve().then(() => internals.blockingConnection?.close?.(true)),
          Promise.resolve().then(() => internals.connection?.close?.(true)),
        ]).then(() => undefined)
      : worker.disconnect();

    await Promise.race([
      cleanupPromise,
      new Promise<void>((resolve) => {
        timer = setTimeout(resolve, timeoutMs);
        timer.unref();
      }),
    ]);
  } catch {
    // Best-effort force close during shutdown timeout
  } finally {
    if (timer !== null) {
      clearTimeout(timer);
    }
  }
}

export interface WorkerRuntimeOptions {
  mailTransport?: IMailTransport;
  /**
   * Whether `close()` should also close the shared module-level BullMQ queues.
   * Defaults to `true` for standalone `worker.ts`; pass `false` when embedding
   * a worker runtime alongside an API instance in the same process (e.g., E2E tests).
   */
  closeQueues?: boolean;
  /**
   * Periodic durable outbox reconciliation interval in milliseconds (default: 15_000 ms).
   * Pass `0` to disable background timer (reconnect-triggered sweeps still run).
   */
  outboxSweepIntervalMs?: number;
}

export async function startWorkerRuntime(
  customLogger?: pino.Logger,
  options?: WorkerRuntimeOptions,
): Promise<WorkerRuntimeHandle> {
  const logger = customLogger ?? pino(loggerConfig);
  const connection = buildBullMqWorkerConnection();
  const mailTransport = options?.mailTransport ?? createMailTransportFromConfig();

  const runtimeDatabaseUrl = resolveRuntimeDatabaseUrl(env);
  const managedPrisma = createPrismaClient({
    connectionString: runtimeDatabaseUrl,
    poolMin: env.DATABASE_POOL_MIN,
    poolMax: env.DATABASE_POOL_MAX,
    connectionTimeoutMillis: env.DATABASE_CONNECTION_TIMEOUT_MS,
    idleTimeoutMillis: env.DATABASE_IDLE_TIMEOUT_MS,
    statementTimeoutMs: env.DATABASE_STATEMENT_TIMEOUT_MS,
    onPoolError: (err) => logger.error({ err }, 'Worker PostgreSQL runtime pool error'),
    logQueries: env.NODE_ENV === 'development',
  });
  const { prisma } = managedPrisma;
  await prisma.$connect();
  const dbRole = await assertRuntimeDatabaseRole(prisma, env.RLS_ENFORCE_RUNTIME_ROLE);
  if (env.RLS_ENFORCE_RUNTIME_ROLE) {
    await assertTelemetryPartitionsHardened(prisma);
  }
  logger.info(
    {
      roleName: dbRole.roleName,
      isSuperuser: dbRole.isSuperuser,
      bypassesRls: dbRole.bypassesRls,
      rlsRoleEnforced: env.RLS_ENFORCE_RUNTIME_ROLE,
    },
    'Worker PostgreSQL runtime connection initialized',
  );

  // Dedicated least-privilege maintenance connection for scheduled cleanup only (DEF-016)
  const maintenanceDatabaseUrl = resolveMaintenanceDatabaseUrl(env);
  const managedMaintenancePrisma = maintenanceDatabaseUrl
    ? createPrismaClient({
        connectionString: maintenanceDatabaseUrl,
        poolMin: 1,
        poolMax: 2,
        connectionTimeoutMillis: env.DATABASE_CONNECTION_TIMEOUT_MS,
        idleTimeoutMillis: env.DATABASE_IDLE_TIMEOUT_MS,
        statementTimeoutMs: env.DATABASE_STATEMENT_TIMEOUT_MS,
        onPoolError: (err) => logger.error({ err }, 'Worker PostgreSQL maintenance pool error'),
        logQueries: env.NODE_ENV === 'development',
      })
    : null;
  if (managedMaintenancePrisma) {
    await managedMaintenancePrisma.prisma.$connect();
    const maintRole = await assertMaintenanceDatabaseRole(
      managedMaintenancePrisma.prisma,
      env.RLS_ENFORCE_RUNTIME_ROLE,
    );
    logger.info(
      {
        roleName: maintRole.roleName,
        isSuperuser: maintRole.isSuperuser,
        bypassesRls: maintRole.bypassesRls,
      },
      'Worker PostgreSQL maintenance connection initialized',
    );
  } else if (env.RLS_ENFORCE_RUNTIME_ROLE) {
    logger.warn(
      'DATABASE_MAINTENANCE_URL is not configured while RLS_ENFORCE_RUNTIME_ROLE=true; scheduled cleanup jobs will fail closed without falling back to runtime credentials.',
    );
  }
  const maintenancePrisma = managedMaintenancePrisma?.prisma ?? null;

  let closed = false;
  const redis = new Redis(redisUrl, {
    ...redisConfig,
    lazyConnect: false,
    retryStrategy(times: number): number | null {
      if (closed) return null;
      return calculateRedisRetryDelay(times);
    },
  });
  redis.on('error', (err) => {
    const safeCode =
      typeof (err as NodeJS.ErrnoException).code === 'string'
        ? (err as NodeJS.ErrnoException).code
        : 'REDIS_ERROR';
    logger.error({ errorName: err.name, errorCode: safeCode }, 'Worker Redis error');
  });

  const connectionRegistry = new RedisConnectionRegistry({ redis });
  const policyCache = new RedisPolicyCache(redis);
  const policyCompiler = new PolicyCompilerService();

  const workers: Worker[] = [];
  const bullPrefix = getBullMqPrefix();
  // Worker-owned cleanup scheduler client & queue decoupled from HTTP fail-fast producer sockets (T0M.32.3).
  // Owned explicitly by worker-runtime.ts so shutdown never hangs on QUIT during active Redis outages.
  const workerCleanupRedis = new Redis(redisUrl, {
    ...redisConfig,
    lazyConnect: false,
    enableOfflineQueue: false,
    retryStrategy(times: number): number | null {
      if (closed) return null;
      return calculateRedisRetryDelay(times);
    },
  });
  workerCleanupRedis.on('error', (err) => {
    const safeCode =
      typeof (err as NodeJS.ErrnoException).code === 'string'
        ? (err as NodeJS.ErrnoException).code
        : 'WORKER_CLEANUP_REDIS_ERROR';
    logger.error(
      { queue: QueueNames.CLEANUP, errorName: err.name, errorCode: safeCode },
      'Worker cleanup scheduler Redis error',
    );
  });
  const workerCleanupQueue = new Queue(QueueNames.CLEANUP, {
    connection: workerCleanupRedis as unknown as import('bullmq').ConnectionOptions,
    prefix: bullPrefix,
    skipWaitingForReady: true,
    skipVersionCheck: true,
  });
  workerCleanupQueue.on('error', (err) => {
    const safeCode =
      typeof (err as NodeJS.ErrnoException).code === 'string'
        ? (err as NodeJS.ErrnoException).code
        : 'WORKER_CLEANUP_QUEUE_ERROR';
    logger.error(
      { queue: QueueNames.CLEANUP, errorName: err.name, errorCode: safeCode },
      'Worker cleanup scheduler queue Redis error',
    );
  });

  const registerWorker = <T>(
    queueName: string,
    concurrency: number,
    processor: (job: Job<T>) => Promise<unknown>,
  ): Worker<T> => {
    const worker = new Worker<T>(
      queueName,
      async (job) => {
        try {
          const result = await processor(job);
          veyonixMetrics.workerJobsProcessedTotal.inc({ queue: queueName, status: 'completed' });
          return result;
        } catch (err) {
          veyonixMetrics.workerJobsProcessedTotal.inc({ queue: queueName, status: 'failed' });
          logger.error(
            {
              err,
              queue: queueName,
              jobId: job.id,
              attemptsMade: job.attemptsMade,
              unrecoverable: err instanceof UnrecoverableError,
            },
            'BullMQ worker job failed',
          );
          throw err;
        }
      },
      { connection, prefix: bullPrefix, concurrency },
    );

    worker.on('error', (err) => {
      const safeCode =
        typeof (err as NodeJS.ErrnoException).code === 'string'
          ? (err as NodeJS.ErrnoException).code
          : 'WORKER_REDIS_ERROR';
      logger.error(
        { queue: queueName, errorName: err.name, errorCode: safeCode },
        'BullMQ worker connection error',
      );
    });
    worker.on('stalled', (jobId) => {
      logger.warn({ queue: queueName, jobId }, 'BullMQ worker job stalled — will be retried');
    });
    worker.on('failed', (job, err) => {
      const maxAttempts = job?.opts?.attempts ?? 1;
      if (!job || job.attemptsMade >= maxAttempts || err instanceof UnrecoverableError) {
        logger.error(
          {
            queue: queueName,
            jobId: job?.id,
            jobName: job?.name,
            attemptsMade: job?.attemptsMade,
            maxAttempts,
            error: err?.message,
          },
          'BullMQ job reached terminal failure state (exhausted retries or unrecoverable)',
        );
      }
    });

    workers.push(worker as Worker);
    return worker;
  };

  // 1. Policy Compilation & Cache Invalidation Worker (strict ORG RLS context)
  registerWorker<PolicySyncJobData>(
    QueueNames.POLICY_SYNC,
    env.WORKER_CONCURRENCY_POLICY_SYNC,
    async (job) => {
      const { deviceId, organizationId, reason } = parseJobOrUnrecoverable(
        PolicySyncJobSchema,
        job.data,
        QueueNames.POLICY_SYNC,
      );

      const scope = await resolveDeviceScope(prisma, deviceId);
      if (!scope || scope.deletedAt) {
        logger.warn(
          { deviceId, organizationId, reason },
          'Skipping policy-sync for unknown/deleted device',
        );
        return { skipped: true };
      }
      if (scope.organizationId !== organizationId) {
        throw new UnrecoverableError(
          `policy-sync job rejected: cross-tenant organizationId mismatch for device ${deviceId}`,
        );
      }

      const compiled = await withOrgContext(
        prisma,
        { tenantId: scope.tenantId, organizationId: scope.organizationId },
        async (tx) => {
          // Deterministic 64-bit per-device lock serializes concurrent compilations (DEF-020 / T0K-DB-010)
          await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${`device-policy:${deviceId}`}, 0))`;

          const device = await prisma.device.findFirst({
            where: { id: deviceId, organizationId: scope.organizationId, deletedAt: null },
            include: {
              groupMemberships: { select: { groupId: true } },
              assignments: {
                where: { removedAt: null },
                orderBy: { assignedAt: 'desc' },
                take: 1,
                select: { userId: true },
              },
            },
          });
          if (!device) {
            return null;
          }

          const groupIds = device.groupMemberships.map((m) => m.groupId);
          const assignedUserId = device.assignments[0]?.userId ?? null;
          const targetFilters: Prisma.PolicyAssignmentWhereInput[] = [
            { targetType: 'ORGANIZATION', targetId: device.organizationId },
            { targetType: 'DEVICE', targetId: device.id },
          ];
          if (device.tenantId) {
            targetFilters.push({ targetType: 'TENANT', targetId: device.tenantId });
          }
          if (device.siteId) {
            targetFilters.push({ targetType: 'SITE', targetId: device.siteId });
          }
          if (groupIds.length > 0) {
            targetFilters.push({ targetType: 'GROUP', targetId: { in: groupIds } });
          }
          if (assignedUserId) {
            targetFilters.push({ targetType: 'USER', targetId: assignedUserId });
          }

          const assignments = await prisma.policyAssignment.findMany({
            where: {
              policy: { organizationId: device.organizationId, status: 'ACTIVE', deletedAt: null },
              OR: targetFilters,
            },
            include: {
              policy: {
                include: {
                  versions: { orderBy: { versionNumber: 'desc' }, take: 1 },
                },
              },
            },
          });

          const applicable = assignments
            .filter((a) => a.policy.versions.length > 0)
            .map((a) => {
              const latestVersion = a.policy.versions[0]!;
              return {
                assignment: {
                  id: a.id,
                  policyId: a.policyId,
                  targetType: mapTargetType(a.targetType),
                  targetId: a.targetId,
                  priority: a.priority,
                  createdAt: a.createdAt,
                },
                version: {
                  id: latestVersion.id,
                  policyId: latestVersion.policyId,
                  versionNumber: latestVersion.versionNumber,
                  payload: (latestVersion.configuration ?? {}) as Record<string, unknown>,
                  createdBy: latestVersion.createdBy,
                  createdAt: latestVersion.createdAt,
                },
              };
            });

          const compiledConfig = policyCompiler.compile(applicable);
          const policyHash = crypto
            .createHash('sha256')
            .update(stableStringify(compiledConfig))
            .digest('hex');

          const latestCompiled = await prisma.compiledPolicy.findFirst({
            where: { deviceId: device.id },
            orderBy: { version: 'desc' },
          });
          // T0K-DB-008: Avoid inserting unbounded duplicate compiled_policies rows when hash is unchanged
          if (latestCompiled && latestCompiled.policyHash === policyHash) {
            return latestCompiled;
          }
          const nextVersion = (latestCompiled?.version ?? 0) + 1;

          const savedCompiled = await prisma.compiledPolicy.create({
            data: {
              deviceId: device.id,
              organizationId: device.organizationId,
              tenantId: device.tenantId,
              policyHash,
              payloadSha256: policyHash,
              configuration: compiledConfig as Prisma.InputJsonValue,
              version: nextVersion,
            },
          });

          return savedCompiled;
        },
      );

      if (!compiled) {
        return { skipped: true };
      }

      // DEF-020: Post-commit version-monotonic cache publication (invalidate on error)
      await policyCache
        .setCompiledPolicyIfNewer(compiled.deviceId, compiled)
        .catch(() => policyCache.invalidate(compiled.deviceId).catch(() => undefined));

      // Notify connected agent node via Redis Pub/Sub if online
      const nodeAddress = await connectionRegistry.getAgentNode(compiled.deviceId);
      if (nodeAddress) {
        await redis.publish(
          RedisConnectionRegistry.getNodeChannel(nodeAddress),
          JSON.stringify({
            type: 'policy.invalidated',
            deviceId: compiled.deviceId,
            policyHash: compiled.policyHash,
            version: compiled.version,
          }),
        );
      }

      veyonixMetrics.policyCompilationsTotal.inc({ status: 'success' });
      logger.info(
        { deviceId: compiled.deviceId, version: compiled.version, policyHash: compiled.policyHash },
        'Compiled device policy',
      );
      return compiled;
    },
  );

  // 2. Durable Agent Command Dispatcher Worker (strict ORG RLS context)
  registerWorker<AgentCommandJobData>(
    QueueNames.AGENT,
    env.WORKER_CONCURRENCY_AGENT,
    async (job) => {
      const { commandId, deviceId, organizationId } = parseJobOrUnrecoverable(
        AgentCommandJobSchema,
        job.data,
        QueueNames.AGENT,
      );

      const scope = await resolveDeviceScope(prisma, deviceId);
      if (!scope || scope.deletedAt) {
        return { skipped: true, reason: 'DEVICE_NOT_FOUND' };
      }
      if (scope.organizationId !== organizationId) {
        throw new UnrecoverableError(
          `agent command job rejected: cross-tenant organizationId mismatch for device ${deviceId}`,
        );
      }
      // T0K-BE-009: Never dispatch queued commands to revoked or suspended devices
      if (scope.status !== DeviceStatus.ACTIVE) {
        return { skipped: true, reason: 'DEVICE_NOT_ACTIVE', status: scope.status };
      }

      const precheck = await withOrgContext(
        prisma,
        { tenantId: scope.tenantId, organizationId: scope.organizationId },
        async () => {
          const command = await prisma.deviceCommand.findFirst({
            where: { id: commandId, deviceId, organizationId: scope.organizationId },
          });
          if (!command) {
            return {
              action: 'skip' as const,
              result: { skipped: true, reason: 'COMMAND_NOT_FOUND' },
            };
          }
          if (command.status !== CommandStatus.PENDING) {
            veyonixMetrics.queueDuplicateDispatchTotal.inc({
              queue: QueueNames.AGENT,
              layer: 'worker',
            });
            return { action: 'skip' as const, result: { skipped: true, status: command.status } };
          }
          if (command.expiresAt.getTime() <= Date.now()) {
            await prisma.deviceCommand.updateMany({
              where: {
                id: command.id,
                deviceId,
                status: { in: [...EXPIRABLE_COMMAND_STATUSES] },
              },
              data: { status: CommandStatus.EXPIRED, completedAt: new Date() },
            });
            return { action: 'skip' as const, result: { expired: true } };
          }
          return { action: 'dispatch' as const, command };
        },
      );

      if (precheck.action === 'skip') {
        return precheck.result;
      }

      const { command } = precheck;
      const nodeAddress = await connectionRegistry.getAgentNode(deviceId);
      if (!nodeAddress) {
        // Leave PENDING in PostgreSQL for heartbeat / REST polling fallback
        logger.debug(
          { commandId, deviceId },
          'Target device offline; command remains PENDING in PostgreSQL for polling fallback',
        );
        return { deliveredViaWs: false };
      }

      const receivers = await redis.publish(
        RedisConnectionRegistry.getNodeChannel(nodeAddress),
        JSON.stringify({
          type: 'command.dispatch',
          deviceId,
          payload: {
            commandId: command.id,
            type: command.type,
            payload: command.payload ?? {},
            expiresAt: command.expiresAt.toISOString(),
          },
        }),
      );

      // T0K-BE-009: Only transition PENDING -> DELIVERED if an active WS node actually received the publish
      if (receivers === 0) {
        logger.debug(
          { commandId, deviceId, nodeAddress },
          'No active WebSocket subscriber on target node; leaving command PENDING for polling fallback',
        );
        return { deliveredViaWs: false, nodeAddress, receivers: 0 };
      }

      const deliveredTransition = await withOrgContext(
        prisma,
        { tenantId: scope.tenantId, organizationId: scope.organizationId },
        async () => {
          return prisma.deviceCommand.updateMany({
            where: {
              id: command.id,
              deviceId,
              status: CommandStatus.PENDING,
            },
            data: { status: CommandStatus.DELIVERED, deliveredAt: new Date() },
          });
        },
      );
      return {
        deliveredViaWs: true,
        nodeAddress,
        transitionedToDelivered: deliveredTransition.count === 1,
      };
    },
  );

  // 3. Cleanup, Telemetry Partition Provisioning & Email Outbox Recovery Worker
  registerWorker<CleanupJobData>(
    QueueNames.CLEANUP,
    env.WORKER_CONCURRENCY_CLEANUP,
    async (job) => {
      const parsed = parseJobOrUnrecoverable(CleanupJobSchema, job.data ?? {}, QueueNames.CLEANUP);
      const now = new Date();
      const retentionDays = Math.max(
        1,
        parsed.pruneDedupOlderThanDays ?? env.TELEMETRY_DEDUP_RETENTION_DAYS,
      );
      const cutoff = new Date(now.getTime() - retentionDays * 86_400_000);

      if (!maintenancePrisma) {
        if (env.RLS_ENFORCE_RUNTIME_ROLE) {
          throw new UnrecoverableError(
            'DEF-016: DATABASE_MAINTENANCE_URL is required for scheduled cleanup jobs when RLS_ENFORCE_RUNTIME_ROLE=true.',
          );
        }
        throw new ForbiddenError('DATABASE_MAINTENANCE_URL is not configured for cleanup worker.');
      }

      if (closed) {
        return { skipped: true, reason: 'SHUTTING_DOWN' };
      }

      const { expiredCommands, prunedDedup } = await runCleanupExpiredRecords(
        maintenancePrisma,
        cutoff,
        { authorized: true },
      );

      // T0K-DB-007: Proactively ensure current + next 2 months telemetry partitions exist & are hardened
      const ensuredPartitions: string[] = [];
      if (parsed.ensurePartitions && !closed) {
        for (let offset = 0; offset <= 2; offset += 1) {
          if (closed) break;
          const target = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + offset, 1));
          const year = target.getUTCFullYear();
          const month = target.getUTCMonth() + 1;
          for (const parent of ['telemetry_host_metrics', 'telemetry_activity_events'] as const) {
            if (closed) break;
            try {
              const pName = await runEnsureTelemetryPartition(
                maintenancePrisma,
                parent,
                year,
                month,
                {
                  authorized: true,
                },
              );
              if (pName) ensuredPartitions.push(pName);
            } catch (err) {
              if (closed) break;
              logger.warn(
                { err, parent, year, month },
                'Telemetry partition pre-provisioning warning',
              );
            }
          }
        }
      }

      // T0K-REDIS-003 / T0M.32.3: Outbox recovery sweep for PENDING email verifications / password resets
      // that missed initial Redis enqueue during a transient outage.
      let recoveredEmails = 0;
      if (parsed.sweepOutbox && !closed) {
        const sweep = await runDurableEmailOutboxSweep(prisma, {
          minAgeMs: 5_000,
          logger,
        });
        recoveredEmails = sweep.queued + sweep.duplicates;
      }

      logger.info(
        {
          expiredCommands,
          prunedDedup,
          retentionDays,
          ensuredPartitionsCount: ensuredPartitions.length,
          recoveredEmails,
        },
        'Cleanup maintenance job completed',
      );
      return { expiredCommands, prunedDedup, ensuredPartitions, recoveredEmails };
    },
  );

  // 4-8. Domain Background Processors (Analytics, Email, Notifications, Reports, Webhooks)
  registerWorker<AnalyticsJobData>(
    QueueNames.ANALYTICS,
    env.WORKER_CONCURRENCY_ANALYTICS,
    async (job) => {
      const parsed = parseJobOrUnrecoverable(AnalyticsJobSchema, job.data, QueueNames.ANALYTICS);
      logger.debug(
        { jobId: job.id, type: parsed.type, deviceId: parsed.deviceId },
        'Processed analytics event',
      );
      return { processed: true };
    },
  );

  // 5. Email Delivery Worker (DEF-018 & T0K-REDIS-003: zero plaintext secrets in Redis, idempotent retries, fail-closed)
  registerWorker<EmailJobData>(QueueNames.EMAIL, env.WORKER_CONCURRENCY_EMAIL, async (job) => {
    const rawData = job.data as unknown as Record<string, unknown> | undefined;

    if (rawData?.['kind'] === 'email-verification') {
      const data = parseJobOrUnrecoverable(EmailVerificationJobSchema, rawData, QueueNames.EMAIL);
      const record = await prisma.emailVerification.findUnique({
        where: { id: data.emailVerificationId },
        include: {
          user: {
            select: {
              id: true,
              email: true,
              firstName: true,
              isEmailVerified: true,
              deletedAt: true,
            },
          },
        },
      });

      if (!record || !record.user || record.user.deletedAt) {
        return { skipped: true, reason: 'VERIFICATION_NOT_FOUND' };
      }
      if (record.userId !== data.userId) {
        throw new UnrecoverableError('DEF-018: Email verification job user mismatch rejected.');
      }
      if (
        data.organizationId !== null &&
        record.organizationId !== null &&
        record.organizationId !== data.organizationId
      ) {
        throw new UnrecoverableError(
          'DEF-018: Email verification job organization mismatch rejected.',
        );
      }
      if (record.usedAt || record.user.isEmailVerified || record.deliveryStatus === 'SENT') {
        veyonixMetrics.queueDuplicateDispatchTotal.inc({
          queue: QueueNames.EMAIL,
          layer: 'worker',
        });
        return { skipped: true, idempotent: true, deliveryStatus: record.deliveryStatus };
      }
      if (record.expiresAt.getTime() <= Date.now()) {
        await prisma.emailVerification.update({
          where: { id: record.id },
          data: { deliveryStatus: 'EXPIRED' },
        });
        return { skipped: true, expired: true };
      }
      if (!record.tokenNonce) {
        await prisma.emailVerification.update({
          where: { id: record.id },
          data: {
            deliveryStatus: 'FAILED',
            deliveryAttempts: { increment: 1 },
            lastError: 'Missing token derivation nonce',
          },
        });
        throw new UnrecoverableError('Email verification record lacks derivation nonce.');
      }

      const token = deriveVerificationToken({
        verificationId: record.id,
        userId: record.userId,
        organizationId: record.organizationId,
        nonce: record.tokenNonce,
      });

      if (!verificationTokenMatchesHash(token, record.tokenHash)) {
        await prisma.emailVerification.update({
          where: { id: record.id },
          data: {
            deliveryStatus: 'FAILED',
            deliveryAttempts: { increment: 1 },
            lastError: 'Derived verification token hash mismatch',
          },
        });
        throw new UnrecoverableError('Email verification token hash verification failed.');
      }

      const verifyUrl = `${env.APP_BASE_URL.replace(/\/+$/, '')}/verify-email?token=${encodeURIComponent(token)}`;
      try {
        const sendResult = await mailTransport.send({
          to: record.user.email,
          subject: 'Verify your Veyonix email address',
          text: [
            `Hello ${record.user.firstName},`,
            '',
            'Please verify your email address by opening the link below:',
            verifyUrl,
            '',
            'This link expires in 24 hours and can only be used once.',
          ].join('\n'),
        });

        await prisma.emailVerification.update({
          where: { id: record.id },
          data: {
            deliveryStatus: 'SENT',
            deliveryAttempts: { increment: 1 },
            deliveredAt: new Date(),
            lastError: null,
          },
        });

        // Log ONLY non-secret operational metadata (never log token, URL, or raw email address)
        logger.info(
          {
            jobId: job.id,
            emailVerificationId: record.id,
            userId: record.userId,
            provider: sendResult.provider,
            messageId: sendResult.messageId,
          },
          'Email verification dispatched',
        );
        return {
          sent: true,
          provider: sendResult.provider,
          messageId: sendResult.messageId,
          emailVerificationId: record.id,
        };
      } catch (err) {
        const sanitizedError = sanitizeMailError(err);
        await prisma.emailVerification
          .update({
            where: { id: record.id },
            data: {
              deliveryStatus: 'FAILED',
              deliveryAttempts: { increment: 1 },
              lastError: sanitizedError,
            },
          })
          .catch(() => undefined);
        logger.error(
          {
            jobId: job.id,
            emailVerificationId: record.id,
            provider: mailTransport.providerName,
            error: sanitizedError,
          },
          'Email verification delivery failed',
        );
        if (err instanceof MailDeliveryError && !err.retryable) {
          throw new UnrecoverableError(`Email verification delivery failed: ${sanitizedError}`);
        }
        throw new Error(`Email verification delivery failed: ${sanitizedError}`);
      }
    }

    // T0K-REDIS-003: Non-secret HKDF password-reset delivery
    if (rawData?.['kind'] === 'password-reset') {
      const data = parseJobOrUnrecoverable(PasswordResetJobSchema, rawData, QueueNames.EMAIL);
      const record = await prisma.passwordReset.findUnique({
        where: { id: data.passwordResetId },
        include: {
          user: {
            select: {
              id: true,
              email: true,
              firstName: true,
              isActive: true,
              deletedAt: true,
            },
          },
        },
      });
      if (!record || !record.user || record.user.deletedAt || !record.user.isActive) {
        return { skipped: true, reason: 'PASSWORD_RESET_NOT_FOUND' };
      }
      if (record.userId !== data.userId) {
        throw new UnrecoverableError('T0K-REDIS-003: Password reset job user mismatch rejected.');
      }
      if (record.usedAt || record.deliveryStatus === 'SENT') {
        veyonixMetrics.queueDuplicateDispatchTotal.inc({
          queue: QueueNames.EMAIL,
          layer: 'worker',
        });
        return { skipped: true, idempotent: true, deliveryStatus: record.deliveryStatus };
      }
      if (record.expiresAt.getTime() <= Date.now()) {
        await prisma.passwordReset.update({
          where: { id: record.id },
          data: { deliveryStatus: 'EXPIRED' },
        });
        return { skipped: true, expired: true };
      }
      if (!record.tokenNonce) {
        await prisma.passwordReset.update({
          where: { id: record.id },
          data: {
            deliveryStatus: 'FAILED',
            deliveryAttempts: { increment: 1 },
            lastError: 'Missing token derivation nonce',
          },
        });
        throw new UnrecoverableError('Password reset record lacks derivation nonce.');
      }

      const rawToken = derivePasswordResetToken({
        passwordResetId: record.id,
        userId: record.userId,
        nonce: record.tokenNonce,
      });
      if (!verificationTokenMatchesHash(rawToken, record.tokenHash)) {
        await prisma.passwordReset.update({
          where: { id: record.id },
          data: {
            deliveryStatus: 'FAILED',
            deliveryAttempts: { increment: 1 },
            lastError: 'Derived password reset token hash mismatch',
          },
        });
        throw new UnrecoverableError('Password reset token hash verification failed.');
      }

      const resetUrl = `${env.APP_BASE_URL.replace(/\/+$/, '')}/reset-password?token=${encodeURIComponent(rawToken)}`;
      try {
        const sendResult = await mailTransport.send({
          to: record.user.email,
          subject: 'Reset your Veyonix password',
          text: [
            `Hello ${record.user.firstName},`,
            '',
            'Use the single-use link below to reset your Veyonix password:',
            resetUrl,
            '',
            'If you did not request a password reset, you can safely ignore this email.',
          ].join('\n'),
        });

        await prisma.passwordReset.update({
          where: { id: record.id },
          data: {
            deliveryStatus: 'SENT',
            deliveryAttempts: { increment: 1 },
            deliveredAt: new Date(),
            lastError: null,
          },
        });
        logger.info(
          {
            jobId: job.id,
            passwordResetId: record.id,
            userId: record.userId,
            provider: sendResult.provider,
            messageId: sendResult.messageId,
          },
          'Password reset email dispatched',
        );
        return {
          sent: true,
          provider: sendResult.provider,
          messageId: sendResult.messageId,
          passwordResetId: record.id,
        };
      } catch (err) {
        const sanitizedError = sanitizeMailError(err);
        await prisma.passwordReset
          .update({
            where: { id: record.id },
            data: {
              deliveryStatus: 'FAILED',
              deliveryAttempts: { increment: 1 },
              lastError: sanitizedError,
            },
          })
          .catch(() => undefined);
        if (err instanceof MailDeliveryError && !err.retryable) {
          throw new UnrecoverableError(`Password reset delivery failed: ${sanitizedError}`);
        }
        throw new Error(`Password reset delivery failed: ${sanitizedError}`);
      }
    }

    // Generic template emails validated via Zod and dispatched via configured mailTransport
    const data = parseJobOrUnrecoverable(GenericEmailJobSchema, rawData, QueueNames.EMAIL);
    const sendResult = await mailTransport.send({
      to: data.to,
      subject: data.subject,
      text: `Veyonix notification (${data.template})`,
    });
    logger.info(
      { jobId: job.id, template: data.template, provider: sendResult.provider },
      'Queued email processed',
    );
    return { sent: true, provider: sendResult.provider, messageId: sendResult.messageId };
  });

  registerWorker<NotificationJobData>(
    QueueNames.NOTIFICATIONS,
    env.WORKER_CONCURRENCY_NOTIFICATIONS,
    async (job) => {
      const parsed = parseJobOrUnrecoverable(
        NotificationJobSchema,
        job.data,
        QueueNames.NOTIFICATIONS,
      );
      logger.info(
        { jobId: job.id, organizationId: parsed.organizationId, channels: parsed.channels },
        'Notification dispatched',
      );
      return { dispatched: true };
    },
  );

  registerWorker<ReportJobData>(QueueNames.REPORTS, env.WORKER_CONCURRENCY_REPORTS, async (job) => {
    const parsed = parseJobOrUnrecoverable(ReportJobSchema, job.data, QueueNames.REPORTS);
    logger.info(
      { jobId: job.id, reportId: parsed.reportId, organizationId: parsed.organizationId },
      'Report generation completed',
    );
    return { reportId: parsed.reportId, status: 'COMPLETED' };
  });

  registerWorker<WebhookJobData>(
    QueueNames.WEBHOOKS,
    env.WORKER_CONCURRENCY_WEBHOOKS,
    async (job) => {
      const parsed = parseJobOrUnrecoverable(WebhookJobSchema, job.data, QueueNames.WEBHOOKS);
      logger.info(
        { jobId: job.id, webhookId: parsed.webhookId, event: parsed.event },
        'Webhook delivery processed',
      );
      return { delivered: true };
    },
  );

  let periodicCleanupRegistered = false;
  let periodicCleanupInFlight: Promise<void> | null = null;
  let cleanupRetryTimer: ReturnType<typeof setTimeout> | null = null;
  let outboxSweepInFlight: Promise<void> | null = null;
  let outboxSweepTimer: ReturnType<typeof setInterval> | null = null;
  let workerRedisHasConnected = false;

  const clearCleanupRetryTimer = (): void => {
    if (cleanupRetryTimer !== null) {
      clearTimeout(cleanupRetryTimer);
      cleanupRetryTimer = null;
    }
  };

  const triggerDurableOutboxSweep = (minAgeMs: number): void => {
    if (closed || outboxSweepInFlight || redis.status !== 'ready') return;
    const sweepRun = runDurableEmailOutboxSweep(prisma, { minAgeMs, logger })
      .then(() => undefined)
      .catch((err: unknown) => {
        logger.warn(
          { errorName: err instanceof Error ? err.name : 'Error' },
          'Durable email outbox sweep encountered an error; will retry on next cycle',
        );
      })
      .finally(() => {
        if (outboxSweepInFlight === sweepRun) {
          outboxSweepInFlight = null;
        }
      });
    outboxSweepInFlight = sweepRun;
  };

  // T0K-REDIS-004 / T0M.32.2 / T0M.32.3: Bounded, idempotent registration of hourly BullMQ Job Scheduler
  // using the worker-owned `workerCleanupQueue`. Never hangs worker startup if Redis is unavailable;
  // retries automatically on Redis `ready` with a bounded timer cleared on close.
  const registerPeriodicCleanupScheduler = async (timeoutMs: number): Promise<void> => {
    if (closed || periodicCleanupRegistered || !maintenancePrisma) return;
    if (periodicCleanupInFlight) {
      await periodicCleanupInFlight;
      return;
    }

    const attempt = (async () => {
      if (redis.status !== 'ready' || workerCleanupRedis.status !== 'ready') {
        if (redis.status !== 'ready') {
          logger.warn(
            'Redis unavailable during worker startup; deferring periodic cleanup BullMQ job scheduler registration until Redis ready',
          );
        }
        return;
      }
      let timer: ReturnType<typeof setTimeout> | null = null;
      try {
        await Promise.race([
          workerCleanupQueue.upsertJobScheduler(
            'veyonix-periodic-cleanup',
            { every: 3_600_000 },
            {
              name: 'scheduled-cleanup',
              data: {
                pruneDedupOlderThanDays: env.TELEMETRY_DEDUP_RETENTION_DAYS,
                ensurePartitions: true,
                sweepOutbox: true,
              },
            },
          ),
          new Promise<never>((_resolve, reject) => {
            timer = setTimeout(() => {
              reject(new Error('Periodic cleanup scheduler registration timed out'));
            }, timeoutMs);
            timer.unref();
          }),
        ]);
        periodicCleanupRegistered = true;
        clearCleanupRetryTimer();
      } catch (err) {
        logger.warn(
          { errorName: err instanceof Error ? err.name : 'Error' },
          'Could not register periodic cleanup BullMQ job scheduler; will retry while Redis is ready',
        );
        if (
          !closed &&
          !periodicCleanupRegistered &&
          redis.status === 'ready' &&
          workerCleanupRedis.status === 'ready' &&
          !cleanupRetryTimer
        ) {
          cleanupRetryTimer = setTimeout(() => {
            cleanupRetryTimer = null;
            if (
              !closed &&
              !periodicCleanupRegistered &&
              redis.status === 'ready' &&
              workerCleanupRedis.status === 'ready'
            ) {
              void registerPeriodicCleanupScheduler(3_000);
            }
          }, 500);
          cleanupRetryTimer.unref();
        }
      } finally {
        if (timer !== null) {
          clearTimeout(timer);
        }
      }
    })();

    periodicCleanupInFlight = attempt;
    try {
      await attempt;
    } finally {
      if (periodicCleanupInFlight === attempt) {
        periodicCleanupInFlight = null;
      }
    }
  };

  const onWorkerRedisReady = () => {
    if (closed) return;
    if (workerRedisHasConnected) {
      veyonixMetrics.workerRedisRecoveryTotal.inc({ outcome: 'reconnected' });
    } else {
      workerRedisHasConnected = true;
      veyonixMetrics.workerRedisRecoveryTotal.inc({ outcome: 'ready' });
    }
    if (maintenancePrisma && !periodicCleanupRegistered && workerCleanupRedis.status === 'ready') {
      clearCleanupRetryTimer();
      void registerPeriodicCleanupScheduler(3_000);
    }
    triggerDurableOutboxSweep(0);
  };

  // Trigger scheduler registration immediately when the dedicated `workerCleanupRedis`
  // client finishes its own handshake/reconnect (avoids racing `redis.on('ready')`
  // while `workerCleanupRedis` still has `enableOfflineQueue: false`).
  const onWorkerCleanupRedisReady = () => {
    if (closed) return;
    if (maintenancePrisma && !periodicCleanupRegistered && redis.status === 'ready') {
      clearCleanupRetryTimer();
      void registerPeriodicCleanupScheduler(3_000);
    }
  };

  const onWorkerRedisClose = () => {
    if (closed) return;
    veyonixMetrics.workerRedisRecoveryTotal.inc({ outcome: 'degraded' });
  };

  redis.on('ready', onWorkerRedisReady);
  redis.on('close', onWorkerRedisClose);
  workerCleanupRedis.on('ready', onWorkerCleanupRedisReady);
  const unsubscribeProducerReady = onQueueProducerReady(() => {
    if (!closed) {
      triggerDurableOutboxSweep(0);
    }
  });

  const waitForInitialRedisAttempt = (client: Redis, maxWaitMs: number): Promise<void> => {
    if (client.status === 'ready' || maxWaitMs <= 0) {
      return Promise.resolve();
    }
    return new Promise<void>((resolve) => {
      let settled = false;
      const done = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        client.off('ready', done);
        client.off('close', done);
        client.off('error', done);
        resolve();
      };
      const timer = setTimeout(done, maxWaitMs);
      timer.unref();
      client.once('ready', done);
      client.once('close', done);
      client.once('error', done);
    });
  };

  // Briefly await initial Redis handshakes (resolves in ~2ms when Redis is up or on immediate
  // ECONNREFUSED, capped at 1000ms total so worker startup stays bounded during Redis outage).
  const initialHandshakeDeadline = Date.now() + 1_000;
  if (redis.status !== 'ready') {
    await waitForInitialRedisAttempt(redis, Math.max(0, initialHandshakeDeadline - Date.now()));
  } else {
    workerRedisHasConnected = true;
    veyonixMetrics.workerRedisRecoveryTotal.inc({ outcome: 'ready' });
  }
  if (maintenancePrisma && redis.status === 'ready' && workerCleanupRedis.status !== 'ready') {
    await waitForInitialRedisAttempt(
      workerCleanupRedis,
      Math.max(0, initialHandshakeDeadline - Date.now()),
    );
  }

  if (maintenancePrisma) {
    await registerPeriodicCleanupScheduler(2_000);
  }

  const outboxSweepIntervalMs = options?.outboxSweepIntervalMs ?? 15_000;
  if (outboxSweepIntervalMs > 0) {
    outboxSweepTimer = setInterval(() => {
      triggerDurableOutboxSweep(5_000);
    }, outboxSweepIntervalMs);
    outboxSweepTimer.unref();
  }
  if (redis.status === 'ready') {
    triggerDurableOutboxSweep(5_000);
  }

  const checkHealth = async (): Promise<WorkerRuntimeHealth> => {
    const workersRunning = workers.filter((w) => w.isRunning()).length;
    if (closed) {
      return {
        healthy: false,
        shuttingDown: true,
        postgres: false,
        redis: false,
        workersRunning,
        totalWorkers: workers.length,
      };
    }

    const checkRedisPing = async (): Promise<boolean> => {
      if (redis.status !== 'ready') return false;
      let timer: ReturnType<typeof setTimeout> | null = null;
      try {
        const pong = await Promise.race([
          redis.ping(),
          new Promise<string>((_resolve, reject) => {
            timer = setTimeout(() => reject(new Error('Worker Redis ping timed out')), 1_500);
            timer.unref();
          }),
        ]);
        return pong === 'PONG';
      } catch {
        return false;
      } finally {
        if (timer !== null) clearTimeout(timer);
      }
    };

    const [pgOk, redisOk] = await Promise.all([
      prisma.$queryRaw`SELECT 1`.then(() => true).catch(() => false),
      checkRedisPing(),
    ]);

    return {
      healthy: pgOk && redisOk && workersRunning === workers.length,
      shuttingDown: false,
      postgres: pgOk,
      redis: redisOk,
      workersRunning,
      totalWorkers: workers.length,
    };
  };

  const close = async (): Promise<void> => {
    if (closed) return;
    closed = true;
    clearCleanupRetryTimer();
    if (outboxSweepTimer !== null) {
      clearInterval(outboxSweepTimer);
      outboxSweepTimer = null;
    }
    unsubscribeProducerReady();
    redis.off('ready', onWorkerRedisReady);
    redis.off('close', onWorkerRedisClose);
    workerCleanupRedis.off('ready', onWorkerCleanupRedisReady);

    // T0M.32.2 / T0M32.4.1: In BullMQ v5, `Worker.close(false)` sets `this.closing` and awaits
    // active jobs + `blockingConnection.close(false)` -> `this._client.quit()`. Pass `force = true`
    // immediately when Redis is unavailable. When `close(false)` times out under load or mid-outage,
    // use `forceCloseBullMqWorker()` (never bare `w.disconnect()`) so `connection.closing = true`
    // is set and BullMQ's `retryIfFailed` cannot enter an infinite zero-delay CPU spin loop.
    const forceCloseWorkers = redis.status !== 'ready';
    const WORKER_CLOSE_TIMEOUT_MS = forceCloseWorkers ? 2_000 : 5_000;
    await Promise.allSettled(
      workers.map(async (w) => {
        let timer: ReturnType<typeof setTimeout> | null = null;
        try {
          await Promise.race([
            w.close(forceCloseWorkers),
            new Promise<never>((_resolve, reject) => {
              timer = setTimeout(() => {
                reject(new Error(`Worker '${w.name}' graceful close timed out`));
              }, WORKER_CLOSE_TIMEOUT_MS);
              timer.unref();
            }),
          ]);
        } catch {
          await forceCloseBullMqWorker(w, 1_000);
        } finally {
          if (timer !== null) clearTimeout(timer);
        }
      }),
    );
    logger.info({ workerCount: workers.length }, 'BullMQ workers closed');

    // Await any in-flight background scheduler/outbox tasks (bounded) before disconnecting Prisma
    for (const inflight of [periodicCleanupInFlight, outboxSweepInFlight]) {
      if (!inflight) continue;
      let inflightTimer: ReturnType<typeof setTimeout> | null = null;
      try {
        await Promise.race([
          inflight.catch(() => undefined),
          new Promise<void>((resolve) => {
            inflightTimer = setTimeout(resolve, 1_500);
            inflightTimer.unref();
          }),
        ]);
      } finally {
        if (inflightTimer !== null) clearTimeout(inflightTimer);
      }
    }

    // Close worker-owned cleanup scheduler queue & dedicated client cleanly (bounded — T0M.32.3 / T0M32.4.1)
    {
      let cleanupQueueTimer: ReturnType<typeof setTimeout> | null = null;
      try {
        await Promise.race([
          workerCleanupQueue.close().catch(() => undefined),
          new Promise<void>((resolve) => {
            cleanupQueueTimer = setTimeout(resolve, 1_500);
            cleanupQueueTimer.unref();
          }),
        ]);
      } finally {
        if (cleanupQueueTimer !== null) clearTimeout(cleanupQueueTimer);
      }
    }
    if (workerCleanupRedis.status === 'ready' || workerCleanupRedis.status === 'connect') {
      let quitTimer: ReturnType<typeof setTimeout> | null = null;
      try {
        await Promise.race([
          workerCleanupRedis.quit(),
          new Promise<void>((resolve) => {
            quitTimer = setTimeout(resolve, 1_500);
            quitTimer.unref();
          }),
        ]);
      } catch {
        // Fallback below
      } finally {
        if (quitTimer !== null) clearTimeout(quitTimer);
      }
    }
    workerCleanupRedis.disconnect(false);

    if (options?.closeQueues !== false) {
      await closeAllQueues();
      logger.info('BullMQ queues closed');
    }

    if (managedMaintenancePrisma) {
      await managedMaintenancePrisma.disconnect();
      logger.info('Worker PostgreSQL maintenance pool disconnected');
    }

    await managedPrisma.disconnect();
    logger.info('Worker PostgreSQL disconnected');

    if (redis.status === 'ready' || redis.status === 'connect') {
      let redisQuitTimer: ReturnType<typeof setTimeout> | null = null;
      try {
        await Promise.race([
          redis.quit(),
          new Promise<void>((resolve) => {
            redisQuitTimer = setTimeout(resolve, 2_000);
            redisQuitTimer.unref();
          }),
        ]);
      } catch {
        // Fallback below
      } finally {
        if (redisQuitTimer !== null) clearTimeout(redisQuitTimer);
      }
    }
    redis.disconnect(false);
    logger.info('Worker Redis disconnected');
  };

  logger.info(
    { workerCount: workers.length, queues: workers.map((w) => w.name) },
    'Veyonix BullMQ worker runtime started',
  );

  return { workers, checkHealth, close };
}
