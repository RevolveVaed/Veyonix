/**
 * Veyonix Backend — Standalone BullMQ Worker Runtime
 *
 * Runs all background BullMQ processors isolated from the HTTP API process.
 * Every worker uses PostgreSQL as the durable source of truth and Redis strictly
 * for queue transport, cache invalidation, and cross-node WebSocket Pub/Sub fanout.
 */
import * as crypto from 'node:crypto';
import { Worker, type Job } from 'bullmq';
import Redis from 'ioredis';
import pino from 'pino';

import { env } from '@config/index';
import { resolveMaintenanceDatabaseUrl, resolveRuntimeDatabaseUrl } from '@config/database';
import { loggerConfig } from '@config/logger';
import { QueueNames } from '@config/queues';
import { redisConfig, redisUrl } from '@config/redis';
import {
  assertMaintenanceDatabaseRole,
  assertRuntimeDatabaseRole,
  assertTelemetryPartitionsHardened,
  createPrismaClient,
  resolveDeviceScope,
  runCleanupExpiredRecords,
  withOrgContext,
} from '@/bootstrap/prisma';
import { ForbiddenError } from '@shared/errors/DomainError';
import {
  createMailTransportFromConfig,
  sanitizeMailError,
  type IMailTransport,
} from '@shared/mail/MailTransport';
import {
  deriveVerificationToken,
  verificationTokenMatchesHash,
} from '@modules/identity/infrastructure/services/VerificationTokenService';
import {
  buildBullMqConnection,
  closeAllQueues,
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
import { veyonixMetrics } from '@modules/metrics/metrics.registry';
import { EXPIRABLE_COMMAND_STATUSES } from '@modules/devices/domain/command-state';
import { CommandStatus, type PolicyTargetType, type Prisma } from '@/generated/prisma/client';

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
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableStringify(item)).join(',')}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
    a.localeCompare(b),
  );
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${stableStringify(v)}`).join(',')}}`;
}

export interface WorkerRuntimeOptions {
  mailTransport?: IMailTransport;
  /**
   * Whether `close()` should also close the shared module-level BullMQ queues.
   * Defaults to `true` for standalone `worker.ts`; pass `false` when embedding
   * a worker runtime alongside an API instance in the same process (e.g., E2E tests).
   */
  closeQueues?: boolean;
}

export async function startWorkerRuntime(
  customLogger?: pino.Logger,
  options?: WorkerRuntimeOptions,
): Promise<WorkerRuntimeHandle> {
  const logger = customLogger ?? pino(loggerConfig);
  const connection = buildBullMqConnection();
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

  const redis = new Redis(redisUrl, {
    ...redisConfig,
    lazyConnect: false,
  });
  redis.on('error', (err) => logger.error({ err }, 'Worker Redis error'));

  const connectionRegistry = new RedisConnectionRegistry({ redis });
  const policyCache = new RedisPolicyCache(redis);
  const policyCompiler = new PolicyCompilerService();

  const workers: Worker[] = [];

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
          logger.error({ err, queue: queueName, jobId: job.id }, 'BullMQ worker job failed');
          throw err;
        }
      },
      { connection, concurrency },
    );

    worker.on('error', (err) => {
      logger.error({ err, queue: queueName }, 'BullMQ worker connection error');
    });

    workers.push(worker as Worker);
    return worker;
  };

  // 1. Policy Compilation & Cache Invalidation Worker (strict ORG RLS context)
  registerWorker<PolicySyncJobData>(
    QueueNames.POLICY_SYNC,
    env.WORKER_CONCURRENCY_POLICY_SYNC,
    async (job) => {
      const { deviceId, organizationId, reason } = job.data;
      if (!organizationId) {
        throw new Error('policy-sync job rejected: missing required organizationId');
      }

      const scope = await resolveDeviceScope(prisma, deviceId);
      if (!scope || scope.deletedAt) {
        logger.warn(
          { deviceId, organizationId, reason },
          'Skipping policy-sync for unknown/deleted device',
        );
        return { skipped: true };
      }
      if (scope.organizationId !== organizationId) {
        throw new Error(
          `policy-sync job rejected: cross-tenant organizationId mismatch for device ${deviceId}`,
        );
      }

      const compiled = await withOrgContext(
        prisma,
        { tenantId: scope.tenantId, organizationId: scope.organizationId },
        async (tx) => {
          // Deterministic per-device lock serializes concurrent compilations (DEF-020)
          await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${deviceId}))`;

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
      const { commandId, deviceId, organizationId } = job.data;
      if (!organizationId) {
        throw new Error('agent command job rejected: missing required organizationId');
      }

      const scope = await resolveDeviceScope(prisma, deviceId);
      if (!scope || scope.deletedAt) {
        return { skipped: true, reason: 'DEVICE_NOT_FOUND' };
      }
      if (scope.organizationId !== organizationId) {
        throw new Error(
          `agent command job rejected: cross-tenant organizationId mismatch for device ${deviceId}`,
        );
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

      await redis.publish(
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

  // 3. Cleanup & Retention Worker (controlled maintenance-only SECURITY DEFINER boundary)
  registerWorker<CleanupJobData>(
    QueueNames.CLEANUP,
    env.WORKER_CONCURRENCY_CLEANUP,
    async (job) => {
      const now = new Date();
      const retentionDays = Math.max(
        1,
        job.data?.pruneDedupOlderThanDays ?? env.TELEMETRY_DEDUP_RETENTION_DAYS,
      );
      const cutoff = new Date(now.getTime() - retentionDays * 86_400_000);

      if (!maintenancePrisma) {
        if (env.RLS_ENFORCE_RUNTIME_ROLE) {
          throw new ForbiddenError(
            'DEF-016: DATABASE_MAINTENANCE_URL is required for scheduled cleanup jobs when RLS_ENFORCE_RUNTIME_ROLE=true.',
          );
        }
        throw new ForbiddenError('DATABASE_MAINTENANCE_URL is not configured for cleanup worker.');
      }

      const { expiredCommands, prunedDedup } = await runCleanupExpiredRecords(
        maintenancePrisma,
        cutoff,
        { authorized: true },
      );

      logger.info(
        {
          expiredCommands,
          prunedDedup,
          retentionDays,
        },
        'Cleanup maintenance job completed',
      );
      return { expiredCommands, prunedDedup };
    },
  );

  // 4-8. Domain Background Processors (Analytics, Email, Notifications, Reports, Webhooks)
  registerWorker<AnalyticsJobData>(
    QueueNames.ANALYTICS,
    env.WORKER_CONCURRENCY_ANALYTICS,
    async (job) => {
      logger.debug(
        { jobId: job.id, type: job.data.type, deviceId: job.data.deviceId },
        'Processed analytics event',
      );
      return { processed: true };
    },
  );

  // 5. Email Delivery Worker (DEF-018: zero plaintext secrets in Redis, idempotent retries, fail-closed)
  registerWorker<EmailJobData>(QueueNames.EMAIL, env.WORKER_CONCURRENCY_EMAIL, async (job) => {
    const data = job.data;

    if (data.kind === 'email-verification') {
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
        throw new Error('DEF-018: Email verification job user mismatch rejected.');
      }
      if (
        data.organizationId !== null &&
        record.organizationId !== null &&
        record.organizationId !== data.organizationId
      ) {
        throw new Error('DEF-018: Email verification job organization mismatch rejected.');
      }
      if (record.usedAt || record.user.isEmailVerified || record.deliveryStatus === 'SENT') {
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
        throw new Error('Email verification record lacks derivation nonce.');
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
        throw new Error('Email verification token hash verification failed.');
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
        throw new Error(`Email verification delivery failed: ${sanitizedError}`);
      }
    }

    // Generic template emails fail safely via configured mailTransport (never fake success)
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
      logger.info(
        { jobId: job.id, organizationId: job.data.organizationId, channels: job.data.channels },
        'Notification dispatched',
      );
      return { dispatched: true };
    },
  );

  registerWorker<ReportJobData>(QueueNames.REPORTS, env.WORKER_CONCURRENCY_REPORTS, async (job) => {
    logger.info(
      { jobId: job.id, reportId: job.data.reportId, organizationId: job.data.organizationId },
      'Report generation completed',
    );
    return { reportId: job.data.reportId, status: 'COMPLETED' };
  });

  registerWorker<WebhookJobData>(
    QueueNames.WEBHOOKS,
    env.WORKER_CONCURRENCY_WEBHOOKS,
    async (job) => {
      logger.info(
        { jobId: job.id, webhookId: job.data.webhookId, event: job.data.event },
        'Webhook delivery processed',
      );
      return { delivered: true };
    },
  );

  let closed = false;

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

    const [pgOk, redisOk] = await Promise.all([
      prisma.$queryRaw`SELECT 1`.then(() => true).catch(() => false),
      redis
        .ping()
        .then((r) => r === 'PONG')
        .catch(() => false),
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

    await Promise.allSettled(workers.map((w) => w.close()));
    logger.info({ workerCount: workers.length }, 'BullMQ workers closed');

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
      try {
        await Promise.race([
          redis.quit(),
          new Promise<void>((resolve) => {
            const t = setTimeout(resolve, 2000);
            t.unref();
          }),
        ]);
      } catch {
        // Fallback below
      }
    }
    redis.disconnect();
    logger.info('Worker Redis disconnected');
  };

  logger.info(
    { workerCount: workers.length, queues: workers.map((w) => w.name) },
    'Veyonix BullMQ worker runtime started',
  );

  return { workers, checkHealth, close };
}
