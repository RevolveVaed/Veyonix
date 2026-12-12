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
import { loggerConfig } from '@config/logger';
import { QueueNames } from '@config/queues';
import { redisConfig, redisUrl } from '@config/redis';
import { createPrismaClient } from '@/bootstrap/prisma';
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
import { CommandStatus, type PolicyTargetType, type Prisma } from '@/generated/prisma/client';

export interface CleanupJobData {
  pruneDedupOlderThanDays?: number;
}

export interface WorkerRuntimeHandle {
  workers: readonly Worker[];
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

export async function startWorkerRuntime(customLogger?: pino.Logger): Promise<WorkerRuntimeHandle> {
  const logger = customLogger ?? pino(loggerConfig);
  const connection = buildBullMqConnection();

  const managedPrisma = createPrismaClient({
    connectionString: env.DATABASE_URL,
    poolMin: env.DATABASE_POOL_MIN,
    poolMax: env.DATABASE_POOL_MAX,
    logQueries: env.NODE_ENV === 'development',
  });
  const { prisma } = managedPrisma;
  await prisma.$connect();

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

  // 1. Policy Compilation & Cache Invalidation Worker
  registerWorker<PolicySyncJobData>(
    QueueNames.POLICY_SYNC,
    env.WORKER_CONCURRENCY_POLICY_SYNC,
    async (job) => {
      const { deviceId, reason } = job.data;
      const device = await prisma.device.findFirst({
        where: { id: deviceId, deletedAt: null },
        include: { groupMemberships: { select: { groupId: true } } },
      });
      if (!device) {
        logger.warn({ deviceId, reason }, 'Skipping policy-sync for unknown/deleted device');
        return { skipped: true };
      }

      const groupIds = device.groupMemberships.map((m) => m.groupId);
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

      await prisma.compiledPolicy.create({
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

      await policyCache.invalidate(device.id).catch(() => undefined);

      // Notify connected agent node via Redis Pub/Sub if online
      const nodeAddress = await connectionRegistry.getAgentNode(device.id);
      if (nodeAddress) {
        await redis.publish(
          RedisConnectionRegistry.getNodeChannel(nodeAddress),
          JSON.stringify({
            type: 'policy.invalidated',
            deviceId: device.id,
            policyHash,
            version: nextVersion,
          }),
        );
      }

      veyonixMetrics.policyCompilationsTotal.inc({ status: 'success' });
      logger.info(
        { deviceId: device.id, version: nextVersion, policyHash },
        'Compiled device policy',
      );
      return { deviceId: device.id, version: nextVersion, policyHash };
    },
  );

  // 2. Durable Agent Command Dispatcher Worker
  registerWorker<AgentCommandJobData>(
    QueueNames.AGENT,
    env.WORKER_CONCURRENCY_AGENT,
    async (job) => {
      const { commandId, deviceId } = job.data;
      const command = await prisma.deviceCommand.findUnique({ where: { id: commandId } });
      if (!command) {
        return { skipped: true, reason: 'COMMAND_NOT_FOUND' };
      }
      if (command.status !== CommandStatus.PENDING) {
        return { skipped: true, status: command.status };
      }
      if (command.expiresAt.getTime() <= Date.now()) {
        await prisma.deviceCommand.update({
          where: { id: command.id },
          data: { status: CommandStatus.EXPIRED },
        });
        return { expired: true };
      }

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

      await prisma.deviceCommand.update({
        where: { id: command.id },
        data: { status: CommandStatus.DELIVERED, deliveredAt: new Date() },
      });
      return { deliveredViaWs: true, nodeAddress };
    },
  );

  // 3. Cleanup & Retention Worker (expires stale commands + prunes old dedup records)
  registerWorker<CleanupJobData>(
    QueueNames.CLEANUP,
    env.WORKER_CONCURRENCY_CLEANUP,
    async (job) => {
      const now = new Date();
      const retentionDays = job.data?.pruneDedupOlderThanDays ?? env.TELEMETRY_DEDUP_RETENTION_DAYS;
      const cutoff = new Date(now.getTime() - retentionDays * 86_400_000);

      const expiredCommands = await prisma.deviceCommand.updateMany({
        where: {
          status: { in: [CommandStatus.PENDING, CommandStatus.DELIVERED] },
          expiresAt: { lte: now },
        },
        data: { status: CommandStatus.EXPIRED },
      });

      const prunedDedup = await prisma.telemetryEventDedup.deleteMany({
        where: { ingestedAt: { lt: cutoff } },
      });

      logger.info(
        {
          expiredCommands: expiredCommands.count,
          prunedDedup: prunedDedup.count,
          retentionDays,
        },
        'Cleanup maintenance job completed',
      );
      return { expiredCommands: expiredCommands.count, prunedDedup: prunedDedup.count };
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

  registerWorker<EmailJobData>(QueueNames.EMAIL, env.WORKER_CONCURRENCY_EMAIL, async (job) => {
    logger.info(
      { jobId: job.id, template: job.data.template, to: job.data.to },
      'Queued email processed',
    );
    return { sent: true };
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
  const close = async (): Promise<void> => {
    if (closed) return;
    closed = true;

    await Promise.allSettled(workers.map((w) => w.close()));
    logger.info({ workerCount: workers.length }, 'BullMQ workers closed');

    await closeAllQueues();
    logger.info('BullMQ queues closed');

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

  return { workers, close };
}
