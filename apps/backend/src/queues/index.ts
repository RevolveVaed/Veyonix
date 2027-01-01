/**
 * BullMQ Queue Definitions & Producer Connection Ownership (T0M.32.3)
 *
 * Explicit Producer vs. Worker Separation:
 * - Producer (`queues/index.ts`): owns ONE shared non-blocking `ioredis` client
 *   (`producerRedis`) with `enableOfflineQueue: false`, finite `maxRetriesPerRequest`,
 *   and bounded `connectTimeout`/`commandTimeout` so HTTP-facing `queue.add()` calls
 *   NEVER block indefinitely during Redis outages. All 8 producer `Queue` singletons
 *   pass `skipWaitingForReady: true` and `skipVersionCheck: true` so the API boots
 *   cleanly even when Redis is offline at startup and recovers automatically when
 *   `producerRedis` reaches `'ready'` without restarting the process.
 * - Worker (`worker-runtime.ts`): uses `buildBullMqWorkerConnection()` (`maxRetriesPerRequest: null`,
 *   `enableOfflineQueue: true`) for blocking background consumers (`Worker`) and owns
 *   closing its own workers and worker-scoped cleanup scheduler queue.
 *
 * Never import worker code into the main server process.
 */
import { Queue } from 'bullmq';
import type { ConnectionOptions, JobsOptions } from 'bullmq';
import Redis, { type RedisOptions } from 'ioredis';

import { env } from '@config/index';
import { QueueNames, queueConfig } from '@config/queues';
import { calculateRedisRetryDelay, redactRedisUrl, redisUrl } from '@config/redis';
import { veyonixMetrics } from '@modules/metrics/metrics.registry';

export function getBullMqPrefix(): string {
  const clean = env.REDIS_KEY_PREFIX.replace(/:+$/, '');
  return clean ? `${clean}:bull` : 'bull';
}

interface ParsedBullMqEndpoint {
  host: string;
  port: number;
  username?: string;
  password?: string;
  db?: number;
  tls?: Record<string, never>;
}

function parseBullMqRedisEndpoint(urlString: string = redisUrl): ParsedBullMqEndpoint {
  let parsed: URL;
  try {
    parsed = new URL(urlString);
  } catch {
    throw new Error(`Invalid REDIS_URL "${redactRedisUrl(urlString)}": invalid URI format.`);
  }
  if (!parsed.hostname) {
    throw new Error(`Invalid REDIS_URL "${redactRedisUrl(urlString)}": hostname is required.`);
  }
  const username = parsed.username ? decodeURIComponent(parsed.username) : undefined;
  const password = parsed.password
    ? decodeURIComponent(parsed.password)
    : env.REDIS_PASSWORD || undefined;
  const parsedDb =
    parsed.pathname && parsed.pathname.length > 1
      ? Number.parseInt(parsed.pathname.slice(1), 10)
      : env.REDIS_DB;
  const useTls = parsed.protocol === 'rediss:';

  return {
    host: parsed.hostname,
    port: parsed.port ? Number.parseInt(parsed.port, 10) : 6379,
    ...(username ? { username } : {}),
    ...(password ? { password } : {}),
    ...(Number.isFinite(parsedDb) ? { db: parsedDb } : {}),
    ...(useTls ? { tls: {} } : {}),
  };
}

/**
 * Worker / blocking BullMQ connection profile (`maxRetriesPerRequest: null`).
 * Used exclusively by background BullMQ `Worker` consumers and worker-owned
 * scheduler administration so workers preserve persistent reconnect semantics.
 */
export function buildBullMqWorkerConnection(urlString: string = redisUrl): ConnectionOptions {
  const endpoint = parseBullMqRedisEndpoint(urlString);
  return {
    ...endpoint,
    connectTimeout: env.REDIS_CONNECT_TIMEOUT_MS,
    retryStrategy: calculateRedisRetryDelay,
    enableOfflineQueue: true,
    maxRetriesPerRequest: null, // Required by BullMQ blocking workers
  };
}

/**
 * Backwards-compatible alias for worker-profile BullMQ connection options.
 * Prefer explicit `buildBullMqWorkerConnection` or `buildBullMqProducerConnectionOptions`.
 */
export const buildBullMqConnection = buildBullMqWorkerConnection;

/**
 * HTTP-facing fail-fast BullMQ producer `ioredis` configuration.
 *
 * Guarantees bounded dispatch latency during Redis outages:
 * - `enableOfflineQueue: false`: rejects immediately when disconnected instead of queueing forever.
 * - Finite `maxRetriesPerRequest`: never retries an individual request indefinitely.
 * - Bounded `connectTimeout` and `commandTimeout`.
 * - Single authoritative bounded `retryStrategy` that halts immediately on shutdown (`isClosed`).
 */
export function buildBullMqProducerConnectionOptions(
  urlString: string = redisUrl,
  isClosed?: () => boolean,
): RedisOptions {
  const endpoint = parseBullMqRedisEndpoint(urlString);
  return {
    ...endpoint,
    enableReadyCheck: true,
    enableOfflineQueue: false,
    maxRetriesPerRequest: env.REDIS_MAX_RETRIES_PER_REQUEST,
    connectTimeout: env.REDIS_CONNECT_TIMEOUT_MS,
    commandTimeout: env.REDIS_COMMAND_TIMEOUT_MS,
    retryStrategy(times: number): number | null {
      if (isClosed?.()) {
        return null;
      }
      return calculateRedisRetryDelay(times);
    },
  };
}

export type BullMqProducerErrorCode =
  'REDIS_OFFLINE' | 'REDIS_TIMEOUT' | 'QUEUE_CLOSED' | 'REDIS_ERROR';

export type BullMqProducerMetricReason =
  'none' | 'job_id_exists' | 'redis_offline' | 'redis_timeout' | 'queue_closed' | 'redis_error';

/**
 * Sanitized error thrown when a fail-fast BullMQ producer cannot enqueue a job.
 * Never embeds raw Redis URLs, passwords, usernames, or job payloads.
 */
export class BullMqProducerDispatchError extends Error {
  public readonly code: BullMqProducerErrorCode;
  public readonly queueName: string;

  constructor(code: BullMqProducerErrorCode, queueName: string, message?: string) {
    super(message ?? `BullMQ producer dispatch failed for queue '${queueName}' (${code}).`);
    this.name = 'BullMqProducerDispatchError';
    this.code = code;
    this.queueName = queueName;
  }
}

export function classifyProducerRedisError(err: unknown): {
  code: BullMqProducerErrorCode;
  reason: Exclude<BullMqProducerMetricReason, 'none' | 'job_id_exists'>;
} {
  if (err instanceof BullMqProducerDispatchError) {
    const reasonMap: Record<
      BullMqProducerErrorCode,
      Exclude<BullMqProducerMetricReason, 'none' | 'job_id_exists'>
    > = {
      REDIS_OFFLINE: 'redis_offline',
      REDIS_TIMEOUT: 'redis_timeout',
      QUEUE_CLOSED: 'queue_closed',
      REDIS_ERROR: 'redis_error',
    };
    return { code: err.code, reason: reasonMap[err.code] };
  }

  const msg = err instanceof Error ? err.message : String(err ?? '');
  const errCode =
    err && typeof err === 'object' && 'code' in err
      ? String((err as { code?: unknown }).code ?? '')
      : '';

  if (/timed?\s*out/i.test(msg) || errCode === 'ETIMEDOUT' || /Command timed out/i.test(msg)) {
    return { code: 'REDIS_TIMEOUT', reason: 'redis_timeout' };
  }

  if (
    /enableOfflineQueue|Stream isn't writeable|Connection is closed|ECONNREFUSED|ECONNRESET|EPIPE|ENOTFOUND|EAI_AGAIN|MaxRetriesPerRequestError/i.test(
      `${msg} ${errCode}`,
    )
  ) {
    return { code: 'REDIS_OFFLINE', reason: 'redis_offline' };
  }

  return { code: 'REDIS_ERROR', reason: 'redis_error' };
}

export interface ProducerDispatchResult {
  jobId: string;
  deduplicated: boolean;
}

// ── Single Owned Producer Redis Connection ────────────────────
let queuesClosed = false;
let producerClosed = false;
let activeClosePromise: Promise<QueueShutdownReport> | null = null;
const producerReadyListeners = new Set<() => void>();

const producerRedis = new Redis(
  buildBullMqProducerConnectionOptions(redisUrl, () => producerClosed),
);

let lastProducerErrorLoggedAt = 0;
producerRedis.on('error', (err) => {
  const now = Date.now();
  if (now - lastProducerErrorLoggedAt >= 15_000) {
    lastProducerErrorLoggedAt = now;
    const errName = err instanceof Error ? err.name : 'Error';
    const errCode =
      err && typeof err === 'object' && typeof (err as NodeJS.ErrnoException).code === 'string'
        ? (err as NodeJS.ErrnoException).code
        : 'PRODUCER_REDIS_ERROR';
    process.stderr.write(`[bullmq:producer] Redis connection error: ${errName} (${errCode})\n`);
  }
});

producerRedis.on('ready', () => {
  if (producerClosed || queuesClosed) return;
  for (const listener of Array.from(producerReadyListeners)) {
    try {
      listener();
    } catch {
      // Never let a listener disrupt Redis ready notification
    }
  }
});

export function isQueueProducerReady(): boolean {
  return !queuesClosed && !producerClosed && producerRedis.status === 'ready';
}

export function getQueueProducerStatus(): {
  ready: boolean;
  closed: boolean;
  redisStatus: string;
} {
  return {
    ready: isQueueProducerReady(),
    closed: queuesClosed || producerClosed,
    redisStatus: producerRedis.status,
  };
}

/**
 * Registers a callback invoked whenever the shared BullMQ producer Redis client
 * transitions to `'ready'`. Returns an unsubscribe cleanup function.
 */
export function onQueueProducerReady(listener: () => void): () => void {
  producerReadyListeners.add(listener);
  return () => {
    producerReadyListeners.delete(listener);
  };
}

const bullPrefix = getBullMqPrefix();

// ── Queue factory (Startup-safe with fail-fast shared producerRedis) ──
function createQueue<T = unknown>(name: string): Queue<T> {
  const queue = new Queue<T>(name, {
    connection: producerRedis as unknown as ConnectionOptions,
    prefix: bullPrefix,
    skipWaitingForReady: true,
    skipVersionCheck: true,
    defaultJobOptions: queueConfig.defaultJobOptions,
  });
  // Attach error listener so transient Redis disconnects do not crash process
  let lastLoggedAt = 0;
  queue.on('error', (err) => {
    const now = Date.now();
    if (now - lastLoggedAt >= 15_000) {
      lastLoggedAt = now;
      const errName = err instanceof Error ? err.name : 'Error';
      const errCode =
        err && typeof err === 'object' && typeof (err as NodeJS.ErrnoException).code === 'string'
          ? (err as NodeJS.ErrnoException).code
          : 'QUEUE_REDIS_ERROR';
      process.stderr.write(`[bullmq:${name}] Redis connection error: ${errName} (${errCode})\n`);
    }
  });
  return queue;
}

// ── Queue instances (Singletons sharing one fail-fast producerRedis) ──
export const analyticsQueue = createQueue(QueueNames.ANALYTICS);
export const emailQueue = createQueue(QueueNames.EMAIL);
export const notificationsQueue = createQueue(QueueNames.NOTIFICATIONS);
export const agentQueue = createQueue(QueueNames.AGENT);
export const reportsQueue = createQueue(QueueNames.REPORTS);
export const cleanupQueue = createQueue(QueueNames.CLEANUP);
export const policySyncQueue = createQueue(QueueNames.POLICY_SYNC);
export const webhooksQueue = createQueue(QueueNames.WEBHOOKS);

/**
 * Authoritative list of all BullMQ Queue producer instances owned by this module.
 *
 * NOTE: Independently instantiated BullMQ `Worker` instances in `worker-runtime.ts`
 * own separate blocking Redis connections (`buildBullMqWorkerConnection()`) and MUST
 * be closed by their owning worker runtime (`await worker.close()`), NOT assumed
 * closed by `closeAllQueues()`.
 */
const MANAGED_QUEUES: readonly Queue[] = [
  analyticsQueue,
  emailQueue,
  notificationsQueue,
  agentQueue,
  reportsQueue,
  cleanupQueue,
  policySyncQueue,
  webhooksQueue,
];

export interface QueueCloseFailure {
  queue: string;
  error: Error;
}

export interface QueueShutdownReport {
  closedCount: number;
  failures: QueueCloseFailure[];
  alreadyClosed: boolean;
}

export function getManagedQueueNames(): readonly string[] {
  return MANAGED_QUEUES.map((q) => q.name);
}

export function isQueuesClosed(): boolean {
  return queuesClosed;
}

/**
 * Enqueues a job through a fail-fast BullMQ producer queue with:
 * - Bounded execution ceiling (never hangs HTTP requests during Redis outages).
 * - Duplicate `jobId` detection & bounded-cardinality metrics.
 * - Explicit sanitized `BullMqProducerDispatchError` classification.
 */
export async function enqueueProducerJob<T>(
  queue: Queue<T>,
  jobName: string,
  data: T,
  opts?: JobsOptions,
  timeoutMs: number = Math.max(env.REDIS_COMMAND_TIMEOUT_MS, 1_500) + 500,
): Promise<ProducerDispatchResult> {
  const queueName = queue.name;
  if (queuesClosed || producerClosed) {
    veyonixMetrics.queueProducerEnqueueTotal.inc({
      queue: queueName,
      outcome: 'failure',
      reason: 'queue_closed',
    });
    throw new BullMqProducerDispatchError('QUEUE_CLOSED', queueName);
  }

  let timer: ReturnType<typeof setTimeout> | null = null;
  try {
    const work = (async (): Promise<ProducerDispatchResult> => {
      // Deterministic jobId deduplication check when Redis is reachable
      if (opts?.jobId) {
        const existing = await queue.getJob(opts.jobId);
        if (existing) {
          const state = await existing.getState();
          if (
            state === 'waiting' ||
            state === 'delayed' ||
            state === 'active' ||
            state === 'prioritized' ||
            state === 'waiting-children' ||
            state === 'completed'
          ) {
            veyonixMetrics.queueDuplicateDispatchTotal.inc({
              queue: queueName,
              layer: 'producer',
            });
            veyonixMetrics.queueProducerEnqueueTotal.inc({
              queue: queueName,
              outcome: 'duplicate',
              reason: 'job_id_exists',
            });
            return { jobId: opts.jobId, deduplicated: true };
          }
        }
      }

      const job = await queue.add(jobName as never, data as never, opts);
      veyonixMetrics.queueProducerEnqueueTotal.inc({
        queue: queueName,
        outcome: 'success',
        reason: 'none',
      });
      return { jobId: String(job.id ?? opts?.jobId ?? 'unknown'), deduplicated: false };
    })();

    return await Promise.race([
      work,
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          reject(new BullMqProducerDispatchError('REDIS_TIMEOUT', queueName));
        }, timeoutMs);
        timer.unref();
      }),
    ]);
  } catch (err) {
    const classified = classifyProducerRedisError(err);
    veyonixMetrics.queueProducerEnqueueTotal.inc({
      queue: queueName,
      outcome: 'failure',
      reason: classified.reason,
    });
    if (err instanceof BullMqProducerDispatchError) {
      throw err;
    }
    throw new BullMqProducerDispatchError(classified.code, queueName);
  } finally {
    if (timer !== null) {
      clearTimeout(timer);
    }
  }
}

/**
 * Explicitly closes all 8 managed BullMQ Queue wrappers AND the single owned
 * fail-fast `producerRedis` connection.
 *
 * - Idempotent: repeated calls after completion return immediately without error.
 * - Concurrency-safe: concurrent callers share the in-flight shutdown promise.
 * - Fault-tolerant: attempts to close EVERY queue via `Promise.allSettled`,
 *   aggregating any non-timeout failures rather than aborting remaining closes.
 * - Zero post-shutdown reconnects: sets `producerClosed = true` before disconnecting
 *   so `retryStrategy` immediately returns `null`.
 */
export async function closeAllQueues(): Promise<QueueShutdownReport> {
  if (queuesClosed) {
    return { closedCount: 0, failures: [], alreadyClosed: true };
  }
  if (activeClosePromise) {
    return activeClosePromise;
  }

  producerClosed = true;
  producerReadyListeners.clear();

  activeClosePromise = (async (): Promise<QueueShutdownReport> => {
    const QUEUE_CLOSE_TIMEOUT_MS = 2_000;
    const results = await Promise.allSettled(
      MANAGED_QUEUES.map(async (queue) => {
        let timer: ReturnType<typeof setTimeout> | null = null;
        let timedOut = false;
        try {
          await Promise.race([
            queue.close(),
            new Promise<never>((_resolve, reject) => {
              timer = setTimeout(() => {
                timedOut = true;
                reject(new Error(`Queue '${queue.name}' close timed out during Redis outage`));
              }, QUEUE_CLOSE_TIMEOUT_MS);
              timer.unref();
            }),
          ]);
        } catch (err) {
          if (timedOut) {
            let disconnectTimer: ReturnType<typeof setTimeout> | null = null;
            try {
              await Promise.race([
                queue.disconnect(),
                new Promise<void>((resolve) => {
                  disconnectTimer = setTimeout(resolve, 1_000);
                  disconnectTimer.unref();
                }),
              ]);
            } catch {
              // Best-effort force disconnect during Redis outage
            } finally {
              if (disconnectTimer !== null) {
                clearTimeout(disconnectTimer);
              }
            }
            return queue.name;
          }
          throw err;
        } finally {
          if (timer !== null) {
            clearTimeout(timer);
          }
        }
        return queue.name;
      }),
    );

    const failures: QueueCloseFailure[] = [];
    let closedCount = 0;

    results.forEach((result, idx) => {
      const queueName = MANAGED_QUEUES[idx]?.name ?? `unknown-${idx}`;
      if (result.status === 'fulfilled') {
        closedCount += 1;
      } else {
        const err =
          result.reason instanceof Error ? result.reason : new Error(String(result.reason));
        failures.push({ queue: queueName, error: err });
      }
    });

    // Cleanly terminate the single module-owned producerRedis connection (bounded, no post-close reconnects)
    if (producerRedis.status === 'ready' || producerRedis.status === 'connect') {
      let quitTimer: ReturnType<typeof setTimeout> | null = null;
      try {
        await Promise.race([
          producerRedis.quit(),
          new Promise<void>((resolve) => {
            quitTimer = setTimeout(resolve, 1_500);
            quitTimer.unref();
          }),
        ]);
      } catch {
        // Fallback to force disconnect below
      } finally {
        if (quitTimer !== null) {
          clearTimeout(quitTimer);
        }
      }
    }
    producerRedis.disconnect(false);

    queuesClosed = true;
    activeClosePromise = null;
    return { closedCount, failures, alreadyClosed: false };
  })();

  return activeClosePromise;
}

// ── Queue job types ───────────────────────────────────────────
export interface EmailVerificationJobData {
  kind: 'email-verification';
  emailVerificationId: string;
  userId: string;
  organizationId: string | null;
  correlationId?: string | null;
}

export interface PasswordResetEmailJobData {
  kind: 'password-reset';
  passwordResetId: string;
  userId: string;
  correlationId?: string | null;
}

export interface GenericEmailJobData {
  kind?: 'generic';
  to: string;
  subject: string;
  template: string;
  variables: Record<string, unknown>;
}

export type EmailJobData =
  EmailVerificationJobData | PasswordResetEmailJobData | GenericEmailJobData;

const FORBIDDEN_EMAIL_QUEUE_SECRET_KEYS = new Set([
  'verificationToken',
  'rawToken',
  'token',
  'resetToken',
  'password',
  'passwordHash',
]);

function assertNoPlaintextSecretsInEmailPayload(payload: Record<string, unknown>): void {
  for (const [key, value] of Object.entries(payload)) {
    if (FORBIDDEN_EMAIL_QUEUE_SECRET_KEYS.has(key)) {
      throw new Error(
        `DEF-018: Refusing to enqueue plaintext secret field '${key}' into Redis email queue.`,
      );
    }
    if (value && typeof value === 'object' && !Array.isArray(value)) {
      assertNoPlaintextSecretsInEmailPayload(value as Record<string, unknown>);
    }
  }
}

export interface NotificationJobData {
  userId: string;
  organizationId: string;
  title: string;
  body: string;
  channels: string[];
  metadata?: Record<string, unknown>;
}

export interface AgentCommandJobData {
  organizationId: string;
  deviceId: string;
  commandId: string;
  type: string;
  payload?: unknown;
}

export interface PolicySyncJobData {
  organizationId: string;
  deviceId: string;
  policyIds: string[];
  reason:
    | 'POLICY_UPDATED'
    | 'DEVICE_ENROLLED'
    | 'MANUAL'
    | 'DEVICE_HIERARCHY_UPDATED'
    | 'DEVICE_USER_ASSIGNED';
}

export interface AnalyticsJobData {
  type: 'WEBSITE_VISIT' | 'APP_USAGE' | 'BLOCKED_REQUEST' | 'BEHAVIOR_EVENT';
  deviceId: string;
  payload: Record<string, unknown>;
}

export interface WebhookJobData {
  webhookId: string;
  event: string;
  payload: Record<string, unknown>;
  deliveryId: string;
  attempt: number;
}

export interface ReportJobData {
  reportId: string;
  organizationId: string;
  type: string;
  parameters: Record<string, unknown>;
  requestedBy: string;
}

// ── Convenience job dispatchers (All bounded fail-fast via enqueueProducerJob) ──

/**
 * Enqueues an email-verification delivery job containing ONLY non-secret identifiers.
 * The worker loads the protected `email_verifications` record from PostgreSQL and
 * re-derives the token via HKDF+HMAC-SHA256 at send time (zero plaintext tokens or
 * recipient email PII stored in Redis).
 */
export async function dispatchEmailVerification(
  data: Omit<EmailVerificationJobData, 'kind'>,
  opts?: { delay?: number },
): Promise<ProducerDispatchResult> {
  assertNoPlaintextSecretsInEmailPayload(data as unknown as Record<string, unknown>);
  return enqueueProducerJob(
    emailQueue,
    'send-email-verification',
    {
      kind: 'email-verification',
      emailVerificationId: data.emailVerificationId,
      userId: data.userId,
      organizationId: data.organizationId,
      ...(data.correlationId ? { correlationId: data.correlationId } : {}),
    },
    {
      jobId: `verify-${data.emailVerificationId}`,
      delay: opts?.delay,
      priority: 1,
      removeOnComplete: { count: 100 },
      removeOnFail: { count: 500 },
    },
  );
}

export async function dispatchPasswordResetEmail(
  data: Omit<PasswordResetEmailJobData, 'kind'>,
  opts?: { delay?: number },
): Promise<ProducerDispatchResult> {
  assertNoPlaintextSecretsInEmailPayload(data as unknown as Record<string, unknown>);
  return enqueueProducerJob(
    emailQueue,
    'send-password-reset',
    {
      kind: 'password-reset',
      passwordResetId: data.passwordResetId,
      userId: data.userId,
      ...(data.correlationId ? { correlationId: data.correlationId } : {}),
    },
    {
      jobId: `pwreset-${data.passwordResetId}`,
      delay: opts?.delay,
      priority: 1,
      removeOnComplete: { count: 100 },
      removeOnFail: { age: 7 * 86_400, count: 5000 },
    },
  );
}

export async function dispatchEmail(
  data: EmailJobData,
  opts?: { delay?: number },
): Promise<ProducerDispatchResult> {
  assertNoPlaintextSecretsInEmailPayload(data as unknown as Record<string, unknown>);
  return enqueueProducerJob(emailQueue, 'send-email', data, {
    delay: opts?.delay,
    priority: 1,
  });
}

export async function dispatchNotification(
  data: NotificationJobData,
): Promise<ProducerDispatchResult> {
  return enqueueProducerJob(notificationsQueue, 'send-notification', data);
}

export async function dispatchAgentCommand(
  data: AgentCommandJobData,
): Promise<ProducerDispatchResult> {
  return enqueueProducerJob(agentQueue, 'agent-command', data, {
    jobId: `cmd-${data.commandId}`,
    priority: 1, // High priority
    attempts: 5,
  });
}

export async function dispatchPolicySync(data: PolicySyncJobData): Promise<ProducerDispatchResult> {
  // Coalesce burst policy-sync triggers per device within a 2-second bucket (BullMQ v5 colon-free jobId)
  const bucket = Math.floor(Date.now() / 2000);
  return enqueueProducerJob(policySyncQueue, 'sync-policy', data, {
    jobId: `psync-${data.organizationId}-${data.deviceId}-${bucket}`,
  });
}

export async function dispatchAnalyticsEvent(
  data: AnalyticsJobData,
): Promise<ProducerDispatchResult> {
  return enqueueProducerJob(analyticsQueue, 'process-event', data, {
    removeOnComplete: { count: 1000 },
  });
}

export async function dispatchWebhook(data: WebhookJobData): Promise<ProducerDispatchResult> {
  return enqueueProducerJob(webhooksQueue, 'deliver-webhook', data, {
    jobId: `wh-${data.deliveryId}`,
  });
}

export async function dispatchReport(data: ReportJobData): Promise<ProducerDispatchResult> {
  return enqueueProducerJob(reportsQueue, 'generate-report', data, {
    jobId: `rep-${data.reportId}`,
  });
}
