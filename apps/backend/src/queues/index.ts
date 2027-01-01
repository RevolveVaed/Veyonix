/**
 * BullMQ Queue Definitions
 *
 * All queues are defined centrally here.
 * Workers are in src/queues/workers/*.
 * Never import worker code into the main server process.
 */
import { Queue } from 'bullmq';
import type { ConnectionOptions } from 'bullmq';

import { env } from '@config/index';
import { QueueNames, queueConfig } from '@config/queues';
import { calculateRedisRetryDelay, redisUrl } from '@config/redis';

export function getBullMqPrefix(): string {
  const clean = env.REDIS_KEY_PREFIX.replace(/:+$/, '');
  return clean ? `${clean}:bull` : 'bull';
}

export function buildBullMqConnection(urlString: string = redisUrl): ConnectionOptions {
  const parsed = new URL(urlString);
  if (!parsed.hostname) {
    throw new Error(`Invalid REDIS_URL "${urlString}": hostname is required.`);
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
    connectTimeout: env.REDIS_CONNECT_TIMEOUT_MS,
    retryStrategy: calculateRedisRetryDelay,
    maxRetriesPerRequest: null, // Required by BullMQ
  };
}

// BullMQ requires raw connection params (key prefix passed via BullMQ `prefix` option)
const connection: ConnectionOptions = buildBullMqConnection();
const bullPrefix = getBullMqPrefix();

// ── Queue factory ──────────────────────────────────────────────
function createQueue<T = unknown>(name: string): Queue<T> {
  const queue = new Queue<T>(name, {
    connection,
    prefix: bullPrefix,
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

// ── Queue instances (Singletons) ──────────────────────────────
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
 * own separate blocking Redis connections and MUST be closed by their owning
 * worker runtime (`await worker.close()`), NOT assumed closed by `closeAllQueues()`.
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

let queuesClosed = false;
let activeClosePromise: Promise<QueueShutdownReport> | null = null;

export function getManagedQueueNames(): readonly string[] {
  return MANAGED_QUEUES.map((q) => q.name);
}

export function isQueuesClosed(): boolean {
  return queuesClosed;
}

/**
 * Explicitly closes all 8 managed BullMQ Queue connections.
 *
 * - Idempotent: repeated calls after completion return immediately without error.
 * - Concurrency-safe: concurrent callers share the in-flight shutdown promise.
 * - Fault-tolerant: attempts to close EVERY queue via `Promise.allSettled`,
 *   aggregating any failures rather than aborting remaining queue closes.
 */
export async function closeAllQueues(): Promise<QueueShutdownReport> {
  if (queuesClosed) {
    return { closedCount: 0, failures: [], alreadyClosed: true };
  }
  if (activeClosePromise) {
    return activeClosePromise;
  }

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
            // Bounded fallback when Redis dropped after initial connection (prevents hanging on quit())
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

// ── Convenience job dispatchers ───────────────────────────────

/**
 * Enqueues an email-verification delivery job containing ONLY non-secret identifiers.
 * The worker loads the protected `email_verifications` record from PostgreSQL and
 * re-derives the token via HKDF+HMAC-SHA256 at send time (zero plaintext tokens or
 * recipient email PII stored in Redis).
 */
export async function dispatchEmailVerification(
  data: Omit<EmailVerificationJobData, 'kind'>,
  opts?: { delay?: number },
): Promise<void> {
  assertNoPlaintextSecretsInEmailPayload(data as unknown as Record<string, unknown>);
  await emailQueue.add(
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
): Promise<void> {
  assertNoPlaintextSecretsInEmailPayload(data as unknown as Record<string, unknown>);
  await emailQueue.add(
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

export async function dispatchEmail(data: EmailJobData, opts?: { delay?: number }): Promise<void> {
  assertNoPlaintextSecretsInEmailPayload(data as unknown as Record<string, unknown>);
  await emailQueue.add('send-email', data, {
    delay: opts?.delay,
    priority: 1,
  });
}

export async function dispatchNotification(data: NotificationJobData): Promise<void> {
  await notificationsQueue.add('send-notification', data);
}

export async function dispatchAgentCommand(data: AgentCommandJobData): Promise<void> {
  await agentQueue.add('agent-command', data, {
    jobId: `cmd-${data.commandId}`,
    priority: 1, // High priority
    attempts: 5,
  });
}

export async function dispatchPolicySync(data: PolicySyncJobData): Promise<void> {
  // Coalesce burst policy-sync triggers per device within a 2-second bucket (BullMQ v5 colon-free jobId)
  const bucket = Math.floor(Date.now() / 2000);
  await policySyncQueue.add('sync-policy', data, {
    jobId: `psync-${data.organizationId}-${data.deviceId}-${bucket}`,
  });
}

export async function dispatchAnalyticsEvent(data: AnalyticsJobData): Promise<void> {
  await analyticsQueue.add('process-event', data, {
    removeOnComplete: { count: 1000 },
  });
}

export async function dispatchWebhook(data: WebhookJobData): Promise<void> {
  await webhooksQueue.add('deliver-webhook', data);
}

export async function dispatchReport(data: ReportJobData): Promise<void> {
  await reportsQueue.add('generate-report', data);
}
