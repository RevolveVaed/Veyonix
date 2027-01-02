/**
 * Veyonix Backend — BullMQ Producer Reliability & Durable Dispatch Unit Tests (VEYONIX-T0M.32.3)
 *
 * Verifies:
 * 1. Explicit producer vs. worker connection separation (`buildBullMqProducerConnectionOptions`
 *    vs. `buildBullMqWorkerConnection`), bounded retry/shutdown halting, and Redis URL credential
 *    redaction in configuration exceptions (`redactRedisUrl`).
 * 2. Fail-fast producer dispatch error classification (`classifyProducerRedisError`), bounded
 *    timeout enforcement (`enqueueProducerJob`), duplicate `jobId` detection, and bounded metrics.
 * 3. Durable PostgreSQL outbox reconciliation (`runDurableEmailOutboxSweep`) against existing
 *    `email_verifications` / `password_resets` `PENDING` rows without schema changes.
 * 4. `/health/ready` and `/health` `queueProducer` integration.
 */
import Fastify from 'fastify';
import type { Queue, Worker } from 'bullmq';
import { afterAll, describe, expect, it, vi } from 'vitest';
import { redactRedisUrl } from '@config/redis';
import {
  BullMqProducerDispatchError,
  buildBullMqConnection,
  buildBullMqProducerConnectionOptions,
  buildBullMqWorkerConnection,
  classifyProducerRedisError,
  closeAllQueues,
  emailQueue,
  enqueueProducerJob,
} from '@/queues';
import { healthRoutes } from '@modules/health/presentation/routes';
import { metricsRegister } from '@modules/metrics/metrics.registry';
import { forceCloseBullMqWorker, runDurableEmailOutboxSweep } from '@/workers/worker-runtime';
import type { PrismaClient } from '@/generated/prisma/client';

describe('VEYONIX-T0M32.3 — BullMQ Producer Reliability & Durable Dispatch (Unit)', () => {
  afterAll(async () => {
    await closeAllQueues();
  });

  it('separates fail-fast producer and persistent worker BullMQ connections and redacts credentials in URL errors', () => {
    let closed = false;
    const producerOpts = buildBullMqProducerConnectionOptions(
      'rediss://svc_api:ApiSecretPass123@redis.internal:6380/1',
      () => closed,
    );
    const workerOpts = buildBullMqWorkerConnection(
      'rediss://svc_worker:WorkerSecretPass456@redis.internal:6380/2',
    );
    const compatOpts = buildBullMqConnection(
      'rediss://svc_worker:WorkerSecretPass456@redis.internal:6380/2',
    );

    // Producer profile: fail-fast, finite retries, bounded timeouts, halt retries on shutdown
    expect(producerOpts.enableOfflineQueue).toBe(false);
    expect(producerOpts.maxRetriesPerRequest).toBeTypeOf('number');
    expect(producerOpts.maxRetriesPerRequest).toBeGreaterThanOrEqual(1);
    expect(producerOpts.connectTimeout).toBeTypeOf('number');
    expect(producerOpts.commandTimeout).toBeTypeOf('number');
    expect(producerOpts.tls).toEqual({});
    expect(producerOpts.retryStrategy?.(1)).toBeTypeOf('number');
    closed = true;
    expect(producerOpts.retryStrategy?.(2)).toBeNull();

    // Worker profile: persistent blocking semantics (`maxRetriesPerRequest: null`, `enableOfflineQueue: true`)
    expect(workerOpts).toMatchObject({
      host: 'redis.internal',
      port: 6380,
      username: 'svc_worker',
      password: 'WorkerSecretPass456',
      db: 2,
      enableOfflineQueue: true,
      maxRetriesPerRequest: null,
      tls: {},
    });
    expect(compatOpts).toMatchObject({
      host: 'redis.internal',
      port: 6380,
      maxRetriesPerRequest: null,
    });

    // Credential sanitization in redactRedisUrl and configuration exceptions (Section 9)
    expect(redactRedisUrl('rediss://svc_api:TopSecret999@redis.internal:6380/0')).toBe(
      'rediss://***:***@redis.internal:6380/0',
    );
    expect(redactRedisUrl('not-a-valid-uri-with-secret-pass')).toBe('[REDACTED_INVALID_REDIS_URL]');

    let thrownProducerErr: Error | null = null;
    try {
      buildBullMqProducerConnectionOptions('redis://svc_api:TopSecret999@/0');
    } catch (err) {
      thrownProducerErr = err as Error;
    }
    expect(thrownProducerErr).not.toBeNull();
    expect(thrownProducerErr!.message).toContain('[REDACTED_INVALID_REDIS_URL]');
    expect(thrownProducerErr!.message).not.toContain('TopSecret999');
    expect(thrownProducerErr!.message).not.toContain('svc_api');
    expect(() => buildBullMqProducerConnectionOptions('redis:///0')).toThrow(
      /hostname is required/i,
    );

    let thrownWorkerErr: Error | null = null;
    try {
      buildBullMqWorkerConnection('not-a-url-SuperSecretPass888');
    } catch (err) {
      thrownWorkerErr = err as Error;
    }
    expect(thrownWorkerErr).not.toBeNull();
    expect(thrownWorkerErr!.message).toContain('[REDACTED_INVALID_REDIS_URL]');
    expect(thrownWorkerErr!.message).not.toContain('SuperSecretPass888');
  });

  it('classifies Redis producer errors, enforces bounded dispatch timeout, detects duplicate jobIds, and emits bounded metrics', async () => {
    expect(
      classifyProducerRedisError(
        new Error("Stream isn't writeable and enableOfflineQueue options is false"),
      ),
    ).toEqual({ code: 'REDIS_OFFLINE', reason: 'redis_offline' });
    expect(classifyProducerRedisError(new Error('Command timed out'))).toEqual({
      code: 'REDIS_TIMEOUT',
      reason: 'redis_timeout',
    });
    expect(
      classifyProducerRedisError(new BullMqProducerDispatchError('QUEUE_CLOSED', 'email')),
    ).toEqual({ code: 'QUEUE_CLOSED', reason: 'queue_closed' });

    // 1. Bounded timeout protects callers even if a Redis socket blackholes
    const stalledQueue = {
      name: 'policy-sync',
      getJob: vi.fn(async () => null),
      add: vi.fn(() => new Promise(() => undefined)), // never resolves
    } as unknown as Queue<Record<string, unknown>>;

    const t0 = Date.now();
    let timeoutErr: unknown = null;
    try {
      await enqueueProducerJob(stalledQueue, 'sync-policy', { x: 1 }, { jobId: 'psync-1' }, 60);
    } catch (err) {
      timeoutErr = err;
    }
    expect(Date.now() - t0).toBeLessThan(500);
    expect(timeoutErr).toBeInstanceOf(BullMqProducerDispatchError);
    expect((timeoutErr as BullMqProducerDispatchError).code).toBe('REDIS_TIMEOUT');

    // 2. Duplicate deterministic jobId detected before re-enqueueing
    const addSpy = vi.fn(async () => ({ id: 'verify-dup-1' }));
    const dupQueue = {
      name: 'email',
      getJob: vi.fn(async () => ({
        id: 'verify-dup-1',
        getState: async () => 'waiting',
      })),
      add: addSpy,
    } as unknown as Queue<Record<string, unknown>>;

    const dupResult = await enqueueProducerJob(
      dupQueue,
      'send-email-verification',
      { kind: 'email-verification' },
      { jobId: 'verify-dup-1' },
      500,
    );
    expect(dupResult).toEqual({ jobId: 'verify-dup-1', deduplicated: true });
    expect(addSpy).not.toHaveBeenCalled();

    // 3. Fresh enqueue succeeds cleanly and records bounded metrics
    const okQueue = {
      name: 'agent',
      getJob: vi.fn(async () => null),
      add: vi.fn(async () => ({ id: 'cmd-123' })),
    } as unknown as Queue<Record<string, unknown>>;
    const okResult = await enqueueProducerJob(
      okQueue,
      'agent-command',
      { commandId: '123' },
      { jobId: 'cmd-123' },
      500,
    );
    expect(okResult).toEqual({ jobId: 'cmd-123', deduplicated: false });

    const metrics = await metricsRegister.metrics();
    expect(metrics).toContain(
      'veyonix_queue_producer_enqueue_total{queue="policy-sync",outcome="failure",reason="redis_timeout"}',
    );
    expect(metrics).toContain(
      'veyonix_queue_producer_enqueue_total{queue="email",outcome="duplicate",reason="job_id_exists"}',
    );
    expect(metrics).toContain(
      'veyonix_queue_duplicate_dispatch_total{queue="email",layer="producer"}',
    );
    expect(metrics).toContain(
      'veyonix_queue_producer_enqueue_total{queue="agent",outcome="success",reason="none"}',
    );
  });

  it('reconciles durable PENDING email_verifications and password_resets via runDurableEmailOutboxSweep and records gauges', async () => {
    const oldDate = new Date(Date.now() - 45_000);
    const fakePrisma = {
      emailVerification: {
        findMany: vi.fn(async () => [
          {
            id: '11111111-1111-7111-8111-111111111111',
            userId: '22222222-2222-7222-8222-222222222222',
            organizationId: '33333333-3333-7333-8333-333333333333',
            createdAt: oldDate,
          },
        ]),
      },
      passwordReset: {
        findMany: vi.fn(async () => [
          {
            id: '44444444-4444-7444-8444-444444444444',
            userId: '22222222-2222-7222-8222-222222222222',
            createdAt: new Date(Date.now() - 10_000),
          },
        ]),
      },
    } as unknown as PrismaClient;

    // Spy on emailQueue.getJob + emailQueue.add: first succeeds, second reports existing duplicate
    const getJobSpy = vi
      .spyOn(emailQueue, 'getJob')
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce({
        id: 'pwreset-44444444-4444-7444-8444-444444444444',
        getState: async () => 'waiting',
      } as never);
    const addSpy = vi.spyOn(emailQueue, 'add').mockResolvedValueOnce({
      id: 'verify-11111111-1111-7111-8111-111111111111',
    } as never);

    try {
      const result = await runDurableEmailOutboxSweep(fakePrisma, { minAgeMs: 0 });
      expect(result.pendingVerifications).toBe(1);
      expect(result.pendingResets).toBe(1);
      expect(result.queued).toBe(1);
      expect(result.duplicates).toBe(1);
      expect(result.failed).toBe(0);
      expect(result.oldestPendingAgeSeconds).toBeGreaterThanOrEqual(40);

      const metrics = await metricsRegister.metrics();
      expect(metrics).toContain('veyonix_durable_dispatch_pending{queue="email"} 2');
      expect(metrics).toContain('veyonix_durable_dispatch_oldest_age_seconds{queue="email"}');
      expect(metrics).toContain(
        'veyonix_durable_dispatch_retries_total{queue="email",outcome="queued"}',
      );
      expect(metrics).toContain(
        'veyonix_durable_dispatch_retries_total{queue="email",outcome="duplicate"}',
      );
      // Zero sensitive IDs in Prometheus labels
      expect(metrics).not.toContain('11111111-1111-7111-8111-111111111111');
      expect(metrics).not.toContain('22222222-2222-7222-8222-222222222222');
      expect(metrics).not.toContain('33333333-3333-7333-8333-333333333333');
    } finally {
      getJobSpy.mockRestore();
      addSpy.mockRestore();
    }
  });

  it('reports queueProducer readiness accurately on /health/ready and /health without false-healthy states', async () => {
    let queueProducerReady = false;
    const app = Fastify({ logger: false });
    app.decorate('isWsSubscriberReady', () => true);
    app.decorate('isQueueProducerReady', () => queueProducerReady);

    const containerMap: Record<string, unknown> = {
      prisma: { $queryRaw: async () => [{ '?column?': 1 }] },
      redis: { status: 'ready', ping: async () => 'PONG' },
    };
    app.addHook('onRequest', async (req) => {
      req.container = {
        hasRegistration: (k: string) => k in containerMap,
        resolve: <T>(k: string) => containerMap[k] as T,
      } as never;
    });
    await app.register(healthRoutes, { prefix: '/health' });
    await app.ready();

    try {
      const r1 = await app.inject({ method: 'GET', url: '/health/ready' });
      expect(r1.statusCode).toBe(503);
      expect(r1.json().checks).toMatchObject({
        postgresql: 'ok',
        redis: 'ok',
        wsSubscriber: 'ok',
        queueProducer: 'error',
      });

      const h1 = await app.inject({ method: 'GET', url: '/health' });
      expect(h1.statusCode).toBe(503);
      expect(h1.json().dependencies.queueProducer).toEqual({ status: 'error' });

      queueProducerReady = true;
      const r2 = await app.inject({ method: 'GET', url: '/health/ready' });
      expect(r2.statusCode).toBe(200);
      expect(r2.json().checks.queueProducer).toBe('ok');
    } finally {
      await app.close();
    }
  });

  it('forceCloseBullMqWorker closes stalledCheckStopper, lockManager, blockingConnection(true), and connection(true) within deadline (prevents BullMQ v5 retryIfFailed spin)', async () => {
    const stalledCheckStopper = vi.fn();
    const lockClose = vi.fn(async () => undefined);
    const blockingClose = vi.fn(async (_force?: boolean) => undefined);
    const connClose = vi.fn(async (_force?: boolean) => undefined);
    const fallbackDisconnect = vi.fn(async () => undefined);

    const mockWorker = {
      stalledCheckStopper,
      lockManager: { close: lockClose },
      blockingConnection: { close: blockingClose },
      connection: { close: connClose },
      disconnect: fallbackDisconnect,
    } as unknown as Worker;

    await forceCloseBullMqWorker(mockWorker, 500);
    expect(stalledCheckStopper).toHaveBeenCalledTimes(1);
    expect(lockClose).toHaveBeenCalledTimes(1);
    expect(blockingClose).toHaveBeenCalledWith(true);
    expect(connClose).toHaveBeenCalledWith(true);
    expect(fallbackDisconnect).not.toHaveBeenCalled();

    // Bounded completion even if an underlying socket close hangs
    const hangingWorker = {
      connection: { close: vi.fn(() => new Promise<void>(() => undefined)) },
      blockingConnection: { close: vi.fn(() => new Promise<void>(() => undefined)) },
    } as unknown as Worker;
    const t0 = Date.now();
    await forceCloseBullMqWorker(hangingWorker, 80);
    expect(Date.now() - t0).toBeLessThan(400);

    // Fallback to disconnect() if BullMQ internal connection properties are absent
    const minimalDisconnect = vi.fn(async () => undefined);
    await forceCloseBullMqWorker({ disconnect: minimalDisconnect } as unknown as Worker, 200);
    expect(minimalDisconnect).toHaveBeenCalledTimes(1);
  });
});
