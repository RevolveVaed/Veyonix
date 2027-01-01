/**
 * Veyonix Backend — Supervised Redis Subscriber Recovery Unit Tests (VEYONIX-T0M.32.1)
 *
 * Deterministically exercises the single-owner subscriber supervisor state machine,
 * bounded exponential backoff with jitter, repeated/duplicate lifecycle callbacks,
 * subscription failures, terminal client states, channel isolation, credential
 * sanitization, bounded Prometheus metrics, and graceful shutdown during retry.
 *
 * Real Redis server + real ioredis@5.11.1 startup outage, recovery, interruption,
 * and multi-replica PostgreSQL RLS propagation are tested separately in:
 * `tests/e2e/security/SigningRevocationRedisRecovery.e2e.test.ts`.
 */
import { EventEmitter } from 'node:events';
import type Redis from 'ioredis';
import type { RedisOptions } from 'ioredis';
import { describe, expect, it, vi } from 'vitest';
import {
  SigningRevocationCoordinator,
  calculateSupervisedRetryDelayMs,
  createRedisRevocationPubSub,
  type RedisSubscriberClientLike,
  type RevocationAuthoritativeStore,
  type RevocationPubSubAdapter,
} from '@modules/policies/infrastructure/revocation/SigningRevocationCoordinator';
import type { SigningAuditRecord } from '@modules/policies/infrastructure/revocation/SigningAuditEmitter';
import {
  prometheusSigningMetrics,
  type RevocationSubscriberTransition,
} from '@modules/metrics/signing-metrics';
import { metricsRegister } from '@modules/metrics/metrics.registry';

class ControlledMockRedisClient extends EventEmitter implements RedisSubscriberClientLike {
  public status = 'wait';
  public connectCalls = 0;
  public subscribeCalls: string[] = [];
  public unsubscribeCalls: string[] = [];
  public quitCalls = 0;
  public disconnectCalls = 0;

  constructor(
    private readonly behavior: {
      connect?: (client: ControlledMockRedisClient) => Promise<void>;
      subscribe?: (client: ControlledMockRedisClient, channel: string) => Promise<void>;
    } = {},
  ) {
    super();
  }

  public async connect(): Promise<void> {
    this.connectCalls += 1;
    this.status = 'connecting';
    if (this.behavior.connect) {
      await this.behavior.connect(this);
      return;
    }
    this.status = 'ready';
    this.emit('ready');
  }

  public async subscribe(...channels: string[]): Promise<number> {
    this.subscribeCalls.push(...channels);
    if (this.behavior.subscribe) {
      await this.behavior.subscribe(this, channels[0] ?? '');
      return channels.length;
    }
    return channels.length;
  }

  public async unsubscribe(...channels: string[]): Promise<number> {
    this.unsubscribeCalls.push(...channels);
    return channels.length;
  }

  public async quit(): Promise<'OK'> {
    this.quitCalls += 1;
    this.status = 'end';
    this.emit('end');
    return 'OK';
  }

  public disconnect(_reconnect?: boolean): void {
    this.disconnectCalls += 1;
    if (this.status !== 'end') {
      this.status = 'end';
      this.emit('end');
    }
  }
}

function createNoopStore(): RevocationAuthoritativeStore {
  return {
    lookupKeyForOrganization: async () => ({ kind: 'NOT_FOUND' }),
  };
}

function createMockPublisher() {
  const quitSpy = vi.fn(async () => 'OK');
  const disconnectSpy = vi.fn();
  const publisher = {
    publish: vi.fn(async () => 1),
    quit: quitSpy,
    disconnect: disconnectSpy,
  } as unknown as Redis;
  return { publisher, quitSpy, disconnectSpy };
}

describe('VEYONIX-T0M.32.1 — Supervised Redis Subscriber Lifecycle & Recovery (Unit)', () => {
  it('computes bounded exponential backoff with jitter and avoids overflow across long outages', () => {
    // Deterministic min jitter (rng = 0 => 0.75x) and max jitter (rng = 1 => 1.0x)
    expect(
      calculateSupervisedRetryDelayMs({
        attempt: 1,
        baseDelayMs: 250,
        maxDelayMs: 15_000,
        random: () => 0,
      }),
    ).toBe(188);
    expect(
      calculateSupervisedRetryDelayMs({
        attempt: 1,
        baseDelayMs: 250,
        maxDelayMs: 15_000,
        random: () => 1,
      }),
    ).toBe(250);
    expect(
      calculateSupervisedRetryDelayMs({
        attempt: 2,
        baseDelayMs: 250,
        maxDelayMs: 15_000,
        random: () => 1,
      }),
    ).toBe(500);
    expect(
      calculateSupervisedRetryDelayMs({
        attempt: 3,
        baseDelayMs: 250,
        maxDelayMs: 15_000,
        random: () => 1,
      }),
    ).toBe(1_000);

    // Bounded ceiling even after thousands of failed attempts
    for (const attempt of [10, 50, 10_000]) {
      const delayLow = calculateSupervisedRetryDelayMs({
        attempt,
        baseDelayMs: 250,
        maxDelayMs: 15_000,
        random: () => 0,
      });
      const delayHigh = calculateSupervisedRetryDelayMs({
        attempt,
        baseDelayMs: 250,
        maxDelayMs: 15_000,
        random: () => 1,
      });
      expect(delayLow).toBeGreaterThanOrEqual(11_250);
      expect(delayHigh).toBeLessThanOrEqual(15_000);
    }
  });

  it('Test 5: enforces single retry owner, handles duplicate ready/close/end, subscribe failures, terminal end states, concurrent subscribe calls, and error sanitization', async () => {
    const channel = 'veyonix:signing:revocation:v1';
    const { publisher } = createMockPublisher();
    const createdClients: ControlledMockRedisClient[] = [];
    const capturedOptions: Array<Partial<RedisOptions>> = [];
    const transitions: RevocationSubscriberTransition[] = [];
    const sanitizedErrors: Error[] = [];
    const auditEvents: SigningAuditRecord[] = [];
    const receivedPayloads: string[] = [];

    let attemptNum = 0;

    const adapter = createRedisRevocationPubSub({
      publisher,
      redisUrl: 'redis://:super_secret_password_999@redis.internal:6379',
      redisOptions: {
        // Caller-supplied competing retry options MUST be overridden by the supervisor
        retryStrategy: () => 50,
        autoResubscribe: true,
        enableOfflineQueue: true,
        connectTimeout: 10_000,
      },
      baseRetryDelayMs: 15,
      maxRetryDelayMs: 40,
      attemptTimeoutMs: 500,
      random: () => 0,
      onSubscriberError: (err) => {
        sanitizedErrors.push(err);
      },
      onLifecycleTransition: (t) => {
        transitions.push(t);
        prometheusSigningMetrics.subscriberTransition?.(t);
      },
      createClient: (_url, options) => {
        capturedOptions.push(options);
        attemptNum += 1;

        let client: ControlledMockRedisClient;
        if (attemptNum === 1) {
          // Attempt 1 (startup): connect fails with credential-bearing raw error & terminal 'end' status
          client = new ControlledMockRedisClient({
            connect: async (c) => {
              const rawErr = Object.assign(
                new Error(
                  'connect ECONNREFUSED redis://:super_secret_password_999@redis.internal:6379',
                ),
                { code: 'ECONNREFUSED' },
              );
              c.emit('error', rawErr);
              c.status = 'end';
              c.emit('close');
              c.emit('end');
              throw rawErr;
            },
          });
        } else if (attemptNum === 2) {
          // Attempt 2 (first retry): TCP connect succeeds (status='ready') but SUBSCRIBE fails!
          client = new ControlledMockRedisClient({
            connect: async (c) => {
              c.status = 'ready';
              // Emit duplicate ready events — MUST NOT trigger overlapping subscriptions
              c.emit('ready');
              c.emit('ready');
            },
            subscribe: async () => {
              throw new Error('NOPERM subscription denied transiently');
            },
          });
        } else {
          // Attempt 3+ : TCP connect AND SUBSCRIBE succeed!
          client = new ControlledMockRedisClient({
            connect: async (c) => {
              c.status = 'ready';
              c.emit('ready');
              c.emit('ready');
            },
            subscribe: async () => undefined,
          });
        }

        createdClients.push(client);
        return client;
      },
    });

    const coordinator = new SigningRevocationCoordinator({
      enabled: true,
      channel,
      store: createNoopStore(),
      pubSub: adapter,
      auditEmitter: { emit: (r) => auditEvents.push(r) },
      metrics: prometheusSigningMetrics,
    });

    // Startup fails -> coordinator enters DEGRADED cleanly (bounded, non-throwing)
    await coordinator.start();
    expect(coordinator.getHealthSnapshot().status).toBe('DEGRADED');
    expect(coordinator.getHealthSnapshot().subscriberReady).toBe(false);
    expect(adapter.getSupervisorState?.()).toBe('RETRY_SCHEDULED');
    expect(auditEvents.filter((e) => e.event === 'SIGNING_REVOCATION_SYNC_RECOVERED')).toHaveLength(
      0,
    );

    // Single authoritative retry owner options verified on created ioredis client
    expect(capturedOptions[0]?.lazyConnect).toBe(true);
    expect(capturedOptions[0]?.autoResubscribe).toBe(false);
    expect(capturedOptions[0]?.enableOfflineQueue).toBe(false);
    expect(capturedOptions[0]?.retryStrategy?.(1)).toBeNull();
    expect(capturedOptions[0]?.reconnectOnError?.(new Error('ECONNREFUSED'))).toBe(false);

    // Credentials/URLs were stripped from onSubscriberError
    expect(sanitizedErrors.length).toBeGreaterThanOrEqual(1);
    for (const err of sanitizedErrors) {
      expect(err.message).not.toContain('super_secret_password_999');
      expect(err.message).not.toContain('redis.internal');
      expect((err as NodeJS.ErrnoException).code).toBe('ECONNREFUSED');
    }

    // Wait for Attempt 2 (subscribe failure) -> Attempt 3 (full subscribe success)
    await vi.waitFor(
      () => {
        expect(coordinator.getHealthSnapshot().status).toBe('HEALTHY');
        expect(coordinator.getHealthSnapshot().subscriberReady).toBe(true);
      },
      { timeout: 2_000, interval: 10 },
    );

    // Attempt 2 failed SUBSCRIBE must have torn down client #2 and recorded subscribe_failed
    expect(createdClients.length).toBe(3);
    expect(createdClients[1]?.disconnectCalls).toBeGreaterThanOrEqual(1);
    expect(createdClients[2]?.subscribeCalls).toEqual([channel]);
    expect(transitions).toEqual([
      'initial_connect_attempt',
      'initial_connect_failed',
      'reconnect_attempt',
      'subscribe_failed',
      'reconnect_attempt',
      'subscription_restored',
    ]);

    // Recovery audit emitted ONCE (after actual SUBSCRIBE succeeded, not on attempt 2 TCP connect!)
    const recoveredEvents = auditEvents.filter(
      (e) => e.event === 'SIGNING_REVOCATION_SYNC_RECOVERED',
    );
    expect(recoveredEvents).toHaveLength(1);
    expect(recoveredEvents[0]?.outcome).toBe('recovered');

    // Duplicate 'ready' on active client #3 does NOT cause duplicate SUBSCRIBE or duplicate recovery
    const activeClient = createdClients[2]!;
    activeClient.emit('ready');
    activeClient.emit('ready');
    expect(activeClient.subscribeCalls).toEqual([channel]);
    expect(auditEvents.filter((e) => e.event === 'SIGNING_REVOCATION_SYNC_RECOVERED')).toHaveLength(
      1,
    );

    // Concurrent idempotent adapter.subscribe() call does NOT create a duplicate client
    await adapter.subscribe(channel, {
      onMessage: (m) => receivedPayloads.push(m),
      onDisconnect: () => undefined,
      onReconnect: () => undefined,
    });
    expect(createdClients.length).toBe(3);

    // Messages from unexpected channels or torn-down stale clients are ignored
    activeClient.emit('message', 'other:channel', '{"bad":true}');
    createdClients[0]!.emit('message', channel, '{"stale":true}');
    expect(receivedPayloads).toHaveLength(0);

    // Duplicate disconnect events ('close' followed immediately by 'end') emit ONE disconnect & ONE recovery
    const epochBeforeDrop = coordinator.getFreshnessEpoch();
    activeClient.emit('close');
    activeClient.emit('close');
    activeClient.emit('end');
    expect(coordinator.getHealthSnapshot().status).toBe('DEGRADED');
    expect(coordinator.getFreshnessEpoch()).toBe(epochBeforeDrop + 1);

    // Supervisor recreates client #4 and recovers cleanly
    await vi.waitFor(
      () => {
        expect(coordinator.getHealthSnapshot().status).toBe('HEALTHY');
      },
      { timeout: 2_000, interval: 10 },
    );
    expect(createdClients.length).toBe(4);
    expect(transitions.filter((t) => t === 'disconnected')).toHaveLength(1);
    expect(transitions.filter((t) => t === 'subscription_restored')).toHaveLength(2);

    // Prometheus metric exposes bounded closed-enum transition labels only (zero secrets/URLs)
    const metricsText = await metricsRegister.metrics();
    expect(metricsText).toContain('veyonix_signing_revocation_subscriber_transitions_total');
    expect(metricsText).toContain('transition="subscription_restored"');
    expect(metricsText).toContain('transition="subscribe_failed"');
    expect(metricsText).not.toContain('super_secret_password_999');
    expect(metricsText).not.toContain('redis.internal');

    await coordinator.close();
  });

  it('Test 5b: coordinator refuses spurious onReconnect when adapter is not actually subscribed and deduplicates repeat recovery callbacks', async () => {
    let savedHandlers: {
      onMessage: (rawPayload: string) => void;
      onDisconnect: () => void;
      onReconnect: () => void;
    } | null = null;
    let ready = false;
    const auditEvents: SigningAuditRecord[] = [];

    const stubAdapter: RevocationPubSubAdapter = {
      publish: async () => undefined,
      subscribe: async (_ch, handlers) => {
        savedHandlers = handlers;
        throw new Error('startup unavailable');
      },
      isSubscriberReady: () => ready,
      close: async () => undefined,
    };

    const coord = new SigningRevocationCoordinator({
      enabled: true,
      channel: 'veyonix:signing:revocation:v1',
      store: createNoopStore(),
      pubSub: stubAdapter,
      auditEmitter: { emit: (r) => auditEvents.push(r) },
    });

    await coord.start();
    expect(coord.getHealthSnapshot().status).toBe('DEGRADED');

    // Spurious onReconnect while adapter.isSubscriberReady() === false MUST keep coordinator DEGRADED
    const epochBeforeSpurious = coord.getFreshnessEpoch();
    savedHandlers!.onReconnect();
    expect(coord.getHealthSnapshot().status).toBe('DEGRADED');
    expect(coord.getHealthSnapshot().subscriberReady).toBe(false);
    expect(coord.getFreshnessEpoch()).toBe(epochBeforeSpurious);
    expect(auditEvents.filter((e) => e.event === 'SIGNING_REVOCATION_SYNC_RECOVERED')).toHaveLength(
      0,
    );

    // Real recovery (ready = true) transitions to HEALTHY once; duplicate onReconnect is idempotent
    ready = true;
    savedHandlers!.onReconnect();
    const epochAfterFirstRecover = coord.getFreshnessEpoch();
    expect(coord.getHealthSnapshot().status).toBe('HEALTHY');
    expect(epochAfterFirstRecover).toBe(epochBeforeSpurious + 1);
    expect(auditEvents.filter((e) => e.event === 'SIGNING_REVOCATION_SYNC_RECOVERED')).toHaveLength(
      1,
    );

    savedHandlers!.onReconnect();
    expect(coord.getFreshnessEpoch()).toBe(epochAfterFirstRecover);
    expect(auditEvents.filter((e) => e.event === 'SIGNING_REVOCATION_SYNC_RECOVERED')).toHaveLength(
      1,
    );

    await coord.close();
  });

  it('Test 6: cancels pending retry timers and in-flight connects on shutdown, preserves shared publisher, and prevents post-close reconnects', async () => {
    const { publisher, quitSpy, disconnectSpy } = createMockPublisher();
    const transitions: RevocationSubscriberTransition[] = [];
    const createdClients: ControlledMockRedisClient[] = [];

    const adapter = createRedisRevocationPubSub({
      publisher,
      redisUrl: 'redis://127.0.0.1:6399',
      redisOptions: {},
      baseRetryDelayMs: 25,
      maxRetryDelayMs: 60,
      attemptTimeoutMs: 500,
      onLifecycleTransition: (t) => transitions.push(t),
      createClient: () => {
        const client = new ControlledMockRedisClient({
          connect: async (c) => {
            c.status = 'end';
            c.emit('close');
            throw new Error('connect ECONNREFUSED');
          },
        });
        createdClients.push(client);
        return client;
      },
    });

    const coord = new SigningRevocationCoordinator({
      enabled: true,
      channel: 'veyonix:signing:revocation:v1',
      store: createNoopStore(),
      pubSub: adapter,
    });

    await coord.start();
    expect(coord.getHealthSnapshot().status).toBe('DEGRADED');
    expect(adapter.getSupervisorState?.()).toBe('RETRY_SCHEDULED');

    // Allow at least one scheduled retry to run before closing
    await vi.waitFor(
      () => {
        expect(createdClients.length).toBeGreaterThanOrEqual(2);
      },
      { timeout: 1_000, interval: 10 },
    );

    const closeStart = Date.now();
    await coord.close();
    // Repeated close() must remain completely idempotent
    await coord.close();
    const closeDurationMs = Date.now() - closeStart;

    expect(closeDurationMs).toBeLessThan(500);
    expect(adapter.getSupervisorState?.()).toBe('CLOSED');
    expect(transitions).toContain('shutdown_cancelled');

    const countAtClose = createdClients.length;
    await new Promise<void>((resolve) => {
      const t = setTimeout(resolve, 150);
      t.unref();
    });
    // Zero new connection attempts after close
    expect(createdClients.length).toBe(countAtClose);

    // Every torn-down subscriber client detached its message/close listeners cleanly
    for (const client of createdClients) {
      expect(client.listenerCount('message')).toBe(0);
      expect(client.listenerCount('close')).toBe(0);
    }

    // Shared publisher was NEVER closed by the subscriber adapter
    expect(quitSpy).not.toHaveBeenCalled();
    expect(disconnectSpy).not.toHaveBeenCalled();

    // Part B: shutdown while a connect() attempt is hung mid-flight aborts immediately without hanging
    const hangTransitions: RevocationSubscriberTransition[] = [];
    const hangAdapter = createRedisRevocationPubSub({
      publisher,
      redisUrl: 'redis://127.0.0.1:6399',
      redisOptions: {},
      baseRetryDelayMs: 50,
      maxRetryDelayMs: 100,
      attemptTimeoutMs: 5_000,
      onLifecycleTransition: (t) => hangTransitions.push(t),
      createClient: () =>
        new ControlledMockRedisClient({
          connect: () => new Promise<void>(() => undefined), // Never resolves on its own
        }),
    });

    const hangCoord = new SigningRevocationCoordinator({
      enabled: true,
      channel: 'veyonix:signing:revocation:v1',
      store: createNoopStore(),
      pubSub: hangAdapter,
    });

    const startPromise = hangCoord.start();
    await new Promise<void>((resolve) => {
      const t = setTimeout(resolve, 20);
      t.unref();
    });

    const abortCloseStart = Date.now();
    await hangCoord.close();
    await startPromise;
    expect(Date.now() - abortCloseStart).toBeLessThan(500);
    expect(hangAdapter.getSupervisorState?.()).toBe('CLOSED');
    expect(hangTransitions).toContain('shutdown_cancelled');
    expect(quitSpy).not.toHaveBeenCalled();
    expect(disconnectSpy).not.toHaveBeenCalled();
  });
});
