/**
 * Veyonix Backend — Full-Application Redis Resilience Unit Regressions (VEYONIX-T0M.32.2)
 *
 * Isolates the narrowly remediated component defects discovered during T0M.32.2
 * full-application Redis outage qualification:
 * - DEFECT-T0M32.2-01: Supervised WebSocket Redis Pub/Sub subscriber (`createSupervisedWsSubscriber`)
 *   survives startup outages without crashing `createApp()`, reports readiness ONLY when all
 *   channels are actually subscribed, recovers automatically on Redis availability and established
 *   connection drops, sanitizes credential-bearing errors, and cancels retries cleanly on close.
 * - DEFECT-T0M32.2-04: Health routes (`/health/live`, `/health/ready`, `/health/startup`, `/health`)
 *   remain consistent, fast-failing, and diagnostic during real Redis outages without leaking secrets.
 */
import { EventEmitter } from 'node:events';
import Fastify from 'fastify';
import type { RedisOptions } from 'ioredis';
import { describe, expect, it, vi } from 'vitest';
import { createSupervisedWsSubscriber } from '@/websocket/gateway';
import {
  SigningRevocationCoordinator,
  type RedisSubscriberClientLike,
  type RedisSubscriberLifecycleState,
} from '@modules/policies/infrastructure/revocation/SigningRevocationCoordinator';
import { healthRoutes } from '@modules/health/presentation/routes';

class MockWsRedisClient extends EventEmitter implements RedisSubscriberClientLike {
  public status = 'wait';
  public connectCalls = 0;
  public subscribeCalls: string[][] = [];
  public unsubscribeCalls: string[][] = [];
  public quitCalls = 0;
  public disconnectCalls = 0;

  constructor(
    private readonly behavior: {
      connect?: (client: MockWsRedisClient) => Promise<void>;
      subscribe?: (client: MockWsRedisClient, channels: string[]) => Promise<void>;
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
    this.subscribeCalls.push(channels);
    if (this.behavior.subscribe) {
      await this.behavior.subscribe(this, channels);
      return channels.length;
    }
    return channels.length;
  }

  public async unsubscribe(...channels: string[]): Promise<number> {
    this.unsubscribeCalls.push(channels);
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

describe('VEYONIX-T0M.32.2 — Full-App Redis Resilience Regressions (Unit)', () => {
  it('DEFECT-T0M32.2-01: supervised WebSocket subscriber survives startup outage, recovers all channels, handles established drop, sanitizes errors, and cancels retries on close', async () => {
    const channels = ['veyonix:ws:node:test-node-1', 'veyonix:ws:broadcast'];
    const created: MockWsRedisClient[] = [];
    const capturedOpts: Array<Partial<RedisOptions>> = [];
    const states: RedisSubscriberLifecycleState[] = [];
    const errors: Array<{ errorName: string; errorCode: string }> = [];
    const delivered: Array<{ channel: string; payload: string }> = [];

    let attempt = 0;
    const handle = createSupervisedWsSubscriber({
      redisUrl: 'redis://:ws_secret_token_999@redis.internal:6379',
      redisOptions: {
        retryStrategy: () => 50,
        autoResubscribe: true,
        enableOfflineQueue: true,
      },
      channels,
      baseRetryDelayMs: 15,
      maxRetryDelayMs: 40,
      attemptTimeoutMs: 500,
      random: () => 0,
      onMessage: (channel, payload) => delivered.push({ channel, payload }),
      onError: (meta) => errors.push(meta),
      onStateChange: (s) => states.push(s),
      createClient: (_url, opts) => {
        capturedOpts.push(opts);
        attempt += 1;
        let client: MockWsRedisClient;
        if (attempt === 1) {
          // Initial startup outage (ECONNREFUSED + credential-bearing raw error)
          client = new MockWsRedisClient({
            connect: async (c) => {
              const rawErr = Object.assign(
                new Error('connect ECONNREFUSED redis://:ws_secret_token_999@redis.internal:6379'),
                { code: 'ECONNREFUSED' },
              );
              c.emit('error', rawErr);
              c.status = 'end';
              c.emit('close');
              throw rawErr;
            },
          });
        } else if (attempt === 2) {
          // TCP succeeds ('ready') but SUBSCRIBE fails -> MUST NOT report isReady() === true!
          client = new MockWsRedisClient({
            connect: async (c) => {
              c.status = 'ready';
              c.emit('ready');
            },
            subscribe: async () => {
              throw new Error('NOPERM transient subscribe error');
            },
          });
        } else {
          client = new MockWsRedisClient();
        }
        created.push(client);
        return client;
      },
    });

    // Startup attempt fails cleanly without throwing -> app bootstrap never crashes!
    const initialOk = await handle.start();
    expect(initialOk).toBe(false);
    expect(handle.isReady()).toBe(false);
    expect(handle.getState()).toBe('RETRY_SCHEDULED');

    // Single authoritative retry owner options verified
    expect(capturedOpts[0]?.lazyConnect).toBe(true);
    expect(capturedOpts[0]?.autoResubscribe).toBe(false);
    expect(capturedOpts[0]?.enableOfflineQueue).toBe(false);
    expect(capturedOpts[0]?.retryStrategy?.(1)).toBeNull();
    expect(capturedOpts[0]?.reconnectOnError?.(new Error('ECONNREFUSED'))).toBe(false);

    // Credentials stripped from error callback metadata
    expect(errors).toEqual([{ errorName: 'Error', errorCode: 'ECONNREFUSED' }]);

    // Supervisor retries past subscribe failure (#2) and recovers on #3 with BOTH channels subscribed
    await vi.waitFor(
      () => {
        expect(handle.isReady()).toBe(true);
        expect(handle.getState()).toBe('SUBSCRIBED');
      },
      { timeout: 2_000, interval: 10 },
    );

    expect(created.length).toBe(3);
    expect(created[1]?.disconnectCalls).toBeGreaterThanOrEqual(1);
    expect(created[2]?.subscribeCalls).toEqual([channels]);

    // Messages delivered only for subscribed channels from the active client generation
    created[2]!.emit('message', channels[1], '{"type":"session.revoke","deviceId":"d1"}');
    created[2]!.emit('message', 'unexpected:channel', '{"type":"ignored"}');
    created[0]!.emit('message', channels[0], '{"type":"stale"}');
    expect(delivered).toEqual([
      { channel: channels[1]!, payload: '{"type":"session.revoke","deviceId":"d1"}' },
    ]);

    // Established disconnect (duplicate close + end) degrades immediately and recovers cleanly
    created[2]!.emit('close');
    created[2]!.emit('end');
    expect(handle.isReady()).toBe(false);

    await vi.waitFor(
      () => {
        expect(handle.isReady()).toBe(true);
      },
      { timeout: 2_000, interval: 10 },
    );
    expect(created.length).toBe(4);
    expect(created[3]?.subscribeCalls).toEqual([channels]);

    // Graceful shutdown cancels everything cleanly and prevents post-close reconnects
    await handle.close();
    await handle.close(); // idempotent
    expect(handle.isReady()).toBe(false);
    expect(handle.getState()).toBe('CLOSED');
    const countAfterClose = created.length;
    await new Promise<void>((resolve) => {
      const t = setTimeout(resolve, 100);
      t.unref();
    });
    expect(created.length).toBe(countAfterClose);
    expect(states).toContain('SUBSCRIBED');
    expect(states).toContain('CLOSED');
  });

  it('DEFECT-T0M32.2-04: /health/live stays 200, /health/startup reports started, and /health + /health/ready fast-fail 503 with wsSubscriber + redis + revocationSync diagnostics during Redis outage', async () => {
    let redisStatus = 'reconnecting';
    let wsReady = false;
    let revReady = false;
    let revHandlers: {
      onMessage: (raw: string) => void;
      onDisconnect: () => void;
      onReconnect: () => void;
    } | null = null;
    let pingCallCount = 0;

    const fakeRedis = {
      get status() {
        return redisStatus;
      },
      ping: async () => {
        pingCallCount += 1;
        return 'PONG';
      },
    };

    const coord = new SigningRevocationCoordinator({
      enabled: true,
      channel: 'veyonix:signing:revocation:v1',
      store: { lookupKeyForOrganization: async () => ({ kind: 'NOT_FOUND' }) },
      pubSub: {
        publish: async () => undefined,
        subscribe: async (_ch, h) => {
          revHandlers = h;
          throw new Error('ECONNREFUSED');
        },
        isSubscriberReady: () => revReady,
        close: async () => undefined,
      },
    });
    await coord.start();

    const app = Fastify({ logger: false });
    app.decorate('isWsSubscriberReady', () => wsReady);
    const containerMap: Record<string, unknown> = {
      prisma: { $queryRaw: async () => [{ '?column?': 1 }] },
      redis: fakeRedis,
      signingRevocationCoordinator: coord,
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
      // 1. Outage state: live=200, startup=200 (app initialized), ready=503, summary=503 degraded
      const live = await app.inject({ method: 'GET', url: '/health/live' });
      expect(live.statusCode).toBe(200);
      expect(live.json().status).toBe('alive');

      const startup = await app.inject({ method: 'GET', url: '/health/startup' });
      expect(startup.statusCode).toBe(200);
      expect(startup.json().status).toBe('started');

      const t0 = Date.now();
      const readyDown = await app.inject({ method: 'GET', url: '/health/ready' });
      const summaryDown = await app.inject({ method: 'GET', url: '/health' });
      // Fast-fail when real ioredis status !== 'ready' (did not stall waiting on offline ping!)
      expect(Date.now() - t0).toBeLessThan(500);
      expect(pingCallCount).toBe(0);

      expect(readyDown.statusCode).toBe(503);
      expect(readyDown.json().checks).toMatchObject({
        postgresql: 'ok',
        redis: 'error',
        wsSubscriber: 'error',
        signingRevocationSync: 'error',
      });

      expect(summaryDown.statusCode).toBe(503);
      expect(summaryDown.json().status).toBe('degraded');
      expect(summaryDown.json().dependencies).toMatchObject({
        postgresql: { status: 'ok' },
        redis: { status: 'error' },
        wsSubscriber: { status: 'error' },
        signingRevocationSync: { status: 'error', providerStatus: 'DEGRADED' },
      });

      // 2. Partial recovery (Redis TCP ready, but WS subscriber & revocation sync NOT subscribed yet) -> STILL 503!
      redisStatus = 'ready';
      const readyPartial = await app.inject({ method: 'GET', url: '/health/ready' });
      expect(readyPartial.statusCode).toBe(503);
      expect(readyPartial.json().checks).toMatchObject({
        redis: 'ok',
        wsSubscriber: 'error',
        signingRevocationSync: 'error',
      });
      expect(pingCallCount).toBe(1);

      // 3. Full recovery (Redis + WS subscriber + revocation sync all subscribed) -> 200!
      wsReady = true;
      revReady = true;
      revHandlers!.onReconnect();

      const readyUp = await app.inject({ method: 'GET', url: '/health/ready' });
      const summaryUp = await app.inject({ method: 'GET', url: '/health' });
      expect(readyUp.statusCode).toBe(200);
      expect(readyUp.json().checks).toMatchObject({
        postgresql: 'ok',
        redis: 'ok',
        wsSubscriber: 'ok',
        signingRevocationSync: 'ok',
      });
      expect(summaryUp.statusCode).toBe(200);
      expect(summaryUp.json().status).toBe('ok');
      expect(summaryUp.json().dependencies.wsSubscriber).toEqual({ status: 'ok' });
    } finally {
      await app.close();
      await coord.close();
    }
  });
});
