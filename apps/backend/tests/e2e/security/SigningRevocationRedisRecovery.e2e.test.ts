/**
 * Veyonix Backend — Real Redis Startup Outage Recovery, Interruption & Multi-Replica Propagation E2E
 * (Mission VEYONIX-T0M32.1-REDIS-STARTUP-RECOVERY)
 *
 * Uses the REAL ioredis@5.11.1 subscriber implementation (`createRedisRevocationPubSub`),
 * REAL Redis server (Redis 7 / Redis 8 in CI via a controllable TCP proxy so RESP traffic
 * genuinely reaches the live Redis server), REAL PostgreSQL RLS (`createPrismaRevocationStore`),
 * REAL Fastify `/health/live` & `/health/ready` routes, and REAL Ed25519 `PolicySigningService`:
 *
 * - Test 1: Redis unavailable (`ECONNREFUSED`) at initial startup -> bounded startup, `/health/live`
 *   returns 200, `/health/ready` returns 503 (`DEGRADED`), supervisor retries until Redis is exposed.
 * - Test 2: Recovery restores actual Redis Pub/Sub subscription (independently confirmed via
 *   `PUBSUB NUMSUB` on the real Redis server!), transitions `/health/ready` 503 -> 200, bumps
 *   `freshnessEpoch`, and emits recovery audit only after `SUBSCRIBE` succeeds.
 * - Test 3: Real multi-replica propagation — Replica B starts while Redis is down, recovers without
 *   restart, receives Replica A's real Redis-published revocation, verifies against real PostgreSQL
 *   RLS (`withOrgContextForOrg`), latches Org A's revoked key, and refuses Org A signing while
 *   keeping Org B completely unaffected.
 * - Test 4: Established connection interruption — severing live TCP sockets degrades Replica B
 *   (`DEGRADED`, `PUBSUB NUMSUB === 0`, epoch bumped), and restoring connectivity re-establishes
 *   the real Pub/Sub subscription (`PUBSUB NUMSUB === 1`) and readiness without restart.
 * - Test 6 (real ioredis): Closing a coordinator during active startup retry cancels pending timers,
 *   stops new connection attempts, preserves the shared publisher, and completes within deadline.
 */
import * as crypto from 'node:crypto';
import * as net from 'node:net';
import Fastify, { type FastifyInstance } from 'fastify';
import Redis from 'ioredis';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { env } from '@config/index';
import { redisConfig } from '@config/redis';
import { withOrgContext } from '@/bootstrap/prisma';
import type { PrismaClient } from '@/generated/prisma/client';
import { getE2eAdminPrisma } from '../../helpers/test-db-guard';
import { healthRoutes } from '@modules/health/presentation/routes';
import {
  SigningRevocationCoordinator,
  createPrismaRevocationStore,
  createRedisRevocationPubSub,
} from '@modules/policies/infrastructure/revocation/SigningRevocationCoordinator';
import type { SigningAuditRecord } from '@modules/policies/infrastructure/revocation/SigningAuditEmitter';
import {
  PolicySigningService,
  PolicySigningUnavailableError,
} from '@modules/policies/infrastructure/crypto/PolicySigningService';
import { LocalEnvEd25519Provider } from '@modules/policies/infrastructure/crypto/SigningProvider';
import {
  prometheusSigningMetrics,
  type RevocationSubscriberTransition,
} from '@modules/metrics/signing-metrics';
import { metricsRegister } from '@modules/metrics/metrics.registry';

const TEST_POLICY_SEED_V1 = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
const TEST_POLICY_SEED_V2 = '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb';

function parseRedisTarget(redisUrl: string): { host: string; port: number } {
  const parsed = new URL(redisUrl);
  return {
    host: parsed.hostname || '127.0.0.1',
    port: parsed.port ? Number.parseInt(parsed.port, 10) : 6379,
  };
}

/**
 * Lightweight controllable TCP proxy forwarding raw bytes to the live Redis server.
 * When stopped, the reserved port genuinely rejects TCP connections with kernel ECONNREFUSED.
 */
class ControllableRedisTcpProxy {
  private server: net.Server | null = null;
  private readonly activeSockets = new Set<net.Socket>();
  public port = 0;

  constructor(
    private readonly targetHost: string,
    private readonly targetPort: number,
  ) {}

  public async reserveClosedPort(): Promise<number> {
    const temp = net.createServer();
    await new Promise<void>((resolve, reject) => {
      temp.once('error', reject);
      temp.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = temp.address();
    if (!addr || typeof addr === 'string') {
      temp.close();
      throw new Error('Failed to allocate ephemeral TCP port');
    }
    this.port = addr.port;
    await new Promise<void>((resolve) => temp.close(() => resolve()));
    return this.port;
  }

  public async startForwarding(): Promise<void> {
    if (this.server) return;
    if (this.port === 0) {
      await this.reserveClosedPort();
    }
    const srv = net.createServer((clientSocket) => {
      const upstream = net.createConnection({
        host: this.targetHost,
        port: this.targetPort,
      });
      this.activeSockets.add(clientSocket);
      this.activeSockets.add(upstream);

      const cleanup = () => {
        this.activeSockets.delete(clientSocket);
        this.activeSockets.delete(upstream);
        if (!clientSocket.destroyed) clientSocket.destroy();
        if (!upstream.destroyed) upstream.destroy();
      };

      clientSocket.on('error', cleanup);
      upstream.on('error', cleanup);
      clientSocket.on('close', cleanup);
      upstream.on('close', cleanup);

      clientSocket.pipe(upstream);
      upstream.pipe(clientSocket);
    });

    await new Promise<void>((resolve, reject) => {
      srv.once('error', reject);
      srv.listen(this.port, '127.0.0.1', () => resolve());
    });
    this.server = srv;
  }

  public async cutAllConnectionsAndPause(): Promise<void> {
    for (const sock of Array.from(this.activeSockets)) {
      sock.destroy();
    }
    this.activeSockets.clear();
    if (this.server) {
      const srv = this.server;
      this.server = null;
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
  }

  public async close(): Promise<void> {
    await this.cutAllConnectionsAndPause();
  }
}

async function waitForCondition(
  predicate: () => boolean | Promise<boolean>,
  timeoutMs = 5_000,
  stepMs = 25,
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await predicate()) return true;
    await new Promise<void>((resolve) => {
      const t = setTimeout(resolve, stepMs);
      t.unref();
    });
  }
  return Boolean(await predicate());
}

async function getRedisChannelSubscriberCount(redis: Redis, channel: string): Promise<number> {
  const reply = (await redis.call('PUBSUB', 'NUMSUB', channel)) as [string, number | string];
  return Number(reply[1] ?? 0);
}

describe('VEYONIX-T0M.32.1 — Real Redis Subscriber Startup Outage, Recovery & Multi-Replica E2E', () => {
  let prisma: PrismaClient;
  let realRedis: Redis;
  let proxy: ControllableRedisTcpProxy;
  let replicaBHealthApp: FastifyInstance | null = null;
  let coordA: SigningRevocationCoordinator | null = null;
  let coordB: SigningRevocationCoordinator | null = null;
  let coordD: SigningRevocationCoordinator | null = null;
  let policySvcB: PolicySigningService | null = null;

  let tenantId: string;
  let orgAId: string;
  let orgBId: string;
  let adminAId: string;
  let deviceAId: string;
  let deviceBId: string;

  const uniqueChannel = `veyonix:t0m321:revocation:v1:${Date.now()}`;

  beforeAll(async () => {
    prisma = getE2eAdminPrisma();
    const target = parseRedisTarget(env.REDIS_URL);
    realRedis = new Redis(env.REDIS_URL, {
      ...redisConfig,
      lazyConnect: false,
    });
    expect(await realRedis.ping()).toBe('PONG');

    proxy = new ControllableRedisTcpProxy(target.host, target.port);
    await proxy.reserveClosedPort();

    const suffix = Date.now();
    const tenant = await prisma.tenant.create({
      data: { name: 'T0M321 Recovery Tenant', slug: `t0m321-tenant-${suffix}` },
    });
    tenantId = tenant.id;

    const orgA = await prisma.organization.create({
      data: {
        tenantId,
        name: 'T0M321 Org A',
        slug: `t0m321-org-a-${suffix}`,
        type: 'ENTERPRISE',
        productEdition: 'ENTERPRISE',
      },
    });
    orgAId = orgA.id;

    const orgB = await prisma.organization.create({
      data: {
        tenantId,
        name: 'T0M321 Org B',
        slug: `t0m321-org-b-${suffix}`,
        type: 'ENTERPRISE',
        productEdition: 'EDUCATION',
      },
    });
    orgBId = orgB.id;

    const adminUser = await prisma.user.create({
      data: {
        email: `t0m321-admin-${suffix}@veyonix.test`,
        normalizedEmail: `t0m321-admin-${suffix}@veyonix.test`,
        passwordHash: 'not-used-t0m321',
        firstName: 'T0M321',
        lastName: 'Admin',
        isActive: true,
        isEmailVerified: true,
      },
    });
    adminAId = adminUser.id;
    deviceAId = crypto.randomUUID();
    deviceBId = crypto.randomUUID();
  });

  afterAll(async () => {
    await Promise.allSettled([
      coordD ? coordD.close() : Promise.resolve(),
      coordB ? coordB.close() : Promise.resolve(),
      coordA ? coordA.close() : Promise.resolve(),
      policySvcB ? policySvcB.close() : Promise.resolve(),
      replicaBHealthApp ? replicaBHealthApp.close() : Promise.resolve(),
      proxy ? proxy.close() : Promise.resolve(),
    ]);
    if (realRedis) {
      await realRedis.quit().catch(() => undefined);
      realRedis.disconnect();
    }
  });

  it('recovers from initial Redis outage without restart, propagates real multi-replica PostgreSQL-verified revocations, survives established drop, and cancels retries cleanly on shutdown', async () => {
    // ── Seed active keys in real PostgreSQL under RLS for Org A and Org B ──
    const providerV1 = new LocalEnvEd25519Provider({
      role: 'POLICY_SIGNING',
      keyId: 'policy-t0m321-v1',
      privateKeyHex: TEST_POLICY_SEED_V1,
      allowTestKeys: true,
    });
    await providerV1.initialize();
    const keyV1PubHex = providerV1.getPublicKeyHex();
    const keyV1Fp = providerV1.getKeyFingerprint();
    expect(keyV1PubHex).toMatch(/^[0-9a-f]{64}$/);
    expect(keyV1Fp).toMatch(/^[0-9a-f]{64}$/);

    const providerV2 = new LocalEnvEd25519Provider({
      role: 'POLICY_SIGNING',
      keyId: 'policy-t0m321-v2',
      privateKeyHex: TEST_POLICY_SEED_V2,
      allowTestKeys: true,
    });
    await providerV2.initialize();
    const keyV2PubHex = providerV2.getPublicKeyHex();
    const keyV2Fp = providerV2.getKeyFingerprint();
    expect(keyV2PubHex).toMatch(/^[0-9a-f]{64}$/);
    expect(keyV2Fp).toMatch(/^[0-9a-f]{64}$/);
    await providerV2.close();

    if (!keyV1PubHex || !keyV1Fp || !keyV2PubHex || !keyV2Fp) {
      throw new Error('Failed to initialize test Ed25519 signing providers');
    }

    await withOrgContext(prisma, { tenantId, organizationId: orgAId }, async (tx) => {
      await tx.policyTrustKey.createMany({
        data: [
          {
            tenantId,
            organizationId: orgAId,
            keyId: 'policy-t0m321-v1',
            role: 'POLICY_SIGNING',
            publicKeyHex: keyV1PubHex,
            keyFingerprint: keyV1Fp,
            status: 'ACTIVE',
            createdBy: adminAId,
          },
          {
            tenantId,
            organizationId: orgAId,
            keyId: 'policy-t0m321-v2',
            role: 'POLICY_SIGNING',
            publicKeyHex: keyV2PubHex,
            keyFingerprint: keyV2Fp,
            status: 'ACTIVE',
            createdBy: adminAId,
          },
        ],
      });
    });

    await withOrgContext(prisma, { tenantId, organizationId: orgBId }, async (tx) => {
      await tx.policyTrustKey.create({
        data: {
          tenantId,
          organizationId: orgBId,
          keyId: 'policy-t0m321-v1',
          role: 'POLICY_SIGNING',
          publicKeyHex: keyV1PubHex,
          keyFingerprint: keyV1Fp,
          status: 'ACTIVE',
          createdBy: adminAId,
        },
      });
    });

    // ── TEST 1: Start Replica B while Redis endpoint refuses TCP (ECONNREFUSED) ──
    const replicaBAudit: SigningAuditRecord[] = [];
    const replicaBTransitions: RevocationSubscriberTransition[] = [];
    const proxyUrl = `redis://127.0.0.1:${proxy.port}`;

    coordB = new SigningRevocationCoordinator({
      enabled: true,
      channel: uniqueChannel,
      store: createPrismaRevocationStore(prisma),
      pubSub: createRedisRevocationPubSub({
        publisher: realRedis,
        redisUrl: proxyUrl,
        redisOptions: {
          ...redisConfig,
          password: env.REDIS_PASSWORD,
        },
        baseRetryDelayMs: 40,
        maxRetryDelayMs: 160,
        attemptTimeoutMs: 1_000,
        onLifecycleTransition: (t) => {
          replicaBTransitions.push(t);
          prometheusSigningMetrics.subscriberTransition?.(t);
        },
      }),
      maxStalenessMs: 15_000,
      auditEmitter: { emit: (r) => replicaBAudit.push(r) },
      metrics: prometheusSigningMetrics,
    });

    policySvcB = new PolicySigningService({
      provider: providerV1,
      revocationCoordinator: coordB,
    });

    // Mount real Fastify healthRoutes bound to Replica B's live coordinator, real Prisma, and real Redis
    replicaBHealthApp = Fastify({ logger: false });
    const containerMap: Record<string, unknown> = {
      prisma,
      redis: realRedis,
      policySigningService: policySvcB,
      signingRevocationCoordinator: coordB,
    };
    replicaBHealthApp.addHook('onRequest', async (req) => {
      req.container = {
        hasRegistration: (k: string) => k in containerMap,
        resolve: <T>(k: string) => containerMap[k] as T,
      } as never;
    });
    await replicaBHealthApp.register(healthRoutes, { prefix: '/health' });
    await replicaBHealthApp.ready();

    const startupBegin = Date.now();
    await coordB.start();
    const startupElapsedMs = Date.now() - startupBegin;

    // Startup settled cleanly within bounded time despite Redis outage
    expect(startupElapsedMs).toBeLessThan(2_000);
    expect(coordB.getHealthSnapshot().status).toBe('DEGRADED');
    expect(coordB.getHealthSnapshot().subscriberReady).toBe(false);
    expect(replicaBTransitions).toContain('initial_connect_attempt');
    expect(replicaBTransitions).toContain('initial_connect_failed');
    expect(replicaBAudit.some((e) => e.event === 'SIGNING_REVOCATION_SYNC_DEGRADED')).toBe(true);
    expect(replicaBAudit.some((e) => e.event === 'SIGNING_REVOCATION_SYNC_RECOVERED')).toBe(false);

    // /health/live stays 200 while /health/ready reports 503 degraded
    const liveWhileDown = await replicaBHealthApp.inject({ method: 'GET', url: '/health/live' });
    expect(liveWhileDown.statusCode).toBe(200);
    const readyWhileDown = await replicaBHealthApp.inject({ method: 'GET', url: '/health/ready' });
    expect(readyWhileDown.statusCode).toBe(503);
    expect(readyWhileDown.json().checks.signingRevocationSync).toBe('error');
    expect(readyWhileDown.json().signing.revocationSync.status).toBe('DEGRADED');
    expect(readyWhileDown.json().signing.revocationSync.subscriberReady).toBe(false);

    // Independent real Redis verification: 0 subscribers exist on channel while unavailable
    expect(await getRedisChannelSubscriberCount(realRedis, uniqueChannel)).toBe(0);

    // PostgreSQL-authoritative signing still works for Org A while Redis is down
    const preRecoverySign = await policySvcB.signDevicePolicy({
      policyId: crypto.randomUUID(),
      policyVersion: 1,
      sequence: 1,
      organizationId: orgAId,
      deviceId: deviceAId,
      configuration: { website_filter: { blocked_domains: ['pre-recovery.example'] } },
      compiledAt: new Date().toISOString(),
    });
    expect(preRecoverySign.envelope.keyId).toBe('policy-t0m321-v1');

    // Confirm background supervisor is actively retrying while Redis remains unavailable
    expect(
      await waitForCondition(() => replicaBTransitions.includes('reconnect_attempt'), 2_000),
    ).toBe(true);

    // ── TEST 2: Expose REAL Redis on the exact same endpoint — NO RESTART of Replica B ──
    const epochBeforeRecovery = coordB.getFreshnessEpoch();
    await proxy.startForwarding();

    const recovered = await waitForCondition(
      () =>
        coordB!.getHealthSnapshot().status === 'HEALTHY' &&
        coordB!.getHealthSnapshot().subscriberReady === true,
      4_000,
    );
    expect(recovered).toBe(true);

    // Verify real subscription directly on the live Redis server via PUBSUB NUMSUB
    expect(await getRedisChannelSubscriberCount(realRedis, uniqueChannel)).toBe(1);
    expect(coordB.getFreshnessEpoch()).toBeGreaterThan(epochBeforeRecovery);
    expect(replicaBTransitions).toContain('subscription_restored');
    expect(
      replicaBAudit.some(
        (e) => e.event === 'SIGNING_REVOCATION_SYNC_RECOVERED' && e.outcome === 'recovered',
      ),
    ).toBe(true);
    expect(
      replicaBAudit.some(
        (e) =>
          e.event === 'SIGNING_REVOCATION_RECONCILED' &&
          e.outcome === 'reconnect_epoch_invalidated',
      ),
    ).toBe(true);

    // /health/ready automatically transitions from 503 -> 200 without restarting Replica B!
    const readyAfterRecovery = await replicaBHealthApp.inject({
      method: 'GET',
      url: '/health/ready',
    });
    expect(readyAfterRecovery.statusCode).toBe(200);
    expect(readyAfterRecovery.json().checks.signingRevocationSync).toBe('ok');
    expect(readyAfterRecovery.json().signing.revocationSync.status).toBe('HEALTHY');
    expect(readyAfterRecovery.json().signing.revocationSync.subscriberReady).toBe(true);

    // ── TEST 3: Real multi-replica propagation over real Redis + real PostgreSQL RLS ──
    coordA = new SigningRevocationCoordinator({
      enabled: true,
      channel: uniqueChannel,
      store: createPrismaRevocationStore(prisma),
      pubSub: createRedisRevocationPubSub({
        publisher: realRedis,
        redisUrl: env.REDIS_URL,
        redisOptions: { ...redisConfig, password: env.REDIS_PASSWORD },
      }),
      maxStalenessMs: 15_000,
    });
    await coordA.start();

    // Replica A commits Org A revocation in real PostgreSQL under RLS, then publishes over real Redis
    await withOrgContext(prisma, { tenantId, organizationId: orgAId }, async (tx) => {
      await tx.policyTrustKey.update({
        where: { organizationId_keyId: { organizationId: orgAId, keyId: 'policy-t0m321-v1' } },
        data: {
          status: 'REVOKED',
          revokedAt: new Date(),
          revocationReason: 'T0M32.1 real-Redis post-recovery revocation propagation test',
        },
      });
    });

    const pubOutcome = await coordA.recordCommittedRevocationAndPublish({
      organizationId: orgAId,
      role: 'POLICY_SIGNING',
      keyId: 'policy-t0m321-v1',
      keyFingerprint: keyV1Fp,
    });
    expect(pubOutcome).toBe('PUBLISHED');

    // Replica B (which started while Redis was down!) receives real Redis message, verifies against PG RLS, and latches!
    const latchedOnB = await waitForCondition(
      () => coordB!.isRevokedInMemory(orgAId, 'POLICY_SIGNING', 'policy-t0m321-v1'),
      3_000,
    );
    expect(latchedOnB).toBe(true);

    // Replica B refuses signing for Org A while Org B continues signing cleanly (zero cross-tenant DoS)
    await expect(
      policySvcB.signDevicePolicy({
        policyId: crypto.randomUUID(),
        policyVersion: 2,
        sequence: 2,
        organizationId: orgAId,
        deviceId: deviceAId,
        configuration: {},
        compiledAt: new Date().toISOString(),
      }),
    ).rejects.toThrow(PolicySigningUnavailableError);

    const orgBStillWorks = await policySvcB.signDevicePolicy({
      policyId: crypto.randomUUID(),
      policyVersion: 1,
      sequence: 1,
      organizationId: orgBId,
      deviceId: deviceBId,
      configuration: { website_filter: { blocked_domains: ['org-b-isolated.example'] } },
      compiledAt: new Date().toISOString(),
    });
    expect(orgBStillWorks.envelope.keyId).toBe('policy-t0m321-v1');

    // ── TEST 4: Interrupt established Redis connection -> degrade -> restore -> re-subscribe ──
    const epochBeforeCut = coordB.getFreshnessEpoch();
    await proxy.cutAllConnectionsAndPause();

    const degradedAfterCut = await waitForCondition(
      () =>
        coordB!.getHealthSnapshot().status === 'DEGRADED' &&
        coordB!.getHealthSnapshot().subscriberReady === false,
      3_000,
    );
    expect(degradedAfterCut).toBe(true);
    expect(coordB.getFreshnessEpoch()).toBeGreaterThan(epochBeforeCut);

    const readyAfterCut = await replicaBHealthApp.inject({ method: 'GET', url: '/health/ready' });
    expect(readyAfterCut.statusCode).toBe(503);
    expect(readyAfterCut.json().checks.signingRevocationSync).toBe('error');

    // Real Redis confirms Replica B's subscription is gone (only Replica A remains subscribed => 1)
    expect(
      await waitForCondition(
        async () => (await getRedisChannelSubscriberCount(realRedis, uniqueChannel)) === 1,
        3_000,
      ),
    ).toBe(true);

    // Restore TCP forwarding to real Redis -> Replica B must re-subscribe automatically without restart
    const epochBeforeSecondRecovery = coordB.getFreshnessEpoch();
    await proxy.startForwarding();

    const recoveredAgain = await waitForCondition(
      () =>
        coordB!.getHealthSnapshot().status === 'HEALTHY' &&
        coordB!.getHealthSnapshot().subscriberReady === true,
      4_000,
    );
    expect(recoveredAgain).toBe(true);
    expect(coordB.getFreshnessEpoch()).toBeGreaterThan(epochBeforeSecondRecovery);
    expect(await getRedisChannelSubscriberCount(realRedis, uniqueChannel)).toBe(2);

    const readyAfterSecondRecovery = await replicaBHealthApp.inject({
      method: 'GET',
      url: '/health/ready',
    });
    expect(readyAfterSecondRecovery.statusCode).toBe(200);

    // Prove restored subscription actually delivers real messages by revoking policy-t0m321-v2
    await withOrgContext(prisma, { tenantId, organizationId: orgAId }, async (tx) => {
      await tx.policyTrustKey.update({
        where: { organizationId_keyId: { organizationId: orgAId, keyId: 'policy-t0m321-v2' } },
        data: {
          status: 'REVOKED',
          revokedAt: new Date(),
          revocationReason: 'T0M32.1 post-interruption real-Redis propagation verification',
        },
      });
    });
    expect(
      await coordA.recordCommittedRevocationAndPublish({
        organizationId: orgAId,
        role: 'POLICY_SIGNING',
        keyId: 'policy-t0m321-v2',
        keyFingerprint: keyV2Fp,
      }),
    ).toBe('PUBLISHED');
    expect(
      await waitForCondition(
        () => coordB!.isRevokedInMemory(orgAId, 'POLICY_SIGNING', 'policy-t0m321-v2'),
        3_000,
      ),
    ).toBe(true);

    // ── TEST 6 (real ioredis): Shutdown during active retry loop ──
    const deadProxy = new ControllableRedisTcpProxy('127.0.0.1', 1);
    const deadPort = await deadProxy.reserveClosedPort();
    const coordDTransitions: RevocationSubscriberTransition[] = [];

    coordD = new SigningRevocationCoordinator({
      enabled: true,
      channel: `${uniqueChannel}:shutdown-test`,
      store: createPrismaRevocationStore(prisma),
      pubSub: createRedisRevocationPubSub({
        publisher: realRedis,
        redisUrl: `redis://127.0.0.1:${deadPort}`,
        redisOptions: { ...redisConfig, password: env.REDIS_PASSWORD },
        baseRetryDelayMs: 30,
        maxRetryDelayMs: 80,
        attemptTimeoutMs: 500,
        onLifecycleTransition: (t) => coordDTransitions.push(t),
      }),
    });

    await coordD.start();
    expect(coordD.getHealthSnapshot().status).toBe('DEGRADED');
    expect(
      await waitForCondition(() => coordDTransitions.includes('reconnect_attempt'), 2_000),
    ).toBe(true);

    const closeBegin = Date.now();
    await coordD.close();
    await coordD.close(); // idempotent repeat close
    expect(Date.now() - closeBegin).toBeLessThan(1_000);
    expect(coordDTransitions).toContain('shutdown_cancelled');

    const attemptsAtClose = coordDTransitions.filter((t) => t === 'reconnect_attempt').length;
    await new Promise<void>((resolve) => {
      const t = setTimeout(resolve, 250);
      t.unref();
    });
    expect(coordDTransitions.filter((t) => t === 'reconnect_attempt').length).toBe(attemptsAtClose);

    // Shared publisher remains completely healthy and open!
    expect(await realRedis.ping()).toBe('PONG');

    // Bounded-cardinality metrics check (no Redis password or org IDs in Prometheus output)
    const metricsOutput = await metricsRegister.metrics();
    expect(metricsOutput).toContain('veyonix_signing_revocation_subscriber_transitions_total');
    if (env.REDIS_PASSWORD) {
      expect(metricsOutput).not.toContain(env.REDIS_PASSWORD);
    }
    expect(metricsOutput).not.toContain(orgAId);
  });
});
