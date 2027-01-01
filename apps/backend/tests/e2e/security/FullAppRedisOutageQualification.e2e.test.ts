/**
 * Veyonix Backend — Full-Application Redis Outage & Recovery Qualification E2E
 * (Mission VEYONIX-T0M32.2-FULL-APP-REDIS-QUALIFICATION)
 *
 * Exercises the ACTUAL compiled production backend processes (`dist/server.js` via `createApp()`
 * AND `dist/worker.js` via `startWorkerRuntime()`) against REAL PostgreSQL (`veyonix_runtime` +
 * `veyonix_maintenance`) and REAL Redis (Redis 7 / Redis 8 in CI) behind a controllable TCP proxy:
 *
 * - Scenario A: Redis unavailable (`ECONNREFUSED`) BEFORE application & worker startup ->
 *   both processes boot cleanly within bounded duration, zero unhandled rejections, `/health/live`
 *   returns 200, `/health/startup` returns 200, `/health/ready` & `/health` return 503 degraded
 *   (redis, wsSubscriber, signingRevocationSync all accurately `error`).
 * - Scenario D: Cross-subsystem fail-closed security during outage -> user auth, agent challenge,
 *   agent policy, agent telemetry, login rate-limiter, and WebSocket upgrade all fail closed (503)
 *   and zero Redis credentials leak into stdout/stderr logs.
 * - Scenario B & E: Redis becomes available AFTER startup WITHOUT restarting API or Worker ->
 *   both processes recover automatically (`/health/ready` 503 -> 200), real Redis `PUBSUB NUMSUB`
 *   confirms active subscriptions on BOTH signing-revocation and WebSocket broadcast channels,
 *   BullMQ periodic cleanup job scheduler registers cleanly once (no duplicate recurring jobs),
 *   end-to-end enrollment/auth/policy/telemetry/BullMQ worker compilation succeed, and real
 *   cross-replica signing revocation propagates to the recovered API process while isolating Org B.
 * - Scenario C: Established Redis connection interruption & recovery without restart ->
 *   cutting live TCP proxy sockets degrades both API & Worker (`/health/ready` -> 503), fail-closed
 *   enforcement resumes immediately, restoring connectivity recovers both processes without duplicate
 *   subscriptions, duplicate workers, or duplicate scheduled jobs.
 * - Scenario F: Graceful SIGTERM shutdown during active Redis outage -> both API & Worker exit 0
 *   within bounded deadline, zero leaked reconnects after Redis is restored post-shutdown.
 */
import { spawn, type ChildProcess } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import Redis from 'ioredis';
import { Queue } from 'bullmq';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { env } from '@config/index';
import { redisConfig } from '@config/redis';
import { QueueNames } from '@config/queues';
import { withOrgContext } from '@/bootstrap/prisma';
import type { PrismaClient } from '@/generated/prisma/client';
import { getE2eAdminPrisma } from '../../helpers/test-db-guard';
import {
  SigningRevocationCoordinator,
  createPrismaRevocationStore,
  createRedisRevocationPubSub,
} from '@modules/policies/infrastructure/revocation/SigningRevocationCoordinator';
import { LocalEnvEd25519Provider } from '@modules/policies/infrastructure/crypto/SigningProvider';
import { RedisConnectionRegistry } from '@/websocket/redis-registry.adapter';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BACKEND_ROOT = path.resolve(__dirname, '../../..');
const DIST_SERVER = path.join(BACKEND_ROOT, 'dist/server.js');
const DIST_WORKER = path.join(BACKEND_ROOT, 'dist/worker.js');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const TEST_POLICY_SEED_V1 = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';

function parseRedisTarget(urlString: string): { host: string; port: number } {
  const parsed = new URL(urlString);
  return {
    host: parsed.hostname || '127.0.0.1',
    port: parsed.port ? Number.parseInt(parsed.port, 10) : 6379,
  };
}

function generateDeviceIdentity() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' }) as Buffer;
  const publicKeyHex = spki.subarray(ED25519_SPKI_PREFIX.length).toString('hex');
  return { publicKeyHex, privateKey };
}

function signAuthChallenge(
  privateKey: crypto.KeyObject,
  deviceId: string,
  challengeId: string,
  nonce: string,
): string {
  const msg = Buffer.from(`veyonix-auth-v1:${deviceId}:${challengeId}:${nonce}`, 'utf8');
  return crypto.sign(null, msg, privateKey).toString('hex');
}

async function allocateFreePort(): Promise<number> {
  const srv = net.createServer();
  await new Promise<void>((resolve, reject) => {
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = srv.address();
  if (!addr || typeof addr === 'string') {
    srv.close();
    throw new Error('Failed to allocate ephemeral TCP port');
  }
  const { port } = addr;
  await new Promise<void>((resolve) => srv.close(() => resolve()));
  return port;
}

class ControllableRedisTcpProxy {
  private server: net.Server | null = null;
  private readonly activeSockets = new Set<net.Socket>();
  public acceptedConnections = 0;
  public port = 0;

  constructor(
    private readonly targetHost: string,
    private readonly targetPort: number,
  ) {}

  public async reserveClosedPort(): Promise<number> {
    this.port = await allocateFreePort();
    return this.port;
  }

  public async startForwarding(): Promise<void> {
    if (this.server) return;
    if (this.port === 0) {
      await this.reserveClosedPort();
    }
    const srv = net.createServer((clientSocket) => {
      this.acceptedConnections += 1;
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
  timeoutMs = 12_000,
  stepMs = 100,
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      if (await predicate()) return true;
    } catch {
      // Retry until deadline
    }
    await new Promise<void>((resolve) => {
      const t = setTimeout(resolve, stepMs);
      t.unref();
    });
  }
  try {
    return Boolean(await predicate());
  } catch {
    return false;
  }
}

async function getRedisNumSub(redis: Redis, channel: string): Promise<number> {
  const reply = (await redis.call('PUBSUB', 'NUMSUB', channel)) as [string, number | string];
  return Number(reply[1] ?? 0);
}

async function stopProcessGracefully(
  proc: ChildProcess | null,
  timeoutMs = 8_000,
): Promise<{ code: number | null; signal: NodeJS.Signals | null }> {
  if (!proc) return { code: 0, signal: null };
  if (proc.exitCode !== null) return { code: proc.exitCode, signal: proc.signalCode };
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      proc.kill('SIGKILL');
      reject(new Error(`Process ${proc.pid} did not exit within ${timeoutMs}ms after SIGTERM`));
    }, timeoutMs);
    timer.unref();
    proc.once('exit', (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal });
    });
    proc.kill('SIGTERM');
  });
}

describe('VEYONIX-T0M32.2 — Full Application Redis Outage, Recovery & Shutdown Qualification E2E', () => {
  let prisma: PrismaClient;
  let realRedis: Redis;
  let proxy: ControllableRedisTcpProxy;
  let apiProc: ChildProcess | null = null;
  let workerProc: ChildProcess | null = null;
  let peerCoordA: SigningRevocationCoordinator | null = null;
  let cleanupInspectQueue: Queue | null = null;
  let policySyncTestQueue: Queue | null = null;

  const uniquePrefix = `veyonix:t0m322:${Date.now()}:`;
  const bullPrefix = `${uniquePrefix.replace(/:+$/, '')}:bull`;
  const revChannel = SigningRevocationCoordinator.getChannelName(uniquePrefix);
  const wsBroadcastChannel = `${uniquePrefix}ws:broadcast`;

  let tenantId: string;
  let orgAId: string;
  let orgBId: string;
  let adminUserId: string;
  let policyAId: string;

  beforeAll(async () => {
    expect(fs.existsSync(DIST_SERVER)).toBe(true);
    expect(fs.existsSync(DIST_WORKER)).toBe(true);

    prisma = getE2eAdminPrisma();
    const target = parseRedisTarget(env.REDIS_URL);
    realRedis = new Redis(env.REDIS_URL, { ...redisConfig, lazyConnect: false });
    expect(await realRedis.ping()).toBe('PONG');

    proxy = new ControllableRedisTcpProxy(target.host, target.port);
    await proxy.reserveClosedPort();

    const suffix = Date.now();
    const tenant = await prisma.tenant.create({
      data: { name: 'T0M322 FullApp Tenant', slug: `t0m322-tenant-${suffix}` },
    });
    tenantId = tenant.id;

    const orgA = await prisma.organization.create({
      data: {
        tenantId,
        name: 'T0M322 Org A',
        slug: `t0m322-org-a-${suffix}`,
        type: 'ENTERPRISE',
        productEdition: 'ENTERPRISE',
      },
    });
    orgAId = orgA.id;

    const orgB = await prisma.organization.create({
      data: {
        tenantId,
        name: 'T0M322 Org B',
        slug: `t0m322-org-b-${suffix}`,
        type: 'ENTERPRISE',
        productEdition: 'EDUCATION',
      },
    });
    orgBId = orgB.id;

    const adminUser = await prisma.user.create({
      data: {
        email: `t0m322-admin-${suffix}@veyonix.test`,
        normalizedEmail: `t0m322-admin-${suffix}@veyonix.test`,
        passwordHash: 'not-used-t0m322',
        firstName: 'T0M322',
        lastName: 'Admin',
        isActive: true,
        isEmailVerified: true,
      },
    });
    adminUserId = adminUser.id;

    // Seed active policy-signing key & an active policy in Org A + active policy-signing key in Org B
    const providerV1 = new LocalEnvEd25519Provider({
      role: 'POLICY_SIGNING',
      keyId: 'policy-signing-test-v1',
      privateKeyHex: TEST_POLICY_SEED_V1,
      allowTestKeys: true,
    });
    await providerV1.initialize();
    const pubHex = providerV1.getPublicKeyHex()!;
    const fp = providerV1.getKeyFingerprint()!;
    await providerV1.close();

    await withOrgContext(prisma, { tenantId, organizationId: orgAId }, async (tx) => {
      await tx.policyTrustKey.create({
        data: {
          tenantId,
          organizationId: orgAId,
          keyId: 'policy-signing-test-v1',
          role: 'POLICY_SIGNING',
          publicKeyHex: pubHex,
          keyFingerprint: fp,
          status: 'ACTIVE',
          createdBy: adminUserId,
        },
      });
      const pol = await tx.policy.create({
        data: {
          organizationId: orgAId,
          name: 'T0M322 Blocklist',
          category: 'SECURITY',
          status: 'ACTIVE',
        },
      });
      policyAId = pol.id;
      await tx.policyVersion.create({
        data: {
          policyId: pol.id,
          versionNumber: 1,
          configuration: { website_filter: { blocked_domains: ['t0m322-blocked.example'] } },
          createdBy: adminUserId,
        },
      });
      await tx.policyAssignment.create({
        data: {
          policyId: pol.id,
          targetType: 'ORGANIZATION',
          targetId: orgAId,
          priority: 10,
          assignedBy: adminUserId,
        },
      });
    });

    await withOrgContext(prisma, { tenantId, organizationId: orgBId }, async (tx) => {
      await tx.policyTrustKey.create({
        data: {
          tenantId,
          organizationId: orgBId,
          keyId: 'policy-signing-test-v1',
          role: 'POLICY_SIGNING',
          publicKeyHex: pubHex,
          keyFingerprint: fp,
          status: 'ACTIVE',
          createdBy: adminUserId,
        },
      });
    });

    const bullConn = {
      host: target.host,
      port: target.port,
      ...(env.REDIS_PASSWORD ? { password: env.REDIS_PASSWORD } : {}),
      maxRetriesPerRequest: null,
    };
    cleanupInspectQueue = new Queue(QueueNames.CLEANUP, {
      connection: bullConn,
      prefix: bullPrefix,
    });
    policySyncTestQueue = new Queue(QueueNames.POLICY_SYNC, {
      connection: bullConn,
      prefix: bullPrefix,
    });
  });

  afterAll(async () => {
    await Promise.allSettled([
      peerCoordA ? peerCoordA.close() : Promise.resolve(),
      cleanupInspectQueue ? cleanupInspectQueue.close() : Promise.resolve(),
      policySyncTestQueue ? policySyncTestQueue.close() : Promise.resolve(),
    ]);
    for (const proc of [apiProc, workerProc]) {
      if (proc && proc.exitCode === null && !proc.killed) {
        proc.kill('SIGKILL');
      }
    }
    await proxy?.close();
    if (realRedis) {
      await realRedis.quit().catch(() => undefined);
      realRedis.disconnect();
    }
  });

  it('qualifies Scenarios A–F across real compiled dist/server.js + dist/worker.js with real PostgreSQL RLS and real Redis', async () => {
    const apiPort = await allocateFreePort();
    const workerHealthPort = await allocateFreePort();
    const apiBaseUrl = `http://127.0.0.1:${apiPort}`;
    const workerBaseUrl = `http://127.0.0.1:${workerHealthPort}`;
    const proxyRedisUrl = env.REDIS_PASSWORD
      ? `redis://:${encodeURIComponent(env.REDIS_PASSWORD)}@127.0.0.1:${proxy.port}`
      : `redis://127.0.0.1:${proxy.port}`;

    const apiLogs: string[] = [];
    const workerLogs: string[] = [];

    const sharedChildEnv: NodeJS.ProcessEnv = {
      ...process.env,
      NODE_ENV: 'test',
      LOG_LEVEL: 'info',
      REDIS_URL: proxyRedisUrl,
      REDIS_KEY_PREFIX: uniquePrefix,
      REDIS_CONNECT_TIMEOUT_MS: '1000',
      REDIS_COMMAND_TIMEOUT_MS: '1500',
      REDIS_RETRY_BASE_DELAY_MS: '100',
      REDIS_RETRY_MAX_DELAY_MS: '400',
      REDIS_MAX_RETRIES_PER_REQUEST: '1',
      SWAGGER_ENABLED: 'false',
      OTEL_ENABLED: 'false',
      METRICS_TOKEN: process.env['METRICS_TOKEN'] ?? 't0m322-metrics-token-0123456789',
    };

    // ── SCENARIO A: Start REAL dist/server.js & dist/worker.js while Redis port refuses TCP (ECONNREFUSED) ──
    const startupStart = Date.now();
    apiProc = spawn(process.execPath, [DIST_SERVER], {
      cwd: BACKEND_ROOT,
      env: {
        ...sharedChildEnv,
        PROCESS_ROLE: 'api',
        APP_PORT: String(apiPort),
        APP_HOST: '127.0.0.1',
        APP_BASE_URL: apiBaseUrl,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    apiProc.stdout?.on('data', (d: Buffer) => apiLogs.push(d.toString('utf8')));
    apiProc.stderr?.on('data', (d: Buffer) => apiLogs.push(d.toString('utf8')));

    workerProc = spawn(process.execPath, [DIST_WORKER], {
      cwd: BACKEND_ROOT,
      env: {
        ...sharedChildEnv,
        PROCESS_ROLE: 'worker',
        WORKER_HEALTH_HOST: '127.0.0.1',
        WORKER_HEALTH_PORT: String(workerHealthPort),
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    workerProc.stdout?.on('data', (d: Buffer) => workerLogs.push(d.toString('utf8')));
    workerProc.stderr?.on('data', (d: Buffer) => workerLogs.push(d.toString('utf8')));

    const apiBooted = await waitForCondition(async () => {
      const res = await fetch(`${apiBaseUrl}/health/live`);
      return res.status === 200;
    }, 10_000);
    const workerBooted = await waitForCondition(async () => {
      const res = await fetch(`${workerBaseUrl}/health/live`);
      return res.status === 200;
    }, 10_000);
    const bootDurationMs = Date.now() - startupStart;

    expect(apiBooted).toBe(true);
    expect(workerBooted).toBe(true);
    expect(bootDurationMs).toBeLessThan(10_000);
    expect(apiProc.exitCode).toBeNull();
    expect(workerProc.exitCode).toBeNull();

    // Probe consistency during startup outage:
    // - API: /health/live = 200, /health/startup = 200, /health/ready = 503, /health = 503 degraded
    const apiLive = await fetch(`${apiBaseUrl}/health/live`);
    expect(apiLive.status).toBe(200);
    expect(((await apiLive.json()) as { status: string }).status).toBe('alive');

    const apiStartup = await fetch(`${apiBaseUrl}/health/startup`);
    expect(apiStartup.status).toBe(200);
    expect(((await apiStartup.json()) as { status: string }).status).toBe('started');

    const apiReadyDown = await fetch(`${apiBaseUrl}/health/ready`);
    expect(apiReadyDown.status).toBe(503);
    const apiReadyDownJson = (await apiReadyDown.json()) as {
      status: string;
      checks: Record<string, string>;
      signing?: { revocationSync?: { status: string; subscriberReady: boolean } };
    };
    expect(apiReadyDownJson.status).toBe('not-ready');
    expect(apiReadyDownJson.checks['postgresql']).toBe('ok');
    expect(apiReadyDownJson.checks['redis']).toBe('error');
    expect(apiReadyDownJson.checks['wsSubscriber']).toBe('error');
    expect(apiReadyDownJson.checks['signingRevocationSync']).toBe('error');
    expect(apiReadyDownJson.signing?.revocationSync?.status).toBe('DEGRADED');
    expect(apiReadyDownJson.signing?.revocationSync?.subscriberReady).toBe(false);

    const apiSummaryDown = await fetch(`${apiBaseUrl}/health`);
    expect(apiSummaryDown.status).toBe(503);
    const apiSummaryDownJson = (await apiSummaryDown.json()) as {
      status: string;
      dependencies: Record<string, { status: string }>;
    };
    expect(apiSummaryDownJson.status).toBe('degraded');
    expect(apiSummaryDownJson.dependencies['postgresql']?.status).toBe('ok');
    expect(apiSummaryDownJson.dependencies['redis']?.status).toBe('error');
    expect(apiSummaryDownJson.dependencies['wsSubscriber']?.status).toBe('error');
    expect(apiSummaryDownJson.dependencies['signingRevocationSync']?.status).toBe('error');

    // - Worker: /health/live = 200, /health/ready = 503 (postgres=true, redis=false, workersRunning=8)
    const workerReadyDown = await fetch(`${workerBaseUrl}/health/ready`);
    expect(workerReadyDown.status).toBe(503);
    const workerReadyDownJson = (await workerReadyDown.json()) as {
      status: string;
      checks: { postgres: boolean; redis: boolean; workersRunning: number; totalWorkers: number };
    };
    expect(workerReadyDownJson.status).toBe('degraded');
    expect(workerReadyDownJson.checks.postgres).toBe(true);
    expect(workerReadyDownJson.checks.redis).toBe(false);
    expect(workerReadyDownJson.checks.workersRunning).toBe(workerReadyDownJson.checks.totalWorkers);

    // Real Redis confirms zero subscribers on our unique channels while unavailable
    expect(await getRedisNumSub(realRedis, revChannel)).toBe(0);
    expect(await getRedisNumSub(realRedis, wsBroadcastChannel)).toBe(0);

    // ── SCENARIO D: Cross-subsystem fail-closed consistency during Redis outage ──
    // Login (global rate limiter skipOnError: false) MUST fail closed 503 (never permissive!)
    const loginDuringOutage = await fetch(`${apiBaseUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'admin@veyonix.test', password: 'WrongPassword123!' }),
    });
    expect(loginDuringOutage.status).toBe(503);

    // Agent auth challenge MUST fail closed 503
    const challengeDuringOutage = await fetch(`${apiBaseUrl}/api/v1/agent/auth/challenge`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ deviceId: crypto.randomUUID() }),
    });
    expect(challengeDuringOutage.status).toBe(503);

    // Agent telemetry ingestion MUST fail closed 503 (cannot bypass revocation/rate-limit)
    const telemetryDuringOutage = await fetch(`${apiBaseUrl}/api/v1/agent/telemetry/batch`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer invalid.jwt.token' },
      body: JSON.stringify({ batchId: crypto.randomUUID(), hostMetrics: [], activityEvents: [] }),
    });
    expect(telemetryDuringOutage.status).toBe(503);

    // Real WebSocket upgrade MUST fail closed 503 during Redis outage
    const { default: WebSocketClient } = await import('ws');
    const wsOutageStatus = await new Promise<number>((resolve, reject) => {
      const wsAttempt = new WebSocketClient(`ws://127.0.0.1:${apiPort}/ws/v1/agent`, {
        headers: { Authorization: 'Bearer invalid.jwt.token' },
      });
      wsAttempt.once('unexpected-response', (_req, res) => resolve(res.statusCode ?? 0));
      wsAttempt.once('open', () => {
        wsAttempt.close();
        reject(new Error('WebSocket upgrade unexpectedly succeeded during Redis outage'));
      });
      wsAttempt.once('error', () => {
        // unexpected-response fires first
      });
    });
    expect(wsOutageStatus).toBe(503);

    // ── SCENARIO B & E: Expose REAL Redis WITHOUT restarting API or Worker ──
    await proxy.startForwarding();

    const apiRecovered = await waitForCondition(async () => {
      const res = await fetch(`${apiBaseUrl}/health/ready`);
      return res.status === 200;
    }, 10_000);
    expect(apiRecovered).toBe(true);

    const workerRecovered = await waitForCondition(async () => {
      const res = await fetch(`${workerBaseUrl}/health/ready`);
      return res.status === 200;
    }, 10_000);
    expect(workerRecovered).toBe(true);

    const apiReadyUp = (await (await fetch(`${apiBaseUrl}/health/ready`)).json()) as {
      status: string;
      checks: Record<string, string>;
    };
    expect(apiReadyUp.status).toBe('ready');
    expect(apiReadyUp.checks['postgresql']).toBe('ok');
    expect(apiReadyUp.checks['redis']).toBe('ok');
    expect(apiReadyUp.checks['wsSubscriber']).toBe('ok');
    expect(apiReadyUp.checks['signingRevocationSync']).toBe('ok');

    // Verify REAL Redis channel subscriptions directly on the live Redis server!
    expect(await getRedisNumSub(realRedis, revChannel)).toBe(1);
    expect(await getRedisNumSub(realRedis, wsBroadcastChannel)).toBe(1);
    // Verify WS node channel also subscribed (unique per process)
    expect(wsBroadcastChannel).toBe(
      RedisConnectionRegistry.getBroadcastChannel().replace(env.REDIS_KEY_PREFIX, uniquePrefix),
    );

    // Verify Worker deferred periodic cleanup scheduler registered cleanly once (no duplicates)
    const schedulerRegistered = await waitForCondition(async () => {
      const schedulers = await cleanupInspectQueue!.getJobSchedulers();
      return schedulers.some(
        (s) => s.key === 'veyonix-periodic-cleanup' || s.id === 'veyonix-periodic-cleanup',
      );
    }, 8_000);
    expect(schedulerRegistered).toBe(true);
    const schedulersAfterBoot = await cleanupInspectQueue!.getJobSchedulers();
    expect(schedulersAfterBoot.length).toBe(1);

    // Enroll & authenticate Device A (Org A) and Device B (Org B) against the recovered API process!
    async function enrollAndAuth(orgId: string, hostname: string) {
      const rawToken = crypto.randomBytes(24).toString('hex');
      const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');
      await withOrgContext(prisma, { tenantId, organizationId: orgId }, async (tx) => {
        await tx.enrollmentToken.create({
          data: {
            tenantId,
            organizationId: orgId,
            tokenHash,
            createdBy: adminUserId,
            maxUses: 1,
            expiresAt: new Date(Date.now() + 600_000),
          },
        });
      });

      const id = generateDeviceIdentity();
      const enrollRes = await fetch(`${apiBaseUrl}/api/v1/agent/enroll`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          enrollmentToken: rawToken,
          hostname,
          os: 'windows',
          architecture: 'x86_64',
          agentVersion: '0.1.0',
          ed25519PublicKey: id.publicKeyHex,
        }),
      });
      expect(enrollRes.status).toBe(201);
      const deviceId = ((await enrollRes.json()) as { data: { deviceId: string } }).data.deviceId;

      const chRes = await fetch(`${apiBaseUrl}/api/v1/agent/auth/challenge`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ deviceId }),
      });
      expect(chRes.status).toBe(200);
      const { challengeId, nonce } = (
        (await chRes.json()) as { data: { challengeId: string; nonce: string } }
      ).data;

      const verRes = await fetch(`${apiBaseUrl}/api/v1/agent/auth/verify`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          deviceId,
          challengeId,
          signature: signAuthChallenge(id.privateKey, deviceId, challengeId, nonce),
        }),
      });
      expect(verRes.status).toBe(200);
      const accessToken = ((await verRes.json()) as { data: { accessToken: string } }).data
        .accessToken;
      return { deviceId, accessToken };
    }

    const devA = await enrollAndAuth(orgAId, 'T0M322-WIN11-A');
    const devB = await enrollAndAuth(orgBId, 'T0M322-WIN11-B');

    // Connect a REAL agent WebSocket to the startup-recovered API server and verify
    // end-to-end Worker -> Redis Pub/Sub -> recovered createSupervisedWsSubscriber -> WS frame!
    const devAWsFrames: Array<{ type: string; payload?: Record<string, unknown> }> = [];
    const devAWs = new WebSocketClient(`ws://127.0.0.1:${apiPort}/ws/v1/agent`, {
      headers: { Authorization: `Bearer ${devA.accessToken}` },
    });
    try {
      await new Promise<void>((resolve, reject) => {
        devAWs.once('open', () => resolve());
        devAWs.once('error', (err) => reject(err));
      });
      devAWs.on('message', (raw) => {
        try {
          devAWsFrames.push(JSON.parse(raw.toString('utf8')) as { type: string });
        } catch {
          // ignore non-JSON frames
        }
      });
      // Give post-open RedisConnectionRegistry registration a brief moment
      await new Promise<void>((resolve) => {
        const t = setTimeout(resolve, 150);
        t.unref();
      });

      // Enqueue a real policy-sync job -> recovered Worker compiles, persists CompiledPolicy in PG,
      // and publishes `policy.invalidated` via Redis Pub/Sub to the recovered API WS subscriber!
      await policySyncTestQueue!.add('t0m322-compile-1', {
        organizationId: orgAId,
        deviceId: devA.deviceId,
        policyIds: [policyAId],
        reason: 'POLICY_UPDATED',
      });
      const compiledByWorker = await waitForCondition(async () => {
        const count = await withOrgContext(prisma, { tenantId, organizationId: orgAId }, (tx) =>
          tx.compiledPolicy.count({ where: { deviceId: devA.deviceId } }),
        );
        return count === 1;
      }, 10_000);
      expect(compiledByWorker).toBe(true);

      const receivedPolicyInvalidated = await waitForCondition(
        () => devAWsFrames.some((f) => f.type === 'policy.invalidated'),
        5_000,
      );
      expect(receivedPolicyInvalidated).toBe(true);
    } finally {
      if (devAWs.readyState === devAWs.OPEN || devAWs.readyState === devAWs.CONNECTING) {
        devAWs.close();
      }
    }

    // Verify Prometheus /metrics reports healthy recovered revocation sync & leaks no Redis password
    const metricsToken = sharedChildEnv['METRICS_TOKEN'] ?? 't0m322-metrics-token-0123456789';
    const metricsRes = await fetch(`${apiBaseUrl}/metrics`, {
      headers: { 'x-metrics-token': metricsToken },
    });
    expect(metricsRes.status).toBe(200);
    const metricsText = await metricsRes.text();
    expect(metricsText).toContain('veyonix_signing_revocation_sync_staleness_seconds');
    expect(metricsText).toContain('veyonix_signing_revocation_subscriber_transitions_total');
    expect(metricsText).toMatch(
      /veyonix_signing_revocation_subscriber_transitions_total\{transition="initial_connect_failed"\}\s+[1-9]/,
    );
    expect(metricsText).toMatch(
      /veyonix_signing_revocation_subscriber_transitions_total\{transition="subscription_restored"\}\s+[1-9]/,
    );
    expect(metricsText).toMatch(
      /veyonix_signing_reconciliation_total\{trigger="reconnect",outcome="success"\}\s+[1-9]/,
    );
    if (env.REDIS_PASSWORD) {
      expect(metricsText).not.toContain(env.REDIS_PASSWORD);
    }

    // Recovered API delivers valid signed policy + accepts idempotent telemetry batch!
    const polResA = await fetch(`${apiBaseUrl}/api/v1/agent/policy`, {
      headers: { authorization: `Bearer ${devA.accessToken}` },
    });
    expect(polResA.status).toBe(200);

    const telResA = await fetch(`${apiBaseUrl}/api/v1/agent/telemetry/batch`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${devA.accessToken}`,
      },
      body: JSON.stringify({
        batchId: crypto.randomUUID(),
        hostMetrics: [
          {
            eventId: crypto.randomUUID(),
            occurredAt: new Date().toISOString(),
            cpuPercent: 18.5,
            memoryUsedMb: 4096,
            memoryTotalMb: 16384,
            diskFreeGb: 120,
            uptimeSecs: 3600,
          },
        ],
        activityEvents: [],
      }),
    });
    expect(telResA.status).toBe(200);
    expect(((await telResA.json()) as { data: { acceptedCount: number } }).data.acceptedCount).toBe(
      1,
    );

    // Real cross-replica signing revocation propagation to the startup-recovered API server!
    peerCoordA = new SigningRevocationCoordinator({
      enabled: true,
      channel: revChannel,
      store: createPrismaRevocationStore(prisma),
      pubSub: createRedisRevocationPubSub({
        publisher: realRedis,
        redisUrl: env.REDIS_URL,
        redisOptions: { ...redisConfig, password: env.REDIS_PASSWORD },
      }),
    });
    await peerCoordA.start();

    const keyRowA = await withOrgContext(prisma, { tenantId, organizationId: orgAId }, async (tx) =>
      tx.policyTrustKey.update({
        where: {
          organizationId_keyId: { organizationId: orgAId, keyId: 'policy-signing-test-v1' },
        },
        data: {
          status: 'REVOKED',
          revokedAt: new Date(),
          revocationReason: 'T0M32.2 full-app post-recovery revocation verification',
        },
      }),
    );
    expect(
      await peerCoordA.recordCommittedRevocationAndPublish({
        organizationId: orgAId,
        role: 'POLICY_SIGNING',
        keyId: 'policy-signing-test-v1',
        keyFingerprint: keyRowA.keyFingerprint.toLowerCase(),
      }),
    ).toBe('PUBLISHED');

    // Recovered API process refuses Org A policy signing (503 POLICY_SIGNING_UNAVAILABLE),
    // while Org B continues receiving signed policies (200) -> zero cross-tenant DoS!
    const orgARefused = await waitForCondition(async () => {
      const res = await fetch(`${apiBaseUrl}/api/v1/agent/policy`, {
        headers: { authorization: `Bearer ${devA.accessToken}` },
      });
      if (res.status !== 503) return false;
      const body = (await res.json()) as { error?: { code?: string } };
      return body.error?.code === 'POLICY_SIGNING_UNAVAILABLE';
    }, 5_000);
    expect(orgARefused).toBe(true);

    const polResB = await fetch(`${apiBaseUrl}/api/v1/agent/policy`, {
      headers: { authorization: `Bearer ${devB.accessToken}` },
    });
    expect(polResB.status).toBe(200);

    // ── SCENARIO C: Established Redis connection interruption & recovery WITHOUT restart ──
    await proxy.cutAllConnectionsAndPause();

    const bothDegradedMidRun = await waitForCondition(async () => {
      const [rApi, rWrk] = await Promise.all([
        fetch(`${apiBaseUrl}/health/ready`),
        fetch(`${workerBaseUrl}/health/ready`),
      ]);
      return rApi.status === 503 && rWrk.status === 503;
    }, 8_000);
    expect(bothDegradedMidRun).toBe(true);
    expect((await fetch(`${apiBaseUrl}/health/live`)).status).toBe(200);

    // Security endpoint fails closed again during mid-run outage
    const polBDuringCut = await fetch(`${apiBaseUrl}/api/v1/agent/policy`, {
      headers: { authorization: `Bearer ${devB.accessToken}` },
    });
    expect(polBDuringCut.status).toBe(503);

    // Restore Redis connectivity -> both API & Worker recover WITHOUT restart!
    await proxy.startForwarding();

    const bothRecoveredMidRun = await waitForCondition(async () => {
      const [rApi, rWrk] = await Promise.all([
        fetch(`${apiBaseUrl}/health/ready`),
        fetch(`${workerBaseUrl}/health/ready`),
      ]);
      return rApi.status === 200 && rWrk.status === 200;
    }, 10_000);
    expect(bothRecoveredMidRun).toBe(true);

    // No duplicate subscriptions (peerCoordA + apiProc = 2 on revChannel; apiProc alone = 1 on wsBroadcastChannel)
    expect(await getRedisNumSub(realRedis, revChannel)).toBe(2);
    expect(await getRedisNumSub(realRedis, wsBroadcastChannel)).toBe(1);
    // No duplicate recurring BullMQ job schedulers
    expect((await cleanupInspectQueue!.getJobSchedulers()).length).toBe(1);

    // Post-interruption Org B signing & Worker job processing both work cleanly (version 2 compiled)
    const polBAfterRestore = await fetch(`${apiBaseUrl}/api/v1/agent/policy`, {
      headers: { authorization: `Bearer ${devB.accessToken}` },
    });
    expect(polBAfterRestore.status).toBe(200);

    await withOrgContext(prisma, { tenantId, organizationId: orgAId }, async (tx) => {
      await tx.policyVersion.create({
        data: {
          policyId: policyAId,
          versionNumber: 2,
          configuration: {
            website_filter: { blocked_domains: ['t0m322-blocked.example', 't0m322-v2.example'] },
          },
          createdBy: adminUserId,
        },
      });
    });
    await policySyncTestQueue!.add('t0m322-compile-2', {
      organizationId: orgAId,
      deviceId: devA.deviceId,
      policyIds: [policyAId],
      reason: 'POLICY_UPDATED',
    });
    const compiledV2ByWorker = await waitForCondition(async () => {
      const latest = await withOrgContext(prisma, { tenantId, organizationId: orgAId }, (tx) =>
        tx.compiledPolicy.findFirst({
          where: { deviceId: devA.deviceId },
          orderBy: { version: 'desc' },
          select: { version: true },
        }),
      );
      return latest?.version === 2;
    }, 10_000);
    expect(compiledV2ByWorker).toBe(true);

    await peerCoordA.close();
    peerCoordA = null;

    // ── SCENARIO F: Graceful SIGTERM shutdown DURING active Redis outage ──
    await proxy.cutAllConnectionsAndPause();
    expect(
      await waitForCondition(
        async () => (await fetch(`${apiBaseUrl}/health/ready`)).status === 503,
        6_000,
      ),
    ).toBe(true);

    const shutdownBegin = Date.now();
    const [apiExit, workerExit] = await Promise.all([
      stopProcessGracefully(apiProc, 9_000),
      stopProcessGracefully(workerProc, 9_000),
    ]);
    const shutdownElapsedMs = Date.now() - shutdownBegin;
    apiProc = null;
    workerProc = null;

    expect(apiExit.signal).toBeNull();
    expect(apiExit.code).toBe(0);
    expect(workerExit.signal).toBeNull();
    expect(workerExit.code).toBe(0);
    expect(shutdownElapsedMs).toBeLessThan(9_000);

    // Restore Redis AFTER shutdown -> terminated processes MUST NOT reconnect or recreate resources
    const acceptedBeforeRestore = proxy.acceptedConnections;
    await proxy.startForwarding();
    await new Promise<void>((resolve) => {
      const t = setTimeout(resolve, 400);
      t.unref();
    });
    expect(proxy.acceptedConnections).toBe(acceptedBeforeRestore);
    expect(await getRedisNumSub(realRedis, revChannel)).toBe(0);
    expect(await getRedisNumSub(realRedis, wsBroadcastChannel)).toBe(0);

    // Log hygiene: zero unhandled rejections and zero Redis password leakage in API or Worker logs
    const combinedApiLogs = apiLogs.join('');
    const combinedWorkerLogs = workerLogs.join('');
    expect(combinedApiLogs).not.toContain('Unhandled Promise Rejection');
    expect(combinedWorkerLogs).not.toContain('Unhandled Promise Rejection');
    expect(combinedApiLogs).toContain('Server stopped gracefully');
    expect(combinedWorkerLogs).toContain('Worker stopped gracefully');
    if (env.REDIS_PASSWORD) {
      expect(combinedApiLogs).not.toContain(env.REDIS_PASSWORD);
      expect(combinedWorkerLogs).not.toContain(env.REDIS_PASSWORD);
    }
  }, 60_000);
});
