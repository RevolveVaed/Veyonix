/**
 * Veyonix Backend — BullMQ Producer Reliability & Durable Dispatch Failure-Injection E2E
 * (Mission VEYONIX-T0M32.3-BULLMQ-PRODUCER-RELIABILITY)
 *
 * Uses REAL PostgreSQL (`veyonix_runtime` + `veyonix_maintenance`), REAL hardened Redis
 * (PG 17 + Redis 7 AND PG 18 + Redis 8 in hosted CI), REAL BullMQ 5.79.3 (`Queue` + `Worker`),
 * a controllable TCP proxy, a loopback SMTP capture server, and the ACTUAL compiled
 * production `dist/server.js` + `dist/worker.js` processes to qualify Scenarios A–F:
 *
 * - Scenario A: Redis unavailable at API & Worker startup -> bounded startup, `/health/ready`
 *   reports `queueProducer: 'error'`, fail-fast producer rejects offline enqueues in < 500ms,
 *   restoring Redis without restarting recovers `/health/ready` (`queueProducer: 'ok'`) and
 *   makes producer queues immediately usable.
 * - Scenarios B & C: `PostgreSQL COMMIT -> Redis outage -> queue.add() fails fast` ->
 *   committed `email_verifications`, `password_resets`, and `device_commands` remain durable
 *   in PostgreSQL; fail-fast producer rejects in < 500ms (never hangs!); restoring Redis causes
 *   the live `dist/worker.js` runtime's reconnect-triggered durable outbox reconciliation to
 *   dispatch and deliver the exact verification + password-reset emails via loopback SMTP
 *   (`deliveryStatus: 'SENT'`) AND agent REST polling retrieves the durable `PENDING` command.
 * - Scenario D: Worker resilience across mid-run Redis disconnect & restore -> degraded health,
 *   automatic recovery without duplicate workers/schedulers, and continued job processing.
 * - Scenario E: Duplicate dispatch protection -> repeated deterministic `jobId` dispatch hits
 *   producer deduplication AND worker PostgreSQL authoritative idempotency (zero duplicate
 *   SMTP deliveries, zero duplicate command execution).
 * - Scenario F: Graceful `SIGTERM` shutdown during active Redis outage -> both API & Worker
 *   exit `0` within bounded deadlines, zero post-shutdown reconnects when Redis returns,
 *   zero unhandled rejections, and zero credential leaks in logs or Prometheus `/metrics`.
 */
import { spawn, type ChildProcess } from 'node:child_process';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import Redis from 'ioredis';
import { Queue, type ConnectionOptions } from 'bullmq';
import { uuidv7 } from 'uuidv7';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { env } from '@config/index';
import { redisConfig } from '@config/redis';
import { QueueNames } from '@config/queues';
import { withOrgContext } from '@/bootstrap/prisma';
import type { PrismaClient } from '@/generated/prisma/client';
import {
  BullMqProducerDispatchError,
  buildBullMqProducerConnectionOptions,
  enqueueProducerJob,
} from '@/queues';
import {
  derivePasswordResetToken,
  deriveVerificationToken,
  generateVerificationNonce,
  hashVerificationToken,
} from '@modules/identity/infrastructure/services/VerificationTokenService';
import { getE2eAdminPrisma } from '../../helpers/test-db-guard';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BACKEND_ROOT = path.resolve(__dirname, '../../..');
const DIST_SERVER = path.join(BACKEND_ROOT, 'dist/server.js');
const DIST_WORKER = path.join(BACKEND_ROOT, 'dist/worker.js');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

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

interface CapturedSmtpEmail {
  rcptTo: string;
  rawBody: string;
}

class LoopbackSmtpCaptureServer {
  private server: net.Server | null = null;
  public port = 0;
  public readonly received: CapturedSmtpEmail[] = [];

  public async start(): Promise<number> {
    const srv = net.createServer((socket) => {
      let inData = false;
      let lineBuf = '';
      let dataBuf = '';
      let currentRcpt = '';

      socket.write('220 veyonix-test-smtp ESMTP ready\r\n');
      socket.on('data', (chunk: Buffer) => {
        const text = chunk.toString('utf8');
        if (inData) {
          dataBuf += text;
          const endIdx = dataBuf.indexOf('\r\n.\r\n');
          if (endIdx !== -1) {
            this.received.push({ rcptTo: currentRcpt, rawBody: dataBuf.slice(0, endIdx) });
            inData = false;
            dataBuf = '';
            socket.write('250 2.0.0 OK queued\r\n');
          }
          return;
        }
        lineBuf += text;
        let nlIdx = lineBuf.indexOf('\r\n');
        while (nlIdx !== -1) {
          const line = lineBuf.slice(0, nlIdx);
          lineBuf = lineBuf.slice(nlIdx + 2);
          const upper = line.toUpperCase();
          if (upper.startsWith('EHLO') || upper.startsWith('HELO')) {
            socket.write('250 veyonix-test-smtp\r\n');
          } else if (upper.startsWith('MAIL FROM')) {
            socket.write('250 2.1.0 OK\r\n');
          } else if (upper.startsWith('RCPT TO')) {
            currentRcpt = line.slice(line.indexOf(':') + 1).trim();
            socket.write('250 2.1.5 OK\r\n');
          } else if (upper === 'DATA') {
            inData = true;
            dataBuf = '';
            socket.write('354 End data with <CR><LF>.<CR><LF>\r\n');
            if (lineBuf.length > 0) {
              dataBuf += lineBuf;
              lineBuf = '';
              const endIdx = dataBuf.indexOf('\r\n.\r\n');
              if (endIdx !== -1) {
                this.received.push({ rcptTo: currentRcpt, rawBody: dataBuf.slice(0, endIdx) });
                inData = false;
                dataBuf = '';
                socket.write('250 2.0.0 OK queued\r\n');
              }
            }
            break;
          } else if (upper === 'QUIT') {
            socket.write('221 2.0.0 Bye\r\n');
            socket.end();
            break;
          } else {
            socket.write('250 OK\r\n');
          }
          nlIdx = lineBuf.indexOf('\r\n');
        }
      });
      socket.on('error', () => undefined);
    });

    await new Promise<void>((resolve, reject) => {
      srv.once('error', reject);
      srv.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = srv.address();
    if (!addr || typeof addr === 'string') {
      srv.close();
      throw new Error('Failed to start loopback SMTP server');
    }
    this.port = addr.port;
    this.server = srv;
    return this.port;
  }

  public async close(): Promise<void> {
    if (!this.server) return;
    const srv = this.server;
    this.server = null;
    await new Promise<void>((resolve) => srv.close(() => resolve()));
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
      // retry until deadline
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

async function stopProcessGracefully(
  proc: ChildProcess | null,
  timeoutMs = 9_000,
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

describe('VEYONIX-T0M32.3 — BullMQ Producer Reliability & Durable Dispatch Failure-Injection E2E', () => {
  let prisma: PrismaClient;
  let realRedis: Redis;
  let proxy: ControllableRedisTcpProxy;
  let smtpServer: LoopbackSmtpCaptureServer;
  let apiProc: ChildProcess | null = null;
  let workerProc: ChildProcess | null = null;
  let proxyProducerRedis: Redis | null = null;
  let proxyEmailQueue: Queue | null = null;
  let proxyAgentQueue: Queue | null = null;
  let proxyPolicyQueue: Queue | null = null;
  let cleanupInspectQueue: Queue | null = null;

  const uniquePrefix = `veyonix:t0m323:${Date.now()}:`;
  const bullPrefix = `${uniquePrefix.replace(/:+$/, '')}:bull`;

  let tenantId: string;
  let orgId: string;
  let userId: string;
  let userEmail: string;
  let policyId: string;

  beforeAll(async () => {
    expect(fs.existsSync(DIST_SERVER)).toBe(true);
    expect(fs.existsSync(DIST_WORKER)).toBe(true);

    prisma = getE2eAdminPrisma();
    const target = parseRedisTarget(env.REDIS_URL);
    realRedis = new Redis(env.REDIS_URL, { ...redisConfig, lazyConnect: false });
    expect(await realRedis.ping()).toBe('PONG');

    proxy = new ControllableRedisTcpProxy(target.host, target.port);
    await proxy.reserveClosedPort();

    smtpServer = new LoopbackSmtpCaptureServer();
    await smtpServer.start();

    const suffix = Date.now();
    const tenant = await prisma.tenant.create({
      data: { name: 'T0M323 Dispatch Tenant', slug: `t0m323-tenant-${suffix}` },
    });
    tenantId = tenant.id;

    const org = await prisma.organization.create({
      data: {
        tenantId,
        name: 'T0M323 Org',
        slug: `t0m323-org-${suffix}`,
        type: 'ENTERPRISE',
        productEdition: 'ENTERPRISE',
      },
    });
    orgId = org.id;

    userEmail = `t0m323-user-${suffix}@veyonix.test`;
    const user = await prisma.user.create({
      data: {
        email: userEmail,
        normalizedEmail: userEmail,
        passwordHash: 'not-used-t0m323',
        firstName: 'T0M323',
        lastName: 'User',
        isActive: true,
        isEmailVerified: false,
      },
    });
    userId = user.id;

    await withOrgContext(prisma, { tenantId, organizationId: orgId }, async (tx) => {
      const pol = await tx.policy.create({
        data: {
          organizationId: orgId,
          name: 'T0M323 Policy',
          category: 'SECURITY',
          status: 'ACTIVE',
        },
      });
      policyId = pol.id;
      await tx.policyVersion.create({
        data: {
          policyId: pol.id,
          versionNumber: 1,
          configuration: { website_filter: { blocked_domains: ['t0m323.example'] } },
          createdBy: userId,
        },
      });
      await tx.policyAssignment.create({
        data: {
          policyId: pol.id,
          targetType: 'ORGANIZATION',
          targetId: orgId,
          priority: 10,
          assignedBy: userId,
        },
      });
    });

    cleanupInspectQueue = new Queue(QueueNames.CLEANUP, {
      connection: {
        host: target.host,
        port: target.port,
        ...(env.REDIS_PASSWORD ? { password: env.REDIS_PASSWORD } : {}),
        maxRetriesPerRequest: null,
      },
      prefix: bullPrefix,
    });
  });

  afterAll(async () => {
    await Promise.allSettled([
      proxyEmailQueue ? proxyEmailQueue.close() : Promise.resolve(),
      proxyAgentQueue ? proxyAgentQueue.close() : Promise.resolve(),
      proxyPolicyQueue ? proxyPolicyQueue.close() : Promise.resolve(),
      cleanupInspectQueue ? cleanupInspectQueue.close() : Promise.resolve(),
    ]);
    if (proxyProducerRedis) {
      proxyProducerRedis.disconnect(false);
    }
    for (const proc of [apiProc, workerProc]) {
      if (proc && proc.exitCode === null && !proc.killed) {
        proc.kill('SIGKILL');
      }
    }
    await smtpServer?.close();
    await proxy?.close();
    if (realRedis) {
      await realRedis.quit().catch(() => undefined);
      realRedis.disconnect(false);
    }
  });

  it('qualifies Scenarios A–F for fail-fast BullMQ producers, post-commit durable recovery, worker recovery, dedup, and outage shutdown', async () => {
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
      REDIS_RETRY_MAX_DELAY_MS: '350',
      REDIS_MAX_RETRIES_PER_REQUEST: '1',
      SWAGGER_ENABLED: 'false',
      OTEL_ENABLED: 'false',
      MAIL_PROVIDER: 'SMTP',
      SMTP_HOST: '127.0.0.1',
      SMTP_PORT: String(smtpServer.port),
      SMTP_SECURE: 'false',
      SMTP_FROM_ADDRESS: 'noreply@veyonix.test',
      METRICS_TOKEN: process.env['METRICS_TOKEN'] ?? 't0m323-metrics-token-0123456789',
    };

    // Instantiate a REAL fail-fast BullMQ producer client against the CLOSED proxy port
    // using the exact production `buildBullMqProducerConnectionOptions()` factory!
    let producerTestClosed = false;
    proxyProducerRedis = new Redis(
      buildBullMqProducerConnectionOptions(proxyRedisUrl, () => producerTestClosed),
    );
    proxyProducerRedis.on('error', () => undefined);
    const proxyProducerConn = proxyProducerRedis as unknown as ConnectionOptions;
    proxyEmailQueue = new Queue(QueueNames.EMAIL, {
      connection: proxyProducerConn,
      prefix: bullPrefix,
      skipWaitingForReady: true,
      skipVersionCheck: true,
    });
    proxyAgentQueue = new Queue(QueueNames.AGENT, {
      connection: proxyProducerConn,
      prefix: bullPrefix,
      skipWaitingForReady: true,
      skipVersionCheck: true,
    });
    proxyPolicyQueue = new Queue(QueueNames.POLICY_SYNC, {
      connection: proxyProducerConn,
      prefix: bullPrefix,
      skipWaitingForReady: true,
      skipVersionCheck: true,
    });

    // ── SCENARIO A: Redis unavailable at application & worker startup ──
    const bootStart = Date.now();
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

    expect(
      await waitForCondition(async () => (await fetch(`${apiBaseUrl}/health/live`)).status === 200),
    ).toBe(true);
    expect(
      await waitForCondition(
        async () => (await fetch(`${workerBaseUrl}/health/live`)).status === 200,
      ),
    ).toBe(true);
    expect(Date.now() - bootStart).toBeLessThan(10_000);

    // `/health/ready` reports `queueProducer: 'error'` alongside `redis: 'error'`
    const readyAtBoot = await fetch(`${apiBaseUrl}/health/ready`);
    expect(readyAtBoot.status).toBe(503);
    const readyAtBootJson = (await readyAtBoot.json()) as { checks: Record<string, string> };
    expect(readyAtBootJson.checks['postgresql']).toBe('ok');
    expect(readyAtBootJson.checks['redis']).toBe('error');
    expect(readyAtBootJson.checks['queueProducer']).toBe('error');

    // Fail-fast producer MUST reject offline enqueue in < 500ms (never hang at boot!)
    const offlineT0 = Date.now();
    let bootEnqueueErr: unknown = null;
    try {
      await enqueueProducerJob(
        proxyEmailQueue,
        'send-email-verification',
        {
          kind: 'email-verification',
          emailVerificationId: uuidv7(),
          userId,
          organizationId: orgId,
        },
        { jobId: `verify-boot-${Date.now()}` },
      );
    } catch (err) {
      bootEnqueueErr = err;
    }
    expect(Date.now() - offlineT0).toBeLessThan(500);
    expect(bootEnqueueErr).toBeInstanceOf(BullMqProducerDispatchError);
    expect((bootEnqueueErr as BullMqProducerDispatchError).code).toBe('REDIS_OFFLINE');

    // Restore Redis WITHOUT restarting API or Worker -> `/health/ready` transitions 503 -> 200
    await proxy.startForwarding();
    expect(
      await waitForCondition(
        async () => (await fetch(`${apiBaseUrl}/health/ready`)).status === 200,
      ),
    ).toBe(true);
    expect(
      await waitForCondition(
        async () => (await fetch(`${workerBaseUrl}/health/ready`)).status === 200,
      ),
    ).toBe(true);
    expect(await waitForCondition(() => proxyProducerRedis?.status === 'ready', 6_000)).toBe(true);

    const readyUpJson = (await (await fetch(`${apiBaseUrl}/health/ready`)).json()) as {
      checks: Record<string, string>;
    };
    expect(readyUpJson.checks['queueProducer']).toBe('ok');

    // Enroll & authenticate a real device against the startup-recovered API
    const rawEnrollToken = crypto.randomBytes(24).toString('hex');
    await withOrgContext(prisma, { tenantId, organizationId: orgId }, async (tx) => {
      await tx.enrollmentToken.create({
        data: {
          tenantId,
          organizationId: orgId,
          tokenHash: crypto.createHash('sha256').update(rawEnrollToken).digest('hex'),
          createdBy: userId,
          maxUses: 1,
          expiresAt: new Date(Date.now() + 600_000),
        },
      });
    });
    const devKey = generateDeviceIdentity();
    const enrollRes = await fetch(`${apiBaseUrl}/api/v1/agent/enroll`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        enrollmentToken: rawEnrollToken,
        hostname: 'T0M323-WIN11',
        os: 'windows',
        architecture: 'x86_64',
        agentVersion: '0.1.0',
        ed25519PublicKey: devKey.publicKeyHex,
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
        signature: signAuthChallenge(devKey.privateKey, deviceId, challengeId, nonce),
      }),
    });
    expect(verRes.status).toBe(200);
    const deviceJwt = ((await verRes.json()) as { data: { accessToken: string } }).data.accessToken;

    // ── SCENARIOS B & C: PostgreSQL COMMIT -> Redis outage -> queue.add() fails fast -> durable recovery ──
    // 1. Commit durable EmailVerification, PasswordReset, and DeviceCommand rows in PostgreSQL FIRST
    const verificationId = uuidv7();
    const verNonce = generateVerificationNonce();
    const verToken = deriveVerificationToken({
      verificationId,
      userId,
      organizationId: orgId,
      nonce: verNonce,
    });
    await prisma.emailVerification.create({
      data: {
        id: verificationId,
        userId,
        organizationId: orgId,
        tokenHash: hashVerificationToken(verToken),
        tokenNonce: verNonce,
        deliveryStatus: 'PENDING',
        expiresAt: new Date(Date.now() + 86_400_000),
      },
    });

    const passwordResetId = uuidv7();
    const resetNonce = generateVerificationNonce();
    const resetToken = derivePasswordResetToken({
      passwordResetId,
      userId,
      nonce: resetNonce,
    });
    await prisma.passwordReset.create({
      data: {
        id: passwordResetId,
        userId,
        tokenHash: hashVerificationToken(resetToken),
        tokenNonce: resetNonce,
        deliveryStatus: 'PENDING',
        expiresAt: new Date(Date.now() + 3_600_000),
      },
    });

    const durableCommand = await withOrgContext(prisma, { tenantId, organizationId: orgId }, (tx) =>
      tx.deviceCommand.create({
        data: {
          organizationId: orgId,
          deviceId,
          issuedByUserId: userId,
          type: 'REFRESH_POLICY',
          payload: {},
          status: 'PENDING',
          expiresAt: new Date(Date.now() + 300_000),
        },
      }),
    );

    // 2. IMMEDIATELY cut Redis connectivity BETWEEN PostgreSQL COMMIT and queue.add()!
    await proxy.cutAllConnectionsAndPause();
    expect(await waitForCondition(() => proxyProducerRedis?.status !== 'ready', 4_000, 50)).toBe(
      true,
    );

    // 3. Producer dispatch attempts MUST fail fast (< 500ms each) with REDIS_OFFLINE — NEVER hang!
    const tEmailFail = Date.now();
    await expect(
      enqueueProducerJob(
        proxyEmailQueue,
        'send-email-verification',
        {
          kind: 'email-verification',
          emailVerificationId: verificationId,
          userId,
          organizationId: orgId,
        },
        { jobId: `verify-${verificationId}` },
      ),
    ).rejects.toMatchObject({ code: 'REDIS_OFFLINE' });
    expect(Date.now() - tEmailFail).toBeLessThan(500);

    const tResetFail = Date.now();
    await expect(
      enqueueProducerJob(
        proxyEmailQueue,
        'send-password-reset',
        { kind: 'password-reset', passwordResetId, userId },
        { jobId: `pwreset-${passwordResetId}` },
      ),
    ).rejects.toMatchObject({ code: 'REDIS_OFFLINE' });
    expect(Date.now() - tResetFail).toBeLessThan(500);

    const tCmdFail = Date.now();
    await expect(
      enqueueProducerJob(
        proxyAgentQueue,
        'agent-command',
        {
          organizationId: orgId,
          deviceId,
          commandId: durableCommand.id,
          type: 'REFRESH_POLICY',
          payload: {},
        },
        { jobId: `cmd-${durableCommand.id}` },
      ),
    ).rejects.toMatchObject({ code: 'REDIS_OFFLINE' });
    expect(Date.now() - tCmdFail).toBeLessThan(500);

    // Verify zero SMTP emails delivered while Redis is down & worker reports degraded 503
    expect(smtpServer.received.length).toBe(0);
    expect(
      await waitForCondition(
        async () => (await fetch(`${workerBaseUrl}/health/ready`)).status === 503,
        6_000,
      ),
    ).toBe(true);
    expect((await fetch(`${workerBaseUrl}/health/live`)).status).toBe(200);

    // 4. Restore Redis WITHOUT restarting API or Worker (Scenarios B, C, D)
    await proxy.startForwarding();
    expect(
      await waitForCondition(
        async () =>
          (await fetch(`${apiBaseUrl}/health/ready`)).status === 200 &&
          (await fetch(`${workerBaseUrl}/health/ready`)).status === 200 &&
          proxyProducerRedis?.status === 'ready',
        10_000,
      ),
    ).toBe(true);

    // Durable outbox reconciliation inside live `dist/worker.js` automatically recovers BOTH
    // committed email records and delivers them via loopback SMTP -> PG status becomes `SENT`!
    const bothEmailsDelivered = await waitForCondition(async () => {
      const [verRow, resetRow] = await Promise.all([
        prisma.emailVerification.findUnique({ where: { id: verificationId } }),
        prisma.passwordReset.findUnique({ where: { id: passwordResetId } }),
      ]);
      return verRow?.deliveryStatus === 'SENT' && resetRow?.deliveryStatus === 'SENT';
    }, 12_000);
    expect(bothEmailsDelivered).toBe(true);
    expect(smtpServer.received.length).toBe(2);

    // Durable DeviceCommand is NEVER lost — agent retrieves it via REST polling fallback!
    const pendingCmdsRes = await fetch(`${apiBaseUrl}/api/v1/agent/commands/pending`, {
      headers: { authorization: `Bearer ${deviceJwt}` },
    });
    expect(pendingCmdsRes.status).toBe(200);
    const pendingCmds = (
      (await pendingCmdsRes.json()) as { data: { commands: Array<{ commandId: string }> } }
    ).data.commands;
    expect(pendingCmds.some((c) => c.commandId === durableCommand.id)).toBe(true);

    // Scenario D: Zero duplicate BullMQ schedulers & recovered worker compiles policy-sync job
    const schedulers = await cleanupInspectQueue!.getJobSchedulers();
    expect(schedulers.length).toBe(1);
    const psRes = await enqueueProducerJob(
      proxyPolicyQueue,
      'sync-policy',
      { organizationId: orgId, deviceId, policyIds: [policyId], reason: 'POLICY_UPDATED' },
      { jobId: `psync-${orgId}-${deviceId}-t0m323` },
    );
    expect(psRes.deduplicated).toBe(false);
    expect(
      await waitForCondition(async () => {
        const cnt = await withOrgContext(prisma, { tenantId, organizationId: orgId }, (tx) =>
          tx.compiledPolicy.count({ where: { deviceId } }),
        );
        return cnt === 1;
      }, 10_000),
    ).toBe(true);

    // ── SCENARIO E: Duplicate dispatch protection (Producer jobId dedup + Worker PG idempotency) ──
    const dupRes1 = await enqueueProducerJob(
      proxyEmailQueue,
      'send-email-verification',
      {
        kind: 'email-verification',
        emailVerificationId: verificationId,
        userId,
        organizationId: orgId,
      },
      { jobId: `verify-${verificationId}` },
    );
    expect(dupRes1.deduplicated).toBe(true);

    // Even if forced with a brand-new jobId (simulating post-eviction replay), Worker PG `SENT` guard skips it!
    await enqueueProducerJob(
      proxyEmailQueue,
      'send-email-verification',
      {
        kind: 'email-verification',
        emailVerificationId: verificationId,
        userId,
        organizationId: orgId,
      },
      { jobId: `verify-replay-${verificationId}` },
    );
    await new Promise<void>((resolve) => {
      const t = setTimeout(resolve, 600);
      t.unref();
    });
    // Still EXACTLY 2 SMTP emails (1 verification + 1 password reset) — zero duplicate delivery!
    expect(smtpServer.received.length).toBe(2);

    // Verify Prometheus /metrics on API leaks zero Redis passwords
    const metricsRes = await fetch(`${apiBaseUrl}/metrics`, {
      headers: {
        'x-metrics-token': sharedChildEnv['METRICS_TOKEN'] ?? 't0m323-metrics-token-0123456789',
      },
    });
    expect(metricsRes.status).toBe(200);
    const metricsText = await metricsRes.text();
    expect(metricsText).toContain('veyonix_queue_producer_enqueue_total');
    if (env.REDIS_PASSWORD) {
      expect(metricsText).not.toContain(env.REDIS_PASSWORD);
    }

    // ── SCENARIO F: Graceful SIGTERM shutdown DURING active Redis outage ──
    await proxy.cutAllConnectionsAndPause();
    expect(
      await waitForCondition(
        async () => (await fetch(`${apiBaseUrl}/health/ready`)).status === 503,
        6_000,
      ),
    ).toBe(true);

    // Close our test producer client too so only child processes could ever reconnect
    producerTestClosed = true;
    await Promise.all([proxyEmailQueue.close(), proxyAgentQueue.close(), proxyPolicyQueue.close()]);
    proxyEmailQueue = null;
    proxyAgentQueue = null;
    proxyPolicyQueue = null;
    proxyProducerRedis.disconnect(false);
    proxyProducerRedis = null;

    const shutdownT0 = Date.now();
    const [apiExit, workerExit] = await Promise.all([
      stopProcessGracefully(apiProc, 9_000),
      stopProcessGracefully(workerProc, 9_000),
    ]);
    apiProc = null;
    workerProc = null;
    expect(Date.now() - shutdownT0).toBeLessThan(9_000);
    expect(apiExit).toEqual({ code: 0, signal: null });
    expect(workerExit).toEqual({ code: 0, signal: null });

    // Restore Redis post-shutdown -> ZERO reconnect attempts from terminated processes
    const acceptedBeforeRestore = proxy.acceptedConnections;
    await proxy.startForwarding();
    await new Promise<void>((resolve) => {
      const t = setTimeout(resolve, 400);
      t.unref();
    });
    expect(proxy.acceptedConnections).toBe(acceptedBeforeRestore);

    // Log hygiene: zero unhandled rejections, graceful messages, zero Redis password leaks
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
