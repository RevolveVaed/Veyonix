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
      await new Promise<void>((resolve) => {
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
          clearTimeout(timer);
          resolve();
        };
        const timer = setTimeout(finish, 2_000);
        timer.unref();
        srv.close(finish);
      });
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
  private readonly activeSockets = new Set<net.Socket>();
  public port = 0;
  public readonly received: CapturedSmtpEmail[] = [];

  public async start(): Promise<number> {
    const srv = net.createServer((socket) => {
      this.activeSockets.add(socket);
      socket.once('close', () => {
        this.activeSockets.delete(socket);
      });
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

  public async close(timeoutMs = 3_000): Promise<void> {
    if (!this.server && this.activeSockets.size === 0) return;
    const srv = this.server;
    this.server = null;
    for (const sock of Array.from(this.activeSockets)) {
      if (!sock.destroyed) {
        sock.destroy();
      }
    }
    this.activeSockets.clear();
    if (!srv) return;
    await new Promise<void>((resolve) => {
      let settled = false;
      const finish = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve();
      };
      const timer = setTimeout(() => {
        process.stderr.write(
          `[t0m323-e2e] LoopbackSmtpCaptureServer.close() exceeded ${timeoutMs}ms (remainingSockets=${this.activeSockets.size})\n`,
        );
        finish();
      }, timeoutMs);
      timer.unref();
      srv.close(finish);
    });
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

const EXPECTED_CLEANUP_SCHEDULER_ID = 'veyonix-periodic-cleanup';

function redactSecret(text: string): string {
  if (!env.REDIS_PASSWORD) return text;
  return text.split(env.REDIS_PASSWORD).join('[REDACTED_REDIS_PASSWORD]');
}

async function runBoundedCleanupStep(
  label: string,
  fn: () => Promise<unknown>,
  timeoutMs: number,
  fallback?: () => Promise<unknown> | unknown,
): Promise<{ label: string; ok: boolean; timedOut: boolean; error?: string }> {
  let timer: ReturnType<typeof setTimeout> | null = null;
  let timedOut = false;
  try {
    await Promise.race([
      fn(),
      new Promise<never>((_resolve, reject) => {
        timer = setTimeout(() => {
          timedOut = true;
          reject(new Error(`${label} timed out after ${timeoutMs}ms`));
        }, timeoutMs);
        timer.unref();
      }),
    ]);
    return { label, ok: true, timedOut: false };
  } catch (err) {
    if (fallback) {
      try {
        await fallback();
      } catch {
        // Fallback errors are reported via the primary diagnostic
      }
    }
    const msg = err instanceof Error ? err.message : String(err);
    return { label, ok: false, timedOut, error: redactSecret(msg) };
  } finally {
    if (timer !== null) clearTimeout(timer);
  }
}

async function terminateChildProcessCleanly(
  proc: ChildProcess | null,
  name: string,
  gracefulTimeoutMs = 4_000,
  killTimeoutMs = 3_000,
): Promise<{
  pid?: number;
  code: number | null;
  signal: NodeJS.Signals | null;
  escalated: boolean;
}> {
  if (!proc) return { code: 0, signal: null, escalated: false };
  const pid = proc.pid;
  const destroyStreams = () => {
    proc.stdout?.removeAllListeners();
    proc.stderr?.removeAllListeners();
    proc.stdout?.destroy();
    proc.stderr?.destroy();
  };

  if (proc.exitCode !== null || proc.signalCode !== null) {
    destroyStreams();
    return { pid, code: proc.exitCode, signal: proc.signalCode, escalated: false };
  }

  const waitForExit = (ms: number): Promise<boolean> =>
    new Promise<boolean>((resolve) => {
      if (proc.exitCode !== null || proc.signalCode !== null) {
        resolve(true);
        return;
      }
      let settled = false;
      const done = (exited: boolean) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        proc.off('exit', onExit);
        proc.off('close', onExit);
        resolve(exited);
      };
      const onExit = () => done(true);
      const timer = setTimeout(() => done(false), ms);
      timer.unref();
      proc.once('exit', onExit);
      proc.once('close', onExit);
    });

  try {
    proc.kill('SIGTERM');
  } catch {
    // Process may already have exited
  }
  const exitedGracefully = await waitForExit(gracefulTimeoutMs);
  let escalated = false;
  if (!exitedGracefully && proc.exitCode === null && proc.signalCode === null) {
    escalated = true;
    try {
      proc.kill('SIGKILL');
    } catch {
      // Process may already have exited
    }
    const exitedAfterKill = await waitForExit(killTimeoutMs);
    if (!exitedAfterKill) {
      process.stderr.write(
        `[t0m323-e2e] Cleanup warning: child process '${name}' (pid=${String(pid)}) did not report exit within ${killTimeoutMs}ms after SIGKILL\n`,
      );
    }
  }
  destroyStreams();
  return { pid, code: proc.exitCode, signal: proc.signalCode, escalated };
}

async function stopProcessGracefully(
  proc: ChildProcess | null,
  timeoutMs = 9_000,
): Promise<{ code: number | null; signal: NodeJS.Signals | null }> {
  if (!proc) return { code: 0, signal: null };
  if (proc.exitCode !== null) {
    proc.stdout?.destroy();
    proc.stderr?.destroy();
    return { code: proc.exitCode, signal: proc.signalCode };
  }
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      try {
        proc.kill('SIGKILL');
      } catch {
        // ignore
      }
      reject(new Error(`Process ${proc.pid} did not exit within ${timeoutMs}ms after SIGTERM`));
    }, timeoutMs);
    timer.unref();
    proc.once('exit', (code, signal) => {
      clearTimeout(timer);
      proc.stdout?.destroy();
      proc.stderr?.destroy();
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
  let producerTestClosed = false;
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
    producerTestClosed = true;
    const cleanupResults: Array<{ label: string; ok: boolean; timedOut: boolean; error?: string }> =
      [];

    // 1. Bounded close of BullMQ queues (with force-disconnect fallback)
    const queuesToClose: Array<[string, Queue | null]> = [
      ['proxyEmailQueue', proxyEmailQueue],
      ['proxyAgentQueue', proxyAgentQueue],
      ['proxyPolicyQueue', proxyPolicyQueue],
      ['cleanupInspectQueue', cleanupInspectQueue],
    ];
    for (const [name, q] of queuesToClose) {
      if (!q) continue;
      cleanupResults.push(
        await runBoundedCleanupStep(
          `${name}.close()`,
          () => q.close(),
          2_500,
          () => q.disconnect(),
        ),
      );
    }
    proxyEmailQueue = null;
    proxyAgentQueue = null;
    proxyPolicyQueue = null;
    cleanupInspectQueue = null;

    if (proxyProducerRedis) {
      proxyProducerRedis.disconnect(false);
      proxyProducerRedis = null;
    }

    // 2. Deterministic bounded termination & exit-await for any surviving child processes
    for (const [name, proc] of [
      ['apiProc', apiProc],
      ['workerProc', workerProc],
    ] as const) {
      if (proc) {
        await terminateChildProcessCleanly(proc, name);
      }
    }
    apiProc = null;
    workerProc = null;

    // 3. Close loopback SMTP server & Redis TCP proxy with tracked socket destruction
    if (smtpServer) {
      cleanupResults.push(
        await runBoundedCleanupStep('smtpServer.close()', () => smtpServer.close(3_000), 3_500),
      );
    }
    if (proxy) {
      cleanupResults.push(await runBoundedCleanupStep('proxy.close()', () => proxy.close(), 3_000));
    }

    // 4. Bounded realRedis shutdown with disconnect fallback
    if (realRedis) {
      cleanupResults.push(
        await runBoundedCleanupStep(
          'realRedis.quit()',
          () => realRedis.quit(),
          2_000,
          () => realRedis.disconnect(false),
        ),
      );
      realRedis.disconnect(false);
    }

    const failedSteps = cleanupResults.filter((r) => !r.ok);
    if (failedSteps.length > 0) {
      process.stderr.write(
        `[t0m323-e2e] Bounded teardown diagnostics: ${JSON.stringify(failedSteps)}\n`,
      );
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
    producerTestClosed = false;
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

    // Verify initial startup recovery registers strictly 1 periodic cleanup scheduler
    const bootSchedulerReady = await waitForCondition(async () => {
      const schedulers = await cleanupInspectQueue!.getJobSchedulers();
      return (
        schedulers.length === 1 &&
        schedulers.some(
          (s) => s.key === EXPECTED_CLEANUP_SCHEDULER_ID || s.id === EXPECTED_CLEANUP_SCHEDULER_ID,
        )
      );
    }, 10_000);
    expect(bootSchedulerReady).toBe(true);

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

    // Scenario D: Zero duplicate BullMQ schedulers & recovered worker compiles policy-sync job.
    // Scheduler registration runs asynchronously once the worker's dedicated `workerCleanupRedis`
    // client becomes ready; poll with a bounded deadline, verify exact scheduler identity, and
    // fail explicitly on missing or duplicate registrations with redacted diagnostics.
    const schedulerWaitStart = Date.now();
    const schedulerTimeoutMs = 12_000;
    let observedSchedulers: Awaited<ReturnType<Queue['getJobSchedulers']>> = [];
    const schedulerReady = await waitForCondition(
      async () => {
        observedSchedulers = await cleanupInspectQueue!.getJobSchedulers();
        const matching = observedSchedulers.filter(
          (s) => s.key === EXPECTED_CLEANUP_SCHEDULER_ID || s.id === EXPECTED_CLEANUP_SCHEDULER_ID,
        );
        // Stop waiting immediately if duplicate schedulers are ever detected so the assertion fails loudly
        if (observedSchedulers.length > 1 || matching.length > 1) {
          return true;
        }
        return observedSchedulers.length === 1 && matching.length === 1;
      },
      schedulerTimeoutMs,
      100,
    );
    const schedulerElapsedMs = Date.now() - schedulerWaitStart;
    const matchingSchedulers = observedSchedulers.filter(
      (s) => s.key === EXPECTED_CLEANUP_SCHEDULER_ID || s.id === EXPECTED_CLEANUP_SCHEDULER_ID,
    );
    if (!schedulerReady || observedSchedulers.length !== 1 || matchingSchedulers.length !== 1) {
      let workerHealthDiag = 'unavailable';
      try {
        const healthRes = await fetch(`${workerBaseUrl}/health/ready`);
        workerHealthDiag = `HTTP ${healthRes.status}: ${await healthRes.text()}`;
      } catch (err) {
        workerHealthDiag = `fetch error: ${err instanceof Error ? err.message : String(err)}`;
      }
      const recentWorkerLogs = redactSecret(workerLogs.join('').slice(-2_000));
      throw new Error(
        `Periodic cleanup BullMQ scheduler verification failed after ${schedulerElapsedMs}ms ` +
          `(expected exactly 1 scheduler with id/key="${EXPECTED_CLEANUP_SCHEDULER_ID}"). ` +
          `observedCount=${observedSchedulers.length}, matchingCount=${matchingSchedulers.length}, ` +
          `actualSchedulers=${JSON.stringify(observedSchedulers)}, ` +
          `redisStatus={proxyProducer:${String(proxyProducerRedis?.status)}, realRedis:${realRedis.status}}, ` +
          `workerHealth=${workerHealthDiag}, ` +
          `recentWorkerLogs=${JSON.stringify(recentWorkerLogs)}`,
      );
    }
    expect(observedSchedulers).toHaveLength(1);
    expect(matchingSchedulers).toHaveLength(1);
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
    await Promise.all([
      runBoundedCleanupStep(
        'proxyEmailQueue.close()',
        () => proxyEmailQueue!.close(),
        2_000,
        () => proxyEmailQueue!.disconnect(),
      ),
      runBoundedCleanupStep(
        'proxyAgentQueue.close()',
        () => proxyAgentQueue!.close(),
        2_000,
        () => proxyAgentQueue!.disconnect(),
      ),
      runBoundedCleanupStep(
        'proxyPolicyQueue.close()',
        () => proxyPolicyQueue!.close(),
        2_000,
        () => proxyPolicyQueue!.disconnect(),
      ),
    ]);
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
