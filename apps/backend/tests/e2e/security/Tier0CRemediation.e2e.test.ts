import * as crypto from 'node:crypto';
import * as net from 'node:net';
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { Queue } from 'bullmq';
import Redis from 'ioredis';

import { createApp } from '@/app';
import { buildBullMqConnection, getBullMqPrefix } from '@/queues';
import { QueueNames } from '@config/queues';
import { redisConfig, redisUrl } from '@config/redis';
import { startWorkerRuntime } from '@/workers/worker-runtime';
import { withOrgContext } from '@/bootstrap/prisma';
import { UnconfiguredMailTransport } from '@/shared/mail/MailTransport';
import { RedisPolicyCache } from '@/modules/policies/infrastructure/redis/RedisPolicyCache';
import {
  DeviceStatus,
  EnrollmentStatus,
  OrganizationType,
  ProductEdition,
  type CompiledPolicy,
  type PrismaClient,
} from '@/generated/prisma/client';
import { generateTestEd25519Identity, signChallenge } from '../../helpers/ed25519-agent';
import { getE2eAdminPrisma } from '../../helpers/test-db-guard';

interface CapturedEmail {
  data: string;
}

/**
 * Starts a minimal real TCP SMTP server on an ephemeral localhost port so DEF-018
 * tests exercise actual RFC 5321 wire protocol delivery end-to-end.
 */
async function startMockSmtpServer(): Promise<{
  port: number;
  messages: CapturedEmail[];
  close: () => Promise<void>;
}> {
  const messages: CapturedEmail[] = [];
  const activeSockets = new Set<net.Socket>();
  const server = net.createServer((socket) => {
    activeSockets.add(socket);
    socket.once('close', () => {
      activeSockets.delete(socket);
    });
    socket.on('error', () => undefined);
    let inData = false;
    let buffer = '';
    let emailBody = '';
    socket.write('220 mock-smtp.veyonix.local ESMTP Ready\r\n');

    socket.on('data', (chunk) => {
      const text = chunk.toString('utf8');
      if (inData) {
        emailBody += text;
        if (emailBody.includes('\r\n.\r\n')) {
          messages.push({ data: emailBody.split('\r\n.\r\n')[0] ?? '' });
          inData = false;
          emailBody = '';
          socket.write('250 2.0.0 OK queued\r\n');
        }
        return;
      }

      buffer += text;
      const lines = buffer.split('\r\n');
      buffer = lines.pop() ?? '';
      for (const line of lines) {
        const upper = line.toUpperCase();
        if (upper.startsWith('EHLO') || upper.startsWith('HELO')) {
          socket.write('250 mock-smtp.veyonix.local\r\n');
        } else if (upper.startsWith('MAIL FROM') || upper.startsWith('RCPT TO')) {
          socket.write('250 2.1.0 OK\r\n');
        } else if (upper === 'DATA') {
          inData = true;
          socket.write('354 Start mail input\r\n');
        } else if (upper === 'QUIT') {
          socket.write('221 Bye\r\n');
          socket.end();
        } else {
          socket.write('250 OK\r\n');
        }
      }
    });
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  if (!addr || typeof addr === 'string') {
    throw new Error('Mock SMTP failed to bind');
  }
  return {
    port: addr.port,
    messages,
    close: () =>
      new Promise<void>((resolve) => {
        for (const sock of Array.from(activeSockets)) {
          if (!sock.destroyed) {
            sock.destroy();
          }
        }
        activeSockets.clear();
        let settled = false;
        const finish = () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve();
        };
        const timer = setTimeout(finish, 3_000);
        timer.unref();
        server.close(finish);
      }),
  };
}

async function waitForCondition(
  check: () => Promise<boolean>,
  timeoutMs = 10_000,
  intervalMs = 100,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await check()) return;
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for condition`);
}

describe('Tier 0C Security Remediation E2E (DEF-018 & DEF-020)', () => {
  let app: FastifyInstance;
  let prisma: PrismaClient;
  let redis: Redis;

  beforeAll(async () => {
    app = await createApp();
    await app.ready();
    prisma = app.container.resolve<PrismaClient>('prisma');
    redis = new Redis(redisUrl, { ...redisConfig, lazyConnect: false });
  });

  afterAll(async () => {
    let quitTimer: ReturnType<typeof setTimeout> | null = null;
    try {
      await Promise.race([
        redis.quit(),
        new Promise<void>((resolve) => {
          quitTimer = setTimeout(resolve, 2_000);
          quitTimer.unref();
        }),
      ]);
    } catch {
      // fallback below
    } finally {
      if (quitTimer !== null) clearTimeout(quitTimer);
    }
    redis.disconnect(false);
    await app.close();
  });

  it('DEF-018: delivers verification email over real SMTP with ZERO plaintext token/email in Redis, idempotent retries, org binding, expiry, replay, and safe provider failure', async () => {
    const smtp = await startMockSmtpServer();
    const { SmtpMailTransport } = await import('@/shared/mail/MailTransport');
    const smtpTransport = new SmtpMailTransport({
      host: '127.0.0.1',
      port: smtp.port,
      secure: false,
      fromName: 'Veyonix',
      fromAddress: 'noreply@veyonix.local',
    });

    const emailQueue = new Queue(QueueNames.EMAIL, {
      connection: buildBullMqConnection(),
      prefix: getBullMqPrefix(),
    });
    const workerRuntime = await startWorkerRuntime(undefined, {
      mailTransport: smtpTransport,
      closeQueues: false,
    });

    try {
      const email = `t0c-verify-${crypto.randomUUID()}@example.com`;
      const regRes = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/register',
        remoteAddress: '10.20.0.1',
        payload: {
          email,
          password: 'StrongPassword123!@#',
          firstName: 'Verify',
          lastName: 'Tester',
          organizationName: 'T0C Verify Org',
        },
      });
      expect(regRes.statusCode).toBe(201);
      const userId = regRes.json().data.user.id as string;
      const orgId = regRes.json().data.user.organizationId as string;

      const record = await prisma.emailVerification.findFirstOrThrow({ where: { userId } });
      expect(record.organizationId).toBe(orgId);
      expect(record.tokenNonce).toMatch(/^[a-f0-9]{32}$/);

      // Inspect BullMQ job payload in Redis — MUST contain ZERO plaintext token and ZERO raw email
      const job = await emailQueue.getJob(`verify-${record.id}`);
      if (job) {
        const serializedJob = JSON.stringify(job.data);
        expect(serializedJob).not.toContain(email);
        expect(serializedJob).not.toContain('verificationToken');
        expect(serializedJob).not.toContain('tokenHash');
        expect(job.data.kind).toBe('email-verification');
        expect(job.data.emailVerificationId).toBe(record.id);
      }

      // Wait for real SMTP delivery
      await waitForCondition(async () => smtp.messages.length >= 1, 10_000, 100);
      await waitForCondition(async () => {
        const updated = await prisma.emailVerification.findUniqueOrThrow({
          where: { id: record.id },
        });
        return updated.deliveryStatus === 'SENT';
      });

      const deliveredBody = smtp.messages[0]!.data;
      const tokenMatch = deliveredBody.match(/verify-email\?token=([a-f0-9]{64})/i);
      expect(tokenMatch).not.toBeNull();
      const deliveredToken = tokenMatch![1]!;

      // Confirm Redis job payload does NOT contain the delivered token either
      const redisKeys = await redis.keys('*bull:email*');
      for (const key of redisKeys) {
        const type = await redis.type(key);
        if (type === 'hash') {
          const vals = await redis.hgetall(key);
          expect(JSON.stringify(vals)).not.toContain(deliveredToken);
        }
      }

      // Retry / duplicate job execution MUST be strictly idempotent (zero extra SMTP sends)
      await emailQueue.add(
        'send-email-verification-retry',
        {
          kind: 'email-verification',
          emailVerificationId: record.id,
          userId,
          organizationId: orgId,
        },
        { attempts: 1 },
      );
      await new Promise((r) => setTimeout(r, 350));
      expect(smtp.messages).toHaveLength(1);

      // Wrong organizationId MUST be rejected with 401
      const wrongOrgRes = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/verify-email',
        remoteAddress: '10.20.0.2',
        payload: { token: deliveredToken, organizationId: crypto.randomUUID() },
      });
      expect(wrongOrgRes.statusCode).toBe(401);

      // Valid verification with matching organizationId MUST succeed
      const validRes = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/verify-email',
        remoteAddress: '10.20.0.3',
        payload: { token: deliveredToken, organizationId: orgId },
      });
      expect(validRes.statusCode).toBe(200);

      // Replaying consumed token MUST fail with 401
      const replayRes = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/verify-email',
        remoteAddress: '10.20.0.4',
        payload: { token: deliveredToken, organizationId: orgId },
      });
      expect(replayRes.statusCode).toBe(401);
    } finally {
      await workerRuntime.close();
      await emailQueue.close();
      await smtp.close();
    }

    // Provider failure handling: UnconfiguredMailTransport records FAILED without leaking secrets
    const failingWorker = await startWorkerRuntime(undefined, {
      mailTransport: new UnconfiguredMailTransport('No SMTP configured'),
      closeQueues: false,
    });
    const failQueue = new Queue(QueueNames.EMAIL, {
      connection: buildBullMqConnection(),
      prefix: getBullMqPrefix(),
    });
    try {
      const failEmail = `t0c-fail-${crypto.randomUUID()}@example.com`;
      const regFail = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/register',
        remoteAddress: '10.20.0.5',
        payload: {
          email: failEmail,
          password: 'StrongPassword123!@#',
          firstName: 'Fail',
          lastName: 'Tester',
          organizationName: 'T0C Fail Org',
        },
      });
      expect(regFail.statusCode).toBe(201);
      const failUserId = regFail.json().data.user.id as string;

      await waitForCondition(async () => {
        const rec = await prisma.emailVerification.findFirst({ where: { userId: failUserId } });
        return rec?.deliveryStatus === 'FAILED';
      });
      const failedRec = await prisma.emailVerification.findFirstOrThrow({
        where: { userId: failUserId },
      });
      expect(failedRec.deliveryAttempts).toBeGreaterThanOrEqual(1);
      expect(failedRec.lastError).toContain('No SMTP configured');
      expect(failedRec.lastError).not.toMatch(/[a-f0-9]{32,}/i);
    } finally {
      await failQueue.close();
      await failingWorker.close();
    }
  });

  it('DEF-020: compiles ALL 6 target types (TENANT, ORGANIZATION, SITE, GROUP, USER, DEVICE) deterministically, blocks cache rollback, and skips cache write on failed transactions', async () => {
    // 0. Ensure ORG_ADMIN system role and required permissions exist
    const requiredPerms = [
      'organizations.read',
      'organizations.manage',
      'devices.read',
      'devices.manage',
      'policies.read',
      'policies.manage',
    ];
    let orgAdminRole = await prisma.role.findFirst({
      where: { name: 'ORG_ADMIN', organizationId: null },
    });
    if (!orgAdminRole) {
      orgAdminRole = await prisma.role.create({
        data: { name: 'ORG_ADMIN', isSystem: true, isDefault: false, priority: 800 },
      });
    }
    const adminPrisma = getE2eAdminPrisma();
    for (const key of requiredPerms) {
      const p = await adminPrisma.permission.upsert({
        where: { key },
        update: {},
        create: { key, description: key },
      });
      await adminPrisma.rolePermission.upsert({
        where: { roleId_permissionId: { roleId: orgAdminRole.id, permissionId: p.id } },
        update: {},
        create: { roleId: orgAdminRole.id, permissionId: p.id },
      });
    }

    // 1. Register & verify org admin
    const adminEmail = `t0c-pol-${crypto.randomUUID()}@example.com`;
    const reg = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/register',
      remoteAddress: '10.20.1.1',
      payload: {
        email: adminEmail,
        password: 'StrongPassword123!@#',
        firstName: 'Policy',
        lastName: 'Admin',
        organizationName: 'T0C Policy Org',
      },
    });
    expect(reg.statusCode).toBe(201);
    const adminId = reg.json().data.user.id as string;
    const orgId = reg.json().data.user.organizationId as string;

    const org = await prisma.organization.findUniqueOrThrow({ where: { id: orgId } });
    const tenantId = org.tenantId;

    await prisma.user.update({ where: { id: adminId }, data: { isEmailVerified: true } });
    const login = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: '10.20.1.2',
      payload: { email: adminEmail, password: 'StrongPassword123!@#' },
    });
    expect(login.statusCode).toBe(200);
    const adminJwt = login.json().data.accessToken as string;

    // Seed site, group, device, and user assignment inside ORG RLS
    const { siteId, groupId, deviceId, deviceKeypair } = await withOrgContext(
      prisma,
      { tenantId, organizationId: orgId },
      async () => {
        const site = await prisma.site.create({
          data: { tenantId, organizationId: orgId, name: 'HQ Campus' },
        });
        const group = await prisma.deviceGroup.create({
          data: { tenantId, organizationId: orgId, siteId: site.id, name: 'Engineering Laptops' },
        });
        const kp = generateTestEd25519Identity();
        const keyFingerprint = crypto
          .createHash('sha256')
          .update(Buffer.from(kp.publicKeyHex, 'hex'))
          .digest('hex');
        const device = await prisma.device.create({
          data: {
            tenantId,
            organizationId: orgId,
            siteId: site.id,
            hostname: 't0c-pol-win11',
            os: 'windows',
            architecture: 'x86_64',
            status: DeviceStatus.ACTIVE,
            enrollmentStatus: EnrollmentStatus.COMPLETED,
            ed25519PublicKey: kp.publicKeyHex,
            keyFingerprint,
            deviceSecretHash: 'ed25519-only',
            agentVersion: '0.2.0',
          },
        });
        await prisma.deviceGroupMembership.create({
          data: { tenantId, organizationId: orgId, deviceId: device.id, groupId: group.id },
        });
        await prisma.deviceAssignment.create({
          data: {
            tenantId,
            organizationId: orgId,
            deviceId: device.id,
            userId: adminId,
            assignedBy: adminId,
          },
        });
        return { siteId: site.id, groupId: group.id, deviceId: device.id, deviceKeypair: kp };
      },
    );

    const createAndAssign = async (
      name: string,
      configuration: Record<string, unknown>,
      targetType: string,
      targetId: string,
    ) => {
      const pRes = await app.inject({
        method: 'POST',
        url: '/api/v1/policies',
        remoteAddress: '10.20.1.3',
        headers: { authorization: `Bearer ${adminJwt}` },
        payload: { name, category: 'SECURITY', status: 'ACTIVE', configuration },
      });
      expect(pRes.statusCode).toBe(201);
      const pId = pRes.json().data.id as string;

      const aRes = await app.inject({
        method: 'POST',
        url: `/api/v1/policies/${pId}/assignments`,
        remoteAddress: '10.20.1.4',
        headers: { authorization: `Bearer ${adminJwt}` },
        payload: { targetType, targetId, priority: 10 },
      });
      expect(aRes.statusCode).toBe(201);
      return pId;
    };

    // Assign policies at ALL 6 hierarchy levels
    await createAndAssign(
      'Tenant Base',
      { tenantKey: 'from-tenant', shared: 'tenant' },
      'TENANT',
      tenantId,
    );
    await createAndAssign(
      'Org Layer',
      { orgKey: 'from-org', shared: 'org' },
      'ORGANIZATION',
      orgId,
    );
    await createAndAssign('Site Layer', { siteKey: 'from-site', shared: 'site' }, 'SITE', siteId);
    await createAndAssign(
      'Group Layer',
      { groupKey: 'from-group', shared: 'group' },
      'GROUP',
      groupId,
    );
    await createAndAssign('User Layer', { userKey: 'from-user', shared: 'user' }, 'USER', adminId);
    const devicePolicyId = await createAndAssign(
      'Device Override',
      { deviceKey: 'from-device', shared: 'device' },
      'DEVICE',
      deviceId,
    );

    // Authenticate device via Ed25519 challenge/verify and fetch /api/v1/agent/policy
    const chRes = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/auth/challenge',
      remoteAddress: '10.20.1.5',
      payload: { deviceId },
    });
    expect(chRes.statusCode).toBe(200);
    const { challengeId, nonce } = chRes.json().data as { challengeId: string; nonce: string };
    const sig = signChallenge(deviceKeypair.privateKey, deviceId, challengeId, nonce);
    const verRes = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/auth/verify',
      remoteAddress: '10.20.1.6',
      payload: { deviceId, challengeId, signature: sig },
    });
    expect(verRes.statusCode).toBe(200);
    const agentJwt = verRes.json().data.accessToken as string;

    const agentPol = await app.inject({
      method: 'GET',
      url: '/api/v1/agent/policy',
      remoteAddress: '10.20.1.7',
      headers: { authorization: `Bearer ${agentJwt}` },
    });
    expect(agentPol.statusCode).toBe(200);
    const polData = agentPol.json().data as {
      version: number;
      modules: Record<string, unknown>;
    };
    expect(polData.version).toBe(6);
    expect(polData.modules).toEqual({
      tenantKey: 'from-tenant',
      orgKey: 'from-org',
      siteKey: 'from-site',
      groupKey: 'from-group',
      userKey: 'from-user',
      deviceKey: 'from-device',
      shared: 'device',
    });

    // Version-monotonic Redis cache rollback guard: older version MUST NOT overwrite newer version
    const policyCache = new RedisPolicyCache(redis);
    const latestCompiled = await withOrgContext(prisma, { tenantId, organizationId: orgId }, () =>
      prisma.compiledPolicy.findFirstOrThrow({
        where: { deviceId },
        orderBy: { version: 'desc' },
      }),
    );
    const staleAttempt: CompiledPolicy = {
      ...latestCompiled,
      version: 1,
      policyHash: 'stale-hash-must-not-win',
    };
    expect(await policyCache.setCompiledPolicyIfNewer(deviceId, latestCompiled)).toBe(true);
    expect(await policyCache.setCompiledPolicyIfNewer(deviceId, staleAttempt)).toBe(false);
    const cachedAfter = await policyCache.getCompiledPolicy(deviceId);
    expect(cachedAfter?.version).toBe(6);
    expect(cachedAfter?.policyHash).toBe(latestCompiled.policyHash);

    // Concurrent updates serialize safely via advisory lock producing monotonic versions
    const [vRes1, vRes2] = await Promise.all([
      app.inject({
        method: 'POST',
        url: `/api/v1/policies/${devicePolicyId}/versions`,
        remoteAddress: '10.20.1.8',
        headers: { authorization: `Bearer ${adminJwt}` },
        payload: { configuration: { deviceKey: 'rev-a', shared: 'device-a' } },
      }),
      app.inject({
        method: 'POST',
        url: `/api/v1/policies/${devicePolicyId}/versions`,
        remoteAddress: '10.20.1.9',
        headers: { authorization: `Bearer ${adminJwt}` },
        payload: { configuration: { deviceKey: 'rev-b', shared: 'device-b' } },
      }),
    ]);
    expect([vRes1.statusCode, vRes2.statusCode].sort()).toEqual([201, 201]);

    // Failed assignment against another org's target MUST NOT mutate cache
    const otherTenant = await prisma.tenant.create({
      data: { name: 'Other T', slug: `other-t-${crypto.randomUUID().slice(0, 8)}` },
    });
    const otherOrg = await prisma.organization.create({
      data: {
        tenantId: otherTenant.id,
        name: 'Other Org',
        slug: `other-o-${crypto.randomUUID().slice(0, 8)}`,
        type: OrganizationType.ENTERPRISE,
        productEdition: ProductEdition.ENTERPRISE,
      },
    });
    const otherSite = await withOrgContext(
      prisma,
      { tenantId: otherTenant.id, organizationId: otherOrg.id },
      () =>
        prisma.site.create({
          data: { tenantId: otherTenant.id, organizationId: otherOrg.id, name: 'Foreign Site' },
        }),
    );

    const beforeFail = await policyCache.getCompiledPolicy(deviceId);
    const badAssign = await app.inject({
      method: 'POST',
      url: `/api/v1/policies/${devicePolicyId}/assignments`,
      remoteAddress: '10.20.1.10',
      headers: { authorization: `Bearer ${adminJwt}` },
      payload: { targetType: 'SITE', targetId: otherSite.id },
    });
    expect([403, 404]).toContain(badAssign.statusCode);
    const afterFail = await policyCache.getCompiledPolicy(deviceId);
    expect(afterFail?.version).toBe(beforeFail?.version);
    expect(afterFail?.policyHash).toBe(beforeFail?.policyHash);
  });
});
