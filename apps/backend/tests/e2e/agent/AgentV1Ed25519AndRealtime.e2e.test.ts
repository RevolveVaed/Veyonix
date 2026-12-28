import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { FastifyInstance } from 'fastify';
import * as crypto from 'node:crypto';
import * as argon2 from 'argon2';
import type { PrismaClient } from '@/generated/prisma/client';
import { createApp } from '@/app';
import { getE2eAdminPrisma } from '../../helpers/test-db-guard';
import {
  authenticateAgentWithEd25519,
  generateTestEd25519Identity,
  signChallenge,
} from '../../helpers/ed25519-agent';

const PERMS = [
  'organizations.read',
  'organizations.manage',
  'devices.read',
  'devices.manage',
  'policies.read',
  'policies.manage',
];

describe('Phase 4 & 5 — Canonical Agent v1 Ed25519 Protocol, Durable C2, Partitioned Telemetry & WebSocket', () => {
  let app: FastifyInstance;
  let prisma: PrismaClient;
  let baseUrl: string;
  let wsUrl: string;

  let orgId: string;
  let adminToken: string;

  let ipCounter = 1;
  const nextIp = (): string => `10.88.${Math.floor(ipCounter / 200)}.${(ipCounter++ % 200) + 1}`;

  beforeAll(async () => {
    app = await createApp();
    prisma = app.container.resolve<PrismaClient>('prisma');

    const address = await app.listen({ port: 0, host: '127.0.0.1' });
    baseUrl = address;
    wsUrl = address.replace(/^http/, 'ws');

    // Seed permissions & ORG_ADMIN role (using owner-role fixture client; veyonix_runtime has catalog DML revoked under T0K-DB-004)
    const adminPrisma = getE2eAdminPrisma();
    const permIds: string[] = [];
    for (const key of PERMS) {
      const p = await adminPrisma.permission.upsert({
        where: { key },
        update: {},
        create: { key, description: key },
      });
      permIds.push(p.id);
    }

    let orgAdminRole = await prisma.role.findFirst({
      where: { name: 'ORG_ADMIN', organizationId: null },
    });
    if (!orgAdminRole) {
      orgAdminRole = await prisma.role.create({
        data: { name: 'ORG_ADMIN', isSystem: true, isDefault: false, priority: 800 },
      });
    }
    for (const permissionId of permIds) {
      await adminPrisma.rolePermission.upsert({
        where: { roleId_permissionId: { roleId: orgAdminRole.id, permissionId } },
        update: {},
        create: { roleId: orgAdminRole.id, permissionId },
      });
    }

    const tenant = await prisma.tenant.create({
      data: { name: 'AgentV1 Tenant', slug: `av1-t-${crypto.randomUUID().slice(0, 8)}` },
    });
    const org = await prisma.organization.create({
      data: {
        tenantId: tenant.id,
        name: 'AgentV1 Org',
        slug: `av1-o-${crypto.randomUUID().slice(0, 8)}`,
        type: 'ENTERPRISE',
        productEdition: 'ENTERPRISE',
      },
    });
    orgId = org.id;

    const email = `admin-${crypto.randomUUID().slice(0, 8)}@agentv1.test`;
    const password = 'AgentV1AdminPass!2026';
    const user = await prisma.user.create({
      data: {
        email,
        normalizedEmail: email.toLowerCase(),
        passwordHash: await argon2.hash(password),
        firstName: 'Agent',
        lastName: 'Admin',
        isActive: true,
        isEmailVerified: true,
      },
    });
    const membership = await prisma.organizationMembership.create({
      data: { userId: user.id, organizationId: orgId },
    });
    await prisma.userRole.create({
      data: { membershipId: membership.id, roleId: orgAdminRole.id },
    });

    const loginRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: nextIp(),
      payload: { email, password },
    });
    expect(loginRes.statusCode).toBe(200);
    adminToken = loginRes.json().data.accessToken as string;
  });

  afterAll(async () => {
    await app.close();
  });

  async function createEnrollmentToken(maxUses = 1): Promise<string> {
    const res = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgId}/devices/tokens`,
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminToken}` },
      payload: { maxUses, expiresInDays: 1 },
    });
    expect(res.statusCode).toBe(201);
    return res.json().data.token as string;
  }

  it('rejects legacy shared-secret auth route (404) and requires valid Ed25519 public key on enroll (422)', async () => {
    const legacyRes = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/auth',
      remoteAddress: nextIp(),
      payload: { deviceId: crypto.randomUUID(), deviceSecret: 'legacy-secret-value-123456' },
    });
    expect(legacyRes.statusCode).toBe(404);

    const token = await createEnrollmentToken(1);
    const badEnroll = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/enroll',
      remoteAddress: nextIp(),
      payload: {
        enrollmentToken: token,
        hostname: 'NO-KEY-PC',
        os: 'windows',
        architecture: 'x86_64',
        agentVersion: '0.2.0',
      },
    });
    expect(badEnroll.statusCode).toBe(422);
  });

  it('executes Ed25519 challenge-verify auth, blocks replay & tampered signatures, and serves conditional ETag policy', async () => {
    const token = await createEnrollmentToken(1);
    const id = generateTestEd25519Identity();

    const enrollRes = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/enroll',
      remoteAddress: nextIp(),
      payload: {
        enrollmentToken: token,
        hostname: 'ED25519-PC-01',
        os: 'windows',
        osVersion: '11.24H2',
        architecture: 'x86_64',
        agentVersion: '0.2.0',
        ed25519PublicKey: id.publicKeyHex,
      },
    });
    expect(enrollRes.statusCode).toBe(201);
    const enrollData = enrollRes.json().data;
    expect(enrollData.deviceSecret).toBeUndefined();
    expect(enrollData.keyFingerprint).toMatch(/^[a-f0-9]{64}$/);
    const deviceId = enrollData.deviceId as string;

    // Challenge -> Verify
    const chRes = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/auth/challenge',
      remoteAddress: nextIp(),
      payload: { deviceId },
    });
    expect(chRes.statusCode).toBe(200);
    const { challengeId, nonce } = chRes.json().data as { challengeId: string; nonce: string };

    // Wrong key signature must fail (and consumes challenge via GETDEL)
    const wrongId = generateTestEd25519Identity();
    const badSigRes = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/auth/verify',
      remoteAddress: nextIp(),
      payload: {
        deviceId,
        challengeId,
        signature: signChallenge(wrongId.privateKey, deviceId, challengeId, nonce),
      },
    });
    expect(badSigRes.statusCode).toBe(401);

    // Legitimate second challenge -> valid signature -> replay must fail
    const ch2Res = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/auth/challenge',
      remoteAddress: nextIp(),
      payload: { deviceId },
    });
    const { challengeId: ch2Id, nonce: ch2Nonce } = ch2Res.json().data as {
      challengeId: string;
      nonce: string;
    };
    const validSig = signChallenge(id.privateKey, deviceId, ch2Id, ch2Nonce);

    const verifyOk = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/auth/verify',
      remoteAddress: nextIp(),
      payload: { deviceId, challengeId: ch2Id, signature: validSig },
    });
    expect(verifyOk.statusCode).toBe(200);
    const deviceJwt = verifyOk.json().data.accessToken as string;

    // Replay of exact same challengeId must be rejected (401)
    const replayRes = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/auth/verify',
      remoteAddress: nextIp(),
      payload: { deviceId, challengeId: ch2Id, signature: validSig },
    });
    expect(replayRes.statusCode).toBe(401);

    // Conditional ETag policy fetch (200 -> 304)
    const pol1 = await app.inject({
      method: 'GET',
      url: '/api/v1/agent/policy',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceJwt}` },
    });
    expect(pol1.statusCode).toBe(200);
    const etag = pol1.headers['etag'] as string;
    expect(etag).toBeTruthy();

    const pol2 = await app.inject({
      method: 'GET',
      url: '/api/v1/agent/policy',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceJwt}`, 'if-none-match': etag },
    });
    expect(pol2.statusCode).toBe(304);
  });

  it('ingests partitioned telemetry batches idempotently across exact and partial retries', async () => {
    const token = await createEnrollmentToken(1);
    const id = generateTestEd25519Identity();
    const enrollRes = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/enroll',
      remoteAddress: nextIp(),
      payload: {
        enrollmentToken: token,
        hostname: 'TELEMETRY-PC-01',
        os: 'windows',
        architecture: 'x86_64',
        agentVersion: '0.2.0',
        ed25519PublicKey: id.publicKeyHex,
      },
    });
    const deviceId = enrollRes.json().data.deviceId as string;
    const auth = await authenticateAgentWithEd25519(app, deviceId, id.privateKey, nextIp());
    const deviceJwt = auth.accessToken!;

    const batchId = crypto.randomUUID();
    const metricEventId = crypto.randomUUID();
    const activityEventId = crypto.randomUUID();

    const payload = {
      batchId,
      hostMetrics: [
        {
          eventId: metricEventId,
          occurredAt: new Date().toISOString(),
          cpuPercent: 31.4,
          memoryUsedMb: 4096,
          memoryTotalMb: 16384,
          diskFreeGb: 210.5,
          uptimeSecs: 1200,
        },
      ],
      activityEvents: [
        {
          eventId: activityEventId,
          occurredAt: new Date().toISOString(),
          eventType: 'WEBSITE_BLOCK',
          action: 'BLOCKED',
          target: 'distraction.example',
        },
      ],
    };

    const first = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/telemetry/batch',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceJwt}` },
      payload,
    });
    expect(first.statusCode).toBe(200);
    expect(first.json().data).toEqual({ batchId, acceptedCount: 2, duplicateCount: 0 });

    // Exact batch retry -> short-circuited via telemetry_batches
    const retryExact = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/telemetry/batch',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceJwt}` },
      payload,
    });
    expect(retryExact.statusCode).toBe(200);
    expect(retryExact.json().data).toEqual({ batchId, acceptedCount: 0, duplicateCount: 2 });

    // New batchId containing 1 duplicate eventId + 1 new eventId -> deduplicated via telemetry_event_dedup
    const partialBatchId = crypto.randomUUID();
    const retryPartial = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/telemetry/batch',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceJwt}` },
      payload: {
        batchId: partialBatchId,
        hostMetrics: payload.hostMetrics, // duplicate eventId!
        activityEvents: [
          {
            eventId: crypto.randomUUID(),
            occurredAt: new Date().toISOString(),
            eventType: 'APP_BLOCK',
            action: 'BLOCKED',
            target: 'game.exe',
          },
        ],
      },
    });
    expect(retryPartial.statusCode).toBe(200);
    expect(retryPartial.json().data).toEqual({
      batchId: partialBatchId,
      acceptedCount: 1,
      duplicateCount: 1,
    });
  });

  it('delivers durable C2 commands via REST polling and live /ws/v1/agent, and force-disconnects on revoke', async () => {
    const token = await createEnrollmentToken(1);
    const id = generateTestEd25519Identity();
    const enrollRes = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/enroll',
      remoteAddress: nextIp(),
      payload: {
        enrollmentToken: token,
        hostname: 'WS-C2-PC-01',
        os: 'windows',
        architecture: 'x86_64',
        agentVersion: '0.2.0',
        ed25519PublicKey: id.publicKeyHex,
      },
    });
    const deviceId = enrollRes.json().data.deviceId as string;
    const auth = await authenticateAgentWithEd25519(app, deviceId, id.privateKey, nextIp());
    const deviceJwt = auth.accessToken!;

    // 1. Offline REST polling lifecycle (Admin issues command -> Heartbeat signals pending -> REST ack + result)
    const issue1 = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgId}/devices/${deviceId}/commands`,
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminToken}` },
      payload: { type: 'REFRESH_POLICY', idempotencyKey: `idem-${crypto.randomUUID()}` },
    });
    expect(issue1.statusCode).toBe(201);
    const cmd1Id = issue1.json().data.id as string;

    const hb = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/heartbeat',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceJwt}` },
      payload: { agentVersion: '0.2.0', uptimeSecs: 55 },
    });
    expect(hb.statusCode).toBe(200);
    expect(hb.json().data.hasPendingCommands).toBe(true);

    const pending = await app.inject({
      method: 'GET',
      url: '/api/v1/agent/commands/pending',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceJwt}` },
    });
    expect(pending.statusCode).toBe(200);
    expect(pending.json().data.commands.map((c: { commandId: string }) => c.commandId)).toContain(
      cmd1Id,
    );

    const ackRes = await app.inject({
      method: 'POST',
      url: `/api/v1/agent/commands/${cmd1Id}/ack`,
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceJwt}` },
      payload: {},
    });
    expect(ackRes.statusCode).toBe(200);
    expect(ackRes.json().data.status).toBe('ACKNOWLEDGED');

    const resPost = await app.inject({
      method: 'POST',
      url: `/api/v1/agent/commands/${cmd1Id}/result`,
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceJwt}` },
      payload: { status: 'SUCCEEDED', resultPayload: { policyApplied: true } },
    });
    expect(resPost.statusCode).toBe(200);
    expect(resPost.json().data.status).toBe('SUCCEEDED');

    // IRA-007: Terminal-state guard prevents overwriting SUCCEEDED command via REST
    const duplicateResPost = await app.inject({
      method: 'POST',
      url: `/api/v1/agent/commands/${cmd1Id}/result`,
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceJwt}` },
      payload: { status: 'FAILED', errorCode: 'REPLAY' },
    });
    expect(duplicateResPost.statusCode).toBe(409);
    expect(duplicateResPost.json().error.code).toBe('COMMAND_ALREADY_FINALIZED');

    // 2. Live WebSocket /ws/v1/agent: pre-upgrade auth + real-time C2 + terminal guard + forced revoke
    const { default: WebSocketClient } = await import('ws');

    // IRA-007: Unauthenticated WS upgrade MUST be rejected with HTTP 401 before handshake
    const unauthStatus = await new Promise<number>((resolve, reject) => {
      const badWs = new WebSocketClient(`${wsUrl}/ws/v1/agent`);
      badWs.once('unexpected-response', (_req, res) => resolve(res.statusCode ?? 0));
      badWs.once('open', () => {
        badWs.close();
        reject(new Error('Unauthenticated WS unexpectedly upgraded'));
      });
      badWs.once('error', () => {
        // unexpected-response fires first
      });
    });
    expect(unauthStatus).toBe(401);

    const ws = new WebSocketClient(`${wsUrl}/ws/v1/agent`, {
      headers: { Authorization: `Bearer ${deviceJwt}` },
    });

    const receivedFrames: Array<{ type: string; payload: Record<string, unknown> }> = [];
    await new Promise<void>((resolve, reject) => {
      ws.once('open', () => resolve());
      ws.once('error', (err) => reject(err));
    });
    // Allow async post-open auth/registration to complete
    await new Promise((r) => setTimeout(r, 120));

    ws.on('message', (data) => {
      receivedFrames.push(JSON.parse(data.toString('utf8')));
    });

    const closePromise = new Promise<{ code: number }>((resolve) => {
      ws.once('close', (code) => resolve({ code }));
    });

    // Admin issues real-time command -> delivered over Redis Pub/Sub -> WS frame
    const issue2 = await fetch(
      `${baseUrl}/api/v1/organizations/${orgId}/devices/${deviceId}/commands`,
      {
        method: 'POST',
        headers: {
          authorization: `Bearer ${adminToken}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ type: 'GET_AGENT_STATUS' }),
      },
    );
    expect(issue2.status).toBe(201);
    const issue2Body = (await issue2.json()) as { data: { id: string } };
    const cmd2Id = issue2Body.data.id;

    // Wait for WS command.dispatch frame
    const deadline = Date.now() + 5000;
    while (!receivedFrames.some((f) => f.type === 'command.dispatch') && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 50));
    }
    const dispatchFrame = receivedFrames.find((f) => f.type === 'command.dispatch');
    expect(dispatchFrame).toBeDefined();
    expect(dispatchFrame?.payload['commandId']).toBe(cmd2Id);

    // IRA-007: Malformed WS frame returns structured error frame without disconnecting
    ws.send(JSON.stringify({ type: 'command.ack', payload: { commandId: 'not-a-uuid' } }));
    const errDeadline = Date.now() + 3000;
    while (!receivedFrames.some((f) => f.type === 'error') && Date.now() < errDeadline) {
      await new Promise((r) => setTimeout(r, 30));
    }
    expect(
      receivedFrames.some((f) => f.type === 'error' && f.payload['code'] === 'INVALID_PAYLOAD'),
    ).toBe(true);

    // IRA-007: Valid WS command.ack + command.result transitions command & guards terminal state
    ws.send(
      JSON.stringify({
        id: crypto.randomUUID(),
        type: 'command.ack',
        timestampMs: Date.now(),
        payload: { commandId: cmd2Id },
      }),
    );
    ws.send(
      JSON.stringify({
        id: crypto.randomUUID(),
        type: 'command.result',
        timestampMs: Date.now(),
        payload: { commandId: cmd2Id, status: 'SUCCEEDED', resultPayload: { uptime: 123 } },
      }),
    );
    await new Promise((r) => setTimeout(r, 200));

    // Attempt to overwrite terminal command via WS -> must return COMMAND_ALREADY_FINALIZED
    ws.send(
      JSON.stringify({
        id: crypto.randomUUID(),
        type: 'command.result',
        timestampMs: Date.now(),
        payload: { commandId: cmd2Id, status: 'FAILED', errorCode: 'TAMPER' },
      }),
    );
    const termDeadline = Date.now() + 3000;
    while (
      !receivedFrames.some(
        (f) => f.type === 'error' && f.payload['code'] === 'COMMAND_ALREADY_FINALIZED',
      ) &&
      Date.now() < termDeadline
    ) {
      await new Promise((r) => setTimeout(r, 30));
    }
    expect(
      receivedFrames.some(
        (f) => f.type === 'error' && f.payload['code'] === 'COMMAND_ALREADY_FINALIZED',
      ),
    ).toBe(true);

    // Revoke device -> backend broadcasts session.revoke -> socket forcibly closed with 4403!
    const revokeRes = await fetch(
      `${baseUrl}/api/v1/organizations/${orgId}/devices/${deviceId}/revoke`,
      {
        method: 'POST',
        headers: { authorization: `Bearer ${adminToken}` },
      },
    );
    expect(revokeRes.status).toBe(200);

    const { code } = await closePromise;
    expect(code).toBe(4403);

    // IRA-007: Revoked device attempting to reconnect MUST be rejected BEFORE upgrade (HTTP 403)
    const revokedReconnectStatus = await new Promise<number>((resolve, reject) => {
      const revokedWs = new WebSocketClient(`${wsUrl}/ws/v1/agent`, {
        headers: { Authorization: `Bearer ${deviceJwt}` },
      });
      revokedWs.once('unexpected-response', (_req, res) => resolve(res.statusCode ?? 0));
      revokedWs.once('open', () => {
        revokedWs.close();
        reject(new Error('Revoked device WS unexpectedly upgraded'));
      });
      revokedWs.once('error', () => {
        // unexpected-response fires first
      });
    });
    expect(revokedReconnectStatus).toBe(403);
  });

  it('IRA-007 Tier 0B: enforces atomic Lua refreshAgent ownership across nodes, CANCELLED terminal-state guards on REST & WS, and per-socket WS abuse cutoffs', async () => {
    const { RedisConnectionRegistry } = await import('@/websocket/redis-registry.adapter');
    const { CommandStatus, CommandType } = await import('@/generated/prisma/client');
    const redis = app.container.resolve<import('ioredis').default>('redis');

    // 1. Multi-node Redis routing ownership race (Node A vs Node B)
    const simDeviceId = crypto.randomUUID();
    const regNodeA = new RedisConnectionRegistry(
      { redis },
      { nodeAddress: 'node-alpha-1', ttlSeconds: 60 },
    );
    const regNodeB = new RedisConnectionRegistry(
      { redis },
      { nodeAddress: 'node-beta-2', ttlSeconds: 60 },
    );

    await regNodeA.registerAgent(simDeviceId, orgId, 'node-alpha-1', 'conn-a');
    expect(await regNodeA.getAgentNode(simDeviceId)).toBe('node-alpha-1');

    // Device reconnects on Node B
    await regNodeB.registerAgent(simDeviceId, orgId, 'node-beta-2', 'conn-b');
    expect(await regNodeA.getAgentNode(simDeviceId)).toBe('node-beta-2');

    // Stale Node A liveness refresh MUST return false and MUST NOT overwrite Node B's routing key
    const staleRefresh = await regNodeA.refreshAgent(simDeviceId, orgId, 'node-alpha-1', 'conn-a');
    expect(staleRefresh).toBe(false);
    const recordAfterStaleRefresh = await regNodeB.getAgentRecord(simDeviceId);
    expect(recordAfterStaleRefresh).toEqual({
      orgId,
      nodeAddress: 'node-beta-2',
      connectionId: 'conn-b',
    });

    // Stale Node A disconnect unregister MUST return false and preserve Node B
    const staleUnregister = await regNodeA.unregisterAgentIfOwner(
      simDeviceId,
      orgId,
      'node-alpha-1',
      'conn-a',
    );
    expect(staleUnregister).toBe(false);
    expect(await regNodeB.getAgentNode(simDeviceId)).toBe('node-beta-2');

    // Authoritative Node B refresh & unregister succeed cleanly
    expect(await regNodeB.refreshAgent(simDeviceId, orgId, 'node-beta-2', 'conn-b')).toBe(true);
    expect(await regNodeB.unregisterAgentIfOwner(simDeviceId, orgId, 'node-beta-2', 'conn-b')).toBe(
      true,
    );
    expect(await regNodeB.getAgentNode(simDeviceId)).toBeNull();

    // 2. Enroll a fresh device for CANCELLED command & WS abuse tests
    const tokRes = await fetch(`${baseUrl}/api/v1/organizations/${orgId}/devices/tokens`, {
      method: 'POST',
      headers: { authorization: `Bearer ${adminToken}`, 'content-type': 'application/json' },
      body: JSON.stringify({ maxUses: 1, expiresInDays: 1 }),
    });
    expect(tokRes.status).toBe(201);
    const enrollToken = ((await tokRes.json()) as { data: { token: string } }).data.token;

    const id2 = generateTestEd25519Identity();

    const enroll2 = await fetch(`${baseUrl}/api/v1/agent/enroll`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        enrollmentToken: enrollToken,
        hostname: 'ws-abuse-endpoint-02',
        os: 'windows',
        architecture: 'x86_64',
        agentVersion: '0.2.0',
        ed25519PublicKey: id2.publicKeyHex,
      }),
    });
    expect(enroll2.status).toBe(201);
    const device2Id = ((await enroll2.json()) as { data: { deviceId: string } }).data.deviceId;

    const chal2 = await fetch(`${baseUrl}/api/v1/agent/auth/challenge`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ deviceId: device2Id }),
    });
    const { challengeId: cid2, nonce: nonce2 } = (
      (await chal2.json()) as { data: { challengeId: string; nonce: string } }
    ).data;
    const sig2 = signChallenge(id2.privateKey, device2Id, cid2, nonce2);
    const ver2 = await fetch(`${baseUrl}/api/v1/agent/auth/verify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ deviceId: device2Id, challengeId: cid2, signature: sig2 }),
    });
    expect(ver2.status).toBe(200);
    const jwt2 = ((await ver2.json()) as { data: { accessToken: string } }).data.accessToken;

    // Seed a CANCELLED command inside org RLS context (proves live veyonix_runtime RLS)
    const { resolveOrganizationTenantId, withOrgContext } = await import('@/bootstrap/prisma');
    const orgTenantId = await resolveOrganizationTenantId(prisma, orgId);
    const cancelledCmd = await withOrgContext(
      prisma,
      { tenantId: orgTenantId, organizationId: orgId },
      () =>
        prisma.deviceCommand.create({
          data: {
            organizationId: orgId,
            deviceId: device2Id,
            type: CommandType.LOCK_DEVICE,
            status: CommandStatus.CANCELLED,
            expiresAt: new Date(Date.now() + 300_000),
          },
        }),
    );

    // REST result reporting MUST reject overwriting CANCELLED with 409 COMMAND_ALREADY_FINALIZED
    const restResultOnCancelled = await fetch(
      `${baseUrl}/api/v1/agent/commands/${cancelledCmd.id}/result`,
      {
        method: 'POST',
        headers: { authorization: `Bearer ${jwt2}`, 'content-type': 'application/json' },
        body: JSON.stringify({ status: 'SUCCEEDED', resultPayload: { spoof: true } }),
      },
    );
    expect(restResultOnCancelled.status).toBe(409);
    const restErrBody = (await restResultOnCancelled.json()) as { error: { code: string } };
    expect(restErrBody.error.code).toBe('COMMAND_ALREADY_FINALIZED');

    // REST ack MUST NOT regress CANCELLED back to ACKNOWLEDGED
    const restAckOnCancelled = await fetch(
      `${baseUrl}/api/v1/agent/commands/${cancelledCmd.id}/ack`,
      {
        method: 'POST',
        headers: { authorization: `Bearer ${jwt2}`, 'content-type': 'application/json' },
        body: JSON.stringify({}),
      },
    );
    expect(restAckOnCancelled.status).toBe(200);
    const ackBody = (await restAckOnCancelled.json()) as { data: { status: string } };
    expect(ackBody.data.status).toBe(CommandStatus.CANCELLED);

    // 3. WebSocket CANCELLED guard + malformed-frame disconnect (1008)
    const { default: WebSocketClient } = await import('ws');
    const wsInvalid = new WebSocketClient(`${wsUrl}/ws/v1/agent`, {
      headers: { Authorization: `Bearer ${jwt2}` },
    });
    const invalidFrames: Array<{ type: string; payload: Record<string, unknown> }> = [];
    await new Promise<void>((resolve, reject) => {
      wsInvalid.once('open', () => resolve());
      wsInvalid.once('error', reject);
    });
    const invalidClosePromise = new Promise<number>((resolve) => {
      wsInvalid.once('close', (code) => resolve(code));
    });
    wsInvalid.on('message', (raw) => {
      invalidFrames.push(
        JSON.parse(raw.toString('utf8')) as { type: string; payload: Record<string, unknown> },
      );
    });

    // Attempt to overwrite CANCELLED command via WS
    wsInvalid.send(
      JSON.stringify({
        id: crypto.randomUUID(),
        type: 'command.result',
        timestampMs: Date.now(),
        payload: { commandId: cancelledCmd.id, status: 'SUCCEEDED' },
      }),
    );
    const cancelDeadline = Date.now() + 3000;
    while (
      !invalidFrames.some(
        (f) => f.type === 'error' && f.payload['code'] === 'COMMAND_ALREADY_FINALIZED',
      ) &&
      Date.now() < cancelDeadline
    ) {
      await new Promise((r) => setTimeout(r, 30));
    }
    expect(
      invalidFrames.some(
        (f) => f.type === 'error' && f.payload['code'] === 'COMMAND_ALREADY_FINALIZED',
      ),
    ).toBe(true);

    // Verify DB row remained CANCELLED AND worker conditional PENDING->DELIVERED update cannot regress it
    const cmdStillCancelled = await withOrgContext(
      prisma,
      { tenantId: orgTenantId, organizationId: orgId },
      async () => {
        const regressAttempt = await prisma.deviceCommand.updateMany({
          where: { id: cancelledCmd.id, deviceId: device2Id, status: CommandStatus.PENDING },
          data: { status: CommandStatus.DELIVERED, deliveredAt: new Date() },
        });
        expect(regressAttempt.count).toBe(0);
        return prisma.deviceCommand.findUniqueOrThrow({ where: { id: cancelledCmd.id } });
      },
    );
    expect(cmdStillCancelled.status).toBe(CommandStatus.CANCELLED);

    // Send 12 malformed JSON frames -> MUST trigger TOO_MANY_INVALID_FRAMES & close 1008
    for (let i = 0; i < 12; i++) {
      if (wsInvalid.readyState === WebSocketClient.OPEN) {
        wsInvalid.send('{not-json');
      }
    }
    expect(await invalidClosePromise).toBe(1008);
    expect(
      invalidFrames.some(
        (f) => f.type === 'error' && f.payload['code'] === 'TOO_MANY_INVALID_FRAMES',
      ),
    ).toBe(true);

    // 4. WebSocket per-socket frame flood rate limiting -> RATE_LIMITED + close 1008
    const wsFlood = new WebSocketClient(`${wsUrl}/ws/v1/agent`, {
      headers: { Authorization: `Bearer ${jwt2}` },
    });
    const floodFrames: Array<{ type: string; payload: Record<string, unknown> }> = [];
    await new Promise<void>((resolve, reject) => {
      wsFlood.once('open', () => resolve());
      wsFlood.once('error', reject);
    });
    const floodClosePromise = new Promise<number>((resolve) => {
      wsFlood.once('close', (code) => resolve(code));
    });
    wsFlood.on('message', (raw) => {
      floodFrames.push(
        JSON.parse(raw.toString('utf8')) as { type: string; payload: Record<string, unknown> },
      );
    });

    // Default WS_MAX_FRAMES_PER_WINDOW is 60; burst 70 pong frames to trigger rate limit + close 1008
    for (let i = 0; i < 70; i++) {
      if (wsFlood.readyState === WebSocketClient.OPEN) {
        wsFlood.send(JSON.stringify({ type: 'pong', payload: {} }));
      }
    }
    expect(await floodClosePromise).toBe(1008);
    expect(
      floodFrames.some((f) => f.type === 'error' && f.payload['code'] === 'RATE_LIMITED'),
    ).toBe(true);
  });
});
