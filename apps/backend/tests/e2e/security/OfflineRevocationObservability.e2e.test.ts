/**
 * Veyonix Backend — Offline Revocation Observability & Organization Trust Freshness Policy E2E
 * (Mission VEYONIX-T0M.10 — DEF-030)
 *
 * Verifies against live Fastify + PostgreSQL RLS + Redis:
 * - Organization-configurable staleness/offline thresholds (`GET/PUT /api/v1/policies/trust/freshness-policy`),
 *   RBAC enforcement (viewer rejected 403), and `TRUST_POLICY_UPDATED` audit logging.
 * - Device heartbeat ingestion of redacted `trustPosture` (`bundleVersion`, `lastTrustSyncAt`,
 *   `trustBundleStatus`, `policySequence`, `offlineDurationSecs`, `clockRollbackDetected`,
 *   `reconnectedAfterOffline`) with ZERO raw key or policy exposure.
 * - Fleet revocation observability (`GET /api/v1/policies/trust/observability`) distinguishing
 *   `FRESH`, `AUTHENTIC_STALE`, `EXPIRED_BY_POLICY`, `LAGGING` vs `SYNCHRONIZED`, clock rollback
 *   alerts, reconnection recovery, and strict cross-tenant RLS isolation.
 */
import * as crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '@/app';
import { withOrgContext } from '@/bootstrap/prisma';
import type { PrismaClient } from '@/generated/prisma/client';
import { getE2eAdminPrisma } from '../../helpers/test-db-guard';
import type { JwtTokenService } from '@modules/identity/infrastructure/services/JwtTokenService';
import type { RedisSessionCache } from '@modules/identity/infrastructure/services/RedisSessionCache';
import { parseEd25519PrivateKey } from '@modules/policies/infrastructure/crypto/PolicyEnvelopeCrypto';
import type { FleetRevocationObservabilitySummary } from '@veyonix/shared-types';

const TEST_POLICY_SEED_V2 = '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb';
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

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

describe('VEYONIX-T0M.10 — DEF-030 Offline Revocation Observability E2E', () => {
  let app: FastifyInstance;
  let prisma: PrismaClient;
  let ipCounter = 60;
  const nextIp = () => `10.101.0.${ipCounter++}`;

  let tenantId: string;
  let orgAId: string;
  let orgBId: string;
  let adminAId: string;
  let adminAJwt: string;
  let viewerAJwt: string;
  let adminBJwt: string;
  let deviceAId: string;
  let deviceAJwt: string;

  async function createUserWithRole(params: {
    email: string;
    orgId: string;
    roleName: string;
    permissionKeys: string[];
  }): Promise<{ userId: string; accessToken: string }> {
    const user = await prisma.user.create({
      data: {
        email: params.email,
        normalizedEmail: params.email.toLowerCase(),
        passwordHash: 'not-used-e2e-jwt',
        firstName: 'T0M10',
        lastName: params.roleName,
        isActive: true,
        isEmailVerified: true,
      },
    });
    const membership = await prisma.organizationMembership.create({
      data: { userId: user.id, organizationId: params.orgId, isActive: true },
    });
    let role = await prisma.role.findFirst({
      where: { organizationId: params.orgId, name: params.roleName, deletedAt: null },
    });
    if (!role) {
      role = await prisma.role.create({
        data: {
          organizationId: params.orgId,
          name: params.roleName,
          description: `${params.roleName} test role`,
        },
      });
    }
    for (const key of params.permissionKeys) {
      let perm = await prisma.permission.findUnique({ where: { key } });
      if (!perm) {
        perm = await prisma.permission.create({ data: { key, description: key } });
      }
      await prisma.rolePermission.upsert({
        where: { roleId_permissionId: { roleId: role.id, permissionId: perm.id } },
        update: {},
        create: { roleId: role.id, permissionId: perm.id },
      });
    }
    await prisma.userRole.create({ data: { membershipId: membership.id, roleId: role.id } });
    const session = await prisma.session.create({
      data: {
        userId: user.id,
        organizationId: params.orgId,
        ipAddress: '127.0.0.1',
        browser: 't0m10-e2e',
        expiresAt: new Date(Date.now() + 3_600_000),
      },
    });
    const sessionCache = app.container.resolve<RedisSessionCache>('sessionCache');
    await sessionCache.setSessionValid(session.id, user.id, 3600);
    const tokenSvc = app.container.resolve<JwtTokenService>('jwtTokenService');
    const accessToken = tokenSvc.generateAccessToken({
      sub: user.id,
      orgId: params.orgId,
      sessionId: session.id,
      email: params.email,
      role: params.roleName,
    });
    return { userId: user.id, accessToken };
  }

  async function enrollAndAuthDevice(
    orgId: string,
    creatorId: string,
    hostname: string,
  ): Promise<{ deviceId: string; accessToken: string }> {
    const rawToken = crypto.randomBytes(24).toString('hex');
    const tokenHash = crypto.createHash('sha256').update(rawToken).digest('hex');

    await withOrgContext(prisma, { tenantId, organizationId: orgId }, async (tx) => {
      await tx.enrollmentToken.create({
        data: {
          tenantId,
          organizationId: orgId,
          tokenHash,
          createdBy: creatorId,
          maxUses: 1,
          expiresAt: new Date(Date.now() + 600_000),
        },
      });
    });

    const id = generateDeviceIdentity();
    const enrollRes = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/enroll',
      remoteAddress: nextIp(),
      payload: {
        enrollmentToken: rawToken,
        hostname,
        os: 'windows',
        architecture: 'x86_64',
        agentVersion: '0.1.0',
        ed25519PublicKey: id.publicKeyHex,
      },
    });
    expect(enrollRes.statusCode).toBe(201);
    const deviceId = enrollRes.json().data.deviceId as string;

    const chRes = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/auth/challenge',
      remoteAddress: nextIp(),
      payload: { deviceId },
    });
    expect(chRes.statusCode).toBe(200);
    const { challengeId, nonce } = chRes.json().data as { challengeId: string; nonce: string };

    const verRes = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/auth/verify',
      remoteAddress: nextIp(),
      payload: {
        deviceId,
        challengeId,
        signature: signAuthChallenge(id.privateKey, deviceId, challengeId, nonce),
      },
    });
    expect(verRes.statusCode).toBe(200);
    return { deviceId, accessToken: verRes.json().data.accessToken as string };
  }

  beforeAll(async () => {
    app = await createApp();
    await app.ready();
    prisma = getE2eAdminPrisma();

    const suffix = Date.now();
    const tenant = await prisma.tenant.create({
      data: { name: 'T0M10 Observability Tenant', slug: `t0m10-tenant-${suffix}` },
    });
    tenantId = tenant.id;

    const orgA = await prisma.organization.create({
      data: {
        tenantId,
        name: 'T0M10 Org A',
        slug: `t0m10-org-a-${suffix}`,
        type: 'ENTERPRISE',
        productEdition: 'ENTERPRISE',
      },
    });
    orgAId = orgA.id;

    const orgB = await prisma.organization.create({
      data: {
        tenantId,
        name: 'T0M10 Org B',
        slug: `t0m10-org-b-${suffix}`,
        type: 'ENTERPRISE',
        productEdition: 'EDUCATION',
      },
    });
    orgBId = orgB.id;

    const adminA = await createUserWithRole({
      email: `t0m10-admin-a-${suffix}@veyonix.test`,
      orgId: orgAId,
      roleName: 'ORG_ADMIN',
      permissionKeys: ['policies.read', 'policies.manage', 'devices.read', 'devices.manage'],
    });
    adminAId = adminA.userId;
    adminAJwt = adminA.accessToken;

    const viewerA = await createUserWithRole({
      email: `t0m10-viewer-a-${suffix}@veyonix.test`,
      orgId: orgAId,
      roleName: 'VIEWER',
      permissionKeys: ['policies.read'],
    });
    viewerAJwt = viewerA.accessToken;

    const adminB = await createUserWithRole({
      email: `t0m10-admin-b-${suffix}@veyonix.test`,
      orgId: orgBId,
      roleName: 'ORG_ADMIN',
      permissionKeys: ['policies.read', 'policies.manage'],
    });
    adminBJwt = adminB.accessToken;

    const devA = await enrollAndAuthDevice(orgAId, adminAId, 'T0M10-OFFLINE-WIN11');
    deviceAId = devA.deviceId;
    deviceAJwt = devA.accessToken;
  });

  afterAll(async () => {
    await app.close();
  });

  it('tracks prolonged offline trust staleness, revocation lag, clock rollback alerts, reconnection convergence, org freshness policies, and tenant isolation', async () => {
    // 1. Default freshness policy does NOT impose arbitrary expiry (enforceStaleBundleExpiry = false)
    const defaultPol = await app.inject({
      method: 'GET',
      url: '/api/v1/policies/trust/freshness-policy',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${viewerAJwt}` },
    });
    expect(defaultPol.statusCode).toBe(200);
    expect(defaultPol.json().data.enforceStaleBundleExpiry).toBe(false);
    expect(defaultPol.json().data.offlineAlertThresholdHours).toBe(72);

    // Viewer cannot mutate freshness policy (403)
    const viewerPut = await app.inject({
      method: 'PUT',
      url: '/api/v1/policies/trust/freshness-policy',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${viewerAJwt}` },
      payload: { offlineAlertThresholdHours: 24 },
    });
    expect(viewerPut.statusCode).toBe(403);

    // Org A admin updates freshness policy
    const updatePol = await app.inject({
      method: 'PUT',
      url: '/api/v1/policies/trust/freshness-policy',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAJwt}` },
      payload: {
        maxTrustBundleStalenessHours: 168,
        offlineAlertThresholdHours: 48,
        checkinExpectedIntervalMins: 30,
        enforceStaleBundleExpiry: false,
        escalationSeverity: 'CRITICAL',
      },
    });
    expect(updatePol.statusCode).toBe(200);
    expect(updatePol.json().data.offlineAlertThresholdHours).toBe(48);
    expect(updatePol.json().data.escalationSeverity).toBe('CRITICAL');

    // 2. Publish trust bundle v1, then rotate key to v2 while Device A is offline on v1
    const pubV1 = await app.inject({
      method: 'POST',
      url: '/api/v1/policies/trust/bundles',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAJwt}` },
      payload: { changeSummary: 'Initial trust bundle v1' },
    });
    expect(pubV1.statusCode).toBe(201);

    const policyKeyV2 = parseEd25519PrivateKey(TEST_POLICY_SEED_V2);
    const rotV2 = await app.inject({
      method: 'POST',
      url: '/api/v1/policies/trust/keys/rotate',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAJwt}` },
      payload: {
        role: 'POLICY_SIGNING',
        newKeyId: 'policy-signing-test-v2',
        newPublicKeyHex: policyKeyV2.publicKeyHex,
        newStatus: 'ACTIVE',
        reason: 'Key rotation while endpoint offline',
      },
    });
    expect(rotV2.statusCode).toBe(201);
    expect(rotV2.json().data.bundleVersion).toBe(2);

    // 3. Device A reconnects after prolonged offline period on stale v1 with clock rollback warning
    const hbStale = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/heartbeat',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceAJwt}` },
      payload: {
        agentVersion: '0.1.0',
        trustPosture: {
          bundleVersion: 1,
          lastTrustSyncAt: '2026-12-01T00:00:00.000Z',
          trustBundleStatus: 'AUTHENTIC_STALE',
          policySequence: 5,
          offlineDurationSecs: 300_000, // ~83 hours > 48h alert threshold
          clockRollbackDetected: true,
          reconnectedAfterOffline: true,
          revokedKeyCount: 0,
        },
      },
    });
    expect(hbStale.statusCode).toBe(200);
    expect(hbStale.json().data.latestTrustBundleVersion).toBe(2);

    // 4. Inspect fleet observability -> detects LAGGING, AUTHENTIC_STALE, offline alert, clock rollback
    const obsLagging = await app.inject({
      method: 'GET',
      url: '/api/v1/policies/trust/observability',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAJwt}` },
    });
    expect(obsLagging.statusCode).toBe(200);
    const summary1 = obsLagging.json().data as FleetRevocationObservabilitySummary;
    expect(summary1.latestOrgBundleVersion).toBe(2);
    expect(summary1.counts.totalDevices).toBe(1);
    expect(summary1.counts.authenticStale).toBe(1);
    expect(summary1.counts.revocationLagging).toBe(1);
    expect(summary1.counts.offlineAlertDevices).toBe(1);
    expect(summary1.counts.clockRollbackAlerts).toBe(1);
    expect(summary1.devices[0]?.revocationSyncStatus).toBe('LAGGING');
    expect(summary1.devices[0]?.trustBundleStatus).toBe('AUTHENTIC_STALE');
    expect(summary1.devices[0]?.alertTriggered).toBe(true);
    expect(obsLagging.body).not.toContain(TEST_POLICY_SEED_V2);

    // 5. Cross-tenant isolation: Org B admin sees ZERO Org A devices
    const obsOrgB = await app.inject({
      method: 'GET',
      url: '/api/v1/policies/trust/observability',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminBJwt}` },
    });
    expect(obsOrgB.statusCode).toBe(200);
    expect(obsOrgB.json().data.counts.totalDevices).toBe(0);
    expect(obsOrgB.json().data.devices).toEqual([]);

    // 6. Device A fetches latest v2 trust bundle and reports FRESH synchronized posture
    const fetchV2 = await app.inject({
      method: 'GET',
      url: '/api/v1/agent/trust-bundle',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceAJwt}` },
    });
    expect(fetchV2.statusCode).toBe(200);
    expect(fetchV2.json().data.bundleVersion).toBe(2);

    const hbRecovered = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/heartbeat',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceAJwt}` },
      payload: {
        agentVersion: '0.1.0',
        trustPosture: {
          bundleVersion: 2,
          lastTrustSyncAt: new Date().toISOString(),
          trustBundleStatus: 'FRESH',
          policySequence: 6,
          offlineDurationSecs: 0,
          clockRollbackDetected: false,
          reconnectedAfterOffline: false,
          revokedKeyCount: 0,
        },
      },
    });
    expect(hbRecovered.statusCode).toBe(200);

    const obsSynced = await app.inject({
      method: 'GET',
      url: '/api/v1/policies/trust/observability',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAJwt}` },
    });
    expect(obsSynced.statusCode).toBe(200);
    const summary2 = obsSynced.json().data as FleetRevocationObservabilitySummary;
    expect(summary2.counts.fresh).toBe(1);
    expect(summary2.counts.revocationLagging).toBe(0);
    expect(summary2.devices[0]?.revocationSyncStatus).toBe('SYNCHRONIZED');
    expect(summary2.devices[0]?.lastPolicySequence).toBe(6);

    // 7. Verify immutable audit events recorded (TRUST_POLICY_UPDATED, DEVICE_CLOCK_ROLLBACK_ALERT, DEVICE_RECONNECTED_TRUST_SYNC)
    const auditActions = await withOrgContext(
      prisma,
      { tenantId, organizationId: orgAId },
      async (tx) => {
        const rows = await tx.auditLog.findMany({
          where: {
            organizationId: orgAId,
            action: {
              in: [
                'TRUST_POLICY_UPDATED',
                'DEVICE_CLOCK_ROLLBACK_ALERT',
                'DEVICE_RECONNECTED_TRUST_SYNC',
              ],
            },
          },
          select: { action: true, targetId: true },
        });
        return rows;
      },
    );
    const actionSet = new Set(auditActions.map((r) => r.action));
    expect(actionSet.has('TRUST_POLICY_UPDATED')).toBe(true);
    expect(actionSet.has('DEVICE_CLOCK_ROLLBACK_ALERT')).toBe(true);
    expect(actionSet.has('DEVICE_RECONNECTED_TRUST_SYNC')).toBe(true);
    expect(auditActions.some((r) => r.targetId === deviceAId)).toBe(true);
  });
});
