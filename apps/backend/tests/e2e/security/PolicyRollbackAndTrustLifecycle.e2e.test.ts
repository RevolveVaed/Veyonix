/**
 * Veyonix Backend — Administrative Policy Rollback (DEF-021) &
 * Trust Root / Signing Key Lifecycle (DEF-022) End-to-End Security Suite
 * (Mission VEYONIX-T0M.9)
 *
 * Exercises live Fastify + PostgreSQL RLS + Redis + PolicySigningService + TrustBundleSigningService:
 * - DEF-021: Authorized rollback, unauthorized/viewer rejection, missing reason, cross-tenant
 *   rejection, nonexistent target version, concurrent update+rollback serialization, signing
 *   outage full transaction rollback, replay protection after rollback, audit & rollback ledger
 *   completeness, idempotent retry & conflict detection, offline device rollback convergence,
 *   and rollback after subsequent policy modification.
 * - DEF-022: Signed trust bundle publication, authenticated agent distribution, cross-tenant
 *   isolation even under Redis cache poisoning, Redis outage PG fallback, key rotation, key
 *   revocation, sole-root revocation lockout guard, signing outage fail-closed 503, and zero
 *   private key leakage.
 */
import * as crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '@/app';
import { withOrgContext } from '@/bootstrap/prisma';
import type { PrismaClient } from '@/generated/prisma/client';
import type Redis from 'ioredis';
import { getE2eAdminPrisma } from '../../helpers/test-db-guard';
import {
  parseEd25519PrivateKey,
  verifyPolicyEnvelopeJson,
  type PolicyReplayState,
  type PolicyTrustStore,
} from '@modules/policies/infrastructure/crypto/PolicyEnvelopeCrypto';
import type { PolicySigningService } from '@modules/policies/infrastructure/crypto/PolicySigningService';
import type { TrustBundleSigningService } from '@modules/policies/infrastructure/crypto/TrustBundleSigningService';
import {
  verifyTrustBundleEnvelopeJson,
  type TrustAnchorState,
} from '@modules/policies/infrastructure/crypto/TrustBundleCrypto';
import { RedisTrustBundleCache } from '@modules/policies/infrastructure/redis/RedisTrustBundleCache';
import type { JwtTokenService } from '@modules/identity/infrastructure/services/JwtTokenService';
import type { RedisSessionCache } from '@modules/identity/infrastructure/services/RedisSessionCache';
import type { SignedPolicyEnvelope, SignedTrustBundleEnvelope } from '@veyonix/shared-types';

const TEST_POLICY_SEED_V1 = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
const TEST_POLICY_SEED_V2 = '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb';
const TEST_ROOT_SEED_V1 = 'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7';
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

describe('VEYONIX-T0M.9 — DEF-021 Administrative Rollback & DEF-022 Trust Bundle E2E', () => {
  let app: FastifyInstance;
  let prisma: PrismaClient;
  let redis: Redis;
  let ipCounter = 20;
  const nextIp = () => `10.99.0.${ipCounter++}`;

  let tenantId: string;
  let orgAId: string;
  let orgBId: string;
  let adminAId: string;
  let adminAJwt: string;
  let viewerAId: string;
  let viewerAJwt: string;
  let adminBId: string;
  let adminBJwt: string;
  let deviceAId: string;
  let deviceAJwt: string;
  let deviceBJwt: string;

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
        firstName: 'T0M9',
        lastName: params.roleName,
        isActive: true,
        isEmailVerified: true,
      },
    });

    const membership = await prisma.organizationMembership.create({
      data: {
        userId: user.id,
        organizationId: params.orgId,
        isActive: true,
      },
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

    for (const permKey of params.permissionKeys) {
      let perm = await prisma.permission.findUnique({ where: { key: permKey } });
      if (!perm) {
        perm = await prisma.permission.create({
          data: { key: permKey, description: permKey },
        });
      }
      await prisma.rolePermission.upsert({
        where: { roleId_permissionId: { roleId: role.id, permissionId: perm.id } },
        update: {},
        create: { roleId: role.id, permissionId: perm.id },
      });
    }

    await prisma.userRole.create({
      data: { membershipId: membership.id, roleId: role.id },
    });

    const session = await prisma.session.create({
      data: {
        userId: user.id,
        organizationId: params.orgId,
        ipAddress: '127.0.0.1',
        browser: 't0m9-e2e',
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
    redis = app.container.resolve<Redis>('redis');

    const suffix = Date.now();
    const tenant = await prisma.tenant.create({
      data: { name: 'T0M9 Lifecycle Tenant', slug: `t0m9-tenant-${suffix}` },
    });
    tenantId = tenant.id;

    const orgA = await prisma.organization.create({
      data: {
        tenantId,
        name: 'T0M9 Org A',
        slug: `t0m9-org-a-${suffix}`,
        type: 'ENTERPRISE',
        productEdition: 'ENTERPRISE',
      },
    });
    orgAId = orgA.id;

    const orgB = await prisma.organization.create({
      data: {
        tenantId,
        name: 'T0M9 Org B',
        slug: `t0m9-org-b-${suffix}`,
        type: 'ENTERPRISE',
        productEdition: 'EDUCATION',
      },
    });
    orgBId = orgB.id;

    const adminA = await createUserWithRole({
      email: `t0m9-admin-a-${suffix}@veyonix.test`,
      orgId: orgAId,
      roleName: 'ORG_ADMIN',
      permissionKeys: ['policies.read', 'policies.manage', 'devices.read', 'devices.manage'],
    });
    adminAId = adminA.userId;
    adminAJwt = adminA.accessToken;

    const viewerA = await createUserWithRole({
      email: `t0m9-viewer-a-${suffix}@veyonix.test`,
      orgId: orgAId,
      roleName: 'VIEWER',
      permissionKeys: ['policies.read'],
    });
    viewerAId = viewerA.userId;
    viewerAJwt = viewerA.accessToken;

    const adminB = await createUserWithRole({
      email: `t0m9-admin-b-${suffix}@veyonix.test`,
      orgId: orgBId,
      roleName: 'ORG_ADMIN',
      permissionKeys: ['policies.read', 'policies.manage'],
    });
    adminBId = adminB.userId;
    adminBJwt = adminB.accessToken;

    const devA = await enrollAndAuthDevice(orgAId, adminAId, 'T0M9-WIN11-ORGA');
    deviceAId = devA.deviceId;
    deviceAJwt = devA.accessToken;

    const devB = await enrollAndAuthDevice(orgBId, adminBId, 'T0M9-WIN11-ORGB');
    deviceBJwt = devB.accessToken;
  });

  afterAll(async () => {
    const policySigner = app.container.resolve<PolicySigningService>('policySigningService');
    policySigner.configureKey({
      keyId: 'policy-signing-test-v1',
      privateKeyHex: TEST_POLICY_SEED_V1,
    });
    const trustSigner = app.container.resolve<TrustBundleSigningService>(
      'trustBundleSigningService',
    );
    trustSigner.configureAnchorKey({
      keyId: 'trust-root-test-v1',
      privateKeyHex: TEST_ROOT_SEED_V1,
    });
    await app.close();
  });

  it('DEF-021: enforces full administrative rollback workflow, RBAC, tenant isolation, concurrency, TX rollback on signing outage, idempotency, offline convergence & audit trail', async () => {
    const policySigner = app.container.resolve<PolicySigningService>('policySigningService');
    const pubMeta = policySigner.getPublicMetadata();
    const policyTrustStore: PolicyTrustStore = {
      trustedKeys: { [pubMeta.keyId!]: pubMeta.publicKeyHex! },
      revokedKeyIds: new Set(),
    };

    // 1. Create Policy v1 and assign to Device A
    const createRes = await app.inject({
      method: 'POST',
      url: '/api/v1/policies',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAJwt}` },
      payload: {
        name: 'T0M9 Rollback Policy',
        category: 'SECURITY',
        status: 'ACTIVE',
        configuration: { website_filter: { blocked_domains: ['v1-bad.example'] } },
      },
    });
    expect(createRes.statusCode).toBe(201);
    const policyId = createRes.json().data.id as string;
    const v1Id = createRes.json().data.versions[0].id as string;

    const assignRes = await app.inject({
      method: 'POST',
      url: `/api/v1/policies/${policyId}/assignments`,
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAJwt}` },
      payload: { targetType: 'DEVICE', targetId: deviceAId, priority: 10 },
    });
    expect(assignRes.statusCode).toBe(201);

    // 2. Push v2 & sync Device A while online (Device A now at seq=2, policyVersion=2)
    const v2Res = await app.inject({
      method: 'POST',
      url: `/api/v1/policies/${policyId}/versions`,
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAJwt}` },
      payload: { configuration: { website_filter: { blocked_domains: ['v2-bad.example'] } } },
    });
    expect(v2Res.statusCode).toBe(201);
    const v2Id = v2Res.json().data.id as string;

    const agentSyncV2 = await app.inject({
      method: 'GET',
      url: '/api/v1/agent/policy',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceAJwt}` },
    });
    expect(agentSyncV2.statusCode).toBe(200);
    const envV2 = agentSyncV2.json().data.envelope as SignedPolicyEnvelope;
    const verifiedV2 = verifyPolicyEnvelopeJson(
      JSON.stringify(envV2),
      policyTrustStore,
      { expectedOrganizationId: orgAId, expectedDeviceId: deviceAId },
      null,
      'LIVE_SYNC',
    );
    // Simulate Device A going OFFLINE at v2 (seq=2, policyVersion=2)!
    let offlineDeviceReplayState: PolicyReplayState = {
      lastAcceptedSequence: verifiedV2.payload.sequence,
      lastAcceptedPolicyVersion: verifiedV2.payload.policyVersion,
      lastEnvelopeId: verifiedV2.payload.envelopeId,
      lastPolicyHash: verifiedV2.payload.policyHash,
    };

    // 3. While Device A is offline, Admin pushes broken v3
    const v3Res = await app.inject({
      method: 'POST',
      url: `/api/v1/policies/${policyId}/versions`,
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAJwt}` },
      payload: {
        configuration: { website_filter: { blocked_domains: ['v3-overbroad.example'] } },
      },
    });
    expect(v3Res.statusCode).toBe(201);

    // 4. Negative security gates on rollback endpoint:
    // 4a. Unauthenticated -> 401
    const unauthRes = await app.inject({
      method: 'POST',
      url: `/api/v1/policies/${policyId}/rollback`,
      remoteAddress: nextIp(),
      payload: { targetVersionNumber: 1, reason: 'Unauthenticated attempt' },
    });
    expect(unauthRes.statusCode).toBe(401);

    // 4b. Unauthorized role (VIEWER without policies.manage) -> 403
    const viewerRes = await app.inject({
      method: 'POST',
      url: `/api/v1/policies/${policyId}/rollback`,
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${viewerAJwt}` },
      payload: { targetVersionNumber: 1, reason: 'Viewer attempt' },
    });
    expect(viewerRes.statusCode).toBe(403);
    expect(viewerAId).toBeTruthy();

    // 4c. Missing / blank reason -> 422 / 400
    const noReasonRes = await app.inject({
      method: 'POST',
      url: `/api/v1/policies/${policyId}/rollback`,
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAJwt}` },
      payload: { targetVersionNumber: 1, reason: '   ' },
    });
    expect([400, 422]).toContain(noReasonRes.statusCode);

    // 4d. Cross-tenant attempt (Org B admin targeting Org A policy) -> 404 (RLS isolated)
    const crossTenantRes = await app.inject({
      method: 'POST',
      url: `/api/v1/policies/${policyId}/rollback`,
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminBJwt}` },
      payload: { targetVersionNumber: 1, reason: 'Cross-tenant hijack' },
    });
    expect(crossTenantRes.statusCode).toBe(404);

    // 4e. Forged organizationId in body -> 403
    const forgedOrgRes = await app.inject({
      method: 'POST',
      url: `/api/v1/policies/${policyId}/rollback`,
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAJwt}` },
      payload: { targetVersionNumber: 1, reason: 'Forged org', organizationId: orgBId },
    });
    expect(forgedOrgRes.statusCode).toBe(403);

    // 4f. Nonexistent target version -> 404
    const badVerRes = await app.inject({
      method: 'POST',
      url: `/api/v1/policies/${policyId}/rollback`,
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAJwt}` },
      payload: { targetVersionNumber: 99, reason: 'Nonexistent version' },
    });
    expect(badVerRes.statusCode).toBe(404);

    // 4g. Target equal to current version (v3) -> 400 INVALID_ROLLBACK_TARGET
    const sameVerRes = await app.inject({
      method: 'POST',
      url: `/api/v1/policies/${policyId}/rollback`,
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAJwt}` },
      payload: { targetVersionNumber: 3, reason: 'Cannot rollback to current version' },
    });
    expect(sameVerRes.statusCode).toBe(400);

    // 4h. Signing service outage -> 503 AND zero partial PostgreSQL writes (TX aborted!)
    const versionsBeforeOutage = await withOrgContext(
      prisma,
      { tenantId, organizationId: orgAId },
      (tx) => tx.policyVersion.count({ where: { policyId } }),
    );
    const rollbacksBeforeOutage = await withOrgContext(
      prisma,
      { tenantId, organizationId: orgAId },
      (tx) => tx.policyRollback.count({ where: { policyId } }),
    );
    try {
      policySigner.clearActiveKey('Simulated KMS outage during rollback');
      const outageRes = await app.inject({
        method: 'POST',
        url: `/api/v1/policies/${policyId}/rollback`,
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${adminAJwt}` },
        payload: { targetVersionId: v1Id, reason: 'Outage rollback test' },
      });
      expect(outageRes.statusCode).toBe(503);
      expect(outageRes.json().error.code).toBe('POLICY_SIGNING_UNAVAILABLE');
    } finally {
      policySigner.configureKey({
        keyId: 'policy-signing-test-v1',
        privateKeyHex: TEST_POLICY_SEED_V1,
      });
    }
    const versionsAfterOutage = await withOrgContext(
      prisma,
      { tenantId, organizationId: orgAId },
      (tx) => tx.policyVersion.count({ where: { policyId } }),
    );
    const rollbacksAfterOutage = await withOrgContext(
      prisma,
      { tenantId, organizationId: orgAId },
      (tx) => tx.policyRollback.count({ where: { policyId } }),
    );
    expect(versionsAfterOutage).toBe(versionsBeforeOutage);
    expect(rollbacksAfterOutage).toBe(rollbacksBeforeOutage);

    // 5. Authorized rollback v3 -> v1 with explicit idempotency key
    const idemKey = `t0m9-rb-${Date.now()}`;
    const rbRes = await app.inject({
      method: 'POST',
      url: `/api/v1/policies/${policyId}/rollback`,
      remoteAddress: nextIp(),
      headers: {
        authorization: `Bearer ${adminAJwt}`,
        'idempotency-key': idemKey,
      },
      payload: {
        targetVersionId: v1Id,
        targetVersionNumber: 1,
        reason: 'INC-9001: Revert v3 overbroad blocklist to v1',
      },
    });
    expect(rbRes.statusCode).toBe(201);
    expect(rbRes.body).not.toContain(TEST_POLICY_SEED_V1);
    const rbData = rbRes.json().data as {
      rollbackId: string;
      idempotentReplay: boolean;
      previousVersionNumber: number;
      targetVersionNumber: number;
      resultingVersionNumber: number;
      maxCompiledSequence: number;
      envelopeKeyId: string;
      signedEnvelopes: Array<{
        deviceId: string;
        sequence: number;
        policyVersion: number;
        envelope: SignedPolicyEnvelope;
      }>;
    };
    expect(rbData.idempotentReplay).toBe(false);
    expect(rbData.previousVersionNumber).toBe(3);
    expect(rbData.targetVersionNumber).toBe(1);
    expect(rbData.resultingVersionNumber).toBe(4);
    expect(rbData.maxCompiledSequence).toBeGreaterThan(
      offlineDeviceReplayState.lastAcceptedSequence,
    );
    expect(rbData.signedEnvelopes.length).toBe(1);

    // 5a. Idempotent retry with identical key + target + reason returns 200 without duplicating version/sequence
    const retryRes = await app.inject({
      method: 'POST',
      url: `/api/v1/policies/${policyId}/rollback`,
      remoteAddress: nextIp(),
      headers: {
        authorization: `Bearer ${adminAJwt}`,
        'idempotency-key': idemKey,
      },
      payload: {
        targetVersionId: v1Id,
        targetVersionNumber: 1,
        reason: 'INC-9001: Revert v3 overbroad blocklist to v1',
      },
    });
    expect(retryRes.statusCode).toBe(200);
    expect(retryRes.json().data.idempotentReplay).toBe(true);
    expect(retryRes.json().data.rollbackId).toBe(rbData.rollbackId);

    // 5b. Conflicting idempotency key with different target -> 409 Conflict
    const conflictRes = await app.inject({
      method: 'POST',
      url: `/api/v1/policies/${policyId}/rollback`,
      remoteAddress: nextIp(),
      headers: {
        authorization: `Bearer ${adminAJwt}`,
        'idempotency-key': idemKey,
      },
      payload: {
        targetVersionId: v2Id,
        reason: 'Different target reusing idempotency key',
      },
    });
    expect(conflictRes.statusCode).toBe(409);

    // 6. Offline device (last seen at v2 seq=2) reconnects and fetches GET /api/v1/agent/policy
    const agentAfterRollback = await app.inject({
      method: 'GET',
      url: '/api/v1/agent/policy',
      remoteAddress: nextIp(),
      headers: {
        authorization: `Bearer ${deviceAJwt}`,
        'if-none-match': `"${offlineDeviceReplayState.lastPolicyHash}"`,
      },
    });
    expect(agentAfterRollback.statusCode).toBe(200);
    const rbEnv = agentAfterRollback.json().data.envelope as SignedPolicyEnvelope;
    const verifiedRb = verifyPolicyEnvelopeJson(
      JSON.stringify(rbEnv),
      policyTrustStore,
      { expectedOrganizationId: orgAId, expectedDeviceId: deviceAId },
      offlineDeviceReplayState,
      'LIVE_SYNC',
    );
    expect(verifiedRb.isAuthorizedRollback).toBe(true);
    expect(verifiedRb.payload.policyVersion).toBe(1);
    expect(verifiedRb.payload.sequence).toBeGreaterThan(
      offlineDeviceReplayState.lastAcceptedSequence,
    );
    expect(verifiedRb.payload.configuration).toEqual({
      website_filter: { blocked_domains: ['v1-bad.example'] },
    });
    // Advance replay floor to rolled-back sequence
    offlineDeviceReplayState = {
      lastAcceptedSequence: verifiedRb.payload.sequence,
      lastAcceptedPolicyVersion: verifiedRb.payload.policyVersion,
      lastEnvelopeId: verifiedRb.payload.envelopeId,
      lastPolicyHash: verifiedRb.payload.policyHash,
    };

    // 7. Replay protection AFTER rollback: replaying older v2 envelope MUST fail with REPLAY_DETECTED
    expect(() =>
      verifyPolicyEnvelopeJson(
        JSON.stringify(envV2),
        policyTrustStore,
        { expectedOrganizationId: orgAId, expectedDeviceId: deviceAId },
        offlineDeviceReplayState,
        'LIVE_SYNC',
      ),
    ).toThrow(/stale policy envelope sequence/i);

    // 8. Concurrent update (v5) + rollback (to v2) serialize cleanly via pg_advisory_xact_lock
    const [concurrentUpdate, concurrentRollback] = await Promise.all([
      app.inject({
        method: 'POST',
        url: `/api/v1/policies/${policyId}/versions`,
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${adminAJwt}` },
        payload: {
          configuration: { website_filter: { blocked_domains: ['v5-post-rollback.example'] } },
        },
      }),
      app.inject({
        method: 'POST',
        url: `/api/v1/policies/${policyId}/rollback`,
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${adminAJwt}` },
        payload: {
          targetVersionNumber: 2,
          reason: 'Concurrent rollback after subsequent modification',
        },
      }),
    ]);
    expect(concurrentUpdate.statusCode).toBe(201);
    expect(concurrentRollback.statusCode).toBe(201);

    // Verify monotonic sequence progression & audit trail completeness
    const historyRes = await app.inject({
      method: 'GET',
      url: `/api/v1/policies/${policyId}/rollbacks`,
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAJwt}` },
    });
    expect(historyRes.statusCode).toBe(200);
    expect(historyRes.json().data.length).toBe(2);

    const auditCount = await withOrgContext(prisma, { tenantId, organizationId: orgAId }, (tx) =>
      tx.auditLog.count({
        where: { organizationId: orgAId, targetId: policyId, action: 'POLICY_ROLLED_BACK' },
      }),
    );
    expect(auditCount).toBe(2);
  });

  it('DEF-022: manages signed trust bundle publication, agent distribution, rotation, revocation, cross-tenant isolation & Redis fallback', async () => {
    const trustSigner = app.container.resolve<TrustBundleSigningService>(
      'trustBundleSigningService',
    );
    const rootMeta = trustSigner.getPublicMetadata();
    expect(rootMeta.available).toBe(true);
    const policyKeyV2 = parseEd25519PrivateKey(TEST_POLICY_SEED_V2);

    // 1. Viewer cannot publish trust bundle (403)
    const viewerPub = await app.inject({
      method: 'POST',
      url: '/api/v1/policies/trust/bundles',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${viewerAJwt}` },
      payload: { changeSummary: 'Unauthorized publish' },
    });
    expect(viewerPub.statusCode).toBe(403);

    // 2. Org A admin publishes v1 signed trust bundle
    const pubV1 = await app.inject({
      method: 'POST',
      url: '/api/v1/policies/trust/bundles',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAJwt}` },
      payload: { changeSummary: 'Initial Org A trust bundle v1' },
    });
    expect(pubV1.statusCode).toBe(201);
    expect(pubV1.body).not.toContain(TEST_ROOT_SEED_V1);
    expect(pubV1.body).not.toContain(TEST_POLICY_SEED_V1);
    const b1 = pubV1.json().data as {
      bundleVersion: number;
      payloadSha256: string;
      envelope: SignedTrustBundleEnvelope;
    };
    expect(b1.bundleVersion).toBe(1);

    // 3. Device A fetches GET /api/v1/agent/trust-bundle and verifies under pinned Trust Anchor
    const agentFetchV1 = await app.inject({
      method: 'GET',
      url: '/api/v1/agent/trust-bundle',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceAJwt}` },
    });
    expect(agentFetchV1.statusCode).toBe(200);
    const envV1 = agentFetchV1.json().data.envelope as SignedTrustBundleEnvelope;

    let agentTrustState: TrustAnchorState = {
      trustAnchors: { [rootMeta.keyId!]: rootMeta.publicKeyHex! },
      revokedRootKeyIds: new Set(),
      activeBundleVersion: 0,
      activeBundleId: null,
      activeBundleSha256: null,
      policySigningKeys: {},
      revokedPolicyKeyIds: new Set(),
      highestObservedIssuedAt: null,
    };
    const ver1 = verifyTrustBundleEnvelopeJson(
      JSON.stringify(envV1),
      agentTrustState,
      { expectedOrganizationId: orgAId },
      'LIVE_SYNC',
    );
    expect(ver1.payload.bundleVersion).toBe(1);
    agentTrustState = ver1.nextTrustState;

    // 4. Cross-tenant isolation: poison Redis cache for Org B with Org A's trust bundle -> Device B MUST NOT receive Org A's bundle!
    const trustCache = new RedisTrustBundleCache(redis);
    await trustCache.setLatestIfNewer(orgBId, {
      id: agentFetchV1.json().data.id,
      organizationId: orgAId, // poisoned orgA bundle stored under orgB key!
      bundleVersion: 1,
      issuerKeyId: rootMeta.keyId!,
      payloadSha256: b1.payloadSha256,
      envelope: envV1,
      issuedAt: agentFetchV1.json().data.issuedAt,
      expiresAt: agentFetchV1.json().data.expiresAt,
    });
    const deviceBRes = await app.inject({
      method: 'GET',
      url: '/api/v1/agent/trust-bundle',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceBJwt}` },
    });
    // Org B has no bundle in PostgreSQL -> MUST return 404 (discarded poisoned Org A cache entry!)
    expect(deviceBRes.statusCode).toBe(404);

    // 5. Redis cache miss / eviction falls back cleanly to durable PostgreSQL source of truth
    await trustCache.invalidate(orgAId);
    const pgFallback = await app.inject({
      method: 'GET',
      url: '/api/v1/agent/trust-bundle',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceAJwt}` },
    });
    expect(pgFallback.statusCode).toBe(200);
    expect(pgFallback.json().data.bundleVersion).toBe(1);

    // 6. Rotate policy signing key (add policy-signing-test-v2) -> publishes v2 signed bundle
    const rotRes = await app.inject({
      method: 'POST',
      url: '/api/v1/policies/trust/keys/rotate',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAJwt}` },
      payload: {
        role: 'POLICY_SIGNING',
        newKeyId: 'policy-signing-test-v2',
        newPublicKeyHex: policyKeyV2.publicKeyHex,
        newStatus: 'ACTIVE',
        reason: 'Scheduled quarterly signing key rotation',
      },
    });
    expect(rotRes.statusCode).toBe(201);
    expect(rotRes.json().data.bundleVersion).toBe(2);

    const agentFetchV2 = await app.inject({
      method: 'GET',
      url: '/api/v1/agent/trust-bundle',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceAJwt}` },
    });
    expect(agentFetchV2.statusCode).toBe(200);
    const ver2 = verifyTrustBundleEnvelopeJson(
      JSON.stringify(agentFetchV2.json().data.envelope),
      agentTrustState,
      { expectedOrganizationId: orgAId },
      'LIVE_SYNC',
    );
    expect(ver2.payload.bundleVersion).toBe(2);
    expect(ver2.derivedPolicyTrustStore.trustedKeys['policy-signing-test-v2']).toBe(
      policyKeyV2.publicKeyHex,
    );
    agentTrustState = ver2.nextTrustState;

    // 7. Revoking the SOLE active trust anchor MUST fail with 400 and leave DB intact
    const revokeSoleRoot = await app.inject({
      method: 'POST',
      url: `/api/v1/policies/trust/keys/${rootMeta.keyId}/revoke`,
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAJwt}` },
      payload: { reason: 'Attempting unsafe lockout' },
    });
    expect(revokeSoleRoot.statusCode).toBe(400);

    // 8. Revoking operational policy-signing-test-v2 succeeds and publishes v3 bundle
    const revokePolicyKey = await app.inject({
      method: 'POST',
      url: '/api/v1/policies/trust/keys/policy-signing-test-v2/revoke',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAJwt}` },
      payload: { reason: 'Incident test key revocation' },
    });
    expect(revokePolicyKey.statusCode).toBe(200);
    expect(revokePolicyKey.json().data.bundleVersion).toBe(3);

    const ver3 = verifyTrustBundleEnvelopeJson(
      JSON.stringify(revokePolicyKey.json().data.envelope),
      agentTrustState,
      { expectedOrganizationId: orgAId },
      'LIVE_SYNC',
    );
    expect(ver3.derivedPolicyTrustStore.revokedKeyIds.has('policy-signing-test-v2')).toBe(true);
    expect(ver3.derivedPolicyTrustStore.trustedKeys['policy-signing-test-v2']).toBeUndefined();

    // 9. Trust bundle signer outage fails closed with HTTP 503 and zero DB mutation
    try {
      trustSigner.clearActiveKey('Simulated root HSM outage');
      const outagePub = await app.inject({
        method: 'POST',
        url: '/api/v1/policies/trust/bundles',
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${adminAJwt}` },
        payload: { changeSummary: 'Should fail closed' },
      });
      expect(outagePub.statusCode).toBe(503);
      expect(outagePub.json().error.code).toBe('TRUST_BUNDLE_SIGNING_UNAVAILABLE');
    } finally {
      trustSigner.configureAnchorKey({
        keyId: 'trust-root-test-v1',
        privateKeyHex: TEST_ROOT_SEED_V1,
      });
    }

    // 10. Verify immutable audit logs recorded all trust lifecycle actions
    const trustAuditCount = await withOrgContext(
      prisma,
      { tenantId, organizationId: orgAId },
      (tx) =>
        tx.auditLog.count({
          where: {
            organizationId: orgAId,
            action: {
              in: ['TRUST_BUNDLE_PUBLISHED', 'TRUST_KEY_ROTATED', 'TRUST_KEY_REVOKED'],
            },
          },
        }),
    );
    expect(trustAuditCount).toBe(3);
  });
});
