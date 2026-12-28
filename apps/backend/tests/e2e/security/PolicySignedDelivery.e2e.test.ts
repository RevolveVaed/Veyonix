/**
 * Veyonix Backend — Signed Policy Delivery End-to-End Security Tests
 * (Mission VEYONIX-T0M.8)
 *
 * Exercises live Fastify + PostgreSQL RLS + Redis + PolicySigningService:
 * - Both `GET /api/v1/agent/policy` and `GET /api/v1/policies/device/current` emit
 *   valid Ed25519 `VEYONIX-POLICY-ENVELOPE-V1` signed envelopes.
 * - Cross-organization isolation: Org B device cannot receive Org A policy (DB RLS + Redis cache guard).
 * - Signing service unavailable fails CLOSED with HTTP 503 `POLICY_SIGNING_UNAVAILABLE` (never unsigned).
 * - Key rotation from key-v1 to key-v2 verifies cleanly under pinned trust store.
 * - Private signing material never leaks in API responses.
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
  verifyPolicyEnvelopeJson,
  type PolicyTrustStore,
} from '@modules/policies/infrastructure/crypto/PolicyEnvelopeCrypto';
import type { PolicySigningService } from '@modules/policies/infrastructure/crypto/PolicySigningService';
import { RedisPolicyCache } from '@modules/policies/infrastructure/redis/RedisPolicyCache';
import type { SignedPolicyEnvelope } from '@veyonix/shared-types';

const TEST_SEED_V1 = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
const TEST_SEED_V2 = '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb';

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

describe('VEYONIX-T0M.8 — Signed Policy Delivery E2E Security', () => {
  let app: FastifyInstance;
  let prisma: PrismaClient;
  let redis: Redis;
  let ipCounter = 10;
  const nextIp = () => `10.88.0.${ipCounter++}`;

  let tenantId: string;
  let adminUserId: string;
  let orgAId: string;
  let orgBId: string;
  let deviceAId: string;
  let deviceBId: string;
  let deviceAJwt: string;
  let deviceBJwt: string;

  async function enrollAndAuthDevice(
    orgId: string,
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
          createdBy: adminUserId,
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

    const tenant = await prisma.tenant.create({
      data: { name: 'T0M8 Signed Policy Tenant', slug: `t0m8-tenant-${Date.now()}` },
    });
    tenantId = tenant.id;

    const adminEmail = `t0m8-admin-${Date.now()}@veyonix.test`;
    const adminUser = await prisma.user.create({
      data: {
        email: adminEmail,
        normalizedEmail: adminEmail.toLowerCase(),
        passwordHash: 'not-used-for-password-login',
        firstName: 'T0M8',
        lastName: 'Admin',
        isActive: true,
        isEmailVerified: true,
      },
    });
    adminUserId = adminUser.id;

    const orgA = await prisma.organization.create({
      data: {
        tenantId,
        name: 'T0M8 Org A',
        slug: `t0m8-org-a-${Date.now()}`,
        type: 'ENTERPRISE',
        productEdition: 'ENTERPRISE',
      },
    });
    orgAId = orgA.id;

    const orgB = await prisma.organization.create({
      data: {
        tenantId,
        name: 'T0M8 Org B',
        slug: `t0m8-org-b-${Date.now()}`,
        type: 'ENTERPRISE',
        productEdition: 'EDUCATION',
      },
    });
    orgBId = orgB.id;

    const devA = await enrollAndAuthDevice(orgAId, 'T0M8-WIN11-ORGA');
    deviceAId = devA.deviceId;
    deviceAJwt = devA.accessToken;

    const devB = await enrollAndAuthDevice(orgBId, 'T0M8-WIN11-ORGB');
    deviceBId = devB.deviceId;
    deviceBJwt = devB.accessToken;

    // Seed compiled policy for Device A in Org A
    await withOrgContext(prisma, { tenantId, organizationId: orgAId }, async (tx) => {
      await tx.compiledPolicy.create({
        data: {
          tenantId,
          organizationId: orgAId,
          deviceId: deviceAId,
          version: 1,
          policyHash: 'a'.repeat(64),
          payloadSha256: 'a'.repeat(64),
          configuration: {
            website_filter: { blocked_domains: ['org-a-blocked.example'] },
          },
        },
      });
    });
  });

  afterAll(async () => {
    // Restore active test signing key before shutdown in case a test modified it
    const signingSvc = app.container.resolve<PolicySigningService>('policySigningService');
    signingSvc.configureKey({
      keyId: 'policy-signing-test-v1',
      privateKeyHex: TEST_SEED_V1,
    });
    await app.close();
  });

  it('delivers valid Ed25519-signed policy envelopes on both agent policy endpoints with zero private key leakage', async () => {
    const signingSvc = app.container.resolve<PolicySigningService>('policySigningService');
    const pubMeta = signingSvc.getPublicMetadata();
    expect(pubMeta.available).toBe(true);
    expect(pubMeta.keyId).toBe('policy-signing-test-v1');
    expect(pubMeta.publicKeyHex).toBeTruthy();

    const trustStore: PolicyTrustStore = {
      trustedKeys: { [pubMeta.keyId!]: pubMeta.publicKeyHex! },
      revokedKeyIds: new Set(),
    };

    // 1. Primary agent endpoint: GET /api/v1/agent/policy
    const res1 = await app.inject({
      method: 'GET',
      url: '/api/v1/agent/policy',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceAJwt}` },
    });
    expect(res1.statusCode).toBe(200);
    expect(res1.body).not.toContain(TEST_SEED_V1);

    const body1 = res1.json().data as {
      version: number;
      hash: string;
      modules: Record<string, unknown>;
      envelope: SignedPolicyEnvelope;
    };
    expect(body1.version).toBe(1);
    expect(body1.envelope).toBeDefined();

    const verified1 = verifyPolicyEnvelopeJson(
      JSON.stringify(body1.envelope),
      trustStore,
      { expectedOrganizationId: orgAId, expectedDeviceId: deviceAId },
      null,
      'LIVE_SYNC',
    );
    expect(verified1.payload.organizationId).toBe(orgAId);
    expect(verified1.payload.deviceId).toBe(deviceAId);
    expect(verified1.payload.policyHash).toBe(body1.hash);
    expect(verified1.payload.configuration).toEqual({
      website_filter: { blocked_domains: ['org-a-blocked.example'] },
    });

    // 2. Secondary agent policy endpoint: GET /api/v1/policies/device/current
    const res2 = await app.inject({
      method: 'GET',
      url: '/api/v1/policies/device/current',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceAJwt}` },
    });
    expect(res2.statusCode).toBe(200);
    expect(res2.body).not.toContain(TEST_SEED_V1);
    const body2 = res2.json().data as { envelope: SignedPolicyEnvelope };
    const verified2 = verifyPolicyEnvelopeJson(
      JSON.stringify(body2.envelope),
      trustStore,
      { expectedOrganizationId: orgAId, expectedDeviceId: deviceAId },
      null,
      'LIVE_SYNC',
    );
    expect(verified2.payload.organizationId).toBe(orgAId);
    expect(verified2.payload.deviceId).toBe(deviceAId);

    // 3. Cross-organization isolation: Device B cannot receive Org A policy even if Redis cache is poisoned
    const cache = new RedisPolicyCache(redis);
    const orgACompiled = await withOrgContext(prisma, { tenantId, organizationId: orgAId }, () =>
      prisma.compiledPolicy.findFirstOrThrow({ where: { deviceId: deviceAId } }),
    );
    // Simulate a poisoned cache entry storing Org A's policy under Device B's cache key
    await cache.setCompiledPolicy(deviceBId, orgACompiled);

    const resB = await app.inject({
      method: 'GET',
      url: '/api/v1/agent/policy',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceBJwt}` },
    });
    expect(resB.statusCode).toBe(200);
    const bodyB = resB.json().data as {
      version: number;
      modules: Record<string, unknown>;
      envelope: SignedPolicyEnvelope;
    };
    // Cache rejected cross-org record -> Device B receives only its own empty baseline bound to Org B
    expect(bodyB.version).toBe(0);
    expect(bodyB.modules).toEqual({});
    const verifiedB = verifyPolicyEnvelopeJson(
      JSON.stringify(bodyB.envelope),
      trustStore,
      { expectedOrganizationId: orgBId, expectedDeviceId: deviceBId },
      null,
      'LIVE_SYNC',
    );
    expect(verifiedB.payload.organizationId).toBe(orgBId);
    expect(verifiedB.payload.deviceId).toBe(deviceBId);

    // Verification of Device A's envelope against Device B's audience MUST fail
    expect(() =>
      verifyPolicyEnvelopeJson(
        JSON.stringify(body1.envelope),
        trustStore,
        { expectedOrganizationId: orgBId, expectedDeviceId: deviceBId },
        null,
        'LIVE_SYNC',
      ),
    ).toThrow(/organizationId/i);
  });

  it('fails closed with HTTP 503 when signing key is unavailable and succeeds after key rotation to key-v2', async () => {
    const signingSvc = app.container.resolve<PolicySigningService>('policySigningService');

    try {
      // Simulate signing service outage -> MUST return HTTP 503 (never unsigned fallback)
      signingSvc.clearActiveKey('Simulated HSM/KMS outage');

      const out1 = await app.inject({
        method: 'GET',
        url: '/api/v1/agent/policy',
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${deviceAJwt}` },
      });
      expect(out1.statusCode).toBe(503);
      expect(out1.json().error.code).toBe('POLICY_SIGNING_UNAVAILABLE');

      const out2 = await app.inject({
        method: 'GET',
        url: '/api/v1/policies/device/current',
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${deviceAJwt}` },
      });
      expect(out2.statusCode).toBe(503);
      expect(out2.json().error.code).toBe('POLICY_SIGNING_UNAVAILABLE');

      // Rotate to key-v2 and verify signed delivery immediately resumes under key-v2
      signingSvc.configureKey({
        keyId: 'policy-signing-test-v2',
        privateKeyHex: TEST_SEED_V2,
      });
      const v2Meta = signingSvc.getPublicMetadata();
      expect(v2Meta.keyId).toBe('policy-signing-test-v2');

      const resRotated = await app.inject({
        method: 'GET',
        url: '/api/v1/agent/policy',
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${deviceAJwt}` },
      });
      expect(resRotated.statusCode).toBe(200);
      const envRotated = resRotated.json().data.envelope as SignedPolicyEnvelope;
      expect(envRotated.keyId).toBe('policy-signing-test-v2');

      const trustStoreV2: PolicyTrustStore = {
        trustedKeys: { 'policy-signing-test-v2': v2Meta.publicKeyHex! },
        revokedKeyIds: new Set(),
      };
      const verified = verifyPolicyEnvelopeJson(
        JSON.stringify(envRotated),
        trustStoreV2,
        { expectedOrganizationId: orgAId, expectedDeviceId: deviceAId },
        null,
        'LIVE_SYNC',
      );
      expect(verified.keyId).toBe('policy-signing-test-v2');
    } finally {
      signingSvc.configureKey({
        keyId: 'policy-signing-test-v1',
        privateKeyHex: TEST_SEED_V1,
      });
    }
  });
});
