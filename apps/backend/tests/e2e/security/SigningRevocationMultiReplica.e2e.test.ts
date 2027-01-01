/**
 * Veyonix Backend — Multi-Replica Signing-Key Revocation, Reconciliation & Observability E2E
 * (Mission VEYONIX-T0M.32)
 *
 * Exercises TWO independent live Fastify `createApp()` replicas (plus a restarted third
 * replica) sharing real PostgreSQL (with `veyonix_runtime` RLS) and real Redis Pub/Sub:
 * - Both replicas pass `/health/live`, `/health/ready` (`checks.signingRevocationSync === 'ok'`).
 * - Revoking `policy-signing-test-v1` in Org A on Replica A publishes over real Redis Pub/Sub
 *   ONLY AFTER commit; Replica B converges via real Pub/Sub + authoritative PostgreSQL RLS lookup.
 * - Cross-tenant isolation (T0M.32 F2): Org B continues receiving valid signed policies on BOTH
 *   Replica A and Replica B even after Org A revokes the shared platform keyId.
 * - Terminal REVOKED invariant (T0M.32 F5): re-revoking returns 409 `TRUST_KEY_ALREADY_REVOKED`
 *   and attempting to reactivate via `POST /bundles` returns 409 `REVOKED_KEY_REUSE_PROHIBITED`.
 * - Restarted Replica C reconstructs authoritative Org A revocation via PostgreSQL RLS on startup
 *   reconciliation while serving Org B cleanly.
 * - Protected `GET /metrics` rejects unauthenticated access (401) and exposes bounded-cardinality
 *   `veyonix_signing_*` metrics to authorized SUPER_ADMIN without leaking org/device/key secrets.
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
import type { SigningRevocationCoordinator } from '@modules/policies/infrastructure/revocation/SigningRevocationCoordinator';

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

async function waitForCondition(
  predicate: () => boolean,
  timeoutMs = 3000,
  stepMs = 15,
): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return true;
    await new Promise<void>((resolve) => {
      const t = setTimeout(resolve, stepMs);
      t.unref();
    });
  }
  return predicate();
}

describe('VEYONIX-T0M.32 — Live Multi-Replica Revocation, RLS Isolation & Observability E2E', () => {
  let replicaA: FastifyInstance;
  let replicaB: FastifyInstance;
  let replicaC: FastifyInstance | null = null;
  let prisma: PrismaClient;
  let ipCounter = 10;
  const nextIp = () => `10.132.0.${ipCounter++}`;

  let tenantId: string;
  let orgAId: string;
  let orgBId: string;
  let adminAId: string;
  let adminAJwt: string;
  let superAdminJwt: string;
  let adminBId: string;
  let deviceAId: string;
  let deviceAJwt: string;
  let deviceBId: string;
  let deviceBJwt: string;

  async function createUserWithRole(params: {
    app: FastifyInstance;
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
        firstName: 'T0M32',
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

    const isSuperAdminRole = params.roleName === 'SUPER_ADMIN';
    let role = await prisma.role.findFirst({
      where: {
        organizationId: isSuperAdminRole ? null : params.orgId,
        name: params.roleName,
        deletedAt: null,
      },
    });
    if (!role) {
      role = await prisma.role.create({
        data: {
          name: params.roleName,
          description: `${params.roleName} T0M32 test role`,
          isSystem: isSuperAdminRole,
          organizationId: isSuperAdminRole ? null : params.orgId,
        },
      });
    }

    for (const key of params.permissionKeys) {
      let perm = await prisma.permission.findUnique({ where: { key } });
      if (!perm) {
        perm = await prisma.permission.create({
          data: { key, description: key },
        });
      }
      await prisma.rolePermission.upsert({
        where: { roleId_permissionId: { roleId: role.id, permissionId: perm.id } },
        update: {},
        create: { roleId: role.id, permissionId: perm.id },
      });
    }

    await prisma.userRole.create({
      data: {
        membershipId: membership.id,
        roleId: role.id,
      },
    });

    const session = await prisma.session.create({
      data: {
        userId: user.id,
        organizationId: params.orgId,
        ipAddress: '127.0.0.1',
        browser: 't0m32-e2e',
        expiresAt: new Date(Date.now() + 3_600_000),
      },
    });

    const sessionCache = params.app.container.resolve<RedisSessionCache>('sessionCache');
    await sessionCache.setSessionValid(session.id, user.id, 3600);

    const jwtService = params.app.container.resolve<JwtTokenService>('jwtTokenService');
    const accessToken = jwtService.generateAccessToken({
      sub: user.id,
      email: user.email,
      orgId: params.orgId,
      role: params.roleName,
      sessionId: session.id,
    });

    return { userId: user.id, accessToken };
  }

  async function enrollAndAuthDevice(
    app: FastifyInstance,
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
    replicaA = await createApp();
    await replicaA.ready();
    replicaB = await createApp();
    await replicaB.ready();

    prisma = getE2eAdminPrisma();
    const suffix = Date.now();
    const tenant = await prisma.tenant.create({
      data: { name: 'T0M32 MultiReplica Tenant', slug: `t0m32-tenant-${suffix}` },
    });
    tenantId = tenant.id;

    const orgA = await prisma.organization.create({
      data: {
        tenantId,
        name: 'T0M32 Org A',
        slug: `t0m32-org-a-${suffix}`,
        type: 'ENTERPRISE',
        productEdition: 'ENTERPRISE',
      },
    });
    orgAId = orgA.id;

    const orgB = await prisma.organization.create({
      data: {
        tenantId,
        name: 'T0M32 Org B',
        slug: `t0m32-org-b-${suffix}`,
        type: 'ENTERPRISE',
        productEdition: 'EDUCATION',
      },
    });
    orgBId = orgB.id;

    const adminA = await createUserWithRole({
      app: replicaA,
      email: `t0m32-admin-a-${suffix}@veyonix.test`,
      orgId: orgAId,
      roleName: 'ORG_ADMIN',
      permissionKeys: ['policies.read', 'policies.manage', 'devices.read', 'devices.manage'],
    });
    adminAId = adminA.userId;
    adminAJwt = adminA.accessToken;

    const superAdmin = await createUserWithRole({
      app: replicaA,
      email: `t0m32-superadmin-${suffix}@veyonix.test`,
      orgId: orgAId,
      roleName: 'SUPER_ADMIN',
      permissionKeys: ['policies.read', 'policies.manage'],
    });
    superAdminJwt = superAdmin.accessToken;

    const adminB = await createUserWithRole({
      app: replicaA,
      email: `t0m32-admin-b-${suffix}@veyonix.test`,
      orgId: orgBId,
      roleName: 'ORG_ADMIN',
      permissionKeys: ['policies.read', 'policies.manage'],
    });
    adminBId = adminB.userId;

    const devA = await enrollAndAuthDevice(replicaA, orgAId, adminAId, 'T0M32-WIN11-ORGA');
    deviceAId = devA.deviceId;
    deviceAJwt = devA.accessToken;

    const devB = await enrollAndAuthDevice(replicaA, orgBId, adminBId, 'T0M32-WIN11-ORGB');
    deviceBId = devB.deviceId;
    deviceBJwt = devB.accessToken;

    // Seed compiled policies for Device A (Org A) and Device B (Org B)
    await withOrgContext(prisma, { tenantId, organizationId: orgAId }, async (tx) => {
      await tx.compiledPolicy.create({
        data: {
          tenantId,
          organizationId: orgAId,
          deviceId: deviceAId,
          version: 1,
          effectivePolicyVersion: 1,
          policyHash: 'a'.repeat(64),
          payloadSha256: 'a'.repeat(64),
          configuration: { website_filter: { blocked_domains: ['org-a.example'] } },
        },
      });
    });
    await withOrgContext(prisma, { tenantId, organizationId: orgBId }, async (tx) => {
      await tx.compiledPolicy.create({
        data: {
          tenantId,
          organizationId: orgBId,
          deviceId: deviceBId,
          version: 1,
          effectivePolicyVersion: 1,
          policyHash: 'b'.repeat(64),
          payloadSha256: 'b'.repeat(64),
          configuration: { website_filter: { blocked_domains: ['org-b.example'] } },
        },
      });
    });
  });

  afterAll(async () => {
    await Promise.allSettled([
      replicaC ? replicaC.close() : Promise.resolve(),
      replicaB ? replicaB.close() : Promise.resolve(),
      replicaA ? replicaA.close() : Promise.resolve(),
    ]);
  });

  it('propagates Org A key revocation from Replica A to Replica B via real Redis + PostgreSQL RLS, isolates Org B, reconciles restarted Replica C, and serves bounded /metrics', async () => {
    // 1. Both replicas report healthy readiness including signingRevocationSync
    const readyA = await replicaA.inject({ method: 'GET', url: '/health/ready' });
    const readyB = await replicaB.inject({ method: 'GET', url: '/health/ready' });
    expect(readyA.statusCode).toBe(200);
    expect(readyB.statusCode).toBe(200);
    expect(readyA.json().checks.signingRevocationSync).toBe('ok');
    expect(readyB.json().checks.signingRevocationSync).toBe('ok');

    // 2. Before revocation, BOTH replicas deliver signed policies to Device A (Org A) and Device B (Org B)
    const preAOnB = await replicaB.inject({
      method: 'GET',
      url: '/api/v1/agent/policy',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceAJwt}` },
    });
    expect(preAOnB.statusCode).toBe(200);
    expect(preAOnB.json().data.envelope.keyId).toBe('policy-signing-test-v1');

    const preBOnB = await replicaB.inject({
      method: 'GET',
      url: '/api/v1/agent/policy',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceBJwt}` },
    });
    expect(preBOnB.statusCode).toBe(200);

    // 3. Org A publishes initial trust bundle v1 (seeding policy-signing-test-v1) on Replica A
    const pubRes = await replicaA.inject({
      method: 'POST',
      url: '/api/v1/policies/trust/bundles',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAJwt}` },
      payload: { changeSummary: 'T0M32 initial Org A bundle' },
    });
    expect(pubRes.statusCode).toBe(201);

    // 4. Org A revokes policy-signing-test-v1 on Replica A -> commits & publishes over real Redis!
    const revRes = await replicaA.inject({
      method: 'POST',
      url: '/api/v1/policies/trust/keys/policy-signing-test-v1/revoke',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAJwt}` },
      payload: { reason: 'T0M32 multi-replica revocation propagation test' },
    });
    expect(revRes.statusCode).toBe(200);
    expect(revRes.json().data.revocationPropagation).toBe('PUBLISHED');

    // 5. Replica B MUST converge via real Redis Pub/Sub + real PostgreSQL RLS well below 15s staleness ceiling
    const coordB = replicaB.container.resolve<SigningRevocationCoordinator>(
      'signingRevocationCoordinator',
    );
    const converged = await waitForCondition(
      () => coordB.isRevokedInMemory(orgAId, 'POLICY_SIGNING', 'policy-signing-test-v1'),
      3000,
    );
    expect(converged).toBe(true);

    // 6. BOTH Replica A and Replica B now refuse signing for Org A Device A (503 POLICY_SIGNING_UNAVAILABLE)
    const postAOnA = await replicaA.inject({
      method: 'GET',
      url: '/api/v1/agent/policy',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceAJwt}` },
    });
    expect(postAOnA.statusCode).toBe(503);
    expect(postAOnA.json().error.code).toBe('POLICY_SIGNING_UNAVAILABLE');

    const postAOnB = await replicaB.inject({
      method: 'GET',
      url: '/api/v1/agent/policy',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceAJwt}` },
    });
    expect(postAOnB.statusCode).toBe(503);
    expect(postAOnB.json().error.code).toBe('POLICY_SIGNING_UNAVAILABLE');

    // 7. Cross-tenant isolation (F2): Org B Device B STILL succeeds on BOTH Replica A and Replica B!
    const postBOnA = await replicaA.inject({
      method: 'GET',
      url: '/api/v1/agent/policy',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceBJwt}` },
    });
    expect(postBOnA.statusCode).toBe(200);
    expect(postBOnA.json().data.envelope.keyId).toBe('policy-signing-test-v1');

    const postBOnB = await replicaB.inject({
      method: 'GET',
      url: '/api/v1/agent/policy',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceBJwt}` },
    });
    expect(postBOnB.statusCode).toBe(200);

    // 8. Terminal REVOKED invariant on live PostgreSQL: re-revoke -> 409, reactivate -> 409
    const reRevoke = await replicaA.inject({
      method: 'POST',
      url: '/api/v1/policies/trust/keys/policy-signing-test-v1/revoke',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAJwt}` },
      payload: { reason: 'Duplicate revoke attempt' },
    });
    expect(reRevoke.statusCode).toBe(409);
    expect(reRevoke.json().error.code).toBe('TRUST_KEY_ALREADY_REVOKED');

    const reactivate = await replicaA.inject({
      method: 'POST',
      url: '/api/v1/policies/trust/bundles',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAJwt}` },
      payload: {
        policySigningKeys: [
          {
            keyId: 'policy-signing-test-v1',
            publicKeyHex: 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
            status: 'ACTIVE',
          },
        ],
        changeSummary: 'Must reject reactivating revoked key',
      },
    });
    expect(reactivate.statusCode).toBe(409);
    expect(reactivate.json().error.code).toBe('REVOKED_KEY_REUSE_PROHIBITED');

    // 9. Fresh restarted Replica C reconstructs Org A revocation lazily from real PostgreSQL RLS
    replicaC = await createApp();
    await replicaC.ready();
    const postAOnC = await replicaC.inject({
      method: 'GET',
      url: '/api/v1/agent/policy',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceAJwt}` },
    });
    expect(postAOnC.statusCode).toBe(503);
    const postBOnC = await replicaC.inject({
      method: 'GET',
      url: '/api/v1/agent/policy',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceBJwt}` },
    });
    expect(postBOnC.statusCode).toBe(200);

    // 10. Protected /metrics rejects unauthenticated callers (401) and serves bounded signing metrics to SUPER_ADMIN
    const unauthMetrics = await replicaA.inject({
      method: 'GET',
      url: '/metrics',
      remoteAddress: nextIp(),
    });
    expect(unauthMetrics.statusCode).toBe(401);

    const authMetrics = await replicaA.inject({
      method: 'GET',
      url: '/metrics',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${superAdminJwt}` },
    });
    expect(authMetrics.statusCode).toBe(200);
    expect(authMetrics.body).toContain('veyonix_signing_operations_total');
    expect(authMetrics.body).toContain('veyonix_signing_duration_seconds');
    expect(authMetrics.body).toContain('veyonix_signing_provider_up');
    expect(authMetrics.body).toContain('veyonix_signing_revocation_events_total');
    expect(authMetrics.body).toContain('veyonix_signing_reconciliation_total');
    expect(authMetrics.body).toContain('veyonix_signing_revocation_sync_staleness_seconds');
    expect(authMetrics.body).not.toContain(orgAId);
    expect(authMetrics.body).not.toContain(deviceAId);
  });
});
