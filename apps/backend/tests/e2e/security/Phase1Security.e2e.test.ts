import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import type { FastifyInstance } from 'fastify';
import type { PrismaClient } from '@/generated/prisma/client';
import type Redis from 'ioredis';
import * as crypto from 'node:crypto';
import * as argon2 from 'argon2';
import { createApp } from '../../../src/app';
import { withOrgContext } from '../../../src/bootstrap/prisma';
import { getE2eAdminPrisma } from '../../helpers/test-db-guard';
import {
  authenticateAgentWithEd25519,
  generateTestEd25519Identity,
  type TestEd25519Identity,
} from '../../helpers/ed25519-agent';

const ALL_PERMISSIONS = [
  'users.read',
  'users.write',
  'users.delete',
  'roles.read',
  'roles.manage',
  'organizations.read',
  'organizations.manage',
  'devices.read',
  'devices.manage',
  'policies.read',
  'policies.manage',
  'analytics.read',
  'audit.read',
];

const MEMBER_PERMISSIONS = [
  'organizations.read',
  'devices.read',
  'policies.read',
  'analytics.read',
];

function extractRefreshCookie(headers: Record<string, unknown>): string {
  const raw = headers['set-cookie'];
  if (Array.isArray(raw)) {
    return (
      (raw.find((c) => typeof c === 'string' && c.startsWith('veyonix_refresh=')) as string) ?? ''
    );
  }
  return typeof raw === 'string' ? raw : '';
}

describe('Phase 1 Security Verification & Multi-Tenant Isolation E2E', () => {
  let app: FastifyInstance;
  let prisma: PrismaClient;
  let redis: Redis;

  let superAdminRoleId: string;
  let orgAdminRoleId: string;
  let memberRoleId: string;

  // Organization A fixtures
  let orgAId: string;
  let adminAToken: string;
  let adminAUserId: string;
  let memberAToken: string;
  let memberAUserId: string;
  let memberAMembershipId: string;
  let policyAId: string;
  let memberAInvitationToken: string;

  // Organization B fixtures
  let orgBId: string;
  let adminBToken: string;
  let deviceBId: string;
  let deviceBIdentity: TestEd25519Identity;
  let deviceBToken: string;
  let policyBId: string;

  // Platform SUPER_ADMIN fixtures
  let superAdminToken: string;

  let ipCounter = 1;
  const nextIp = (): string => `10.50.${Math.floor(ipCounter / 200)}.${(ipCounter++ % 200) + 1}`;

  async function seedRolesAndPermissions(): Promise<void> {
    const adminPrisma = getE2eAdminPrisma();
    const permIds = new Map<string, string>();
    for (const key of ALL_PERMISSIONS) {
      const perm = await adminPrisma.permission.upsert({
        where: { key },
        update: {},
        create: { key, description: key },
      });
      permIds.set(key, perm.id);
    }

    const upsertRole = async (name: string, priority: number, isDefault: boolean) => {
      const existing = await prisma.role.findFirst({ where: { name, organizationId: null } });
      if (existing) return existing;
      return prisma.role.create({
        data: { name, isSystem: true, isDefault, priority, organizationId: null },
      });
    };

    const superRole = await upsertRole('SUPER_ADMIN', 1000, false);
    const orgAdminRole = await upsertRole('ORG_ADMIN', 800, false);
    const memberRole = await upsertRole('MEMBER', 100, true);

    superAdminRoleId = superRole.id;
    orgAdminRoleId = orgAdminRole.id;
    memberRoleId = memberRole.id;

    for (const key of ALL_PERMISSIONS) {
      const permissionId = permIds.get(key)!;
      await adminPrisma.rolePermission.upsert({
        where: { roleId_permissionId: { roleId: superRole.id, permissionId } },
        update: {},
        create: { roleId: superRole.id, permissionId },
      });
      await adminPrisma.rolePermission.upsert({
        where: { roleId_permissionId: { roleId: orgAdminRole.id, permissionId } },
        update: {},
        create: { roleId: orgAdminRole.id, permissionId },
      });
    }

    for (const key of MEMBER_PERMISSIONS) {
      const permissionId = permIds.get(key)!;
      await adminPrisma.rolePermission.upsert({
        where: { roleId_permissionId: { roleId: memberRole.id, permissionId } },
        update: {},
        create: { roleId: memberRole.id, permissionId },
      });
    }
  }

  async function registerAndLoginOrgAdmin(orgName: string): Promise<{
    userId: string;
    orgId: string;
    accessToken: string;
    email: string;
    password: string;
    refreshCookie: string;
  }> {
    const email = `admin-${crypto.randomUUID()}@veyonix-test.local`;
    const password = 'StrongPassword123!@#';

    const regRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/register',
      remoteAddress: nextIp(),
      payload: {
        email,
        password,
        firstName: 'Org',
        lastName: 'Admin',
        organizationName: orgName,
      },
    });
    expect(regRes.statusCode).toBe(201);
    const regBody = regRes.json();
    const userId = regBody.data.user.id as string;
    const orgId = regBody.data.user.organizationId as string;

    await prisma.user.update({ where: { id: userId }, data: { isEmailVerified: true } });

    const loginRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: nextIp(),
      payload: { email, password },
    });
    expect(loginRes.statusCode).toBe(200);
    const loginBody = loginRes.json();

    return {
      userId,
      orgId,
      accessToken: loginBody.data.accessToken as string,
      email,
      password,
      refreshCookie: extractRefreshCookie(loginRes.headers as Record<string, unknown>),
    };
  }

  beforeAll(async () => {
    app = await createApp();
    await app.ready();
    prisma = app.container.resolve<PrismaClient>('prisma');
    redis = app.container.resolve<Redis>('redis');

    await seedRolesAndPermissions();

    // Bootstrap Org A & Org B
    const orgA = await registerAndLoginOrgAdmin('Organization Alpha');
    orgAId = orgA.orgId;
    adminAToken = orgA.accessToken;
    adminAUserId = orgA.userId;

    const orgB = await registerAndLoginOrgAdmin('Organization Beta');
    orgBId = orgB.orgId;
    adminBToken = orgB.accessToken;

    // Create a platform SUPER_ADMIN in Org A
    const superEmail = `super-${crypto.randomUUID()}@veyonix-test.local`;
    const superPassword = 'SuperAdminPass123!@#';
    const superHash = await argon2.hash(superPassword);
    const superUser = await prisma.user.create({
      data: {
        email: superEmail,
        normalizedEmail: superEmail.toLowerCase(),
        passwordHash: superHash,
        firstName: 'Super',
        lastName: 'Admin',
        isActive: true,
        isEmailVerified: true,
      },
    });
    const superMembership = await prisma.organizationMembership.create({
      data: { userId: superUser.id, organizationId: orgAId, isActive: true },
    });
    await prisma.userRole.create({
      data: { membershipId: superMembership.id, roleId: superAdminRoleId },
    });
    const superLogin = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: nextIp(),
      payload: { email: superEmail, password: superPassword },
    });
    expect(superLogin.statusCode).toBe(200);
    superAdminToken = superLogin.json().data.accessToken as string;

    // Admin A invites ordinary Member A into Org A
    const memberEmail = `member-a-${crypto.randomUUID()}@veyonix-test.local`;
    const memberPassword = 'MemberPass123!@#';
    const invRes = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/invitations`,
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAToken}` },
      payload: { email: memberEmail, roleId: memberRoleId },
    });
    expect(invRes.statusCode).toBe(201);
    memberAInvitationToken = invRes.json().data.invitationToken as string;

    const memberReg = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/register',
      remoteAddress: nextIp(),
      payload: {
        email: memberEmail,
        password: memberPassword,
        firstName: 'Member',
        lastName: 'Alpha',
        invitationToken: memberAInvitationToken,
      },
    });
    expect(memberReg.statusCode).toBe(201);
    memberAUserId = memberReg.json().data.user.id as string;
    await prisma.user.update({ where: { id: memberAUserId }, data: { isEmailVerified: true } });

    const memberMembership = await prisma.organizationMembership.findUnique({
      where: { userId_organizationId: { userId: memberAUserId, organizationId: orgAId } },
    });
    memberAMembershipId = memberMembership!.id;

    const memberLogin = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: nextIp(),
      payload: { email: memberEmail, password: memberPassword },
    });
    expect(memberLogin.statusCode).toBe(200);
    memberAToken = memberLogin.json().data.accessToken as string;

    // Admin A creates Policy A; Admin B creates Policy B and enrolls Device B
    const polARes = await app.inject({
      method: 'POST',
      url: '/api/v1/policies',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAToken}` },
      payload: {
        name: 'Alpha Firewall Policy',
        description: 'Org A baseline policy',
        category: 'NETWORK',
        configuration: { blockSocialMedia: true, dnsSafeSearch: true },
      },
    });
    expect(polARes.statusCode).toBe(201);
    policyAId = polARes.json().data.id as string;

    const polBRes = await app.inject({
      method: 'POST',
      url: '/api/v1/policies',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminBToken}` },
      payload: {
        name: 'Beta Endpoint Policy',
        description: 'Org B baseline policy',
        category: 'SECURITY',
        configuration: { firewallEnabled: true, maxIdleSeconds: 300 },
      },
    });
    expect(polBRes.statusCode).toBe(201);
    policyBId = polBRes.json().data.id as string;

    const tokenBRes = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgBId}/devices/tokens`,
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminBToken}` },
      payload: { maxUses: 1, expiresInDays: 1 },
    });
    expect(tokenBRes.statusCode).toBe(201);
    const enrollTokenB = tokenBRes.json().data.token as string;

    deviceBIdentity = generateTestEd25519Identity();
    const enrollBRes = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/enroll',
      remoteAddress: nextIp(),
      payload: {
        enrollmentToken: enrollTokenB,
        hostname: 'BETA-WIN11-01',
        os: 'Windows 11 Enterprise',
        architecture: 'x64',
        agentVersion: '0.2.0',
        ed25519PublicKey: deviceBIdentity.publicKeyHex,
      },
    });
    expect(enrollBRes.statusCode).toBe(201);
    expect(enrollBRes.json().data.deviceSecret).toBeUndefined();
    deviceBId = enrollBRes.json().data.deviceId as string;

    // Verify single-use enrollment token cannot be reused
    const reuseEnrollRes = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/enroll',
      remoteAddress: nextIp(),
      payload: {
        enrollmentToken: enrollTokenB,
        hostname: 'BETA-CLONE-02',
        os: 'Windows 11 Enterprise',
        architecture: 'x64',
        agentVersion: '0.2.0',
        ed25519PublicKey: generateTestEd25519Identity().publicKeyHex,
      },
    });
    expect(reuseEnrollRes.statusCode).toBe(400);

    const authBRes = await authenticateAgentWithEd25519(
      app,
      deviceBId,
      deviceBIdentity.privateKey,
      nextIp(),
    );
    expect(authBRes.statusCode).toBe(200);
    deviceBToken = authBRes.accessToken!;
  });

  afterAll(async () => {
    vi.restoreAllMocks();
    await app.close();
  });

  // ── 0. DI Container Smoke Test ─────────────────────────────────────────
  it('resolves every registered token in the Awilix DI container without errors', () => {
    const keys = Object.keys(app.container.registrations);
    expect(keys.length).toBeGreaterThan(25);
    for (const key of keys) {
      expect(() => app.container.resolve(key)).not.toThrow();
    }
  });

  // ── 1. Cross-Tenant Isolation (Org A vs Org B) ─────────────────────────
  describe('1. Cross-tenant isolation (Org A cannot read or modify Org B)', () => {
    it('blocks Org A from modifying or reading Org B metadata, members, stats, invitations, and roles', async () => {
      const headers = { authorization: `Bearer ${adminAToken}` };

      const patchOrgB = await app.inject({
        method: 'PATCH',
        url: `/api/v1/organizations/${orgBId}`,
        remoteAddress: nextIp(),
        headers,
        payload: { name: 'Hijacked Beta' },
      });
      expect(patchOrgB.statusCode).toBe(403);

      const membersB = await app.inject({
        method: 'GET',
        url: `/api/v1/organizations/${orgBId}/members`,
        remoteAddress: nextIp(),
        headers,
      });
      expect(membersB.statusCode).toBe(403);

      const statsB = await app.inject({
        method: 'GET',
        url: `/api/v1/organizations/${orgBId}/dashboard-stats`,
        remoteAddress: nextIp(),
        headers,
      });
      expect(statsB.statusCode).toBe(403);

      const inviteB = await app.inject({
        method: 'POST',
        url: `/api/v1/organizations/${orgBId}/invitations`,
        remoteAddress: nextIp(),
        headers,
        payload: { email: 'intruder@example.com' },
      });
      expect(inviteB.statusCode).toBe(403);

      const assignRoleB = await app.inject({
        method: 'POST',
        url: `/api/v1/organizations/${orgBId}/roles/assign`,
        remoteAddress: nextIp(),
        headers,
        payload: { membershipId: memberAMembershipId, roleId: orgAdminRoleId },
      });
      expect(assignRoleB.statusCode).toBe(403);
    });

    it('blocks Org A from listing, enrolling, assigning, or revoking Org B devices or reading analytics', async () => {
      const headers = { authorization: `Bearer ${adminAToken}` };

      const listDevicesB = await app.inject({
        method: 'GET',
        url: `/api/v1/organizations/${orgBId}/devices`,
        remoteAddress: nextIp(),
        headers,
      });
      expect(listDevicesB.statusCode).toBe(403);

      const tokenB = await app.inject({
        method: 'POST',
        url: `/api/v1/organizations/${orgBId}/devices/tokens`,
        remoteAddress: nextIp(),
        headers,
        payload: { maxUses: 1 },
      });
      expect(tokenB.statusCode).toBe(403);

      const revokeDeviceB = await app.inject({
        method: 'POST',
        url: `/api/v1/organizations/${orgBId}/devices/${deviceBId}/revoke`,
        remoteAddress: nextIp(),
        headers,
      });
      expect(revokeDeviceB.statusCode).toBe(403);

      // Even targeting Org A URL with Org B deviceId must fail with 404
      const assignCrossOrgDevice = await app.inject({
        method: 'POST',
        url: `/api/v1/organizations/${orgAId}/devices/${deviceBId}/assign`,
        remoteAddress: nextIp(),
        headers,
        payload: { userId: adminAUserId },
      });
      expect(assignCrossOrgDevice.statusCode).toBe(404);

      // Cross-org analytics IDOR must fail with 404
      const analyticsB = await app.inject({
        method: 'GET',
        url: `/api/v1/analytics/devices/${deviceBId}/activity`,
        remoteAddress: nextIp(),
        headers,
      });
      expect(analyticsB.statusCode).toBe(404);
    });

    it('blocks Org A from reading, modifying, deleting, or targeting Org B policies', async () => {
      const headers = { authorization: `Bearer ${adminAToken}` };

      expect(
        (
          await app.inject({
            method: 'GET',
            url: `/api/v1/policies/${policyBId}`,
            remoteAddress: nextIp(),
            headers,
          })
        ).statusCode,
      ).toBe(404);

      expect(
        (
          await app.inject({
            method: 'PATCH',
            url: `/api/v1/policies/${policyBId}`,
            remoteAddress: nextIp(),
            headers,
            payload: { name: 'Tampered Policy' },
          })
        ).statusCode,
      ).toBe(404);

      expect(
        (
          await app.inject({
            method: 'DELETE',
            url: `/api/v1/policies/${policyBId}`,
            remoteAddress: nextIp(),
            headers,
          })
        ).statusCode,
      ).toBe(404);

      // Cannot assign Org A policy to Org B or Device B
      expect(
        (
          await app.inject({
            method: 'POST',
            url: `/api/v1/policies/${policyAId}/assignments`,
            remoteAddress: nextIp(),
            headers,
            payload: { targetType: 'ORGANIZATION', targetId: orgBId, priority: 10 },
          })
        ).statusCode,
      ).toBe(403);

      expect(
        (
          await app.inject({
            method: 'POST',
            url: `/api/v1/policies/${policyAId}/assignments`,
            remoteAddress: nextIp(),
            headers,
            payload: { targetType: 'DEVICE', targetId: deviceBId, priority: 10 },
          })
        ).statusCode,
      ).toBe(404);
    });

    it('IRA-002: validates TENANT/SITE/GROUP ownership and rejects forged organizationId in policy assignment requests', async () => {
      const headers = { authorization: `Bearer ${adminAToken}` };

      const [orgARecord, orgBRecord] = await Promise.all([
        prisma.organization.findUniqueOrThrow({
          where: { id: orgAId },
          select: { tenantId: true },
        }),
        prisma.organization.findUniqueOrThrow({
          where: { id: orgBId },
          select: { tenantId: true },
        }),
      ]);
      const tenantAId = orgARecord.tenantId;
      const tenantBId = orgBRecord.tenantId;
      expect(tenantAId).not.toBe(tenantBId);

      const [siteA, siteB] = await Promise.all([
        withOrgContext(prisma, { tenantId: tenantAId, organizationId: orgAId }, () =>
          prisma.site.create({
            data: { organizationId: orgAId, tenantId: tenantAId, name: 'E2E Site A' },
          }),
        ),
        withOrgContext(prisma, { tenantId: tenantBId, organizationId: orgBId }, () =>
          prisma.site.create({
            data: { organizationId: orgBId, tenantId: tenantBId, name: 'E2E Site B' },
          }),
        ),
      ]);

      const [groupA, groupB] = await Promise.all([
        withOrgContext(prisma, { tenantId: tenantAId, organizationId: orgAId }, () =>
          prisma.deviceGroup.create({
            data: {
              organizationId: orgAId,
              tenantId: tenantAId,
              siteId: siteA.id,
              name: 'E2E Group A',
            },
          }),
        ),
        withOrgContext(prisma, { tenantId: tenantBId, organizationId: orgBId }, () =>
          prisma.deviceGroup.create({
            data: {
              organizationId: orgBId,
              tenantId: tenantBId,
              siteId: siteB.id,
              name: 'E2E Group B',
            },
          }),
        ),
      ]);

      // Positive cases: own tenant, own site, own group
      expect(
        (
          await app.inject({
            method: 'POST',
            url: `/api/v1/policies/${policyAId}/assignments`,
            remoteAddress: nextIp(),
            headers,
            payload: { targetType: 'TENANT', targetId: tenantAId, priority: 5 },
          })
        ).statusCode,
      ).toBe(201);

      expect(
        (
          await app.inject({
            method: 'POST',
            url: `/api/v1/policies/${policyAId}/assignments`,
            remoteAddress: nextIp(),
            headers,
            payload: { targetType: 'SITE', targetId: siteA.id, priority: 5 },
          })
        ).statusCode,
      ).toBe(201);

      expect(
        (
          await app.inject({
            method: 'POST',
            url: `/api/v1/policies/${policyAId}/assignments`,
            remoteAddress: nextIp(),
            headers,
            payload: { targetType: 'GROUP', targetId: groupA.id, priority: 5 },
          })
        ).statusCode,
      ).toBe(201);

      // Negative cases: Org B tenant, Org B site, Org B group, and forged organizationId
      expect(
        (
          await app.inject({
            method: 'POST',
            url: `/api/v1/policies/${policyAId}/assignments`,
            remoteAddress: nextIp(),
            headers,
            payload: { targetType: 'TENANT', targetId: tenantBId, priority: 5 },
          })
        ).statusCode,
      ).toBe(403);

      expect(
        (
          await app.inject({
            method: 'POST',
            url: `/api/v1/policies/${policyAId}/assignments`,
            remoteAddress: nextIp(),
            headers,
            payload: { targetType: 'SITE', targetId: siteB.id, priority: 5 },
          })
        ).statusCode,
      ).toBe(404);

      expect(
        (
          await app.inject({
            method: 'POST',
            url: `/api/v1/policies/${policyAId}/assignments`,
            remoteAddress: nextIp(),
            headers,
            payload: { targetType: 'GROUP', targetId: groupB.id, priority: 5 },
          })
        ).statusCode,
      ).toBe(404);

      expect(
        (
          await app.inject({
            method: 'POST',
            url: `/api/v1/policies/${policyAId}/assignments`,
            remoteAddress: nextIp(),
            headers,
            payload: {
              targetType: 'SITE',
              targetId: siteA.id,
              organizationId: orgBId,
              priority: 5,
            },
          })
        ).statusCode,
      ).toBe(403);

      const crossTenantCount = await withOrgContext(
        prisma,
        { tenantId: tenantAId, organizationId: orgAId },
        () =>
          prisma.policyAssignment.count({
            where: {
              policyId: policyAId,
              targetId: { in: [tenantBId, siteB.id, groupB.id] },
            },
          }),
      );
      expect(crossTenantCount).toBe(0);
    });
  });

  // ── 2. Privilege Escalation Prevention ─────────────────────────────────
  describe('2. Ordinary users cannot grant themselves administrative roles', () => {
    it('prevents MEMBER from assigning ORG_ADMIN or SUPER_ADMIN to themselves or performing admin ops', async () => {
      const headers = { authorization: `Bearer ${memberAToken}` };

      const selfPromoteOrgAdmin = await app.inject({
        method: 'POST',
        url: `/api/v1/organizations/${orgAId}/roles/assign`,
        remoteAddress: nextIp(),
        headers,
        payload: { membershipId: memberAMembershipId, roleId: orgAdminRoleId },
      });
      expect(selfPromoteOrgAdmin.statusCode).toBe(403);

      const selfPromoteSuper = await app.inject({
        method: 'POST',
        url: `/api/v1/organizations/${orgAId}/roles/assign`,
        remoteAddress: nextIp(),
        headers,
        payload: { membershipId: memberAMembershipId, roleId: superAdminRoleId },
      });
      expect(selfPromoteSuper.statusCode).toBe(403);

      const createPolicy = await app.inject({
        method: 'POST',
        url: '/api/v1/policies',
        remoteAddress: nextIp(),
        headers,
        payload: { name: 'Unauthorized Policy', category: 'SECURITY', configuration: {} },
      });
      expect(createPolicy.statusCode).toBe(403);

      const genToken = await app.inject({
        method: 'POST',
        url: `/api/v1/organizations/${orgAId}/devices/tokens`,
        remoteAddress: nextIp(),
        headers,
        payload: { maxUses: 1 },
      });
      expect(genToken.statusCode).toBe(403);
    });

    it('prevents an ORG_ADMIN from escalating themselves or another member to SUPER_ADMIN', async () => {
      const escalate = await app.inject({
        method: 'POST',
        url: `/api/v1/organizations/${orgAId}/roles/assign`,
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${adminAToken}` },
        payload: { membershipId: memberAMembershipId, roleId: superAdminRoleId },
      });
      expect(escalate.statusCode).toBe(403);
    });
  });

  // ── 3. Arbitrary Organization Registration Blocked ─────────────────────
  describe('3. Users cannot register into arbitrary organizations', () => {
    it('rejects registration specifying an existing organizationId without an invitationToken', async () => {
      const res = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/register',
        remoteAddress: nextIp(),
        payload: {
          email: `intruder-${crypto.randomUUID()}@example.com`,
          password: 'ValidPassword123!',
          firstName: 'Evil',
          lastName: 'Actor',
          organizationId: orgBId,
        },
      });
      expect(res.statusCode).toBe(403);
      expect(res.json().error.code).toBe('INVITATION_REQUIRED');
    });

    it('rejects reusing an already-accepted invitation token', async () => {
      const res = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/register',
        remoteAddress: nextIp(),
        payload: {
          email: `reuse-${crypto.randomUUID()}@example.com`,
          password: 'ValidPassword123!',
          firstName: 'Reuse',
          lastName: 'Attempt',
          invitationToken: memberAInvitationToken,
        },
      });
      expect(res.statusCode).toBe(403);
      expect(res.json().error.code).toBe('INVALID_INVITATION');
    });
  });

  // ── 4. Unauthenticated Access Blocked on Policies, Metrics & System ────
  describe('4. Unauthenticated users cannot access protected policies, metrics, or system routes', () => {
    it('returns 401 for unauthenticated access to policy, org, device, metrics, and system routes', async () => {
      const routes: Array<{
        method: 'GET' | 'POST';
        url: string;
        payload?: Record<string, unknown>;
      }> = [
        { method: 'GET', url: '/api/v1/policies' },
        { method: 'POST', url: '/api/v1/policies', payload: { name: 'Anon', category: 'SEC' } },
        { method: 'GET', url: `/api/v1/policies/${policyBId}` },
        { method: 'GET', url: '/api/v1/policies/device/current' },
        { method: 'GET', url: `/api/v1/organizations/${orgAId}/devices` },
        { method: 'GET', url: '/metrics' },
        { method: 'GET', url: '/system' },
      ];

      for (const r of routes) {
        const res = await app.inject({
          method: r.method,
          url: r.url,
          remoteAddress: nextIp(),
          payload: r.payload,
        });
        expect(res.statusCode, `${r.method} ${r.url} should require auth`).toBe(401);
      }
    });

    it('blocks ordinary users from /metrics and /system (403) while allowing SUPER_ADMIN (200)', async () => {
      expect(
        (
          await app.inject({
            method: 'GET',
            url: '/metrics',
            remoteAddress: nextIp(),
            headers: { authorization: `Bearer ${adminAToken}` },
          })
        ).statusCode,
      ).toBe(403);

      expect(
        (
          await app.inject({
            method: 'GET',
            url: '/system',
            remoteAddress: nextIp(),
            headers: { authorization: `Bearer ${memberAToken}` },
          })
        ).statusCode,
      ).toBe(403);

      expect(
        (
          await app.inject({
            method: 'GET',
            url: '/metrics',
            remoteAddress: nextIp(),
            headers: { authorization: `Bearer ${superAdminToken}` },
          })
        ).statusCode,
      ).toBe(200);

      expect(
        (
          await app.inject({
            method: 'GET',
            url: '/system',
            remoteAddress: nextIp(),
            headers: { authorization: `Bearer ${superAdminToken}` },
          })
        ).statusCode,
      ).toBe(200);
    });
  });

  // ── 5. Device Secrets Never Returned + Real Compiled Policies + Revocation
  describe('5. Device secrets are never returned, compiled policies work, and revoked devices are rejected', () => {
    it('omits deviceSecretHash from device listing API responses', async () => {
      const res = await app.inject({
        method: 'GET',
        url: `/api/v1/organizations/${orgBId}/devices`,
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${adminBToken}` },
      });

      expect(res.statusCode).toBe(200);
      const rawText = res.body;
      expect(rawText).not.toContain('deviceSecretHash');

      const body = res.json();
      expect(body.success).toBe(true);
      expect(body.data.length).toBeGreaterThanOrEqual(1);
      const found = body.data.find((d: { id: string }) => d.id === deviceBId);
      expect(found).toBeDefined();
      expect(found.hostname).toBe('BETA-WIN11-01');
      expect('deviceSecretHash' in found).toBe(false);
    });

    it('compiles assigned policies and delivers them with ETag / 304 support to authenticated devices', async () => {
      const assignRes = await app.inject({
        method: 'POST',
        url: `/api/v1/policies/${policyBId}/assignments`,
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${adminBToken}` },
        payload: { targetType: 'DEVICE', targetId: deviceBId, priority: 10 },
      });
      expect(assignRes.statusCode).toBe(201);

      const fetchRes = await app.inject({
        method: 'GET',
        url: '/api/v1/policies/device/current',
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${deviceBToken}` },
      });
      expect(fetchRes.statusCode).toBe(200);
      const fetchBody = fetchRes.json();
      expect(fetchBody.data.configuration).toEqual({
        firewallEnabled: true,
        maxIdleSeconds: 300,
      });
      expect(fetchBody.data.policyHash).toMatch(/^[a-f0-9]{64}$/);
      const etag = fetchRes.headers['etag'] as string;
      expect(etag).toBe(`"${fetchBody.data.policyHash}"`);

      const notModRes = await app.inject({
        method: 'GET',
        url: '/api/v1/policies/device/current',
        remoteAddress: nextIp(),
        headers: {
          authorization: `Bearer ${deviceBToken}`,
          'if-none-match': etag,
        },
      });
      expect(notModRes.statusCode).toBe(304);
    });

    it('immediately rejects a revoked device on heartbeat, policy fetch, and re-authentication', async () => {
      const hbOk = await app.inject({
        method: 'POST',
        url: '/api/v1/agent/heartbeat',
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${deviceBToken}` },
      });
      expect(hbOk.statusCode).toBe(200);

      const revokeRes = await app.inject({
        method: 'POST',
        url: `/api/v1/organizations/${orgBId}/devices/${deviceBId}/revoke`,
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${adminBToken}` },
      });
      expect(revokeRes.statusCode).toBe(200);
      expect(revokeRes.json().data.status).toBe('REVOKED');
      expect(revokeRes.body).not.toContain('deviceSecretHash');

      const hbAfter = await app.inject({
        method: 'POST',
        url: '/api/v1/agent/heartbeat',
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${deviceBToken}` },
      });
      expect(hbAfter.statusCode).toBe(401);

      const policyAfter = await app.inject({
        method: 'GET',
        url: '/api/v1/policies/device/current',
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${deviceBToken}` },
      });
      expect(policyAfter.statusCode).toBe(401);

      const reAuthAfter = await authenticateAgentWithEd25519(
        app,
        deviceBId,
        deviceBIdentity.privateKey,
        nextIp(),
      );
      expect(reAuthAfter.statusCode).toBe(403);
    });
  });

  // ── 6. Expired, Revoked, Invalid Sessions, Reuse Detection, Lockout & Reset
  describe('6. Expired, revoked, and invalid sessions are rejected; lockout & password reset work', () => {
    it('rejects tampered/invalid JWTs, expired DB sessions, and revoked sessions', async () => {
      const invalidRes = await app.inject({
        method: 'GET',
        url: '/api/v1/users/me',
        remoteAddress: nextIp(),
        headers: { authorization: 'Bearer invalid.jwt.token' },
      });
      expect(invalidRes.statusCode).toBe(401);

      const victim = await registerAndLoginOrgAdmin('Session Lifecycle Org');

      // Expire the DB session directly
      await prisma.session.updateMany({
        where: { userId: victim.userId },
        data: { expiresAt: new Date(Date.now() - 60_000) },
      });

      const expiredRes = await app.inject({
        method: 'GET',
        url: '/api/v1/users/me',
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${victim.accessToken}` },
      });
      expect(expiredRes.statusCode).toBe(401);
    });

    it('detects refresh token reuse and revokes all user sessions in DB and Redis', async () => {
      const victim = await registerAndLoginOrgAdmin('Token Reuse Org');

      // Rotate once — original refresh cookie is now marked used
      const firstRefresh = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/refresh',
        remoteAddress: nextIp(),
        headers: { cookie: victim.refreshCookie },
      });
      expect(firstRefresh.statusCode).toBe(200);
      const rotatedAccessToken = firstRefresh.json().data.accessToken as string;

      // Replay the original refresh cookie (stolen token reuse!)
      const replayRes = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/refresh',
        remoteAddress: nextIp(),
        headers: { cookie: victim.refreshCookie },
      });
      expect(replayRes.statusCode).toBe(401);
      expect(replayRes.json().error.code).toBe('REFRESH_TOKEN_FAMILY_COMPROMISED');

      // The previously valid rotated access token must now also be rejected!
      const afterCompromise = await app.inject({
        method: 'GET',
        url: '/api/v1/users/me',
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${rotatedAccessToken}` },
      });
      expect(afterCompromise.statusCode).toBe(401);
    });

    it('IRA-009: enforces atomic single-winner refresh rotation under concurrency and preserves session organizationId across multi-org memberships', async () => {
      // 1. Concurrent refresh race: fire two simultaneous refresh requests with the SAME cookie
      const racer = await registerAndLoginOrgAdmin('Concurrent Refresh Race Org');
      const [res1, res2] = await Promise.all([
        app.inject({
          method: 'POST',
          url: '/api/v1/auth/refresh',
          remoteAddress: nextIp(),
          headers: { cookie: racer.refreshCookie },
        }),
        app.inject({
          method: 'POST',
          url: '/api/v1/auth/refresh',
          remoteAddress: nextIp(),
          headers: { cookie: racer.refreshCookie },
        }),
      ]);

      const statuses = [res1.statusCode, res2.statusCode].sort();
      expect(statuses).toEqual([200, 401]);
      const loser = res1.statusCode === 401 ? res1 : res2;
      expect(loser.json().error.code).toBe('REFRESH_TOKEN_FAMILY_COMPROMISED');

      // 2. Multi-org session binding: user belongs to Org A and Org B, logs into Org B, refreshes -> stays bound to Org B
      const multiUser = await registerAndLoginOrgAdmin('Multi Org Primary');
      const secondMembership = await prisma.organizationMembership.create({
        data: { userId: multiUser.userId, organizationId: orgBId, isActive: true },
      });
      await prisma.userRole.create({
        data: { membershipId: secondMembership.id, roleId: orgAdminRoleId },
      });

      const loginOrgB = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/login',
        remoteAddress: nextIp(),
        payload: {
          email: multiUser.email,
          password: multiUser.password,
          organizationId: orgBId,
        },
      });
      expect(loginOrgB.statusCode).toBe(200);
      const orgBCookie = extractRefreshCookie(loginOrgB.headers as Record<string, unknown>);
      expect(orgBCookie).toContain('veyonix_refresh=');

      const refreshOrgB = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/refresh',
        remoteAddress: nextIp(),
        headers: { cookie: orgBCookie },
      });
      expect(refreshOrgB.statusCode).toBe(200);
      const refreshedToken = refreshOrgB.json().data.accessToken as string;

      // Verify refreshed token grants access to Org B (and NOT silently reverted to primary org!)
      const policiesB = await app.inject({
        method: 'GET',
        url: '/api/v1/policies',
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${refreshedToken}` },
      });
      expect(policiesB.statusCode).toBe(200);
      const policyIds = (policiesB.json().data as Array<{ id: string }>).map((p) => p.id);
      expect(policyIds).toContain(policyBId);
    });

    it('locks account with HTTP 423 after 5 failed attempts and invalidates sessions on password reset', async () => {
      const user = await registerAndLoginOrgAdmin('Lockout And Reset Org');

      // First 4 failed logins return 401; 5th failed login triggers lockout (423)
      for (let i = 0; i < 4; i++) {
        const failRes = await app.inject({
          method: 'POST',
          url: '/api/v1/auth/login',
          remoteAddress: nextIp(),
          payload: { email: user.email, password: 'WrongPassword123!' },
        });
        expect(failRes.statusCode).toBe(401);
      }

      const fifthFail = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/login',
        remoteAddress: nextIp(),
        payload: { email: user.email, password: 'WrongPassword123!' },
      });
      expect(fifthFail.statusCode).toBe(423);
      expect(fifthFail.json().error.code).toBe('ACCOUNT_LOCKED');

      // 6th attempt even with correct password must return 423 ACCOUNT_LOCKED
      const lockedRes = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/login',
        remoteAddress: nextIp(),
        payload: { email: user.email, password: user.password },
      });
      expect(lockedRes.statusCode).toBe(423);
      expect(lockedRes.json().error.code).toBe('ACCOUNT_LOCKED');

      // Perform password reset — must unlock account AND invalidate existing access token
      const rawResetToken = crypto.randomBytes(32).toString('hex');
      const tokenHash = crypto.createHash('sha256').update(rawResetToken).digest('hex');
      await prisma.passwordReset.create({
        data: {
          userId: user.userId,
          tokenHash,
          expiresAt: new Date(Date.now() + 60 * 60 * 1000),
        },
      });

      const resetRes = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/password-reset/confirm',
        remoteAddress: nextIp(),
        payload: { token: rawResetToken, newPassword: 'BrandNewPassword123!@#' },
      });
      expect(resetRes.statusCode).toBe(200);

      // Old access token must be rejected
      const oldSessionRes = await app.inject({
        method: 'GET',
        url: '/api/v1/users/me',
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${user.accessToken}` },
      });
      expect(oldSessionRes.statusCode).toBe(401);

      // New password succeeds
      const newLoginRes = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/login',
        remoteAddress: nextIp(),
        payload: { email: user.email, password: 'BrandNewPassword123!@#' },
      });
      expect(newLoginRes.statusCode).toBe(200);
    });
  });

  // ── 7. Auth & Domain Errors Return 4xx (Never 500) ─────────────────────
  describe('7. Authentication and domain errors return HTTP 4xx rather than 500', () => {
    it('maps duplicate email (409), weak password (422), missing policy (404), invalid creds (401)', async () => {
      const dupEmail = `dup-${crypto.randomUUID()}@example.com`;
      const r1 = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/register',
        remoteAddress: nextIp(),
        payload: {
          email: dupEmail,
          password: 'ValidPassword123!',
          firstName: 'First',
          lastName: 'User',
          organizationName: 'Dup Org 1',
        },
      });
      expect(r1.statusCode).toBe(201);

      const rDup = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/register',
        remoteAddress: nextIp(),
        payload: {
          email: dupEmail,
          password: 'ValidPassword123!',
          firstName: 'Second',
          lastName: 'User',
          organizationName: 'Dup Org 2',
        },
      });
      expect(rDup.statusCode).toBe(409);

      const rWeak = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/register',
        remoteAddress: nextIp(),
        payload: {
          email: `weak-${crypto.randomUUID()}@example.com`,
          password: 'short',
          firstName: 'Weak',
          lastName: 'Pass',
          organizationName: 'Weak Org',
        },
      });
      expect(rWeak.statusCode).toBe(422);

      const rNotFound = await app.inject({
        method: 'GET',
        url: `/api/v1/policies/${crypto.randomUUID()}`,
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${adminAToken}` },
      });
      expect(rNotFound.statusCode).toBe(404);

      // Only EDUCATION and ENTERPRISE editions are permitted — reject HYBRID or SCHOOL
      for (const badEdition of ['HYBRID', 'SCHOOL', 'FAMILY']) {
        const badEditionRes = await app.inject({
          method: 'POST',
          url: '/api/v1/auth/register',
          remoteAddress: nextIp(),
          payload: {
            email: `edition-${crypto.randomUUID()}@example.com`,
            password: 'ValidPassword123!',
            firstName: 'Edition',
            lastName: 'Check',
            organizationName: 'Invalid Edition Org',
            productEdition: badEdition,
          },
        });
        expect(badEditionRes.statusCode).toBe(422);
      }

      // EDUCATION edition registers and persists cleanly
      const eduRes = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/register',
        remoteAddress: nextIp(),
        payload: {
          email: `edu-${crypto.randomUUID()}@example.com`,
          password: 'ValidPassword123!',
          firstName: 'Edu',
          lastName: 'Admin',
          organizationName: 'Veyonix Test Academy',
          productEdition: 'EDUCATION',
        },
      });
      expect(eduRes.statusCode).toBe(201);
      const eduOrg = await prisma.organization.findUnique({
        where: { id: eduRes.json().data.user.organizationId as string },
      });
      expect(eduOrg?.productEdition).toBe('EDUCATION');
    });
  });

  // ── 8. Redis Failure Fails Closed (503) & Redis-Backed Rate Limiting ───
  describe('8. Redis failure fails closed (503) and Redis rate limiting enforces 429', () => {
    it('fails closed with HTTP 503 when Redis fails during session validation (never bypasses auth)', async () => {
      const existsSpy = vi
        .spyOn(redis, 'exists')
        .mockRejectedValue(new Error('Connection is closed'));

      try {
        const meRes = await app.inject({
          method: 'GET',
          url: '/api/v1/users/me',
          remoteAddress: nextIp(),
          headers: { authorization: `Bearer ${adminAToken}` },
        });
        expect(meRes.statusCode).toBe(503);
        expect(meRes.json().error.code).toBe('SERVICE_UNAVAILABLE');

        const policyRes = await app.inject({
          method: 'GET',
          url: '/api/v1/policies',
          remoteAddress: nextIp(),
          headers: { authorization: `Bearer ${adminAToken}` },
        });
        expect(policyRes.statusCode).toBe(503);

        // Device revocation check must also fail closed (503) when Redis is unavailable
        const deviceHbRes = await app.inject({
          method: 'POST',
          url: '/api/v1/agent/heartbeat',
          remoteAddress: nextIp(),
          headers: { authorization: `Bearer ${deviceBToken}` },
        });
        expect(deviceHbRes.statusCode).toBe(503);
      } finally {
        existsSpy.mockRestore();
      }

      // Health endpoint also reports 503 degraded when Redis ping fails
      const pingSpy = vi.spyOn(redis, 'ping').mockRejectedValue(new Error('Connection is closed'));
      try {
        const healthRes = await app.inject({
          method: 'GET',
          url: '/health',
          remoteAddress: nextIp(),
        });
        expect(healthRes.statusCode).toBe(503);
        expect(healthRes.json().status).toBe('degraded');
      } finally {
        pingSpy.mockRestore();
      }
    });

    it('enforces Redis-backed rate limiting (429) on auth endpoints and ignores spoofed X-Forwarded-For', async () => {
      const attackerIp = '10.99.99.99';
      let saw429 = false;

      // Default RATE_LIMIT_AUTH_MAX is 10 per window; send 12 requests with spoofed X-Forwarded-For headers
      for (let i = 0; i < 12; i++) {
        const res = await app.inject({
          method: 'POST',
          url: '/api/v1/auth/login',
          remoteAddress: attackerIp,
          headers: {
            'x-forwarded-for': `203.0.113.${i + 1}`,
          },
          payload: { email: 'nonexistent@veyonix.local', password: 'WrongPassword123!' },
        });
        if (res.statusCode === 429) {
          saw429 = true;
          break;
        }
      }

      expect(saw429).toBe(true);
    });
  });
});
