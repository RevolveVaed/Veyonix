import * as crypto from 'node:crypto';
import * as argon2 from 'argon2';
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import type { FastifyInstance } from 'fastify';
import type Redis from 'ioredis';
import type { PrismaClient } from '@/generated/prisma/client';
import { createApp } from '@/app';
import { withOrgContext } from '@/bootstrap/prisma';
import { getE2eAdminPrisma } from '../../helpers/test-db-guard';
import {
  authenticateAgentWithEd25519,
  generateTestEd25519Identity,
} from '../../helpers/ed25519-agent';

const FULL_PERMS = [
  'users.read',
  'users.write',
  'roles.read',
  'roles.manage',
  'organizations.read',
  'organizations.manage',
  'sites.read',
  'sites.manage',
  'groups.read',
  'groups.manage',
  'devices.read',
  'devices.manage',
  'commands.execute',
  'policies.read',
  'policies.manage',
  'analytics.read',
  'audit.read',
  'privacy.read',
  'privacy.export',
  'privacy.erase',
  'privacy.retention.manage',
];

describe('Tier 0K — Adversarial Security & Multi-Tenant Hardening E2E', () => {
  let app: FastifyInstance;
  let prisma: PrismaClient;
  let redis: Redis;

  let tenantId: string;
  let orgAId: string;
  let orgBId: string;
  let site1Id: string;
  let site2Id: string;
  let group1Id: string;
  let group2Id: string;
  let device1Id: string;
  let device1Token: string;
  let revokedDeviceId: string;

  let orgAdminAToken: string;
  let orgAdminAUserId: string;
  let site1AdminToken: string;
  let site1AdminUserId: string;
  let supportOpToken: string;
  let noAuditUserToken: string;
  let lowPrivRoleManagerToken: string;
  let orgBUserId: string;

  let orgAdminRoleId: string;
  let siteAdminRoleId: string;
  let supportOpRoleId: string;
  let noAuditRoleId: string;
  let lowPrivRoleManagerRoleId: string;
  let siteDenyRoleId: string;
  let groupDenyRoleId: string;

  let ipCounter = 30;
  const nextIp = (): string => `10.99.0.${ipCounter++}`;

  async function ensureRole(name: string, perms: string[], priority: number): Promise<string> {
    const adminPrisma = getE2eAdminPrisma();
    let role = await prisma.role.findFirst({ where: { name, organizationId: null } });
    if (!role) {
      role = await prisma.role.create({
        data: { name, isSystem: true, isDefault: false, priority, organizationId: null },
      });
    }
    for (const key of perms) {
      const p = await adminPrisma.permission.upsert({
        where: { key },
        update: {},
        create: { key, description: key },
      });
      await adminPrisma.rolePermission.upsert({
        where: { roleId_permissionId: { roleId: role.id, permissionId: p.id } },
        update: {},
        create: { roleId: role.id, permissionId: p.id },
      });
    }
    return role.id;
  }

  async function createVerifiedUserAndLogin(input: {
    email: string;
    orgId: string;
    legacyRoleId?: string;
  }): Promise<{ userId: string; accessToken: string }> {
    const password = 'Tier0K!StrongPassword2026';
    const hash = await argon2.hash(password, {
      type: argon2.argon2id,
      memoryCost: 16384,
      timeCost: 2,
      parallelism: 1,
    });
    const user = await prisma.user.create({
      data: {
        email: input.email,
        normalizedEmail: input.email.toLowerCase(),
        passwordHash: hash,
        firstName: 'Tier0K',
        lastName: 'Tester',
        isActive: true,
        isEmailVerified: true,
      },
    });
    const membership = await prisma.organizationMembership.create({
      data: { userId: user.id, organizationId: input.orgId, isActive: true },
    });
    if (input.legacyRoleId) {
      await prisma.userRole.create({
        data: { membershipId: membership.id, roleId: input.legacyRoleId },
      });
    }
    const loginRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: nextIp(),
      payload: { email: input.email, password },
    });
    expect(loginRes.statusCode).toBe(200);
    return {
      userId: user.id,
      accessToken: loginRes.json().data.accessToken as string,
    };
  }

  beforeAll(async () => {
    app = await createApp();
    prisma = app.container.resolve<PrismaClient>('prisma');
    redis = app.container.resolve<Redis>('redis');

    orgAdminRoleId = await ensureRole('ORG_ADMIN', FULL_PERMS, 800);
    siteAdminRoleId = await ensureRole(
      'SITE_ADMIN',
      [
        'organizations.read',
        'sites.read',
        'groups.read',
        'devices.read',
        'devices.manage',
        'policies.read',
        'policies.manage',
      ],
      500,
    );
    supportOpRoleId = await ensureRole(
      'SUPPORT_OPERATOR',
      ['organizations.read', 'devices.read', 'commands.execute'],
      300,
    );
    noAuditRoleId = await ensureRole(
      'DEVICE_VIEWER_NO_AUDIT',
      ['organizations.read', 'devices.read'],
      200,
    );
    lowPrivRoleManagerRoleId = await ensureRole(
      'DELEGATED_ROLE_MGR',
      ['organizations.read', 'roles.read', 'roles.manage', 'users.read'],
      400,
    );
    siteDenyRoleId = await ensureRole('SITE_READ_DENY_ROLE', ['sites.read', 'devices.read'], 100);
    groupDenyRoleId = await ensureRole('GROUP_READ_DENY_ROLE', ['groups.read'], 100);

    const tenant = await prisma.tenant.create({
      data: { name: 'Tier0K Tenant', slug: `t0k-t-${crypto.randomUUID().slice(0, 8)}` },
    });
    tenantId = tenant.id;
    const orgA = await prisma.organization.create({
      data: {
        tenantId,
        name: 'Tier0K Org A',
        slug: `t0k-orga-${crypto.randomUUID().slice(0, 8)}`,
        type: 'ENTERPRISE',
        productEdition: 'ENTERPRISE',
      },
    });
    orgAId = orgA.id;
    const orgB = await prisma.organization.create({
      data: {
        tenantId,
        name: 'Tier0K Org B',
        slug: `t0k-orgb-${crypto.randomUUID().slice(0, 8)}`,
        type: 'SCHOOL',
        productEdition: 'EDUCATION',
      },
    });
    orgBId = orgB.id;

    const orgAdmin = await createVerifiedUserAndLogin({
      email: `org-admin-${crypto.randomUUID().slice(0, 6)}@t0k.test`,
      orgId: orgAId,
      legacyRoleId: orgAdminRoleId,
    });
    orgAdminAToken = orgAdmin.accessToken;
    orgAdminAUserId = orgAdmin.userId;

    const orgBUser = await createVerifiedUserAndLogin({
      email: `orgb-user-${crypto.randomUUID().slice(0, 6)}@t0k.test`,
      orgId: orgBId,
      legacyRoleId: noAuditRoleId,
    });
    orgBUserId = orgBUser.userId;

    // Create 2 sites and 2 groups in Org A
    const s1 = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/sites`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      remoteAddress: nextIp(),
      payload: { name: 'Site Alpha', timezone: 'UTC' },
    });
    expect(s1.statusCode).toBe(201);
    site1Id = s1.json().data.id as string;

    const s2 = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/sites`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      remoteAddress: nextIp(),
      payload: { name: 'Site Beta', timezone: 'UTC' },
    });
    expect(s2.statusCode).toBe(201);
    site2Id = s2.json().data.id as string;

    const g1 = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/groups`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      remoteAddress: nextIp(),
      payload: { name: 'Group One', siteId: site1Id },
    });
    expect(g1.statusCode).toBe(201);
    group1Id = g1.json().data.id as string;

    const g2 = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/groups`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      remoteAddress: nextIp(),
      payload: { name: 'Group Two', siteId: site2Id },
    });
    expect(g2.statusCode).toBe(201);
    group2Id = g2.json().data.id as string;

    // Site 1 Admin
    const site1Admin = await createVerifiedUserAndLogin({
      email: `site1-admin-${crypto.randomUUID().slice(0, 6)}@t0k.test`,
      orgId: orgAId,
    });
    site1AdminUserId = site1Admin.userId;
    site1AdminToken = site1Admin.accessToken;
    const grantSite1 = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/scoped-roles`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      remoteAddress: nextIp(),
      payload: {
        userId: site1AdminUserId,
        roleId: siteAdminRoleId,
        scopeType: 'SITE',
        scopeId: site1Id,
        effect: 'ALLOW',
      },
    });
    expect(grantSite1.statusCode).toBe(201);

    // Support operator with commands.execute ONLY (no devices.manage)
    const supOp = await createVerifiedUserAndLogin({
      email: `support-op-${crypto.randomUUID().slice(0, 6)}@t0k.test`,
      orgId: orgAId,
      legacyRoleId: supportOpRoleId,
    });
    supportOpToken = supOp.accessToken;

    // User without audit.read
    const noAudit = await createVerifiedUserAndLogin({
      email: `no-audit-${crypto.randomUUID().slice(0, 6)}@t0k.test`,
      orgId: orgAId,
      legacyRoleId: noAuditRoleId,
    });
    noAuditUserToken = noAudit.accessToken;

    // Delegated role manager with lower priority (400 < ORG_ADMIN 800)
    const lowRoleMgr = await createVerifiedUserAndLogin({
      email: `role-mgr-${crypto.randomUUID().slice(0, 6)}@t0k.test`,
      orgId: orgAId,
      legacyRoleId: lowPrivRoleManagerRoleId,
    });
    lowPrivRoleManagerToken = lowRoleMgr.accessToken;

    // Enroll Active Device 1 on Site 1 + Revoked Device 2
    const tok1 = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/devices/tokens`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      remoteAddress: nextIp(),
      payload: { maxUses: 2, siteId: site1Id },
    });
    expect(tok1.statusCode).toBe(201);
    const enrollmentToken = tok1.json().data.token as string;

    const id1 = generateTestEd25519Identity();
    const enroll1 = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/enroll',
      remoteAddress: nextIp(),
      payload: {
        enrollmentToken,
        hostname: 'T0K-ACTIVE-WIN11',
        os: 'windows',
        osVersion: '11.0',
        architecture: 'x86_64',
        agentVersion: '0.2.0',
        ed25519PublicKey: id1.publicKeyHex,
      },
    });
    expect(enroll1.statusCode).toBe(201);
    device1Id = enroll1.json().data.deviceId as string;
    const auth1 = await authenticateAgentWithEd25519(app, device1Id, id1.privateKey, nextIp());
    device1Token = auth1.accessToken;

    const id2 = generateTestEd25519Identity();
    const enroll2 = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/enroll',
      remoteAddress: nextIp(),
      payload: {
        enrollmentToken,
        hostname: 'T0K-REVOKED-WIN11',
        os: 'windows',
        osVersion: '11.0',
        architecture: 'x86_64',
        agentVersion: '0.2.0',
        ed25519PublicKey: id2.publicKeyHex,
      },
    });
    expect(enroll2.statusCode).toBe(201);
    revokedDeviceId = enroll2.json().data.deviceId as string;
    const revRes = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/devices/${revokedDeviceId}/revoke`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      remoteAddress: nextIp(),
    });
    expect(revRes.statusCode).toBe(200);
  });

  afterAll(async () => {
    await app.close();
  });

  it('T0K-BE-001 (P0): blocks non-SUPER_ADMIN direct userId membership injection across organizations', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/organizations/members/invite',
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      remoteAddress: nextIp(),
      payload: { organizationId: orgAId, userId: orgBUserId },
    });
    expect(res.statusCode).toBe(403);
  });

  it('T0K-BE-002 (P1): enforces audit.read independently in dashboard-stats without leaking audit entries', async () => {
    const res = await app.inject({
      method: 'GET',
      url: `/api/v1/organizations/${orgAId}/dashboard-stats`,
      headers: { authorization: `Bearer ${noAuditUserToken}` },
      remoteAddress: nextIp(),
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().data.recentActivity).toEqual([]);
  });

  it('T0K-BE-003 (P1): prevents SITE_ADMIN from hijacking unassigned org policy or reading sibling-site policies', async () => {
    // Org Admin creates an unassigned policy
    const orgPol = await app.inject({
      method: 'POST',
      url: '/api/v1/policies',
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      remoteAddress: nextIp(),
      payload: {
        name: 'Org-Wide Unassigned Policy',
        category: 'SECURITY',
        status: 'ACTIVE',
        configuration: { usbBlock: { enabled: true } },
      },
    });
    expect(orgPol.statusCode).toBe(201);
    const unassignedPolicyId = orgPol.json().data.id as string;

    // Org Admin creates a Site-2-scoped policy
    const site2Pol = await app.inject({
      method: 'POST',
      url: '/api/v1/policies',
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      remoteAddress: nextIp(),
      payload: {
        name: 'Site Beta Secret Policy',
        category: 'WEB_FILTERING',
        status: 'ACTIVE',
        configuration: { blockedDomains: ['secret-site2.example'] },
      },
    });
    expect(site2Pol.statusCode).toBe(201);
    const site2PolicyId = site2Pol.json().data.id as string;
    const assignSite2 = await app.inject({
      method: 'POST',
      url: `/api/v1/policies/${site2PolicyId}/assignments`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      remoteAddress: nextIp(),
      payload: { targetType: 'SITE', targetId: site2Id, priority: 10 },
    });
    expect(assignSite2.statusCode).toBe(201);

    // Site 1 Admin attempts to hijack the unassigned org policy onto Site 1 -> MUST fail 403
    const hijackRes = await app.inject({
      method: 'POST',
      url: `/api/v1/policies/${unassignedPolicyId}/assignments`,
      headers: { authorization: `Bearer ${site1AdminToken}` },
      remoteAddress: nextIp(),
      payload: { targetType: 'SITE', targetId: site1Id, priority: 10 },
    });
    expect(hijackRes.statusCode).toBe(403);

    // Site 1 Admin attempts to read Site 2 policy directly -> MUST fail 403
    const readSibling = await app.inject({
      method: 'GET',
      url: `/api/v1/policies/${site2PolicyId}`,
      headers: { authorization: `Bearer ${site1AdminToken}` },
      remoteAddress: nextIp(),
    });
    expect(readSibling.statusCode).toBe(403);

    // Site 1 Admin listing policies MUST NOT see Site 2's policy
    const listRes = await app.inject({
      method: 'GET',
      url: '/api/v1/policies',
      headers: { authorization: `Bearer ${site1AdminToken}` },
      remoteAddress: nextIp(),
    });
    expect(listRes.statusCode).toBe(200);
    const listedIds = (listRes.json().data as Array<{ id: string }>).map((p) => p.id);
    expect(listedIds).not.toContain(site2PolicyId);
  });

  it('T0K-BE-004 (P1) & T0K-BE-005 (P1): enforces explicit SITE/GROUP DENY on listings and blocks priority escalation', async () => {
    // Low-priority role manager (400) trying to grant ORG_ADMIN (800) -> MUST fail 403
    const escalateRes = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/scoped-roles`,
      headers: { authorization: `Bearer ${lowPrivRoleManagerToken}` },
      remoteAddress: nextIp(),
      payload: {
        userId: site1AdminUserId,
        roleId: orgAdminRoleId,
        scopeType: 'ORGANIZATION',
        scopeId: orgAId,
        effect: 'ALLOW',
      },
    });
    expect(escalateRes.statusCode).toBe(403);

    // Site 1 Admin trying to create a brand new organization -> MUST fail 403
    const createOrgRes = await app.inject({
      method: 'POST',
      url: '/api/v1/organizations',
      headers: { authorization: `Bearer ${site1AdminToken}` },
      remoteAddress: nextIp(),
      payload: {
        tenantId,
        name: 'Rogue Org',
        slug: `rogue-${crypto.randomUUID().slice(0, 8)}`,
        type: 'ENTERPRISE',
      },
    });
    expect(createOrgRes.statusCode).toBe(403);

    // Apply explicit SITE DENY on Site 2 and explicit GROUP DENY on Group 2 for Org Admin
    const denySite2 = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/scoped-roles`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      remoteAddress: nextIp(),
      payload: {
        userId: orgAdminAUserId,
        roleId: siteDenyRoleId,
        scopeType: 'SITE',
        scopeId: site2Id,
        effect: 'DENY',
      },
    });
    expect(denySite2.statusCode).toBe(201);
    const denySite2Id = denySite2.json().data.id as string;

    const denyGroup2 = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/scoped-roles`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      remoteAddress: nextIp(),
      payload: {
        userId: orgAdminAUserId,
        roleId: groupDenyRoleId,
        scopeType: 'GROUP',
        scopeId: group2Id,
        effect: 'DENY',
      },
    });
    expect(denyGroup2.statusCode).toBe(201);
    const denyGroup2Id = denyGroup2.json().data.id as string;

    try {
      const sitesRes = await app.inject({
        method: 'GET',
        url: `/api/v1/organizations/${orgAId}/sites`,
        headers: { authorization: `Bearer ${orgAdminAToken}` },
        remoteAddress: nextIp(),
      });
      expect(sitesRes.statusCode).toBe(200);
      const siteIds = (sitesRes.json().data as Array<{ id: string }>).map((s) => s.id);
      expect(siteIds).toContain(site1Id);
      expect(siteIds).not.toContain(site2Id);

      const groupsRes = await app.inject({
        method: 'GET',
        url: `/api/v1/organizations/${orgAId}/groups`,
        headers: { authorization: `Bearer ${orgAdminAToken}` },
        remoteAddress: nextIp(),
      });
      expect(groupsRes.statusCode).toBe(200);
      const groupIds = (groupsRes.json().data as Array<{ id: string }>).map((g) => g.id);
      expect(groupIds).toContain(group1Id);
      expect(groupIds).not.toContain(group2Id);
    } finally {
      await app.inject({
        method: 'DELETE',
        url: `/api/v1/organizations/${orgAId}/scoped-roles/${denySite2Id}`,
        headers: { authorization: `Bearer ${orgAdminAToken}` },
        remoteAddress: nextIp(),
      });
      await app.inject({
        method: 'DELETE',
        url: `/api/v1/organizations/${orgAId}/scoped-roles/${denyGroup2Id}`,
        headers: { authorization: `Bearer ${orgAdminAToken}` },
        remoteAddress: nextIp(),
      });
    }
  });

  it('T0K-BE-008 / T0K-FE-004: enforces tiered command permissions, rejects revoked devices (409), and rejects expired command ACK/result (409)', async () => {
    // SUPPORT_OPERATOR (commands.execute only) CAN dispatch REFRESH_POLICY
    const okCmd = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/devices/${device1Id}/commands`,
      headers: { authorization: `Bearer ${supportOpToken}` },
      remoteAddress: nextIp(),
      payload: { type: 'REFRESH_POLICY', payload: {} },
    });
    expect(okCmd.statusCode).toBe(201);

    // SUPPORT_OPERATOR CANNOT dispatch high-impact LOCK_DEVICE (requires devices.manage)
    const deniedHighImpact = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/devices/${device1Id}/commands`,
      headers: { authorization: `Bearer ${supportOpToken}` },
      remoteAddress: nextIp(),
      payload: { type: 'LOCK_DEVICE', payload: {} },
    });
    expect(deniedHighImpact.statusCode).toBe(403);

    // Dispatching to a REVOKED device MUST return 409 Conflict
    const revokedCmd = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/devices/${revokedDeviceId}/commands`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      remoteAddress: nextIp(),
      payload: { type: 'REFRESH_POLICY', payload: {} },
    });
    expect(revokedCmd.statusCode).toBe(409);

    // Create an already-expired command and prove agent ACK + result fail with 409
    const expiredCmd = await withOrgContext(prisma, { tenantId, organizationId: orgAId }, (tx) =>
      tx.deviceCommand.create({
        data: {
          organizationId: orgAId,
          deviceId: device1Id,
          type: 'REFRESH_POLICY',
          status: 'PENDING',
          expiresAt: new Date(Date.now() - 60_000),
        },
      }),
    );

    const ackExpired = await app.inject({
      method: 'POST',
      url: `/api/v1/agent/commands/${expiredCmd.id}/ack`,
      headers: { authorization: `Bearer ${device1Token}` },
      remoteAddress: nextIp(),
      payload: {},
    });
    expect(ackExpired.statusCode).toBe(409);

    const resultExpired = await app.inject({
      method: 'POST',
      url: `/api/v1/agent/commands/${expiredCmd.id}/result`,
      headers: { authorization: `Bearer ${device1Token}` },
      remoteAddress: nextIp(),
      payload: { status: 'SUCCEEDED', resultPayload: { ok: true } },
    });
    expect(resultExpired.statusCode).toBe(409);
  });

  it('T0K-DB-002 (P0) & T0K-BE-011: ingests BIGINT uptimeSecs > 2^31 and completes privacy export without BigInt crash or artifactPath leak', async () => {
    const bigUptime = 3_000_000_000; // exceeds INT4 max (2,147,483,647)
    const batchRes = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/telemetry/batch',
      headers: { authorization: `Bearer ${device1Token}` },
      remoteAddress: nextIp(),
      payload: {
        batchId: crypto.randomUUID(),
        hostMetrics: [
          {
            eventId: crypto.randomUUID(),
            occurredAt: new Date().toISOString(),
            cpuPercent: 18.5,
            memoryUsedMb: 4096,
            memoryTotalMb: 16384,
            diskFreeGb: 200,
            uptimeSecs: bigUptime,
          },
        ],
        activityEvents: [],
      },
    });
    expect(batchRes.statusCode).toBe(200);
    expect(batchRes.json().data.acceptedCount).toBe(1);

    const expRes = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/privacy/exports`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      remoteAddress: nextIp(),
      payload: {
        subjectType: 'DEVICE',
        subjectId: device1Id,
        categories: ['TELEMETRY_HOST_METRICS'],
        fromDate: new Date(Date.now() - 86_400_000).toISOString(),
        toDate: new Date(Date.now() + 60_000).toISOString(),
      },
    });
    expect(expRes.statusCode).toBe(201);
    const expData = expRes.json().data as Record<string, unknown>;
    expect(expData['artifactPath']).toBeUndefined();

    const dlRes = await app.inject({
      method: 'GET',
      url: `/api/v1/organizations/${orgAId}/privacy/exports/${expData['id'] as string}/download`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      remoteAddress: nextIp(),
    });
    expect(dlRes.statusCode).toBe(200);
    const parsedExport = dlRes.json() as {
      data: { telemetryHostMetrics: Array<{ uptimeSecs: number }> };
    };
    expect(parsedExport.data.telemetryHostMetrics.some((m) => m.uptimeSecs === bigUptime)).toBe(
      true,
    );
  });

  it('T0K-BE-013 & T0K-FE-005: exempts /health/live from Redis rate limiter and returns member user details cleanly', async () => {
    const membersRes = await app.inject({
      method: 'GET',
      url: `/api/v1/organizations/${orgAId}/members`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      remoteAddress: nextIp(),
    });
    expect(membersRes.statusCode).toBe(200);
    const members = membersRes.json().data as Array<{
      userId: string;
      user?: { id: string; email: string; firstName: string; lastName: string };
      roles: Array<{ roleName: string }>;
    }>;
    expect(members.length).toBeGreaterThanOrEqual(1);
    const adminRow = members.find((m) => m.userId === orgAdminAUserId);
    expect(adminRow?.user?.email).toContain('@t0k.test');
    expect(adminRow?.roles.some((r) => r.roleName === 'ORG_ADMIN')).toBe(true);

    // Simulate Redis rate-limit store error -> /health/live MUST still return 200
    const rateLimitSpy = vi
      .spyOn(redis as unknown as { rateLimit: (...args: unknown[]) => unknown }, 'rateLimit')
      .mockImplementationOnce((...args: unknown[]) => {
        const cb = args[args.length - 1];
        if (typeof cb === 'function') {
          cb(new Error('Simulated Redis outage for health check'));
        }
      });
    try {
      const liveRes = await app.inject({
        method: 'GET',
        url: '/health/live',
        remoteAddress: nextIp(),
      });
      expect(liveRes.statusCode).toBe(200);
    } finally {
      rateLimitSpy.mockRestore();
    }
  });
});
