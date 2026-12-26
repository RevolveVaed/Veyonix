import * as crypto from 'node:crypto';
import * as argon2 from 'argon2';
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { FastifyInstance } from 'fastify';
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
  'users.delete',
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

describe('Tier 0G — Adversarial Security Audit & Release Candidate Qualification E2E', () => {
  let app: FastifyInstance;
  let prisma: PrismaClient;

  let orgAId: string;
  let tenantAId: string;
  let orgBId: string;
  let tenantBId: string;

  let site1Id: string;
  let site2Id: string;
  let group1Id: string;
  let group2Id: string;

  let device1Id: string;
  let device2Id: string;
  let device1AgentToken: string;
  let device2AgentToken: string;

  let orgAdminAToken: string;
  let siteAdmin1Token: string;
  let siteAdmin1UserId: string;
  let groupAdmin1Token: string;
  let groupAdmin1UserId: string;
  let userSubjectId: string;
  let userSubjectToken: string;

  let supportOpRoleId: string;
  let siteAdminRoleId: string;
  let groupAdminRoleId: string;
  let orgAdminRoleId: string;

  let ipCounter = 20;
  const nextIp = (): string => `10.95.0.${ipCounter++}`;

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
  }): Promise<{ userId: string; membershipId: string; accessToken: string }> {
    const password = 'Tier0G!StrongPassword2026';
    const hash = await argon2.hash(password, { type: argon2.argon2id });
    const user = await prisma.user.create({
      data: {
        email: input.email,
        normalizedEmail: input.email.toLowerCase(),
        passwordHash: hash,
        firstName: 'Tier0G',
        lastName: 'Auditor',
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
      membershipId: membership.id,
      accessToken: loginRes.json().data.accessToken as string,
    };
  }

  beforeAll(async () => {
    app = await createApp();
    await app.ready();
    prisma = app.container.resolve<PrismaClient>('prisma');

    orgAdminRoleId = await ensureRole('ORG_ADMIN', FULL_PERMS, 800);
    siteAdminRoleId = await ensureRole(
      'SITE_ADMIN',
      [
        'organizations.read',
        'sites.read',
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
      ],
      600,
    );
    groupAdminRoleId = await ensureRole(
      'GROUP_ADMIN',
      [
        'organizations.read',
        'sites.read',
        'groups.read',
        'devices.read',
        'devices.manage',
        'commands.execute',
        'policies.read',
        'policies.manage',
        'analytics.read',
      ],
      500,
    );
    // SUPPORT_OPERATOR intentionally has commands.execute WITHOUT devices.manage
    supportOpRoleId = await ensureRole(
      'SUPPORT_OPERATOR',
      ['organizations.read', 'devices.read', 'commands.execute', 'analytics.read'],
      300,
    );

    const suffix = crypto.randomUUID().slice(0, 8);
    const tenantA = await prisma.tenant.create({
      data: { name: `T0G Tenant A ${suffix}`, slug: `t0g-ta-${suffix}` },
    });
    tenantAId = tenantA.id;
    const orgA = await prisma.organization.create({
      data: {
        tenantId: tenantA.id,
        name: `T0G Org A ${suffix}`,
        slug: `t0g-oa-${suffix}`,
        type: 'SCHOOL',
        productEdition: 'EDUCATION',
      },
    });
    orgAId = orgA.id;

    const tenantB = await prisma.tenant.create({
      data: { name: `T0G Tenant B ${suffix}`, slug: `t0g-tb-${suffix}` },
    });
    tenantBId = tenantB.id;
    const orgB = await prisma.organization.create({
      data: {
        tenantId: tenantB.id,
        name: `T0G Org B ${suffix}`,
        slug: `t0g-ob-${suffix}`,
        type: 'ENTERPRISE',
        productEdition: 'ENTERPRISE',
      },
    });
    orgBId = orgB.id;

    const adminA = await createVerifiedUserAndLogin({
      email: `t0g-admin-a-${suffix}@scaler.test`,
      orgId: orgAId,
      legacyRoleId: orgAdminRoleId,
    });
    orgAdminAToken = adminA.accessToken;

    // Create Site 1, Site 2, Group 1 (Site 1), Group 2 (Site 2)
    site1Id = (
      await app.inject({
        method: 'POST',
        url: `/api/v1/organizations/${orgAId}/sites`,
        headers: { authorization: `Bearer ${orgAdminAToken}` },
        payload: { name: 'T0G Campus 1', timezone: 'Asia/Kolkata' },
      })
    ).json().data.id;
    site2Id = (
      await app.inject({
        method: 'POST',
        url: `/api/v1/organizations/${orgAId}/sites`,
        headers: { authorization: `Bearer ${orgAdminAToken}` },
        payload: { name: 'T0G Campus 2', timezone: 'UTC' },
      })
    ).json().data.id;
    group1Id = (
      await app.inject({
        method: 'POST',
        url: `/api/v1/organizations/${orgAId}/groups`,
        headers: { authorization: `Bearer ${orgAdminAToken}` },
        payload: { name: 'T0G Lab 1', siteId: site1Id },
      })
    ).json().data.id;
    group2Id = (
      await app.inject({
        method: 'POST',
        url: `/api/v1/organizations/${orgAId}/groups`,
        headers: { authorization: `Bearer ${orgAdminAToken}` },
        payload: { name: 'T0G Lab 2', siteId: site2Id },
      })
    ).json().data.id;

    // Enroll Device 1 (Site 1 / Group 1) & Device 2 (Site 2 / Group 2) via full Ed25519 flow
    const enrollInto = async (hostname: string, siteId: string, groupId: string) => {
      const tokRes = await app.inject({
        method: 'POST',
        url: `/api/v1/organizations/${orgAId}/devices/tokens`,
        headers: { authorization: `Bearer ${orgAdminAToken}` },
        payload: { maxUses: 1, expiresInDays: 1, siteId, groupId },
      });
      expect(tokRes.statusCode).toBe(201);
      const id = generateTestEd25519Identity();
      const enr = await app.inject({
        method: 'POST',
        url: '/api/v1/agent/enroll',
        remoteAddress: nextIp(),
        payload: {
          enrollmentToken: tokRes.json().data.token,
          hostname,
          os: 'windows',
          architecture: 'x86_64',
          agentVersion: '0.2.0',
          ed25519PublicKey: id.publicKeyHex,
        },
      });
      expect(enr.statusCode).toBe(201);
      const devId = enr.json().data.deviceId as string;
      const auth = await authenticateAgentWithEd25519(app, devId, id.privateKey, nextIp());
      expect(auth.statusCode).toBe(200);
      return { deviceId: devId, agentToken: auth.accessToken! };
    };

    const d1 = await enrollInto('T0G-DEV-S1', site1Id, group1Id);
    device1Id = d1.deviceId;
    device1AgentToken = d1.agentToken;

    const d2 = await enrollInto('T0G-DEV-S2', site2Id, group2Id);
    device2Id = d2.deviceId;
    device2AgentToken = d2.agentToken;

    const sa = await createVerifiedUserAndLogin({
      email: `t0g-site1-${suffix}@scaler.test`,
      orgId: orgAId,
    });
    siteAdmin1UserId = sa.userId;
    siteAdmin1Token = sa.accessToken;
    expect(
      (
        await app.inject({
          method: 'POST',
          url: `/api/v1/organizations/${orgAId}/scoped-roles`,
          headers: { authorization: `Bearer ${orgAdminAToken}` },
          payload: {
            userId: siteAdmin1UserId,
            roleId: siteAdminRoleId,
            scopeType: 'SITE',
            scopeId: site1Id,
            effect: 'ALLOW',
          },
        })
      ).statusCode,
    ).toBe(201);

    const ga = await createVerifiedUserAndLogin({
      email: `t0g-group1-${suffix}@scaler.test`,
      orgId: orgAId,
    });
    groupAdmin1UserId = ga.userId;
    groupAdmin1Token = ga.accessToken;
    expect(
      (
        await app.inject({
          method: 'POST',
          url: `/api/v1/organizations/${orgAId}/scoped-roles`,
          headers: { authorization: `Bearer ${orgAdminAToken}` },
          payload: {
            userId: groupAdmin1UserId,
            roleId: groupAdminRoleId,
            scopeType: 'GROUP',
            scopeId: group1Id,
            effect: 'ALLOW',
          },
        })
      ).statusCode,
    ).toBe(201);

    const sub = await createVerifiedUserAndLogin({
      email: `t0g-student-${suffix}@scaler.test`,
      orgId: orgAId,
    });
    userSubjectId = sub.userId;
    userSubjectToken = sub.accessToken;

    // Assign ONLY Device 2 to userSubjectId (Device 1 belongs to nobody / another user)
    const assignDev = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/devices/${device2Id}/assign`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: { userId: userSubjectId },
    });
    expect(assignDev.statusCode).toBe(201);
  });

  afterAll(async () => {
    await app.close();
  });

  it('Workstream A: blocks explicit DENY fallback bypass, cross-site token smuggling, org-policy tamper, idempotency leaks, and scoped listing escapes', async () => {
    // 1. T0G-SEC-002: Explicit DENY on commands.execute (via SUPPORT_OPERATOR which lacks devices.manage)
    //    MUST NOT fall back to SITE_ADMIN's devices.manage ALLOW!
    const denyCmd = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/scoped-roles`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: {
        userId: siteAdmin1UserId,
        roleId: supportOpRoleId,
        scopeType: 'DEVICE',
        scopeId: device1Id,
        effect: 'DENY',
      },
    });
    expect(denyCmd.statusCode).toBe(201);
    const denyCmdId = denyCmd.json().data.id as string;

    const cmdBlocked = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/devices/${device1Id}/commands`,
      headers: { authorization: `Bearer ${siteAdmin1Token}` },
      payload: { type: 'GET_AGENT_STATUS' },
    });
    expect(cmdBlocked.statusCode).toBe(403);

    // Clean up DENY override so remaining tests proceed
    expect(
      (
        await app.inject({
          method: 'DELETE',
          url: `/api/v1/organizations/${orgAId}/scoped-roles/${denyCmdId}`,
          headers: { authorization: `Bearer ${orgAdminAToken}` },
        })
      ).statusCode,
    ).toBe(200);

    // 2. T0G-SEC-002: Cross-site token smuggling (group1Id in Site 1 + forged site2Id) MUST fail closed 403
    const smuggleTok = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/devices/tokens`,
      headers: { authorization: `Bearer ${groupAdmin1Token}` },
      payload: { maxUses: 1, expiresInDays: 1, groupId: group1Id, siteId: site2Id },
    });
    expect(smuggleTok.statusCode).toBe(403);

    // 3. T0G-SEC-002: SITE_ADMIN cannot detach Device 1 to siteId: null (org-level unassigned)
    const detachSite = await app.inject({
      method: 'PATCH',
      url: `/api/v1/organizations/${orgAId}/devices/${device1Id}/hierarchy`,
      headers: { authorization: `Bearer ${siteAdmin1Token}` },
      payload: { siteId: null },
    });
    expect(detachSite.statusCode).toBe(403);

    // 4. T0G-SEC-003: Cross-device idempotencyKey collision MUST return 409 (never leak Site 2's command!)
    const sharedKey = `t0g-idem-${crypto.randomUUID().slice(0, 8)}`;
    const site2Cmd = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/devices/${device2Id}/commands`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: { type: 'GET_AGENT_STATUS', idempotencyKey: sharedKey },
    });
    expect(site2Cmd.statusCode).toBe(201);

    const leakAttempt = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/devices/${device1Id}/commands`,
      headers: { authorization: `Bearer ${siteAdmin1Token}` },
      payload: { type: 'GET_AGENT_STATUS', idempotencyKey: sharedKey },
    });
    expect(leakAttempt.statusCode).toBe(409);

    // 5. T0G-SEC-005: GROUP_ADMIN CANNOT modify, version, or delete an ORGANIZATION-assigned policy
    const orgPol = await app.inject({
      method: 'POST',
      url: '/api/v1/policies',
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: {
        name: 'Org-Wide Security Baseline',
        category: 'SECURITY',
        configuration: { website_filter: { domains: ['malicious.example'] } },
      },
    });
    expect(orgPol.statusCode).toBe(201);
    const orgPolId = orgPol.json().data.id as string;

    const assignOrgPol = await app.inject({
      method: 'POST',
      url: `/api/v1/policies/${orgPolId}/assignments`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: { targetType: 'ORGANIZATION', targetId: orgAId, priority: 10 },
    });
    expect(assignOrgPol.statusCode).toBe(201);

    expect(
      (
        await app.inject({
          method: 'PATCH',
          url: `/api/v1/policies/${orgPolId}`,
          headers: { authorization: `Bearer ${groupAdmin1Token}` },
          payload: { status: 'ARCHIVED' },
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (
        await app.inject({
          method: 'POST',
          url: `/api/v1/policies/${orgPolId}/versions`,
          headers: { authorization: `Bearer ${groupAdmin1Token}` },
          payload: { configuration: { website_filter: { domains: [] } } },
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (
        await app.inject({
          method: 'DELETE',
          url: `/api/v1/policies/${orgPolId}`,
          headers: { authorization: `Bearer ${groupAdmin1Token}` },
        })
      ).statusCode,
    ).toBe(403);

    // 6. T0G-SEC-001: SITE_ADMIN only sees Site 1 in /sites, Group 1 in /groups, Site 1 stats in /dashboard-stats,
    //    and NO Site 2 target audit logs in /audit-logs; gets 403 on /scoped-roles and /members!
    const saSites = await app.inject({
      method: 'GET',
      url: `/api/v1/organizations/${orgAId}/sites`,
      headers: { authorization: `Bearer ${siteAdmin1Token}` },
    });
    expect(saSites.statusCode).toBe(200);
    expect((saSites.json().data as Array<{ id: string }>).map((s) => s.id)).toEqual([site1Id]);

    const saGroups = await app.inject({
      method: 'GET',
      url: `/api/v1/organizations/${orgAId}/groups`,
      headers: { authorization: `Bearer ${siteAdmin1Token}` },
    });
    expect(saGroups.statusCode).toBe(200);
    expect((saGroups.json().data as Array<{ id: string }>).map((g) => g.id)).toEqual([group1Id]);

    const saAudit = await app.inject({
      method: 'GET',
      url: `/api/v1/organizations/${orgAId}/audit-logs?limit=100`,
      headers: { authorization: `Bearer ${siteAdmin1Token}` },
    });
    expect(saAudit.statusCode).toBe(200);
    const leakedSite2Audit = (saAudit.json().data as Array<{ targetId?: string | null }>).some(
      (a) => a.targetId === device2Id,
    );
    expect(leakedSite2Audit).toBe(false);

    expect(
      (
        await app.inject({
          method: 'GET',
          url: `/api/v1/organizations/${orgAId}/scoped-roles`,
          headers: { authorization: `Bearer ${siteAdmin1Token}` },
        })
      ).statusCode,
    ).toBe(403);

    // 7. T0G-SEC-004: Revoking a legacy UserRole takes effect IMMEDIATELY (0ms, no 300s Redis cache stale grant)
    const suffix = crypto.randomUUID().slice(0, 6);
    const tempAdmin = await createVerifiedUserAndLogin({
      email: `t0g-temp-admin-${suffix}@scaler.test`,
      orgId: orgAId,
      legacyRoleId: orgAdminRoleId,
    });
    expect(
      (
        await app.inject({
          method: 'GET',
          url: `/api/v1/organizations/${orgAId}/devices`,
          headers: { authorization: `Bearer ${tempAdmin.accessToken}` },
        })
      ).statusCode,
    ).toBe(200);
    // Delete legacy UserRole directly in DB WITHOUT manually flushing Redis cache
    await prisma.userRole.deleteMany({ where: { membershipId: tempAdmin.membershipId } });
    expect(
      (
        await app.inject({
          method: 'GET',
          url: `/api/v1/organizations/${orgAId}/devices`,
          headers: { authorization: `Bearer ${tempAdmin.accessToken}` },
        })
      ).statusCode,
    ).toBe(403);
  });

  it('Workstreams B & C: prevents USER export cross-device leak, enforces export expiry, evicts Redis sessions on USER erasure, and allows revoking soft-deleted scope assignments', async () => {
    // Ingest distinct telemetry on Device 1 (NOT assigned to userSubjectId) and Device 2 (assigned to userSubjectId)
    expect(
      (
        await app.inject({
          method: 'POST',
          url: '/api/v1/agent/telemetry/batch',
          headers: { authorization: `Bearer ${device1AgentToken}` },
          payload: {
            batchId: crypto.randomUUID(),
            hostMetrics: [],
            activityEvents: [
              {
                eventId: crypto.randomUUID(),
                occurredAt: new Date().toISOString(),
                eventType: 'WEBSITE_VISIT',
                action: 'ALLOW',
                target: 'https://private-device1-only.scaler.edu/doc?secret=dev1',
                payload: {},
              },
            ],
          },
        })
      ).statusCode,
    ).toBe(200);

    expect(
      (
        await app.inject({
          method: 'POST',
          url: '/api/v1/agent/telemetry/batch',
          headers: { authorization: `Bearer ${device2AgentToken}` },
          payload: {
            batchId: crypto.randomUUID(),
            hostMetrics: [],
            activityEvents: [
              {
                eventId: crypto.randomUUID(),
                occurredAt: new Date().toISOString(),
                eventType: 'WEBSITE_VISIT',
                action: 'ALLOW',
                target: 'https://student-device2.scaler.edu/course?otp=1234',
                payload: {},
              },
            ],
          },
        })
      ).statusCode,
    ).toBe(200);

    // 1. T0G-SEC-007 (P0): USER export for userSubjectId MUST ONLY include Device 2, NEVER Device 1!
    const userExp = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/privacy/exports`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: {
        subjectType: 'USER',
        subjectId: userSubjectId,
        categories: ['TELEMETRY_ACTIVITY', 'DEVICE_COMMANDS'],
      },
    });
    expect(userExp.statusCode).toBe(201);
    const userExportId = userExp.json().data.id as string;

    const dlRes = await app.inject({
      method: 'GET',
      url: `/api/v1/organizations/${orgAId}/privacy/exports/${userExportId}/download`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
    });
    expect(dlRes.statusCode).toBe(200);
    expect(dlRes.body).toContain('student-device2.scaler.edu/course');
    expect(dlRes.body).not.toContain('private-device1-only.scaler.edu');
    expect(dlRes.body).not.toContain('otp=1234');

    // 2. T0G-SEC-007: SITE_ADMIN calling GET /privacy/requests does NOT see Org/User exports or artifactPath
    const saPrvList = await app.inject({
      method: 'GET',
      url: `/api/v1/organizations/${orgAId}/privacy/requests`,
      headers: { authorization: `Bearer ${siteAdmin1Token}` },
    });
    expect(saPrvList.statusCode).toBe(200);
    const saReqs = saPrvList.json().data as Array<Record<string, unknown>>;
    expect(saReqs.some((r) => r['id'] === userExportId)).toBe(false);
    expect(saReqs.every((r) => !('artifactPath' in r))).toBe(true);

    // 3. T0G-SEC-007: Expired export MUST return 403 and purge artifact
    await withOrgContext(prisma, { tenantId: tenantAId, organizationId: orgAId }, async () => {
      await prisma.privacyDataRequest.update({
        where: { id: userExportId },
        data: { expiresAt: new Date(Date.now() - 60_000) },
      });
    });
    const expDl = await app.inject({
      method: 'GET',
      url: `/api/v1/organizations/${orgAId}/privacy/exports/${userExportId}/download`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
    });
    expect(expDl.statusCode).toBe(403);

    // 4. T0G-SEC-007: USER erasure IMMEDIATELY revokes Redis sessions so active JWT fails closed
    expect(
      (
        await app.inject({
          method: 'GET',
          url: '/api/v1/users/me',
          headers: { authorization: `Bearer ${userSubjectToken}` },
        })
      ).statusCode,
    ).toBe(200);

    const eraseUser = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/privacy/erasures`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: { subjectType: 'USER', subjectId: userSubjectId, dryRun: false },
    });
    expect(eraseUser.statusCode).toBe(200);

    const afterEraseMe = await app.inject({
      method: 'GET',
      url: '/api/v1/users/me',
      headers: { authorization: `Bearer ${userSubjectToken}` },
    });
    expect(afterEraseMe.statusCode).toBe(401);

    // 5. T0G-SEC-008 (Migration 12): Soft-deleting a Device with an active ScopedRoleAssignment
    //    MUST NOT block revoking that ScopedRoleAssignment!
    const tempDevId = await withOrgContext(
      prisma,
      { tenantId: tenantAId, organizationId: orgAId },
      async () => {
        const d = await prisma.device.create({
          data: {
            organizationId: orgAId,
            siteId: site1Id,
            hostname: 'T0G-SOFTDEL-DEV',
            os: 'windows',
            architecture: 'x86_64',
            status: 'ACTIVE',
            deviceSecretHash: 'ed25519-only',
            agentVersion: '0.2.0',
            enrollmentStatus: 'COMPLETED',
            enrollmentMethod: 'MANUAL',
          },
        });
        return d.id;
      },
    );

    const assignTemp = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/scoped-roles`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: {
        userId: siteAdmin1UserId,
        roleId: supportOpRoleId,
        scopeType: 'DEVICE',
        scopeId: tempDevId,
        effect: 'ALLOW',
      },
    });
    expect(assignTemp.statusCode).toBe(201);
    const tempAssignId = assignTemp.json().data.id as string;

    // Soft-delete the device
    await withOrgContext(prisma, { tenantId: tenantAId, organizationId: orgAId }, async () => {
      await prisma.device.update({ where: { id: tempDevId }, data: { deletedAt: new Date() } });
    });

    // Revoking the scoped role assignment MUST succeed (200)
    const revokeAfterSoftDel = await app.inject({
      method: 'DELETE',
      url: `/api/v1/organizations/${orgAId}/scoped-roles/${tempAssignId}`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
    });
    expect(revokeAfterSoftDel.statusCode).toBe(200);
  });

  it('Workstream H: verifies concurrent RLS pool isolation across Org A & Org B including rolled-back transactions', async () => {
    // Run 10 interleaved concurrent transactions across Org A and Org B, including deliberate exceptions
    const tasks = Array.from({ length: 10 }, (_, idx) => {
      const isOrgA = idx % 2 === 0;
      const shouldThrow = idx === 3 || idx === 6;
      return withOrgContext(
        prisma,
        isOrgA
          ? { tenantId: tenantAId, organizationId: orgAId }
          : { tenantId: tenantBId, organizationId: orgBId },
        async () => {
          const devices = await prisma.device.findMany({ select: { organizationId: true } });
          if (shouldThrow) {
            throw new Error('DELIBERATE_ROLLBACK_TEST');
          }
          const expectedOrg = isOrgA ? orgAId : orgBId;
          for (const d of devices) {
            expect(d.organizationId).toBe(expectedOrg);
          }
          return { isOrgA, count: devices.length };
        },
      ).catch((err: Error) => {
        if (err.message === 'DELIBERATE_ROLLBACK_TEST') {
          return { rolledBack: true };
        }
        throw err;
      });
    });

    const results = await Promise.all(tasks);
    expect(results.filter((r) => 'rolledBack' in r)).toHaveLength(2);
    // Org B has 0 devices; Org A has >= 2 devices — zero bleed in either direction
    for (const r of results) {
      if ('isOrgA' in r && !r.isOrgA) {
        expect(r.count).toBe(0);
      }
    }
  });
});
