import * as crypto from 'node:crypto';
import * as argon2 from 'argon2';
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { FastifyInstance } from 'fastify';
import type { PrismaClient } from '@/generated/prisma/client';
import { createApp } from '@/app';
import {
  createPrismaClient,
  runDropExpiredTelemetryPartition,
  withOrgContext,
} from '@/bootstrap/prisma';
import { resolveMaintenanceDatabaseUrl } from '@config/database';
import { env } from '@config/index';
import { getE2eAdminPrisma } from '../../helpers/test-db-guard';
import {
  authenticateAgentWithEd25519,
  generateTestEd25519Identity,
} from '../../helpers/ed25519-agent';

const TIER0F_PERMISSIONS = [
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

describe('Tier 0F — Hierarchical RBAC, C2 Capabilities & Privacy Engineering E2E', () => {
  let app: FastifyInstance;
  let prisma: PrismaClient;

  let orgAId: string;
  let tenantAId: string;
  let orgBId: string;

  let site1Id: string;
  let site2Id: string;
  let group1Id: string;
  let group2Id: string;

  let device1Id: string; // Site 1 + Group 1
  let device2Id: string; // Site 2 + Group 2
  let device3Id: string; // Unassigned

  let orgAdminAToken: string;
  let siteAdmin1Token: string;
  let siteAdmin1UserId: string;
  let groupAdmin1Token: string;
  let groupAdmin1UserId: string;
  let readOnlyToken: string;
  let orgAdminBToken: string;

  let siteAdminRoleId: string;
  let groupAdminRoleId: string;
  let deviceOperatorRoleId: string;
  let readOnlyRoleId: string;
  let orgAdminRoleId: string;

  let device1AgentToken: string;
  let ipCounter = 10;
  const nextIp = (): string => `10.90.0.${ipCounter++}`;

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
    const password = 'Tier0F!StrongPassword2026';
    const hash = await argon2.hash(password, { type: argon2.argon2id });
    const user = await prisma.user.create({
      data: {
        email: input.email,
        normalizedEmail: input.email.toLowerCase(),
        passwordHash: hash,
        firstName: 'Tier0F',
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
    const body = loginRes.json();
    return { userId: user.id, accessToken: body.data.accessToken as string };
  }

  beforeAll(async () => {
    app = await createApp();
    await app.ready();
    prisma = app.container.resolve<PrismaClient>('prisma');

    orgAdminRoleId = await ensureRole('ORG_ADMIN', TIER0F_PERMISSIONS, 800);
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
    deviceOperatorRoleId = await ensureRole(
      'DEVICE_OPERATOR',
      ['organizations.read', 'devices.read', 'devices.manage', 'commands.execute'],
      400,
    );
    readOnlyRoleId = await ensureRole(
      'READ_ONLY_OPERATOR',
      [
        'organizations.read',
        'sites.read',
        'groups.read',
        'devices.read',
        'policies.read',
        'analytics.read',
        'audit.read',
        'privacy.read',
      ],
      200,
    );

    const suffix = crypto.randomUUID().slice(0, 8);
    const tenantA = await prisma.tenant.create({
      data: { name: `T0F Tenant A ${suffix}`, slug: `t0f-ta-${suffix}` },
    });
    tenantAId = tenantA.id;
    const orgA = await prisma.organization.create({
      data: {
        tenantId: tenantA.id,
        name: `T0F Org A ${suffix}`,
        slug: `t0f-oa-${suffix}`,
        type: 'SCHOOL',
        productEdition: 'EDUCATION',
      },
    });
    orgAId = orgA.id;

    const tenantB = await prisma.tenant.create({
      data: { name: `T0F Tenant B ${suffix}`, slug: `t0f-tb-${suffix}` },
    });
    const orgB = await prisma.organization.create({
      data: {
        tenantId: tenantB.id,
        name: `T0F Org B ${suffix}`,
        slug: `t0f-ob-${suffix}`,
        type: 'ENTERPRISE',
        productEdition: 'ENTERPRISE',
      },
    });
    orgBId = orgB.id;

    const adminA = await createVerifiedUserAndLogin({
      email: `org-admin-a-${suffix}@scaler.test`,
      orgId: orgAId,
      legacyRoleId: orgAdminRoleId,
    });
    orgAdminAToken = adminA.accessToken;

    const adminB = await createVerifiedUserAndLogin({
      email: `org-admin-b-${suffix}@other.test`,
      orgId: orgBId,
      legacyRoleId: orgAdminRoleId,
    });
    orgAdminBToken = adminB.accessToken;

    // Create Site 1, Site 2, Group 1 (in Site 1), Group 2 (in Site 2) via live API
    const s1 = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/sites`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: { name: 'Bengaluru Campus', timezone: 'Asia/Kolkata' },
    });
    expect(s1.statusCode).toBe(201);
    site1Id = s1.json().data.id;

    const s2 = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/sites`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: { name: 'Pune Campus', timezone: 'Asia/Kolkata' },
    });
    expect(s2.statusCode).toBe(201);
    site2Id = s2.json().data.id;

    const g1 = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/groups`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: { name: 'Lab-101', siteId: site1Id },
    });
    expect(g1.statusCode).toBe(201);
    group1Id = g1.json().data.id;

    const g2 = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/groups`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: { name: 'Lab-202', siteId: site2Id },
    });
    expect(g2.statusCode).toBe(201);
    group2Id = g2.json().data.id;

    // Enroll 3 devices (Device 1 via real Ed25519 HTTP flow in Site 1 / Group 1)
    const tokRes = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/devices/tokens`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: { maxUses: 1, expiresInDays: 1, siteId: site1Id, groupId: group1Id },
    });
    expect(tokRes.statusCode).toBe(201);
    const id1 = generateTestEd25519Identity();
    const enr1 = await app.inject({
      method: 'POST',
      url: '/api/v1/agent/enroll',
      remoteAddress: nextIp(),
      payload: {
        enrollmentToken: tokRes.json().data.token,
        hostname: 'LAB101-WIN11-01',
        os: 'windows',
        architecture: 'x86_64',
        agentVersion: '0.2.0',
        ed25519PublicKey: id1.publicKeyHex,
      },
    });
    expect(enr1.statusCode).toBe(201);
    device1Id = enr1.json().data.deviceId;
    const auth1 = await authenticateAgentWithEd25519(app, device1Id, id1.privateKey, nextIp());
    expect(auth1.statusCode).toBe(200);
    expect(auth1.accessToken).toBeTruthy();
    device1AgentToken = auth1.accessToken!;

    await withOrgContext(prisma, { tenantId: tenantAId, organizationId: orgAId }, async () => {
      const d2 = await prisma.device.create({
        data: {
          organizationId: orgAId,
          siteId: site2Id,
          hostname: 'LAB202-WIN11-02',
          os: 'windows',
          architecture: 'x86_64',
          status: 'ACTIVE',
          deviceSecretHash: 'ed25519-only',
          agentVersion: '0.2.0',
          enrollmentStatus: 'COMPLETED',
          enrollmentMethod: 'MANUAL',
        },
      });
      await prisma.deviceGroupMembership.create({ data: { deviceId: d2.id, groupId: group2Id } });
      device2Id = d2.id;

      const d3 = await prisma.device.create({
        data: {
          organizationId: orgAId,
          siteId: null,
          hostname: 'UNASSIGNED-WIN11-03',
          os: 'windows',
          architecture: 'x86_64',
          status: 'ACTIVE',
          deviceSecretHash: 'ed25519-only',
          agentVersion: '0.2.0',
          enrollmentStatus: 'COMPLETED',
          enrollmentMethod: 'MANUAL',
        },
      });
      device3Id = d3.id;
    });

    // Provision scoped users: SITE_ADMIN(Site 1), GROUP_ADMIN(Group 1), READ_ONLY_OPERATOR(Org A)
    const sa = await createVerifiedUserAndLogin({
      email: `site1-admin-${suffix}@scaler.test`,
      orgId: orgAId,
    });
    siteAdmin1UserId = sa.userId;
    siteAdmin1Token = sa.accessToken;
    const assignSa = await app.inject({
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
    });
    expect(assignSa.statusCode).toBe(201);

    const ga = await createVerifiedUserAndLogin({
      email: `group1-admin-${suffix}@scaler.test`,
      orgId: orgAId,
    });
    groupAdmin1UserId = ga.userId;
    groupAdmin1Token = ga.accessToken;
    const assignGa = await app.inject({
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
    });
    expect(assignGa.statusCode).toBe(201);

    const ro = await createVerifiedUserAndLogin({
      email: `readonly-${suffix}@scaler.test`,
      orgId: orgAId,
      legacyRoleId: readOnlyRoleId,
    });
    readOnlyToken = ro.accessToken;
  });

  afterAll(async () => {
    await app.close();
  });

  it('Workstream B: enforces Site, Group, Read-Only, explicit DENY, revocation, reassignment, and Cross-Org boundaries', async () => {
    // 1. Site 1 admin sees ONLY Device 1 (not Site 2 Device 2, not Unassigned Device 3)
    const saList = await app.inject({
      method: 'GET',
      url: `/api/v1/organizations/${orgAId}/devices`,
      headers: { authorization: `Bearer ${siteAdmin1Token}` },
    });
    expect(saList.statusCode).toBe(200);
    const saIds = (saList.json().data as Array<{ id: string }>).map((d) => d.id);
    expect(saIds).toEqual([device1Id]);

    // Site 1 admin CAN inspect Device 1, CANNOT inspect or command Site 2 Device 2 or Unassigned Device 3
    expect(
      (
        await app.inject({
          method: 'GET',
          url: `/api/v1/organizations/${orgAId}/devices/${device1Id}`,
          headers: { authorization: `Bearer ${siteAdmin1Token}` },
        })
      ).statusCode,
    ).toBe(200);
    expect(
      (
        await app.inject({
          method: 'GET',
          url: `/api/v1/organizations/${orgAId}/devices/${device2Id}`,
          headers: { authorization: `Bearer ${siteAdmin1Token}` },
        })
      ).statusCode,
    ).toBe(403);
    expect(
      (
        await app.inject({
          method: 'POST',
          url: `/api/v1/organizations/${orgAId}/devices/${device3Id}/commands`,
          headers: { authorization: `Bearer ${siteAdmin1Token}` },
          payload: { type: 'GET_AGENT_STATUS' },
        })
      ).statusCode,
    ).toBe(403);

    // 2. Group 1 admin sees ONLY Device 1 and gets 403 on Device 2 & Device 3
    const gaList = await app.inject({
      method: 'GET',
      url: `/api/v1/organizations/${orgAId}/devices`,
      headers: { authorization: `Bearer ${groupAdmin1Token}` },
    });
    expect(gaList.statusCode).toBe(200);
    expect((gaList.json().data as Array<{ id: string }>).map((d) => d.id)).toEqual([device1Id]);

    expect(
      (
        await app.inject({
          method: 'POST',
          url: `/api/v1/organizations/${orgAId}/devices/${device2Id}/commands`,
          headers: { authorization: `Bearer ${groupAdmin1Token}` },
          payload: { type: 'GET_AGENT_STATUS' },
        })
      ).statusCode,
    ).toBe(403);

    // 3. Read-only operator CAN read devices, CANNOT revoke or issue commands (403)
    expect(
      (
        await app.inject({
          method: 'GET',
          url: `/api/v1/organizations/${orgAId}/devices`,
          headers: { authorization: `Bearer ${readOnlyToken}` },
        })
      ).statusCode,
    ).toBe(200);
    expect(
      (
        await app.inject({
          method: 'POST',
          url: `/api/v1/organizations/${orgAId}/devices/${device1Id}/commands`,
          headers: { authorization: `Bearer ${readOnlyToken}` },
          payload: { type: 'GET_AGENT_STATUS' },
        })
      ).statusCode,
    ).toBe(403);

    // 4. Explicit DENY override blocks Site 1 admin on Device 1 even though Site 1 ALLOW exists
    const denyRes = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/scoped-roles`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: {
        userId: siteAdmin1UserId,
        roleId: deviceOperatorRoleId,
        scopeType: 'DEVICE',
        scopeId: device1Id,
        effect: 'DENY',
      },
    });
    expect(denyRes.statusCode).toBe(201);
    const denyId = denyRes.json().data.id as string;

    expect(
      (
        await app.inject({
          method: 'POST',
          url: `/api/v1/organizations/${orgAId}/devices/${device1Id}/commands`,
          headers: { authorization: `Bearer ${siteAdmin1Token}` },
          payload: { type: 'GET_AGENT_STATUS' },
        })
      ).statusCode,
    ).toBe(403);

    // Revoking explicit DENY restores Site 1 admin access immediately
    const revokeDeny = await app.inject({
      method: 'DELETE',
      url: `/api/v1/organizations/${orgAId}/scoped-roles/${denyId}`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
    });
    expect(revokeDeny.statusCode).toBe(200);
    expect(
      (
        await app.inject({
          method: 'POST',
          url: `/api/v1/organizations/${orgAId}/devices/${device1Id}/commands`,
          headers: { authorization: `Bearer ${siteAdmin1Token}` },
          payload: { type: 'GET_AGENT_STATUS' },
        })
      ).statusCode,
    ).toBe(201);

    // 5. Device reassignment immediately removes Group 1 admin access
    const moveOut = await app.inject({
      method: 'PATCH',
      url: `/api/v1/organizations/${orgAId}/devices/${device1Id}/hierarchy`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: { groupIds: [] },
    });
    expect(moveOut.statusCode).toBe(200);
    expect(
      (
        await app.inject({
          method: 'GET',
          url: `/api/v1/organizations/${orgAId}/devices/${device1Id}`,
          headers: { authorization: `Bearer ${groupAdmin1Token}` },
        })
      ).statusCode,
    ).toBe(403);
    // Restore Device 1 to Group 1
    await app.inject({
      method: 'PATCH',
      url: `/api/v1/organizations/${orgAId}/devices/${device1Id}/hierarchy`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: { groupIds: [group1Id] },
    });

    // 5b. /api/v1/users/me returns live hierarchical scopeSummary for Site 1 admin
    const meRes = await app.inject({
      method: 'GET',
      url: '/api/v1/users/me',
      headers: { authorization: `Bearer ${siteAdmin1Token}` },
    });
    expect(meRes.statusCode).toBe(200);
    expect(meRes.json().data.scopeSummary.effectiveScopeLevel).toBe('SITE');
    expect(
      (
        meRes.json().data.scopeSummary.scopedGrants as Array<{ scopeType: string; scopeId: string }>
      ).some((g) => g.scopeType === 'SITE' && g.scopeId === site1Id),
    ).toBe(true);

    // 5c. Policy effective-preview endpoint resolves deterministic precedence
    const previewRes = await app.inject({
      method: 'POST',
      url: '/api/v1/policies/preview',
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: { organizationId: orgAId, deviceId: device1Id },
    });
    expect(previewRes.statusCode).toBe(200);
    expect(previewRes.json().data.deviceId).toBe(device1Id);
    expect(Array.isArray(previewRes.json().data.matchedPolicyIds)).toBe(true);
    expect(previewRes.json().data.policyHash).toMatch(/^[0-9a-f]{64}$/);

    // 6. Cross-organization B cannot access Org A Sites, Scoped Roles, Analytics, or Privacy
    for (const url of [
      `/api/v1/organizations/${orgAId}/sites`,
      `/api/v1/organizations/${orgAId}/scoped-roles`,
      `/api/v1/organizations/${orgAId}/privacy/retention-policies`,
      `/api/v1/analytics/organizations/${orgAId}/events`,
    ]) {
      const res = await app.inject({
        method: 'GET',
        url,
        headers: { authorization: `Bearer ${orgAdminBToken}` },
      });
      expect(res.statusCode).toBe(403);
    }
  });

  it('Workstream C: exposes 14-command capability manifest, dispatches supported commands, and rejects QUARANTINE_DEVICE with 422 UNSUPPORTED_CAPABILITY', async () => {
    const capRes = await app.inject({
      method: 'GET',
      url: `/api/v1/organizations/${orgAId}/devices/capabilities`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
    });
    expect(capRes.statusCode).toBe(200);
    expect(capRes.json().data).toHaveLength(14);

    // Supported newly implemented commands queue cleanly (201)
    for (const type of [
      'COLLECT_DIAGNOSTICS',
      'ENABLE_FOCUS_MODE',
      'DISABLE_FOCUS_MODE',
      'RESTART_AGENT',
    ]) {
      const res = await app.inject({
        method: 'POST',
        url: `/api/v1/organizations/${orgAId}/devices/${device1Id}/commands`,
        headers: { authorization: `Bearer ${orgAdminAToken}` },
        payload: { type, payload: type === 'ENABLE_FOCUS_MODE' ? { durationSecs: 600 } : {} },
      });
      expect(res.statusCode).toBe(201);
    }

    // UNSAFE_TO_ENABLE command MUST fail closed with 422 UNSUPPORTED_CAPABILITY
    const qRes = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/devices/${device1Id}/commands`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: { type: 'QUARANTINE_DEVICE' },
    });
    expect(qRes.statusCode).toBe(422);
    expect(qRes.json().error.code).toBe('UNSUPPORTED_CAPABILITY');
  });

  it('Workstream E: sanitizes telemetry URLs/secrets, audits reads, enforces legal hold, exports scoped data, erases idempotently, and guards partition drops', async () => {
    // 1. Ingest telemetry containing secret query string, fragment & sensitive payload keys
    const telRes = await app.inject({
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
            target:
              'https://portal.scaler.edu/login?token=super_secret_999&otp=4433#access_token=xyz',
            payload: {
              authorization: 'Bearer ultra-secret-token-12345',
              password: 'DoNotStorePassword',
              durationMs: 1500,
            },
          },
        ],
      },
    });
    expect(telRes.statusCode).toBe(200);

    // Verify stored & queried telemetry stripped query/fragment and redacted secrets + wrote TELEMETRY_READ_AUDITED
    const evRes = await app.inject({
      method: 'GET',
      url: `/api/v1/analytics/organizations/${orgAId}/events?deviceId=${device1Id}`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
    });
    expect(evRes.statusCode).toBe(200);
    const events = evRes.json().data.events as Array<{
      target: string;
      payload: Record<string, unknown>;
    }>;
    expect(events.length).toBeGreaterThanOrEqual(1);
    expect(events[0]!.target).toBe('https://portal.scaler.edu/login');
    expect(events[0]!.target).not.toContain('super_secret_999');
    expect(events[0]!.payload['authorization']).toBe('[REDACTED]');
    expect(events[0]!.payload['password']).toBe('[REDACTED]');

    // 2. Scoped Privacy Export + Authenticated Download + Cross-Tenant Denial
    // Site 1 admin CAN export Device 1, CANNOT export Org-wide (403)
    const saOrgExp = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/privacy/exports`,
      headers: { authorization: `Bearer ${siteAdmin1Token}` },
      payload: { subjectType: 'ORGANIZATION', subjectId: orgAId },
    });
    expect(saOrgExp.statusCode).toBe(403);

    const devExp = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/privacy/exports`,
      headers: { authorization: `Bearer ${siteAdmin1Token}` },
      payload: { subjectType: 'DEVICE', subjectId: device1Id },
    });
    expect(devExp.statusCode).toBe(201);
    const exportId = devExp.json().data.id as string;

    // Cross-tenant Org B cannot download Org A export
    const crossDownload = await app.inject({
      method: 'GET',
      url: `/api/v1/organizations/${orgAId}/privacy/exports/${exportId}/download`,
      headers: { authorization: `Bearer ${orgAdminBToken}` },
    });
    expect(crossDownload.statusCode).toBe(403);

    // Authorized download returns sanitized JSON
    const okDownload = await app.inject({
      method: 'GET',
      url: `/api/v1/organizations/${orgAId}/privacy/exports/${exportId}/download`,
      headers: { authorization: `Bearer ${siteAdmin1Token}` },
    });
    expect(okDownload.statusCode).toBe(200);
    expect(okDownload.body).not.toContain('super_secret_999');
    expect(okDownload.body).not.toContain('DoNotStorePassword');

    // 3. Legal Hold blocks erasure (409 BLOCKED_LEGAL_HOLD)
    const setHold = await app.inject({
      method: 'PUT',
      url: `/api/v1/organizations/${orgAId}/privacy/retention-policies`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: {
        category: 'TELEMETRY_ACTIVITY',
        retentionDays: 30,
        legalHold: true,
        legalHoldReason: 'Audit investigation hold',
      },
    });
    expect(setHold.statusCode).toBe(200);

    const blockedErase = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/privacy/erasures`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: { subjectType: 'DEVICE', subjectId: device1Id, dryRun: false },
    });
    expect(blockedErase.statusCode).toBe(409);
    expect(blockedErase.json().data.blockedByLegalHold).toBe(true);

    // Release legal hold -> Dry-run erasure preserves rows -> Real erasure deletes idempotently
    await app.inject({
      method: 'PUT',
      url: `/api/v1/organizations/${orgAId}/privacy/retention-policies`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: { category: 'TELEMETRY_ACTIVITY', retentionDays: 30, legalHold: false },
    });

    const dryErase = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/privacy/erasures`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: { subjectType: 'DEVICE', subjectId: device1Id, dryRun: true },
    });
    expect(dryErase.statusCode).toBe(200);
    expect(
      dryErase.json().data.request.resultSummary.telemetryActivityEvents,
    ).toBeGreaterThanOrEqual(1);

    const realErase = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/privacy/erasures`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: {
        subjectType: 'DEVICE',
        subjectId: device1Id,
        dryRun: false,
        reason: 'Decommission',
      },
    });
    expect(realErase.statusCode).toBe(200);
    expect(realErase.json().data.request.status).toBe('COMPLETED');

    // Second erasure call is idempotent (0 remaining telemetry events)
    const idempErase = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/privacy/erasures`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
      payload: { subjectType: 'DEVICE', subjectId: device1Id, dryRun: true },
    });
    expect(idempErase.statusCode).toBe(200);
    expect(idempErase.json().data.request.resultSummary.telemetryActivityEvents).toBe(0);

    // Verify audit ledger recorded Tier 0F privacy & RBAC audit events
    const auditRes = await app.inject({
      method: 'GET',
      url: `/api/v1/organizations/${orgAId}/audit-logs?limit=100`,
      headers: { authorization: `Bearer ${orgAdminAToken}` },
    });
    expect(auditRes.statusCode).toBe(200);
    const auditActions = new Set(
      (auditRes.json().data as Array<{ action: string }>).map((a) => a.action),
    );
    expect(auditActions.has('SCOPE_ROLE_ASSIGNED')).toBe(true);
    expect(auditActions.has('SCOPE_ROLE_REVOKED')).toBe(true);
    expect(auditActions.has('TELEMETRY_READ_AUDITED')).toBe(true);
    expect(auditActions.has('PRIVACY_EXPORT_COMPLETED')).toBe(true);
    expect(auditActions.has('PRIVACY_ERASURE_COMPLETED')).toBe(true);
    expect(auditActions.has('RETENTION_POLICY_UPDATED')).toBe(true);

    // 4. Partition drop authorization: veyonix_runtime DENIED; veyonix_maintenance enforces allowlist & active-window guard
    const now = new Date();
    const currentPartition = `telemetry_activity_events_${now.getUTCFullYear()}_${String(now.getUTCMonth() + 1).padStart(2, '0')}`;
    if (env.RLS_ENFORCE_RUNTIME_ROLE) {
      await expect(
        runDropExpiredTelemetryPartition(prisma, currentPartition, {
          authorized: true,
          dryRun: true,
        }),
      ).rejects.toThrow();
    }

    const maintUrl = resolveMaintenanceDatabaseUrl(env);
    if (maintUrl) {
      const maint = createPrismaClient({ connectionString: maintUrl, poolMin: 1, poolMax: 2 });
      try {
        // Invalid arbitrary table name MUST be rejected by allowlist
        await expect(
          runDropExpiredTelemetryPartition(maint.prisma, 'users', {
            authorized: true,
            dryRun: true,
          }),
        ).rejects.toThrow();

        // Active current month partition MUST be blocked
        const activeCheck = await runDropExpiredTelemetryPartition(maint.prisma, currentPartition, {
          authorized: true,
          dryRun: true,
        });
        expect(['BLOCKED_ACTIVE_WINDOW', 'NOT_FOUND']).toContain(activeCheck.action);
      } finally {
        await maint.disconnect();
      }
    }
  });
});
