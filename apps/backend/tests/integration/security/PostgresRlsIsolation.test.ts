import { describe, it, expect, beforeEach } from 'vitest';
import crypto from 'node:crypto';
import { prisma } from '../setup';
import { withOrgContext, withTenantAdminContext } from '@/bootstrap/prisma';
import {
  CommandStatus,
  CommandType,
  DeviceStatus,
  EnrollmentStatus,
  OrganizationType,
  ProductEdition,
} from '@/generated/prisma/client';
import { ForbiddenError } from '@shared/errors/DomainError';

describe('Phase 2B — PostgreSQL Row-Level Security (RLS) Penetration & Partitioned Telemetry', () => {
  let tenantAId: string;
  let tenantBId: string;
  let orgA1Id: string;
  let orgA2Id: string;
  let orgB1Id: string;
  let deviceA1Id: string;
  let deviceA2Id: string;
  let deviceB1Id: string;

  beforeEach(async () => {
    const tenantA = await prisma.tenant.create({
      data: { name: 'Tenant Alpha', slug: `tenant-a-${crypto.randomUUID().slice(0, 8)}` },
    });
    const tenantB = await prisma.tenant.create({
      data: { name: 'Tenant Beta', slug: `tenant-b-${crypto.randomUUID().slice(0, 8)}` },
    });
    tenantAId = tenantA.id;
    tenantBId = tenantB.id;

    const orgA1 = await prisma.organization.create({
      data: {
        tenantId: tenantAId,
        name: 'Alpha HQ',
        slug: `alpha-hq-${crypto.randomUUID().slice(0, 8)}`,
        type: OrganizationType.ENTERPRISE,
        productEdition: ProductEdition.ENTERPRISE,
      },
    });
    const orgA2 = await prisma.organization.create({
      data: {
        tenantId: tenantAId,
        name: 'Alpha Academy',
        slug: `alpha-acad-${crypto.randomUUID().slice(0, 8)}`,
        type: OrganizationType.SCHOOL,
        productEdition: ProductEdition.EDUCATION,
      },
    });
    const orgB1 = await prisma.organization.create({
      data: {
        tenantId: tenantBId,
        name: 'Beta Corp',
        slug: `beta-corp-${crypto.randomUUID().slice(0, 8)}`,
        type: OrganizationType.ENTERPRISE,
        productEdition: ProductEdition.ENTERPRISE,
      },
    });
    orgA1Id = orgA1.id;
    orgA2Id = orgA2.id;
    orgB1Id = orgB1.id;

    // Seed devices (trigger auto-populates tenantId from organizations)
    const dA1 = await prisma.device.create({
      data: {
        organizationId: orgA1Id,
        hostname: 'alpha-hq-pc-01',
        os: 'windows',
        architecture: 'x86_64',
        status: DeviceStatus.ACTIVE,
        enrollmentStatus: EnrollmentStatus.COMPLETED,
        deviceSecretHash: 'unused-ed25519',
        agentVersion: '0.2.0',
      },
    });
    const dA2 = await prisma.device.create({
      data: {
        organizationId: orgA2Id,
        hostname: 'alpha-acad-pc-01',
        os: 'windows',
        architecture: 'x86_64',
        status: DeviceStatus.ACTIVE,
        enrollmentStatus: EnrollmentStatus.COMPLETED,
        deviceSecretHash: 'unused-ed25519',
        agentVersion: '0.2.0',
      },
    });
    const dB1 = await prisma.device.create({
      data: {
        organizationId: orgB1Id,
        hostname: 'beta-corp-pc-01',
        os: 'windows',
        architecture: 'x86_64',
        status: DeviceStatus.ACTIVE,
        enrollmentStatus: EnrollmentStatus.COMPLETED,
        deviceSecretHash: 'unused-ed25519',
        agentVersion: '0.2.0',
      },
    });
    deviceA1Id = dA1.id;
    deviceA2Id = dA2.id;
    deviceB1Id = dB1.id;

    // Seed policies & durable commands in both orgs
    await prisma.policy.createMany({
      data: [
        { organizationId: orgA1Id, name: 'Alpha Policy', category: 'SECURITY' },
        { organizationId: orgB1Id, name: 'Beta Policy', category: 'SECURITY' },
      ],
    });
    await prisma.deviceCommand.createMany({
      data: [
        {
          organizationId: orgA1Id,
          deviceId: deviceA1Id,
          type: CommandType.REFRESH_POLICY,
          status: CommandStatus.PENDING,
          expiresAt: new Date(Date.now() + 300_000),
        },
        {
          organizationId: orgB1Id,
          deviceId: deviceB1Id,
          type: CommandType.LOCK_DEVICE,
          status: CommandStatus.PENDING,
          expiresAt: new Date(Date.now() + 300_000),
        },
      ],
    });
  });

  it('enables FORCE ROW LEVEL SECURITY on all 11 tenant tables and provisions non-superuser veyonix_app role', async () => {
    const roles = await prisma.$queryRaw<
      Array<{ rolname: string; rolsuper: boolean; rolbypassrls: boolean }>
    >`SELECT rolname, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'veyonix_app'`;
    expect(roles).toHaveLength(1);
    expect(roles[0]?.rolsuper).toBe(false);
    expect(roles[0]?.rolbypassrls).toBe(false);

    const rlsTables = await prisma.$queryRaw<
      Array<{ relname: string; relrowsecurity: boolean; relforcerowsecurity: boolean }>
    >`
      SELECT relname, relrowsecurity, relforcerowsecurity
      FROM pg_class
      WHERE relname IN (
        'sites', 'device_groups', 'organization_features', 'devices', 'policies',
        'compiled_policies', 'device_commands', 'telemetry_batches',
        'telemetry_host_metrics', 'telemetry_activity_events', 'device_update_rollouts'
      )
      ORDER BY relname
    `;
    expect(rlsTables).toHaveLength(11);
    for (const row of rlsTables) {
      expect(row.relrowsecurity).toBe(true);
      expect(row.relforcerowsecurity).toBe(true);
    }
  });

  it('FAILS CLOSED: raw SELECT under veyonix_app with no context or missing organizationId returns 0 rows', async () => {
    // 1. No context at all
    const noCtxRows = await prisma.$transaction(async (tx) => {
      await tx.$executeRaw`SET LOCAL ROLE veyonix_app`;
      return tx.$queryRaw<Array<{ id: string }>>`SELECT id FROM "devices"`;
    });
    expect(noCtxRows).toHaveLength(0);

    // 2. ORG mode with tenant_id set but organization_id omitted/empty — MUST NOT fall open!
    const missingOrgRows = await prisma.$transaction(async (tx) => {
      await tx.$executeRaw`SET LOCAL ROLE veyonix_app`;
      await tx.$executeRaw`
        SELECT
          set_config('app.scope_mode', 'ORG', true),
          set_config('app.tenant_id', ${tenantAId}, true),
          set_config('app.organization_id', '', true),
          set_config('app.tenant_admin_authorized', 'false', true)
      `;
      return tx.$queryRaw<Array<{ id: string }>>`SELECT id FROM "devices"`;
    });
    expect(missingOrgRows).toHaveLength(0);
  });

  it('ISOLATES ORG READS: raw query omitting WHERE organizationId under Org A returns ONLY Org A rows (0 from Org A2 or Org B)', async () => {
    const visibleDevices = await withOrgContext(
      prisma,
      { tenantId: tenantAId, organizationId: orgA1Id },
      async (tx) => {
        await tx.$executeRaw`SET LOCAL ROLE veyonix_app`;
        return tx.$queryRaw<Array<{ id: string; organizationId: string }>>`
          SELECT id, "organizationId" FROM "devices"
        `;
      },
    );
    expect(visibleDevices).toHaveLength(1);
    expect(visibleDevices[0]?.id).toBe(deviceA1Id);
    expect(visibleDevices[0]?.organizationId).toBe(orgA1Id);

    const visibleCommands = await withOrgContext(
      prisma,
      { tenantId: tenantAId, organizationId: orgA1Id },
      async (tx) => {
        await tx.$executeRaw`SET LOCAL ROLE veyonix_app`;
        return tx.$queryRaw<Array<{ deviceId: string }>>`SELECT "deviceId" FROM "device_commands"`;
      },
    );
    expect(visibleCommands).toHaveLength(1);
    expect(visibleCommands[0]?.deviceId).toBe(deviceA1Id);

    const visiblePolicies = await withOrgContext(
      prisma,
      { tenantId: tenantAId, organizationId: orgA1Id },
      async (tx) => {
        await tx.$executeRaw`SET LOCAL ROLE veyonix_app`;
        return tx.$queryRaw<Array<{ name: string }>>`SELECT name FROM "policies"`;
      },
    );
    expect(visiblePolicies.map((p) => p.name)).toEqual(['Alpha Policy']);
  });

  it('BLOCKS CROSS-ORG WRITES: INSERT targeting Org B inside Org A RLS context is rejected by PostgreSQL', async () => {
    await expect(
      withOrgContext(prisma, { tenantId: tenantAId, organizationId: orgA1Id }, async (tx) => {
        await tx.$executeRaw`SET LOCAL ROLE veyonix_app`;
        await tx.$executeRaw`
          INSERT INTO "policies" ("organizationId", "name", "category", "updatedAt")
          VALUES (${orgB1Id}::uuid, 'Injected Policy', 'SECURITY', NOW())
        `;
      }),
    ).rejects.toThrow();
  });

  it('SUPPORTS EXPLICIT TENANT_ADMIN READS scoped strictly to own tenant and rejects unauthorized calls', async () => {
    // Unauthorized tenant-admin attempt fails closed before touching DB
    await expect(
      withTenantAdminContext(prisma, { tenantId: tenantAId, authorized: false }, async () => {
        return 'unreachable';
      }),
    ).rejects.toThrow(ForbiddenError);

    // Authorized tenant-admin sees BOTH Org A1 and Org A2 inside Tenant A, and ZERO rows from Tenant B
    const tenantADevices = await withTenantAdminContext(
      prisma,
      { tenantId: tenantAId, authorized: true },
      async (tx) => {
        await tx.$executeRaw`SET LOCAL ROLE veyonix_app`;
        return tx.$queryRaw<Array<{ id: string }>>`SELECT id FROM "devices" ORDER BY hostname`;
      },
    );
    const ids = tenantADevices.map((d) => d.id);
    expect(ids).toContain(deviceA1Id);
    expect(ids).toContain(deviceA2Id);
    expect(ids).not.toContain(deviceB1Id);
    expect(ids).toHaveLength(2);
  });

  it('auto-populates authoritative tenantId via trigger and rejects cross-tenant spoofing', async () => {
    const dev = await prisma.device.findUniqueOrThrow({ where: { id: deviceA1Id } });
    expect(dev.tenantId).toBe(tenantAId);

    // Attempting to insert a site with Org A1 but Tenant B must fail at trigger
    await expect(
      prisma.site.create({
        data: {
          tenantId: tenantBId,
          organizationId: orgA1Id,
          name: 'Spoofed Site',
        },
      }),
    ).rejects.toThrow();
  });

  it('enforces cross-partition telemetry idempotency via telemetry_event_dedup and RLS on partitioned tables', async () => {
    const eventId = crypto.randomUUID();
    const batchId = crypto.randomUUID();
    const occurredAt = new Date('2026-12-12T00:00:00Z');

    // First ingestion claims eventId and writes into partitioned telemetry_host_metrics
    const firstClaim = await prisma.$queryRaw<Array<{ eventId: string }>>`
      INSERT INTO "telemetry_event_dedup" ("deviceId", "eventId", "occurredAt")
      VALUES (${deviceA1Id}::uuid, ${eventId}::uuid, ${occurredAt})
      ON CONFLICT ("deviceId", "eventId") DO NOTHING
      RETURNING "eventId"
    `;
    expect(firstClaim).toHaveLength(1);

    await prisma.$executeRaw`
      INSERT INTO "telemetry_host_metrics" ("eventId", "organizationId", "deviceId", "occurredAt", "cpuPercent")
      VALUES (${eventId}::uuid, ${orgA1Id}::uuid, ${deviceA1Id}::uuid, ${occurredAt}, 42.5)
    `;
    await prisma.telemetryBatch.create({
      data: {
        deviceId: deviceA1Id,
        batchId,
        organizationId: orgA1Id,
        acceptedCount: 1,
        duplicateCount: 0,
      },
    });

    // Retry of identical eventId is deduplicated cleanly (0 newly claimed)
    const retryClaim = await prisma.$queryRaw<Array<{ eventId: string }>>`
      INSERT INTO "telemetry_event_dedup" ("deviceId", "eventId", "occurredAt")
      VALUES (${deviceA1Id}::uuid, ${eventId}::uuid, ${occurredAt})
      ON CONFLICT ("deviceId", "eventId") DO NOTHING
      RETURNING "eventId"
    `;
    expect(retryClaim).toHaveLength(0);

    // RLS isolation on partitioned telemetry_host_metrics: Org B sees 0 rows, Org A1 sees 1 row
    const orgBMetrics = await withOrgContext(
      prisma,
      { tenantId: tenantBId, organizationId: orgB1Id },
      async (tx) => {
        await tx.$executeRaw`SET LOCAL ROLE veyonix_app`;
        return tx.$queryRaw<
          Array<{ eventId: string }>
        >`SELECT "eventId" FROM "telemetry_host_metrics"`;
      },
    );
    expect(orgBMetrics).toHaveLength(0);

    const orgAMetrics = await withOrgContext(
      prisma,
      { tenantId: tenantAId, organizationId: orgA1Id },
      async (tx) => {
        await tx.$executeRaw`SET LOCAL ROLE veyonix_app`;
        return tx.$queryRaw<
          Array<{ eventId: string }>
        >`SELECT "eventId" FROM "telemetry_host_metrics"`;
      },
    );
    expect(orgAMetrics).toHaveLength(1);
    expect(orgAMetrics[0]?.eventId).toBe(eventId);
  });
});
