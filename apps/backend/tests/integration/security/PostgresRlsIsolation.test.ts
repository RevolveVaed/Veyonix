import { describe, it, expect, beforeEach } from 'vitest';
import crypto from 'node:crypto';
import { prisma } from '../setup';
import {
  assertRuntimeDatabaseRole,
  createPrismaClient,
  runCleanupExpiredRecords,
  withDeviceContext,
  withOrgContext,
  withTenantAdminContext,
} from '@/bootstrap/prisma';
import {
  CommandStatus,
  CommandType,
  DeviceStatus,
  EnrollmentStatus,
  OrganizationType,
  ProductEdition,
} from '@/generated/prisma/client';
import { ForbiddenError } from '@shared/errors/DomainError';
import { PolicyAction } from '@veyonix/shared-types';
import { PrismaAnalyticsRepository } from '@/modules/analytics/infrastructure/prisma/analytics.prisma.repository';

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

  it('enables FORCE ROW LEVEL SECURITY on all 19 tenant tables and provisions non-superuser veyonix_app & veyonix_runtime roles', async () => {
    const roles = await prisma.$queryRaw<
      Array<{
        rolname: string;
        rolsuper: boolean;
        rolbypassrls: boolean;
        rolcanlogin: boolean;
        rolcreatedb: boolean;
        rolcreaterole: boolean;
      }>
    >`
      SELECT rolname, rolsuper, rolbypassrls, rolcanlogin, rolcreatedb, rolcreaterole
      FROM pg_roles
      WHERE rolname IN ('veyonix_app', 'veyonix_runtime')
      ORDER BY rolname
    `;
    expect(roles).toHaveLength(2);
    const appRole = roles.find((r) => r.rolname === 'veyonix_app');
    const runtimeRole = roles.find((r) => r.rolname === 'veyonix_runtime');
    expect(appRole?.rolsuper).toBe(false);
    expect(appRole?.rolbypassrls).toBe(false);
    expect(runtimeRole?.rolcanlogin).toBe(true);
    expect(runtimeRole?.rolsuper).toBe(false);
    expect(runtimeRole?.rolbypassrls).toBe(false);
    expect(runtimeRole?.rolcreatedb).toBe(false);
    expect(runtimeRole?.rolcreaterole).toBe(false);

    const rlsTables = await prisma.$queryRaw<
      Array<{ relname: string; relrowsecurity: boolean; relforcerowsecurity: boolean }>
    >`
      SELECT relname, relrowsecurity, relforcerowsecurity
      FROM pg_class
      WHERE relname IN (
        'sites', 'device_groups', 'organization_features', 'devices', 'policies',
        'policy_assignments', 'policy_versions', 'compiled_policies', 'device_commands',
        'telemetry_batches', 'telemetry_host_metrics', 'telemetry_activity_events',
        'telemetry_event_dedup', 'device_update_rollouts', 'device_assignments',
        'device_group_memberships', 'enrollment_tokens', 'invitations', 'audit_logs'
      )
      ORDER BY relname
    `;
    expect(rlsTables).toHaveLength(19);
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

  it('IRA-002: enforces tenant ownership on policy_assignments (TENANT/SITE/GROUP/DEVICE) and compiled_policies triggers/RLS', async () => {
    const policyA = await prisma.policy.findFirstOrThrow({ where: { organizationId: orgA1Id } });
    const policyB = await prisma.policy.findFirstOrThrow({ where: { organizationId: orgB1Id } });

    const siteA = await prisma.site.create({
      data: { organizationId: orgA1Id, tenantId: tenantAId, name: 'Site A' },
    });
    const siteB = await prisma.site.create({
      data: { organizationId: orgB1Id, tenantId: tenantBId, name: 'Site B' },
    });
    const groupA = await prisma.deviceGroup.create({
      data: { organizationId: orgA1Id, tenantId: tenantAId, siteId: siteA.id, name: 'Group A' },
    });
    const groupB = await prisma.deviceGroup.create({
      data: { organizationId: orgB1Id, tenantId: tenantBId, siteId: siteB.id, name: 'Group B' },
    });

    const assignerId = crypto.randomUUID();

    // Valid assignments for Org A's own tenant, site, and group succeed and populate organizationId/tenantId
    const tenantAssignment = await prisma.policyAssignment.create({
      data: {
        policyId: policyA.id,
        targetType: 'TENANT',
        targetId: tenantAId,
        priority: 1,
        assignedBy: assignerId,
      },
    });
    expect(tenantAssignment.organizationId).toBe(orgA1Id);
    expect(tenantAssignment.tenantId).toBe(tenantAId);

    const siteAssignment = await prisma.policyAssignment.create({
      data: {
        policyId: policyA.id,
        targetType: 'SITE',
        targetId: siteA.id,
        priority: 2,
        assignedBy: assignerId,
      },
    });
    expect(siteAssignment.organizationId).toBe(orgA1Id);

    const groupAssignment = await prisma.policyAssignment.create({
      data: {
        policyId: policyA.id,
        targetType: 'GROUP',
        targetId: groupA.id,
        priority: 3,
        assignedBy: assignerId,
      },
    });
    expect(groupAssignment.organizationId).toBe(orgA1Id);

    // RLS isolation: Org B cannot read Org A's policy_assignments
    const orgBAssignments = await withOrgContext(
      prisma,
      { tenantId: tenantBId, organizationId: orgB1Id },
      async (tx) => {
        await tx.$executeRaw`SET LOCAL ROLE veyonix_app`;
        return tx.$queryRaw<Array<{ id: string }>>`SELECT id FROM "policy_assignments"`;
      },
    );
    expect(orgBAssignments).toHaveLength(0);

    // Cross-tenant target rejections at trigger level
    await expect(
      prisma.policyAssignment.create({
        data: {
          policyId: policyA.id,
          targetType: 'TENANT',
          targetId: tenantBId,
          assignedBy: assignerId,
        },
      }),
    ).rejects.toThrow();

    await expect(
      prisma.policyAssignment.create({
        data: {
          policyId: policyA.id,
          targetType: 'SITE',
          targetId: siteB.id,
          assignedBy: assignerId,
        },
      }),
    ).rejects.toThrow();

    await expect(
      prisma.policyAssignment.create({
        data: {
          policyId: policyA.id,
          targetType: 'GROUP',
          targetId: groupB.id,
          assignedBy: assignerId,
        },
      }),
    ).rejects.toThrow();

    await expect(
      prisma.policyAssignment.create({
        data: {
          policyId: policyA.id,
          targetType: 'DEVICE',
          targetId: deviceB1Id,
          assignedBy: assignerId,
        },
      }),
    ).rejects.toThrow();

    // Mismatched explicit organizationId on policyAssignment INSERT or UPDATE must fail
    await expect(
      prisma.policyAssignment.create({
        data: {
          policyId: policyA.id,
          targetType: 'SITE',
          targetId: siteA.id,
          organizationId: orgB1Id,
          tenantId: tenantBId,
          assignedBy: assignerId,
        },
      }),
    ).rejects.toThrow();

    await expect(
      prisma.policyAssignment.update({
        where: { id: siteAssignment.id },
        data: { policyId: policyB.id },
      }),
    ).rejects.toThrow();

    // compiled_policies trigger MUST reject spoofed organizationId / tenantId (IRA-002 SQLSTATE 42501)
    await expect(
      prisma.$executeRaw`
        INSERT INTO "compiled_policies" (
          "deviceId", "tenantId", "organizationId", "version", "policyHash", "configuration"
        ) VALUES (
          ${deviceA1Id}::uuid, ${tenantBId}::uuid, ${orgB1Id}::uuid, 1, 'hash-spoof', '{}'::jsonb
        )
      `,
    ).rejects.toThrow(/42501|does not match authoritative device/i);

    await prisma.$executeRaw`
      INSERT INTO "compiled_policies" (
        "deviceId", "tenantId", "organizationId", "version", "policyHash", "configuration"
      ) VALUES (
        ${deviceA1Id}::uuid, ${tenantAId}::uuid, ${orgA1Id}::uuid, 99, 'hash-valid', '{}'::jsonb
      )
    `;

    // Cross-tenant UPDATE on compiled_policies must be rejected
    await expect(
      prisma.$executeRaw`
        UPDATE "compiled_policies"
        SET "organizationId" = ${orgB1Id}::uuid, "tenantId" = ${tenantBId}::uuid
        WHERE "deviceId" = ${deviceA1Id}::uuid AND "version" = 99
      `,
    ).rejects.toThrow(/42501|cross-organization|cross-tenant|does not match/i);
  });

  it('IRA-001: enforces live RLS under dedicated veyonix_runtime role across pool reuse, rollbacks, concurrency, and DEVICE scope', async () => {
    // 1. Privileged migration-owner connection MUST fail strict runtime role check
    await expect(assertRuntimeDatabaseRole(prisma, true)).rejects.toThrow(
      /Refusing to run with privileged PostgreSQL role/i,
    );

    const runtimeConnectionString =
      process.env['DATABASE_RUNTIME_URL'] ??
      (() => {
        const baseUrl = new URL(process.env['DATABASE_URL']!);
        baseUrl.username = 'veyonix_runtime';
        baseUrl.password = '';
        return baseUrl.toString();
      })();

    // Single-connection pool forces connection reuse across every sequential transaction
    const managedRuntime = createPrismaClient({
      connectionString: runtimeConnectionString,
      poolMin: 1,
      poolMax: 1,
    });

    try {
      const runtimePrisma = managedRuntime.prisma;
      const roleInfo = await assertRuntimeDatabaseRole(runtimePrisma, true);
      expect(roleInfo.roleName).toBe('veyonix_runtime');
      expect(roleInfo.isSuperuser).toBe(false);
      expect(roleInfo.bypassesRls).toBe(false);

      // 2. Runtime role has zero DDL or _prisma_migrations privileges
      await expect(
        runtimePrisma.$queryRaw`SELECT id FROM "_prisma_migrations" LIMIT 1`,
      ).rejects.toThrow(/42501|permission denied/i);
      await expect(
        runtimePrisma.$executeRaw`CREATE TABLE "unauthorized_ddl_probe" (id int)`,
      ).rejects.toThrow(/42501|permission denied/i);

      // 3. Unscoped query via repository client fails closed (0 rows)
      expect(await runtimePrisma.device.findMany()).toHaveLength(0);
      expect(await runtimePrisma.policy.findMany()).toHaveLength(0);

      // 4. Org A1 context sees ONLY Org A1 devices via AsyncLocalStorage proxy
      const orgADevices = await withOrgContext(
        runtimePrisma,
        { tenantId: tenantAId, organizationId: orgA1Id },
        () => runtimePrisma.device.findMany(),
      );
      expect(orgADevices.map((d) => d.id)).toEqual([deviceA1Id]);

      // 5. Connection reuse after committed tx has NO stale GUC state (returns 0 rows)
      expect(await runtimePrisma.device.findMany()).toHaveLength(0);

      // 6. Connection reuse after ROLLED BACK tx has NO stale GUC state
      await expect(
        withOrgContext(
          runtimePrisma,
          { tenantId: tenantAId, organizationId: orgA1Id },
          async () => {
            const found = await runtimePrisma.device.findMany();
            expect(found).toHaveLength(1);
            throw new Error('force-rollback');
          },
        ),
      ).rejects.toThrow('force-rollback');
      expect(await runtimePrisma.device.findMany()).toHaveLength(0);

      // 7. Nested cross-organization context switch is rejected
      await expect(
        withOrgContext(runtimePrisma, { tenantId: tenantAId, organizationId: orgA1Id }, () =>
          withOrgContext(runtimePrisma, { tenantId: tenantBId, organizationId: orgB1Id }, () =>
            runtimePrisma.device.findMany(),
          ),
        ),
      ).rejects.toThrow(ForbiddenError);

      // 8. DEVICE scope isolates strictly to single device (cannot read other org devices or policies)
      const deviceScopedDevices = await withDeviceContext(
        runtimePrisma,
        { tenantId: tenantAId, organizationId: orgA1Id, deviceId: deviceA1Id },
        () => runtimePrisma.device.findMany(),
      );
      expect(deviceScopedDevices.map((d) => d.id)).toEqual([deviceA1Id]);

      const deviceScopedPolicies = await withDeviceContext(
        runtimePrisma,
        { tenantId: tenantAId, organizationId: orgA1Id, deviceId: deviceA1Id },
        () => runtimePrisma.policy.findMany(),
      );
      expect(deviceScopedPolicies).toHaveLength(0);

      // DEVICE scope cannot INSERT or DELETE devices
      await expect(
        withDeviceContext(
          runtimePrisma,
          { tenantId: tenantAId, organizationId: orgA1Id, deviceId: deviceA1Id },
          () => runtimePrisma.device.delete({ where: { id: deviceA1Id } }),
        ),
      ).rejects.toThrow();

      // 9. Concurrent interleaved requests on multi-connection pool stay strictly isolated
      const concurrentPool = createPrismaClient({
        connectionString: runtimeConnectionString,
        poolMin: 2,
        poolMax: 4,
      });
      try {
        const results = await Promise.all(
          Array.from({ length: 10 }, (_, idx) => {
            const isA = idx % 2 === 0;
            const ctx = isA
              ? { tenantId: tenantAId, organizationId: orgA1Id }
              : { tenantId: tenantBId, organizationId: orgB1Id };
            return withOrgContext(concurrentPool.prisma, ctx, async () => {
              const rows = await concurrentPool.prisma.device.findMany();
              return { isA, ids: rows.map((r) => r.id) };
            });
          }),
        );
        for (const r of results) {
          expect(r.ids).toEqual([r.isA ? deviceA1Id : deviceB1Id]);
        }
      } finally {
        await concurrentPool.disconnect();
      }
    } finally {
      await managedRuntime.disconnect();
    }
  });

  it('IRA-001 Tier 0B: closes telemetry child-partition RLS bypass, revokes PUBLIC EXECUTE on all SECURITY DEFINER functions, drops veyonix_resolve_policy_scope, and isolates bounded maintenance cleanup', async () => {
    const childPartitions = [
      'telemetry_host_metrics_2026_12',
      'telemetry_host_metrics_2027_01',
      'telemetry_host_metrics_default',
      'telemetry_activity_events_2026_12',
      'telemetry_activity_events_2027_01',
      'telemetry_activity_events_default',
    ] as const;

    // 1. Seed telemetry rows across partitions for Org A and Org B
    const eventAId = crypto.randomUUID();
    const eventBId = crypto.randomUUID();
    const activityAId = crypto.randomUUID();
    const activityBId = crypto.randomUUID();
    const occurredAt = new Date('2026-12-15T12:00:00Z');

    await prisma.$executeRaw`
      INSERT INTO "telemetry_host_metrics" ("eventId", "organizationId", "deviceId", "occurredAt", "cpuPercent")
      VALUES
        (${eventAId}::uuid, ${orgA1Id}::uuid, ${deviceA1Id}::uuid, ${occurredAt}, 21.5),
        (${eventBId}::uuid, ${orgB1Id}::uuid, ${deviceB1Id}::uuid, ${occurredAt}, 88.0)
    `;
    await prisma.$executeRaw`
      INSERT INTO "telemetry_activity_events" ("eventId", "organizationId", "deviceId", "occurredAt", "eventType", "action")
      VALUES
        (${activityAId}::uuid, ${orgA1Id}::uuid, ${deviceA1Id}::uuid, ${occurredAt}, 'PROCESS_START', 'ALLOWED'),
        (${activityBId}::uuid, ${orgB1Id}::uuid, ${deviceB1Id}::uuid, ${occurredAt}, 'PROCESS_START', 'ALLOWED')
    `;

    // 2. Verify ALL 6 child partitions have ENABLE + FORCE RLS and ZERO direct privileges
    const partitionMeta = await prisma.$queryRaw<
      Array<{
        relname: string;
        relrowsecurity: boolean;
        relforcerowsecurity: boolean;
        rtSel: boolean;
        rtIns: boolean;
        rtUpd: boolean;
        rtDel: boolean;
        pubSel: boolean;
      }>
    >`
      SELECT
        c.relname,
        c.relrowsecurity,
        c.relforcerowsecurity,
        has_table_privilege('veyonix_runtime', c.oid, 'SELECT') AS "rtSel",
        has_table_privilege('veyonix_runtime', c.oid, 'INSERT') AS "rtIns",
        has_table_privilege('veyonix_runtime', c.oid, 'UPDATE') AS "rtUpd",
        has_table_privilege('veyonix_runtime', c.oid, 'DELETE') AS "rtDel",
        has_table_privilege('public', c.oid, 'SELECT') AS "pubSel"
      FROM pg_inherits inh
      JOIN pg_class c ON c.oid = inh.inhrelid
      JOIN pg_class p ON p.oid = inh.inhparent
      WHERE p.relname IN ('telemetry_host_metrics', 'telemetry_activity_events')
      ORDER BY c.relname
    `;
    expect(partitionMeta.map((r) => r.relname).sort()).toEqual([...childPartitions].sort());
    for (const part of partitionMeta) {
      expect(part.relrowsecurity).toBe(true);
      expect(part.relforcerowsecurity).toBe(true);
      expect(part.rtSel).toBe(false);
      expect(part.rtIns).toBe(false);
      expect(part.rtUpd).toBe(false);
      expect(part.rtDel).toBe(false);
      expect(part.pubSel).toBe(false);
    }

    // 3. Verify future partition created via DDL automatically inherits FORCE RLS & revoked direct access
    await expect(
      prisma.$transaction(async (tx) => {
        await tx.$executeRawUnsafe(`
          CREATE TABLE public."telemetry_host_metrics_2027_03"
          PARTITION OF public."telemetry_host_metrics"
          FOR VALUES FROM ('2027-03-01T00:00:00Z') TO ('2027-04-01T00:00:00Z')
        `);
        const [newPart] = await tx.$queryRaw<
          Array<{ relrowsecurity: boolean; relforcerowsecurity: boolean; rtSel: boolean }>
        >`
          SELECT
            relrowsecurity,
            relforcerowsecurity,
            has_table_privilege('veyonix_runtime', oid, 'SELECT') AS "rtSel"
          FROM pg_class
          WHERE relname = 'telemetry_host_metrics_2027_03'
        `;
        expect(newPart?.relrowsecurity).toBe(true);
        expect(newPart?.relforcerowsecurity).toBe(true);
        expect(newPart?.rtSel).toBe(false);
        throw new Error('ROLLBACK_FUTURE_PARTITION_TEST');
      }),
    ).rejects.toThrow('ROLLBACK_FUTURE_PARTITION_TEST');

    // 4. Verify ZERO default PUBLIC EXECUTE on ALL veyonix_* functions & veyonix_resolve_policy_scope dropped
    const fnPrivileges = await prisma.$queryRaw<
      Array<{ proname: string; pubExec: boolean; rtExec: boolean; mntExec: boolean }>
    >`
      SELECT
        p.proname,
        has_function_privilege('public', p.oid, 'EXECUTE') AS "pubExec",
        has_function_privilege('veyonix_runtime', p.oid, 'EXECUTE') AS "rtExec",
        has_function_privilege('veyonix_maintenance', p.oid, 'EXECUTE') AS "mntExec"
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
      WHERE n.nspname = 'public' AND p.proname LIKE 'veyonix_%'
      ORDER BY p.proname
    `;
    expect(fnPrivileges.length).toBeGreaterThan(0);
    expect(fnPrivileges.some((f) => f.proname === 'veyonix_resolve_policy_scope')).toBe(false);
    for (const fn of fnPrivileges) {
      expect(fn.pubExec).toBe(false);
    }
    const cleanupFn = fnPrivileges.find((f) => f.proname === 'veyonix_cleanup_expired_records');
    expect(cleanupFn).toBeDefined();
    expect(cleanupFn?.rtExec).toBe(false);
    expect(cleanupFn?.mntExec).toBe(true);

    // 5. Connect as live veyonix_runtime and prove direct child-partition DML/SELECT all fail with 42501
    //    while parent partitioned table queries remain isolated and functional
    const runtimeConnectionString =
      process.env['DATABASE_RUNTIME_URL'] ??
      (() => {
        const baseUrl = new URL(process.env['DATABASE_URL']!);
        baseUrl.username = 'veyonix_runtime';
        baseUrl.password = '';
        return baseUrl.toString();
      })();
    const maintenanceConnectionString =
      process.env['DATABASE_MAINTENANCE_URL'] ??
      (() => {
        const baseUrl = new URL(process.env['DATABASE_URL']!);
        baseUrl.username = 'veyonix_maintenance';
        baseUrl.password = '';
        return baseUrl.toString();
      })();

    const managedRuntime = createPrismaClient({
      connectionString: runtimeConnectionString,
      poolMin: 1,
      poolMax: 2,
    });
    const managedMaintenance = createPrismaClient({
      connectionString: maintenanceConnectionString,
      poolMin: 1,
      poolMax: 2,
    });

    try {
      const runtimePrisma = managedRuntime.prisma;
      const maintenancePrisma = managedMaintenance.prisma;

      // Direct SELECT on every child partition with NO context, ORG context, and DEVICE context MUST fail (42501)
      for (const partition of childPartitions) {
        await expect(
          runtimePrisma.$queryRawUnsafe(`SELECT "eventId" FROM public."${partition}" LIMIT 1`),
        ).rejects.toThrow(/42501|permission denied/i);

        await expect(
          withOrgContext(runtimePrisma, { tenantId: tenantAId, organizationId: orgA1Id }, (tx) =>
            tx.$queryRawUnsafe(`SELECT "eventId" FROM public."${partition}" LIMIT 1`),
          ),
        ).rejects.toThrow(/42501|permission denied/i);
      }

      // Direct INSERT/UPDATE/DELETE on child partition MUST fail (42501)
      await expect(
        withOrgContext(
          runtimePrisma,
          { tenantId: tenantAId, organizationId: orgA1Id },
          (tx) =>
            tx.$executeRaw`
            INSERT INTO public."telemetry_host_metrics_2026_12"
              ("eventId", "organizationId", "deviceId", "occurredAt", "cpuPercent")
            VALUES (${crypto.randomUUID()}::uuid, ${orgA1Id}::uuid, ${deviceA1Id}::uuid, ${occurredAt}, 10.0)
          `,
        ),
      ).rejects.toThrow(/42501|permission denied/i);

      await expect(
        withOrgContext(
          runtimePrisma,
          { tenantId: tenantAId, organizationId: orgA1Id },
          (tx) => tx.$executeRaw`DELETE FROM public."telemetry_host_metrics_2026_12"`,
        ),
      ).rejects.toThrow(/42501|permission denied/i);

      // Parent table queries via veyonix_runtime STILL succeed and enforce strict ORG & DEVICE isolation
      const parentNoCtx = await runtimePrisma.$queryRaw<Array<{ eventId: string }>>`
        SELECT "eventId" FROM public."telemetry_host_metrics"
      `;
      expect(parentNoCtx).toHaveLength(0);

      const parentOrgA = await withOrgContext(
        runtimePrisma,
        { tenantId: tenantAId, organizationId: orgA1Id },
        (tx) =>
          tx.$queryRaw<Array<{ eventId: string }>>`
            SELECT "eventId" FROM public."telemetry_host_metrics"
          `,
      );
      expect(parentOrgA.map((r) => r.eventId)).toEqual([eventAId]);

      const parentDeviceInsertId = crypto.randomUUID();
      await withDeviceContext(
        runtimePrisma,
        { tenantId: tenantAId, organizationId: orgA1Id, deviceId: deviceA1Id },
        async (tx) => {
          await tx.$executeRaw`
            INSERT INTO public."telemetry_host_metrics"
              ("eventId", "organizationId", "deviceId", "occurredAt", "cpuPercent")
            VALUES (${parentDeviceInsertId}::uuid, ${orgA1Id}::uuid, ${deviceA1Id}::uuid, ${occurredAt}, 33.3)
          `;
          const visible = await tx.$queryRaw<Array<{ eventId: string }>>`
            SELECT "eventId" FROM public."telemetry_host_metrics" ORDER BY "cpuPercent"
          `;
          expect(visible.map((r) => r.eventId)).toEqual([eventAId, parentDeviceInsertId]);
        },
      );

      // veyonix_runtime CANNOT execute veyonix_cleanup_expired_records even when setting maintenance_authorized
      await expect(
        runCleanupExpiredRecords(runtimePrisma, new Date(Date.now() - 48 * 3600_000), {
          authorized: true,
        }),
      ).rejects.toThrow(/42501|permission denied/i);

      // audit_logs UPDATE/DELETE denied at SQL privilege layer for veyonix_runtime
      await expect(
        withOrgContext(
          runtimePrisma,
          { tenantId: tenantAId, organizationId: orgA1Id },
          (tx) => tx.$executeRaw`DELETE FROM public."audit_logs"`,
        ),
      ).rejects.toThrow(/42501|permission denied/i);

      // 6. Verify veyonix_maintenance isolation & bounded cleanup controls
      const maintRole = await assertRuntimeDatabaseRole(maintenancePrisma, true);
      expect(maintRole.roleName).toBe('veyonix_maintenance');
      expect(maintRole.isSuperuser).toBe(false);
      expect(maintRole.bypassesRls).toBe(false);

      // Maintenance role CANNOT directly read tenant tables
      await expect(
        maintenancePrisma.$queryRaw`SELECT id FROM public."devices" LIMIT 1`,
      ).rejects.toThrow(/42501|permission denied/i);

      // Calling cleanup without authorized: true fails at app boundary AND direct SQL call without GUC fails with 42501
      await expect(
        runCleanupExpiredRecords(maintenancePrisma, new Date(Date.now() - 48 * 3600_000), {
          authorized: false,
        }),
      ).rejects.toThrow(ForbiddenError);

      await expect(
        maintenancePrisma.$queryRaw`
          SELECT * FROM veyonix_cleanup_expired_records(${new Date(Date.now() - 48 * 3600_000)}, 100::integer)
        `,
      ).rejects.toThrow(/42501|Maintenance authorization required/i);

      // Rejects NULL, future, and <24h cutoffs, and out-of-range batch sizes
      await expect(
        maintenancePrisma.$transaction(async (tx) => {
          await tx.$executeRaw`SELECT set_config('app.maintenance_authorized', 'true', true)`;
          return tx.$queryRaw`SELECT * FROM veyonix_cleanup_expired_records(NULL::timestamptz, 100::integer)`;
        }),
      ).rejects.toThrow(/22004|must not be NULL/i);

      await expect(
        runCleanupExpiredRecords(maintenancePrisma, new Date('9999-12-31T00:00:00Z'), {
          authorized: true,
        }),
      ).rejects.toThrow(/22023|exceeds maximum safe cutoff/i);

      await expect(
        runCleanupExpiredRecords(maintenancePrisma, new Date(Date.now() - 3600_000), {
          authorized: true,
        }),
      ).rejects.toThrow(/22023|exceeds maximum safe cutoff/i);

      await expect(
        runCleanupExpiredRecords(maintenancePrisma, new Date(Date.now() - 48 * 3600_000), {
          authorized: true,
          batchLimit: 0,
        }),
      ).rejects.toThrow(/22023|must be between 1 and 50000/i);

      // Seed one historical dedup row (>10 days old) and one recent dedup row (now),
      // verify authorized cleanup prunes ONLY the historical row
      const oldDedupId = crypto.randomUUID();
      const recentDedupId = crypto.randomUUID();
      await prisma.$executeRaw`
        INSERT INTO "telemetry_event_dedup" ("deviceId", "eventId", "occurredAt", "ingestedAt")
        VALUES
          (${deviceA1Id}::uuid, ${oldDedupId}::uuid, ${occurredAt}, NOW() - INTERVAL '10 days'),
          (${deviceA1Id}::uuid, ${recentDedupId}::uuid, ${occurredAt}, NOW())
      `;

      const cleanupResult = await runCleanupExpiredRecords(
        maintenancePrisma,
        new Date(Date.now() - 3 * 24 * 3600_000),
        { authorized: true, batchLimit: 500 },
      );
      expect(cleanupResult.prunedDedup).toBe(1);

      const remainingDedup = await prisma.telemetryEventDedup.findMany({
        where: { deviceId: deviceA1Id },
        select: { eventId: true },
      });
      expect(remainingDedup.map((r) => r.eventId)).toEqual([recentDedupId]);
    } finally {
      await managedRuntime.disconnect();
      await managedMaintenance.disconnect();
    }
  });

  it('DEF-004: veyonix_create_telemetry_partition atomically hardens detached partitions even without DDL event trigger', async () => {
    const runtimeUrl = process.env.DATABASE_RUNTIME_URL;
    const maintenanceUrl = process.env.DATABASE_MAINTENANCE_URL;
    expect(runtimeUrl).toBeTruthy();
    expect(maintenanceUrl).toBeTruthy();

    const managedRuntime = createPrismaClient({ connectionString: runtimeUrl! });
    const managedMaintenance = createPrismaClient({ connectionString: maintenanceUrl! });
    const runtimePrisma = managedRuntime.prisma;
    const maintenancePrisma = managedMaintenance.prisma;

    const rawTestPart = 'telemetry_host_metrics_2027_05';
    const safeTestPart = 'telemetry_host_metrics_2027_04';

    try {
      // 1. Inside a rolled-back transaction, disable the DDL event trigger (simulating managed PG)
      //    and prove a RAW CREATE TABLE ... PARTITION OF is exposed while
      //    veyonix_create_telemetry_partition(...) hardens & verifies BEFORE attach.
      const rollbackSentinel = new Error('DEF004_INTENTIONAL_ROLLBACK');
      let rawExposedCount = 0;
      let safeExposedCount = -1;

      await expect(
        prisma.$transaction(async (tx) => {
          const trgRows = await tx.$queryRaw<Array<{ evtname: string }>>`
            SELECT evtname FROM pg_event_trigger WHERE evtname = 'trg_veyonix_harden_telemetry_partitions'
          `;
          if (trgRows.length > 0) {
            await tx.$executeRawUnsafe(
              'ALTER EVENT TRIGGER trg_veyonix_harden_telemetry_partitions DISABLE',
            );
          }

          await tx.$executeRawUnsafe(
            `CREATE TABLE public.${rawTestPart} PARTITION OF public.telemetry_host_metrics FOR VALUES FROM ('2027-05-01 00:00:00') TO ('2027-06-01 00:00:00')`,
          );
          const exposedRaw = await tx.$queryRaw<Array<{ childPartition: string }>>`
            SELECT "childPartition" FROM veyonix_verify_telemetry_partitions()
            WHERE "childPartition" = ${rawTestPart}
          `;
          rawExposedCount = exposedRaw.length;

          // Drop raw exposed partition before testing the atomic helper
          await tx.$executeRawUnsafe(`DROP TABLE public.${rawTestPart}`);

          const created = await tx.$queryRaw<Array<{ veyonix_create_telemetry_partition: string }>>`
            SELECT veyonix_create_telemetry_partition(
              'telemetry_host_metrics',
              ${safeTestPart},
              '2027-04-01T00:00:00Z'::timestamptz,
              '2027-05-01T00:00:00Z'::timestamptz
            )
          `;
          expect(created[0]?.veyonix_create_telemetry_partition).toBe(safeTestPart);

          const exposedSafe = await tx.$queryRaw<Array<{ childPartition: string }>>`
            SELECT "childPartition" FROM veyonix_verify_telemetry_partitions()
            WHERE "childPartition" = ${safeTestPart}
          `;
          safeExposedCount = exposedSafe.length;

          throw rollbackSentinel;
        }),
      ).rejects.toThrow('DEF004_INTENTIONAL_ROLLBACK');

      // When event trigger existed and was disabled, raw CREATE TABLE left partition exposed
      expect(rawExposedCount).toBe(1);
      expect(safeExposedCount).toBe(0);

      // 2. Verify neither veyonix_runtime nor veyonix_maintenance can invoke veyonix_create_telemetry_partition
      await expect(
        runtimePrisma.$queryRaw`
          SELECT veyonix_create_telemetry_partition(
            'telemetry_host_metrics',
            'telemetry_host_metrics_2027_06',
            '2027-06-01T00:00:00Z'::timestamptz,
            '2027-07-01T00:00:00Z'::timestamptz
          )
        `,
      ).rejects.toThrow(/42501|permission denied/i);

      await expect(
        maintenancePrisma.$queryRaw`
          SELECT veyonix_create_telemetry_partition(
            'telemetry_host_metrics',
            'telemetry_host_metrics_2027_06',
            '2027-06-01T00:00:00Z'::timestamptz,
            '2027-07-01T00:00:00Z'::timestamptz
          )
        `,
      ).rejects.toThrow(/42501|permission denied/i);

      // 3. Provision committed partition via helper and verify runtime DML enforcement
      await prisma.$queryRaw`
        SELECT veyonix_create_telemetry_partition(
          'telemetry_host_metrics',
          ${safeTestPart},
          '2027-04-01T00:00:00Z'::timestamptz,
          '2027-05-01T00:00:00Z'::timestamptz
        )
      `;
      const verifierRows = await runtimePrisma.$queryRaw<Array<{ childPartition: string }>>`
        SELECT "childPartition" FROM veyonix_verify_telemetry_partitions()
      `;
      expect(verifierRows).toEqual([]);

      // Direct child SELECT/INSERT/DELETE denied for veyonix_runtime
      await expect(
        runtimePrisma.$queryRawUnsafe(`SELECT count(*) FROM public.${safeTestPart}`),
      ).rejects.toThrow(/42501|permission denied/i);

      // Insert through parent table works under DEVICE RLS, routes into telemetry_host_metrics_2027_04, invisible to Org B
      const occurredAt = new Date('2027-04-15T12:00:00Z');
      const ingestedAt = new Date('2027-04-15T12:00:00Z');
      const insertedEventId = crypto.randomUUID();
      await withDeviceContext(
        runtimePrisma,
        { tenantId: tenantAId, organizationId: orgA1Id, deviceId: deviceA1Id },
        async () => {
          await runtimePrisma.$executeRaw`
            INSERT INTO "telemetry_host_metrics" ("eventId", "tenantId", "organizationId", "deviceId", "occurredAt", "ingestedAt", "cpuPercent")
            VALUES (${insertedEventId}::uuid, ${tenantAId}::uuid, ${orgA1Id}::uuid, ${deviceA1Id}::uuid, ${occurredAt}, ${ingestedAt}, 42.5)
          `;
        },
      );

      const orgBRead = await withOrgContext(
        runtimePrisma,
        { tenantId: tenantBId, organizationId: orgB1Id },
        () =>
          runtimePrisma.$queryRaw<Array<{ eventId: string }>>`
            SELECT "eventId" FROM "telemetry_host_metrics"
            WHERE "eventId" = ${insertedEventId}::uuid
          `,
      );
      expect(orgBRead).toEqual([]);

      const orgARead = await withOrgContext(
        runtimePrisma,
        { tenantId: tenantAId, organizationId: orgA1Id },
        () =>
          runtimePrisma.$queryRaw<Array<{ eventId: string; partName: string; cpuPercent: number }>>`
            SELECT "eventId", tableoid::regclass::text AS "partName", "cpuPercent"
            FROM "telemetry_host_metrics"
            WHERE "eventId" = ${insertedEventId}::uuid
          `,
      );
      expect(orgARead).toHaveLength(1);
      expect(orgARead[0]?.partName).toBe('telemetry_host_metrics_2027_04');
      expect(orgARead[0]?.cpuPercent).toBe(42.5);
    } finally {
      await prisma.$executeRawUnsafe(`DROP TABLE IF EXISTS public.${safeTestPart}`);
      await prisma.$executeRawUnsafe(`DROP TABLE IF EXISTS public.${rawTestPart}`);
      await managedRuntime.disconnect();
      await managedMaintenance.disconnect();
    }
  });

  it('DEF-019: PrismaAnalyticsRepository persists to PostgreSQL under RLS, isolates tenants, paginates, and aggregates', async () => {
    const runtimeUrl = process.env.DATABASE_RUNTIME_URL;
    expect(runtimeUrl).toBeTruthy();

    const managedRuntime = createPrismaClient({ connectionString: runtimeUrl! });
    const runtimePrisma = managedRuntime.prisma;
    const repo = new PrismaAnalyticsRepository({ prisma: runtimePrisma });
    const freshRepo = new PrismaAnalyticsRepository({ prisma: runtimePrisma });

    try {
      // Fail-closed without active RLS context
      await expect(repo.listWebsiteVisits(deviceA1Id, 10)).rejects.toThrow(ForbiddenError);
      await expect(repo.getDeviceActivitySummary(deviceA1Id)).rejects.toThrow(ForbiddenError);

      // Write 3 website visits & 2 app usages under DEVICE A1 RLS context
      const baseMs = Date.UTC(2026, 11, 15, 10, 0, 0);
      await withDeviceContext(
        runtimePrisma,
        { tenantId: tenantAId, organizationId: orgA1Id, deviceId: deviceA1Id },
        async () => {
          await repo.saveWebsiteVisits([
            {
              id: crypto.randomUUID(),
              organizationId: orgA1Id,
              deviceId: deviceA1Id,
              url: 'https://docs.example.com/1',
              domain: 'docs.example.com',
              title: 'Docs 1',
              category: 'EDUCATION',
              durationMs: 5000,
              action: PolicyAction.ALLOW,
              visitedAt: new Date(baseMs + 1000),
            },
            {
              id: crypto.randomUUID(),
              organizationId: orgA1Id,
              deviceId: deviceA1Id,
              url: 'https://blocked.example.com/2',
              domain: 'blocked.example.com',
              category: 'SOCIAL',
              durationMs: 1000,
              action: PolicyAction.BLOCK,
              visitedAt: new Date(baseMs + 2000),
            },
            {
              id: crypto.randomUUID(),
              organizationId: orgA1Id,
              deviceId: deviceA1Id,
              url: 'https://docs.example.com/3',
              domain: 'docs.example.com',
              durationMs: 8000,
              action: PolicyAction.ALLOW,
              visitedAt: new Date(baseMs + 3000),
            },
          ]);

          await repo.saveApplicationUsage([
            {
              id: crypto.randomUUID(),
              organizationId: orgA1Id,
              deviceId: deviceA1Id,
              appName: 'VS Code',
              bundleId: 'com.microsoft.vscode',
              durationMs: 60000,
              startedAt: new Date(baseMs + 1000),
              endedAt: new Date(baseMs + 61000),
              isBlocked: false,
            },
            {
              id: crypto.randomUUID(),
              organizationId: orgA1Id,
              deviceId: deviceA1Id,
              appName: 'BlockedGame',
              durationMs: 500,
              startedAt: new Date(baseMs + 2000),
              isBlocked: true,
            },
          ]);
        },
      );

      // Cross-tenant isolation: Org B reads 0 rows & zeroed summary for Device A1
      const orgBResult = await withOrgContext(
        runtimePrisma,
        { tenantId: tenantBId, organizationId: orgB1Id },
        async () => {
          const visits = await freshRepo.listWebsiteVisits(deviceA1Id, 50);
          const usages = await freshRepo.listApplicationUsages(deviceA1Id, 50);
          const summary = await freshRepo.getDeviceActivitySummary(deviceA1Id);
          return { visits, usages, summary };
        },
      );
      expect(orgBResult.visits).toEqual([]);
      expect(orgBResult.usages).toEqual([]);
      expect(orgBResult.summary).toEqual({
        totalVisits: 0,
        blockedVisits: 0,
        totalAppUsages: 0,
        blockedAppUsages: 0,
      });

      // Fresh repository instance reads persisted data + pagination + SQL aggregation
      const orgAResult = await withOrgContext(
        runtimePrisma,
        { tenantId: tenantAId, organizationId: orgA1Id },
        async () => {
          const page1 = await freshRepo.listWebsiteVisits(deviceA1Id, 2);
          const cursor = page1[page1.length - 1]!.visitedAt;
          const page2 = await freshRepo.listWebsiteVisits(deviceA1Id, 2, cursor);
          const usages = await freshRepo.listApplicationUsages(deviceA1Id, 10);
          const summary = await freshRepo.getDeviceActivitySummary(deviceA1Id);
          const emptySummary = await freshRepo.getDeviceActivitySummary(deviceA2Id);
          return { page1, page2, usages, summary, emptySummary };
        },
      );
      expect(orgAResult.page1.length).toBe(2);
      expect(orgAResult.page1[0]!.domain).toBe('docs.example.com');
      expect(orgAResult.page1[1]!.domain).toBe('blocked.example.com');
      expect(orgAResult.page2.length).toBe(1);
      expect(orgAResult.page2[0]!.url).toBe('https://docs.example.com/1');
      expect(orgAResult.usages.length).toBe(2);
      expect(orgAResult.summary).toEqual({
        totalVisits: 3,
        blockedVisits: 1,
        totalAppUsages: 2,
        blockedAppUsages: 1,
      });
      expect(orgAResult.emptySummary).toEqual({
        totalVisits: 0,
        blockedVisits: 0,
        totalAppUsages: 0,
        blockedAppUsages: 0,
      });
    } finally {
      await managedRuntime.disconnect();
    }
  });
});
