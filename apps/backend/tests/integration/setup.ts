import { beforeAll, afterAll, beforeEach } from 'vitest';
import type { PrismaClient } from '@/generated/prisma/client';
import { createPrismaClient } from '@/bootstrap/prisma';
import { assertSafeTestDatabaseUrl } from '../helpers/test-db-guard';

const safeTestDbUrl = assertSafeTestDatabaseUrl();
process.env['DATABASE_URL'] = safeTestDbUrl;

const managedPrisma = createPrismaClient({
  connectionString: safeTestDbUrl,
  poolMin: 1,
  poolMax: 5,
});
const { prisma } = managedPrisma;

export { prisma };

export async function cleanTestDatabase(client: PrismaClient): Promise<void> {
  assertSafeTestDatabaseUrl();
  // Delete rows in reverse FK dependency order inside the dedicated *_test database
  await client.$transaction([
    client.$executeRaw`DELETE FROM "telemetry_activity_events"`,
    client.$executeRaw`DELETE FROM "telemetry_host_metrics"`,
    client.telemetryEventDedup.deleteMany(),
    client.telemetryBatch.deleteMany(),
    client.deviceUpdateRollout.deleteMany(),
    client.agentRelease.deleteMany(),
    client.deviceCommand.deleteMany(),
    client.deviceGroupMembership.deleteMany(),
    client.compiledPolicy.deleteMany(),
    client.policyAssignment.deleteMany(),
    client.policyVersion.deleteMany(),
    client.policy.deleteMany(),
    client.deviceAssignment.deleteMany(),
    client.device.deleteMany(),
    client.deviceGroup.deleteMany(),
    client.site.deleteMany(),
    client.organizationFeature.deleteMany(),
    client.enrollmentToken.deleteMany(),
    client.auditLog.deleteMany(),
    client.userRole.deleteMany(),
    client.invitation.deleteMany(),
    client.organizationMembership.deleteMany(),
    client.passwordReset.deleteMany(),
    client.emailVerification.deleteMany(),
    client.refreshToken.deleteMany(),
    client.session.deleteMany(),
    client.rolePermission.deleteMany(),
    client.role.deleteMany(),
    client.permission.deleteMany(),
    client.user.deleteMany(),
    client.organization.deleteMany(),
    client.tenant.deleteMany(),
  ]);
}

beforeAll(async () => {
  await prisma.$connect();
});

afterAll(async () => {
  await managedPrisma.disconnect();
});

beforeEach(async () => {
  await cleanTestDatabase(prisma);
});
