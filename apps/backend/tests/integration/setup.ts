import { beforeAll, afterAll, beforeEach } from 'vitest';
import { PrismaClient } from '@prisma/client';
import { assertSafeTestDatabaseUrl } from '../helpers/test-db-guard';

const safeTestDbUrl = assertSafeTestDatabaseUrl();
process.env['DATABASE_URL'] = safeTestDbUrl;

const prisma = new PrismaClient({
  datasources: {
    db: {
      url: safeTestDbUrl,
    },
  },
});

export { prisma };

export async function cleanTestDatabase(client: PrismaClient): Promise<void> {
  assertSafeTestDatabaseUrl();
  // Delete rows in reverse FK dependency order inside the dedicated *_test database
  await client.$transaction([
    client.compiledPolicy.deleteMany(),
    client.policyAssignment.deleteMany(),
    client.policyVersion.deleteMany(),
    client.policy.deleteMany(),
    client.deviceAssignment.deleteMany(),
    client.device.deleteMany(),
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
  await prisma.$disconnect();
});

beforeEach(async () => {
  await cleanTestDatabase(prisma);
});
