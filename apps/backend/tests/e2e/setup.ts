import { beforeAll, afterAll } from 'vitest';
import { PrismaClient } from '@prisma/client';
import { assertSafeTestDatabaseUrl } from '../helpers/test-db-guard';

const safeTestDbUrl = assertSafeTestDatabaseUrl();
// Ensure app config binds to the verified *_test database before createApp() runs
process.env['DATABASE_URL'] = safeTestDbUrl;

const prisma = new PrismaClient({
  datasources: {
    db: {
      url: safeTestDbUrl,
    },
  },
});

beforeAll(async () => {
  await prisma.$connect();
  await prisma.$transaction([
    prisma.compiledPolicy.deleteMany(),
    prisma.policyAssignment.deleteMany(),
    prisma.policyVersion.deleteMany(),
    prisma.policy.deleteMany(),
    prisma.deviceAssignment.deleteMany(),
    prisma.device.deleteMany(),
    prisma.enrollmentToken.deleteMany(),
    prisma.auditLog.deleteMany(),
    prisma.userRole.deleteMany(),
    prisma.organizationMembership.deleteMany(),
    prisma.passwordReset.deleteMany(),
    prisma.emailVerification.deleteMany(),
    prisma.refreshToken.deleteMany(),
    prisma.session.deleteMany(),
    prisma.rolePermission.deleteMany(),
    prisma.role.deleteMany(),
    prisma.permission.deleteMany(),
    prisma.user.deleteMany(),
    prisma.organization.deleteMany(),
    prisma.tenant.deleteMany(),
  ]);
});

afterAll(async () => {
  await prisma.$disconnect();
});
