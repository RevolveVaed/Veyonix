import { beforeAll, afterAll } from 'vitest';
import Redis from 'ioredis';
import { createPrismaClient } from '@/bootstrap/prisma';
import { assertSafeTestDatabaseUrl, setE2eAdminPrisma } from '../helpers/test-db-guard';

const safeTestDbUrl = assertSafeTestDatabaseUrl();
// Ensure app config binds to the verified *_test database before createApp() runs
process.env['DATABASE_URL'] = safeTestDbUrl;

const managedPrisma = createPrismaClient({
  connectionString: safeTestDbUrl,
  poolMin: 1,
  poolMax: 5,
});
const { prisma } = managedPrisma;
setE2eAdminPrisma(prisma);

async function clearTestRedisKeys(): Promise<void> {
  const redisUrl = process.env['REDIS_URL'] ?? 'redis://localhost:6379';
  const redis = new Redis(redisUrl, {
    password: process.env['REDIS_PASSWORD'] || undefined,
    maxRetriesPerRequest: 2,
  });
  try {
    const patterns = [
      'veyonix:rl:*',
      'veyonix:session:*',
      'veyonix:user:sessions:*',
      'veyonix:permissions:*',
      'veyonix:revoked:device:*',
      'veyonix:policy:compiled:*',
      'session:*',
      'user:sessions:*',
      'permissions:*',
      'device:revoked:*',
      'revoked:device:*',
      'policy:compiled:*',
    ];
    for (const pattern of patterns) {
      let cursor = '0';
      do {
        const [nextCursor, keys] = await redis.scan(cursor, 'MATCH', pattern, 'COUNT', 200);
        cursor = nextCursor;
        if (keys.length > 0) {
          await redis.del(...keys);
        }
      } while (cursor !== '0');
    }
  } finally {
    redis.disconnect();
  }
}

beforeAll(async () => {
  await prisma.$connect();
  await clearTestRedisKeys();
  await prisma.$transaction([
    prisma.$executeRaw`DELETE FROM "telemetry_activity_events"`,
    prisma.$executeRaw`DELETE FROM "telemetry_host_metrics"`,
    prisma.telemetryEventDedup.deleteMany(),
    prisma.telemetryBatch.deleteMany(),
    prisma.deviceUpdateRollout.deleteMany(),
    prisma.agentRelease.deleteMany(),
    prisma.deviceCommand.deleteMany(),
    prisma.deviceGroupMembership.deleteMany(),
    prisma.compiledPolicy.deleteMany(),
    prisma.policyAssignment.deleteMany(),
    prisma.policyVersion.deleteMany(),
    prisma.policy.deleteMany(),
    prisma.deviceAssignment.deleteMany(),
    prisma.device.deleteMany(),
    prisma.deviceGroup.deleteMany(),
    prisma.site.deleteMany(),
    prisma.organizationFeature.deleteMany(),
    prisma.enrollmentToken.deleteMany(),
    prisma.auditLog.deleteMany(),
    prisma.userRole.deleteMany(),
    prisma.invitation.deleteMany(),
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
  setE2eAdminPrisma(null);
  await managedPrisma.disconnect();
});
