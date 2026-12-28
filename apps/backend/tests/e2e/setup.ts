import { beforeAll, afterAll } from 'vitest';
import Redis from 'ioredis';
import { createPrismaClient } from '@/bootstrap/prisma';
import { assertSafeTestDatabaseUrl, setE2eAdminPrisma } from '../helpers/test-db-guard';

const safeTestDbUrl = assertSafeTestDatabaseUrl();
// Ensure app config binds to the verified *_test database before createApp() runs
process.env['DATABASE_URL'] = safeTestDbUrl;
// Explicit TEST-ONLY Ed25519 policy signing key (RFC 8032 test vector 1 — rejected in prod/staging)
process.env['POLICY_SIGNING_KEY_ID'] ??= 'policy-signing-test-v1';
process.env['POLICY_SIGNING_PRIVATE_KEY_HEX'] ??=
  '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
// Explicit TEST-ONLY Ed25519 trust-anchor root key (RFC 8032 test vector 3 — strictly separate from policy signing key)
process.env['TRUST_ANCHOR_KEY_ID'] ??= 'trust-root-test-v1';
process.env['TRUST_ANCHOR_PRIVATE_KEY_HEX'] ??=
  'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7';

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
      'veyonix:trust:bundle:*',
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
    prisma.policyRollback.deleteMany(),
    prisma.signedTrustBundle.deleteMany(),
    prisma.policyTrustKey.deleteMany(),
    prisma.organizationTrustPolicy.deleteMany(),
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
