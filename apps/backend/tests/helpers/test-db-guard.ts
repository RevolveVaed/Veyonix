import type { PrismaClient } from '@/generated/prisma/client';

const E2E_ADMIN_PRISMA_KEY = '__veyonixE2eAdminPrisma';

export function setE2eAdminPrisma(client: PrismaClient | null): void {
  (globalThis as Record<string, unknown>)[E2E_ADMIN_PRISMA_KEY] = client;
}

/**
 * Returns the migration-owner (DATABASE_URL) Prisma client managed by tests/e2e/setup.ts
 * for seeding global read-only-at-runtime catalog tables (`permissions`, `role_permissions`,
 * `agent_releases`) after T0K-DB-004 revoked DML on them from `veyonix_runtime`.
 */
export function getE2eAdminPrisma(): PrismaClient {
  const client = (globalThis as Record<string, unknown>)[E2E_ADMIN_PRISMA_KEY] as
    PrismaClient | undefined;
  if (!client) {
    throw new Error('E2E admin Prisma client is not initialized (tests/e2e/setup.ts did not run).');
  }
  return client;
}

/**
 * Safety guard ensuring integration and E2E test suites ONLY ever connect to
 * and mutate a dedicated disposable test database (whose name ends with `_test`).
 *
 * Refuses to proceed if NODE_ENV is not 'test' or if the target database name
 * does not end with `_test`, protecting development and production databases.
 */
export function assertSafeTestDatabaseUrl(): string {
  const nodeEnv = process.env['NODE_ENV'];
  if (nodeEnv !== 'test') {
    throw new Error(
      `Refusing to run database test setup with NODE_ENV="${String(nodeEnv)}". Expected NODE_ENV="test".`,
    );
  }

  const urlStr = process.env['TEST_DATABASE_URL'] ?? process.env['DATABASE_URL'];
  if (!urlStr) {
    throw new Error(
      'Missing TEST_DATABASE_URL (or DATABASE_URL). Provide a dedicated *_test PostgreSQL URL.',
    );
  }

  let dbName: string;
  try {
    const parsed = new URL(urlStr);
    dbName = parsed.pathname.replace(/^\//, '');
  } catch {
    throw new Error('Invalid TEST_DATABASE_URL / DATABASE_URL format.');
  }

  if (!/_test$/i.test(dbName)) {
    throw new Error(
      `SAFETY ABORT: Target database "${dbName}" does not end with "_test". ` +
        'Tests must only target a dedicated disposable test database (e.g., veyonix_test).',
    );
  }

  return urlStr;
}
