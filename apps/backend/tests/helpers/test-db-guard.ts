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
