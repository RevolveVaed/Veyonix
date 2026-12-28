import { execSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { assertSafeTestDatabaseUrl } from '../helpers/test-db-guard';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export async function setup() {
  const safeTestDbUrl = assertSafeTestDatabaseUrl();
  const backendDir = path.resolve(__dirname, '../..');

  console.log('\n🔧 Applying Prisma migrations to dedicated test database...');
  execSync('npx prisma migrate deploy', {
    cwd: backendDir,
    env: {
      ...process.env,
      NODE_ENV: 'test',
      DATABASE_URL: safeTestDbUrl,
    },
    stdio: 'inherit',
  });
  console.log('✅ Test database migrations up to date\n');
}

export async function teardown() {
  // No destructive teardown — per-suite/per-test cleanup handles row isolation.
}
