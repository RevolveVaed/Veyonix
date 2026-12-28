import { env, type Env } from './index';

/**
 * Redacts credentials from a PostgreSQL connection string for safe logging/errors.
 */
export function redactDatabaseUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.password) {
      parsed.password = '***';
    }
    return parsed.toString();
  } catch {
    return '[REDACTED_INVALID_DB_URL]';
  }
}

/**
 * Resolves the database connection string for normal API and worker runtime traffic.
 *
 * Security invariant (DEF-016):
 * - When `RLS_ENFORCE_RUNTIME_ROLE` is `true`, `DATABASE_RUNTIME_URL` is strictly
 *   required — this function NEVER falls back to `DATABASE_URL` or `DATABASE_MAINTENANCE_URL`.
 * - Only in non-strict dev/test mode (`RLS_ENFORCE_RUNTIME_ROLE === false`) may
 *   `DATABASE_URL` be used when `DATABASE_RUNTIME_URL` is omitted.
 */
export function resolveRuntimeDatabaseUrl(cfg: Partial<Env> = env): string {
  if (cfg.DATABASE_RUNTIME_URL) {
    return cfg.DATABASE_RUNTIME_URL;
  }
  if (cfg.RLS_ENFORCE_RUNTIME_ROLE) {
    throw new Error(
      'DEF-016: DATABASE_RUNTIME_URL is required when RLS_ENFORCE_RUNTIME_ROLE=true. Refusing to fall back to migration-owner DATABASE_URL.',
    );
  }
  if (cfg.DATABASE_URL) {
    return cfg.DATABASE_URL;
  }
  throw new Error('No runtime PostgreSQL connection URL configured (set DATABASE_RUNTIME_URL).');
}

/**
 * Resolves the dedicated least-privilege maintenance connection string used ONLY
 * by bounded cleanup workers. NEVER falls back to owner `DATABASE_URL` or `DATABASE_RUNTIME_URL`.
 */
export function resolveMaintenanceDatabaseUrl(cfg: Partial<Env> = env): string | null {
  return cfg.DATABASE_MAINTENANCE_URL ?? null;
}

/**
 * Resolves the migration-owner connection string used exclusively by migration jobs.
 */
export function resolveMigrationDatabaseUrl(cfg: Partial<Env> = env): string {
  if (!cfg.DATABASE_URL) {
    throw new Error('DATABASE_URL is required for schema migration execution.');
  }
  return cfg.DATABASE_URL;
}

export const databaseConfig = {
  runtimeUrl:
    env.DATABASE_RUNTIME_URL ?? (env.RLS_ENFORCE_RUNTIME_ROLE ? undefined : env.DATABASE_URL),
  maintenanceUrl: env.DATABASE_MAINTENANCE_URL,
  migrationUrl: env.DATABASE_URL,
  pool: {
    min: env.DATABASE_POOL_MIN,
    max: env.DATABASE_POOL_MAX,
    connectionTimeoutMillis: env.DATABASE_CONNECTION_TIMEOUT_MS,
    idleTimeoutMillis: env.DATABASE_IDLE_TIMEOUT_MS,
    statementTimeoutMs: env.DATABASE_STATEMENT_TIMEOUT_MS,
  },
} as const;
