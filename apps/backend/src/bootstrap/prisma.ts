/**
 * Veyonix Backend — Prisma 7 Driver Adapter & PostgreSQL RLS Transaction Helpers
 *
 * Uses `@prisma/adapter-pg` with an explicitly configured `pg.Pool` honoring
 * `DATABASE_POOL_MIN` / `DATABASE_POOL_MAX`, and exposes strict fail-closed
 * transaction-local PostgreSQL Row-Level Security (RLS) context helpers.
 */
import pg from 'pg';
import { PrismaPg } from '@prisma/adapter-pg';
import { PrismaClient, type Prisma } from '@/generated/prisma/client';
import { ForbiddenError } from '@shared/errors/DomainError';

export interface PrismaClientOptions {
  connectionString: string;
  poolMin?: number;
  poolMax?: number;
  logQueries?: boolean;
}

export interface ManagedPrisma {
  prisma: PrismaClient;
  pool: pg.Pool;
  disconnect: () => Promise<void>;
}

export function createPrismaClient(options: PrismaClientOptions): ManagedPrisma {
  const pool = new pg.Pool({
    connectionString: options.connectionString,
    min: options.poolMin ?? 2,
    max: options.poolMax ?? 20,
  });

  const adapter = new PrismaPg(pool);
  const prisma = new PrismaClient({
    adapter,
    log: options.logQueries ? ['query', 'info', 'warn', 'error'] : ['warn', 'error'],
  });

  const disconnect = async (): Promise<void> => {
    await prisma.$disconnect();
    if (!pool.ended) {
      await pool.end();
    }
  };

  return { prisma, pool, disconnect };
}

export interface OrgRlsContext {
  tenantId: string;
  organizationId: string;
}

export interface TenantAdminRlsContext {
  tenantId: string;
  authorized: boolean;
  organizationId?: string;
}

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function assertUuid(value: string, label: string): void {
  if (!UUID_REGEX.test(value)) {
    throw new ForbiddenError(`Invalid ${label} for database RLS context.`);
  }
}

/**
 * Executes a callback inside a PostgreSQL transaction bound strictly to a single
 * `(tenantId, organizationId)` scope via transaction-local `set_config(..., true)`.
 *
 * Guarantees that connection-pool reuse can NEVER leak RLS session state across requests.
 */
export async function withOrgContext<T>(
  prisma: PrismaClient,
  context: OrgRlsContext,
  fn: (tx: Prisma.TransactionClient) => Promise<T>,
): Promise<T> {
  assertUuid(context.tenantId, 'tenantId');
  assertUuid(context.organizationId, 'organizationId');

  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`
      SELECT
        set_config('app.scope_mode', 'ORG', true),
        set_config('app.tenant_id', ${context.tenantId}, true),
        set_config('app.organization_id', ${context.organizationId}, true),
        set_config('app.tenant_admin_authorized', 'false', true)
    `;
    return fn(tx);
  });
}

/**
 * Executes a callback inside a PostgreSQL transaction explicitly authorized for
 * tenant-wide administrative reads (and optional concrete-org writes).
 *
 * Fails closed with ForbiddenError if `authorized !== true`.
 */
export async function withTenantAdminContext<T>(
  prisma: PrismaClient,
  context: TenantAdminRlsContext,
  fn: (tx: Prisma.TransactionClient) => Promise<T>,
): Promise<T> {
  if (!context.authorized) {
    throw new ForbiddenError(
      'Explicit tenant-admin authorization is required for cross-org RLS scope.',
    );
  }
  assertUuid(context.tenantId, 'tenantId');
  if (context.organizationId !== undefined) {
    assertUuid(context.organizationId, 'organizationId');
  }

  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw`
      SELECT
        set_config('app.scope_mode', 'TENANT_ADMIN', true),
        set_config('app.tenant_id', ${context.tenantId}, true),
        set_config('app.organization_id', ${context.organizationId ?? ''}, true),
        set_config('app.tenant_admin_authorized', 'true', true)
    `;
    return fn(tx);
  });
}
