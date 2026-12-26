import { AsyncLocalStorage } from 'node:async_hooks';
import pg from 'pg';
import { PrismaPg } from '@prisma/adapter-pg';
import { PrismaClient, type Prisma } from '../generated/prisma/client.js';
import { ForbiddenError } from '../shared/errors/DomainError.js';

export interface PrismaClientOptions {
  connectionString: string;
  poolMin?: number;
  poolMax?: number;
  connectionTimeoutMillis?: number;
  idleTimeoutMillis?: number;
  statementTimeoutMs?: number;
  onPoolError?: (err: Error) => void;
  logQueries?: boolean;
  log?: Array<'query' | 'info' | 'warn' | 'error'>;
}

export interface ManagedPrisma {
  prisma: PrismaClient;
  pool: pg.Pool;
  disconnect: () => Promise<void>;
}

export interface OrgRlsContext {
  tenantId: string;
  organizationId: string;
}

export interface TenantAdminRlsContext {
  tenantId: string;
  /**
   * Must be explicitly set to `true` only after verifying platform/tenant-admin RBAC.
   */
  authorized: boolean;
}

export interface DeviceRlsContext {
  tenantId: string;
  organizationId: string;
  deviceId: string;
}

export interface ActiveRlsContext {
  scopeMode: 'ORG' | 'TENANT_ADMIN' | 'DEVICE';
  tenantId: string;
  organizationId?: string;
  deviceId?: string;
}

interface ActiveRlsStore extends ActiveRlsContext {
  tx: Prisma.TransactionClient;
}

export interface ResolvedDeviceScope {
  id: string;
  organizationId: string;
  tenantId: string;
  status: string;
  ed25519PublicKey: string | null;
  deletedAt: Date | null;
}

export interface ConsumedEnrollmentTokenScope {
  tokenId: string;
  organizationId: string;
  tenantId: string;
  siteId: string | null;
  groupId: string | null;
  createdBy: string;
}

export interface LookedUpInvitation {
  id: string;
  organizationId: string;
  tenantId: string;
  email: string;
  normalizedEmail: string;
  roleId: string | null;
  expiresAt: Date;
  acceptedAt: Date | null;
}

export interface RuntimeDbRoleInfo {
  roleName: string;
  isSuperuser: boolean;
  bypassesRls: boolean;
}

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const RAW_PRISMA_SYMBOL = Symbol.for('veyonix.rawPrismaClient');

const rlsTxStorage = new AsyncLocalStorage<ActiveRlsStore>();

function unwrapPrismaClient(client: PrismaClient): PrismaClient {
  const maybeRaw = (client as unknown as Record<symbol, PrismaClient | undefined>)[
    RAW_PRISMA_SYMBOL
  ];
  return maybeRaw ?? client;
}

function wrapPrismaWithRlsContext(rawPrisma: PrismaClient): PrismaClient {
  return new Proxy(rawPrisma, {
    get(target, prop, receiver) {
      if (prop === RAW_PRISMA_SYMBOL) {
        return target;
      }

      const active = rlsTxStorage.getStore();
      if (!active) {
        const value = Reflect.get(target, prop, receiver);
        return typeof value === 'function' ? value.bind(target) : value;
      }

      if (prop === '$connect' || prop === '$disconnect' || prop === '$on' || prop === '$extends') {
        const value = Reflect.get(target, prop, receiver);
        return typeof value === 'function' ? value.bind(target) : value;
      }

      // Preserve atomic execution when code inside an RLS context calls prisma.$transaction(...)
      if (prop === '$transaction') {
        return async (
          arg: ((tx: Prisma.TransactionClient) => Promise<unknown>) | Array<Promise<unknown>>,
        ) => {
          if (typeof arg === 'function') {
            return arg(active.tx);
          }
          return Promise.all(arg);
        };
      }

      const txValue = Reflect.get(active.tx as object, prop);
      return typeof txValue === 'function' ? txValue.bind(active.tx) : txValue;
    },
  });
}

/**
 * Returns true if the current async execution flow is inside an active
 * transactional PostgreSQL RLS context.
 */
export function hasActiveRlsContext(): boolean {
  return rlsTxStorage.getStore() !== undefined;
}

/**
 * Returns active RLS scope metadata (without exposing the internal tx handle).
 */
export function getActiveRlsContext(): ActiveRlsContext | null {
  const store = rlsTxStorage.getStore();
  if (!store) return null;
  return {
    scopeMode: store.scopeMode,
    tenantId: store.tenantId,
    organizationId: store.organizationId,
    deviceId: store.deviceId,
  };
}

/**
 * Creates a Prisma 7 client backed by an explicit pg.Pool + PrismaPg driver adapter,
 * wrapped in an AsyncLocalStorage-aware proxy so repository singletons automatically
 * route queries through the active transactional RLS context.
 */
export function createPrismaClient(options: PrismaClientOptions): ManagedPrisma {
  const statementTimeoutMs = options.statementTimeoutMs ?? 30_000;
  const pool = new pg.Pool({
    connectionString: options.connectionString,
    min: options.poolMin ?? 2,
    max: options.poolMax ?? 10,
    connectionTimeoutMillis: options.connectionTimeoutMillis ?? 5_000,
    idleTimeoutMillis: options.idleTimeoutMillis ?? 30_000,
    options: `-c statement_timeout=${statementTimeoutMs} -c TimeZone=UTC`,
  });

  // DEF-017: Always attach a pool error handler so idle PostgreSQL connection drops
  // cannot crash the Node.js process via an unhandled EventEmitter 'error' event.
  pool.on('error', (err) => {
    if (options.onPoolError) {
      options.onPoolError(err);
    }
  });

  const adapter = new PrismaPg(pool);
  const logOption = options.log ?? (options.logQueries ? ['query', 'warn', 'error'] : undefined);
  const rawPrisma = new PrismaClient({
    adapter,
    ...(logOption ? { log: logOption } : {}),
  });

  const prisma = wrapPrismaWithRlsContext(rawPrisma);

  return {
    prisma,
    pool,
    disconnect: async () => {
      await rawPrisma.$disconnect();
      await pool.end();
    },
  };
}

/**
 * Inspects the active PostgreSQL login role and optionally fails closed if the
 * runtime process connected with a SUPERUSER or BYPASSRLS role.
 */
export async function assertRuntimeDatabaseRole(
  prisma: PrismaClient,
  requireNonBypassRole: boolean,
): Promise<RuntimeDbRoleInfo> {
  const raw = unwrapPrismaClient(prisma);
  const rows = await raw.$queryRaw<
    Array<{ roleName: string; isSuperuser: boolean; bypassesRls: boolean }>
  >`
    SELECT
      current_user AS "roleName",
      rolsuper AS "isSuperuser",
      rolbypassrls AS "bypassesRls"
    FROM pg_roles
    WHERE rolname = current_user
  `;

  const info = rows[0];
  if (!info) {
    throw new Error('Failed to verify PostgreSQL runtime role attributes.');
  }

  if (requireNonBypassRole && (info.isSuperuser || info.bypassesRls)) {
    throw new Error(
      `Refusing to run with privileged PostgreSQL role '${info.roleName}' ` +
        `(rolsuper=${String(info.isSuperuser)}, rolbypassrls=${String(info.bypassesRls)}). ` +
        `Configure DATABASE_RUNTIME_URL using the least-privilege veyonix_runtime role.`,
    );
  }

  return info;
}

/**
 * Verifies the maintenance database connection is NOT a superuser/BYPASSRLS role
 * and is isolated from `veyonix_runtime` under strict enforcement.
 */
export async function assertMaintenanceDatabaseRole(
  prisma: PrismaClient,
  requireStrictRole: boolean,
): Promise<RuntimeDbRoleInfo> {
  const info = await assertRuntimeDatabaseRole(prisma, requireStrictRole);
  if (requireStrictRole && info.roleName === 'veyonix_runtime') {
    throw new Error(
      `Refusing to run maintenance cleanup with runtime role '${info.roleName}'. Configure DATABASE_MAINTENANCE_URL with veyonix_maintenance.`,
    );
  }
  return info;
}

export interface ExposedTelemetryPartition {
  parentTable: string;
  childPartition: string;
  rlsEnabled: boolean;
  rlsForced: boolean;
  policyCount: bigint;
  runtimeHasDml: boolean;
  appHasDml: boolean;
}

/**
 * Calls the read-only `veyonix_verify_telemetry_partitions()` catalog guard and
 * throws if any telemetry child partition is exposed or missing FORCE RLS.
 */
export async function assertTelemetryPartitionsHardened(prisma: PrismaClient): Promise<void> {
  const raw = unwrapPrismaClient(prisma);
  const exposed = await raw.$queryRaw<ExposedTelemetryPartition[]>`
    SELECT
      "parentTable",
      "childPartition",
      "rlsEnabled",
      "rlsForced",
      "policyCount",
      "runtimeHasDml",
      "appHasDml"
    FROM veyonix_verify_telemetry_partitions()
  `;
  if (exposed.length > 0) {
    const names = exposed.map((e) => e.childPartition).join(', ');
    throw new Error(
      `DEF-004: Detected unhardened/exposed telemetry child partition(s): ${names}. Run veyonix_harden_telemetry_partitions() immediately.`,
    );
  }
}

/**
 * Resolves the authoritative tenantId for an active organization.
 */
export async function resolveOrganizationTenantId(
  prisma: PrismaClient,
  organizationId: string,
): Promise<string> {
  if (!UUID_REGEX.test(organizationId)) {
    throw new ForbiddenError('Invalid organization identifier for RLS context.');
  }
  const raw = unwrapPrismaClient(prisma);
  const org = await raw.organization.findFirst({
    where: { id: organizationId, isActive: true, deletedAt: null },
    select: { tenantId: true },
  });
  if (!org?.tenantId) {
    throw new ForbiddenError('Active organization context could not be resolved.');
  }
  return org.tenantId;
}

/**
 * Executes a callback inside an explicit PostgreSQL transaction with
 * transaction-local (`SET LOCAL`) organization RLS context.
 */
export async function withOrgContext<T>(
  prisma: PrismaClient,
  context: OrgRlsContext,
  fn: (tx: Prisma.TransactionClient) => Promise<T>,
): Promise<T> {
  if (!UUID_REGEX.test(context.tenantId) || !UUID_REGEX.test(context.organizationId)) {
    throw new ForbiddenError('Invalid tenant or organization identifier for RLS context.');
  }

  const active = rlsTxStorage.getStore();
  if (active) {
    if (
      active.scopeMode === 'ORG' &&
      active.tenantId === context.tenantId &&
      active.organizationId === context.organizationId
    ) {
      return fn(active.tx);
    }
    throw new ForbiddenError(
      'Cannot switch tenant/organization RLS scope inside an active database transaction.',
    );
  }

  const raw = unwrapPrismaClient(prisma);
  return raw.$transaction(
    async (tx) => {
      await tx.$executeRaw`
        SELECT
          set_config('app.scope_mode', 'ORG', true),
          set_config('app.tenant_id', ${context.tenantId}, true),
          set_config('app.organization_id', ${context.organizationId}, true),
          set_config('app.device_id', '', true),
          set_config('app.tenant_admin_authorized', 'false', true)
      `;
      return rlsTxStorage.run(
        {
          tx,
          scopeMode: 'ORG',
          tenantId: context.tenantId,
          organizationId: context.organizationId,
        },
        () => fn(tx),
      );
    },
    { maxWait: 5_000, timeout: 15_000 },
  );
}

/**
 * Convenience wrapper that resolves the authoritative tenantId for `organizationId`
 * and executes `fn` inside a fail-closed `ORG` RLS transaction.
 */
export async function withOrgContextForOrg<T>(
  prisma: PrismaClient,
  organizationId: string,
  fn: (tx: Prisma.TransactionClient, context: OrgRlsContext) => Promise<T>,
): Promise<T> {
  const active = rlsTxStorage.getStore();
  if (active && active.scopeMode === 'ORG' && active.organizationId === organizationId) {
    return fn(active.tx, { tenantId: active.tenantId, organizationId });
  }
  const tenantId = await resolveOrganizationTenantId(prisma, organizationId);
  return withOrgContext(prisma, { tenantId, organizationId }, (tx) =>
    fn(tx, { tenantId, organizationId }),
  );
}

/**
 * Executes a callback inside an explicit PostgreSQL transaction with
 * transaction-local (`SET LOCAL`) tenant-wide admin RLS context.
 */
export async function withTenantAdminContext<T>(
  prisma: PrismaClient,
  context: TenantAdminRlsContext,
  fn: (tx: Prisma.TransactionClient) => Promise<T>,
): Promise<T> {
  if (!context.authorized) {
    throw new ForbiddenError('Tenant-wide database access requires explicit authorization.');
  }
  if (!UUID_REGEX.test(context.tenantId)) {
    throw new ForbiddenError('Invalid tenant identifier for tenant-admin RLS context.');
  }

  const active = rlsTxStorage.getStore();
  if (active) {
    if (active.scopeMode === 'TENANT_ADMIN' && active.tenantId === context.tenantId) {
      return fn(active.tx);
    }
    throw new ForbiddenError(
      'Cannot switch into TENANT_ADMIN RLS scope inside an active database transaction.',
    );
  }

  const raw = unwrapPrismaClient(prisma);
  return raw.$transaction(
    async (tx) => {
      await tx.$executeRaw`
        SELECT
          set_config('app.scope_mode', 'TENANT_ADMIN', true),
          set_config('app.tenant_id', ${context.tenantId}, true),
          set_config('app.organization_id', '', true),
          set_config('app.device_id', '', true),
          set_config('app.tenant_admin_authorized', 'true', true)
      `;
      return rlsTxStorage.run(
        {
          tx,
          scopeMode: 'TENANT_ADMIN',
          tenantId: context.tenantId,
        },
        () => fn(tx),
      );
    },
    { maxWait: 5_000, timeout: 15_000 },
  );
}

/**
 * Executes a callback inside an explicit PostgreSQL transaction with
 * least-privilege single-device (`DEVICE`) RLS context.
 * Under `DEVICE` scope, PostgreSQL restricts reads/writes strictly to the single
 * authenticated device within its organization.
 */
export async function withDeviceContext<T>(
  prisma: PrismaClient,
  context: DeviceRlsContext,
  fn: (tx: Prisma.TransactionClient) => Promise<T>,
): Promise<T> {
  if (
    !UUID_REGEX.test(context.tenantId) ||
    !UUID_REGEX.test(context.organizationId) ||
    !UUID_REGEX.test(context.deviceId)
  ) {
    throw new ForbiddenError('Invalid tenant, organization, or device identifier for RLS context.');
  }

  const active = rlsTxStorage.getStore();
  if (active) {
    if (
      active.scopeMode === 'DEVICE' &&
      active.tenantId === context.tenantId &&
      active.organizationId === context.organizationId &&
      active.deviceId === context.deviceId
    ) {
      return fn(active.tx);
    }
    throw new ForbiddenError(
      'Cannot switch device RLS scope inside an active database transaction.',
    );
  }

  const raw = unwrapPrismaClient(prisma);
  return raw.$transaction(
    async (tx) => {
      await tx.$executeRaw`
        SELECT
          set_config('app.scope_mode', 'DEVICE', true),
          set_config('app.tenant_id', ${context.tenantId}, true),
          set_config('app.organization_id', ${context.organizationId}, true),
          set_config('app.device_id', ${context.deviceId}, true),
          set_config('app.tenant_admin_authorized', 'false', true)
      `;
      return rlsTxStorage.run(
        {
          tx,
          scopeMode: 'DEVICE',
          tenantId: context.tenantId,
          organizationId: context.organizationId,
          deviceId: context.deviceId,
        },
        () => fn(tx),
      );
    },
    { maxWait: 5_000, timeout: 15_000 },
  );
}

/**
 * Enters an ORG RLS scope on an already-open transaction (e.g., atomic enrollment
 * immediately after consuming a single-use enrollment token).
 */
export async function runInOrgRlsOnTx<T>(
  tx: Prisma.TransactionClient,
  context: OrgRlsContext,
  fn: (tx: Prisma.TransactionClient) => Promise<T>,
): Promise<T> {
  if (!UUID_REGEX.test(context.tenantId) || !UUID_REGEX.test(context.organizationId)) {
    throw new ForbiddenError('Invalid tenant or organization identifier for RLS context.');
  }
  await tx.$executeRaw`
    SELECT
      set_config('app.scope_mode', 'ORG', true),
      set_config('app.tenant_id', ${context.tenantId}, true),
      set_config('app.organization_id', ${context.organizationId}, true),
      set_config('app.device_id', '', true),
      set_config('app.tenant_admin_authorized', 'false', true)
  `;
  return rlsTxStorage.run(
    {
      tx,
      scopeMode: 'ORG',
      tenantId: context.tenantId,
      organizationId: context.organizationId,
    },
    () => fn(tx),
  );
}

/**
 * Narrowly scoped SECURITY DEFINER lookup for pre-auth device identity verification.
 */
export async function resolveDeviceScope(
  prisma: PrismaClient,
  deviceId: string,
): Promise<ResolvedDeviceScope | null> {
  if (!UUID_REGEX.test(deviceId)) return null;
  const raw = unwrapPrismaClient(prisma);
  const rows = await raw.$queryRaw<ResolvedDeviceScope[]>`
    SELECT "id", "organizationId", "tenantId", "status", "ed25519PublicKey", "deletedAt"
    FROM veyonix_resolve_device_scope(${deviceId}::uuid)
  `;
  return rows[0] ?? null;
}

/**
 * Atomically consumes a single-use enrollment token inside an open transaction
 * via the SECURITY DEFINER boundary function.
 */
export async function consumeEnrollmentTokenAtomic(
  tx: Prisma.TransactionClient,
  tokenHash: string,
): Promise<ConsumedEnrollmentTokenScope | null> {
  const rows = await tx.$queryRaw<ConsumedEnrollmentTokenScope[]>`
    SELECT "tokenId", "organizationId", "tenantId", "siteId", "groupId", "createdBy"
    FROM veyonix_consume_enrollment_token(${tokenHash})
  `;
  return rows[0] ?? null;
}

/**
 * Narrowly scoped SECURITY DEFINER lookup for invitation verification during registration.
 */
export async function lookupInvitationByHash(
  prisma: PrismaClient,
  tokenHash: string,
): Promise<LookedUpInvitation | null> {
  const raw = unwrapPrismaClient(prisma);
  const rows = await raw.$queryRaw<LookedUpInvitation[]>`
    SELECT "id", "organizationId", "tenantId", "email", "normalizedEmail", "roleId", "expiresAt", "acceptedAt"
    FROM veyonix_lookup_invitation_by_hash(${tokenHash})
  `;
  return rows[0] ?? null;
}

/**
 * Controlled SECURITY DEFINER maintenance procedure for scheduled cleanup workers.
 * Requires explicit `authorized: true`, executes inside a transaction setting
 * `SET LOCAL app.maintenance_authorized = 'true'`, enforces a >=24h retention
 * cutoff floor and bounded batch size, and requires the dedicated
 * `veyonix_maintenance` PostgreSQL role (denied to `veyonix_runtime` / `PUBLIC`).
 */
export async function runCleanupExpiredRecords(
  prisma: PrismaClient,
  dedupCutoff: Date,
  options: { authorized: boolean; batchLimit?: number } = { authorized: false },
): Promise<{ expiredCommands: number; prunedDedup: number }> {
  if (!options.authorized) {
    throw new ForbiddenError('Maintenance cleanup requires explicit authorization.');
  }
  const batchLimit = options.batchLimit ?? 10_000;
  const raw = unwrapPrismaClient(prisma);
  const rows = await raw.$transaction(
    async (tx) => {
      await tx.$executeRaw`SELECT set_config('app.maintenance_authorized', 'true', true)`;
      return tx.$queryRaw<Array<{ expiredCommands: bigint; prunedDedup: bigint }>>`
        SELECT "expiredCommands", "prunedDedup"
        FROM veyonix_cleanup_expired_records(${dedupCutoff}, ${batchLimit}::integer)
      `;
    },
    { maxWait: 10_000, timeout: 60_000 },
  );
  const row = rows[0];
  return {
    expiredCommands: Number(row?.expiredCommands ?? 0),
    prunedDedup: Number(row?.prunedDedup ?? 0),
  };
}

/**
 * Controlled SECURITY DEFINER monthly telemetry partition retention drop.
 * Restricted strictly to `veyonix_maintenance` with `SET LOCAL app.maintenance_authorized = 'true'`.
 * Verifies allowlisted partition naming, advisory lock, zero legal holds, and full
 * multi-tenant retention eligibility across every organization inside the partition.
 */
export async function runDropExpiredTelemetryPartition(
  prisma: PrismaClient,
  partitionName: string,
  options: { authorized: boolean; defaultRetentionDays?: number; dryRun?: boolean } = {
    authorized: false,
  },
): Promise<{
  partitionName: string;
  action: string;
  reason: string;
  affectedOrgCount: number;
}> {
  if (!options.authorized) {
    throw new ForbiddenError(
      'Partition retention drop requires explicit maintenance authorization.',
    );
  }
  const defaultRetentionDays = options.defaultRetentionDays ?? 90;
  const dryRun = options.dryRun ?? true;
  const raw = unwrapPrismaClient(prisma);
  const rows = await raw.$transaction(
    async (tx) => {
      await tx.$executeRaw`SELECT set_config('app.maintenance_authorized', 'true', true)`;
      return tx.$queryRaw<
        Array<{
          partitionName: string;
          action: string;
          reason: string;
          affectedOrgCount: bigint;
        }>
      >`
        SELECT "partitionName", "action", "reason", "affectedOrgCount"
        FROM veyonix_drop_expired_telemetry_partition(
          ${partitionName},
          ${defaultRetentionDays}::integer,
          ${dryRun}::boolean
        )
      `;
    },
    { maxWait: 10_000, timeout: 60_000 },
  );
  const row = rows[0];
  return {
    partitionName: row?.partitionName ?? partitionName,
    action: row?.action ?? 'UNKNOWN',
    reason: row?.reason ?? '',
    affectedOrgCount: Number(row?.affectedOrgCount ?? 0n),
  };
}

/**
 * Controlled SECURITY DEFINER telemetry partition provisioning via `veyonix_maintenance`
 * (T0K-DB-007). Ensures upcoming monthly partitions exist & are hardened before telemetry
 * would otherwise fall into the non-droppable `_default` partition.
 */
export async function runEnsureTelemetryPartition(
  prisma: PrismaClient,
  parentTable: 'telemetry_host_metrics' | 'telemetry_activity_events',
  year: number,
  month: number,
  options: { authorized: boolean } = { authorized: false },
): Promise<string> {
  if (!options.authorized) {
    throw new ForbiddenError(
      'Telemetry partition provisioning requires maintenance authorization.',
    );
  }
  const raw = unwrapPrismaClient(prisma);
  const rows = await raw.$transaction(
    async (tx) => {
      await tx.$executeRaw`SELECT set_config('app.maintenance_authorized', 'true', true)`;
      return tx.$queryRaw<Array<{ partitionName: string }>>`
        SELECT veyonix_maintenance_ensure_telemetry_partition(
          ${parentTable}::text,
          ${year}::integer,
          ${month}::integer
        ) AS "partitionName"
      `;
    },
    { maxWait: 10_000, timeout: 30_000 },
  );
  return rows[0]?.partitionName ?? '';
}
