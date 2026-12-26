import * as crypto from 'node:crypto';
import type Redis from 'ioredis';
import type {
  Prisma,
  PrismaClient,
  PrivacyDataCategory,
  PrivacySubjectType,
  RbacScopeType,
} from '@/generated/prisma/client';
import { ForbiddenError, NotFoundError } from '@shared/errors/DomainError';
import type { StorageProvider } from '@shared/storage/storage.interface';
import type { IAuditLogger } from '@modules/identity/domain/services/IAuditLogger';
import {
  HierarchicalAuthorizationService,
  type ScopeTarget,
} from '@modules/identity/application/services/HierarchicalAuthorizationService';
import type { RedisPolicyCache } from '@modules/policies/infrastructure/redis/RedisPolicyCache';
import type { RedisSessionCache } from '@modules/identity/infrastructure/services/RedisSessionCache';
import { sanitizeTelemetryPayload, sanitizeTelemetryUrl } from '../domain/TelemetrySanitizer';

export interface RetentionDefaultSpec {
  category: PrivacyDataCategory;
  defaultRetentionDays: number;
  note: string;
}

/**
 * Conservative configurable defaults (NOT presented as institutional legal policy;
 * deployment administrators MUST configure values per institutional governance).
 */
export const DEFAULT_RETENTION_POLICIES: readonly RetentionDefaultSpec[] = [
  {
    category: 'TELEMETRY_ACTIVITY',
    defaultRetentionDays: 30,
    note: 'Configurable default; administrators should confirm with institutional privacy policy.',
  },
  {
    category: 'TELEMETRY_HOST_METRICS',
    defaultRetentionDays: 90,
    note: 'Configurable default for operational hardware health metrics.',
  },
  {
    category: 'DEVICE_COMMANDS',
    defaultRetentionDays: 90,
    note: 'Configurable default for completed/expired C2 command ledger.',
  },
  {
    category: 'AUDIT_LOGS',
    defaultRetentionDays: 365,
    note: 'Configurable default; audit records are retained longer for security accountability.',
  },
  {
    category: 'EXPORT_ARTIFACTS',
    defaultRetentionDays: 7,
    note: 'Short-lived encrypted/scoped export download artifacts.',
  },
] as const;

const MAX_EXPORT_WINDOW_DAYS = 90;
const MAX_EXPORT_ROWS_PER_CATEGORY = 5000;
const EXPORT_EXPIRY_HOURS = 24;

export class PrivacyGovernanceService {
  constructor(
    private readonly deps: {
      prisma: PrismaClient;
      redis: Redis;
      storageProvider: StorageProvider;
      auditLogger: IAuditLogger;
      hierarchicalAuth: HierarchicalAuthorizationService;
      redisPolicyCache?: RedisPolicyCache;
      sessionCache?: RedisSessionCache;
    },
  ) {}

  async listRetentionPolicies(organizationId: string) {
    const stored = await this.deps.prisma.organizationRetentionPolicy.findMany({
      where: { organizationId },
      orderBy: { category: 'asc' },
    });
    const byCategory = new Map(stored.map((row) => [row.category, row]));

    return DEFAULT_RETENTION_POLICIES.map((def) => {
      const existing = byCategory.get(def.category);
      return {
        category: def.category,
        retentionDays: existing?.retentionDays ?? def.defaultRetentionDays,
        isConfiguredDefault: !existing,
        legalHold: existing?.legalHold ?? false,
        legalHoldReason: existing?.legalHoldReason ?? null,
        updatedAt: existing?.updatedAt?.toISOString() ?? null,
        note: def.note,
      };
    });
  }

  async listRequests(organizationId: string, actorId: string) {
    const orgAllowed = await this.deps.hierarchicalAuth.canAccess(actorId, 'privacy.read', {
      type: 'ORGANIZATION',
      organizationId,
    });
    let where: Prisma.PrivacyDataRequestWhereInput = { organizationId };
    if (!orgAllowed.allowed) {
      // T0G-SEC-007: Restrict non-org-wide callers to requests targeting devices in their scope or created by them
      const scopeFilter = await this.deps.hierarchicalAuth.buildDeviceScopeFilter(
        actorId,
        organizationId,
        'privacy.read',
      );
      const allowedDeviceIds = scopeFilter.impossible
        ? []
        : (
            await this.deps.prisma.device.findMany({
              where: scopeFilter.where,
              select: { id: true },
            })
          ).map((d) => d.id);
      where = {
        organizationId,
        OR: [
          { requestedBy: actorId },
          ...(allowedDeviceIds.length > 0
            ? [{ subjectType: 'DEVICE' as const, subjectId: { in: allowedDeviceIds } }]
            : []),
        ],
      };
    }

    const rows = await this.deps.prisma.privacyDataRequest.findMany({
      where,
      orderBy: { createdAt: 'desc' },
      take: 100,
    });
    // Strip internal storage `artifactPath` from external API responses
    return rows.map(({ artifactPath, ...rest }) => ({
      ...rest,
      hasArtifact: Boolean(artifactPath),
    }));
  }

  async upsertRetentionPolicy(input: {
    organizationId: string;
    actorId: string;
    category: PrivacyDataCategory;
    retentionDays: number;
    legalHold?: boolean;
    legalHoldReason?: string | null;
    correlationId?: string | null;
    ipAddress?: string | null;
  }) {
    await this.deps.hierarchicalAuth.assertAccess(input.actorId, 'privacy.retention.manage', {
      type: 'ORGANIZATION',
      organizationId: input.organizationId,
    });
    const saved = await this.deps.prisma.organizationRetentionPolicy.upsert({
      where: {
        organizationId_category: {
          organizationId: input.organizationId,
          category: input.category,
        },
      },
      create: {
        organizationId: input.organizationId,
        category: input.category,
        retentionDays: input.retentionDays,
        legalHold: input.legalHold ?? false,
        legalHoldReason: input.legalHold ? (input.legalHoldReason ?? 'LEGAL_HOLD_ACTIVE') : null,
        legalHoldSetBy: input.legalHold ? input.actorId : null,
        updatedBy: input.actorId,
      },
      update: {
        retentionDays: input.retentionDays,
        ...(input.legalHold !== undefined
          ? {
              legalHold: input.legalHold,
              legalHoldReason: input.legalHold
                ? (input.legalHoldReason ?? 'LEGAL_HOLD_ACTIVE')
                : null,
              legalHoldSetBy: input.legalHold ? input.actorId : null,
            }
          : {}),
        updatedBy: input.actorId,
      },
    });

    await this.deps.auditLogger.log({
      action: 'RETENTION_POLICY_UPDATED',
      actorId: input.actorId,
      targetId: saved.id,
      organizationId: input.organizationId,
      source: 'WEB',
      severity: 'INFO',
      correlationId: input.correlationId ?? null,
      ipAddress: input.ipAddress ?? null,
      details: {
        category: saved.category,
        retentionDays: saved.retentionDays,
        legalHold: saved.legalHold,
      },
    });

    return saved;
  }

  /**
   * Executes or dry-runs retention enforcement strictly for `organizationId` inside
   * the caller's active RLS transaction. Respects legal holds unconditionally and
   * never drops shared multi-tenant partitions directly from runtime role.
   */
  async runRetention(input: {
    organizationId: string;
    actorId: string;
    dryRun: boolean;
    categories?: PrivacyDataCategory[];
    correlationId?: string | null;
    ipAddress?: string | null;
  }) {
    await this.deps.hierarchicalAuth.assertAccess(input.actorId, 'privacy.retention.manage', {
      type: 'ORGANIZATION',
      organizationId: input.organizationId,
    });
    const policies = await this.listRetentionPolicies(input.organizationId);
    const targetPolicies = input.categories?.length
      ? policies.filter((p) => input.categories!.includes(p.category))
      : policies;

    const categoryResults: Array<{
      category: PrivacyDataCategory;
      retentionDays: number;
      cutoffIso: string;
      legalHold: boolean;
      eligibleCount: number;
      deletedCount: number;
      status: string;
    }> = [];

    for (const pol of targetPolicies) {
      const cutoff = new Date(Date.now() - pol.retentionDays * 86_400_000);
      if (pol.legalHold) {
        categoryResults.push({
          category: pol.category,
          retentionDays: pol.retentionDays,
          cutoffIso: cutoff.toISOString(),
          legalHold: true,
          eligibleCount: 0,
          deletedCount: 0,
          status: 'SKIPPED_LEGAL_HOLD',
        });
        continue;
      }

      let eligibleCount = 0;
      let deletedCount = 0;

      if (pol.category === 'TELEMETRY_ACTIVITY') {
        const cntRows = await this.deps.prisma.$queryRaw<Array<{ cnt: bigint }>>`
          SELECT count(*)::bigint AS cnt
          FROM "telemetry_activity_events"
          WHERE "organizationId" = ${input.organizationId}::uuid
            AND "occurredAt" < ${cutoff}
        `;
        eligibleCount = Number(cntRows[0]?.cnt ?? 0n);
        if (!input.dryRun && eligibleCount > 0) {
          deletedCount = await this.deps.prisma.$executeRaw`
            DELETE FROM "telemetry_activity_events"
            WHERE "organizationId" = ${input.organizationId}::uuid
              AND "occurredAt" < ${cutoff}
          `;
        }
      } else if (pol.category === 'TELEMETRY_HOST_METRICS') {
        const cntRows = await this.deps.prisma.$queryRaw<Array<{ cnt: bigint }>>`
          SELECT count(*)::bigint AS cnt
          FROM "telemetry_host_metrics"
          WHERE "organizationId" = ${input.organizationId}::uuid
            AND "occurredAt" < ${cutoff}
        `;
        eligibleCount = Number(cntRows[0]?.cnt ?? 0n);
        if (!input.dryRun && eligibleCount > 0) {
          deletedCount = await this.deps.prisma.$executeRaw`
            DELETE FROM "telemetry_host_metrics"
            WHERE "organizationId" = ${input.organizationId}::uuid
              AND "occurredAt" < ${cutoff}
          `;
        }
      } else if (pol.category === 'DEVICE_COMMANDS') {
        eligibleCount = await this.deps.prisma.deviceCommand.count({
          where: {
            organizationId: input.organizationId,
            status: { in: ['SUCCEEDED', 'FAILED', 'EXPIRED', 'CANCELLED'] },
            createdAt: { lt: cutoff },
          },
        });
        if (!input.dryRun && eligibleCount > 0) {
          const res = await this.deps.prisma.deviceCommand.deleteMany({
            where: {
              organizationId: input.organizationId,
              status: { in: ['SUCCEEDED', 'FAILED', 'EXPIRED', 'CANCELLED'] },
              createdAt: { lt: cutoff },
            },
          });
          deletedCount = res.count;
        }
      } else if (pol.category === 'EXPORT_ARTIFACTS') {
        const expiredExports = await this.deps.prisma.privacyDataRequest.findMany({
          where: {
            organizationId: input.organizationId,
            requestType: 'EXPORT',
            artifactPath: { not: null },
            OR: [{ expiresAt: { lt: new Date() } }, { createdAt: { lt: cutoff } }],
          },
          select: { id: true, artifactPath: true },
          take: 500,
        });
        eligibleCount = expiredExports.length;
        if (!input.dryRun && expiredExports.length > 0) {
          for (const exp of expiredExports) {
            if (exp.artifactPath) {
              await this.deps.storageProvider.delete(exp.artifactPath).catch(() => undefined);
            }
          }
          const purged = await this.deps.prisma.privacyDataRequest.updateMany({
            where: {
              id: { in: expiredExports.map((e) => e.id) },
              organizationId: input.organizationId,
            },
            data: { artifactPath: null },
          });
          deletedCount = purged.count;
        }
      } else if (pol.category === 'AUDIT_LOGS') {
        eligibleCount = await this.deps.prisma.auditLog.count({
          where: {
            organizationId: input.organizationId,
            createdAt: { lt: cutoff },
          },
        });
        // Audit logs require explicit maintenance purge; runtime reports eligibility safely
      }

      categoryResults.push({
        category: pol.category,
        retentionDays: pol.retentionDays,
        cutoffIso: cutoff.toISOString(),
        legalHold: false,
        eligibleCount,
        deletedCount,
        status:
          pol.category === 'AUDIT_LOGS'
            ? 'AUDIT_LOG_MAINTENANCE_ONLY'
            : input.dryRun
              ? 'DRY_RUN_PLANNED'
              : 'EXECUTED',
      });
    }

    const requestRecord = await this.deps.prisma.privacyDataRequest.create({
      data: {
        organizationId: input.organizationId,
        requestType: 'RETENTION_RUN',
        subjectType: 'ORGANIZATION',
        subjectId: input.organizationId,
        scopeType: 'ORGANIZATION',
        scopeId: input.organizationId,
        status: input.dryRun ? 'DRY_RUN' : 'COMPLETED',
        categories: targetPolicies.map((p) => p.category),
        dryRun: input.dryRun,
        requestedBy: input.actorId,
        approvedBy: input.dryRun ? null : input.actorId,
        resultSummary: {
          categories: categoryResults,
          sharedPartitionNote:
            'Whole monthly partition drops are executed strictly via veyonix_maintenance (veyonix_drop_expired_telemetry_partition) only after confirming zero legal holds and full retention expiry across all organizations in the shared partition.',
        } as unknown as Prisma.InputJsonValue,
        completedAt: new Date(),
      },
    });

    await this.deps.auditLogger.log({
      action: 'RETENTION_RUN_EXECUTED',
      actorId: input.actorId,
      targetId: requestRecord.id,
      organizationId: input.organizationId,
      source: 'WEB',
      severity: 'INFO',
      correlationId: input.correlationId ?? null,
      ipAddress: input.ipAddress ?? null,
      details: { dryRun: input.dryRun, categoryResults },
    });

    return { request: requestRecord, categories: categoryResults };
  }

  /**
   * Generates a scoped, sanitized, time-bounded privacy export artifact stored in
   * non-public storage with a 24h expiry. Enforces hierarchical RBAC strictly.
   */
  async createExport(input: {
    organizationId: string;
    actorId: string;
    subjectType: PrivacySubjectType;
    subjectId: string;
    categories: PrivacyDataCategory[];
    fromDate?: Date;
    toDate?: Date;
    correlationId?: string | null;
    ipAddress?: string | null;
  }) {
    const scope = await this.resolveAndAuthorizeSubjectScope({
      organizationId: input.organizationId,
      actorId: input.actorId,
      permissionKey: 'privacy.export',
      subjectType: input.subjectType,
      subjectId: input.subjectId,
    });

    const toDate = input.toDate ?? new Date();
    const fromDate = input.fromDate ?? new Date(toDate.getTime() - 30 * 86_400_000);
    const windowDays = (toDate.getTime() - fromDate.getTime()) / 86_400_000;
    if (windowDays < 0 || windowDays > MAX_EXPORT_WINDOW_DAYS) {
      throw new ForbiddenError(
        `Export window must be between 0 and ${MAX_EXPORT_WINDOW_DAYS} days.`,
      );
    }

    const requestId = crypto.randomUUID();
    const expiresAt = new Date(Date.now() + EXPORT_EXPIRY_HOURS * 3_600_000);
    const categories =
      input.categories.length > 0
        ? input.categories
        : ([
            'TELEMETRY_ACTIVITY',
            'TELEMETRY_HOST_METRICS',
            'DEVICE_COMMANDS',
          ] as PrivacyDataCategory[]);

    const payload: Record<string, unknown> = {
      exportId: requestId,
      organizationId: input.organizationId,
      subjectType: input.subjectType,
      subjectId: input.subjectId,
      generatedAt: new Date().toISOString(),
      timeRange: { from: fromDate.toISOString(), to: toDate.toISOString() },
      categories,
      data: {},
    };
    const dataSection: Record<string, unknown> = {};
    const counts: Record<string, number> = {};

    // T0G-SEC-007 (P0): Strictly scope device IDs for DEVICE and USER exports so a USER export
    // NEVER falls back to querying entire-organization telemetry or commands!
    let targetDeviceIds: string[] | null = null;
    if (input.subjectType === 'DEVICE') {
      targetDeviceIds = [input.subjectId];
    } else if (input.subjectType === 'USER') {
      const userAssignments = await this.deps.prisma.deviceAssignment.findMany({
        where: { organizationId: input.organizationId, userId: input.subjectId },
        select: { deviceId: true },
      });
      targetDeviceIds = Array.from(new Set(userAssignments.map((a) => a.deviceId)));
    }

    const ingestPruneFloor = new Date(fromDate.getTime() - 86_400_000);

    if (categories.includes('TELEMETRY_ACTIVITY')) {
      const rows =
        targetDeviceIds !== null && targetDeviceIds.length === 0
          ? []
          : targetDeviceIds !== null
            ? await this.deps.prisma.$queryRaw<
                Array<{
                  eventId: string;
                  deviceId: string;
                  occurredAt: Date;
                  eventType: string;
                  action: string;
                  target: string | null;
                  payload: unknown;
                }>
              >`
                SELECT "eventId", "deviceId", "occurredAt", "eventType", "action", "target", "payload"
                FROM "telemetry_activity_events"
                WHERE "organizationId" = ${input.organizationId}::uuid
                  AND "deviceId" = ANY(${targetDeviceIds}::uuid[])
                  AND "ingestedAt" >= ${ingestPruneFloor}
                  AND "occurredAt" >= ${fromDate} AND "occurredAt" <= ${toDate}
                ORDER BY "occurredAt" DESC
                LIMIT ${MAX_EXPORT_ROWS_PER_CATEGORY}
              `
            : await this.deps.prisma.$queryRaw<
                Array<{
                  eventId: string;
                  deviceId: string;
                  occurredAt: Date;
                  eventType: string;
                  action: string;
                  target: string | null;
                  payload: unknown;
                }>
              >`
                SELECT "eventId", "deviceId", "occurredAt", "eventType", "action", "target", "payload"
                FROM "telemetry_activity_events"
                WHERE "organizationId" = ${input.organizationId}::uuid
                  AND "ingestedAt" >= ${ingestPruneFloor}
                  AND "occurredAt" >= ${fromDate} AND "occurredAt" <= ${toDate}
                ORDER BY "occurredAt" DESC
                LIMIT ${MAX_EXPORT_ROWS_PER_CATEGORY}
              `;
      dataSection['telemetryActivity'] = rows.map((r) => ({
        eventId: r.eventId,
        deviceId: r.deviceId,
        occurredAt: r.occurredAt.toISOString(),
        eventType: r.eventType,
        action: r.action,
        target: r.target ? sanitizeTelemetryUrl(r.target).sanitizedUrl : null,
        payload: sanitizeTelemetryPayload(r.payload),
      }));
      counts['telemetryActivity'] = rows.length;
    }

    if (categories.includes('TELEMETRY_HOST_METRICS')) {
      const rows =
        targetDeviceIds !== null && targetDeviceIds.length === 0
          ? []
          : targetDeviceIds !== null
            ? await this.deps.prisma.$queryRaw<
                Array<{
                  eventId: string;
                  deviceId: string;
                  occurredAt: Date;
                  cpuPercent: number | null;
                  memoryUsedMb: number | null;
                  memoryTotalMb: number | null;
                  diskFreeGb: number | null;
                  uptimeSecs: bigint | number | null;
                }>
              >`
                SELECT "eventId", "deviceId", "occurredAt", "cpuPercent", "memoryUsedMb", "memoryTotalMb", "diskFreeGb", "uptimeSecs"
                FROM "telemetry_host_metrics"
                WHERE "organizationId" = ${input.organizationId}::uuid
                  AND "deviceId" = ANY(${targetDeviceIds}::uuid[])
                  AND "ingestedAt" >= ${ingestPruneFloor}
                  AND "occurredAt" >= ${fromDate} AND "occurredAt" <= ${toDate}
                ORDER BY "occurredAt" DESC
                LIMIT ${MAX_EXPORT_ROWS_PER_CATEGORY}
              `
            : await this.deps.prisma.$queryRaw<
                Array<{
                  eventId: string;
                  deviceId: string;
                  occurredAt: Date;
                  cpuPercent: number | null;
                  memoryUsedMb: number | null;
                  memoryTotalMb: number | null;
                  diskFreeGb: number | null;
                  uptimeSecs: bigint | number | null;
                }>
              >`
                SELECT "eventId", "deviceId", "occurredAt", "cpuPercent", "memoryUsedMb", "memoryTotalMb", "diskFreeGb", "uptimeSecs"
                FROM "telemetry_host_metrics"
                WHERE "organizationId" = ${input.organizationId}::uuid
                  AND "ingestedAt" >= ${ingestPruneFloor}
                  AND "occurredAt" >= ${fromDate} AND "occurredAt" <= ${toDate}
                ORDER BY "occurredAt" DESC
                LIMIT ${MAX_EXPORT_ROWS_PER_CATEGORY}
              `;
      // T0K-DB-002 (P0): Convert PostgreSQL BIGINT `uptimeSecs` before JSON.stringify so exports never crash with 500
      dataSection['telemetryHostMetrics'] = rows.map((r) => ({
        ...r,
        uptimeSecs:
          r.uptimeSecs !== null && r.uptimeSecs !== undefined ? Number(r.uptimeSecs) : null,
        occurredAt: r.occurredAt.toISOString(),
      }));
      counts['telemetryHostMetrics'] = rows.length;
    }

    if (categories.includes('DEVICE_COMMANDS')) {
      const cmds =
        targetDeviceIds !== null && targetDeviceIds.length === 0
          ? []
          : await this.deps.prisma.deviceCommand.findMany({
              where: {
                organizationId: input.organizationId,
                ...(targetDeviceIds !== null ? { deviceId: { in: targetDeviceIds } } : {}),
                createdAt: { gte: fromDate, lte: toDate },
              },
              orderBy: { createdAt: 'desc' },
              take: MAX_EXPORT_ROWS_PER_CATEGORY,
              select: {
                id: true,
                deviceId: true,
                type: true,
                status: true,
                errorCode: true,
                createdAt: true,
                completedAt: true,
              },
            });
      dataSection['deviceCommands'] = cmds;
      counts['deviceCommands'] = cmds.length;
    }

    if (input.subjectType === 'USER') {
      const user = await this.deps.prisma.user.findUnique({
        where: { id: input.subjectId },
        select: {
          id: true,
          email: true,
          firstName: true,
          lastName: true,
          isActive: true,
          isEmailVerified: true,
          createdAt: true,
        },
      });
      const assignments = await this.deps.prisma.deviceAssignment.findMany({
        where: { organizationId: input.organizationId, userId: input.subjectId },
        select: { id: true, deviceId: true, assignedAt: true, removedAt: true },
      });
      dataSection['userProfile'] = user;
      dataSection['deviceAssignments'] = assignments;
      counts['deviceAssignments'] = assignments.length;
    }

    payload['data'] = dataSection;
    const serialized = Buffer.from(JSON.stringify(payload, null, 2), 'utf8');
    const artifactKey = `privacy-exports/${input.organizationId}/${requestId}.json`;
    await this.deps.storageProvider.upload(artifactKey, serialized, 'application/json');

    let record;
    try {
      record = await this.deps.prisma.privacyDataRequest.create({
        data: {
          id: requestId,
          organizationId: input.organizationId,
          requestType: 'EXPORT',
          subjectType: input.subjectType,
          subjectId: input.subjectId,
          scopeType: scope.scopeType,
          scopeId: scope.scopeId,
          status: 'COMPLETED',
          categories,
          dryRun: false,
          requestedBy: input.actorId,
          approvedBy: input.actorId,
          artifactPath: artifactKey,
          expiresAt,
          resultSummary: {
            counts,
            byteSize: serialized.byteLength,
            sha256: crypto.createHash('sha256').update(serialized).digest('hex'),
          } as unknown as Prisma.InputJsonValue,
          completedAt: new Date(),
        },
      });

      await this.deps.auditLogger.log({
        action: 'PRIVACY_EXPORT_COMPLETED',
        actorId: input.actorId,
        targetId: record.id,
        organizationId: input.organizationId,
        source: 'WEB',
        severity: 'INFO',
        correlationId: input.correlationId ?? null,
        ipAddress: input.ipAddress ?? null,
        details: {
          subjectType: input.subjectType,
          subjectId: input.subjectId,
          counts,
          expiresAt: expiresAt.toISOString(),
        },
      });
    } catch (err) {
      // Clean up orphaned artifact file if DB persistence fails (T0K-BE-011)
      await this.deps.storageProvider.delete(artifactKey).catch(() => undefined);
      throw err;
    }

    // T0K-BE-011: Never expose internal storage `artifactPath` in external API responses
    const { artifactPath: _strippedPath, ...publicRecord } = record;
    return { ...publicRecord, hasArtifact: Boolean(_strippedPath) };
  }

  /**
   * Authorizes and resolves an export artifact record inside an RLS transaction
   * without performing disk I/O or rolling back expiry purges on error (T0K-BE-011 / T0K-DB-006).
   */
  async prepareDownloadExport(input: {
    organizationId: string;
    exportId: string;
    actorId: string;
  }) {
    const req = await this.deps.prisma.privacyDataRequest.findFirst({
      where: {
        id: input.exportId,
        organizationId: input.organizationId,
        requestType: 'EXPORT',
      },
    });
    if (!req || !req.artifactPath) {
      throw new NotFoundError(`Privacy export '${input.exportId}' not found.`);
    }

    await this.resolveAndAuthorizeSubjectScope({
      organizationId: input.organizationId,
      actorId: input.actorId,
      permissionKey: 'privacy.export',
      subjectType: req.subjectType,
      subjectId: req.subjectId,
    });

    const expectedPrefix = `privacy-exports/${input.organizationId}/`;
    if (!req.artifactPath.startsWith(expectedPrefix) || req.artifactPath.includes('..')) {
      throw new ForbiddenError('Invalid privacy export artifact boundary.');
    }

    if (req.expiresAt && req.expiresAt.getTime() < Date.now()) {
      await this.deps.prisma.privacyDataRequest.update({
        where: { id: req.id },
        data: { artifactPath: null },
      });
      return { expired: true as const, artifactPath: req.artifactPath, recordId: req.id };
    }

    await this.deps.auditLogger.log({
      action: 'TELEMETRY_READ_AUDITED',
      actorId: input.actorId,
      targetId: req.id,
      organizationId: input.organizationId,
      source: 'WEB',
      severity: 'INFO',
      details: {
        endpoint: 'downloadExport',
        subjectType: req.subjectType,
        subjectId: req.subjectId,
      },
    });

    return { expired: false as const, artifactPath: req.artifactPath, recordId: req.id };
  }

  async readExportArtifact(artifactPath: string): Promise<Buffer> {
    try {
      return await this.deps.storageProvider.download(artifactPath);
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        throw new NotFoundError('Privacy export artifact is no longer available in storage.');
      }
      throw err;
    }
  }

  async purgeExportArtifact(artifactPath: string): Promise<void> {
    await this.deps.storageProvider.delete(artifactPath).catch(() => undefined);
  }

  async downloadExport(input: { organizationId: string; exportId: string; actorId: string }) {
    const prepared = await this.prepareDownloadExport(input);
    if (prepared.expired) {
      await this.purgeExportArtifact(prepared.artifactPath);
      throw new ForbiddenError('This privacy export artifact has expired and has been purged.');
    }
    const content = await this.readExportArtifact(prepared.artifactPath);
    return { record: { id: prepared.recordId }, content };
  }

  /**
   * Executes an auditable, idempotent, legal-hold-aware erasure workflow for a
   * scoped `DEVICE` or `USER` subject (never arbitrary cross-tenant bulk delete).
   */
  async executeErasure(input: {
    organizationId: string;
    actorId: string;
    subjectType: 'DEVICE' | 'USER';
    subjectId: string;
    dryRun: boolean;
    reason?: string;
    correlationId?: string | null;
    ipAddress?: string | null;
  }) {
    const scope = await this.resolveAndAuthorizeSubjectScope({
      organizationId: input.organizationId,
      actorId: input.actorId,
      permissionKey: 'privacy.erase',
      subjectType: input.subjectType,
      subjectId: input.subjectId,
    });

    // Legal hold check across all non-audit categories INCLUDING EXPORT_ARTIFACTS (T0K-BE-011)
    const policies = await this.listRetentionPolicies(input.organizationId);
    const activeHolds = policies.filter(
      (p) =>
        p.legalHold &&
        (p.category === 'TELEMETRY_ACTIVITY' ||
          p.category === 'TELEMETRY_HOST_METRICS' ||
          p.category === 'DEVICE_COMMANDS' ||
          p.category === 'EXPORT_ARTIFACTS'),
    );

    if (activeHolds.length > 0) {
      const blocked = await this.deps.prisma.privacyDataRequest.create({
        data: {
          organizationId: input.organizationId,
          requestType: 'ERASURE',
          subjectType: input.subjectType,
          subjectId: input.subjectId,
          scopeType: scope.scopeType,
          scopeId: scope.scopeId,
          status: 'BLOCKED_LEGAL_HOLD',
          categories: activeHolds.map((h) => h.category),
          dryRun: input.dryRun,
          requestedBy: input.actorId,
          errorMessage: `Erasure blocked by active legal hold on: ${activeHolds.map((h) => h.category).join(', ')}`,
          completedAt: new Date(),
        },
      });
      return { request: blocked, blockedByLegalHold: true };
    }

    const summary: Record<string, number | string | boolean> = {
      dryRun: input.dryRun,
      backupLimitationNote:
        'Live PostgreSQL tables, telemetry partitions, Redis caches, and export artifacts are erased immediately; immutable PITR WAL archives and encrypted off-host snapshots expire automatically according to the configured backup retention window.',
    };

    if (input.subjectType === 'DEVICE') {
      const [actCnt, metricCnt, batchCnt, dedupCnt, cmdCnt, assignCnt] = await Promise.all([
        this.deps.prisma.$queryRaw<Array<{ cnt: bigint }>>`
          SELECT count(*)::bigint AS cnt FROM "telemetry_activity_events"
          WHERE "organizationId" = ${input.organizationId}::uuid AND "deviceId" = ${input.subjectId}::uuid
        `,
        this.deps.prisma.$queryRaw<Array<{ cnt: bigint }>>`
          SELECT count(*)::bigint AS cnt FROM "telemetry_host_metrics"
          WHERE "organizationId" = ${input.organizationId}::uuid AND "deviceId" = ${input.subjectId}::uuid
        `,
        this.deps.prisma.telemetryBatch.count({
          where: { organizationId: input.organizationId, deviceId: input.subjectId },
        }),
        this.deps.prisma.telemetryEventDedup.count({
          where: { organizationId: input.organizationId, deviceId: input.subjectId },
        }),
        this.deps.prisma.deviceCommand.count({
          where: { organizationId: input.organizationId, deviceId: input.subjectId },
        }),
        this.deps.prisma.deviceAssignment.count({
          where: { organizationId: input.organizationId, deviceId: input.subjectId },
        }),
      ]);

      summary['telemetryActivityEvents'] = Number(actCnt[0]?.cnt ?? 0n);
      summary['telemetryHostMetrics'] = Number(metricCnt[0]?.cnt ?? 0n);
      summary['telemetryBatches'] = batchCnt;
      summary['telemetryDedupRows'] = dedupCnt;
      summary['deviceCommands'] = cmdCnt;
      summary['deviceAssignments'] = assignCnt;

      if (!input.dryRun) {
        await this.deps.prisma.$executeRaw`
          DELETE FROM "telemetry_activity_events"
          WHERE "organizationId" = ${input.organizationId}::uuid AND "deviceId" = ${input.subjectId}::uuid
        `;
        await this.deps.prisma.$executeRaw`
          DELETE FROM "telemetry_host_metrics"
          WHERE "organizationId" = ${input.organizationId}::uuid AND "deviceId" = ${input.subjectId}::uuid
        `;
        await this.deps.prisma.telemetryBatch.deleteMany({
          where: { organizationId: input.organizationId, deviceId: input.subjectId },
        });
        await this.deps.prisma.telemetryEventDedup.deleteMany({
          where: { organizationId: input.organizationId, deviceId: input.subjectId },
        });
        await this.deps.prisma.deviceCommand.deleteMany({
          where: { organizationId: input.organizationId, deviceId: input.subjectId },
        });
        await this.deps.prisma.deviceAssignment.deleteMany({
          where: { organizationId: input.organizationId, deviceId: input.subjectId },
        });
        // T0K-BE-011 / T0K-REDIS-002: Clear compiled policies, group memberships, cached IP/metrics, and REAL Redis policy key
        await this.deps.prisma.compiledPolicy.deleteMany({
          where: { organizationId: input.organizationId, deviceId: input.subjectId },
        });
        await this.deps.prisma.deviceGroupMembership.deleteMany({
          where: { deviceId: input.subjectId },
        });
        await this.deps.prisma.device.updateMany({
          where: { id: input.subjectId, organizationId: input.organizationId },
          data: {
            latestMetrics: null as unknown as Prisma.InputJsonValue,
            lastIp: null,
            lastPolicyHash: null,
          },
        });
        if (this.deps.redisPolicyCache) {
          await this.deps.redisPolicyCache
            .invalidate(input.subjectId, input.organizationId)
            .catch(() => undefined);
        } else {
          await this.deps.redis
            .del(`policy:compiled:${input.subjectId}`, `veyonix:policy:compiled:${input.subjectId}`)
            .catch(() => undefined);
        }
      }
    } else {
      // USER subject erasure within organization boundary
      const [assignCnt, sessionCnt, scopedCnt] = await Promise.all([
        this.deps.prisma.deviceAssignment.count({
          where: { organizationId: input.organizationId, userId: input.subjectId },
        }),
        this.deps.prisma.session.count({
          where: { organizationId: input.organizationId, userId: input.subjectId },
        }),
        this.deps.prisma.scopedRoleAssignment.count({
          where: { organizationId: input.organizationId, userId: input.subjectId, revokedAt: null },
        }),
      ]);
      summary['deviceAssignments'] = assignCnt;
      summary['sessions'] = sessionCnt;
      summary['scopedRoleAssignments'] = scopedCnt;

      if (!input.dryRun) {
        const now = new Date();
        const activeSessions = await this.deps.prisma.session.findMany({
          where: {
            userId: input.subjectId,
            revokedAt: null,
            OR: [{ organizationId: input.organizationId }, { organizationId: null }],
          },
          select: { id: true },
        });
        const sessionIds = activeSessions.map((s) => s.id);

        await this.deps.prisma.deviceAssignment.deleteMany({
          where: { organizationId: input.organizationId, userId: input.subjectId },
        });
        await this.deps.prisma.session.updateMany({
          where: {
            userId: input.subjectId,
            revokedAt: null,
            OR: [{ organizationId: input.organizationId }, { organizationId: null }],
          },
          data: { revokedAt: now, revokedReason: 'PRIVACY_ERASURE' },
        });
        // T0K-BE-011: Revoke refresh tokens bound to erased org sessions
        if (sessionIds.length > 0) {
          await this.deps.prisma.refreshToken.updateMany({
            where: { sessionId: { in: sessionIds }, revokedAt: null },
            data: { revokedAt: now },
          });
        }
        await this.deps.prisma.scopedRoleAssignment.updateMany({
          where: { organizationId: input.organizationId, userId: input.subjectId, revokedAt: null },
          data: {
            revokedAt: now,
            revokedBy: input.actorId,
            revokedReason: 'PRIVACY_ERASURE',
          },
        });
        // T0K-BE-011: Deactivate organization membership & clear legacy org roles so erased member cannot re-login into org
        const membership = await this.deps.prisma.organizationMembership.findUnique({
          where: {
            userId_organizationId: {
              userId: input.subjectId,
              organizationId: input.organizationId,
            },
          },
          select: { id: true },
        });
        if (membership) {
          await this.deps.prisma.userRole.deleteMany({
            where: { membershipId: membership.id },
          });
          await this.deps.prisma.organizationMembership.update({
            where: { id: membership.id },
            data: { isActive: false },
          });
        }

        // T0G-SEC-007 & T0K-REDIS-008: Evict revoked sessions and permission cache via RedisSessionCache
        if (this.deps.sessionCache) {
          await this.deps.sessionCache
            .invalidatePermissions(input.subjectId, input.organizationId)
            .catch(() => undefined);
          for (const sid of sessionIds) {
            await this.deps.sessionCache
              .invalidateSession(sid, input.subjectId)
              .catch(() => undefined);
          }
        } else {
          const redisKeys = [
            `permissions:${input.subjectId}:${input.organizationId}`,
            ...sessionIds.map((sid) => `session:${sid}`),
          ];
          if (redisKeys.length > 0) {
            await this.deps.redis.del(...redisKeys).catch(() => undefined);
          }
          if (sessionIds.length > 0) {
            await this.deps.redis
              .srem(`user:sessions:${input.subjectId}`, ...sessionIds)
              .catch(() => undefined);
          }
        }
      }
    }

    // Purge any subject export artifacts when executing erasure (batch updateMany)
    if (!input.dryRun) {
      const subjectExports = await this.deps.prisma.privacyDataRequest.findMany({
        where: {
          organizationId: input.organizationId,
          requestType: 'EXPORT',
          subjectType: input.subjectType,
          subjectId: input.subjectId,
          artifactPath: { not: null },
        },
        select: { id: true, artifactPath: true },
        take: 500,
      });
      for (const exp of subjectExports) {
        if (exp.artifactPath) {
          await this.deps.storageProvider.delete(exp.artifactPath).catch(() => undefined);
        }
      }
      if (subjectExports.length > 0) {
        await this.deps.prisma.privacyDataRequest.updateMany({
          where: {
            id: { in: subjectExports.map((e) => e.id) },
            organizationId: input.organizationId,
          },
          data: { artifactPath: null },
        });
      }
      summary['purgedExportArtifacts'] = subjectExports.length;
    }

    const erasedCategories: PrivacyDataCategory[] =
      input.subjectType === 'DEVICE'
        ? ['TELEMETRY_ACTIVITY', 'TELEMETRY_HOST_METRICS', 'DEVICE_COMMANDS', 'EXPORT_ARTIFACTS']
        : ['EXPORT_ARTIFACTS'];

    const record = await this.deps.prisma.privacyDataRequest.create({
      data: {
        organizationId: input.organizationId,
        requestType: 'ERASURE',
        subjectType: input.subjectType,
        subjectId: input.subjectId,
        scopeType: scope.scopeType,
        scopeId: scope.scopeId,
        status: input.dryRun ? 'DRY_RUN' : 'COMPLETED',
        categories: erasedCategories,
        dryRun: input.dryRun,
        requestedBy: input.actorId,
        approvedBy: input.dryRun ? null : input.actorId,
        resultSummary: summary as unknown as Prisma.InputJsonValue,
        completedAt: new Date(),
      },
    });

    await this.deps.auditLogger.log({
      action: input.dryRun ? 'PRIVACY_ERASURE_REQUESTED' : 'PRIVACY_ERASURE_COMPLETED',
      actorId: input.actorId,
      targetId: record.id,
      organizationId: input.organizationId,
      source: 'WEB',
      severity: input.dryRun ? 'INFO' : 'WARNING',
      correlationId: input.correlationId ?? null,
      ipAddress: input.ipAddress ?? null,
      details: {
        subjectType: input.subjectType,
        subjectId: input.subjectId,
        dryRun: input.dryRun,
        reason: input.reason ?? null,
        summary,
      },
    });

    return { request: record, blockedByLegalHold: false };
  }

  private async resolveAndAuthorizeSubjectScope(input: {
    organizationId: string;
    actorId: string;
    permissionKey: string;
    subjectType: PrivacySubjectType;
    subjectId: string;
  }): Promise<{ scopeType: RbacScopeType; scopeId: string }> {
    let target: ScopeTarget;
    let scopeType: RbacScopeType;
    let scopeId: string;

    if (input.subjectType === 'DEVICE') {
      const hierarchy = await this.deps.hierarchicalAuth.resolveDeviceHierarchy(
        input.organizationId,
        input.subjectId,
      );
      if (!hierarchy) {
        throw new NotFoundError(`Device '${input.subjectId}' not found.`);
      }
      target = {
        type: 'DEVICE',
        organizationId: input.organizationId,
        deviceId: hierarchy.id,
        siteId: hierarchy.siteId,
        groupIds: hierarchy.groupIds,
      };
      scopeType = 'DEVICE';
      scopeId = hierarchy.id;
    } else if (input.subjectType === 'USER') {
      const membership = await this.deps.prisma.organizationMembership.findUnique({
        where: {
          userId_organizationId: {
            userId: input.subjectId,
            organizationId: input.organizationId,
          },
        },
        select: { id: true },
      });
      if (!membership) {
        throw new NotFoundError(`Organization member '${input.subjectId}' not found.`);
      }
      target = { type: 'ORGANIZATION', organizationId: input.organizationId };
      scopeType = 'ORGANIZATION';
      scopeId = input.organizationId;
    } else {
      if (input.subjectId !== input.organizationId) {
        throw new ForbiddenError('Cannot target a different organization for privacy operations.');
      }
      target = { type: 'ORGANIZATION', organizationId: input.organizationId };
      scopeType = 'ORGANIZATION';
      scopeId = input.organizationId;
    }

    await this.deps.hierarchicalAuth.assertAccess(input.actorId, input.permissionKey, target);
    return { scopeType, scopeId };
  }
}
