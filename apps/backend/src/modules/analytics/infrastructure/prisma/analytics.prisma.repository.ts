import { PolicyAction } from '@veyonix/shared-types';
import type { PrismaClient } from '@/generated/prisma/client';
import { hasActiveRlsContext } from '@/bootstrap/prisma';
import { ForbiddenError } from '@shared/errors/DomainError';
import type {
  AnalyticsRepository,
  ApplicationUsageEntity,
  DeviceActivitySummary,
  WebsiteVisitEntity,
} from '../../domain/repositories/analytics.repository';

const MAX_ANALYTICS_PAGE_SIZE = 200;
const DEFAULT_ANALYTICS_PAGE_SIZE = 50;

export const EVENT_TYPE_WEBSITE_VISIT = 'WEBSITE_VISIT';
export const EVENT_TYPE_APP_USAGE = 'APP_USAGE';

function clampPageSize(limit?: number): number {
  if (!Number.isFinite(limit) || limit === undefined) {
    return DEFAULT_ANALYTICS_PAGE_SIZE;
  }
  return Math.min(Math.max(1, Math.floor(limit)), MAX_ANALYTICS_PAGE_SIZE);
}

/**
 * Persistent PostgreSQL-backed AnalyticsRepository (DEF-019).
 *
 * Security & scalability invariants:
 * - Zero in-memory arrays: stores directly in RLS-enforced `telemetry_activity_events`.
 * - Fail-closed RLS guard: rejects any read/write executed outside an active
 *   PostgreSQL RLS transaction (`withOrgContext`, `withOrgContextForOrg`, `withDeviceContext`).
 * - Bounded parameterized UNNEST bulk inserts (1 SQL round-trip per batch).
 * - Bounded keyset-paginated reads (`1..200` rows max) and SQL-side aggregation.
 */
export class PrismaAnalyticsRepository implements AnalyticsRepository {
  private readonly prisma: PrismaClient;

  constructor(dependencies: { prisma: PrismaClient }) {
    this.prisma = dependencies.prisma;
  }

  private assertRlsContext(): void {
    if (!hasActiveRlsContext()) {
      throw new ForbiddenError(
        'DEF-019: Analytics repository operations require an active PostgreSQL RLS context.',
      );
    }
  }

  async saveWebsiteVisits(
    visits: Array<{
      id: string;
      organizationId: string;
      deviceId: string;
      url: string;
      domain: string;
      title?: string;
      category?: string;
      durationMs?: number;
      action: PolicyAction;
      visitedAt: Date;
    }>,
  ): Promise<void> {
    this.assertRlsContext();
    if (visits.length === 0) return;

    const eventIds = visits.map((v) => v.id);
    const orgIds = visits.map((v) => v.organizationId);
    const deviceIds = visits.map((v) => v.deviceId);
    const occurredAts = visits.map((v) => v.visitedAt);
    const actions = visits.map((v) => v.action);
    const targets = visits.map((v) => v.domain);
    const payloads = visits.map((v) =>
      JSON.stringify({
        url: v.url,
        domain: v.domain,
        title: v.title ?? null,
        category: v.category ?? null,
        durationMs: v.durationMs ?? null,
      }),
    );

    await this.prisma.$executeRaw`
      INSERT INTO "telemetry_activity_events" (
        "eventId",
        "organizationId",
        "deviceId",
        "occurredAt",
        "eventType",
        "action",
        "target",
        "payload"
      )
      SELECT
        t.event_id,
        t.org_id,
        t.device_id,
        t.occurred_at,
        ${EVENT_TYPE_WEBSITE_VISIT},
        t.action,
        t.target,
        t.payload::jsonb
      FROM UNNEST(
        ${eventIds}::uuid[],
        ${orgIds}::uuid[],
        ${deviceIds}::uuid[],
        ${occurredAts}::timestamp[],
        ${actions}::text[],
        ${targets}::text[],
        ${payloads}::text[]
      ) AS t(event_id, org_id, device_id, occurred_at, action, target, payload)
      ON CONFLICT DO NOTHING
    `;
  }

  async saveApplicationUsage(
    usages: Array<{
      id: string;
      organizationId: string;
      deviceId: string;
      appName: string;
      bundleId?: string;
      durationMs: number;
      startedAt: Date;
      endedAt?: Date;
      isBlocked: boolean;
    }>,
  ): Promise<void> {
    this.assertRlsContext();
    if (usages.length === 0) return;

    const eventIds = usages.map((u) => u.id);
    const orgIds = usages.map((u) => u.organizationId);
    const deviceIds = usages.map((u) => u.deviceId);
    const occurredAts = usages.map((u) => u.startedAt);
    const actions = usages.map((u) => (u.isBlocked ? 'BLOCK' : 'ALLOW'));
    const targets = usages.map((u) => u.appName);
    const payloads = usages.map((u) =>
      JSON.stringify({
        appName: u.appName,
        bundleId: u.bundleId ?? null,
        durationMs: u.durationMs,
        endedAt: u.endedAt ? u.endedAt.toISOString() : null,
        isBlocked: u.isBlocked,
      }),
    );

    await this.prisma.$executeRaw`
      INSERT INTO "telemetry_activity_events" (
        "eventId",
        "organizationId",
        "deviceId",
        "occurredAt",
        "eventType",
        "action",
        "target",
        "payload"
      )
      SELECT
        t.event_id,
        t.org_id,
        t.device_id,
        t.occurred_at,
        ${EVENT_TYPE_APP_USAGE},
        t.action,
        t.target,
        t.payload::jsonb
      FROM UNNEST(
        ${eventIds}::uuid[],
        ${orgIds}::uuid[],
        ${deviceIds}::uuid[],
        ${occurredAts}::timestamp[],
        ${actions}::text[],
        ${targets}::text[],
        ${payloads}::text[]
      ) AS t(event_id, org_id, device_id, occurred_at, action, target, payload)
      ON CONFLICT DO NOTHING
    `;
  }

  async listWebsiteVisits(
    deviceId: string,
    limit = DEFAULT_ANALYTICS_PAGE_SIZE,
    cursor?: Date,
  ): Promise<WebsiteVisitEntity[]> {
    this.assertRlsContext();
    const safeLimit = clampPageSize(limit);

    const rows = cursor
      ? await this.prisma.$queryRaw<
          Array<{
            eventId: string;
            deviceId: string;
            occurredAt: Date;
            action: string;
            target: string | null;
            payload: Record<string, unknown> | null;
          }>
        >`
          SELECT "eventId", "deviceId", "occurredAt", "action", "target", "payload"
          FROM "telemetry_activity_events"
          WHERE "deviceId" = ${deviceId}::uuid
            AND "eventType" = ${EVENT_TYPE_WEBSITE_VISIT}
            AND "occurredAt" < ${cursor}::timestamp
          ORDER BY "occurredAt" DESC, "eventId" DESC
          LIMIT ${safeLimit}
        `
      : await this.prisma.$queryRaw<
          Array<{
            eventId: string;
            deviceId: string;
            occurredAt: Date;
            action: string;
            target: string | null;
            payload: Record<string, unknown> | null;
          }>
        >`
          SELECT "eventId", "deviceId", "occurredAt", "action", "target", "payload"
          FROM "telemetry_activity_events"
          WHERE "deviceId" = ${deviceId}::uuid
            AND "eventType" = ${EVENT_TYPE_WEBSITE_VISIT}
          ORDER BY "occurredAt" DESC, "eventId" DESC
          LIMIT ${safeLimit}
        `;

    return rows.map((row) => {
      const payload = row.payload ?? {};
      return {
        id: row.eventId,
        deviceId: row.deviceId,
        url: typeof payload['url'] === 'string' ? payload['url'] : (row.target ?? ''),
        domain: typeof payload['domain'] === 'string' ? payload['domain'] : (row.target ?? ''),
        title: typeof payload['title'] === 'string' ? payload['title'] : null,
        category: typeof payload['category'] === 'string' ? payload['category'] : null,
        durationMs: typeof payload['durationMs'] === 'number' ? payload['durationMs'] : null,
        action: (row.action as PolicyAction) ?? PolicyAction.ALLOW,
        visitedAt: new Date(row.occurredAt),
      };
    });
  }

  async listApplicationUsages(
    deviceId: string,
    limit = DEFAULT_ANALYTICS_PAGE_SIZE,
    cursor?: Date,
  ): Promise<ApplicationUsageEntity[]> {
    this.assertRlsContext();
    const safeLimit = clampPageSize(limit);

    const rows = cursor
      ? await this.prisma.$queryRaw<
          Array<{
            eventId: string;
            deviceId: string;
            occurredAt: Date;
            action: string;
            target: string | null;
            payload: Record<string, unknown> | null;
          }>
        >`
          SELECT "eventId", "deviceId", "occurredAt", "action", "target", "payload"
          FROM "telemetry_activity_events"
          WHERE "deviceId" = ${deviceId}::uuid
            AND "eventType" = ${EVENT_TYPE_APP_USAGE}
            AND "occurredAt" < ${cursor}::timestamp
          ORDER BY "occurredAt" DESC, "eventId" DESC
          LIMIT ${safeLimit}
        `
      : await this.prisma.$queryRaw<
          Array<{
            eventId: string;
            deviceId: string;
            occurredAt: Date;
            action: string;
            target: string | null;
            payload: Record<string, unknown> | null;
          }>
        >`
          SELECT "eventId", "deviceId", "occurredAt", "action", "target", "payload"
          FROM "telemetry_activity_events"
          WHERE "deviceId" = ${deviceId}::uuid
            AND "eventType" = ${EVENT_TYPE_APP_USAGE}
          ORDER BY "occurredAt" DESC, "eventId" DESC
          LIMIT ${safeLimit}
        `;

    return rows.map((row) => {
      const payload = row.payload ?? {};
      const endedAtRaw = payload['endedAt'];
      return {
        id: row.eventId,
        deviceId: row.deviceId,
        appName: typeof payload['appName'] === 'string' ? payload['appName'] : (row.target ?? ''),
        bundleId: typeof payload['bundleId'] === 'string' ? payload['bundleId'] : null,
        durationMs: typeof payload['durationMs'] === 'number' ? payload['durationMs'] : 0,
        startedAt: new Date(row.occurredAt),
        endedAt: typeof endedAtRaw === 'string' ? new Date(endedAtRaw) : null,
        isBlocked:
          typeof payload['isBlocked'] === 'boolean' ? payload['isBlocked'] : row.action === 'BLOCK',
      };
    });
  }

  async getDeviceActivitySummary(deviceId: string): Promise<DeviceActivitySummary> {
    this.assertRlsContext();
    const rows = await this.prisma.$queryRaw<
      Array<{ eventType: string; total: number; blocked: number }>
    >`
      SELECT
        "eventType",
        COUNT(*)::int AS total,
        COUNT(*) FILTER (WHERE "action" IN ('BLOCK', 'APP_BLOCKED'))::int AS blocked
      FROM "telemetry_activity_events"
      WHERE "deviceId" = ${deviceId}::uuid
      GROUP BY "eventType"
    `;

    const summary: DeviceActivitySummary = {
      totalVisits: 0,
      blockedVisits: 0,
      totalAppUsages: 0,
      blockedAppUsages: 0,
    };

    for (const row of rows) {
      if (row.eventType === EVENT_TYPE_WEBSITE_VISIT) {
        summary.totalVisits = Number(row.total);
        summary.blockedVisits = Number(row.blocked);
      } else if (row.eventType === EVENT_TYPE_APP_USAGE) {
        summary.totalAppUsages = Number(row.total);
        summary.blockedAppUsages = Number(row.blocked);
      }
    }

    return summary;
  }
}
