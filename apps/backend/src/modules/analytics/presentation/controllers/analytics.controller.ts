import type { FastifyRequest, FastifyReply } from 'fastify';
import { z } from 'zod';
import type { PrismaClient } from '@/generated/prisma/client';
import {
  resolveDeviceScope,
  withDeviceContext,
  withOrgContext,
  withOrgContextForOrg,
} from '@/bootstrap/prisma';

import { LogTelemetryHandler } from '../../application/commands/LogTelemetry.handler';
import {
  logTelemetrySchema,
  MAX_TELEMETRY_BATCH_SIZE,
} from '../../application/commands/LogTelemetry.command';
import { AppError } from '@shared/errors/AppError';
import type { AnalyticsRepository } from '../../domain/repositories/analytics.repository';
import type { IDeviceRepository } from '@modules/devices/infrastructure/repositories/PrismaDeviceRepository';
import { DeviceNotFoundError } from '@modules/devices/domain/errors/DeviceDomainError';
import type { IRoleRepository } from '@modules/identity/domain/repositories/IRoleRepository';
import type { IAuditLogger } from '@modules/identity/domain/services/IAuditLogger';
import type { HierarchicalAuthorizationService } from '@modules/identity/application/services/HierarchicalAuthorizationService';
import {
  sanitizeTelemetryPayload,
  sanitizeTelemetryUrl,
  scrubInlineSecrets,
} from '@modules/privacy/domain/TelemetrySanitizer';
import { ok } from '@shared/response/envelope';
import { ForbiddenError, UnauthorizedError } from '@shared/errors/DomainError';

const DeviceActivityParamsSchema = z.object({ deviceId: z.string().uuid() });
const OrgParamsSchema = z.object({ orgId: z.string().uuid() });
const DeviceActivityQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(200).optional().default(50),
  visitCursor: z.coerce.date().optional(),
  usageCursor: z.coerce.date().optional(),
});
const OrgEventsQuerySchema = z.object({
  deviceId: z.string().uuid().optional(),
  eventType: z.string().max(64).optional(),
  action: z.string().max(64).optional(),
  q: z.string().max(128).optional(),
  from: z.coerce.date().optional(),
  to: z.coerce.date().optional(),
  limit: z.coerce.number().int().min(1).max(200).default(50),
  cursor: z.coerce.date().optional(),
  cursorEventId: z.string().uuid().optional(),
});

export class AnalyticsController {
  private readonly prisma: PrismaClient;
  private readonly logTelemetryHandler: LogTelemetryHandler;
  private readonly analyticsRepository: AnalyticsRepository;
  private readonly deviceRepository: IDeviceRepository;
  private readonly roleRepository: IRoleRepository;
  private readonly hierarchicalAuth: HierarchicalAuthorizationService;
  private readonly auditLogger: IAuditLogger;

  constructor(dependencies: {
    prisma: PrismaClient;
    logTelemetryHandler: LogTelemetryHandler;
    analyticsRepository: AnalyticsRepository;
    deviceRepository: IDeviceRepository;
    roleRepository: IRoleRepository;
    hierarchicalAuth: HierarchicalAuthorizationService;
    auditLogger: IAuditLogger;
  }) {
    this.prisma = dependencies.prisma;
    this.logTelemetryHandler = dependencies.logTelemetryHandler;
    this.analyticsRepository = dependencies.analyticsRepository;
    this.deviceRepository = dependencies.deviceRepository;
    this.roleRepository = dependencies.roleRepository;
    this.hierarchicalAuth = dependencies.hierarchicalAuth;
    this.auditLogger = dependencies.auditLogger;
  }

  async log(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    const device = request.device;
    if (!device) {
      throw new UnauthorizedError('Agent authentication required.');
    }

    // Pre-Zod length guard (mitigates CVE-2023-54404 before Zod $ZodArray iterates elements)
    const rawBody = request.body as { visits?: unknown; appUsages?: unknown } | null | undefined;
    if (
      (Array.isArray(rawBody?.visits) && rawBody.visits.length > MAX_TELEMETRY_BATCH_SIZE) ||
      (Array.isArray(rawBody?.appUsages) && rawBody.appUsages.length > MAX_TELEMETRY_BATCH_SIZE)
    ) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        message: `Telemetry batch size must not exceed ${MAX_TELEMETRY_BATCH_SIZE} items per collection.`,
        statusCode: 422,
      });
    }

    const command = logTelemetrySchema.parse(request.body);
    const pendingAlerts = await withDeviceContext(
      this.prisma,
      {
        tenantId: device.tenantId,
        organizationId: device.organizationId,
        deviceId: device.id,
      },
      async () =>
        this.logTelemetryHandler.handle(device.id, device.organizationId, command, {
          deferEventPublish: true,
        }),
    );

    // T0K-DB-006: Publish Redis/BullMQ domain alerts strictly AFTER PostgreSQL commit
    if (pendingAlerts.length > 0) {
      await LogTelemetryHandler.publishAlerts(pendingAlerts);
    }

    await reply.status(204).send();
  }

  async getDeviceActivity(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      throw new UnauthorizedError('Authentication required.');
    }

    const { deviceId } = DeviceActivityParamsSchema.parse(request.params);
    const { limit, visitCursor, usageCursor } = DeviceActivityQuerySchema.parse(
      request.query ?? {},
    );

    const isSuperAdmin = this.roleRepository.isSuperAdmin
      ? await this.roleRepository.isSuperAdmin(request.user.id)
      : false;

    if (!isSuperAdmin && !request.user.organizationId) {
      throw new ForbiddenError('Organization context is required.');
    }

    const fetchActivity = async (orgId: string) => {
      const device = isSuperAdmin
        ? await this.deviceRepository.findById(deviceId)
        : await this.deviceRepository.findByIdInOrganization(deviceId, orgId);
      if (!device) {
        throw new DeviceNotFoundError(deviceId);
      }

      if (!isSuperAdmin) {
        await this.hierarchicalAuth.assertAccess(request.user!.id, 'analytics.read', {
          type: 'DEVICE',
          organizationId: orgId,
          deviceId: device.id,
        });
      }

      const [visits, usages, summary] = await Promise.all([
        this.analyticsRepository.listWebsiteVisits(device.id, limit, visitCursor),
        this.analyticsRepository.listApplicationUsages(device.id, limit, usageCursor),
        this.analyticsRepository.getDeviceActivitySummary(device.id),
      ]);

      await this.auditLogger.log({
        action: 'TELEMETRY_READ_AUDITED',
        actorId: request.user!.id,
        targetId: device.id,
        organizationId: device.organizationId,
        source: 'WEB',
        severity: 'INFO',
        correlationId: (request.headers['x-correlation-id'] as string) ?? null,
        ipAddress: request.ip,
        details: { endpoint: 'getDeviceActivity', limit },
      });

      // T0K-BE-012: Defense-in-depth read-side sanitization on website visits and app usages
      const sanitizedVisits = visits.map((v) => ({
        ...v,
        url: sanitizeTelemetryUrl(v.url).sanitizedUrl,
        title: v.title ? scrubInlineSecrets(v.title) : v.title,
        category: v.category ? scrubInlineSecrets(v.category) : v.category,
      }));
      const sanitizedUsages = usages.map((u) => ({
        ...u,
        appName: scrubInlineSecrets(u.appName),
        bundleId: u.bundleId ? scrubInlineSecrets(u.bundleId) : u.bundleId,
      }));

      return { visits: sanitizedVisits, usages: sanitizedUsages, summary };
    };

    const activity = isSuperAdmin
      ? await (async () => {
          const scope = await resolveDeviceScope(this.prisma, deviceId);
          if (!scope || scope.deletedAt) {
            throw new DeviceNotFoundError(deviceId);
          }
          return withOrgContext(
            this.prisma,
            { tenantId: scope.tenantId, organizationId: scope.organizationId },
            () => fetchActivity(scope.organizationId),
          );
        })()
      : await withOrgContextForOrg(this.prisma, request.user.organizationId, () =>
          fetchActivity(request.user!.organizationId),
        );

    const lastVisit = activity.visits[activity.visits.length - 1];
    const lastUsage = activity.usages[activity.usages.length - 1];

    await reply.status(200).send(
      ok({
        visits: activity.visits,
        usages: activity.usages,
        summary: activity.summary,
        pagination: {
          limit,
          nextVisitCursor:
            activity.visits.length === limit && lastVisit
              ? lastVisit.visitedAt.toISOString()
              : null,
          nextUsageCursor:
            activity.usages.length === limit && lastUsage
              ? lastUsage.startedAt.toISOString()
              : null,
        },
      }),
    );
  }

  /**
   * GET /api/v1/analytics/organizations/:orgId/events
   * Paginated, scope-filtered, sanitized telemetry activity log for Reports & Analytics UI.
   */
  async listOrganizationEvents(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      throw new UnauthorizedError('Authentication required.');
    }

    const { orgId } = OrgParamsSchema.parse(request.params);
    const query = OrgEventsQuerySchema.parse(request.query ?? {});
    const toDate = query.to ?? new Date();
    const fromDate = query.from ?? new Date(toDate.getTime() - 7 * 86_400_000);

    const data = await withOrgContextForOrg(this.prisma, orgId, async () => {
      const scopeFilter = await this.hierarchicalAuth.buildDeviceScopeFilter(
        request.user!.id,
        orgId,
        'analytics.read',
      );
      if (scopeFilter.impossible) {
        return {
          events: [],
          summary: { total: 0, blocked: 0, warned: 0, allowed: 0 },
          nextCursor: null as string | null,
        };
      }

      const accessibleDevices = await this.prisma.device.findMany({
        where: scopeFilter.where,
        select: { id: true, hostname: true },
        take: 2000,
      });
      const deviceNameById = new Map(accessibleDevices.map((d) => [d.id, d.hostname]));
      const allowedDeviceIds = accessibleDevices.map((d) => d.id);

      if (query.deviceId && !deviceNameById.has(query.deviceId)) {
        throw new ForbiddenError('Target device is outside your authorized scope.');
      }

      const targetDeviceIds = query.deviceId ? [query.deviceId] : allowedDeviceIds;
      if (targetDeviceIds.length === 0) {
        return {
          events: [],
          summary: { total: 0, blocked: 0, warned: 0, allowed: 0 },
          nextCursor: null as string | null,
          nextCursorEventId: null as string | null,
        };
      }

      // T0K-BE-014 / T0K-DB-007 / T0K-DB-010: Push eventType/action/q filters, ingestedAt partition pruning,
      // and (occurredAt, eventId) tuple keyset cursor directly into PostgreSQL.
      const upperBound = query.cursor ?? toDate;
      const ingestPruneFloor = new Date(fromDate.getTime() - 86_400_000);
      const eventTypePattern =
        query.eventType && query.eventType !== 'all' ? `%${query.eventType.trim()}%` : null;
      const actionFilter =
        query.action && query.action !== 'all' ? query.action.trim().toUpperCase() : null;
      const qRaw = query.q?.trim() || null;
      const qPattern = qRaw ? `%${qRaw}%` : null;
      const qMatchingDeviceIds = qRaw
        ? targetDeviceIds.filter((id) =>
            (deviceNameById.get(id) ?? '').toLowerCase().includes(qRaw.toLowerCase()),
          )
        : [];
      const cursorEventId = query.cursorEventId ?? null;

      const rows = await this.prisma.$queryRaw<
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
        WHERE "organizationId" = ${orgId}::uuid
          AND "deviceId" = ANY(${targetDeviceIds}::uuid[])
          AND "ingestedAt" >= ${ingestPruneFloor}
          AND "occurredAt" >= ${fromDate}
          AND (
            (${cursorEventId}::uuid IS NULL AND "occurredAt" < ${upperBound})
            OR (
              ${cursorEventId}::uuid IS NOT NULL
              AND ("occurredAt", "eventId") < (${upperBound}, ${cursorEventId}::uuid)
            )
          )
          AND (${eventTypePattern}::text IS NULL OR "eventType" ILIKE ${eventTypePattern})
          AND (${actionFilter}::text IS NULL OR UPPER("action") = ${actionFilter})
          AND (
            ${qPattern}::text IS NULL
            OR "target" ILIKE ${qPattern}
            OR "eventType" ILIKE ${qPattern}
            OR "deviceId" = ANY(${qMatchingDeviceIds}::uuid[])
          )
        ORDER BY "occurredAt" DESC, "eventId" DESC
        LIMIT ${query.limit}
      `;

      const pageRows = rows.map((r) => ({
        id: r.eventId,
        deviceId: r.deviceId,
        deviceHostname: deviceNameById.get(r.deviceId) ?? r.deviceId,
        timestamp: r.occurredAt.toISOString(),
        eventType: r.eventType,
        action: r.action.toUpperCase(),
        target: r.target ? sanitizeTelemetryUrl(r.target).sanitizedUrl : '',
        payload: sanitizeTelemetryPayload(r.payload),
      }));

      const summary = {
        total: pageRows.length,
        blocked: pageRows.filter((e) => e.action === 'BLOCK' || e.action === 'BLOCKED').length,
        warned: pageRows.filter((e) => e.action === 'WARN' || e.action === 'WARNED').length,
        allowed: pageRows.filter((e) => e.action === 'ALLOW' || e.action === 'ALLOWED').length,
      };
      const last = pageRows[pageRows.length - 1];

      await this.auditLogger.log({
        action: 'TELEMETRY_READ_AUDITED',
        actorId: request.user!.id,
        targetId: orgId,
        organizationId: orgId,
        source: 'WEB',
        severity: 'INFO',
        correlationId: (request.headers['x-correlation-id'] as string) ?? null,
        ipAddress: request.ip,
        details: {
          endpoint: 'listOrganizationEvents',
          from: fromDate.toISOString(),
          to: toDate.toISOString(),
          returnedCount: pageRows.length,
        },
      });

      return {
        events: pageRows,
        summary,
        nextCursor: pageRows.length === query.limit && last ? last.timestamp : null,
        nextCursorEventId: pageRows.length === query.limit && last ? last.id : null,
      };
    });

    await reply.status(200).send(ok(data));
  }
}
