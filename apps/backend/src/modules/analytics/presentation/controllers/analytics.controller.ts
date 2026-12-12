import type { FastifyRequest, FastifyReply } from 'fastify';
import { z } from 'zod';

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
import { ok } from '@shared/response/envelope';
import { ForbiddenError, UnauthorizedError } from '@shared/errors/DomainError';

const DeviceActivityParamsSchema = z.object({ deviceId: z.string().uuid() });
const DeviceActivityQuerySchema = z.object({
  limit: z.coerce.number().int().min(1).max(200).optional().default(50),
});

export class AnalyticsController {
  private readonly logTelemetryHandler: LogTelemetryHandler;
  private readonly analyticsRepository: AnalyticsRepository;
  private readonly deviceRepository: IDeviceRepository;
  private readonly roleRepository: IRoleRepository;

  constructor(dependencies: {
    logTelemetryHandler: LogTelemetryHandler;
    analyticsRepository: AnalyticsRepository;
    deviceRepository: IDeviceRepository;
    roleRepository: IRoleRepository;
  }) {
    this.logTelemetryHandler = dependencies.logTelemetryHandler;
    this.analyticsRepository = dependencies.analyticsRepository;
    this.deviceRepository = dependencies.deviceRepository;
    this.roleRepository = dependencies.roleRepository;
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
    await this.logTelemetryHandler.handle(device.id, device.organizationId, command);

    await reply.status(204).send();
  }

  async getDeviceActivity(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      throw new UnauthorizedError('Authentication required.');
    }

    const { deviceId } = DeviceActivityParamsSchema.parse(request.params);
    const { limit } = DeviceActivityQuerySchema.parse(request.query ?? {});

    // Enforce strict organization isolation on device activity queries
    const isSuperAdmin = this.roleRepository.isSuperAdmin
      ? await this.roleRepository.isSuperAdmin(request.user.id)
      : false;

    if (!isSuperAdmin && !request.user.organizationId) {
      throw new ForbiddenError('Organization context is required.');
    }

    const device = isSuperAdmin
      ? await this.deviceRepository.findById(deviceId)
      : await this.deviceRepository.findByIdInOrganization(deviceId, request.user.organizationId);

    if (!device) {
      throw new DeviceNotFoundError(deviceId);
    }

    const visits = await this.analyticsRepository.listWebsiteVisits(device.id, limit);
    const usages = await this.analyticsRepository.listApplicationUsages(device.id, limit);

    await reply.status(200).send(
      ok({
        visits,
        usages,
      }),
    );
  }
}
