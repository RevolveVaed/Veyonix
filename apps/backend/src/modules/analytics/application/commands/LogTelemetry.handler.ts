import { PolicyAction } from '@veyonix/shared-types';
import { generateId } from '@shared/utils/id';
import { DomainEventType, publishEvent } from '@shared/events/event-bus';
import {
  sanitizeTelemetryUrl,
  scrubInlineSecrets,
} from '@modules/privacy/domain/TelemetrySanitizer';
import type { AnalyticsRepository } from '../../domain/repositories/analytics.repository';
import type { LogTelemetryCommand } from './LogTelemetry.command';

export interface PendingTelemetryAlert {
  aggregateId: string;
  organizationId: string;
  payload: {
    type: 'BLOCKED_CONTENT' | 'SUSPICIOUS_APP';
    severity: 'MEDIUM' | 'HIGH';
    message: string;
    deviceId: string;
  };
}

export class LogTelemetryHandler {
  private readonly analyticsRepository: AnalyticsRepository;

  constructor(dependencies: { analyticsRepository: AnalyticsRepository }) {
    this.analyticsRepository = dependencies.analyticsRepository;
  }

  /**
   * Persists sanitized website visits and application usages inside the active DB transaction
   * and returns alert events to be published AFTER PostgreSQL commits (T0K-BE-012 / T0K-DB-006).
   */
  async handle(
    deviceId: string,
    organizationId: string,
    command: LogTelemetryCommand,
    options?: { deferEventPublish?: boolean },
  ): Promise<PendingTelemetryAlert[]> {
    const pendingAlerts: PendingTelemetryAlert[] = [];

    // 1. Process Website Visits (T0F-E2 & T0K-BE-012: sanitize URL, domain, title & category before storage)
    if (command.visits.length > 0) {
      const visitsToSave = command.visits.map((v) => {
        const norm = sanitizeTelemetryUrl(v.url);
        return {
          id: generateId(),
          organizationId,
          deviceId,
          url: norm.sanitizedUrl,
          domain: norm.domain || sanitizeTelemetryUrl(v.domain).domain,
          title: v.title ? scrubInlineSecrets(v.title).slice(0, 256) : undefined,
          category: v.category ? scrubInlineSecrets(v.category).slice(0, 128) : undefined,
          durationMs: v.durationMs,
          action: v.action,
          visitedAt: v.visitedAt,
        };
      });

      await this.analyticsRepository.saveWebsiteVisits(visitsToSave);

      for (const visit of visitsToSave) {
        if (visit.action === PolicyAction.BLOCK) {
          pendingAlerts.push({
            aggregateId: visit.id,
            organizationId,
            payload: {
              type: 'BLOCKED_CONTENT',
              severity: 'MEDIUM',
              message: `Blocked website visit attempt: ${visit.domain}`,
              deviceId,
            },
          });
        }
      }
    }

    // 2. Process App Usages (sanitize appName and bundleId)
    if (command.appUsages.length > 0) {
      const usagesToSave = command.appUsages.map((u) => ({
        id: generateId(),
        organizationId,
        deviceId,
        appName: scrubInlineSecrets(u.appName).slice(0, 255),
        bundleId: u.bundleId ? scrubInlineSecrets(u.bundleId).slice(0, 255) : undefined,
        durationMs: u.durationMs,
        startedAt: u.startedAt,
        endedAt: u.endedAt,
        isBlocked: u.isBlocked,
      }));

      await this.analyticsRepository.saveApplicationUsage(usagesToSave);

      for (const usage of usagesToSave) {
        if (usage.isBlocked) {
          pendingAlerts.push({
            aggregateId: usage.id,
            organizationId,
            payload: {
              type: 'SUSPICIOUS_APP',
              severity: 'HIGH',
              message: `Blocked application launch attempt: ${usage.appName}`,
              deviceId,
            },
          });
        }
      }
    }

    if (!options?.deferEventPublish && pendingAlerts.length > 0) {
      await LogTelemetryHandler.publishAlerts(pendingAlerts);
    }

    return pendingAlerts;
  }

  static async publishAlerts(alerts: PendingTelemetryAlert[]): Promise<void> {
    for (const alert of alerts) {
      await publishEvent(DomainEventType.ALERT_GENERATED, {
        aggregateId: alert.aggregateId,
        organizationId: alert.organizationId,
        payload: alert.payload,
      });
    }
  }
}
