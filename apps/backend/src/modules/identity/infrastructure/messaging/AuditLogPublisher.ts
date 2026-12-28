import type { PrismaClient } from '@/generated/prisma/client';
import { hasActiveRlsContext, withOrgContextForOrg } from '@/bootstrap/prisma';
import type { IAuditLogger, AuditLogEntry } from '../../domain/services/IAuditLogger';

/**
 * Persists append-only audit log entries directly to PostgreSQL under active RLS context.
 *
 * Uses a bare `INSERT` without `RETURNING *` so append-only writers (unauthenticated
 * auth-failure logs with `organizationId IS NULL`, and least-privilege `DEVICE` contexts)
 * never require `SELECT` privileges on `audit_logs`.
 *
 * When invoked outside an active RLS transaction for an organization-scoped event
 * (e.g., user login or registration audit records), opens a transaction-local `ORG`
 * RLS context automatically so writes succeed under `veyonix_runtime`.
 */
export class PrismaAuditLogPublisher implements IAuditLogger {
  constructor(private readonly prisma: PrismaClient) {}

  async log(entry: AuditLogEntry): Promise<void> {
    const source = entry.source ?? 'SYSTEM';
    const severity = entry.severity ?? 'INFO';
    const organizationId = entry.organizationId ?? null;
    const actorId = entry.actorId ?? null;
    const targetId = entry.targetId ?? null;
    const correlationId = entry.correlationId ?? null;
    const requestId = entry.requestId ?? null;
    const ipAddress = entry.ipAddress ?? null;
    const userAgent = entry.userAgent ?? null;
    const detailsJson = entry.details ? JSON.stringify(entry.details) : null;

    const write = async () => {
      await this.prisma.$executeRaw`
        INSERT INTO "audit_logs" (
          "action",
          "source",
          "severity",
          "organizationId",
          "actorId",
          "targetId",
          "correlationId",
          "requestId",
          "ipAddress",
          "userAgent",
          "details"
        )
        VALUES (
          ${entry.action}::"IdentityAuditAction",
          ${source}::"AuditSource",
          ${severity}::"AuditSeverity",
          ${organizationId}::uuid,
          ${actorId}::uuid,
          ${targetId}::uuid,
          ${correlationId},
          ${requestId},
          ${ipAddress},
          ${userAgent},
          ${detailsJson}::jsonb
        )
      `;
    };

    if (!hasActiveRlsContext() && organizationId) {
      await withOrgContextForOrg(this.prisma, organizationId, async () => {
        await write();
      });
      return;
    }

    await write();
  }
}
