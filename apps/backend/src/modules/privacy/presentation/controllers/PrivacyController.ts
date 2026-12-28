import type { FastifyRequest, FastifyReply } from 'fastify';
import { z } from 'zod';
import type { PrismaClient, PrivacyDataCategory } from '@/generated/prisma/client';
import { withOrgContextForOrg } from '@/bootstrap/prisma';
import { ForbiddenError } from '@shared/errors/DomainError';
import type { PrivacyGovernanceService } from '../../application/PrivacyGovernanceService';

const OrgParamsSchema = z.object({ orgId: z.string().uuid() });
const ExportParamsSchema = z.object({ orgId: z.string().uuid(), exportId: z.string().uuid() });

const CategoryEnum = z.enum([
  'TELEMETRY_ACTIVITY',
  'TELEMETRY_HOST_METRICS',
  'DEVICE_COMMANDS',
  'AUDIT_LOGS',
  'EXPORT_ARTIFACTS',
]);

const UpsertRetentionBodySchema = z.object({
  category: CategoryEnum,
  retentionDays: z.coerce.number().int().min(1).max(3650),
  legalHold: z.boolean().optional(),
  legalHoldReason: z.string().max(500).optional().nullable(),
});

const RunRetentionBodySchema = z.object({
  dryRun: z.boolean().default(true),
  categories: z.array(CategoryEnum).optional(),
});

const CreateExportBodySchema = z.object({
  subjectType: z.enum(['USER', 'DEVICE', 'ORGANIZATION']),
  subjectId: z.string().uuid(),
  categories: z.array(CategoryEnum).default(['TELEMETRY_ACTIVITY', 'TELEMETRY_HOST_METRICS']),
  fromDate: z.coerce.date().optional(),
  toDate: z.coerce.date().optional(),
});

const ExecuteErasureBodySchema = z.object({
  subjectType: z.enum(['DEVICE', 'USER']),
  subjectId: z.string().uuid(),
  dryRun: z.boolean().default(true),
  reason: z.string().max(500).optional(),
});

export class PrivacyController {
  constructor(
    private readonly deps: {
      prisma: PrismaClient;
      privacyGovernanceService: PrivacyGovernanceService;
    },
  ) {}

  async listRetentionPolicies(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }
    const { orgId } = OrgParamsSchema.parse(request.params);
    const policies = await withOrgContextForOrg(this.deps.prisma, orgId, () =>
      this.deps.privacyGovernanceService.listRetentionPolicies(orgId),
    );
    await reply.status(200).send({ success: true, data: policies });
  }

  async upsertRetentionPolicy(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }
    const { orgId } = OrgParamsSchema.parse(request.params);
    const dto = UpsertRetentionBodySchema.parse(request.body);
    const saved = await withOrgContextForOrg(this.deps.prisma, orgId, () =>
      this.deps.privacyGovernanceService.upsertRetentionPolicy({
        organizationId: orgId,
        actorId: request.user!.id,
        category: dto.category as PrivacyDataCategory,
        retentionDays: dto.retentionDays,
        legalHold: dto.legalHold,
        legalHoldReason: dto.legalHoldReason,
        correlationId: (request.headers['x-correlation-id'] as string) ?? null,
        ipAddress: request.ip,
      }),
    );
    await reply.status(200).send({ success: true, data: saved });
  }

  async executeRetention(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }
    const { orgId } = OrgParamsSchema.parse(request.params);
    const dto = RunRetentionBodySchema.parse(request.body ?? {});
    const result = await withOrgContextForOrg(this.deps.prisma, orgId, () =>
      this.deps.privacyGovernanceService.runRetention({
        organizationId: orgId,
        actorId: request.user!.id,
        dryRun: dto.dryRun,
        categories: dto.categories as PrivacyDataCategory[] | undefined,
        correlationId: (request.headers['x-correlation-id'] as string) ?? null,
        ipAddress: request.ip,
      }),
    );
    await reply.status(200).send({ success: true, data: result });
  }

  async listRequests(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }
    const { orgId } = OrgParamsSchema.parse(request.params);
    const requests = await withOrgContextForOrg(this.deps.prisma, orgId, () =>
      this.deps.privacyGovernanceService.listRequests(orgId, request.user!.id),
    );
    await reply.status(200).send({ success: true, data: requests });
  }

  async createExport(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }
    const { orgId } = OrgParamsSchema.parse(request.params);
    const dto = CreateExportBodySchema.parse(request.body);
    const record = await withOrgContextForOrg(this.deps.prisma, orgId, () =>
      this.deps.privacyGovernanceService.createExport({
        organizationId: orgId,
        actorId: request.user!.id,
        subjectType: dto.subjectType,
        subjectId: dto.subjectId,
        categories: dto.categories as PrivacyDataCategory[],
        fromDate: dto.fromDate,
        toDate: dto.toDate,
        correlationId: (request.headers['x-correlation-id'] as string) ?? null,
        ipAddress: request.ip,
      }),
    );
    await reply.status(201).send({ success: true, data: record });
  }

  async downloadExport(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }
    const { orgId, exportId } = ExportParamsSchema.parse(request.params);
    // T0K-BE-011 / T0K-DB-006: Commit DB expiry purge BEFORE throwing 403, and read storage file outside PG tx
    const prepared = await withOrgContextForOrg(this.deps.prisma, orgId, () =>
      this.deps.privacyGovernanceService.prepareDownloadExport({
        organizationId: orgId,
        exportId,
        actorId: request.user!.id,
      }),
    );
    if (prepared.expired) {
      await this.deps.privacyGovernanceService.purgeExportArtifact(prepared.artifactPath);
      throw new ForbiddenError('This privacy export artifact has expired and has been purged.');
    }
    const content = await this.deps.privacyGovernanceService.readExportArtifact(
      prepared.artifactPath,
    );
    await reply
      .header('content-type', 'application/json; charset=utf-8')
      .header(
        'content-disposition',
        `attachment; filename="veyonix-export-${prepared.recordId}.json"`,
      )
      .header('cache-control', 'no-store')
      .status(200)
      .send(content);
  }

  async executeErasure(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply
        .status(401)
        .send({ success: false, error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' } });
      return;
    }
    const { orgId } = OrgParamsSchema.parse(request.params);
    const dto = ExecuteErasureBodySchema.parse(request.body);
    const result = await withOrgContextForOrg(this.deps.prisma, orgId, () =>
      this.deps.privacyGovernanceService.executeErasure({
        organizationId: orgId,
        actorId: request.user!.id,
        subjectType: dto.subjectType,
        subjectId: dto.subjectId,
        dryRun: dto.dryRun,
        reason: dto.reason,
        correlationId: (request.headers['x-correlation-id'] as string) ?? null,
        ipAddress: request.ip,
      }),
    );
    const statusCode = result.blockedByLegalHold ? 409 : 200;
    await reply.status(statusCode).send({ success: !result.blockedByLegalHold, data: result });
  }
}
