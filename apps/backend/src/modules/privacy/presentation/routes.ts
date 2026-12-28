import type { FastifyInstance } from 'fastify';
import type { PrivacyController } from './controllers/PrivacyController';
import {
  createAuthMiddleware,
  type AuthMiddlewareDeps,
} from '@modules/identity/presentation/middlewares/authenticate.middleware';
import {
  createRequireOrgScope,
  createRequirePermission,
  type PermissionMiddlewareDeps,
} from '@modules/identity/presentation/middlewares/requirePermission.middleware';
import { createIdentityRateLimit } from '@shared/guards/identity-rate-limit.middleware';

export interface PrivacyRoutesDeps {
  privacyController: PrivacyController;
  authMiddlewareDeps: AuthMiddlewareDeps;
  permissionMiddlewareDeps: PermissionMiddlewareDeps;
}

export async function registerPrivacyRoutes(
  fastify: FastifyInstance,
  deps: PrivacyRoutesDeps,
): Promise<void> {
  const authenticate = createAuthMiddleware(deps.authMiddlewareDeps);
  const requireOrgScope = createRequireOrgScope(deps.permissionMiddlewareDeps);
  const requirePermission = createRequirePermission(deps.permissionMiddlewareDeps);
  const privacyMutationRateLimit = createIdentityRateLimit({
    bucket: 'privacy-ops',
    max: 30,
    windowMs: 60_000,
    keyResolver: (req) => `${req.user?.organizationId ?? 'no-org'}:${req.user?.id ?? req.ip}`,
  });

  fastify.get(
    '/api/v1/organizations/:orgId/privacy/retention-policies',
    {
      preHandler: [
        authenticate,
        requireOrgScope('orgId'),
        requirePermission('privacy.read', 'orgId'),
      ],
      schema: {
        tags: ['Privacy'],
        summary: 'List organization data retention policies & legal holds',
      },
    },
    (req, reply) => deps.privacyController.listRetentionPolicies(req, reply),
  );

  fastify.put(
    '/api/v1/organizations/:orgId/privacy/retention-policies',
    {
      preHandler: [
        authenticate,
        requireOrgScope('orgId'),
        requirePermission('privacy.retention.manage', 'orgId'),
      ],
      schema: {
        tags: ['Privacy'],
        summary: 'Create or update retention period and legal hold for a category',
      },
    },
    (req, reply) => deps.privacyController.upsertRetentionPolicy(req, reply),
  );

  fastify.post(
    '/api/v1/organizations/:orgId/privacy/retention/execute',
    {
      preHandler: [
        authenticate,
        requireOrgScope('orgId'),
        requirePermission('privacy.retention.manage', 'orgId'),
        privacyMutationRateLimit,
      ],
      schema: { tags: ['Privacy'], summary: 'Dry-run or execute organization retention cleanup' },
    },
    (req, reply) => deps.privacyController.executeRetention(req, reply),
  );

  fastify.get(
    '/api/v1/organizations/:orgId/privacy/requests',
    {
      preHandler: [
        authenticate,
        requireOrgScope('orgId'),
        requirePermission('privacy.read', 'orgId'),
      ],
      schema: {
        tags: ['Privacy'],
        summary: 'List privacy export, erasure, and retention audit requests',
      },
    },
    (req, reply) => deps.privacyController.listRequests(req, reply),
  );

  fastify.post(
    '/api/v1/organizations/:orgId/privacy/exports',
    {
      preHandler: [
        authenticate,
        requireOrgScope('orgId'),
        requirePermission('privacy.export', 'orgId'),
        privacyMutationRateLimit,
      ],
      schema: { tags: ['Privacy'], summary: 'Generate a scoped, sanitized privacy data export' },
    },
    (req, reply) => deps.privacyController.createExport(req, reply),
  );

  fastify.get(
    '/api/v1/organizations/:orgId/privacy/exports/:exportId/download',
    {
      preHandler: [
        authenticate,
        requireOrgScope('orgId'),
        requirePermission('privacy.export', 'orgId'),
      ],
      schema: {
        tags: ['Privacy'],
        summary: 'Download a non-expired scoped privacy export artifact',
      },
    },
    (req, reply) => deps.privacyController.downloadExport(req, reply),
  );

  fastify.post(
    '/api/v1/organizations/:orgId/privacy/erasures',
    {
      preHandler: [
        authenticate,
        requireOrgScope('orgId'),
        requirePermission('privacy.erase', 'orgId'),
        privacyMutationRateLimit,
      ],
      schema: {
        tags: ['Privacy'],
        summary: 'Dry-run or execute a legal-hold-checked scoped erasure',
      },
    },
    (req, reply) => deps.privacyController.executeErasure(req, reply),
  );
}
