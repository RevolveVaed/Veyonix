import type { FastifyInstance } from 'fastify';
import type { AdminPolicyController } from '../controllers/AdminPolicyController';
import type { AgentPolicyController } from '../controllers/AgentPolicyController';
import {
  createAuthMiddleware,
  type AuthMiddlewareDeps,
} from '../../../identity/presentation/middlewares/authenticate.middleware';
import {
  createRequirePermission,
  type PermissionMiddlewareDeps,
} from '../../../identity/presentation/middlewares/requirePermission.middleware';
import {
  createRequireDeviceAuth,
  type DeviceAuthMiddlewareDeps,
} from '../../../devices/presentation/middlewares/requireDeviceAuth.middleware';
import { createIdentityRateLimit } from '@shared/guards/identity-rate-limit.middleware';

export interface PolicyRoutesDeps {
  adminPolicyController: AdminPolicyController;
  agentPolicyController: AgentPolicyController;
  authMiddlewareDeps: AuthMiddlewareDeps;
  permissionMiddlewareDeps: PermissionMiddlewareDeps;
  deviceAuthMiddlewareDeps: DeviceAuthMiddlewareDeps;
}

export async function policyRoutes(app: FastifyInstance, deps: PolicyRoutesDeps): Promise<void> {
  const authenticate = createAuthMiddleware(deps.authMiddlewareDeps);
  const requirePermission = createRequirePermission(deps.permissionMiddlewareDeps);
  const requireDeviceAuth = createRequireDeviceAuth(deps.deviceAuthMiddlewareDeps);
  const policyWriteRateLimit = createIdentityRateLimit({
    bucket: 'policy-mutations',
    max: 60,
    windowMs: 60_000,
    keyResolver: (req) => `${req.user?.organizationId ?? 'no-org'}:${req.user?.id ?? req.ip}`,
  });

  // ── Admin Policy Routes (Authenticated + Org-Scoped RBAC) ───────────────
  app.post(
    '/',
    {
      preHandler: [authenticate, requirePermission('policies.manage'), policyWriteRateLimit],
      schema: { tags: ['Policies'], summary: 'Create a new policy with initial version' },
    },
    (req, reply) => deps.adminPolicyController.createPolicy(req, reply),
  );

  app.get(
    '/',
    {
      preHandler: [authenticate, requirePermission('policies.read')],
      schema: { tags: ['Policies'], summary: 'List policies for the caller organization' },
    },
    (req, reply) => deps.adminPolicyController.listPolicies(req, reply),
  );

  app.post(
    '/preview',
    {
      preHandler: [authenticate, requirePermission('policies.read')],
      schema: {
        tags: ['Policies'],
        summary: 'Preview real compiled effective policy for a device',
      },
    },
    (req, reply) => deps.adminPolicyController.previewDevicePolicy(req, reply),
  );

  app.get(
    '/:id',
    {
      preHandler: [authenticate, requirePermission('policies.read')],
      schema: { tags: ['Policies'], summary: 'Get a single policy within the caller organization' },
    },
    (req, reply) => deps.adminPolicyController.getPolicy(req, reply),
  );

  app.patch(
    '/:id',
    {
      preHandler: [authenticate, requirePermission('policies.manage'), policyWriteRateLimit],
      schema: { tags: ['Policies'], summary: 'Update policy metadata or status' },
    },
    (req, reply) => deps.adminPolicyController.updatePolicy(req, reply),
  );

  app.delete(
    '/:id',
    {
      preHandler: [authenticate, requirePermission('policies.manage'), policyWriteRateLimit],
      schema: { tags: ['Policies'], summary: 'Soft-delete and archive a policy' },
    },
    (req, reply) => deps.adminPolicyController.deletePolicy(req, reply),
  );

  app.post(
    '/:id/versions',
    {
      preHandler: [authenticate, requirePermission('policies.manage'), policyWriteRateLimit],
      schema: { tags: ['Policies'], summary: 'Create a new version for a policy' },
    },
    (req, reply) => deps.adminPolicyController.createVersion(req, reply),
  );

  app.post(
    '/:id/assignments',
    {
      preHandler: [authenticate, requirePermission('policies.manage'), policyWriteRateLimit],
      schema: { tags: ['Policies'], summary: 'Assign a policy to a device, user, or organization' },
    },
    (req, reply) => deps.adminPolicyController.assignPolicy(req, reply),
  );

  // ── Agent Policy Route (Device-Authenticated) ───────────────────────────
  app.get(
    '/device/current',
    {
      preHandler: [requireDeviceAuth],
      schema: { tags: ['Agent'], summary: 'Fetch the compiled effective policy for this device' },
    },
    (req, reply) => deps.agentPolicyController.fetchPolicy(req, reply),
  );
}
