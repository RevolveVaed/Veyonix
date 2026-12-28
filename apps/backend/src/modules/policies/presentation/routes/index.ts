import type { FastifyInstance } from 'fastify';
import type { AdminPolicyController } from '../controllers/AdminPolicyController';
import type { AgentPolicyController } from '../controllers/AgentPolicyController';
import type { TrustLifecycleController } from '../controllers/TrustLifecycleController';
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
  trustLifecycleController?: TrustLifecycleController;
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

  app.post(
    '/:id/rollback',
    {
      preHandler: [authenticate, requirePermission('policies.manage'), policyWriteRateLimit],
      schema: {
        tags: ['Policies'],
        summary: 'Roll back a policy to an audited historical version with monotonic sequence',
      },
    },
    (req, reply) => deps.adminPolicyController.rollbackPolicy(req, reply),
  );

  app.get(
    '/:id/rollbacks',
    {
      preHandler: [authenticate, requirePermission('policies.read')],
      schema: {
        tags: ['Policies'],
        summary: 'List immutable administrative rollback history for a policy',
      },
    },
    (req, reply) => deps.adminPolicyController.listRollbacks(req, reply),
  );

  // ── Trust Root & Signing Key Lifecycle Routes (DEF-022) ─────────────────
  if (deps.trustLifecycleController) {
    const trustCtrl = deps.trustLifecycleController;

    app.get(
      '/trust/bundles/current',
      {
        preHandler: [authenticate, requirePermission('policies.read')],
        schema: {
          tags: ['Policies'],
          summary: 'Get current active signed trust bundle and public signing key inventory',
        },
      },
      (req, reply) => trustCtrl.getCurrentBundle(req, reply),
    );

    app.get(
      '/trust/bundles',
      {
        preHandler: [authenticate, requirePermission('policies.read')],
        schema: {
          tags: ['Policies'],
          summary: 'List versioned signed trust bundle history for the caller organization',
        },
      },
      (req, reply) => trustCtrl.listBundles(req, reply),
    );

    app.post(
      '/trust/bundles',
      {
        preHandler: [authenticate, requirePermission('policies.manage'), policyWriteRateLimit],
        schema: {
          tags: ['Policies'],
          summary: 'Publish a new monotonically versioned signed trust bundle',
        },
      },
      (req, reply) => trustCtrl.publishBundle(req, reply),
    );

    app.post(
      '/trust/keys/rotate',
      {
        preHandler: [authenticate, requirePermission('policies.manage'), policyWriteRateLimit],
        schema: {
          tags: ['Policies'],
          summary: 'Rotate policy signing or trust-anchor public key and publish next trust bundle',
        },
      },
      (req, reply) => trustCtrl.rotateKey(req, reply),
    );

    app.post(
      '/trust/keys/:keyId/revoke',
      {
        preHandler: [authenticate, requirePermission('policies.manage'), policyWriteRateLimit],
        schema: {
          tags: ['Policies'],
          summary: 'Revoke a policy signing key or retiring trust anchor and publish next bundle',
        },
      },
      (req, reply) => trustCtrl.revokeKey(req, reply),
    );

    // ── Offline Revocation & Trust Freshness Observability Routes (DEF-030) ──
    app.get(
      '/trust/observability',
      {
        preHandler: [authenticate, requirePermission('policies.read')],
        schema: {
          tags: ['Policies'],
          summary: 'Get fleet trust-bundle freshness, revocation lag, and offline observability',
        },
      },
      (req, reply) => trustCtrl.getRevocationObservability(req, reply),
    );

    app.get(
      '/trust/freshness-policy',
      {
        preHandler: [authenticate, requirePermission('policies.read')],
        schema: {
          tags: ['Policies'],
          summary: 'Get organization trust-bundle staleness and offline alert policy',
        },
      },
      (req, reply) => trustCtrl.getFreshnessPolicy(req, reply),
    );

    app.put(
      '/trust/freshness-policy',
      {
        preHandler: [authenticate, requirePermission('policies.manage'), policyWriteRateLimit],
        schema: {
          tags: ['Policies'],
          summary: 'Update organization trust-bundle staleness and offline alert thresholds',
        },
      },
      (req, reply) => trustCtrl.updateFreshnessPolicy(req, reply),
    );
  }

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
