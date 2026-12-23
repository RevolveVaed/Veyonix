import type { FastifyInstance } from 'fastify';

import type { AnalyticsController } from '../controllers/analytics.controller';
import {
  createAuthMiddleware,
  type AuthMiddlewareDeps,
} from '@modules/identity/presentation/middlewares/authenticate.middleware';
import {
  createRequireOrgScope,
  createRequirePermission,
  type PermissionMiddlewareDeps,
} from '@modules/identity/presentation/middlewares/requirePermission.middleware';
import {
  createRequireDeviceAuth,
  type DeviceAuthMiddlewareDeps,
} from '@modules/devices/presentation/middlewares/requireDeviceAuth.middleware';

export interface AnalyticsRoutesDeps {
  analyticsController: AnalyticsController;
  authMiddlewareDeps: AuthMiddlewareDeps;
  permissionMiddlewareDeps: PermissionMiddlewareDeps;
  deviceAuthMiddlewareDeps: DeviceAuthMiddlewareDeps;
}

export async function analyticsRoutes(
  app: FastifyInstance,
  deps: AnalyticsRoutesDeps,
): Promise<void> {
  const authenticate = createAuthMiddleware(deps.authMiddlewareDeps);
  const requireOrgScope = createRequireOrgScope(deps.permissionMiddlewareDeps);
  const requirePermission = createRequirePermission(deps.permissionMiddlewareDeps);
  const requireDeviceAuth = createRequireDeviceAuth(deps.deviceAuthMiddlewareDeps);

  // ── Log Telemetry (Desktop Agent Ingestion Endpoint) ────────────────
  app.post(
    '/telemetry',
    {
      preHandler: [requireDeviceAuth],
      schema: {
        tags: ['Analytics'],
        summary: 'Upload website and app usage telemetry',
        security: [{ AgentAuth: [] }],
      },
    },
    (req, reply) => deps.analyticsController.log(req, reply),
  );

  // ── Get Device Activity (Dashboard Analytics Query Endpoint) ─────────
  app.get(
    '/devices/:deviceId/activity',
    {
      preHandler: [authenticate, requirePermission('analytics.read')],
      schema: {
        tags: ['Analytics'],
        summary: 'Get website visits and app usage telemetry charts for device',
        security: [{ BearerAuth: [] }],
      },
    },
    (req, reply) => deps.analyticsController.getDeviceActivity(req, reply),
  );

  // ── Get Organization Telemetry Activity Events (Reports & Logs) ─────
  app.get(
    '/organizations/:orgId/events',
    {
      preHandler: [
        authenticate,
        requireOrgScope('orgId'),
        requirePermission('analytics.read', 'orgId'),
      ],
      schema: {
        tags: ['Analytics'],
        summary: 'Get scoped, sanitized organization telemetry events with time-range & pagination',
        security: [{ BearerAuth: [] }],
      },
    },
    (req, reply) => deps.analyticsController.listOrganizationEvents(req, reply),
  );
}
