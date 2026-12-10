import type { FastifyInstance } from 'fastify';
import { securityConfig } from '@config/security';
import type { AdminDevicesController } from './controllers/AdminDevicesController';
import type { AgentApiController } from './controllers/AgentApiController';
import {
  createAuthMiddleware,
  type AuthMiddlewareDeps,
} from '../../identity/presentation/middlewares/authenticate.middleware';
import {
  createRequireOrgScope,
  createRequirePermission,
  type PermissionMiddlewareDeps,
} from '../../identity/presentation/middlewares/requirePermission.middleware';
import {
  createRequireDeviceAuth,
  type DeviceAuthMiddlewareDeps,
} from './middlewares/requireDeviceAuth.middleware';

export interface DeviceRoutesDeps {
  adminDevicesController: AdminDevicesController;
  agentApiController: AgentApiController;
  authMiddlewareDeps: AuthMiddlewareDeps;
  permissionMiddlewareDeps: PermissionMiddlewareDeps;
  deviceAuthMiddlewareDeps: DeviceAuthMiddlewareDeps;
}

export async function deviceRoutes(
  fastify: FastifyInstance,
  deps: DeviceRoutesDeps,
): Promise<void> {
  const authenticate = createAuthMiddleware(deps.authMiddlewareDeps);
  const requireOrgScope = createRequireOrgScope(deps.permissionMiddlewareDeps);
  const requirePermission = createRequirePermission(deps.permissionMiddlewareDeps);
  const requireDeviceAuth = createRequireDeviceAuth(deps.deviceAuthMiddlewareDeps);
  const enrollRateLimit = { rateLimit: securityConfig.rateLimit.agentEnroll };

  // ── Agent API ───────────────────────────────────────────────────────────
  fastify.post(
    '/api/v1/agent/enroll',
    {
      config: enrollRateLimit,
      schema: { tags: ['Agent'], summary: 'Enroll a new endpoint device' },
    },
    (req, reply) => deps.agentApiController.enroll(req, reply),
  );

  fastify.post(
    '/api/v1/agent/auth',
    {
      config: enrollRateLimit,
      schema: { tags: ['Agent'], summary: 'Authenticate an enrolled endpoint device' },
    },
    (req, reply) => deps.agentApiController.auth(req, reply),
  );

  fastify.post(
    '/api/v1/agent/heartbeat',
    {
      preHandler: [requireDeviceAuth],
      schema: { tags: ['Agent'], summary: 'Send device heartbeat' },
    },
    (req, reply) => deps.agentApiController.heartbeat(req, reply),
  );

  // ── Admin Devices API ───────────────────────────────────────────────────
  fastify.post(
    '/api/v1/organizations/:orgId/devices/tokens',
    {
      preHandler: [
        authenticate,
        requireOrgScope('orgId'),
        requirePermission('devices.manage', 'orgId'),
      ],
      schema: { tags: ['Devices'], summary: 'Generate a device enrollment token' },
    },
    (req, reply) => deps.adminDevicesController.generateToken(req, reply),
  );

  fastify.get(
    '/api/v1/organizations/:orgId/devices',
    {
      preHandler: [
        authenticate,
        requireOrgScope('orgId'),
        requirePermission('devices.read', 'orgId'),
      ],
      schema: { tags: ['Devices'], summary: 'List devices in an organization' },
    },
    (req, reply) => deps.adminDevicesController.listDevices(req, reply),
  );

  fastify.post(
    '/api/v1/organizations/:orgId/devices/:deviceId/assign',
    {
      preHandler: [
        authenticate,
        requireOrgScope('orgId'),
        requirePermission('devices.manage', 'orgId'),
      ],
      schema: { tags: ['Devices'], summary: 'Assign a device to a user in the organization' },
    },
    (req, reply) => deps.adminDevicesController.assignDevice(req, reply),
  );

  fastify.post(
    '/api/v1/organizations/:orgId/devices/:deviceId/revoke',
    {
      preHandler: [
        authenticate,
        requireOrgScope('orgId'),
        requirePermission('devices.manage', 'orgId'),
      ],
      schema: { tags: ['Devices'], summary: 'Revoke a device and invalidate its credentials' },
    },
    (req, reply) => deps.adminDevicesController.revokeDevice(req, reply),
  );
}
