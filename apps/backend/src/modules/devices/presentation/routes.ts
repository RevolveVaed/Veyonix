import type { FastifyInstance } from 'fastify';
import { securityConfig } from '@config/security';
import type { AdminDevicesController } from './controllers/AdminDevicesController';
import type { AgentApiController } from './controllers/AgentApiController';
import {
  createAuthMiddleware,
  type AuthMiddlewareDeps,
} from '../../identity/presentation/middlewares/authenticate.middleware';
import {
  createRequireAnyPermission,
  createRequireOrgScope,
  createRequirePermission,
  type PermissionMiddlewareDeps,
} from '../../identity/presentation/middlewares/requirePermission.middleware';
import { createIdentityRateLimit } from '@shared/guards/identity-rate-limit.middleware';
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
  const requireAnyPermission = createRequireAnyPermission(deps.permissionMiddlewareDeps);
  const requireDeviceAuth = createRequireDeviceAuth(deps.deviceAuthMiddlewareDeps);
  const enrollRateLimit = { rateLimit: securityConfig.rateLimit.agentEnroll };
  const telemetryBatchRateLimit = createIdentityRateLimit({
    bucket: 'agent-telemetry',
    max: 120,
    windowMs: 60_000,
    keyResolver: (req) => req.device?.id ?? req.ip ?? 'unknown',
  });
  const commandIssueRateLimit = createIdentityRateLimit({
    bucket: 'c2-commands',
    max: 60,
    windowMs: 60_000,
    keyResolver: (req) => `${req.user?.organizationId ?? 'no-org'}:${req.user?.id ?? req.ip}`,
  });
  const tokenGenRateLimit = createIdentityRateLimit({
    bucket: 'enrollment-tokens',
    max: 30,
    windowMs: 60_000,
    keyResolver: (req) => `${req.user?.organizationId ?? 'no-org'}:${req.user?.id ?? req.ip}`,
  });

  // ── Canonical Agent v1 API (Ed25519-only — no shared-secret auth fallback) ──
  fastify.post(
    '/api/v1/agent/enroll',
    {
      config: enrollRateLimit,
      schema: { tags: ['Agent'], summary: 'Enroll a new endpoint device with Ed25519 identity' },
    },
    (req, reply) => deps.agentApiController.enroll(req, reply),
  );

  fastify.post(
    '/api/v1/agent/auth/challenge',
    {
      config: enrollRateLimit,
      schema: { tags: ['Agent'], summary: 'Request a single-use Ed25519 auth challenge' },
    },
    (req, reply) => deps.agentApiController.authChallenge(req, reply),
  );

  fastify.post(
    '/api/v1/agent/auth/verify',
    {
      config: enrollRateLimit,
      schema: {
        tags: ['Agent'],
        summary: 'Verify Ed25519 challenge signature and issue device JWT',
      },
    },
    (req, reply) => deps.agentApiController.authVerify(req, reply),
  );

  fastify.post(
    '/api/v1/agent/heartbeat',
    {
      preHandler: [requireDeviceAuth],
      schema: { tags: ['Agent'], summary: 'Send device heartbeat and posture metrics' },
    },
    (req, reply) => deps.agentApiController.heartbeat(req, reply),
  );

  fastify.get(
    '/api/v1/agent/policy',
    {
      preHandler: [requireDeviceAuth],
      schema: { tags: ['Agent'], summary: 'Fetch compiled device policy with ETag caching' },
    },
    (req, reply) => deps.agentApiController.getPolicy(req, reply),
  );

  fastify.get(
    '/api/v1/agent/trust-bundle',
    {
      preHandler: [requireDeviceAuth],
      schema: {
        tags: ['Agent'],
        summary: 'Fetch latest signed policy trust bundle (VEYONIX-TRUST-BUNDLE-V1)',
      },
    },
    (req, reply) => deps.agentApiController.getTrustBundle(req, reply),
  );

  fastify.post(
    '/api/v1/agent/telemetry/batch',
    {
      preHandler: [requireDeviceAuth, telemetryBatchRateLimit],
      schema: { tags: ['Agent'], summary: 'Ingest idempotent device telemetry batch' },
    },
    (req, reply) => deps.agentApiController.ingestTelemetryBatch(req, reply),
  );

  fastify.get(
    '/api/v1/agent/commands/pending',
    {
      preHandler: [requireDeviceAuth],
      schema: { tags: ['Agent'], summary: 'Poll pending durable commands (REST fallback)' },
    },
    (req, reply) => deps.agentApiController.getPendingCommands(req, reply),
  );

  fastify.post(
    '/api/v1/agent/commands/:commandId/ack',
    {
      preHandler: [requireDeviceAuth],
      schema: { tags: ['Agent'], summary: 'Acknowledge receipt of a device command' },
    },
    (req, reply) => deps.agentApiController.ackCommand(req, reply),
  );

  fastify.post(
    '/api/v1/agent/commands/:commandId/result',
    {
      preHandler: [requireDeviceAuth],
      schema: { tags: ['Agent'], summary: 'Report final execution result of a device command' },
    },
    (req, reply) => deps.agentApiController.reportCommandResult(req, reply),
  );

  fastify.get(
    '/api/v1/agent/updates/check',
    {
      preHandler: [requireDeviceAuth],
      schema: { tags: ['Agent'], summary: 'Check for signed agent updates' },
    },
    (req, reply) => deps.agentApiController.checkUpdates(req, reply),
  );

  // ── Admin Devices & Durable Commands API ────────────────────────────────
  fastify.post(
    '/api/v1/organizations/:orgId/devices/tokens',
    {
      preHandler: [
        authenticate,
        requireOrgScope('orgId'),
        requirePermission('devices.manage', 'orgId'),
        tokenGenRateLimit,
      ],
      schema: { tags: ['Devices'], summary: 'Generate a device enrollment token' },
    },
    (req, reply) => deps.adminDevicesController.generateToken(req, reply),
  );

  fastify.get(
    '/api/v1/organizations/:orgId/devices/capabilities',
    {
      preHandler: [
        authenticate,
        requireOrgScope('orgId'),
        requirePermission('devices.read', 'orgId'),
      ],
      schema: { tags: ['Devices'], summary: 'Return authoritative C2 command capability manifest' },
    },
    (req, reply) => deps.adminDevicesController.getCapabilities(req, reply),
  );

  fastify.get(
    '/api/v1/organizations/:orgId/devices',
    {
      preHandler: [
        authenticate,
        requireOrgScope('orgId'),
        requirePermission('devices.read', 'orgId'),
      ],
      schema: { tags: ['Devices'], summary: 'List devices in an organization within caller scope' },
    },
    (req, reply) => deps.adminDevicesController.listDevices(req, reply),
  );

  fastify.get(
    '/api/v1/organizations/:orgId/devices/:deviceId',
    {
      preHandler: [
        authenticate,
        requireOrgScope('orgId'),
        requirePermission('devices.read', 'orgId'),
      ],
      schema: {
        tags: ['Devices'],
        summary: 'Get detailed device posture, policy sync, commands, and recent activity',
      },
    },
    (req, reply) => deps.adminDevicesController.getDevice(req, reply),
  );

  fastify.patch(
    '/api/v1/organizations/:orgId/devices/:deviceId/hierarchy',
    {
      preHandler: [
        authenticate,
        requireOrgScope('orgId'),
        requirePermission('devices.manage', 'orgId'),
      ],
      schema: {
        tags: ['Devices'],
        summary: 'Assign a device to a Site and/or DeviceGroup(s) within caller scope',
      },
    },
    (req, reply) => deps.adminDevicesController.updateHierarchy(req, reply),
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
      schema: {
        tags: ['Devices'],
        summary: 'Revoke a device and force-disconnect active sessions',
      },
    },
    (req, reply) => deps.adminDevicesController.revokeDevice(req, reply),
  );

  fastify.post(
    '/api/v1/organizations/:orgId/devices/:deviceId/commands',
    {
      preHandler: [
        authenticate,
        requireOrgScope('orgId'),
        requireAnyPermission(['commands.execute', 'devices.manage'], 'orgId'),
        commandIssueRateLimit,
      ],
      schema: { tags: ['Devices'], summary: 'Issue a durable command to a managed device' },
    },
    (req, reply) => deps.adminDevicesController.issueCommand(req, reply),
  );

  fastify.get(
    '/api/v1/organizations/:orgId/devices/:deviceId/commands',
    {
      preHandler: [
        authenticate,
        requireOrgScope('orgId'),
        requirePermission('devices.read', 'orgId'),
      ],
      schema: { tags: ['Devices'], summary: 'List durable commands issued to a device' },
    },
    (req, reply) => deps.adminDevicesController.listCommands(req, reply),
  );
}
