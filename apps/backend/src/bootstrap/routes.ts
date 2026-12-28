import type { FastifyInstance } from 'fastify';

import { healthRoutes } from '@modules/health/presentation/routes';
import { systemRoutes } from '@modules/system/presentation/routes';
import { metricsRoutes } from '@modules/metrics/presentation/routes';
import { deviceRoutes } from '@modules/devices/presentation/routes';
import { policyRoutes } from '@modules/policies/presentation/routes';
import { notificationRoutes } from '@modules/notifications/presentation/routes';
import { analyticsRoutes } from '@modules/analytics/presentation/routes';
import { registerIdentityRoutes } from '@modules/identity/presentation/routes';
import { registerOrganizationRoutes } from '@modules/organizations/presentation/routes';
import { registerPrivacyRoutes } from '@modules/privacy/presentation/routes';
import { registerWebSocketGateway } from '@/websocket/gateway';

import type { AuthController } from '@modules/identity/presentation/controllers/AuthController';
import type { IdentityUsersController } from '@modules/identity/presentation/controllers/UsersController';
import type { JwtTokenService } from '@modules/identity/infrastructure/services/JwtTokenService';
import type { RedisSessionCache } from '@modules/identity/infrastructure/services/RedisSessionCache';
import type { IUserRepository } from '@modules/identity/domain/repositories/IUserRepository';
import type { ISessionRepository } from '@modules/identity/domain/repositories/ISessionRepository';
import type { IRoleRepository } from '@modules/identity/domain/repositories/IRoleRepository';
import type { OrganizationsController } from '@modules/organizations/presentation/controllers/OrganizationsController';
import type { AdminDevicesController } from '@modules/devices/presentation/controllers/AdminDevicesController';
import type { AgentApiController } from '@modules/devices/presentation/controllers/AgentApiController';
import type { PrismaClient } from '@/generated/prisma/client';
import type { AdminPolicyController } from '@modules/policies/presentation/controllers/AdminPolicyController';
import type { AgentPolicyController } from '@modules/policies/presentation/controllers/AgentPolicyController';
import type { TrustLifecycleController } from '@modules/policies/presentation/controllers/TrustLifecycleController';
import type { AnalyticsController } from '@modules/analytics/presentation/controllers/analytics.controller';
import type { HierarchicalAuthorizationService } from '@modules/identity/application/services/HierarchicalAuthorizationService';
import type { PrivacyController } from '@modules/privacy/presentation/controllers/PrivacyController';

const API_V1_PREFIX = '/api/v1';

export async function registerRoutes(app: FastifyInstance): Promise<void> {
  const tokenService = app.container.resolve<JwtTokenService>('jwtTokenService');
  const sessionCache = app.container.resolve<RedisSessionCache>('sessionCache');
  const userRepository = app.container.resolve<IUserRepository>('userRepository');
  const sessionRepository = app.container.resolve<ISessionRepository>('sessionRepository');
  const roleRepository = app.container.resolve<IRoleRepository>('roleRepository');
  const prisma = app.container.resolve<PrismaClient>('prisma');
  const hierarchicalAuth =
    app.container.resolve<HierarchicalAuthorizationService>('hierarchicalAuth');

  const authMiddlewareDeps = {
    tokenService,
    sessionCache,
    userRepository,
    sessionRepository,
  };

  const permissionMiddlewareDeps = {
    roleRepository,
    sessionCache,
    prisma,
    hierarchicalAuth,
  };

  const deviceAuthMiddlewareDeps = {
    prisma,
    tokenService,
    sessionCache,
  };

  const opsAuthMiddlewareDeps = {
    authMiddlewareDeps,
    roleRepository,
  };

  // ── Infrastructure & Ops routes (no version prefix) ──────────────────
  await app.register(healthRoutes, { prefix: '/health' });
  await app.register(
    async (metricsApp) => {
      await metricsRoutes(metricsApp, opsAuthMiddlewareDeps);
    },
    { prefix: '/metrics' },
  );
  await app.register(
    async (systemApp) => {
      await systemRoutes(systemApp, opsAuthMiddlewareDeps);
    },
    { prefix: '/system' },
  );

  // ── API v1 prefixed module routes ────────────────────────────────────
  await app.register(
    async (v1) => {
      await v1.register(
        async (policyApp) => {
          await policyRoutes(policyApp, {
            adminPolicyController:
              app.container.resolve<AdminPolicyController>('adminPolicyController'),
            agentPolicyController:
              app.container.resolve<AgentPolicyController>('agentPolicyController'),
            trustLifecycleController: app.container.resolve<TrustLifecycleController>(
              'trustLifecycleController',
            ),
            authMiddlewareDeps,
            permissionMiddlewareDeps,
            deviceAuthMiddlewareDeps,
          });
        },
        { prefix: '/policies' },
      );

      await v1.register(notificationRoutes, { prefix: '/notifications' });

      await v1.register(
        async (analyticsApp) => {
          await analyticsRoutes(analyticsApp, {
            analyticsController: app.container.resolve<AnalyticsController>('analyticsController'),
            authMiddlewareDeps,
            permissionMiddlewareDeps,
            deviceAuthMiddlewareDeps,
          });
        },
        { prefix: '/analytics' },
      );
    },
    { prefix: API_V1_PREFIX },
  );

  // ── Identity module routes (self-prefixed at /api/v1/auth & /api/v1/users)
  await registerIdentityRoutes(app, {
    authController: app.container.resolve<AuthController>('identityAuthController'),
    usersController: app.container.resolve<IdentityUsersController>('identityUsersController'),
    authMiddlewareDeps,
  });

  // ── Organizations module routes (self-prefixed at /api/v1/organizations)
  await registerOrganizationRoutes(app, {
    organizationsController: app.container.resolve<OrganizationsController>(
      'organizationsV2Controller',
    ),
    authMiddlewareDeps,
    permissionMiddlewareDeps,
  });

  // ── Devices & Agent routes (self-prefixed at /api/v1/agent & /api/v1/organizations/:orgId/devices)
  await deviceRoutes(app, {
    adminDevicesController: app.container.resolve<AdminDevicesController>('adminDevicesController'),
    agentApiController: app.container.resolve<AgentApiController>('agentApiController'),
    authMiddlewareDeps,
    permissionMiddlewareDeps,
    deviceAuthMiddlewareDeps,
  });

  // ── Privacy Governance routes (/api/v1/organizations/:orgId/privacy/*)
  await registerPrivacyRoutes(app, {
    privacyController: app.container.resolve<PrivacyController>('privacyController'),
    authMiddlewareDeps,
    permissionMiddlewareDeps,
  });

  // ── Real-Time Authenticated Agent WebSocket Gateway (/ws/v1/agent)
  await registerWebSocketGateway(app);
}
