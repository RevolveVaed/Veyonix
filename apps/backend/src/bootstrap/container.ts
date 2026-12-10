import type { FastifyInstance } from 'fastify';
import {
  createContainer,
  InjectionMode,
  asValue,
  asClass,
  asFunction,
  aliasTo,
} from 'awilix';
import { PrismaClient } from '@prisma/client';
import Redis from 'ioredis';

import { env } from '@config/index';
import { redisUrl, redisConfig } from '@config/redis';

// Shared Infrastructure
import { LocalStorageAdapter } from '@shared/storage/local-storage.adapter';
import { RedisConnectionRegistry } from '@/websocket/redis-registry.adapter';

// Identity Module — Infrastructure
import { PrismaUserRepository } from '@modules/identity/infrastructure/repositories/PrismaUserRepository';
import { PrismaSessionRepository } from '@modules/identity/infrastructure/repositories/PrismaSessionRepository';
import { PrismaRefreshTokenRepository } from '@modules/identity/infrastructure/repositories/PrismaRefreshTokenRepository';
import { PrismaRoleRepository } from '@modules/identity/infrastructure/repositories/PrismaRoleRepository';
import { Argon2PasswordHasher } from '@modules/identity/infrastructure/services/Argon2PasswordHasher';
import { JwtTokenService } from '@modules/identity/infrastructure/services/JwtTokenService';
import { RedisSessionCache } from '@modules/identity/infrastructure/services/RedisSessionCache';
import { PrismaAuditLogPublisher } from '@modules/identity/infrastructure/messaging/AuditLogPublisher';

// Identity Module — Application Use Cases
import { RegisterUserUseCase } from '@modules/identity/application/use-cases/RegisterUser.usecase';
import { LoginUserUseCase } from '@modules/identity/application/use-cases/LoginUser.usecase';
import { LogoutUserUseCase } from '@modules/identity/application/use-cases/LogoutUser.usecase';
import { RefreshTokensUseCase } from '@modules/identity/application/use-cases/RefreshTokens.usecase';
import { VerifyEmailUseCase } from '@modules/identity/application/use-cases/VerifyEmail.usecase';
import { RequestPasswordResetUseCase } from '@modules/identity/application/use-cases/RequestPasswordReset.usecase';
import { ResetPasswordUseCase } from '@modules/identity/application/use-cases/ResetPassword.usecase';
import { RevokeSessionUseCase } from '@modules/identity/application/use-cases/RevokeSession.usecase';

// Identity Module — Presentation
import { AuthController as IdentityAuthController } from '@modules/identity/presentation/controllers/AuthController';
import { IdentityUsersController } from '@modules/identity/presentation/controllers/UsersController';

// Organizations Module — Infrastructure
import { PrismaTenantRepository } from '@modules/organizations/infrastructure/repositories/PrismaTenantRepository';
import { PrismaOrganizationRepository } from '@modules/organizations/infrastructure/repositories/PrismaOrganizationRepository';
import { PrismaMembershipRepository } from '@modules/organizations/infrastructure/repositories/PrismaMembershipRepository';

// Organizations Module — Application Use Cases
import { CreateOrganizationUseCase } from '@modules/organizations/application/use-cases/CreateOrganization.usecase';
import { UpdateOrganizationUseCase } from '@modules/organizations/application/use-cases/UpdateOrganization.usecase';
import { InviteUserUseCase } from '@modules/organizations/application/use-cases/InviteUser.usecase';
import { CreateInvitationUseCase } from '@modules/organizations/application/use-cases/CreateInvitation.usecase';
import { AssignRoleUseCase } from '@modules/organizations/application/use-cases/AssignRole.usecase';
import { ListOrganizationMembersUseCase } from '@modules/organizations/application/use-cases/ListOrganizationMembers.usecase';

// Organizations Module — Presentation
import { OrganizationsController as OrganizationsV2Controller } from '@modules/organizations/presentation/controllers/OrganizationsController';

// Devices Module
import { PrismaDeviceRepository } from '@modules/devices/infrastructure/repositories/PrismaDeviceRepository';
import { PrismaDeviceAssignmentRepository } from '@modules/devices/infrastructure/repositories/PrismaDeviceAssignmentRepository';
import { PrismaEnrollmentTokenRepository } from '@modules/devices/infrastructure/repositories/PrismaEnrollmentTokenRepository';
import { AgentApiController } from '@modules/devices/presentation/controllers/AgentApiController';
import { AdminDevicesController } from '@modules/devices/presentation/controllers/AdminDevicesController';
import { createRequireDeviceAuth } from '@modules/devices/presentation/middlewares/requireDeviceAuth.middleware';

// Policy Module
import { PolicyCompilerService } from '@modules/policies/domain/services/PolicyCompilerService';
import { PrismaPolicyRepository } from '@modules/policies/infrastructure/prisma/PrismaPolicyRepository';
import { PrismaPolicyAssignmentRepository } from '@modules/policies/infrastructure/prisma/PrismaPolicyAssignmentRepository';
import { PrismaCompiledPolicyRepository } from '@modules/policies/infrastructure/prisma/PrismaCompiledPolicyRepository';
import { RedisPolicyCache } from '@modules/policies/infrastructure/redis/RedisPolicyCache';
import { AdminPolicyController } from '@modules/policies/presentation/controllers/AdminPolicyController';
import { AgentPolicyController } from '@modules/policies/presentation/controllers/AgentPolicyController';

// Analytics Module
import { PrismaAnalyticsRepository } from '@modules/analytics/infrastructure/prisma/analytics.prisma.repository';
import { LogTelemetryHandler } from '@modules/analytics/application/commands/LogTelemetry.handler';
import { AnalyticsController } from '@modules/analytics/presentation/controllers/analytics.controller';

/**
 * Awilix DI Container Bootstrap
 *
 * InjectionMode.PROXY is the default:
 * - Classes accepting a single `{ ...deps }` object use `asClass(Foo).singleton()`.
 * - Classes accepting positional constructor arguments MUST use `.classic()`.
 */
export async function registerContainer(app: FastifyInstance): Promise<void> {
  const container = createContainer({ injectionMode: InjectionMode.PROXY });

  // ── Infrastructure ────────────────────────────────────────────────────
  const prisma = new PrismaClient({
    log:
      env.NODE_ENV === 'development'
        ? ['query', 'info', 'warn', 'error']
        : ['warn', 'error'],
  });

  await prisma.$connect();
  app.log.info('✅ PostgreSQL connected via Prisma');

  const redis = new Redis(redisUrl, {
    ...redisConfig,
    lazyConnect: false,
  });

  redis.on('connect', () => app.log.info('✅ Redis connected'));
  redis.on('error', (err: Error) => app.log.error(err, '❌ Redis error'));

  container.register({
    // Core Infrastructure
    prisma: asValue(prisma),
    redis: asValue(redis),
    logger: asValue(app.log),
    env: asValue(env),
    storageProvider: asClass(LocalStorageAdapter).singleton(),
    connectionRegistry: asClass(RedisConnectionRegistry).singleton(),

    config: asValue({
      jwtAccessTtlSeconds: env.JWT_ACCESS_TTL,
      jwtRefreshTtlSeconds: env.JWT_REFRESH_TTL,
      rememberMeTtlSeconds: 7776000,
      resetTokenTtlSeconds: 3600,
    }),

    // ── Identity: Repositories & Services ──────────────────────────────
    userRepository: asClass(PrismaUserRepository).classic().singleton(),
    sessionRepository: asClass(PrismaSessionRepository).classic().singleton(),
    refreshTokenRepository: asClass(PrismaRefreshTokenRepository).classic().singleton(),
    roleRepository: asClass(PrismaRoleRepository).classic().singleton(),

    identityUserRepository: aliasTo('userRepository'),
    identitySessionRepository: aliasTo('sessionRepository'),
    identityRefreshTokenRepository: aliasTo('refreshTokenRepository'),
    identityRoleRepository: aliasTo('roleRepository'),

    passwordHasher: asClass(Argon2PasswordHasher).singleton(),
    jwtTokenService: asFunction(
      (dependencies: { env: typeof env }) =>
        new JwtTokenService({
          accessSecret: dependencies.env.JWT_ACCESS_SECRET,
          accessTtlSeconds: dependencies.env.JWT_ACCESS_TTL,
          refreshSecret: dependencies.env.JWT_REFRESH_SECRET,
          agentSecret: dependencies.env.JWT_AGENT_SECRET,
          agentTtlSeconds: dependencies.env.JWT_AGENT_TTL,
        }),
    ).singleton(),
    tokenService: aliasTo('jwtTokenService'),
    sessionCache: asClass(RedisSessionCache).classic().singleton(),
    auditLogger: asClass(PrismaAuditLogPublisher).classic().singleton(),

    // ── Identity: Use Cases & Controllers ──────────────────────────────
    registerUserUseCase: asClass(RegisterUserUseCase).singleton(),
    loginUserUseCase: asClass(LoginUserUseCase).singleton(),
    logoutUserUseCase: asClass(LogoutUserUseCase).singleton(),
    refreshTokensUseCase: asClass(RefreshTokensUseCase).singleton(),
    verifyEmailUseCase: asClass(VerifyEmailUseCase).singleton(),
    requestPasswordResetUseCase: asClass(RequestPasswordResetUseCase).singleton(),
    resetPasswordUseCase: asClass(ResetPasswordUseCase).singleton(),
    revokeSessionUseCase: asClass(RevokeSessionUseCase).singleton(),

    identityAuthController: asClass(IdentityAuthController).singleton(),
    identityUsersController: asClass(IdentityUsersController).singleton(),

    // ── Organizations: Repositories, Use Cases & Controller ────────────
    tenantRepository: asClass(PrismaTenantRepository).classic().singleton(),
    organizationRepository: asClass(PrismaOrganizationRepository).classic().singleton(),
    membershipRepository: asClass(PrismaMembershipRepository).classic().singleton(),

    createOrganizationUseCase: asClass(CreateOrganizationUseCase).singleton(),
    updateOrganizationUseCase: asClass(UpdateOrganizationUseCase).singleton(),
    inviteUserUseCase: asClass(InviteUserUseCase).singleton(),
    createInvitationUseCase: asClass(CreateInvitationUseCase).singleton(),
    assignRoleUseCase: asClass(AssignRoleUseCase).singleton(),
    listOrganizationMembersUseCase: asClass(ListOrganizationMembersUseCase).singleton(),

    organizationsV2Controller: asClass(OrganizationsV2Controller).singleton(),

    // ── Devices: Repositories, Controllers & Middleware ────────────────
    deviceRepository: asClass(PrismaDeviceRepository).classic().singleton(),
    deviceAssignmentRepository: asClass(PrismaDeviceAssignmentRepository).classic().singleton(),
    enrollmentTokenRepository: asClass(PrismaEnrollmentTokenRepository).classic().singleton(),

    agentApiController: asClass(AgentApiController).singleton(),
    adminDevicesController: asClass(AdminDevicesController).singleton(),
    requireDeviceAuth: asFunction(createRequireDeviceAuth).singleton(),

    // ── Policies: Compiler, Repositories, Cache & Controllers ──────────
    policyCompilerService: asClass(PolicyCompilerService).singleton(),
    policyRepository: asClass(PrismaPolicyRepository).classic().singleton(),
    policyAssignmentRepository: asClass(PrismaPolicyAssignmentRepository).classic().singleton(),
    compiledPolicyRepository: asClass(PrismaCompiledPolicyRepository).classic().singleton(),
    redisPolicyCache: asClass(RedisPolicyCache).classic().singleton(),
    adminPolicyController: asClass(AdminPolicyController).singleton(),
    agentPolicyController: asClass(AgentPolicyController).singleton(),

    // ── Analytics ──────────────────────────────────────────────────────
    analyticsRepository: asClass(PrismaAnalyticsRepository).singleton(),
    logTelemetryHandler: asClass(LogTelemetryHandler).singleton(),
    analyticsController: asClass(AnalyticsController).singleton(),
  });

  // Attach container to Fastify instance for request access
  app.decorate('container', container);

  // Make container scoped per request
  app.addHook('onRequest', (request, _reply, done) => {
    request.container = container.createScope();
    done();
  });

  // Cleanup on close
  app.addHook('onClose', async () => {
    await prisma.$disconnect();
    app.log.info('PostgreSQL disconnected');
    redis.disconnect();
    app.log.info('Redis disconnected');
  });
}

export interface AuthenticatedDeviceContext {
  id: string;
  organizationId: string;
  status: string;
}

declare module 'fastify' {
  interface FastifyInstance {
    container: ReturnType<typeof createContainer>;
  }
  interface FastifyRequest {
    container: ReturnType<typeof createContainer>;
    user: import('@veyonix/shared-types').CurrentUser | null;
    device: AuthenticatedDeviceContext | null;
    deviceId: string | null;
  }
}
