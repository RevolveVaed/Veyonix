import type { FastifyInstance } from 'fastify';
import { createContainer, InjectionMode, asValue, asClass, asFunction, aliasTo } from 'awilix';
import Redis from 'ioredis';

import { env } from '@config/index';
import { resolveRuntimeDatabaseUrl } from '@config/database';
import { calculateRedisRetryDelay, redisUrl, redisConfig } from '@config/redis';
import {
  assertRuntimeDatabaseRole,
  assertTelemetryPartitionsHardened,
  createPrismaClient,
} from './prisma';
import { closeAllQueues, isQueueProducerReady } from '@/queues';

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
import { RedisTrustBundleCache } from '@modules/policies/infrastructure/redis/RedisTrustBundleCache';
import { initializeSigningRuntime } from '@modules/policies/infrastructure/crypto/SigningProviderFactory';
import {
  SigningRevocationCoordinator,
  createPrismaRevocationStore,
  createRedisRevocationPubSub,
} from '@modules/policies/infrastructure/revocation/SigningRevocationCoordinator';
import { LogSigningAuditEmitter } from '@modules/policies/infrastructure/revocation/SigningAuditEmitter';
import { setSigningStalenessProvider } from '@modules/metrics/metrics.registry';
import { prometheusSigningMetrics } from '@modules/metrics/signing-metrics';
import { AdminPolicyController } from '@modules/policies/presentation/controllers/AdminPolicyController';
import { AgentPolicyController } from '@modules/policies/presentation/controllers/AgentPolicyController';
import { TrustLifecycleController } from '@modules/policies/presentation/controllers/TrustLifecycleController';

// Analytics Module
import { PrismaAnalyticsRepository } from '@modules/analytics/infrastructure/prisma/analytics.prisma.repository';
import { LogTelemetryHandler } from '@modules/analytics/application/commands/LogTelemetry.handler';
import { AnalyticsController } from '@modules/analytics/presentation/controllers/analytics.controller';

// Hierarchical RBAC & Privacy Governance (Tier 0F)
import { HierarchicalAuthorizationService } from '@modules/identity/application/services/HierarchicalAuthorizationService';
import { PrivacyGovernanceService } from '@modules/privacy/application/PrivacyGovernanceService';
import { PrivacyController } from '@modules/privacy/presentation/controllers/PrivacyController';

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
  const runtimeDatabaseUrl = resolveRuntimeDatabaseUrl(env);
  const managedPrisma = createPrismaClient({
    connectionString: runtimeDatabaseUrl,
    poolMin: env.DATABASE_POOL_MIN,
    poolMax: env.DATABASE_POOL_MAX,
    connectionTimeoutMillis: env.DATABASE_CONNECTION_TIMEOUT_MS,
    idleTimeoutMillis: env.DATABASE_IDLE_TIMEOUT_MS,
    statementTimeoutMs: env.DATABASE_STATEMENT_TIMEOUT_MS,
    onPoolError: (err) => {
      app.log.error({ err }, 'PostgreSQL runtime pool idle connection error');
    },
    logQueries: env.NODE_ENV === 'development',
  });
  const { prisma } = managedPrisma;

  await prisma.$connect();
  const dbRole = await assertRuntimeDatabaseRole(prisma, env.RLS_ENFORCE_RUNTIME_ROLE);
  if (env.RLS_ENFORCE_RUNTIME_ROLE) {
    await assertTelemetryPartitionsHardened(prisma);
  }
  app.log.info(
    {
      roleName: dbRole.roleName,
      isSuperuser: dbRole.isSuperuser,
      bypassesRls: dbRole.bypassesRls,
      rlsRoleEnforced: env.RLS_ENFORCE_RUNTIME_ROLE,
    },
    'PostgreSQL runtime connection initialized',
  );
  app.log.info('✅ PostgreSQL connected via Prisma 7 (@prisma/adapter-pg)');

  let containerRedisClosed = false;
  const redis = new Redis(redisUrl, {
    ...redisConfig,
    lazyConnect: false,
    retryStrategy(times: number): number | null {
      if (containerRedisClosed) return null;
      return calculateRedisRetryDelay(times);
    },
  });

  redis.on('connect', () => app.log.info('✅ Redis connected'));
  redis.on('error', (err: Error) => {
    const safeCode =
      typeof (err as NodeJS.ErrnoException).code === 'string'
        ? (err as NodeJS.ErrnoException).code
        : 'REDIS_ERROR';
    app.log.error({ errorName: err.name, errorCode: safeCode }, '❌ Redis error');
  });

  // Multi-replica signing revocation coordinator & redacted lifecycle audit/metrics (T0M.32)
  const signingConfigured = Boolean(
    env.POLICY_SIGNING_PROVIDER ||
    env.POLICY_SIGNING_KEY_ID ||
    env.POLICY_SIGNING_PRIVATE_KEY_HEX ||
    env.POLICY_SIGNING_PRIVATE_KEY_PEM ||
    env.POLICY_SIGNING_PRIVATE_KEY_FILE ||
    env.POLICY_SIGNING_REQUIRED ||
    env.TRUST_ANCHOR_PROVIDER ||
    env.TRUST_ANCHOR_KEY_ID ||
    env.TRUST_ANCHOR_PUBLIC_KEY_HEX ||
    env.TRUST_ANCHOR_PRIVATE_KEY_HEX ||
    env.TRUST_ANCHOR_PRIVATE_KEY_PEM ||
    env.TRUST_ANCHOR_PRIVATE_KEY_FILE,
  );
  const signingAuditEmitter = new LogSigningAuditEmitter(app.log);
  const signingRevocationCoordinator = new SigningRevocationCoordinator({
    enabled: signingConfigured,
    channel: SigningRevocationCoordinator.getChannelName(env.REDIS_KEY_PREFIX),
    store: createPrismaRevocationStore(prisma),
    pubSub: createRedisRevocationPubSub({
      publisher: redis,
      redisUrl,
      redisOptions: redisConfig,
      onSubscriberError: (err) => {
        const safeCode =
          typeof (err as NodeJS.ErrnoException).code === 'string'
            ? (err as NodeJS.ErrnoException).code
            : 'REDIS_SUBSCRIBER_ERROR';
        app.log.error(
          { errorName: err.name, errorCode: safeCode },
          'Signing revocation Redis Pub/Sub subscriber error',
        );
      },
      onLifecycleTransition: (transition) => {
        prometheusSigningMetrics.subscriberTransition?.(transition);
      },
    }),
    maxStalenessMs: env.SIGNING_REVOCATION_MAX_STALENESS_MS,
    auditEmitter: signingAuditEmitter,
    metrics: prometheusSigningMetrics,
  });
  await signingRevocationCoordinator.start();
  setSigningStalenessProvider(() => signingRevocationCoordinator.getStalenessSeconds());

  // Eagerly construct, initialize, and cross-validate Ed25519 signing providers before serving traffic (T0M.31 / T0M.32)
  let signingRuntime: Awaited<ReturnType<typeof initializeSigningRuntime>>;
  try {
    signingRuntime = await initializeSigningRuntime({
      env,
      logger: app.log,
      revocationCoordinator: signingRevocationCoordinator,
      metrics: prometheusSigningMetrics,
      auditEmitter: signingAuditEmitter,
    });
  } catch (err) {
    setSigningStalenessProvider(null);
    await signingRevocationCoordinator.close().catch(() => undefined);
    throw err;
  }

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
      rememberMeTtlSeconds: env.JWT_REMEMBER_ME_TTL,
      resetTokenTtlSeconds: env.PASSWORD_RESET_TTL,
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

    // ── Policies: Compiler, Signer, Repositories, Cache & Controllers ──
    policyCompilerService: asClass(PolicyCompilerService).singleton(),
    signingRevocationCoordinator: asValue(signingRevocationCoordinator),
    policySigningProvider: asValue(signingRuntime.policyProvider),
    trustAnchorProvider: asValue(signingRuntime.trustAnchorProvider),
    policySigningService: asValue(signingRuntime.policySigningService),
    trustBundleSigningService: asValue(signingRuntime.trustBundleSigningService),
    policyRepository: asClass(PrismaPolicyRepository).classic().singleton(),
    policyAssignmentRepository: asClass(PrismaPolicyAssignmentRepository).classic().singleton(),
    compiledPolicyRepository: asClass(PrismaCompiledPolicyRepository).classic().singleton(),
    redisPolicyCache: asClass(RedisPolicyCache).classic().singleton(),
    redisTrustBundleCache: asClass(RedisTrustBundleCache).classic().singleton(),
    adminPolicyController: asClass(AdminPolicyController).singleton(),
    agentPolicyController: asClass(AgentPolicyController).singleton(),
    trustLifecycleController: asClass(TrustLifecycleController).singleton(),

    // ── Analytics ──────────────────────────────────────────────────────
    analyticsRepository: asClass(PrismaAnalyticsRepository).singleton(),
    logTelemetryHandler: asClass(LogTelemetryHandler).singleton(),
    analyticsController: asClass(AnalyticsController).singleton(),

    // ── Hierarchical RBAC & Privacy Governance (Tier 0F) ───────────────
    hierarchicalAuth: asClass(HierarchicalAuthorizationService).singleton(),
    privacyGovernanceService: asClass(PrivacyGovernanceService).singleton(),
    privacyController: asClass(PrivacyController).singleton(),
  });

  // Attach container and producer readiness probe to Fastify instance
  app.decorate('container', container);
  app.decorate('isQueueProducerReady', () => isQueueProducerReady());

  // Pre-decorate per-request DI container slot (avoids V8 hidden-class deopt)
  app.decorateRequest('container', null as unknown as ReturnType<typeof createContainer>);

  // Make container scoped per request
  app.addHook('onRequest', (request, _reply, done) => {
    request.container = container.createScope();
    done();
  });

  // Idempotent per-request DI scope disposal helper
  const disposeRequestScope = async (request: import('fastify').FastifyRequest): Promise<void> => {
    const scope = request.container;
    if (scope) {
      request.container = null as unknown as ReturnType<typeof createContainer>;
      await scope.dispose();
    }
  };

  // Dispose per-request DI scope after the response lifecycle completes OR on premature client abort
  app.addHook('onResponse', async (request) => {
    await disposeRequestScope(request);
  });
  app.addHook('onRequestAbort', async (request) => {
    await disposeRequestScope(request);
  });

  // Cleanup all application-owned resources on close (BullMQ queues → Signing providers → Prisma → Redis)
  app.addHook('onClose', async () => {
    const queueReport = await closeAllQueues();
    if (queueReport.failures.length > 0) {
      app.log.error(
        {
          closedCount: queueReport.closedCount,
          failures: queueReport.failures.map((f) => ({
            queue: f.queue,
            message: f.error.message,
          })),
        },
        'One or more BullMQ queues reported errors during shutdown',
      );
    } else if (!queueReport.alreadyClosed) {
      app.log.info({ closedCount: queueReport.closedCount }, 'BullMQ queues closed');
    }

    try {
      setSigningStalenessProvider(null);
      await signingRevocationCoordinator.close();
      app.log.info('Signing revocation coordinator closed');
    } catch (err) {
      app.log.error({ err }, 'Error closing signing revocation coordinator during shutdown');
    }

    try {
      await signingRuntime.close();
      app.log.info('Signing providers closed');
    } catch (err) {
      app.log.error({ err }, 'Error closing signing providers during shutdown');
    }

    await managedPrisma.disconnect();
    app.log.info('PostgreSQL disconnected');

    containerRedisClosed = true;
    if (redis.status === 'ready' || redis.status === 'connect') {
      try {
        await Promise.race([
          redis.quit(),
          new Promise<void>((resolve) => {
            const t = setTimeout(resolve, 2000);
            t.unref();
          }),
        ]);
      } catch {
        // Fallback to immediate disconnect below
      }
    }
    redis.disconnect(false);
    app.log.info('Redis disconnected');
  });
}

export interface AuthenticatedDeviceContext {
  id: string;
  organizationId: string;
  tenantId: string;
  status: string;
}

declare module 'fastify' {
  interface FastifyInstance {
    container: ReturnType<typeof createContainer>;
    isQueueProducerReady?: () => boolean;
  }
  interface FastifyRequest {
    container: ReturnType<typeof createContainer>;
    user: import('@veyonix/shared-types').CurrentUser | null;
    device: AuthenticatedDeviceContext | null;
    deviceId: string | null;
  }
}
