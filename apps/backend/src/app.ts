/**
 * Veyonix Backend — Fastify Application Factory
 *
 * Registers all plugins, routes, and lifecycle hooks.
 * Returns a fully configured Fastify instance.
 */
import fastify, { LogController } from 'fastify';
import type { FastifyInstance } from 'fastify';
import { uuidv7 } from 'uuidv7';

import { env } from '@config/index';
import { loggerConfig } from '@config/logger';
import { registerPlugins } from './bootstrap/plugins';
import { registerRoutes } from './bootstrap/routes';
import { registerContainer } from './bootstrap/container';
import { errorHandler } from './presentation/error-handler';
import { correlationMiddleware } from '@shared/guards/correlation.middleware';

/**
 * Resolves Fastify 5 `trustProxy` setting safely.
 * Fastify 5.12+ rejects numeric hop-count values (fail-closed peer validation);
 * wildcard `true` (0.0.0.0/0) is also refused to prevent X-Forwarded-* spoofing.
 * In production, set `TRUST_PROXY` to your exact reverse-proxy CIDR(s)
 * (e.g. `127.0.0.1,10.0.1.0/24`); defaults to `loopback, linklocal, uniquelocal`
 * in production and `false` in development/test.
 */
export function resolveTrustProxy(
  trustProxyEnv: string | undefined = env.TRUST_PROXY,
  nodeEnv: string = env.NODE_ENV,
): boolean | string {
  if (trustProxyEnv !== undefined && trustProxyEnv.trim() !== '') {
    const raw = trustProxyEnv.trim();
    const normalized = raw.toLowerCase();
    if (normalized === 'false') return false;
    if (normalized === 'true') {
      throw new Error(
        'Unsafe TRUST_PROXY="true" is disallowed; specify explicit proxy CIDRs or keywords (e.g. "loopback" or "10.0.1.0/24").',
      );
    }

    const entries = raw.split(',').map((entry) => entry.trim());
    for (const entry of entries) {
      if (!entry) {
        throw new Error(`Invalid TRUST_PROXY="${raw}" contains an empty comma-separated entry.`);
      }
      const lower = entry.toLowerCase();
      if (lower === 'true') {
        throw new Error(
          'Unsafe TRUST_PROXY="true" is disallowed; specify explicit proxy CIDRs or keywords (e.g. "loopback" or "10.0.1.0/24").',
        );
      }
      if (/^\d+$/.test(entry)) {
        throw new Error(
          `Numeric hop-count TRUST_PROXY="${entry}" is rejected by Fastify 5; specify explicit proxy CIDRs or keywords instead.`,
        );
      }
      if (lower === '*' || /\/0$/.test(lower)) {
        throw new Error(
          `Unsafe wildcard TRUST_PROXY entry "${entry}" is disallowed; specify explicit trusted proxy CIDRs instead.`,
        );
      }
    }

    return entries.join(', ');
  }
  return nodeEnv === 'production' ? 'loopback, linklocal, uniquelocal' : false;
}

export async function createApp(): Promise<FastifyInstance> {
  const app = fastify({
    logger: loggerConfig,
    logController: new LogController({ disableRequestLogging: true }),
    trustProxy: resolveTrustProxy(),
    ajv: {
      customOptions: {
        removeAdditional: 'all', // Strip unknown fields
        coerceTypes: 'array',
        useDefaults: true,
      },
    },
    genReqId: () => uuidv7(),
  });

  // Pre-decorate all request properties to keep V8 hidden classes monomorphic
  app.decorateRequest('user', null);
  app.decorateRequest('device', null);
  app.decorateRequest('deviceId', null);
  app.decorateRequest('correlationId', '');

  // Register global error handler BEFORE plugins & routes so all encapsulated scopes inherit it
  app.setErrorHandler(errorHandler);

  // 1. Register DI container first; clean up registered resources if later plugin/route bootstrap fails (T0M.32.2)
  await registerContainer(app);

  try {
    // Global tracing / correlation ID hook
    app.addHook('onRequest', correlationMiddleware);

    // 2. Register all Fastify plugins
    await registerPlugins(app);

    // 3. Register all routes
    await registerRoutes(app);
  } catch (err) {
    await app.close().catch(() => undefined);
    throw err;
  }

  // 4. Graceful shutdown hooks
  app.addHook('onClose', async () => {
    app.log.info('Closing application resources...');
  });

  // 5. Structured request completion logging hook (single source of truth; core request logging disabled)
  app.addHook('onResponse', (request, reply, done) => {
    // T0K-BE-010: Strip query strings unconditionally so verification tokens, OTPs, or search PII never hit logs
    const safeUrl =
      typeof request.url === 'string' ? (request.url.split('?', 1)[0] ?? request.url) : request.url;
    request.log.info(
      {
        method: request.method,
        url: safeUrl,
        statusCode: reply.statusCode,
        responseTime: reply.elapsedTime,
        requestId: request.id,
        userAgent: request.headers['user-agent'],
      },
      'Request completed',
    );
    done();
  });

  return app;
}
