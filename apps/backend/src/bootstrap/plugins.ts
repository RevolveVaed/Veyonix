import type { FastifyInstance } from 'fastify';
import type Redis from 'ioredis';
import fastifyCors from '@fastify/cors';
import fastifyHelmet from '@fastify/helmet';
import fastifyRateLimit from '@fastify/rate-limit';
import fastifyWebsocket from '@fastify/websocket';
import fastifySwagger from '@fastify/swagger';
import fastifySwaggerUi from '@fastify/swagger-ui';
import fastifyCookie from '@fastify/cookie';
import fastifyMultipart from '@fastify/multipart';

import { env } from '@config/index';
import { securityConfig } from '@config/security';
import { swaggerConfig } from '@config/swagger';
import { AppError } from '@shared/errors/AppError';

export async function registerPlugins(app: FastifyInstance): Promise<void> {
  // ── Security Headers (Helmet) ────────────────────────────────────────
  await app.register(fastifyHelmet, {
    contentSecurityPolicy: securityConfig.helmet.contentSecurityPolicy
      ? {
          directives: {
            defaultSrc: ["'self'"],
            styleSrc: ["'self'", "'unsafe-inline'"],
            imgSrc: ["'self'", 'data:', 'https:'],
            scriptSrc: ["'self'"],
          },
        }
      : false,
    crossOriginEmbedderPolicy: securityConfig.helmet.crossOriginEmbedderPolicy,
  });

  // ── CORS ─────────────────────────────────────────────────────────────
  await app.register(fastifyCors, {
    origin: (origin, callback) => {
      if (!origin) {
        // Allow server-to-server requests
        callback(null, true);
        return;
      }
      if (securityConfig.cors.origins.includes(origin)) {
        callback(null, true);
      } else if (env.NODE_ENV === 'development') {
        callback(null, true); // Permissive in dev
      } else {
        callback(null, false);
      }
    },
    credentials: securityConfig.cors.credentials,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: [
      'Content-Type',
      'Authorization',
      'X-API-Key',
      'X-Request-ID',
      'X-Requested-With',
      'X-Metrics-Token',
    ],
  });

  // ── Distributed Redis-Backed Rate Limiting ──────────────────────────
  const redis = app.container.resolve<Redis>('redis');
  await app.register(fastifyRateLimit, {
    redis,
    nameSpace: `${env.REDIS_KEY_PREFIX}rl:`,
    skipOnError: false,
    max: securityConfig.rateLimit.global.max,
    timeWindow: securityConfig.rateLimit.global.timeWindow,
    keyGenerator: (request) => request.ip || 'unknown',
    errorResponseBuilder: (_request, context) =>
      new AppError({
        code: 'AUTH_RATE_LIMIT_EXCEEDED',
        message: `Too many requests. Retry after ${String(context.after)}.`,
        statusCode: 429,
      }),
  });

  // ── WebSocket Support ────────────────────────────────────────────────
  await app.register(fastifyWebsocket, {
    options: {
      maxPayload: env.WS_MAX_PAYLOAD_BYTES,
    },
  });

  // ── Cookies ─────────────────────────────────────────────────────────
  await app.register(fastifyCookie, {
    secret: env.JWT_ACCESS_SECRET, // Used for signed cookies if needed
  });

  // ── File Uploads ─────────────────────────────────────────────────────
  await app.register(fastifyMultipart, {
    limits: {
      fileSize: env.UPLOAD_MAX_FILE_SIZE_BYTES,
      files: env.UPLOAD_MAX_FILES,
    },
  });

  // ── OpenAPI / Swagger ────────────────────────────────────────────────
  if (env.SWAGGER_ENABLED) {
    await app.register(fastifySwagger, swaggerConfig);
    await app.register(fastifySwaggerUi, {
      routePrefix: env.SWAGGER_ROUTE_PREFIX,
      uiConfig: {
        docExpansion: 'list',
        deepLinking: true,
        displayRequestDuration: true,
        persistAuthorization: true,
      },
      staticCSP: true,
    });
  }
}
