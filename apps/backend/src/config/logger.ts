/**
 * Veyonix Backend — Pino Logger Configuration
 */
import type { LoggerOptions } from 'pino';
import { getActiveTraceContext } from '@/telemetry/otel';

const isDev = process.env['NODE_ENV'] === 'development';

export const loggerConfig: LoggerOptions = {
  level: process.env['LOG_LEVEL'] || (isDev ? 'debug' : 'info'),
  mixin() {
    return getActiveTraceContext();
  },
  ...(isDev && {
    transport: {
      target: 'pino-pretty',
      options: {
        colorize: true,
        translateTime: 'SYS:standard',
        ignore: 'pid,hostname',
      },
    },
  }),
  serializers: {
    req(req) {
      return {
        id: req.id,
        method: req.method,
        // Strip query strings from request logs so verification tokens, OTPs, or search PII never leak (T0G-OBS-001)
        url: typeof req.url === 'string' ? req.url.split('?', 1)[0] : req.url,
        remoteAddress: req.socket?.remoteAddress,
      };
    },
    res(res) {
      return {
        statusCode: res.statusCode,
      };
    },
    err(err: Error) {
      return {
        type: err.constructor.name,
        message: err.message,
        stack: err.stack,
      };
    },
  },
  redact: {
    paths: [
      'req.headers.authorization',
      'req.headers.cookie',
      'req.headers["x-metrics-token"]',
      'req.headers["x-api-key"]',
      'body.password',
      'body.newPassword',
      'body.currentPassword',
      'body.passwordHash',
      'body.token',
      'body.refreshToken',
      'body.deviceSecret',
      'body.enrollmentToken',
      'body.rawToken',
      'body.invitationToken',
      '*.password',
      '*.newPassword',
      '*.currentPassword',
      '*.passwordHash',
      '*.deviceSecret',
      '*.deviceSecretHash',
      '*.refreshToken',
      '*.accessToken',
      '*.enrollmentToken',
      '*.invitationToken',
      '*.verificationToken',
      '*.verificationUrl',
      '*.token',
      '*.connectionString',
      '*.DATABASE_URL',
      '*.DATABASE_RUNTIME_URL',
      '*.DATABASE_MAINTENANCE_URL',
      '*.REDIS_URL',
      '*.REDIS_PASSWORD',
      '*.smtpPass',
      '*.artifactPath',
      '*.ed25519PrivateKey',
      '*.signingKey',
    ],
    censor: '[REDACTED]',
  },
};
