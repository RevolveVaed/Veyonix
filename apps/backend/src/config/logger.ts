/**
 * Veyonix Backend — Pino Logger Configuration
 */
import type { LoggerOptions } from 'pino';
import { getActiveTraceContext } from '@/telemetry/otel';

const isDev = process.env['NODE_ENV'] === 'development';

function scrubLogString(value: string | undefined): string | undefined {
  if (!value) return value;
  return value
    .replace(
      /\b(postgres(?:ql)?|rediss?|mongodb(?:\+srv)?|mysql|amqps?):\/\/[^\s"'<>]+/gi,
      '[REDACTED_URI]',
    )
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi, '$1 [REDACTED]')
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_JWT]')
    .replace(/\b(token|password|secret|apikey|api_key)=([^\s&'"]+)/gi, '$1=[REDACTED]');
}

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
        message: scrubLogString(err.message),
        stack: scrubLogString(err.stack),
      };
    },
  },
  redact: {
    paths: [
      'req.headers.authorization',
      'req.headers.cookie',
      'req.headers["x-metrics-token"]',
      'req.headers["x-api-key"]',
      'req.headers["x-device-signature"]',
      'headers.authorization',
      'headers.cookie',
      'headers["x-device-signature"]',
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
      '*.*.password',
      '*.newPassword',
      '*.currentPassword',
      '*.passwordHash',
      '*.deviceSecret',
      '*.deviceSecretHash',
      '*.refreshToken',
      '*.*.refreshToken',
      '*.accessToken',
      '*.*.accessToken',
      '*.enrollmentToken',
      '*.invitationToken',
      '*.verificationToken',
      '*.verificationUrl',
      '*.token',
      '*.*.token',
      '*.secret',
      '*.*.secret',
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
