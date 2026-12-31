/**
 * Veyonix Backend — Pino Logger Configuration & Secret Sanitization (T0M.30)
 */
import type { LoggerOptions } from 'pino';
import { getActiveTraceContext } from '@/telemetry/otel';
import {
  isSensitiveFieldKey,
  redactSensitiveValue,
  scrubLogString,
  scrubSecretString,
} from '@shared/security/secret-redaction';

export { isSensitiveFieldKey, redactSensitiveValue, scrubLogString, scrubSecretString };

const isDev = process.env['NODE_ENV'] === 'development';

export const loggerConfig: LoggerOptions = {
  level: process.env['LOG_LEVEL'] || (isDev ? 'debug' : 'info'),
  mixin() {
    return getActiveTraceContext();
  },
  formatters: {
    log(object) {
      return redactSensitiveValue(object) as Record<string, unknown>;
    },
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
      return redactSensitiveValue(err) as Record<string, unknown>;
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
      'body.privateKey',
      'body.privateKeyHex',
      'body.privateKeyPem',
      'body.pin',
      'body.hsmPin',
      'body.pkcs11Pin',
      'body.passphrase',
      'body.keyMaterial',
      'body.credentials',
      '*.password',
      '*.*.password',
      '*.newPassword',
      '*.currentPassword',
      '*.passwordHash',
      '*.passphrase',
      '*.*.passphrase',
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
      '*.clientSecret',
      '*.transportSecret',
      '*.credentials',
      '*.*.credentials',
      '*.providerCredentials',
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
      '*.privateKey',
      '*.*.privateKey',
      '*.private_key',
      '*.*.private_key',
      '*.privateKeyHex',
      '*.*.privateKeyHex',
      '*.privateKeyPem',
      '*.*.privateKeyPem',
      '*.privateKeyFile',
      '*.keyMaterial',
      '*.*.keyMaterial',
      '*.exportedKey',
      '*.importedKey',
      '*.wrappedKey',
      '*.pin',
      '*.*.pin',
      '*.hsmPin',
      '*.*.hsmPin',
      '*.pkcs11Pin',
      '*.*.pkcs11Pin',
      '*.userPin',
      '*.soPin',
      '*.POLICY_SIGNING_PRIVATE_KEY_HEX',
      '*.POLICY_SIGNING_PRIVATE_KEY_PEM',
      '*.POLICY_SIGNING_PRIVATE_KEY_FILE',
      '*.TRUST_ANCHOR_PRIVATE_KEY_HEX',
      '*.TRUST_ANCHOR_PRIVATE_KEY_PEM',
      '*.TRUST_ANCHOR_PRIVATE_KEY_FILE',
    ],
    censor: '[REDACTED]',
  },
};
