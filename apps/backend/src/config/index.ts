import { z } from 'zod';
import {
  isTestOrDevKeyId,
  parseEd25519PrivateKey,
  RFC8032_TEST_PUBLIC_KEYS,
  RFC8032_TEST_SEEDS,
} from '@modules/policies/infrastructure/crypto/PolicyEnvelopeCrypto';
import { computePublicKeyFingerprint } from '@modules/policies/infrastructure/crypto/TrustBundleCrypto';

const TRUE_VALUES = new Set(['true', '1']);
const FALSE_VALUES = new Set(['false', '0']);

/**
 * Strict boolean parser for environment variables (IRA-004).
 *
 * Accepts ONLY `'true'`, `'false'`, `'1'`, `'0'` (case-insensitive, trimmed), or
 * native booleans. Rejects empty strings, `'yes'`, `'no'`, `'enabled'`, `'disabled'`,
 * and arbitrary strings so misconfigured flags can never silently flip to `true`.
 */
export function envBoolean(defaultValue: boolean) {
  return z
    .union([z.boolean(), z.string()])
    .optional()
    .transform((val, ctx) => {
      if (val === undefined) return defaultValue;
      if (typeof val === 'boolean') return val;
      const normalized = val.trim().toLowerCase();
      if (TRUE_VALUES.has(normalized)) return true;
      if (FALSE_VALUES.has(normalized)) return false;
      ctx.addIssue({
        code: 'custom',
        message: `Invalid boolean environment value '${val}'. Expected one of: true, false, 1, 0.`,
      });
      return z.NEVER;
    });
}

/**
 * Optional strict boolean parser (returns `undefined` when env var is omitted).
 */
export function optionalEnvBoolean() {
  return z
    .union([z.boolean(), z.string()])
    .optional()
    .transform((val, ctx) => {
      if (val === undefined) return undefined;
      if (typeof val === 'boolean') return val;
      const normalized = val.trim().toLowerCase();
      if (TRUE_VALUES.has(normalized)) return true;
      if (FALSE_VALUES.has(normalized)) return false;
      ctx.addIssue({
        code: 'custom',
        message: `Invalid boolean environment value '${val}'. Expected one of: true, false, 1, 0.`,
      });
      return z.NEVER;
    });
}

export const envSchema = z
  .object({
    // Application
    NODE_ENV: z.enum(['development', 'test', 'staging', 'production']).default('development'),
    APP_NAME: z.string().default('Veyonix'),
    APP_VERSION: z.string().default('0.1.0'),
    APP_PORT: z.coerce.number().int().min(1).max(65535).default(3000),
    APP_HOST: z.string().default('0.0.0.0'),
    APP_BASE_URL: z.string().url().default('http://localhost:3000'),
    ERROR_DOCS_BASE_URL: z.string().url().optional(),
    APP_CONTACT_NAME: z.string().default('Veyonix Engineering'),
    APP_CONTACT_EMAIL: z.string().email().default('engineering@veyonix.com'),
    APP_LICENSE_NAME: z.string().default('Proprietary'),
    APP_LICENSE_URL: z.string().url().optional(),
    SHUTDOWN_TIMEOUT_MS: z.coerce.number().int().min(1000).max(120000).default(10000),

    // Database (Migration Owner vs Least-Privilege Runtime & Maintenance Roles — IRA-001 / DEF-016)
    PROCESS_ROLE: z.enum(['api', 'worker', 'migration', 'test']).optional(),
    DATABASE_URL: z
      .string()
      .min(1)
      .regex(/^postgres(ql)?:\/\//i, 'DATABASE_URL must be a valid PostgreSQL connection URI')
      .optional(),
    DATABASE_RUNTIME_URL: z
      .string()
      .min(1)
      .regex(
        /^postgres(ql)?:\/\//i,
        'DATABASE_RUNTIME_URL must be a valid PostgreSQL connection URI',
      )
      .optional(),
    DATABASE_MAINTENANCE_URL: z
      .string()
      .min(1)
      .regex(
        /^postgres(ql)?:\/\//i,
        'DATABASE_MAINTENANCE_URL must be a valid PostgreSQL connection URI',
      )
      .optional(),
    RLS_ENFORCE_RUNTIME_ROLE: optionalEnvBoolean(),
    DATABASE_POOL_MIN: z.coerce.number().int().min(0).default(2),
    DATABASE_POOL_MAX: z.coerce.number().int().min(1).default(20),
    DATABASE_CONNECTION_TIMEOUT_MS: z.coerce.number().int().min(500).max(60000).default(5000),
    DATABASE_IDLE_TIMEOUT_MS: z.coerce.number().int().min(1000).max(300000).default(30000),
    DATABASE_STATEMENT_TIMEOUT_MS: z.coerce.number().int().min(1000).max(300000).default(30000),

    // Redis
    REDIS_URL: z.string().min(1).default('redis://localhost:6379'),
    REDIS_KEY_PREFIX: z.string().default('veyonix:'),
    REDIS_PASSWORD: z.string().optional(),
    REDIS_DB: z.coerce.number().int().default(0),
    REDIS_CONNECT_TIMEOUT_MS: z.coerce.number().int().min(500).default(10000),
    REDIS_COMMAND_TIMEOUT_MS: z.coerce.number().int().min(500).default(5000),
    REDIS_MAX_RETRIES_PER_REQUEST: z.coerce.number().int().min(1).default(3),
    REDIS_RETRY_BASE_DELAY_MS: z.coerce.number().int().min(50).default(200),
    REDIS_RETRY_MAX_DELAY_MS: z.coerce.number().int().min(200).default(3000),

    // JWT & Auth Security
    JWT_ACCESS_SECRET: z.string().min(32),
    JWT_REFRESH_SECRET: z.string().min(32),
    JWT_AGENT_SECRET: z.string().min(32),
    JWT_ACCESS_TTL: z.coerce.number().int().default(900),
    JWT_REFRESH_TTL: z.coerce.number().int().default(2592000),
    JWT_REMEMBER_ME_TTL: z.coerce.number().int().default(7776000),
    JWT_AGENT_TTL: z.coerce.number().int().default(3600),
    JWT_ACCESS_EXPIRES_IN: z.string().default('15m'),
    JWT_REFRESH_EXPIRES_IN: z.string().default('7d'),
    PASSWORD_RESET_TTL: z.coerce.number().int().default(3600),
    COOKIE_REFRESH_NAME: z.string().min(1).default('veyonix_refresh'),
    COOKIE_REFRESH_PATH: z.string().min(1).default('/api/v1/auth'),
    AUTH_MAX_FAILED_ATTEMPTS: z.coerce.number().int().min(1).default(5),
    AUTH_LOCKOUT_DURATION_MS: z.coerce.number().int().min(1000).default(1800000),
    BCRYPT_SALT_ROUNDS: z.coerce.number().int().min(10).max(15).default(12),
    DEVICE_REVOCATION_CACHE_TTL: z.coerce.number().int().min(60).default(86400),

    // Transport & Ingestion Limits
    WS_MAX_PAYLOAD_BYTES: z.coerce.number().int().min(1024).default(1048576),
    WS_MAX_FRAMES_PER_WINDOW: z.coerce.number().int().min(5).max(10000).default(60),
    WS_RATE_LIMIT_WINDOW_MS: z.coerce.number().int().min(1000).max(300000).default(10000),
    WS_MAX_INFLIGHT_FRAMES: z.coerce.number().int().min(1).max(100).default(8),
    WS_MAX_INVALID_FRAMES: z.coerce.number().int().min(1).max(100).default(10),
    UPLOAD_MAX_FILE_SIZE_BYTES: z.coerce.number().int().min(1024).default(52428800),
    UPLOAD_MAX_FILES: z.coerce.number().int().min(1).default(10),
    TELEMETRY_MAX_BATCH_SIZE: z.coerce.number().int().min(1).max(5000).default(500),

    // CORS & Proxy Trust
    CORS_ORIGINS: z.string().default('http://localhost:5173'),
    TRUST_PROXY: z.string().optional(),

    // Rate Limiting
    RATE_LIMIT_MAX: z.coerce.number().int().default(100),
    RATE_LIMIT_WINDOW_MS: z.coerce.number().int().default(60000),
    RATE_LIMIT_AUTH_MAX: z.coerce.number().int().default(10),
    RATE_LIMIT_AUTH_WINDOW_MS: z.coerce.number().int().default(900000),
    RATE_LIMIT_AGENT_ENROLL_MAX: z.coerce.number().int().default(5),
    RATE_LIMIT_AGENT_ENROLL_WINDOW_MS: z.coerce.number().int().default(60000),

    // Observability / Ops
    METRICS_TOKEN: z.string().min(16).optional(),
    OTEL_ENABLED: envBoolean(false),
    OTEL_SERVICE_NAME: z.string().min(1).default('veyonix-api'),
    OTEL_EXPORTER_OTLP_ENDPOINT: z.string().url().optional(),

    // Worker Runtime
    WORKER_HEALTH_HOST: z.string().default('0.0.0.0'),
    WORKER_HEALTH_PORT: z.coerce.number().int().min(1).max(65535).default(3001),
    WORKER_CONCURRENCY_POLICY_SYNC: z.coerce.number().int().min(1).default(5),
    WORKER_CONCURRENCY_AGENT: z.coerce.number().int().min(1).default(10),
    WORKER_CONCURRENCY_ANALYTICS: z.coerce.number().int().min(1).default(5),
    WORKER_CONCURRENCY_EMAIL: z.coerce.number().int().min(1).default(3),
    WORKER_CONCURRENCY_NOTIFICATIONS: z.coerce.number().int().min(1).default(5),
    WORKER_CONCURRENCY_REPORTS: z.coerce.number().int().min(1).default(2),
    WORKER_CONCURRENCY_CLEANUP: z.coerce.number().int().min(1).default(1),
    WORKER_CONCURRENCY_WEBHOOKS: z.coerce.number().int().min(1).default(5),
    TELEMETRY_DEDUP_RETENTION_DAYS: z.coerce.number().int().min(1).max(365).default(45),

    // Storage
    STORAGE_PROVIDER: z.enum(['LOCAL', 'S3', 'CLOUDFLARE_R2', 'AZURE_BLOB']).default('LOCAL'),
    STORAGE_LOCAL_PATH: z.string().default('./uploads'),
    S3_BUCKET: z.string().optional(),
    S3_REGION: z.string().optional(),
    S3_ACCESS_KEY_ID: z.string().optional(),
    S3_SECRET_ACCESS_KEY: z.string().optional(),
    S3_ENDPOINT: z.string().optional(),

    // Mail
    MAIL_PROVIDER: z.enum(['RESEND', 'SES', 'SMTP', 'SENDGRID']).default('SMTP'),
    MAIL_FROM_NAME: z.string().default('Veyonix'),
    MAIL_FROM_ADDRESS: z.string().email().default('noreply@veyonix.com'),
    RESEND_API_KEY: z.string().optional(),
    SMTP_HOST: z.string().default('localhost'),
    SMTP_PORT: z.coerce.number().int().default(1025),
    SMTP_SECURE: envBoolean(false),
    SMTP_USER: z.string().optional(),
    SMTP_PASS: z.string().optional(),

    // Policy Signing (VEYONIX-T0M.8 / T0M.30 / T0M.31 — separate trust domain from device auth & release signing)
    POLICY_SIGNING_PROVIDER: z
      .enum(['LOCAL_DEV_ENV', 'PKCS11_HSM', 'AWS_KMS', 'GCP_CLOUD_KMS'])
      .optional(),
    POLICY_SIGNING_KEY_ID: z
      .string()
      .regex(/^[A-Za-z0-9._-]{1,128}$/, 'POLICY_SIGNING_KEY_ID must match ^[A-Za-z0-9._-]{1,128}$')
      .optional(),
    POLICY_SIGNING_EXTERNAL_KEY_REF: z.string().min(1).max(512).optional(),
    POLICY_SIGNING_PRIVATE_KEY_HEX: z
      .string()
      .regex(/^[0-9a-fA-F]{64}$/, 'POLICY_SIGNING_PRIVATE_KEY_HEX must be 64 hex characters')
      .optional(),
    POLICY_SIGNING_PRIVATE_KEY_PEM: z.string().min(32).optional(),
    POLICY_SIGNING_PRIVATE_KEY_FILE: z.string().min(1).optional(),
    POLICY_SIGNING_REVOKED_KEY_IDS: z.string().optional(),
    POLICY_SIGNING_REQUIRED: envBoolean(false),
    SIGNING_PROVIDER_TIMEOUT_MS: z.coerce.number().int().min(100).max(30000).default(5000),
    SIGNING_REVOCATION_MAX_STALENESS_MS: z.coerce
      .number()
      .int()
      .min(1000)
      .max(300000)
      .default(15000),

    // Trust Anchor Signing (VEYONIX-T0M.9 / T0M.30 / T0M.31 — strictly separate root trust domain for VEYONIX-TRUST-BUNDLE-V1)
    TRUST_ANCHOR_PROVIDER: z.enum(['LOCAL_DEV_ENV', 'OFFLINE_CEREMONY', 'PKCS11_HSM']).optional(),
    TRUST_ANCHOR_KEY_ID: z
      .string()
      .regex(/^[A-Za-z0-9._-]{1,128}$/, 'TRUST_ANCHOR_KEY_ID must match ^[A-Za-z0-9._-]{1,128}$')
      .optional(),
    TRUST_ANCHOR_EXTERNAL_KEY_REF: z.string().min(1).max(512).optional(),
    TRUST_ANCHOR_PUBLIC_KEY_HEX: z
      .string()
      .regex(/^[0-9a-fA-F]{64}$/, 'TRUST_ANCHOR_PUBLIC_KEY_HEX must be 64 hex characters')
      .optional(),
    TRUST_ANCHOR_PRIVATE_KEY_HEX: z
      .string()
      .regex(/^[0-9a-fA-F]{64}$/, 'TRUST_ANCHOR_PRIVATE_KEY_HEX must be 64 hex characters')
      .optional(),
    TRUST_ANCHOR_PRIVATE_KEY_PEM: z.string().min(32).optional(),
    TRUST_ANCHOR_PRIVATE_KEY_FILE: z.string().min(1).optional(),
    TRUST_ANCHOR_REVOKED_KEY_IDS: z.string().optional(),

    // Agent
    AGENT_HEARTBEAT_INTERVAL_MS: z.coerce.number().int().default(30000),
    AGENT_OFFLINE_THRESHOLD_MS: z.coerce.number().int().default(120000),
    HEARTBEAT_HEALTHY_MINUTES: z.coerce.number().int().min(1).max(1440).default(5),
    HEARTBEAT_DEGRADED_MINUTES: z.coerce.number().int().min(2).max(10080).default(15),
    AGENT_MAX_CONNECTIONS: z.coerce.number().int().default(10000),
    AGENT_JWT_CERTIFICATE_TTL_DAYS: z.coerce.number().int().default(365),
    AGENT_AUTH_CHALLENGE_TTL_SECS: z.coerce.number().int().min(10).max(300).default(60),
    AGENT_POLICY_SYNC_INTERVAL_SECS: z.coerce.number().int().min(10).default(300),
    AGENT_TELEMETRY_FLUSH_INTERVAL_SECS: z.coerce.number().int().min(10).default(60),
    AGENT_COMMAND_DEFAULT_TTL_SECS: z.coerce.number().int().min(30).default(3600),

    // Logging
    LOG_LEVEL: z.enum(['trace', 'debug', 'info', 'warn', 'error', 'fatal']).default('info'),
    LOG_PRETTY: envBoolean(false),

    // Swagger (fail-closed in production/staging unless explicitly enabled)
    SWAGGER_ENABLED: optionalEnvBoolean(),
    SWAGGER_HOST: z.string().default('localhost:3000'),
    SWAGGER_ROUTE_PREFIX: z.string().default('/docs'),

    // Feature Flags
    FEATURE_FLAG_CACHE_TTL_MS: z.coerce.number().int().default(60000),
  })
  .superRefine((parsed, ctx) => {
    const extractPgUser = (rawUrl?: string): string | null => {
      if (!rawUrl) return null;
      try {
        const u = new URL(rawUrl);
        return u.username ? decodeURIComponent(u.username) : null;
      } catch {
        return null;
      }
    };

    if (!parsed.DATABASE_RUNTIME_URL && !parsed.DATABASE_URL) {
      ctx.addIssue({
        code: 'custom',
        path: ['DATABASE_RUNTIME_URL'],
        message: 'At least one of DATABASE_RUNTIME_URL or DATABASE_URL must be configured.',
      });
    }

    const isProdLike = parsed.NODE_ENV === 'production' || parsed.NODE_ENV === 'staging';
    const isRuntimeProcess = parsed.PROCESS_ROLE === 'api' || parsed.PROCESS_ROLE === 'worker';

    if (isProdLike && isRuntimeProcess) {
      if (!parsed.DATABASE_RUNTIME_URL) {
        ctx.addIssue({
          code: 'custom',
          path: ['DATABASE_RUNTIME_URL'],
          message: `PROCESS_ROLE=${parsed.PROCESS_ROLE} in ${parsed.NODE_ENV} requires DATABASE_RUNTIME_URL (refusing fallback to migration-owner credentials).`,
        });
      }
      if (parsed.DATABASE_URL) {
        ctx.addIssue({
          code: 'custom',
          path: ['DATABASE_URL'],
          message: `DEF-016: Migration-owner DATABASE_URL must NOT be injected into runtime PROCESS_ROLE=${parsed.PROCESS_ROLE} in ${parsed.NODE_ENV}.`,
        });
      }
      const rtUser = extractPgUser(parsed.DATABASE_RUNTIME_URL);
      const maintUser = extractPgUser(parsed.DATABASE_MAINTENANCE_URL);
      if (rtUser && maintUser && rtUser === maintUser) {
        ctx.addIssue({
          code: 'custom',
          path: ['DATABASE_MAINTENANCE_URL'],
          message: `DATABASE_MAINTENANCE_URL must use a separate database role from DATABASE_RUNTIME_URL (both use '${rtUser}').`,
        });
      }
    }

    if (parsed.HEARTBEAT_DEGRADED_MINUTES <= parsed.HEARTBEAT_HEALTHY_MINUTES) {
      ctx.addIssue({
        code: 'custom',
        path: ['HEARTBEAT_DEGRADED_MINUTES'],
        message:
          'HEARTBEAT_DEGRADED_MINUTES must be strictly greater than HEARTBEAT_HEALTHY_MINUTES.',
      });
    }

    if (parsed.PROCESS_ROLE === 'migration' && !parsed.DATABASE_URL) {
      ctx.addIssue({
        code: 'custom',
        path: ['DATABASE_URL'],
        message: 'PROCESS_ROLE=migration requires DATABASE_URL.',
      });
    }

    // Policy Signing Configuration Validation (T0M.8 / T0M.30 — fail-closed custody guardrails)
    const policyKeySources = [
      parsed.POLICY_SIGNING_PRIVATE_KEY_HEX,
      parsed.POLICY_SIGNING_PRIVATE_KEY_PEM,
      parsed.POLICY_SIGNING_PRIVATE_KEY_FILE,
    ].filter((v) => Boolean(v && v.trim().length > 0));
    const policyExternalProvider =
      parsed.POLICY_SIGNING_PROVIDER !== undefined &&
      parsed.POLICY_SIGNING_PROVIDER !== 'LOCAL_DEV_ENV';

    if (policyKeySources.length > 1) {
      ctx.addIssue({
        code: 'custom',
        path: ['POLICY_SIGNING_KEY_ID'],
        message: 'Configure at most one policy signing key source (HEX, PEM, or FILE) at a time.',
      });
    }
    if (policyExternalProvider) {
      if (policyKeySources.length > 0) {
        ctx.addIssue({
          code: 'custom',
          path: ['POLICY_SIGNING_PROVIDER'],
          message: `POLICY_SIGNING_PROVIDER=${parsed.POLICY_SIGNING_PROVIDER} must NOT be combined with local private key material (HEX, PEM, or FILE).`,
        });
      }
      if (!parsed.POLICY_SIGNING_KEY_ID) {
        ctx.addIssue({
          code: 'custom',
          path: ['POLICY_SIGNING_KEY_ID'],
          message: `POLICY_SIGNING_PROVIDER=${parsed.POLICY_SIGNING_PROVIDER} requires POLICY_SIGNING_KEY_ID.`,
        });
      }
    } else if (
      parsed.POLICY_SIGNING_PROVIDER === 'LOCAL_DEV_ENV' ||
      Boolean(parsed.POLICY_SIGNING_KEY_ID) ||
      policyKeySources.length > 0
    ) {
      if (Boolean(parsed.POLICY_SIGNING_KEY_ID) !== (policyKeySources.length === 1)) {
        ctx.addIssue({
          code: 'custom',
          path: ['POLICY_SIGNING_KEY_ID'],
          message:
            'POLICY_SIGNING_KEY_ID and exactly one policy signing key source must be configured together.',
        });
      }
    }
    if (parsed.POLICY_SIGNING_KEY_ID && parsed.POLICY_SIGNING_REVOKED_KEY_IDS) {
      const revokedSet = new Set(
        parsed.POLICY_SIGNING_REVOKED_KEY_IDS.split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      );
      if (revokedSet.has(parsed.POLICY_SIGNING_KEY_ID)) {
        ctx.addIssue({
          code: 'custom',
          path: ['POLICY_SIGNING_KEY_ID'],
          message: `Active POLICY_SIGNING_KEY_ID '${parsed.POLICY_SIGNING_KEY_ID}' is listed in POLICY_SIGNING_REVOKED_KEY_IDS.`,
        });
      }
    }

    // Trust Anchor Configuration Validation (T0M.9 / T0M.30 — offline ceremony & strict role separation)
    const trustAnchorPrivateSources = [
      parsed.TRUST_ANCHOR_PRIVATE_KEY_HEX,
      parsed.TRUST_ANCHOR_PRIVATE_KEY_PEM,
      parsed.TRUST_ANCHOR_PRIVATE_KEY_FILE,
    ].filter((v) => Boolean(v && v.trim().length > 0));
    const trustAnchorPublicOnly =
      parsed.TRUST_ANCHOR_PROVIDER === 'OFFLINE_CEREMONY' ||
      (Boolean(parsed.TRUST_ANCHOR_PUBLIC_KEY_HEX) && parsed.TRUST_ANCHOR_PROVIDER === undefined);
    const trustAnchorExternalHsm = parsed.TRUST_ANCHOR_PROVIDER === 'PKCS11_HSM';

    if (trustAnchorPrivateSources.length > 1) {
      ctx.addIssue({
        code: 'custom',
        path: ['TRUST_ANCHOR_KEY_ID'],
        message: 'Configure at most one trust anchor key source (HEX, PEM, or FILE) at a time.',
      });
    }
    if (trustAnchorPublicOnly) {
      if (trustAnchorPrivateSources.length > 0) {
        ctx.addIssue({
          code: 'custom',
          path: ['TRUST_ANCHOR_PROVIDER'],
          message:
            'OFFLINE_CEREMONY trust anchor configuration prohibits online private key material (HEX, PEM, or FILE).',
        });
      }
      if (!parsed.TRUST_ANCHOR_KEY_ID || !parsed.TRUST_ANCHOR_PUBLIC_KEY_HEX) {
        ctx.addIssue({
          code: 'custom',
          path: ['TRUST_ANCHOR_PUBLIC_KEY_HEX'],
          message:
            'OFFLINE_CEREMONY trust anchor requires both TRUST_ANCHOR_KEY_ID and TRUST_ANCHOR_PUBLIC_KEY_HEX.',
        });
      }
    } else if (trustAnchorExternalHsm) {
      if (trustAnchorPrivateSources.length > 0 || parsed.TRUST_ANCHOR_PUBLIC_KEY_HEX) {
        ctx.addIssue({
          code: 'custom',
          path: ['TRUST_ANCHOR_PROVIDER'],
          message:
            'TRUST_ANCHOR_PROVIDER=PKCS11_HSM must not be combined with raw local key env variables.',
        });
      }
      if (!parsed.TRUST_ANCHOR_KEY_ID) {
        ctx.addIssue({
          code: 'custom',
          path: ['TRUST_ANCHOR_KEY_ID'],
          message: 'TRUST_ANCHOR_PROVIDER=PKCS11_HSM requires TRUST_ANCHOR_KEY_ID.',
        });
      }
    } else if (
      parsed.TRUST_ANCHOR_PROVIDER === 'LOCAL_DEV_ENV' ||
      Boolean(parsed.TRUST_ANCHOR_KEY_ID) ||
      trustAnchorPrivateSources.length > 0 ||
      Boolean(parsed.TRUST_ANCHOR_PUBLIC_KEY_HEX)
    ) {
      if (parsed.TRUST_ANCHOR_PUBLIC_KEY_HEX && trustAnchorPrivateSources.length > 0) {
        ctx.addIssue({
          code: 'custom',
          path: ['TRUST_ANCHOR_PUBLIC_KEY_HEX'],
          message:
            'TRUST_ANCHOR_PUBLIC_KEY_HEX cannot be combined with local private key material.',
        });
      }
      if (Boolean(parsed.TRUST_ANCHOR_KEY_ID) !== (trustAnchorPrivateSources.length === 1)) {
        ctx.addIssue({
          code: 'custom',
          path: ['TRUST_ANCHOR_KEY_ID'],
          message:
            'TRUST_ANCHOR_KEY_ID and exactly one trust anchor key source must be configured together.',
        });
      }
    }
    if (parsed.TRUST_ANCHOR_KEY_ID && parsed.TRUST_ANCHOR_REVOKED_KEY_IDS) {
      const revokedRootSet = new Set(
        parsed.TRUST_ANCHOR_REVOKED_KEY_IDS.split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      );
      if (revokedRootSet.has(parsed.TRUST_ANCHOR_KEY_ID)) {
        ctx.addIssue({
          code: 'custom',
          path: ['TRUST_ANCHOR_KEY_ID'],
          message: `Active TRUST_ANCHOR_KEY_ID '${parsed.TRUST_ANCHOR_KEY_ID}' is listed in TRUST_ANCHOR_REVOKED_KEY_IDS.`,
        });
      }
    }
    if (
      parsed.TRUST_ANCHOR_KEY_ID &&
      parsed.POLICY_SIGNING_KEY_ID &&
      parsed.TRUST_ANCHOR_KEY_ID === parsed.POLICY_SIGNING_KEY_ID
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['TRUST_ANCHOR_KEY_ID'],
        message: 'TRUST_ANCHOR_KEY_ID must be distinct from POLICY_SIGNING_KEY_ID.',
      });
    }
    if (
      parsed.TRUST_ANCHOR_PRIVATE_KEY_HEX &&
      parsed.POLICY_SIGNING_PRIVATE_KEY_HEX &&
      parsed.TRUST_ANCHOR_PRIVATE_KEY_HEX.toLowerCase() ===
        parsed.POLICY_SIGNING_PRIVATE_KEY_HEX.toLowerCase()
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['TRUST_ANCHOR_PRIVATE_KEY_HEX'],
        message:
          'TRUST_ANCHOR_PRIVATE_KEY_HEX must be cryptographically distinct from POLICY_SIGNING_PRIVATE_KEY_HEX.',
      });
    }

    // Cross-format Ed25519 public-key fingerprint separation between POLICY_SIGNING and TRUST_ANCHOR
    const deriveFingerprintSafe = (input?: string): string | null => {
      if (!input || !input.trim()) return null;
      try {
        return parseEd25519PrivateKey(input).keyFingerprint;
      } catch {
        return null;
      }
    };
    const policyDerivedFp =
      deriveFingerprintSafe(parsed.POLICY_SIGNING_PRIVATE_KEY_HEX) ??
      deriveFingerprintSafe(parsed.POLICY_SIGNING_PRIVATE_KEY_PEM);
    const trustDerivedFp = parsed.TRUST_ANCHOR_PUBLIC_KEY_HEX
      ? computePublicKeyFingerprint(parsed.TRUST_ANCHOR_PUBLIC_KEY_HEX)
      : (deriveFingerprintSafe(parsed.TRUST_ANCHOR_PRIVATE_KEY_HEX) ??
        deriveFingerprintSafe(parsed.TRUST_ANCHOR_PRIVATE_KEY_PEM));
    if (policyDerivedFp && trustDerivedFp && policyDerivedFp === trustDerivedFp) {
      ctx.addIssue({
        code: 'custom',
        path: ['TRUST_ANCHOR_KEY_ID'],
        message:
          'TRUST_ANCHOR and POLICY_SIGNING keys must be cryptographically distinct (identical Ed25519 public key fingerprint detected).',
      });
    }

    if (!isProdLike) {
      return;
    }

    // T0M.30 Phase B1: Production & staging prohibit LOCAL_DEV_ENV and raw env/file private-key signing
    if (parsed.POLICY_SIGNING_PROVIDER === 'LOCAL_DEV_ENV' || policyKeySources.length > 0) {
      ctx.addIssue({
        code: 'custom',
        path: ['POLICY_SIGNING_PROVIDER'],
        message: `Refusing to start in ${parsed.NODE_ENV} with LOCAL_DEV_ENV or raw private-key policy signing material; configure an external HSM/KMS custody provider or leave unset to fail closed.`,
      });
    }
    if (parsed.TRUST_ANCHOR_PROVIDER === 'LOCAL_DEV_ENV' || trustAnchorPrivateSources.length > 0) {
      ctx.addIssue({
        code: 'custom',
        path: ['TRUST_ANCHOR_PROVIDER'],
        message: `Refusing to start in ${parsed.NODE_ENV} with LOCAL_DEV_ENV or online private-key trust anchor material; use TRUST_ANCHOR_PROVIDER=OFFLINE_CEREMONY with TRUST_ANCHOR_PUBLIC_KEY_HEX.`,
      });
    }

    // T0M.30 Phase B2: Canonical development/test key identifier rejection (blocks dev-* and test-*)
    if (parsed.TRUST_ANCHOR_KEY_ID && isTestOrDevKeyId(parsed.TRUST_ANCHOR_KEY_ID)) {
      ctx.addIssue({
        code: 'custom',
        path: ['TRUST_ANCHOR_KEY_ID'],
        message: `Refusing to start in ${parsed.NODE_ENV} with development/test-only TRUST_ANCHOR_KEY_ID '${parsed.TRUST_ANCHOR_KEY_ID}'.`,
      });
    }

    if (parsed.POLICY_SIGNING_KEY_ID && isTestOrDevKeyId(parsed.POLICY_SIGNING_KEY_ID)) {
      ctx.addIssue({
        code: 'custom',
        path: ['POLICY_SIGNING_KEY_ID'],
        message: `Refusing to start in ${parsed.NODE_ENV} with development/test-only POLICY_SIGNING_KEY_ID '${parsed.POLICY_SIGNING_KEY_ID}'.`,
      });
    }

    if (
      parsed.POLICY_SIGNING_PRIVATE_KEY_HEX &&
      RFC8032_TEST_SEEDS.has(parsed.POLICY_SIGNING_PRIVATE_KEY_HEX.toLowerCase())
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['POLICY_SIGNING_PRIVATE_KEY_HEX'],
        message: `Refusing to start in ${parsed.NODE_ENV} with an RFC 8032 test seed in POLICY_SIGNING_PRIVATE_KEY_HEX.`,
      });
    }
    if (
      parsed.TRUST_ANCHOR_PRIVATE_KEY_HEX &&
      RFC8032_TEST_SEEDS.has(parsed.TRUST_ANCHOR_PRIVATE_KEY_HEX.toLowerCase())
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['TRUST_ANCHOR_PRIVATE_KEY_HEX'],
        message: `Refusing to start in ${parsed.NODE_ENV} with an RFC 8032 test seed in TRUST_ANCHOR_PRIVATE_KEY_HEX.`,
      });
    }
    if (
      parsed.TRUST_ANCHOR_PUBLIC_KEY_HEX &&
      RFC8032_TEST_PUBLIC_KEYS.has(parsed.TRUST_ANCHOR_PUBLIC_KEY_HEX.toLowerCase())
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['TRUST_ANCHOR_PUBLIC_KEY_HEX'],
        message: `Refusing to start in ${parsed.NODE_ENV} with an RFC 8032 test public key in TRUST_ANCHOR_PUBLIC_KEY_HEX.`,
      });
    }

    const forbiddenDevCredentials = [
      'veyonix_dev_password',
      'veyonix_runtime_dev_password',
      'veyonix_maintenance_dev_password',
      'veyonix_redis_dev_password',
      'CHANGE_ME_OWNER_PASSWORD',
      'CHANGE_ME_RUNTIME_PASSWORD',
      'CHANGE_ME_MAINTENANCE_PASSWORD',
      'CHANGE_ME_REDIS_PASSWORD',
    ];

    const secretFields: Array<[keyof typeof parsed, string | undefined]> = [
      ['DATABASE_URL', parsed.DATABASE_URL],
      ['DATABASE_RUNTIME_URL', parsed.DATABASE_RUNTIME_URL],
      ['DATABASE_MAINTENANCE_URL', parsed.DATABASE_MAINTENANCE_URL],
      ['REDIS_URL', parsed.REDIS_URL],
      ['REDIS_PASSWORD', parsed.REDIS_PASSWORD],
    ];

    for (const [field, value] of secretFields) {
      if (!value) continue;
      for (const forbidden of forbiddenDevCredentials) {
        if (value.includes(forbidden)) {
          ctx.addIssue({
            code: 'custom',
            path: [field],
            message: `Refusing to start in ${parsed.NODE_ENV} with development placeholder credential in ${String(field)}.`,
          });
          break;
        }
      }
    }
  })
  .transform((parsed) => {
    const isProdLike = parsed.NODE_ENV === 'production' || parsed.NODE_ENV === 'staging';
    return {
      ...parsed,
      SWAGGER_ENABLED: parsed.SWAGGER_ENABLED ?? !isProdLike,
      RLS_ENFORCE_RUNTIME_ROLE:
        parsed.RLS_ENFORCE_RUNTIME_ROLE ?? (isProdLike || Boolean(parsed.DATABASE_RUNTIME_URL)),
    };
  });

export function getErrorDocsBaseUrl(
  errorDocsBaseUrl: string | undefined = env.ERROR_DOCS_BASE_URL,
  appBaseUrl: string = env.APP_BASE_URL,
): string {
  return (errorDocsBaseUrl ?? `${appBaseUrl.replace(/\/+$/, '')}/errors`).replace(/\/+$/, '');
}

export function parseEnvFromRecord(raw: Record<string, string | undefined>) {
  return envSchema.safeParse(raw);
}

function parseEnv() {
  const result = parseEnvFromRecord(process.env);

  if (!result.success) {
    const formatted = z.treeifyError(result.error);
    console.error('\n❌ Invalid environment configuration:');
    console.error(JSON.stringify(formatted, null, 2));
    console.error('\nPlease check your .env file against .env.example\n');
    process.exit(1);
  }

  return result.data;
}

export const env = parseEnv();
export type Env = typeof env;
