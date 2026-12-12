import { z } from 'zod';

const envSchema = z.object({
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

  // Database
  DATABASE_URL: z.string().min(1),
  DATABASE_POOL_MIN: z.coerce.number().int().default(2),
  DATABASE_POOL_MAX: z.coerce.number().int().default(20),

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
  OTEL_ENABLED: z.coerce.boolean().default(false),
  OTEL_SERVICE_NAME: z.string().min(1).default('veyonix-api'),
  OTEL_EXPORTER_OTLP_ENDPOINT: z.string().url().optional(),

  // Worker Runtime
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
  SMTP_SECURE: z.coerce.boolean().default(false),
  SMTP_USER: z.string().optional(),
  SMTP_PASS: z.string().optional(),

  // Agent
  AGENT_HEARTBEAT_INTERVAL_MS: z.coerce.number().int().default(30000),
  AGENT_OFFLINE_THRESHOLD_MS: z.coerce.number().int().default(120000),
  AGENT_MAX_CONNECTIONS: z.coerce.number().int().default(10000),
  AGENT_JWT_CERTIFICATE_TTL_DAYS: z.coerce.number().int().default(365),
  AGENT_AUTH_CHALLENGE_TTL_SECS: z.coerce.number().int().min(10).max(300).default(60),
  AGENT_POLICY_SYNC_INTERVAL_SECS: z.coerce.number().int().min(10).default(300),
  AGENT_TELEMETRY_FLUSH_INTERVAL_SECS: z.coerce.number().int().min(10).default(60),
  AGENT_COMMAND_DEFAULT_TTL_SECS: z.coerce.number().int().min(30).default(3600),

  // Logging
  LOG_LEVEL: z.enum(['trace', 'debug', 'info', 'warn', 'error', 'fatal']).default('info'),
  LOG_PRETTY: z.coerce.boolean().default(false),

  // Swagger
  SWAGGER_ENABLED: z.coerce.boolean().default(true),
  SWAGGER_HOST: z.string().default('localhost:3000'),
  SWAGGER_ROUTE_PREFIX: z.string().default('/docs'),

  // Feature Flags
  FEATURE_FLAG_CACHE_TTL_MS: z.coerce.number().int().default(60000),
});

export function getErrorDocsBaseUrl(
  errorDocsBaseUrl: string | undefined = env.ERROR_DOCS_BASE_URL,
  appBaseUrl: string = env.APP_BASE_URL,
): string {
  return (errorDocsBaseUrl ?? `${appBaseUrl.replace(/\/+$/, '')}/errors`).replace(/\/+$/, '');
}

function parseEnv() {
  const result = envSchema.safeParse(process.env);

  if (!result.success) {
    const formatted = result.error.format();
    console.error('\n❌ Invalid environment configuration:');
    console.error(JSON.stringify(formatted, null, 2));
    console.error('\nPlease check your .env file against .env.example\n');
    process.exit(1);
  }

  return result.data;
}

export const env = parseEnv();
export type Env = typeof env;
