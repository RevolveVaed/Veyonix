/**
 * Veyonix Backend — Security Configuration
 *
 * Centralizes CORS origins, rate limits, and Helmet options.
 */
import { env } from './index';

export const securityConfig = {
  cors: {
    origins: env.CORS_ORIGINS.split(',').map((o) => o.trim()),
    credentials: true,
  },

  rateLimit: {
    global: {
      max: env.RATE_LIMIT_MAX,
      timeWindow: env.RATE_LIMIT_WINDOW_MS,
    },
    auth: {
      max: env.RATE_LIMIT_AUTH_MAX,
      timeWindow: env.RATE_LIMIT_AUTH_WINDOW_MS,
    },
    agentEnroll: {
      max: env.RATE_LIMIT_AGENT_ENROLL_MAX,
      timeWindow: env.RATE_LIMIT_AGENT_ENROLL_WINDOW_MS,
    },
  },

  helmet: {
    contentSecurityPolicy: env.NODE_ENV === 'production' || env.NODE_ENV === 'staging',
    crossOriginEmbedderPolicy: false, // Required for Swagger UI in some browsers
  },

  cookie: {
    name: env.COOKIE_REFRESH_NAME,
    path: env.COOKIE_REFRESH_PATH,
    httpOnly: true,
    secure: env.NODE_ENV === 'production' || env.NODE_ENV === 'staging',
    sameSite: 'strict' as const,
    maxAge: env.JWT_REFRESH_TTL * 1000,
    maxAgeSeconds: env.JWT_REFRESH_TTL,
    rememberMeMaxAgeSeconds: env.JWT_REMEMBER_ME_TTL,
  },

  bcrypt: {
    saltRounds: env.BCRYPT_SALT_ROUNDS,
  },

  lockout: {
    maxFailedAttempts: env.AUTH_MAX_FAILED_ATTEMPTS,
    durationMs: env.AUTH_LOCKOUT_DURATION_MS,
  },

  token: {
    accessExpiresIn: env.JWT_ACCESS_EXPIRES_IN,
    refreshExpiresIn: env.JWT_REFRESH_EXPIRES_IN,
  },
} as const;
