import type { FastifyError, FastifyReply, FastifyRequest } from 'fastify';
import type { ZodError } from 'zod';

import { AppError } from '@shared/errors/AppError';
import { env, getErrorDocsBaseUrl } from '@config/index';
import { redactSensitiveValue, scrubSecretString } from '@shared/security/secret-redaction';

const SENSITIVE_SIGNING_ERROR_PREFIXES = [
  'SIGNING_PROVIDER_',
  'SIGNING_REVOCATION_',
  'POLICY_SIGNING_',
  'TRUST_BUNDLE_SIGNING_',
];

function isProtectedSigningError(code: string): boolean {
  return (
    code === 'OFFLINE_SIGNING_REQUIRED' ||
    SENSITIVE_SIGNING_ERROR_PREFIXES.some((prefix) => code.startsWith(prefix))
  );
}

function getSafePublicSigningMessage(code: string): string {
  switch (code) {
    case 'OFFLINE_SIGNING_REQUIRED':
      return 'Trust Anchor signing requires an offline air-gapped ceremony; online signing is prohibited.';
    case 'SIGNING_PROVIDER_TIMEOUT':
      return 'Signing provider operation timed out; refusing unsigned operation and local fallback.';
    case 'SIGNING_PROVIDER_CANCELLED':
      return 'Signing operation cancelled by caller.';
    case 'SIGNING_PROVIDER_CLOSED':
      return 'Signing provider is shutting down; refusing unsigned operation.';
    case 'SIGNING_PROVIDER_SELF_VERIFICATION_FAILED':
      return 'External signing service failed cryptographic verification; refusing unsigned delivery.';
    case 'SIGNING_PROVIDER_KEY_REVOKED':
      return 'Signing key is revoked; refusing unsigned operation.';
    case 'SIGNING_REVOCATION_STATE_UNVERIFIED':
      return 'Unable to verify authoritative signing-key revocation state; refusing signing operation.';
    case 'SIGNING_PROVIDER_KEY_MISMATCH':
    case 'SIGNING_PROVIDER_KEY_POLICY_VIOLATION':
      return 'Signing provider key validation failed; refusing unsigned operation.';
    case 'POLICY_SIGNING_UNAVAILABLE':
      return 'Policy signing service is unavailable; refusing unsigned delivery.';
    case 'TRUST_BUNDLE_SIGNING_UNAVAILABLE':
      return 'Trust bundle signing service is unavailable; refusing unsigned trust distribution.';
    default:
      return 'Signing provider is temporarily unavailable; refusing unsigned operation and local fallback.';
  }
}

/**
 * Global Fastify Error Handler
 *
 * Converts all errors to RFC 7807 Problem Details + consistent `{ success: false, error }` envelope.
 * Distinguishes between:
 * - AppError (all unified domain & operational errors): returns exact HTTP 4xx/5xx status
 * - ZodError: 422 validation failures
 * - Fastify native errors (400, 404, 405, 429, etc.)
 * - Unknown errors: generic 500, details hidden in production
 */
export function errorHandler(
  error: FastifyError | Error,
  request: FastifyRequest,
  reply: FastifyReply,
): void {
  const requestId = request.id;
  const baseUrl = getErrorDocsBaseUrl();
  // T0K-BE-010: Strip query string from RFC 7807 `instance` so tokens/PII are never echoed or logged
  const safeInstance =
    typeof request.url === 'string' ? (request.url.split('?', 1)[0] ?? request.url) : request.url;

  // ── Operational & Domain AppError ──────────────────────────────────
  if (error instanceof AppError) {
    const protectedSigning5xx = error.statusCode >= 500 && isProtectedSigningError(error.code);
    const safeMessage = protectedSigning5xx
      ? getSafePublicSigningMessage(error.code)
      : (scrubSecretString(error.message) ?? 'Request failed.');
    const safeDetails = protectedSigning5xx
      ? undefined
      : (redactSensitiveValue(error.details) as typeof error.details);

    request.log.warn(
      { err: error, requestId, code: error.code, statusCode: error.statusCode },
      `[${error.code}] ${safeMessage}`,
    );
    void reply.status(error.statusCode).send({
      success: false,
      error: {
        code: error.code,
        message: safeMessage,
        ...(safeDetails ? { details: safeDetails } : {}),
      },
      type: `${baseUrl}/${error.code.toLowerCase().replace(/_/g, '-')}`,
      title: error.name,
      status: error.statusCode,
      detail: safeMessage,
      instance: safeInstance,
      ...(safeDetails !== undefined ? { errors: safeDetails } : {}),
      requestId,
    });
    return;
  }

  // ── Zod Validation Error ──────────────────────────────────────────
  if (isZodError(error)) {
    const details = error.issues.map((issue) => ({
      field: issue.path.join('.'),
      message: issue.message,
      code: issue.code,
    }));
    void reply.status(422).send({
      success: false,
      error: {
        code: 'VALIDATION_ERROR',
        message: 'One or more fields failed validation.',
        details,
      },
      type: `${baseUrl}/validation-error`,
      title: 'Validation Error',
      status: 422,
      detail: 'One or more fields failed validation.',
      instance: safeInstance,
      errors: details,
      requestId,
    });
    return;
  }

  // ── Fastify native errors (400, 404, 405, 429, etc.) ──────────────
  const fastifyError = error as FastifyError;
  if (fastifyError.statusCode && fastifyError.statusCode < 500) {
    const code = fastifyError.code ?? 'REQUEST_ERROR';
    const safeFastifyMessage = scrubSecretString(error.message) ?? 'Request error.';
    void reply.status(fastifyError.statusCode).send({
      success: false,
      error: {
        code,
        message: safeFastifyMessage,
      },
      type: `${baseUrl}/request-error`,
      title: 'Request Error',
      status: fastifyError.statusCode,
      detail: safeFastifyMessage,
      instance: safeInstance,
      requestId,
    });
    return;
  }

  // ── Prisma Known Request Errors (P2002, P2025, P2003) ─────────────
  const prismaError = asPrismaKnownRequestError(error);
  if (prismaError) {
    if (prismaError.code === 'P2002') {
      request.log.warn(
        { err: error, requestId, prismaCode: 'P2002' },
        'Unique constraint conflict',
      );
      void reply.status(409).send({
        success: false,
        error: {
          code: 'CONFLICT',
          message: 'A resource with the provided unique identifier already exists.',
        },
        type: `${baseUrl}/conflict`,
        title: 'Conflict',
        status: 409,
        detail: 'A resource with the provided unique identifier already exists.',
        instance: safeInstance,
        requestId,
      });
      return;
    }
    if (prismaError.code === 'P2025') {
      request.log.warn(
        { err: error, requestId, prismaCode: 'P2025' },
        'Requested record not found',
      );
      void reply.status(404).send({
        success: false,
        error: {
          code: 'NOT_FOUND',
          message: 'The requested resource was not found.',
        },
        type: `${baseUrl}/not-found`,
        title: 'Not Found',
        status: 404,
        detail: 'The requested resource was not found.',
        instance: safeInstance,
        requestId,
      });
      return;
    }
    if (prismaError.code === 'P2003') {
      request.log.warn(
        { err: error, requestId, prismaCode: 'P2003' },
        'Foreign key constraint violation',
      );
      void reply.status(400).send({
        success: false,
        error: {
          code: 'INVALID_REFERENCE',
          message: 'A referenced resource does not exist or is invalid.',
        },
        type: `${baseUrl}/invalid-reference`,
        title: 'Bad Request',
        status: 400,
        detail: 'A referenced resource does not exist or is invalid.',
        instance: safeInstance,
        requestId,
      });
      return;
    }
  }

  // ── PostgreSQL RLS / Privilege / Cross-Tenant Trigger Violations (SQLSTATE 42501) ──
  if (isPostgresPrivilegeOrRlsViolation(error)) {
    request.log.warn(
      { err: error, requestId, sqlstate: '42501' },
      'Database tenant/RLS policy rejected operation',
    );
    void reply.status(403).send({
      success: false,
      error: {
        code: 'FORBIDDEN',
        message: 'Access denied by tenant isolation policy.',
      },
      type: `${baseUrl}/forbidden`,
      title: 'Forbidden',
      status: 403,
      detail: 'Access denied by tenant isolation policy.',
      instance: safeInstance,
      requestId,
    });
    return;
  }

  // ── Fail-Closed Infrastructure Availability Errors (PostgreSQL / Redis outage) ──
  if (isPostgresConnectivityError(error)) {
    request.log.error(
      { err: error, requestId },
      'Critical backing infrastructure (PostgreSQL) unavailable — returning 503',
    );
    void reply.status(503).send({
      success: false,
      error: {
        code: 'SERVICE_UNAVAILABLE',
        message: 'Database service is temporarily unavailable.',
      },
      type: `${baseUrl}/service-unavailable`,
      title: 'Service Unavailable',
      status: 503,
      detail: 'Database service is temporarily unavailable.',
      instance: safeInstance,
      requestId,
    });
    return;
  }

  if (isRedisConnectivityError(error)) {
    request.log.error(
      { err: error, requestId },
      'Critical backing infrastructure (Redis) unavailable — failing closed with 503',
    );
    void reply.status(503).send({
      success: false,
      error: {
        code: 'SERVICE_UNAVAILABLE',
        message: 'Critical security infrastructure is temporarily unavailable.',
      },
      type: `${baseUrl}/service-unavailable`,
      title: 'Service Unavailable',
      status: 503,
      detail: 'Critical security infrastructure is temporarily unavailable.',
      instance: safeInstance,
      requestId,
    });
    return;
  }

  // ── Unexpected errors (500) ──────────────────────────────────────
  const hideInternalDetails = env.NODE_ENV === 'production' || env.NODE_ENV === 'staging';
  const safeInternalMessage = scrubSecretString(error.message) ?? 'An unexpected error occurred.';
  const safeStack = scrubSecretString(error.stack);
  request.log.error({ err: error, requestId }, 'Unhandled error');
  void reply.status(500).send({
    success: false,
    error: {
      code: 'INTERNAL_SERVER_ERROR',
      message: hideInternalDetails
        ? 'An unexpected error occurred. Our team has been notified.'
        : safeInternalMessage,
    },
    type: `${baseUrl}/internal-server-error`,
    title: 'Internal Server Error',
    status: 500,
    detail: hideInternalDetails
      ? 'An unexpected error occurred. Our team has been notified.'
      : safeInternalMessage,
    instance: safeInstance,
    requestId,
    ...(!hideInternalDetails && safeStack ? { stack: safeStack } : {}),
  });
}

function asPrismaKnownRequestError(error: unknown): { code: string; name: string } | null {
  if (
    typeof error === 'object' &&
    error !== null &&
    'code' in error &&
    typeof (error as { code?: unknown }).code === 'string' &&
    'name' in error &&
    (error as { name?: unknown }).name === 'PrismaClientKnownRequestError'
  ) {
    return error as { code: string; name: string };
  }
  return null;
}

function isPostgresPrivilegeOrRlsViolation(error: unknown): boolean {
  if (typeof error !== 'object' || error === null) return false;
  const err = error as {
    code?: unknown;
    meta?: {
      code?: unknown;
      driverAdapterError?: {
        cause?: {
          originalCode?: unknown;
          code?: unknown;
        };
      };
    };
    cause?: { code?: unknown; originalCode?: unknown };
  };
  const candidates = [
    err.code,
    err.meta?.code,
    err.meta?.driverAdapterError?.cause?.originalCode,
    err.meta?.driverAdapterError?.cause?.code,
    err.cause?.code,
    err.cause?.originalCode,
  ];
  if (candidates.some((c) => c === '42501')) {
    return true;
  }
  if (error instanceof Error && /\bcode:\s*"42501"/i.test(error.message)) {
    return true;
  }
  return false;
}

function isZodError(error: unknown): error is ZodError {
  return (
    typeof error === 'object' &&
    error !== null &&
    'issues' in error &&
    Array.isArray((error as ZodError).issues)
  );
}

function isPostgresConnectivityError(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  const errObj = error as { code?: unknown; name?: unknown };
  const name = typeof errObj.name === 'string' ? errObj.name : '';
  const code = typeof errObj.code === 'string' ? errObj.code : '';
  const msg = error.message.toLowerCase();
  if (name === 'PrismaClientInitializationError') return true;
  if (
    code === 'P1001' ||
    code === 'P1002' ||
    code === 'P1008' ||
    code === 'P1017' ||
    code === '57P01' ||
    code === '57P03' ||
    code === '08001' ||
    code === '08006'
  ) {
    return true;
  }
  return (
    msg.includes("can't reach database server") ||
    msg.includes('connection terminated unexpectedly') ||
    msg.includes('the database system is starting up')
  );
}

function isRedisConnectivityError(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  if (error.name.startsWith('PrismaClient')) return false;
  const errObj = error as { code?: unknown };
  const msg = error.message.toLowerCase();
  const name = error.name.toLowerCase();
  const code = typeof errObj.code === 'string' ? errObj.code.toUpperCase() : '';
  if (
    name.includes('maxretriesperrequest') ||
    name === 'replyerror' ||
    msg.includes('connection is closed') ||
    msg.includes('command timed out') ||
    msg.includes("stream isn't writeable") ||
    msg.includes('enableofflinequeue') ||
    msg.includes('redis')
  ) {
    return true;
  }
  return code === 'ECONNREFUSED' || code === 'ECONNRESET' || code === 'ETIMEDOUT';
}
