import type { FastifyError, FastifyReply, FastifyRequest } from 'fastify';
import type { ZodError } from 'zod';

import { AppError } from '@shared/errors/AppError';
import { env, getErrorDocsBaseUrl } from '@config/index';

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

  // ── Operational & Domain AppError ──────────────────────────────────
  if (error instanceof AppError) {
    request.log.warn(
      { err: error, requestId, code: error.code, statusCode: error.statusCode },
      `[${error.code}] ${error.message}`,
    );
    void reply.status(error.statusCode).send({
      success: false,
      error: {
        code: error.code,
        message: error.message,
        ...(error.details ? { details: error.details } : {}),
      },
      type: `${baseUrl}/${error.code.toLowerCase().replace(/_/g, '-')}`,
      title: error.name,
      status: error.statusCode,
      detail: error.message,
      instance: request.url,
      errors: error.details,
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
      instance: request.url,
      errors: details,
      requestId,
    });
    return;
  }

  // ── Fastify native errors (400, 404, 405, 429, etc.) ──────────────
  const fastifyError = error as FastifyError;
  if (fastifyError.statusCode && fastifyError.statusCode < 500) {
    const code = fastifyError.code ?? 'REQUEST_ERROR';
    void reply.status(fastifyError.statusCode).send({
      success: false,
      error: {
        code,
        message: error.message,
      },
      type: `${baseUrl}/request-error`,
      title: 'Request Error',
      status: fastifyError.statusCode,
      detail: error.message,
      instance: request.url,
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
        instance: request.url,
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
        instance: request.url,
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
        instance: request.url,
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
      instance: request.url,
      requestId,
    });
    return;
  }

  // ── Fail-Closed Infrastructure Availability Errors (Redis/Store outage) ──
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
      instance: request.url,
      requestId,
    });
    return;
  }

  // ── Unexpected errors (500) ──────────────────────────────────────
  const hideInternalDetails = env.NODE_ENV === 'production' || env.NODE_ENV === 'staging';
  request.log.error({ err: error, requestId, stack: error.stack }, 'Unhandled error');
  void reply.status(500).send({
    success: false,
    error: {
      code: 'INTERNAL_SERVER_ERROR',
      message: hideInternalDetails
        ? 'An unexpected error occurred. Our team has been notified.'
        : error.message,
    },
    type: `${baseUrl}/internal-server-error`,
    title: 'Internal Server Error',
    status: 500,
    detail: hideInternalDetails
      ? 'An unexpected error occurred. Our team has been notified.'
      : error.message,
    instance: request.url,
    requestId,
    ...(!hideInternalDetails && { stack: error.stack }),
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

function isRedisConnectivityError(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  const msg = error.message.toLowerCase();
  const name = error.name.toLowerCase();
  return (
    name.includes('maxretriesperrequest') ||
    msg.includes('connection is closed') ||
    msg.includes('redis') ||
    msg.includes('econnrefused') ||
    msg.includes('command timed out')
  );
}
