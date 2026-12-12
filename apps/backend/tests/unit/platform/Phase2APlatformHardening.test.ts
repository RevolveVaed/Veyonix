import { describe, it, expect, vi, afterEach } from 'vitest';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { errorHandler } from '../../../src/presentation/error-handler';
import { getErrorDocsBaseUrl } from '../../../src/config/index';
import { calculateRedisRetryDelay } from '../../../src/config/redis';
import { loggerConfig } from '../../../src/config/logger';
import { resolveTrustProxy } from '../../../src/app';
import * as queuesModule from '../../../src/queues';

function createMockRequestAndReply() {
  const sendMock = vi.fn();
  const statusMock = vi.fn().mockReturnValue({ send: sendMock });
  const request = {
    id: 'req-test-001',
    url: '/api/v1/test',
    log: {
      warn: vi.fn(),
      error: vi.fn(),
      info: vi.fn(),
    },
  } as unknown as FastifyRequest;
  const reply = {
    status: statusMock,
    send: sendMock,
  } as unknown as FastifyReply;
  return { request, reply, statusMock, sendMock };
}

describe('Phase 2A Platform Hardening (Unit)', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('Prisma Known Request Error Mapping (WP-09)', () => {
    it('maps Prisma P2002 unique constraint error to 409 CONFLICT without leaking SQL/table details', () => {
      const { request, reply, statusMock, sendMock } = createMockRequestAndReply();
      const prismaErr = Object.assign(
        new Error('Unique constraint failed on the fields: (`users_email_key`)'),
        { name: 'PrismaClientKnownRequestError', code: 'P2002' },
      );

      errorHandler(prismaErr, request, reply);

      expect(statusMock).toHaveBeenCalledWith(409);
      const body = sendMock.mock.calls[0]?.[0] as Record<string, unknown>;
      expect(body.success).toBe(false);
      expect(body.status).toBe(409);
      expect((body.error as { code: string }).code).toBe('CONFLICT');
      expect(JSON.stringify(body)).not.toContain('users_email_key');
    });

    it('maps Prisma P2025 record-not-found error to 404 NOT_FOUND', () => {
      const { request, reply, statusMock, sendMock } = createMockRequestAndReply();
      const prismaErr = Object.assign(
        new Error(
          'An operation failed because it depends on one or more records that were required but not found.',
        ),
        { name: 'PrismaClientKnownRequestError', code: 'P2025' },
      );

      errorHandler(prismaErr, request, reply);

      expect(statusMock).toHaveBeenCalledWith(404);
      const body = sendMock.mock.calls[0]?.[0] as Record<string, unknown>;
      expect((body.error as { code: string }).code).toBe('NOT_FOUND');
    });

    it('maps Prisma P2003 foreign key violation to 400 INVALID_REFERENCE', () => {
      const { request, reply, statusMock, sendMock } = createMockRequestAndReply();
      const prismaErr = Object.assign(
        new Error('Foreign key constraint failed on the field: `devices_organizationId_fkey`'),
        { name: 'PrismaClientKnownRequestError', code: 'P2003' },
      );

      errorHandler(prismaErr, request, reply);

      expect(statusMock).toHaveBeenCalledWith(400);
      const body = sendMock.mock.calls[0]?.[0] as Record<string, unknown>;
      expect((body.error as { code: string }).code).toBe('INVALID_REFERENCE');
      expect(JSON.stringify(body)).not.toContain('devices_organizationId_fkey');
    });
  });

  describe('Pino Sensitive Redaction Coverage (WP-09)', () => {
    it('redacts sensitive headers and password/secret body fields including newPassword and x-api-key', () => {
      const redact = loggerConfig.redact as { paths: string[]; censor: string };
      expect(redact.censor).toBe('[REDACTED]');
      expect(redact.paths).toEqual(
        expect.arrayContaining([
          'req.headers.authorization',
          'req.headers.cookie',
          'req.headers["x-metrics-token"]',
          'req.headers["x-api-key"]',
          'body.password',
          'body.newPassword',
          'body.currentPassword',
          'body.deviceSecret',
          'body.enrollmentToken',
          '*.passwordHash',
          '*.deviceSecretHash',
          '*.refreshToken',
        ]),
      );
    });
  });

  describe('Fastify 5 trustProxy Resolution (WP-04 / Hardening)', () => {
    it('returns boolean false in test environment when TRUST_PROXY is unset (never numeric hop-count)', () => {
      const resolved = resolveTrustProxy(undefined, 'test');
      expect(typeof resolved).not.toBe('number');
      expect(resolved).toBe(false);
    });

    it('defaults to private/loopback ranges in production and accepts explicit CIDR lists', () => {
      expect(resolveTrustProxy(undefined, 'production')).toBe('loopback, linklocal, uniquelocal');
      expect(resolveTrustProxy('127.0.0.1, 10.0.1.0/24', 'production')).toBe(
        '127.0.0.1, 10.0.1.0/24',
      );
      expect(resolveTrustProxy('false', 'production')).toBe(false);
    });

    it('rejects unsafe wildcard TRUST_PROXY="true", wildcard CIDRs (/0, *), and numeric hop-counts', () => {
      expect(() => resolveTrustProxy('true', 'production')).toThrow(/Unsafe TRUST_PROXY/);
      expect(() => resolveTrustProxy('1', 'production')).toThrow(/Numeric hop-count/);
      expect(() => resolveTrustProxy('0.0.0.0/0', 'production')).toThrow(/Unsafe wildcard/);
      expect(() => resolveTrustProxy('::/0', 'production')).toThrow(/Unsafe wildcard/);
      expect(() => resolveTrustProxy('127.0.0.1, 0.0.0.0/0', 'production')).toThrow(
        /Unsafe wildcard/,
      );
      expect(() => resolveTrustProxy('*', 'production')).toThrow(/Unsafe wildcard/);
      expect(() => resolveTrustProxy('127.0.0.1, ', 'production')).toThrow(/empty/);
    });
  });

  describe('BullMQ Centralized Queue Lifecycle (WP-08)', () => {
    it('registers all 8 managed queues, aggregates partial close failures, and is idempotent', async () => {
      const names = queuesModule.getManagedQueueNames();
      expect(names).toHaveLength(8);
      expect(names).toEqual(
        expect.arrayContaining([
          'analytics',
          'email',
          'notifications',
          'agent',
          'reports',
          'cleanup',
          'policy-sync',
          'webhooks',
        ]),
      );

      // Stub queue.close() on all 8 queues; simulate 1 failing queue while other 7 succeed
      const all = [
        queuesModule.analyticsQueue,
        queuesModule.emailQueue,
        queuesModule.notificationsQueue,
        queuesModule.agentQueue,
        queuesModule.reportsQueue,
        queuesModule.cleanupQueue,
        queuesModule.policySyncQueue,
        queuesModule.webhooksQueue,
      ];
      all.forEach((q, idx) => {
        if (idx === 0) {
          vi.spyOn(q, 'close').mockRejectedValueOnce(new Error('Simulated close timeout'));
        } else {
          vi.spyOn(q, 'close').mockResolvedValueOnce();
        }
      });

      const first = await queuesModule.closeAllQueues();
      expect(first.alreadyClosed).toBe(false);
      expect(first.closedCount).toBe(7);
      expect(first.failures).toHaveLength(1);
      expect(first.failures[0]?.queue).toBe('analytics');
      expect(first.failures[0]?.error.message).toContain('Simulated close timeout');
      expect(queuesModule.isQueuesClosed()).toBe(true);

      // Second call must be strictly idempotent
      const second = await queuesModule.closeAllQueues();
      expect(second.alreadyClosed).toBe(true);
      expect(second.closedCount).toBe(0);
      expect(second.failures).toHaveLength(0);
    });
  });

  describe('Hardcoding Removal & Resilience Configuration', () => {
    it('derives RFC 7807 error docs URL from APP_BASE_URL or explicit ERROR_DOCS_BASE_URL', () => {
      expect(getErrorDocsBaseUrl(undefined, 'https://api.acme.example/')).toBe(
        'https://api.acme.example/errors',
      );
      expect(
        getErrorDocsBaseUrl('https://docs.acme.example/errors/', 'http://localhost:3000'),
      ).toBe('https://docs.acme.example/errors');
    });

    it('uses bounded exponential Redis retry backoff and never returns null after prolonged outages', () => {
      expect(calculateRedisRetryDelay(1, 200, 3000)).toBe(200);
      expect(calculateRedisRetryDelay(5, 200, 3000)).toBe(1000);
      expect(calculateRedisRetryDelay(50, 200, 3000)).toBe(3000);
      expect(calculateRedisRetryDelay(1000, 200, 3000)).toBe(3000);
    });

    it('rejects hostless REDIS_URL instead of silently falling back to 127.0.0.1', () => {
      expect(() => queuesModule.buildBullMqConnection('redis:///0')).toThrow(
        /hostname is required/i,
      );
    });
  });
});
