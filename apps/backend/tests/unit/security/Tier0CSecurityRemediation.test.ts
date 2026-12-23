import { describe, it, expect } from 'vitest';
import { parseEnvFromRecord } from '@/config/index';
import {
  redactDatabaseUrl,
  resolveMaintenanceDatabaseUrl,
  resolveMigrationDatabaseUrl,
  resolveRuntimeDatabaseUrl,
} from '@/config/database';
import { loggerConfig } from '@/config/logger';
import {
  deriveVerificationToken,
  generateVerificationNonce,
  hashVerificationToken,
  verificationTokenMatchesHash,
} from '@/modules/identity/infrastructure/services/VerificationTokenService';
import {
  MailDeliveryError,
  SmtpMailTransport,
  UnconfiguredMailTransport,
  sanitizeMailError,
} from '@/shared/mail/MailTransport';
import { dispatchEmail, dispatchEmailVerification } from '@/queues';
import { PrismaAnalyticsRepository } from '@/modules/analytics/infrastructure/prisma/analytics.prisma.repository';
import { ForbiddenError } from '@/shared/errors/DomainError';
import { PolicyAction } from '@veyonix/shared-types';
import type { PrismaClient } from '@/generated/prisma/client';

const BASE_SECRETS = {
  JWT_ACCESS_SECRET: 'test-access-secret-minimum-32-chars!!',
  JWT_REFRESH_SECRET: 'test-refresh-secret-minimum-32-chars!!',
  JWT_AGENT_SECRET: 'test-agent-secret-minimum-32-chars!!',
};

describe('Tier 0C Security Remediation (Unit)', () => {
  describe('DEF-016: Database Privilege Isolation', () => {
    it('accepts API runtime config in production with DATABASE_RUNTIME_URL only', () => {
      const res = parseEnvFromRecord({
        ...BASE_SECRETS,
        NODE_ENV: 'production',
        PROCESS_ROLE: 'api',
        DATABASE_RUNTIME_URL: 'postgresql://veyonix_runtime:StrongRtSecret!@db:5432/veyonix',
        REDIS_PASSWORD: 'StrongRedisSecret!',
      });
      expect(res.success).toBe(true);
      if (res.success) {
        expect(res.data.DATABASE_URL).toBeUndefined();
        expect(res.data.RLS_ENFORCE_RUNTIME_ROLE).toBe(true);
        expect(resolveRuntimeDatabaseUrl(res.data)).toContain('veyonix_runtime');
      }
    });

    it('rejects migration-owner DATABASE_URL inside production/staging API and worker processes', () => {
      for (const role of ['api', 'worker'] as const) {
        for (const nodeEnv of ['production', 'staging'] as const) {
          const res = parseEnvFromRecord({
            ...BASE_SECRETS,
            NODE_ENV: nodeEnv,
            PROCESS_ROLE: role,
            DATABASE_URL: 'postgresql://veyonix:OwnerSecret!@db:5432/veyonix',
            DATABASE_RUNTIME_URL: 'postgresql://veyonix_runtime:StrongRtSecret!@db:5432/veyonix',
            REDIS_PASSWORD: 'StrongRedisSecret!',
          });
          expect(res.success, `${role}/${nodeEnv} must reject DATABASE_URL`).toBe(false);
        }
      }
    });

    it('rejects production/staging API and worker startup when DATABASE_RUNTIME_URL is missing', () => {
      const res = parseEnvFromRecord({
        ...BASE_SECRETS,
        NODE_ENV: 'production',
        PROCESS_ROLE: 'api',
        DATABASE_MAINTENANCE_URL: 'postgresql://veyonix_maintenance:MaintSecret!@db:5432/veyonix',
        REDIS_PASSWORD: 'StrongRedisSecret!',
      });
      expect(res.success).toBe(false);
    });

    it('rejects identical database roles between DATABASE_RUNTIME_URL and DATABASE_MAINTENANCE_URL', () => {
      const res = parseEnvFromRecord({
        ...BASE_SECRETS,
        NODE_ENV: 'production',
        PROCESS_ROLE: 'worker',
        DATABASE_RUNTIME_URL: 'postgresql://veyonix_shared:RtSecret!@db:5432/veyonix',
        DATABASE_MAINTENANCE_URL: 'postgresql://veyonix_shared:MaintSecret!@db:5432/veyonix',
        REDIS_PASSWORD: 'StrongRedisSecret!',
      });
      expect(res.success).toBe(false);
    });

    it('resolveRuntimeDatabaseUrl refuses fallback to DATABASE_URL when RLS_ENFORCE_RUNTIME_ROLE=true', () => {
      expect(() =>
        resolveRuntimeDatabaseUrl({
          RLS_ENFORCE_RUNTIME_ROLE: true,
          DATABASE_URL: 'postgresql://veyonix:OwnerSecret!@db:5432/veyonix',
        }),
      ).toThrow(/DEF-016.*DATABASE_RUNTIME_URL is required/i);
    });

    it('resolveMaintenanceDatabaseUrl never falls back to runtime or owner credentials', () => {
      expect(
        resolveMaintenanceDatabaseUrl({
          DATABASE_URL: 'postgresql://veyonix:OwnerSecret!@db:5432/veyonix',
          DATABASE_RUNTIME_URL: 'postgresql://veyonix_runtime:RtSecret!@db:5432/veyonix',
        }),
      ).toBeNull();
    });

    it('resolveMigrationDatabaseUrl requires DATABASE_URL explicitly', () => {
      expect(() =>
        resolveMigrationDatabaseUrl({
          DATABASE_RUNTIME_URL: 'postgresql://veyonix_runtime:RtSecret!@db:5432/veyonix',
        }),
      ).toThrow(/DATABASE_URL is required/i);
    });

    it('redacts database credentials and configures Pino redaction for DB URLs and verification secrets', () => {
      const redacted = redactDatabaseUrl(
        'postgresql://veyonix_runtime:SuperSecret99@db:5432/veyonix',
      );
      expect(redacted).not.toContain('SuperSecret99');
      expect(redacted).toContain('veyonix_runtime');
      expect(redacted).toContain('***');

      const paths = (loggerConfig.redact as { paths: string[] }).paths;
      expect(paths).toEqual(
        expect.arrayContaining([
          '*.connectionString',
          '*.DATABASE_URL',
          '*.DATABASE_RUNTIME_URL',
          '*.DATABASE_MAINTENANCE_URL',
          '*.verificationToken',
          '*.verificationUrl',
          '*.smtpPass',
        ]),
      );
    });
  });

  describe('DEF-018: Verification Token Derivation & Mail Transport Security', () => {
    it('deterministically derives HKDF+HMAC verification tokens bound to verificationId, userId, orgId, and nonce', () => {
      const nonce = generateVerificationNonce();
      const base = {
        verificationId: '11111111-1111-7111-8111-111111111111',
        userId: '22222222-2222-7222-8222-222222222222',
        organizationId: '33333333-3333-7333-8333-333333333333',
        nonce,
        masterSecret: 'unit-test-master-secret-at-least-32-bytes',
      };
      const token1 = deriveVerificationToken(base);
      const token2 = deriveVerificationToken(base);
      const diffOrgToken = deriveVerificationToken({
        ...base,
        organizationId: '44444444-4444-7444-8444-444444444444',
      });

      expect(token1).toBe(token2);
      expect(token1).toMatch(/^[a-f0-9]{64}$/);
      expect(diffOrgToken).not.toBe(token1);

      const storedHash = hashVerificationToken(token1);
      expect(verificationTokenMatchesHash(token1, storedHash)).toBe(true);
      expect(verificationTokenMatchesHash(diffOrgToken, storedHash)).toBe(false);
    });

    it('rejects enqueueing plaintext verification tokens or secrets into Redis email queue', async () => {
      await expect(
        dispatchEmail({
          to: 'user@example.com',
          subject: 'Verify',
          template: 'email-verification',
          variables: { verificationToken: 'abcdef123456' },
        }),
      ).rejects.toThrow(/DEF-018.*verificationToken/i);

      await expect(
        dispatchEmailVerification({
          emailVerificationId: '11111111-1111-7111-8111-111111111111',
          userId: '22222222-2222-7222-8222-222222222222',
          organizationId: null,
          ...({ rawToken: 'secret' } as Record<string, unknown>),
        } as Parameters<typeof dispatchEmailVerification>[0]),
      ).rejects.toThrow(/DEF-018.*rawToken/i);
    });

    it('UnconfiguredMailTransport fails closed without claiming delivery success', async () => {
      const transport = new UnconfiguredMailTransport('Missing provider API key');
      await expect(transport.send()).rejects.toMatchObject({
        name: 'MailDeliveryError',
        code: 'MAIL_PROVIDER_NOT_CONFIGURED',
        retryable: false,
      });
    });

    it('sanitizeMailError strips tokens, passwords, and long hex strings', () => {
      const msg = sanitizeMailError(
        new Error(
          'Delivery failed for https://app.example/verify-email?token=deadbeef0123456789abcdef0123456789abcdef and secret=topsecret',
        ),
      );
      expect(msg).not.toContain('deadbeef0123456789abcdef0123456789abcdef');
      expect(msg).not.toContain('topsecret');
      expect(msg).toContain('token=[REDACTED]');
      expect(msg).toContain('secret=[REDACTED]');
    });

    it('SmtpMailTransport rejects CRLF header injection before opening a socket', async () => {
      const transport = new SmtpMailTransport({
        host: '127.0.0.1',
        port: 1,
        secure: false,
        fromName: 'Veyonix',
        fromAddress: 'noreply@veyonix.local',
      });
      await expect(
        transport.send({
          to: 'victim@example.com\r\nBcc: attacker@evil.com',
          subject: 'Verify',
          text: 'body',
        }),
      ).rejects.toBeInstanceOf(MailDeliveryError);
    });
  });

  describe('DEF-019: Analytics Repository RLS Guard', () => {
    it('fails closed when called outside an active PostgreSQL RLS context', async () => {
      const repo = new PrismaAnalyticsRepository({ prisma: {} as PrismaClient });
      await expect(
        repo.saveWebsiteVisits([
          {
            id: '11111111-1111-7111-8111-111111111111',
            organizationId: '22222222-2222-7222-8222-222222222222',
            deviceId: '33333333-3333-7333-8333-333333333333',
            url: 'https://example.com',
            domain: 'example.com',
            action: PolicyAction.ALLOW,
            visitedAt: new Date(),
          },
        ]),
      ).rejects.toThrow(ForbiddenError);

      await expect(
        repo.listWebsiteVisits('33333333-3333-7333-8333-333333333333', 10),
      ).rejects.toThrow(ForbiddenError);
      await expect(
        repo.getDeviceActivitySummary('33333333-3333-7333-8333-333333333333'),
      ).rejects.toThrow(ForbiddenError);
    });
  });
});
