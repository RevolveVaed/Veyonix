import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, it, expect, afterAll } from 'vitest';
import {
  sanitizeTelemetryPayload,
  sanitizeTelemetryUrl,
  scrubInlineSecrets,
} from '@/modules/privacy/domain/TelemetrySanitizer';
import { LocalStorageAdapter } from '@/shared/storage/local-storage.adapter';
import { ForbiddenError } from '@shared/errors/DomainError';
import { buildBullMqConnection, closeAllQueues, getBullMqPrefix } from '@/queues';
import {
  adaptDomainEventForQueue,
  buildSafeBullMqJobId,
  DomainEventType,
} from '@/shared/events/event-bus';
import {
  HierarchicalAuthorizationService,
  type UserScopeSummary,
} from '@/modules/identity/application/services/HierarchicalAuthorizationService';
import type { PrismaClient } from '@/generated/prisma/client';

describe('Tier 0K — Adversarial Security & Reliability Unit Hardening', () => {
  afterAll(async () => {
    await closeAllQueues();
  });
  describe('T0K-BE-012: TelemetrySanitizer evasion resistance', () => {
    it('strips control characters, nested percent-encoding, and semicolon matrix params from URLs', () => {
      const evil = 'https://school.example.edu/portal;jsessionid=TOPSECRET999/login?token=abc#frag';
      const res = sanitizeTelemetryUrl(evil);
      expect(res.sanitizedUrl).toBe('https://school.example.edu/portal/login');
      expect(res.sanitizedUrl).not.toContain('TOPSECRET999');
      expect(res.sanitizedUrl).not.toContain('token=');
      expect(res.sanitizedUrl).not.toContain('frag');

      const ctrlUrl = 'ht\x00tp\r\ns://app.example.com/a%2525253Fsecret%2525253D12345';
      const ctrlRes = sanitizeTelemetryUrl(ctrlUrl);
      expect([...ctrlRes.sanitizedUrl].some((ch) => ch.charCodeAt(0) <= 0x1f)).toBe(false);
      expect(ctrlRes.sanitizedUrl).not.toContain('12345');
    });

    it('scrubs inline URLs, database URIs, synthetic API keys, synthetic PEM blocks, and key=value secrets in prose', () => {
      const syntheticStripePrefix = ['sk', 'live'].join('_');
      const syntheticStripeKey = [syntheticStripePrefix, '1234567890abcdef1234567890'].join('_');
      const syntheticPemBegin = ['-----BEGIN', 'PRIVATE KEY-----'].join(' ');
      const syntheticPemEnd = ['-----END', 'PRIVATE KEY-----'].join(' ');
      const syntheticPemBody = ['MIIEvQIBADAN', 'BgkqhkiG9w0BAQEFAASCBKcw'].join('');

      const raw = [
        'Failed connecting to postgresql://admin:SuperSecretPass99@db.prod.local:5432/veyonix',
        'Visited https://sso.example.com/callback?code=oauth_code_999&state=xyz',
        'Header Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.sig1234567890',
        `Key ${syntheticStripeKey} and api_key=my_secret_key_value`,
        `${syntheticPemBegin}\n${syntheticPemBody}\n${syntheticPemEnd}`,
      ].join(' | ');

      const scrubbed = scrubInlineSecrets(raw);
      expect(scrubbed).not.toContain('SuperSecretPass99');
      expect(scrubbed).not.toContain('oauth_code_999');
      expect(scrubbed).not.toContain('eyJhbGci');
      expect(scrubbed).not.toContain(syntheticStripeKey);
      expect(scrubbed).not.toContain(`${syntheticStripePrefix}_1234567890`);
      expect(scrubbed).not.toContain('my_secret_key_value');
      expect(scrubbed).not.toContain(syntheticPemBegin);
      expect(scrubbed).not.toContain('MIIEvQIBADAN');
      expect(scrubbed).toContain('[REDACTED]');
    });

    it('redacts sensitive structured HTTP header objects inside payload arrays', () => {
      const payload = {
        headers: [
          { name: 'Authorization', value: 'Bearer super-secret-jwt' },
          { name: 'Cookie', value: 'veyonix_refresh=secretcookie' },
          { name: 'X-Custom-Safe', value: 'v1' },
        ],
        nestedUrl: 'https://portal.example.org/reset?token=leakme',
      };
      const clean = sanitizeTelemetryPayload(payload) as Record<string, unknown>;
      const serialized = JSON.stringify(clean);
      expect(serialized).not.toContain('super-secret-jwt');
      expect(serialized).not.toContain('secretcookie');
      expect(serialized).not.toContain('leakme');
      expect(serialized).toContain('X-Custom-Safe');
    });
  });

  describe('T0K-BE-017: LocalStorageAdapter path containment & Awilix safety', () => {
    it('blocks traversal, absolute paths, and null bytes while containing valid nested keys', async () => {
      const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'veyonix-t0k-storage-'));
      try {
        const adapter = new LocalStorageAdapter(tmpDir);
        for (const badKey of [
          '../escape.txt',
          '/etc/passwd',
          'a\0b.txt',
          'nested/../../out.json',
        ]) {
          await expect(
            adapter.upload(badKey, Buffer.from('x'), 'application/json'),
          ).rejects.toBeInstanceOf(ForbiddenError);
          await expect(adapter.download(badKey)).rejects.toBeInstanceOf(ForbiddenError);
          await expect(adapter.delete(badKey)).rejects.toBeInstanceOf(ForbiddenError);
        }

        const saved = await adapter.upload(
          'exports/org-1/report.json',
          Buffer.from('{"ok":true}'),
          'application/json',
        );
        expect(saved).toContain(tmpDir);
        const downloaded = await adapter.download('exports/org-1/report.json');
        expect(downloaded.toString('utf8')).toBe('{"ok":true}');
        await adapter.delete('exports/org-1/report.json');

        // Awilix proxy constructor resilience: passing a non-string object falls back safely
        expect(() => new LocalStorageAdapter({} as unknown as string)).not.toThrow();
      } finally {
        await fs.rm(tmpDir, { recursive: true, force: true });
      }
    });
  });

  describe('T0K-REDIS-001 / T0K-REDIS-005 / T0K-REDIS-008: BullMQ hardening', () => {
    it('never produces colon characters in custom BullMQ v5 job IDs and adapts domain events', () => {
      const jobId = buildSafeBullMqJobId(
        'auth.user_registered:v1',
        'org:11111111-1111-4111-8111-111111111111',
        '2026-12-25T12:00:00Z',
      );
      expect(jobId).not.toContain(':');
      expect(jobId).toMatch(/^[a-zA-Z0-9_-]+$/);

      const notifJob = adaptDomainEventForQueue('notifications', {
        type: DomainEventType.ALERT_GENERATED,
        occurredAt: new Date().toISOString(),
        aggregateId: 'dev-1',
        organizationId: 'org-1',
        payload: { type: 'BLOCKED_SITE', message: 'Blocked site visit', severity: 'WARNING' },
      });
      expect(notifJob).toMatchObject({
        userId: 'dev-1',
        organizationId: 'org-1',
        title: 'BLOCKED_SITE',
        body: 'Blocked site visit',
        channels: ['in-app'],
      });

      // Security-sensitive emails must never bypass DEF-018 dispatchers via generic event bus
      const emailJob = adaptDomainEventForQueue('email', {
        type: DomainEventType.USER_REGISTERED,
        occurredAt: new Date().toISOString(),
        aggregateId: 'user-1',
        organizationId: 'org-1',
        payload: { email: 'user@example.com' },
      });
      expect(emailJob).toBeNull();
    });

    it('configures TLS, ACL username, and safe namespace prefix for rediss:// connections', () => {
      const conn = buildBullMqConnection('rediss://svc_worker:s3cr3tPass@redis.internal:6380/2');
      expect(conn).toMatchObject({
        host: 'redis.internal',
        port: 6380,
        username: 'svc_worker',
        password: 's3cr3tPass',
        db: 2,
        maxRetriesPerRequest: null,
        tls: {},
      });
      expect(typeof (conn as { retryStrategy?: unknown }).retryStrategy).toBe('function');

      const prefix = getBullMqPrefix();
      expect(prefix.length).toBeGreaterThan(0);
      expect(prefix).toContain('bull');
    });
  });

  describe('T0K-BE-004 / T0K-BE-006: HierarchicalAuthorizationService DENY & groupSiteIds', () => {
    it('applies explicit SITE/GROUP DENY overrides against org-wide ALLOW and evaluates groupSiteIds', () => {
      const authz = new HierarchicalAuthorizationService({
        prisma: {} as PrismaClient,
      });

      const summary: UserScopeSummary = {
        isSuperAdmin: false,
        organizationId: 'org-1',
        membershipActive: true,
        orgPermissions: ['devices.read', 'devices.manage', 'sites.read', 'groups.read'],
        deniedOrgPermissions: [],
        scopedGrants: [
          {
            id: 'deny-site-2',
            roleId: 'r-1',
            roleName: 'SITE_DENY',
            scopeType: 'SITE',
            scopeId: 'site-2',
            effect: 'DENY',
            permissions: ['devices.read', 'sites.read'],
            revokedAt: null,
          },
          {
            id: 'deny-group-b',
            roleId: 'r-2',
            roleName: 'GROUP_DENY',
            scopeType: 'GROUP',
            scopeId: 'group-b',
            effect: 'DENY',
            permissions: ['groups.read'],
            revokedAt: null,
          },
        ],
        effectiveScopeLevel: 'ORGANIZATION',
      };

      // Site 1 allowed, Site 2 explicitly denied
      expect(
        authz.evaluateSummaryForTarget(summary, 'sites.read', {
          type: 'SITE',
          organizationId: 'org-1',
          siteId: 'site-1',
        }).allowed,
      ).toBe(true);
      expect(
        authz.evaluateSummaryForTarget(summary, 'sites.read', {
          type: 'SITE',
          organizationId: 'org-1',
          siteId: 'site-2',
        }).allowed,
      ).toBe(false);

      // Group A allowed, Group B explicitly denied
      expect(
        authz.evaluateSummaryForTarget(summary, 'groups.read', {
          type: 'GROUP',
          organizationId: 'org-1',
          groupIds: ['group-a'],
        }).allowed,
      ).toBe(true);
      expect(
        authz.evaluateSummaryForTarget(summary, 'groups.read', {
          type: 'GROUP',
          organizationId: 'org-1',
          groupIds: ['group-b'],
        }).allowed,
      ).toBe(false);

      // T0K-BE-006: Device whose direct siteId is site-1, but belongs to a group owned by site-2,
      // MUST honor the SITE DENY on site-2 via groupSiteIds!
      const smuggledDecision = authz.evaluateSummaryForTarget(summary, 'devices.read', {
        type: 'DEVICE',
        organizationId: 'org-1',
        siteId: 'site-1',
        groupSiteIds: ['site-2'],
        groupIds: ['group-on-site-2'],
        deviceId: 'dev-1',
      });
      expect(smuggledDecision.allowed).toBe(false);
    });
  });
});
