import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import type { FastifyInstance } from 'fastify';
import type { PrismaClient } from '@/generated/prisma/client';
import type Redis from 'ioredis';
import * as crypto from 'node:crypto';
import * as argon2 from 'argon2';
import { createApp } from '../../../src/app';
import { getE2eAdminPrisma } from '../../helpers/test-db-guard';
import {
  authenticateAgentWithEd25519,
  generateTestEd25519Identity,
} from '../../helpers/ed25519-agent';

const ALL_PERMISSIONS = [
  'users.read',
  'users.write',
  'users.delete',
  'roles.read',
  'roles.manage',
  'organizations.read',
  'organizations.manage',
  'devices.read',
  'devices.manage',
  'policies.read',
  'policies.manage',
  'analytics.read',
  'audit.read',
];

function extractRefreshCookie(headers: Record<string, unknown>): string {
  const raw = headers['set-cookie'];
  if (Array.isArray(raw)) {
    return (
      (raw.find((c) => typeof c === 'string' && c.startsWith('veyonix_refresh=')) as string) ?? ''
    );
  }
  return typeof raw === 'string' ? raw : '';
}

describe('Phase 2A — Fastify 5.12.8 Platform, Security & Concurrency E2E (T-01..T-21, T-23..T-24)', () => {
  let app: FastifyInstance;
  let prisma: PrismaClient;
  let redis: Redis;

  let orgAdminRoleId: string;
  let orgAId: string;
  let adminAToken: string;
  let adminACookie: string;
  let policyAId: string;
  let deviceAId: string;
  let deviceAToken: string;

  let orgBId: string;
  let adminBToken: string;
  let policyBId: string;
  let deviceBId: string;
  let deviceBToken: string;

  let ipCounter = 10;
  const nextIp = (): string => `10.77.${Math.floor(ipCounter / 200)}.${(ipCounter++ % 200) + 1}`;

  async function seedRoleAndOrgFixtures(): Promise<void> {
    const adminPrisma = getE2eAdminPrisma();
    const permIds = new Map<string, string>();
    for (const key of ALL_PERMISSIONS) {
      const perm = await adminPrisma.permission.upsert({
        where: { key },
        update: {},
        create: { key, description: key },
      });
      permIds.set(key, perm.id);
    }

    const existingOrgAdmin = await prisma.role.findFirst({
      where: { name: 'ORG_ADMIN', organizationId: null },
    });
    const orgAdminRole =
      existingOrgAdmin ??
      (await prisma.role.create({
        data: {
          name: 'ORG_ADMIN',
          isSystem: true,
          isDefault: false,
          priority: 800,
          organizationId: null,
        },
      }));
    orgAdminRoleId = orgAdminRole.id;

    for (const key of ALL_PERMISSIONS) {
      const permissionId = permIds.get(key)!;
      await adminPrisma.rolePermission.upsert({
        where: { roleId_permissionId: { roleId: orgAdminRole.id, permissionId } },
        update: {},
        create: { roleId: orgAdminRole.id, permissionId },
      });
    }

    const hash = await argon2.hash('F5SecurePass123!', {
      type: argon2.argon2id,
      memoryCost: 16384,
      timeCost: 2,
      parallelism: 1,
    });

    const seedOrgAndAdmin = async (
      slug: string,
      email: string,
      edition: 'ENTERPRISE' | 'EDUCATION',
    ) => {
      const tenant = await prisma.tenant.create({
        data: { name: `${slug} Tenant`, slug: `${slug}-t` },
      });
      const org = await prisma.organization.create({
        data: {
          tenantId: tenant.id,
          name: `${slug} Org`,
          slug,
          type: edition === 'ENTERPRISE' ? 'ENTERPRISE' : 'SCHOOL',
          productEdition: edition,
        },
      });
      const user = await prisma.user.create({
        data: {
          email,
          normalizedEmail: email.toLowerCase(),
          passwordHash: hash,
          firstName: slug,
          lastName: 'Admin',
          isActive: true,
          isEmailVerified: true,
        },
      });
      const membership = await prisma.organizationMembership.create({
        data: { userId: user.id, organizationId: org.id },
      });
      await prisma.userRole.create({
        data: { membershipId: membership.id, roleId: orgAdminRoleId },
      });

      const loginRes = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/login',
        remoteAddress: nextIp(),
        payload: { email, password: 'F5SecurePass123!' },
      });
      expect(loginRes.statusCode).toBe(200);
      const loginJson = loginRes.json();
      return {
        orgId: org.id,
        token: loginJson.data.accessToken as string,
        cookie: extractRefreshCookie(loginRes.headers as Record<string, unknown>),
      };
    };

    const orgA = await seedOrgAndAdmin('f5-org-a', 'admin-a@f5.veyonix.test', 'ENTERPRISE');
    orgAId = orgA.orgId;
    adminAToken = orgA.token;
    adminACookie = orgA.cookie;

    const orgB = await seedOrgAndAdmin('f5-org-b', 'admin-b@f5.veyonix.test', 'EDUCATION');
    orgBId = orgB.orgId;
    adminBToken = orgB.token;

    // Seed distinct policies & enrolled devices for Org A and Org B
    const setupDeviceAndPolicy = async (
      orgId: string,
      adminToken: string,
      policyName: string,
      blockedDomain: string,
      hostname: string,
    ) => {
      const policyRes = await app.inject({
        method: 'POST',
        url: '/api/v1/policies',
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${adminToken}` },
        payload: {
          name: policyName,
          description: `Policy for ${policyName}`,
          configuration: {
            blockedDomains: [blockedDomain],
            blockedCategories: [],
            blockedApps: [],
            safeSearch: true,
          },
        },
      });
      expect(policyRes.statusCode).toBe(201);
      const policyId = policyRes.json().data.id as string;

      const tokenRes = await app.inject({
        method: 'POST',
        url: `/api/v1/organizations/${orgId}/devices/tokens`,
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${adminToken}` },
        payload: { maxUses: 1, expiresInMinutes: 60 },
      });
      expect(tokenRes.statusCode).toBe(201);
      const rawEnrollToken = tokenRes.json().data.token as string;

      const identity = generateTestEd25519Identity();
      const enrollRes = await app.inject({
        method: 'POST',
        url: '/api/v1/agent/enroll',
        remoteAddress: nextIp(),
        payload: {
          enrollmentToken: rawEnrollToken,
          hostname,
          os: 'Windows 11',
          architecture: 'x64',
          agentVersion: '2.0.0',
          ed25519PublicKey: identity.publicKeyHex,
        },
      });
      expect(enrollRes.statusCode).toBe(201);
      const deviceId = enrollRes.json().data.deviceId as string;

      const authRes = await authenticateAgentWithEd25519(
        app,
        deviceId,
        identity.privateKey,
        nextIp(),
      );
      expect(authRes.statusCode).toBe(200);
      const deviceToken = authRes.accessToken!;

      const assignRes = await app.inject({
        method: 'POST',
        url: `/api/v1/policies/${policyId}/assignments`,
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${adminToken}` },
        payload: { targetType: 'DEVICE', targetId: deviceId },
      });
      expect(assignRes.statusCode).toBe(201);

      return { policyId, deviceId, deviceToken };
    };

    const devA = await setupDeviceAndPolicy(
      orgAId,
      adminAToken,
      'F5 OrgA Strict Policy',
      'org-a-blocked.example',
      'WIN-ORGA-01',
    );
    policyAId = devA.policyId;
    deviceAId = devA.deviceId;
    deviceAToken = devA.deviceToken;

    const devB = await setupDeviceAndPolicy(
      orgBId,
      adminBToken,
      'F5 OrgB School Policy',
      'org-b-blocked.example',
      'WIN-ORGB-01',
    );
    policyBId = devB.policyId;
    deviceBId = devB.deviceId;
    deviceBToken = devB.deviceToken;
  }

  beforeAll(async () => {
    app = await createApp();
    await app.ready();
    prisma = app.container.resolve<PrismaClient>('prisma');
    redis = app.container.resolve<Redis>('redis');
    await seedRoleAndOrgFixtures();
  });

  afterAll(async () => {
    vi.restoreAllMocks();
    if (app) {
      await app.close();
    }
  });

  // ── T-01: Fastify 5 Runtime & All 8 Plugins + Request Decorators ────────
  it('T-01: boots Fastify 5 with all plugins, swagger, websocketServer, and pre-decorated request properties', () => {
    expect(app.hasDecorator('container')).toBe(true);
    expect(app.hasDecorator('swagger')).toBe(true);
    expect(app.hasDecorator('websocketServer')).toBe(true);
    expect(app.hasRequestDecorator('user')).toBe(true);
    expect(app.hasRequestDecorator('device')).toBe(true);
    expect(app.hasRequestDecorator('deviceId')).toBe(true);
    expect(app.hasRequestDecorator('container')).toBe(true);
    expect(app.hasRequestDecorator('correlationId')).toBe(true);
  });

  // ── T-02: OpenAPI 3.1.0 Spec Validity & Schema Fixes ────────────────────
  it('T-02: GET /docs/json produces valid OpenAPI 3.1.0 without Swagger 2.0 produces or double /api/v1', async () => {
    const res = await app.inject({
      method: 'GET',
      url: '/docs/json',
      remoteAddress: nextIp(),
    });
    expect(res.statusCode).toBe(200);
    const spec = res.json();
    expect(spec.openapi).toBe('3.1.0');
    expect(spec.servers[0].url).not.toMatch(/\/api\/v1$/);
    expect(spec.components.securitySchemes.BearerAuth).toBeDefined();
    expect(spec.components.securitySchemes.AgentAuth).toBeDefined();
    expect(spec.paths['/health/live']).toBeDefined();
    expect(spec.paths['/api/v1/auth/login']).toBeDefined();
    expect(spec.paths['/api/v1/policies/']).toBeDefined();
    const metricsOp = spec.paths['/metrics/']?.get ?? spec.paths['/metrics']?.get;
    expect(metricsOp).toBeDefined();
    expect(metricsOp.produces).toBeUndefined();
  });

  // ── T-03: Swagger UI 6.1.5 Alongside Helmet 13 ──────────────────────────
  it('T-03: GET /docs serves Swagger UI cleanly alongside @fastify/helmet@13', async () => {
    const res = await app.inject({
      method: 'GET',
      url: '/docs',
      remoteAddress: nextIp(),
    });
    expect([200, 302]).toContain(res.statusCode);
    if (res.statusCode === 302) {
      const target = String(res.headers['location']);
      const follow = await app.inject({ method: 'GET', url: target, remoteAddress: nextIp() });
      expect(follow.statusCode).toBe(200);
      expect(follow.body.toLowerCase()).toContain('swagger');
    } else {
      expect(res.body.toLowerCase()).toContain('swagger');
    }
  });

  // ── T-04: Helmet 13 Security Headers & Correlation ID ───────────────────
  it('T-04: attaches Helmet security headers and x-correlation-id on responses', async () => {
    const res = await app.inject({
      method: 'GET',
      url: '/health/live',
      remoteAddress: nextIp(),
    });
    expect(res.statusCode).toBe(200);
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['x-frame-options']).toBe('SAMEORIGIN');
    expect(typeof res.headers['x-correlation-id']).toBe('string');
    expect((res.headers['x-correlation-id'] as string).length).toBeGreaterThan(10);
  });

  // ── T-05: CORS Allowed Origin Preflight ─────────────────────────────────
  it('T-05: allows whitelisted CORS origin on OPTIONS preflight with credentials', async () => {
    const res = await app.inject({
      method: 'OPTIONS',
      url: '/api/v1/auth/login',
      remoteAddress: nextIp(),
      headers: {
        origin: 'http://localhost:5173',
        'access-control-request-method': 'POST',
        'access-control-request-headers': 'content-type,authorization',
      },
    });
    expect(res.statusCode).toBe(204);
    expect(res.headers['access-control-allow-origin']).toBe('http://localhost:5173');
    expect(res.headers['access-control-allow-credentials']).toBe('true');
  });

  // ── T-06: CORS Disallowed Origin (callback(null, false) — NEVER 500) ────
  it('T-06: denies disallowed CORS origin cleanly without Access-Control-Allow-Origin and NEVER returns 500', async () => {
    const getRes = await app.inject({
      method: 'GET',
      url: '/health/live',
      remoteAddress: nextIp(),
      headers: { origin: 'https://attacker.example' },
    });
    expect(getRes.statusCode).toBe(200);
    expect(getRes.headers['access-control-allow-origin']).toBeUndefined();

    const preflightRes = await app.inject({
      method: 'OPTIONS',
      url: '/api/v1/auth/login',
      remoteAddress: nextIp(),
      headers: {
        origin: 'https://attacker.example',
        'access-control-request-method': 'POST',
      },
    });
    expect(preflightRes.statusCode).not.toBe(500);
    expect(preflightRes.headers['access-control-allow-origin']).toBeUndefined();
  });

  // ── T-07: Malformed Cookie Header Resilience ────────────────────────────
  it('T-07: handles malformed Cookie header gracefully with 401 (never 500)', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/refresh',
      remoteAddress: nextIp(),
      headers: { cookie: ';;;bad=%%%; veyonix_refresh=' },
      payload: {},
    });
    expect(res.statusCode).toBe(401);
    expect(res.json().success).toBe(false);
  });

  // ── T-08: Cookie Security Attributes on Login ───────────────────────────
  it('T-08: sets HttpOnly, SameSite=Strict, Path=/api/v1/auth on login refresh cookie', () => {
    expect(adminACookie).toContain('veyonix_refresh=');
    expect(adminACookie).toContain('HttpOnly');
    expect(adminACookie).toContain('SameSite=Strict');
    expect(adminACookie).toContain('Path=/api/v1/auth');
  });

  // ── T-09: Malformed JSON Body ───────────────────────────────────────────
  it('T-09: rejects malformed JSON with 400 FST_ERR_CTP_INVALID_JSON_BODY', async () => {
    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: nextIp(),
      headers: { 'content-type': 'application/json' },
      payload: '{"email":"broken',
    });
    expect(res.statusCode).toBe(400);
    const body = res.json();
    expect(body.success).toBe(false);
    expect(body.error.code).toBe('FST_ERR_CTP_INVALID_JSON_BODY');
  });

  // ── T-10: Wrong & Tab-Smuggled Content-Type Rejection ───────────────────
  it('T-10: rejects wrong Content-Type (text/xml) and tab-smuggled Content-Type cleanly (never 200/500)', async () => {
    const xmlRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: nextIp(),
      headers: { 'content-type': 'text/xml' },
      payload: '<login/>',
    });
    expect(xmlRes.statusCode).toBe(415);

    const tabRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: nextIp(),
      headers: { 'content-type': 'application/json\t; charset=utf-8' },
      payload: '{"email":"a@b.com","password":"x"}',
    });
    expect(tabRes.statusCode).toBeGreaterThanOrEqual(400);
    expect(tabRes.statusCode).toBeLessThan(500);
  });

  // ── T-11: Oversized Request Body (> 1 MiB) ──────────────────────────────
  it('T-11: rejects oversized JSON payload (> 1 MiB) with HTTP 413', async () => {
    const huge = JSON.stringify({ email: 'a@b.com', password: 'x'.repeat(1_200_000) });
    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: nextIp(),
      headers: { 'content-type': 'application/json' },
      payload: huge,
    });
    expect(res.statusCode).toBe(413);
    expect(res.json().success).toBe(false);
  });

  // ── T-12: HTTP 204 Empty Body on Analytics Telemetry + Activity Isolation
  it('T-12: POST /api/v1/analytics/telemetry returns HTTP 204 with strictly empty body & isolates activity by org', async () => {
    const now = new Date().toISOString();
    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/analytics/telemetry',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceAToken}` },
      payload: {
        visits: [
          {
            url: 'https://docs.veyonix.example/guide',
            domain: 'docs.veyonix.example',
            title: 'Veyonix Guide',
            durationMs: 12000,
            action: 'ALLOW',
            visitedAt: now,
          },
        ],
        appUsages: [
          {
            appName: 'Code.exe',
            durationMs: 60000,
            startedAt: now,
            isBlocked: false,
          },
        ],
      },
    });
    expect(res.statusCode).toBe(204);
    expect(res.body).toBe('');

    // Org A admin can read Device A activity
    const actRes = await app.inject({
      method: 'GET',
      url: `/api/v1/analytics/devices/${deviceAId}/activity`,
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAToken}` },
    });
    expect(actRes.statusCode).toBe(200);
    expect(actRes.json().data.visits.length).toBeGreaterThanOrEqual(1);

    // Org B admin MUST NOT read Org A device activity (404)
    const crossRes = await app.inject({
      method: 'GET',
      url: `/api/v1/analytics/devices/${deviceAId}/activity`,
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminBToken}` },
    });
    expect(crossRes.statusCode).toBe(404);
  });

  // ── T-13: Empty DELETE, HEAD & Wrong HTTP Method ────────────────────────
  it('T-13: handles empty DELETE, HEAD /health/live, and wrong HTTP method cleanly', async () => {
    const tempPolicy = await app.inject({
      method: 'POST',
      url: '/api/v1/policies',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAToken}` },
      payload: { name: 'Disposable Delete Policy', configuration: { blockedDomains: [] } },
    });
    expect(tempPolicy.statusCode).toBe(201);
    const tempId = tempPolicy.json().data.id as string;

    // Empty DELETE with explicit application/json header → 400
    const badDel = await app.inject({
      method: 'DELETE',
      url: `/api/v1/policies/${tempId}`,
      remoteAddress: nextIp(),
      headers: {
        authorization: `Bearer ${adminAToken}`,
        'content-type': 'application/json',
      },
      payload: '',
    });
    expect(badDel.statusCode).toBe(400);

    // Standard empty DELETE without Content-Type → 200
    const okDel = await app.inject({
      method: 'DELETE',
      url: `/api/v1/policies/${tempId}`,
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAToken}` },
    });
    expect(okDel.statusCode).toBe(200);

    // HEAD /health/live → 200 empty body
    const headRes = await app.inject({
      method: 'HEAD',
      url: '/health/live',
      remoteAddress: nextIp(),
    });
    expect(headRes.statusCode).toBe(200);
    expect(headRes.body).toBe('');

    // Wrong HTTP method → 404 (never 500)
    const putRes = await app.inject({
      method: 'PUT',
      url: '/api/v1/auth/login',
      remoteAddress: nextIp(),
      payload: {},
    });
    expect(putRes.statusCode).toBe(404);
  });

  // ── T-14: Rate Limiting Over IPv6 ───────────────────────────────────────
  it('T-14: enforces Redis-backed auth rate limit over IPv6 remoteAddress returning 429', async () => {
    const ipv6 = '2001:db8::42';
    let lastStatus = 0;
    let lastJson: Record<string, unknown> = {};
    let retryAfter: string | undefined;

    for (let i = 0; i < 12; i++) {
      const res = await app.inject({
        method: 'POST',
        url: '/api/v1/auth/login',
        remoteAddress: ipv6,
        payload: { email: 'nonexistent-v6@veyonix.test', password: 'WrongPassword123!' },
      });
      lastStatus = res.statusCode;
      lastJson = res.json();
      retryAfter = res.headers['retry-after'] as string | undefined;
      if (lastStatus === 429) break;
    }

    expect(lastStatus).toBe(429);
    expect((lastJson.error as { code: string }).code).toBe('AUTH_RATE_LIMIT_EXCEEDED');
    expect(retryAfter).toBeDefined();
  });

  // ── T-15: @fastify/rate-limit@10 Redis Store Failure Fails Closed (503) ─
  it('T-15: @fastify/rate-limit@10 fails closed with HTTP 503 when Redis rate-limit command fails', async () => {
    const rateLimitSpy = vi
      .spyOn(redis as unknown as { rateLimit: (...args: unknown[]) => unknown }, 'rateLimit')
      .mockImplementation((...args: unknown[]) => {
        const maybeCb = args[args.length - 1];
        const err = new Error('Connection is closed (simulated Redis rate-limit store outage)');
        if (typeof maybeCb === 'function') {
          (maybeCb as (e: Error) => void)(err);
          return;
        }
        return Promise.reject(err);
      });

    try {
      const res = await app.inject({
        method: 'GET',
        url: '/api/v1/users/me',
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${adminAToken}` },
      });
      expect(res.statusCode).toBe(503);
      expect(res.json().error.code).toBe('SERVICE_UNAVAILABLE');
    } finally {
      rateLimitSpy.mockRestore();
    }
  });

  // ── T-16: Concurrency — 20 Interleaved Org A + Org B Requests ───────────
  it('T-16: isolates request.user & request.container across 20 concurrent cross-tenant policy reads', async () => {
    const requests = Array.from({ length: 20 }, (_, idx) => {
      const isOrgA = idx % 2 === 0;
      return app
        .inject({
          method: 'GET',
          url: '/api/v1/policies',
          remoteAddress: nextIp(),
          headers: { authorization: `Bearer ${isOrgA ? adminAToken : adminBToken}` },
        })
        .then((res) => ({ isOrgA, res }));
    });

    const results = await Promise.all(requests);
    for (const { isOrgA, res } of results) {
      expect(res.statusCode).toBe(200);
      const ids = (res.json().data as Array<{ id: string }>).map((p) => p.id);
      if (isOrgA) {
        expect(ids).toContain(policyAId);
        expect(ids).not.toContain(policyBId);
      } else {
        expect(ids).toContain(policyBId);
        expect(ids).not.toContain(policyAId);
      }
    }
  });

  // ── T-17: Concurrency — 10 Authenticated + 10 Unauthenticated ───────────
  it('T-17: isolates authenticated and unauthenticated concurrent requests with zero user bleed', async () => {
    const calls = Array.from({ length: 20 }, (_, idx) => {
      const authed = idx % 2 === 0;
      return app
        .inject({
          method: 'GET',
          url: '/api/v1/users/me',
          remoteAddress: nextIp(),
          headers: authed ? { authorization: `Bearer ${adminAToken}` } : {},
        })
        .then((res) => ({ authed, res }));
    });

    const results = await Promise.all(calls);
    for (const { authed, res } of results) {
      if (authed) {
        expect(res.statusCode).toBe(200);
        expect(res.json().data.email).toBe('admin-a@f5.veyonix.test');
      } else {
        expect(res.statusCode).toBe(401);
      }
    }
  });

  // ── T-18: Concurrency — 20 Interleaved Device A & Device B Policy Fetches
  it('T-18: isolates request.device & request.deviceId across 20 concurrent device policy requests', async () => {
    const calls = Array.from({ length: 20 }, (_, idx) => {
      const isDevA = idx % 2 === 0;
      return app
        .inject({
          method: 'GET',
          url: '/api/v1/policies/device/current',
          remoteAddress: nextIp(),
          headers: { authorization: `Bearer ${isDevA ? deviceAToken : deviceBToken}` },
        })
        .then((res) => ({ isDevA, res }));
    });

    const results = await Promise.all(calls);
    for (const { isDevA, res } of results) {
      expect(res.statusCode).toBe(200);
      const data = res.json().data as {
        deviceId: string;
        configuration: { blockedDomains: string[] };
      };
      if (isDevA) {
        expect(data.deviceId).toBe(deviceAId);
        expect(data.configuration.blockedDomains).toContain('org-a-blocked.example');
        expect(data.configuration.blockedDomains).not.toContain('org-b-blocked.example');
      } else {
        expect(data.deviceId).toBe(deviceBId);
        expect(data.configuration.blockedDomains).toContain('org-b-blocked.example');
        expect(data.configuration.blockedDomains).not.toContain('org-a-blocked.example');
      }
    }
  });

  // ── T-19: Concurrency — 25 Concurrent Correlation IDs ───────────────────
  it('T-19: preserves 25 distinct/matching x-correlation-id headers concurrently', async () => {
    const calls = Array.from({ length: 25 }, (_, idx) => {
      const customId = idx % 2 === 0 ? `trace-f5-${idx}-${crypto.randomUUID()}` : undefined;
      return app
        .inject({
          method: 'GET',
          url: '/health/live',
          remoteAddress: nextIp(),
          headers: customId ? { 'x-correlation-id': customId } : {},
        })
        .then((res) => ({ customId, header: String(res.headers['x-correlation-id']) }));
    });

    const results = await Promise.all(calls);
    const seen = new Set<string>();
    for (const { customId, header } of results) {
      if (customId) {
        expect(header).toBe(customId);
      } else {
        expect(header.length).toBeGreaterThan(10);
      }
      expect(seen.has(header)).toBe(false);
      seen.add(header);
    }
  });

  // ── T-20: Concurrency — 10 Concurrent Requests During Redis Outage ──────
  it('T-20: fails closed (503) on 10/10 concurrent authenticated requests when Redis session lookup fails', async () => {
    const existsSpy = vi
      .spyOn(redis, 'exists')
      .mockRejectedValue(new Error('Connection is closed (concurrent Redis outage)'));

    try {
      const results = await Promise.all(
        Array.from({ length: 10 }, () =>
          app.inject({
            method: 'GET',
            url: '/api/v1/policies',
            remoteAddress: nextIp(),
            headers: { authorization: `Bearer ${adminAToken}` },
          }),
        ),
      );
      expect(results).toHaveLength(10);
      for (const res of results) {
        expect(res.statusCode).toBe(503);
        expect(res.json().error.code).toBe('SERVICE_UNAVAILABLE');
      }
    } finally {
      existsSpy.mockRestore();
    }
  });

  // ── T-21: Ops Metrics Token, Encapsulated 404 & Unknown Route 404 ───────
  it('T-21: enforces X-Metrics-Token on /metrics (unquoted text/plain), rejects invalid token, and maps encapsulated 404s', async () => {
    const validMetrics = await app.inject({
      method: 'GET',
      url: '/metrics',
      remoteAddress: nextIp(),
      headers: { 'x-metrics-token': process.env['METRICS_TOKEN']! },
    });
    expect(validMetrics.statusCode).toBe(200);
    expect(String(validMetrics.headers['content-type'])).toContain('text/plain');
    expect(validMetrics.body).toContain('# HELP veyonix_');
    expect(validMetrics.body.startsWith('"')).toBe(false);

    const invalidMetrics = await app.inject({
      method: 'GET',
      url: '/metrics',
      remoteAddress: nextIp(),
      headers: { 'x-metrics-token': 'wrong-metrics-token-000000' },
    });
    expect(invalidMetrics.statusCode).toBe(401);

    const anonMetrics = await app.inject({
      method: 'GET',
      url: '/metrics',
      remoteAddress: nextIp(),
    });
    expect(anonMetrics.statusCode).toBe(401);

    // Encapsulated route error handler check (random nonexistent policy UUID)
    const missingPolicy = await app.inject({
      method: 'GET',
      url: `/api/v1/policies/${crypto.randomUUID()}`,
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAToken}` },
    });
    expect(missingPolicy.statusCode).toBe(404);
    expect(missingPolicy.json().success).toBe(false);

    // Unknown URL
    const unknown = await app.inject({
      method: 'GET',
      url: '/api/v1/does-not-exist',
      remoteAddress: nextIp(),
    });
    expect(unknown.statusCode).toBe(404);
  });

  // ── T-23: Concurrency — Atomic Enrollment Token & Refresh Token Rotation
  it('T-23: guarantees atomic single-use enrollment token consumption under 5 concurrent enrolls', async () => {
    const tokRes = await app.inject({
      method: 'POST',
      url: `/api/v1/organizations/${orgAId}/devices/tokens`,
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${adminAToken}` },
      payload: { maxUses: 1, expiresInMinutes: 60 },
    });
    expect(tokRes.statusCode).toBe(201);
    const rawToken = tokRes.json().data.token as string;

    const results = await Promise.all(
      Array.from({ length: 5 }, (_, idx) =>
        app.inject({
          method: 'POST',
          url: '/api/v1/agent/enroll',
          remoteAddress: nextIp(),
          payload: {
            enrollmentToken: rawToken,
            hostname: `RACE-WIN-${idx}`,
            os: 'Windows 11',
            architecture: 'x64',
            agentVersion: '2.0.0',
            ed25519PublicKey: generateTestEd25519Identity().publicKeyHex,
          },
        }),
      ),
    );

    const successes = results.filter((r) => r.statusCode === 201);
    const failures = results.filter((r) => r.statusCode >= 400 && r.statusCode < 500);
    expect(successes).toHaveLength(1);
    expect(failures).toHaveLength(4);
  });

  it('T-23b: prevents double-spending on concurrent refresh token rotation and detects reuse', async () => {
    const loginRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: nextIp(),
      payload: { email: 'admin-a@f5.veyonix.test', password: 'F5SecurePass123!' },
    });
    expect(loginRes.statusCode).toBe(200);
    const cookieHeader = extractRefreshCookie(loginRes.headers as Record<string, unknown>).split(
      ';',
    )[0]!;

    // First refresh succeeds and rotates token
    const first = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/refresh',
      remoteAddress: nextIp(),
      headers: { cookie: cookieHeader },
      payload: {},
    });
    expect(first.statusCode).toBe(200);
    const rotatedCookie = extractRefreshCookie(first.headers as Record<string, unknown>).split(
      ';',
    )[0]!;
    expect(rotatedCookie).not.toBe(cookieHeader);

    // Replaying old cookie MUST fail with 401 AND revoke the rotated family
    const replay = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/refresh',
      remoteAddress: nextIp(),
      headers: { cookie: cookieHeader },
      payload: {},
    });
    expect(replay.statusCode).toBe(401);

    const afterCompromise = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/refresh',
      remoteAddress: nextIp(),
      headers: { cookie: rotatedCookie },
      payload: {},
    });
    expect(afterCompromise.statusCode).toBe(401);
  });

  // ── T-24: Multipart Plugin Registration Isolation ───────────────────────
  it('T-24: @fastify/multipart@10 does not break JSON endpoints when multipart payload hits JSON route', async () => {
    const boundary = '----VeyonixBoundary12345';
    const res = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: nextIp(),
      headers: { 'content-type': `multipart/form-data; boundary=${boundary}` },
      payload: `--${boundary}\r\nContent-Disposition: form-data; name="field"\r\n\r\nval\r\n--${boundary}--\r\n`,
    });
    expect(res.statusCode).toBeGreaterThanOrEqual(400);
    expect(res.statusCode).toBeLessThan(500);
  });

  // ── T-25: Pre-Zod Telemetry Array Length Guard (CVE-2023-54404 Mitigation)
  it('T-25: rejects oversized telemetry arrays (> 500 items) on visits & appUsages and handles malformed bodies cleanly', async () => {
    const oversized = Array.from({ length: 501 }, () => ({ invalid: true }));
    const visitsRes = await app.inject({
      method: 'POST',
      url: '/api/v1/analytics/telemetry',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceAToken}` },
      payload: { visits: oversized, appUsages: [] },
    });
    expect(visitsRes.statusCode).toBe(422);
    expect(visitsRes.json().error.code).toBe('VALIDATION_ERROR');

    const appsRes = await app.inject({
      method: 'POST',
      url: '/api/v1/analytics/telemetry',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceAToken}` },
      payload: { visits: [], appUsages: oversized },
    });
    expect(appsRes.statusCode).toBe(422);
    expect(appsRes.json().error.code).toBe('VALIDATION_ERROR');

    const nonObjRes = await app.inject({
      method: 'POST',
      url: '/api/v1/analytics/telemetry',
      remoteAddress: nextIp(),
      headers: { authorization: `Bearer ${deviceAToken}`, 'content-type': 'application/json' },
      payload: '"not-an-object"',
    });
    expect(nonObjRes.statusCode).toBe(422);
    expect(nonObjRes.json().error.code).toBe('VALIDATION_ERROR');
  });

  // ── T-26: Request Container Disposal on Thrown Errors ───────────────────
  it('T-26: disposes per-request Awilix container scope cleanly even when request throws an error', async () => {
    const disposeSpy = vi.fn().mockResolvedValue(undefined);
    const origCreateScope = app.container.createScope.bind(app.container);
    const scopeSpy = vi.spyOn(app.container, 'createScope').mockImplementation(() => {
      const scope = origCreateScope();
      const origDispose = scope.dispose.bind(scope);
      scope.dispose = async () => {
        disposeSpy();
        await origDispose();
      };
      return scope;
    });

    try {
      const res = await app.inject({
        method: 'GET',
        url: `/api/v1/policies/${crypto.randomUUID()}`,
        remoteAddress: nextIp(),
        headers: { authorization: `Bearer ${adminBToken}` },
      });
      expect(res.statusCode).toBe(404);
      expect(disposeSpy).toHaveBeenCalledTimes(1);
    } finally {
      scopeSpy.mockRestore();
    }
  });
});
