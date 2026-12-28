import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import type { FastifyInstance } from 'fastify';
import type { PrismaClient } from '@/generated/prisma/client';
import * as crypto from 'node:crypto';
import { createApp } from '../../../src/app';

describe('Auth E2E', () => {
  let app: FastifyInstance;
  let prisma: PrismaClient;

  beforeAll(async () => {
    app = await createApp();
    await app.ready();
    prisma = app.container.resolve<PrismaClient>('prisma');
  });

  afterAll(async () => {
    await app.close();
  });

  const testUser = {
    email: `test-${crypto.randomUUID()}@example.com`,
    password: 'Password123!@#',
    firstName: 'Test',
    lastName: 'User',
    organizationName: 'Auth E2E Organization',
  };

  let userId: string;
  let accessToken: string;
  let refreshTokenCookie: string;

  it('should register a new unverified user WITHOUT issuing an access token, refresh cookie, or active session (IRA-009)', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/register',
      remoteAddress: '10.10.0.1',
      payload: testUser,
    });

    expect(response.statusCode).toBe(201);
    const body = response.json();
    expect(body.success).toBe(true);
    expect(body.data.requiresEmailVerification).toBe(true);
    expect(body.data.accessToken).toBeNull();
    expect(body.data.session).toBeNull();
    expect(body.data.user.email).toBe(testUser.email);
    expect(body.data.user.isEmailVerified).toBe(false);
    expect(body.data.user.organizationId).toBeDefined();
    expect(response.headers['set-cookie']).toBeUndefined();
    userId = body.data.user.id;

    // Verify ZERO sessions and ZERO refresh tokens were created prior to email verification
    expect(await prisma.session.count({ where: { userId } })).toBe(0);
    expect(await prisma.refreshToken.count({ where: { userId } })).toBe(0);

    // Verify an EmailVerification record was persisted
    const verificationRow = await prisma.emailVerification.findFirst({
      where: { userId },
    });
    expect(verificationRow).not.toBeNull();
  });

  it('IRA-009 defense-in-depth: rejects any pre-existing session or refresh token belonging to an unverified user (403 EMAIL_NOT_VERIFIED)', async () => {
    const tokenService = app.container.resolve<{
      generateAccessToken: (p: {
        sub: string;
        sessionId: string;
        email: string;
        role: string;
        orgId: string;
      }) => string;
      hashToken: (raw: string) => string;
    }>('jwtTokenService');
    const sessionCache = app.container.resolve<{
      setSessionValid: (sid: string, uid: string, ttl: number) => Promise<void>;
      isSessionValid: (sid: string) => Promise<boolean>;
    }>('sessionCache');

    const membership = await prisma.organizationMembership.findFirstOrThrow({
      where: { userId },
    });

    // Simulate a legacy/pre-existing DB session + Redis cache + refresh token for an unverified user
    const forgedSession = await prisma.session.create({
      data: {
        userId,
        organizationId: membership.organizationId,
        expiresAt: new Date(Date.now() + 3600_000),
      },
    });
    const rawRefresh = crypto.randomBytes(32).toString('hex');
    const refreshRow = await prisma.refreshToken.create({
      data: {
        userId,
        sessionId: forgedSession.id,
        tokenHash: tokenService.hashToken(rawRefresh),
        familyId: crypto.randomUUID(),
        expiresAt: new Date(Date.now() + 3600_000),
      },
    });
    await sessionCache.setSessionValid(forgedSession.id, userId, 3600);

    const forgedJwt = tokenService.generateAccessToken({
      sub: userId,
      sessionId: forgedSession.id,
      email: testUser.email,
      role: 'ORG_ADMIN',
      orgId: membership.organizationId,
    });

    // Protected route MUST reject unverified user with 403 EMAIL_NOT_VERIFIED and purge Redis cache
    const meRes = await app.inject({
      method: 'GET',
      url: '/api/v1/users/me',
      remoteAddress: '10.10.0.11',
      headers: { authorization: `Bearer ${forgedJwt}` },
    });
    expect(meRes.statusCode).toBe(403);
    expect(meRes.json().error.code).toBe('EMAIL_NOT_VERIFIED');
    expect(await sessionCache.isSessionValid(forgedSession.id)).toBe(false);

    // Refresh endpoint MUST reject unverified user with 403, revoke session & refresh family, and clear cookie
    const refreshRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/refresh',
      remoteAddress: '10.10.0.12',
      headers: { cookie: `veyonix_refresh=${rawRefresh}` },
    });
    expect(refreshRes.statusCode).toBe(403);
    expect(refreshRes.json().error.code).toBe('EMAIL_NOT_VERIFIED');

    const updatedSession = await prisma.session.findUniqueOrThrow({
      where: { id: forgedSession.id },
    });
    const updatedRefresh = await prisma.refreshToken.findUniqueOrThrow({
      where: { id: refreshRow.id },
    });
    expect(updatedSession.revokedAt).not.toBeNull();
    expect(updatedRefresh.revokedAt).not.toBeNull();
  });

  it('should reject expired email verification tokens and reject login before email is verified with HTTP 403', async () => {
    const expiredRawToken = crypto.randomBytes(32).toString('hex');
    const expiredHash = crypto.createHash('sha256').update(expiredRawToken).digest('hex');
    await prisma.emailVerification.create({
      data: {
        userId,
        tokenHash: expiredHash,
        expiresAt: new Date(Date.now() - 60_000),
      },
    });

    const expiredRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/verify-email',
      remoteAddress: '10.10.0.13',
      payload: { token: expiredRawToken },
    });
    expect(expiredRes.statusCode).toBe(401);

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: '10.10.0.2',
      payload: {
        email: testUser.email,
        password: testUser.password,
      },
    });

    expect(response.statusCode).toBe(403);
    const body = response.json();
    expect(body.success).toBe(false);
    expect(body.error.code).toBe('EMAIL_NOT_VERIFIED');
  });

  it('should verify email via /api/v1/auth/verify-email and reject token replay', async () => {
    const rawVerifyToken = crypto.randomBytes(32).toString('hex');
    const tokenHash = crypto.createHash('sha256').update(rawVerifyToken).digest('hex');

    await prisma.emailVerification.create({
      data: {
        userId,
        tokenHash,
        expiresAt: new Date(Date.now() + 60 * 60 * 1000),
      },
    });

    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/verify-email',
      remoteAddress: '10.10.0.3',
      payload: { token: rawVerifyToken },
    });

    expect(response.statusCode).toBe(200);
    expect(response.json().success).toBe(true);

    // Replaying the consumed verification token MUST fail with 401
    const replayRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/verify-email',
      remoteAddress: '10.10.0.14',
      payload: { token: rawVerifyToken },
    });
    expect(replayRes.statusCode).toBe(401);
  });

  it('should fail login with invalid credentials returning HTTP 401', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: '10.10.0.4',
      payload: {
        email: testUser.email,
        password: 'WrongPassword123!',
      },
    });

    expect(response.statusCode).toBe(401);
    const body = response.json();
    expect(body.success).toBe(false);
    expect(body.error.code).toBe('INVALID_CREDENTIALS');
  });

  it('should login an existing verified user', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: '10.10.0.5',
      payload: {
        email: testUser.email,
        password: testUser.password,
      },
    });

    expect(response.statusCode).toBe(200);
    const body = response.json();
    expect(body.success).toBe(true);
    expect(body.data.accessToken).toBeDefined();
    expect(body.data.user.email).toBe(testUser.email);

    accessToken = body.data.accessToken;

    const cookies = response.headers['set-cookie'];
    if (Array.isArray(cookies)) {
      refreshTokenCookie = cookies.find((c) => c.startsWith('veyonix_refresh=')) as string;
    } else if (typeof cookies === 'string') {
      refreshTokenCookie = cookies;
    }

    expect(refreshTokenCookie).toBeDefined();
    expect(refreshTokenCookie).toContain('veyonix_refresh=');
  });

  it('should get current user profile and active sessions using access token', async () => {
    const meRes = await app.inject({
      method: 'GET',
      url: '/api/v1/users/me',
      remoteAddress: '10.10.0.6',
      headers: {
        authorization: `Bearer ${accessToken}`,
      },
    });

    expect(meRes.statusCode).toBe(200);
    const meBody = meRes.json();
    expect(meBody.success).toBe(true);
    expect(meBody.data.email).toBe(testUser.email);

    const sessionsRes = await app.inject({
      method: 'GET',
      url: '/api/v1/users/me/sessions',
      remoteAddress: '10.10.0.6',
      headers: {
        authorization: `Bearer ${accessToken}`,
      },
    });

    expect(sessionsRes.statusCode).toBe(200);
    const sessionsBody = sessionsRes.json();
    expect(sessionsBody.success).toBe(true);
    expect(Array.isArray(sessionsBody.data.sessions)).toBe(true);
    expect(sessionsBody.data.sessions.length).toBeGreaterThanOrEqual(1);
    expect(sessionsBody.data.sessions.some((s: { isCurrent: boolean }) => s.isCurrent)).toBe(true);
  });

  it('should fail getting user profile without access token', async () => {
    const response = await app.inject({
      method: 'GET',
      url: '/api/v1/users/me',
      remoteAddress: '10.10.0.7',
    });

    expect(response.statusCode).toBe(401);
  });

  it('should refresh token using refresh cookie', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/refresh',
      remoteAddress: '10.10.0.8',
      headers: {
        cookie: refreshTokenCookie,
      },
    });

    expect(response.statusCode).toBe(200);
    const body = response.json();
    expect(body.success).toBe(true);
    expect(body.data.accessToken).toBeDefined();

    accessToken = body.data.accessToken;

    const cookies = response.headers['set-cookie'];
    if (Array.isArray(cookies)) {
      refreshTokenCookie = cookies.find((c) => c.startsWith('veyonix_refresh=')) as string;
    } else if (typeof cookies === 'string') {
      refreshTokenCookie = cookies;
    }
  });

  it('should fail refresh without refresh token', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/refresh',
      remoteAddress: '10.10.0.9',
    });

    expect(response.statusCode).toBe(401);
  });

  it('should logout user successfully and revoke session immediately', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/logout',
      remoteAddress: '10.10.0.10',
      headers: {
        authorization: `Bearer ${accessToken}`,
        cookie: refreshTokenCookie,
      },
    });

    expect(response.statusCode).toBe(200);

    const cookies = response.headers['set-cookie'];
    let clearCookieFound = false;

    if (Array.isArray(cookies)) {
      clearCookieFound = cookies.some(
        (c) =>
          c.includes('veyonix_refresh=;') ||
          c.includes('Max-Age=0') ||
          c.includes('expires=Thu, 01 Jan 1970'),
      );
    } else if (typeof cookies === 'string') {
      clearCookieFound =
        cookies.includes('veyonix_refresh=;') ||
        cookies.includes('Max-Age=0') ||
        cookies.includes('expires=Thu, 01 Jan 1970');
    }

    expect(clearCookieFound).toBe(true);

    const afterLogout = await app.inject({
      method: 'GET',
      url: '/api/v1/users/me',
      remoteAddress: '10.10.0.10',
      headers: {
        authorization: `Bearer ${accessToken}`,
      },
    });

    expect(afterLogout.statusCode).toBe(401);
  });

  it('IRA-009: rejects forged orgId claim mismatched with session.organizationId, revokes session on revoked membership during refresh, and handles concurrent refresh races atomically', async () => {
    // 1. Fresh verified login
    const loginRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: '10.10.0.20',
      payload: { email: testUser.email, password: testUser.password },
    });
    expect(loginRes.statusCode).toBe(200);
    const sessionId = loginRes.json().data.session.id as string;
    const cookies = loginRes.headers['set-cookie'];
    const cookieHeader = Array.isArray(cookies)
      ? (cookies.find((c) => c.startsWith('veyonix_refresh=')) as string)
      : (cookies as string);

    // 2. Forged JWT with wrong orgId for a valid active session MUST fail with 401
    const tokenService = app.container.resolve<{
      generateAccessToken: (p: {
        sub: string;
        sessionId: string;
        email: string;
        role: string;
        orgId: string;
      }) => string;
    }>('jwtTokenService');
    const forgedOrgToken = tokenService.generateAccessToken({
      sub: userId,
      sessionId,
      email: testUser.email,
      role: 'ORG_ADMIN',
      orgId: crypto.randomUUID(),
    });
    const forgedRes = await app.inject({
      method: 'GET',
      url: '/api/v1/users/me',
      remoteAddress: '10.10.0.21',
      headers: { authorization: `Bearer ${forgedOrgToken}` },
    });
    expect(forgedRes.statusCode).toBe(401);
    expect(forgedRes.json().error.code).toBe('AUTH_SESSION_EXPIRED');

    // 3. Re-login and test concurrent refresh race: at most 1 succeeds and racer triggers compromise + clearCookie
    const loginRes2 = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: '10.10.0.22',
      payload: { email: testUser.email, password: testUser.password },
    });
    expect(loginRes2.statusCode).toBe(200);
    const raceCookies = loginRes2.headers['set-cookie'];
    const raceCookie = Array.isArray(raceCookies)
      ? (raceCookies.find((c) => c.startsWith('veyonix_refresh=')) as string)
      : (raceCookies as string);

    const [rA, rB] = await Promise.all([
      app.inject({
        method: 'POST',
        url: '/api/v1/auth/refresh',
        remoteAddress: '10.10.0.23',
        headers: { cookie: raceCookie },
      }),
      app.inject({
        method: 'POST',
        url: '/api/v1/auth/refresh',
        remoteAddress: '10.10.0.24',
        headers: { cookie: raceCookie },
      }),
    ]);
    const codes = [rA.statusCode, rB.statusCode].sort();
    expect(codes).toEqual([200, 401]);
    const wonRace = rA.statusCode === 200 ? rA : rB;
    const failedRace = rA.statusCode === 401 ? rA : rB;
    expect(failedRace.json().error.code).toBe('REFRESH_TOKEN_FAMILY_COMPROMISED');
    const clearedHeader = String(failedRace.headers['set-cookie'] ?? '');
    expect(
      clearedHeader.includes('veyonix_refresh=;') ||
        clearedHeader.includes('Max-Age=0') ||
        clearedHeader.includes('expires=Thu, 01 Jan 1970'),
    ).toBe(true);

    // Even the race winner's access token MUST now be rejected (all sessions revoked on compromise)
    const winnerMeRes = await app.inject({
      method: 'GET',
      url: '/api/v1/users/me',
      remoteAddress: '10.10.0.28',
      headers: { authorization: `Bearer ${wonRace.json().data.accessToken as string}` },
    });
    expect(winnerMeRes.statusCode).toBe(401);

    // 4. Re-login, deactivate bound organization membership, verify refresh revokes BOTH refresh family AND DB/Redis session
    const loginRes3 = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: '10.10.0.25',
      payload: { email: testUser.email, password: testUser.password },
    });
    expect(loginRes3.statusCode).toBe(200);
    const activeToken3 = loginRes3.json().data.accessToken as string;
    const sessionId3 = loginRes3.json().data.session.id as string;
    const cookies3 = loginRes3.headers['set-cookie'];
    const cookie3 = Array.isArray(cookies3)
      ? (cookies3.find((c) => c.startsWith('veyonix_refresh=')) as string)
      : (cookies3 as string);

    await prisma.organizationMembership.updateMany({
      where: { userId },
      data: { isActive: false },
    });

    const revokedMemRefresh = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/refresh',
      remoteAddress: '10.10.0.26',
      headers: { cookie: cookie3 },
    });
    expect(revokedMemRefresh.statusCode).toBe(401);

    // Session MUST now be revoked in DB AND rejected on /users/me immediately (no stale Redis session!)
    const dbSess3 = await prisma.session.findUniqueOrThrow({ where: { id: sessionId3 } });
    expect(dbSess3.revokedAt).not.toBeNull();
    expect(dbSess3.revokedReason).toBe('MEMBERSHIP_REVOKED');

    const meAfterRevoke = await app.inject({
      method: 'GET',
      url: '/api/v1/users/me',
      remoteAddress: '10.10.0.27',
      headers: { authorization: `Bearer ${activeToken3}` },
    });
    expect(meAfterRevoke.statusCode).toBe(401);

    // Suppress unused variable warning for initial cookie
    expect(cookieHeader).toContain('veyonix_refresh=');
  });

  it('Tier 0M.5 (F1): rejects cross-site CSRF refresh requests (Sec-Fetch-Site: cross-site and untrusted Origin) with 403 while allowing CORS_ORIGINS', async () => {
    const csrfUser = {
      email: `csrf-${crypto.randomUUID()}@example.com`,
      password: 'Password123!@#',
      firstName: 'Csrf',
      lastName: 'Guard',
      organizationName: 'Auth CSRF Org',
    };
    const regRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/register',
      remoteAddress: '10.10.0.39',
      payload: csrfUser,
    });
    expect(regRes.statusCode).toBe(201);
    const csrfUserId = regRes.json().data.user.id as string;
    await prisma.user.update({
      where: { id: csrfUserId },
      data: { isEmailVerified: true },
    });

    const loginRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      remoteAddress: '10.10.0.40',
      payload: { email: csrfUser.email, password: csrfUser.password },
    });
    expect(loginRes.statusCode).toBe(200);
    const setCookies = loginRes.headers['set-cookie'];
    const refreshCookie = Array.isArray(setCookies)
      ? (setCookies.find((c) => c.startsWith('veyonix_refresh=')) as string)
      : (setCookies as string);
    expect(refreshCookie).toContain('HttpOnly');
    expect(refreshCookie).toMatch(/SameSite=Strict/i);

    // 1. Cross-site Sec-Fetch-Site MUST be rejected with 403 CSRF_REJECTED without rotating/revoking cookie
    const crossSiteRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/refresh',
      remoteAddress: '10.10.0.41',
      headers: {
        cookie: refreshCookie,
        'sec-fetch-site': 'cross-site',
        origin: 'https://attacker.example',
      },
    });
    expect(crossSiteRes.statusCode).toBe(403);
    expect(crossSiteRes.json().error.code).toBe('CSRF_REJECTED');

    // 2. Untrusted Origin on cookie-authenticated refresh MUST be rejected with 403 CSRF_REJECTED
    const badOriginRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/refresh',
      remoteAddress: '10.10.0.42',
      headers: {
        cookie: refreshCookie,
        origin: 'https://evil-tenant.example',
      },
    });
    expect(badOriginRes.statusCode).toBe(403);
    expect(badOriginRes.json().error.code).toBe('CSRF_REJECTED');

    // 3. Legitimate allowlisted origin (default CORS_ORIGINS includes http://localhost:5173) succeeds
    const validOriginRes = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/refresh',
      remoteAddress: '10.10.0.43',
      headers: {
        cookie: refreshCookie,
        origin: 'http://localhost:5173',
        'sec-fetch-site': 'same-origin',
        'x-requested-with': 'Veyonix',
      },
    });
    expect(validOriginRes.statusCode).toBe(200);
    expect(validOriginRes.json().data.accessToken).toBeTruthy();
  });
});
