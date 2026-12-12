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

  it('should register a new user into an isolated organization', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/register',
      remoteAddress: '10.10.0.1',
      payload: testUser,
    });

    expect(response.statusCode).toBe(201);
    const body = response.json();
    expect(body.success).toBe(true);
    expect(body.data.user.email).toBe(testUser.email);
    expect(body.data.user.organizationId).toBeDefined();
    expect(body.data.accessToken).toBeDefined();
    userId = body.data.user.id;

    // Verify an EmailVerification record was persisted
    const verificationRow = await prisma.emailVerification.findFirst({
      where: { userId },
    });
    expect(verificationRow).not.toBeNull();
  });

  it('should reject login before email is verified with HTTP 403', async () => {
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

  it('should verify email via /api/v1/auth/verify-email', async () => {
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
});
