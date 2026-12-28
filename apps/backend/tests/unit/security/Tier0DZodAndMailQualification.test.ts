import * as http from 'node:http';
import * as net from 'node:net';
import * as tls from 'node:tls';
import { execFileSync } from 'node:child_process';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { describe, it, expect } from 'vitest';
import { PolicyAction } from '@veyonix/shared-types';

import { envBoolean, optionalEnvBoolean, parseEnvFromRecord } from '@config/index';
import { classifyDeviceHeartbeat } from '@config/agent';
import {
  logTelemetrySchema,
  MAX_TELEMETRY_BATCH_SIZE,
} from '@modules/analytics/application/commands/LogTelemetry.command';
import { RegisterUserSchema, VerifyEmailSchema } from '@modules/identity/application/dtos/auth.dto';
import { ListMembersSchema } from '@modules/organizations/application/dtos/organization.dto';
import {
  CreatePolicySchema,
  AssignPolicySchema,
} from '@modules/policies/application/dtos/policy.dto';
import { TargetType } from '@modules/policies/domain/entities/PolicyAssignment.entity';
import { errorHandler } from '@/presentation/error-handler';
import {
  MailDeliveryError,
  ResendMailTransport,
  SmtpMailTransport,
  sanitizeMailError,
} from '@shared/mail/MailTransport';

function generateSelfSignedCert(): { key: Buffer; cert: Buffer; cleanup: () => void } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'veyonix-tls-test-'));
  const keyPath = path.join(dir, 'key.pem');
  const certPath = path.join(dir, 'cert.pem');
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-keyout',
      keyPath,
      '-out',
      certPath,
      '-days',
      '1',
      '-nodes',
      '-subj',
      '/CN=127.0.0.1',
      '-addext',
      'subjectAltName=IP:127.0.0.1,DNS:localhost',
    ],
    { stdio: 'ignore' },
  );
  return {
    key: fs.readFileSync(keyPath),
    cert: fs.readFileSync(certPath),
    cleanup: () => fs.rmSync(dir, { recursive: true, force: true }),
  };
}

describe('Tier 0D — Workstream C1: Zod v4 Validation & Error Contract Qualification', () => {
  it('validates strict envBoolean and optionalEnvBoolean transformations under Zod v4', () => {
    expect(envBoolean(false).parse(undefined)).toBe(false);
    expect(envBoolean(true).parse(undefined)).toBe(true);
    expect(envBoolean(false).parse('true')).toBe(true);
    expect(envBoolean(true).parse('false')).toBe(false);
    expect(envBoolean(false).parse('1')).toBe(true);
    expect(envBoolean(true).parse('0')).toBe(false);
    expect(envBoolean(false).safeParse('yes').success).toBe(false);
    expect(envBoolean(false).safeParse('').success).toBe(false);

    expect(optionalEnvBoolean().parse(undefined)).toBeUndefined();
    expect(optionalEnvBoolean().parse('false')).toBe(false);
    expect(optionalEnvBoolean().safeParse('enabled').success).toBe(false);

    const parsed = parseEnvFromRecord({
      NODE_ENV: 'test',
      DATABASE_URL: 'postgresql://user:pass@127.0.0.1:5432/veyonix_test',
      JWT_ACCESS_SECRET: 'a'.repeat(32),
      JWT_REFRESH_SECRET: 'b'.repeat(32),
      JWT_AGENT_SECRET: 'c'.repeat(32),
    });
    expect(parsed.success).toBe(true);
    if (parsed.success) {
      expect(parsed.data.SWAGGER_ENABLED).toBe(true);
      expect(parsed.data.RLS_ENFORCE_RUNTIME_ROLE).toBe(false);
    }
  });

  it('rejects oversized constrained collections, malformed inputs, and preserves nested/nullable schemas', () => {
    const oversized = Array.from({ length: MAX_TELEMETRY_BATCH_SIZE + 1 }, () => ({
      url: 'https://example.com',
      domain: 'example.com',
      action: PolicyAction.ALLOW,
      visitedAt: '2026-12-22T00:00:00Z',
    }));
    const overRes = logTelemetrySchema.safeParse({ visits: oversized });
    expect(overRes.success).toBe(false);

    const validTel = logTelemetrySchema.parse({
      visits: [
        {
          url: 'https://example.com/a',
          domain: 'example.com',
          action: PolicyAction.BLOCK,
          visitedAt: '2026-12-22T01:02:03Z',
        },
      ],
    });
    expect(validTel.visits[0]?.visitedAt).toBeInstanceOf(Date);
    expect(validTel.appUsages).toEqual([]);

    expect(
      ListMembersSchema.parse({
        organizationId: '0193a8f2-4b5a-7a3d-8f12-123456789abc',
        isActive: 'false',
      }),
    ).toMatchObject({ isActive: false, limit: 20 });

    const omittedActive = ListMembersSchema.parse({
      organizationId: '0193a8f2-4b5a-7a3d-8f12-123456789abc',
    });
    expect(omittedActive.isActive).toBeUndefined();
    expect(omittedActive.limit).toBe(20);

    expect(
      CreatePolicySchema.parse({
        name: 'Strict Web',
        description: 'Block social media',
        payload: { nested: { enabled: true }, count: 2 },
        createdBy: 'admin-1',
      }).payload,
    ).toEqual({ nested: { enabled: true }, count: 2 });

    expect(
      AssignPolicySchema.parse({
        policyId: 'pol-1',
        targetType: TargetType.DEVICE,
        targetId: 'dev-1',
      }).priority,
    ).toBe(0);

    expect(VerifyEmailSchema.safeParse({ token: '' }).success).toBe(false);
    expect(
      RegisterUserSchema.safeParse({
        email: 'not-an-email',
        password: 'short',
        firstName: '',
        lastName: 'User',
      }).success,
    ).toBe(false);
  });

  it('preserves RFC 7807 + 422 errorHandler contract for Zod v4 ZodError', () => {
    const parseResult = RegisterUserSchema.safeParse({
      email: 'invalid',
      password: '123',
      firstName: '',
      lastName: '',
    });
    expect(parseResult.success).toBe(false);
    if (parseResult.success) return;

    let statusCode = 0;
    let body: Record<string, unknown> = {};
    const mockReply = {
      status(code: number) {
        statusCode = code;
        return this;
      },
      send(payload: Record<string, unknown>) {
        body = payload;
        return this;
      },
    };
    const mockRequest = {
      id: 'req-zod4-1',
      url: '/api/v1/auth/register',
      log: { warn: () => undefined, error: () => undefined },
    };

    errorHandler(parseResult.error as unknown as Error, mockRequest as never, mockReply as never);
    expect(statusCode).toBe(422);
    expect(body['success']).toBe(false);
    expect(body['status']).toBe(422);
    expect((body['error'] as { code: string; details: unknown[] }).code).toBe('VALIDATION_ERROR');
    expect((body['error'] as { details: unknown[] }).details.length).toBeGreaterThanOrEqual(3);
  });
});

describe('Tier 0D — Workstream E: TLS SMTP, AUTH PLAIN & Resend Transport Qualification', () => {
  it('negotiates real TLSv1.2+ with CA verification, AUTH PLAIN, MIME UTF-8, and dot-stuffing', async () => {
    const { key, cert, cleanup } = generateSelfSignedCert();
    const captured: { authLine?: string; data?: string } = {};

    const server = tls.createServer({ key, cert }, (socket) => {
      let inData = false;
      let buf = '';
      let dataBuf = '';
      socket.write('220 tls-smtp.veyonix.local ESMTP Ready\r\n');

      socket.on('data', (chunk) => {
        const str = chunk.toString('utf8');
        if (inData) {
          dataBuf += str;
          if (dataBuf.includes('\r\n.\r\n')) {
            captured.data = dataBuf.split('\r\n.\r\n')[0];
            inData = false;
            dataBuf = '';
            socket.write('250 2.0.0 OK tls-queued\r\n');
          }
          return;
        }
        buf += str;
        const lines = buf.split('\r\n');
        buf = lines.pop() ?? '';
        for (const line of lines) {
          if (line.startsWith('EHLO')) {
            socket.write('250-tls-smtp.veyonix.local\r\n250 AUTH PLAIN\r\n');
          } else if (line.startsWith('AUTH PLAIN ')) {
            captured.authLine = line;
            const decoded = Buffer.from(line.slice('AUTH PLAIN '.length), 'base64').toString(
              'utf8',
            );
            if (decoded === '\0smtp-user\0super-secret-pass-99') {
              socket.write('235 2.7.0 Authentication successful\r\n');
            } else {
              socket.write('535 5.7.8 Authentication credentials invalid\r\n');
            }
          } else if (line.startsWith('MAIL FROM') || line.startsWith('RCPT TO')) {
            socket.write('250 2.1.0 OK\r\n');
          } else if (line === 'DATA') {
            inData = true;
            socket.write('354 End data with <CR><LF>.<CR><LF>\r\n');
          } else if (line === 'QUIT') {
            socket.write('221 Bye\r\n');
            socket.end();
          }
        }
      });
    });

    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    const addr = server.address() as net.AddressInfo;

    try {
      // 1. Untrusted self-signed cert MUST fail closed when CA is omitted
      const untrusted = new SmtpMailTransport({
        host: '127.0.0.1',
        port: addr.port,
        secure: true,
        auth: { user: 'smtp-user', pass: 'super-secret-pass-99' },
        fromName: 'Veyonix',
        fromAddress: 'noreply@veyonix.local',
      });
      await expect(
        untrusted.send({ to: 'user@example.com', subject: 'Test', text: 'Body' }),
      ).rejects.toThrow(MailDeliveryError);

      // 2. Trusted CA + valid AUTH PLAIN + UTF-8 subject + dot-stuffed body succeeds
      const trusted = new SmtpMailTransport({
        host: '127.0.0.1',
        port: addr.port,
        secure: true,
        auth: { user: 'smtp-user', pass: 'super-secret-pass-99' },
        fromName: 'Veyonix',
        fromAddress: 'noreply@veyonix.local',
        tlsOptions: { ca: cert, servername: 'localhost' },
      });
      const res = await trusted.send({
        to: 'alice@example.com',
        subject: 'Veyonix — Verify café',
        text: 'Line 1\n.DotPrefixedLine\nLine 3',
      });
      expect(res.provider).toBe('SMTP');
      expect(res.messageId).toMatch(/^<.+@veyonix\.local>$/);
      expect(captured.data).toContain('Subject: =?UTF-8?B?');
      expect(captured.data).toContain('\r\n..DotPrefixedLine\r\n');

      // 3. Invalid credentials fail non-retryably (535) without leaking password
      const badCreds = new SmtpMailTransport({
        host: '127.0.0.1',
        port: addr.port,
        secure: true,
        auth: { user: 'smtp-user', pass: 'wrong-pass-secret' },
        fromName: 'Veyonix',
        fromAddress: 'noreply@veyonix.local',
        tlsOptions: { ca: cert, servername: 'localhost' },
      });
      try {
        await badCreds.send({ to: 'alice@example.com', subject: 'Fail', text: 'Body' });
        expect.unreachable('Expected SMTP_AUTH_ERROR');
      } catch (err) {
        expect(err).toBeInstanceOf(MailDeliveryError);
        const mailErr = err as MailDeliveryError;
        expect(mailErr.code).toBe('SMTP_AUTH_ERROR');
        expect(mailErr.retryable).toBe(false);
        expect(mailErr.message).not.toContain('wrong-pass-secret');
      }
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
      cleanup();
    }
  });

  it('handles SMTP timeouts, abrupt disconnects, and temporary (4xx) vs permanent (5xx) errors safely', async () => {
    let mode: 'timeout' | 'disconnect' | 'temp421' | 'perm550' = 'timeout';
    const openSockets = new Set<net.Socket>();
    const server = net.createServer((socket) => {
      openSockets.add(socket);
      socket.on('close', () => openSockets.delete(socket));
      if (mode === 'timeout') {
        socket.write('220 hang.veyonix.local ESMTP\r\n');
        // Intentionally never reply to EHLO to exercise mid-session read timeout (T0D-MAIL-001)
        return;
      }
      if (mode === 'disconnect') {
        socket.write('220 drop.veyonix.local ESMTP\r\n');
        socket.once('data', () => socket.destroy());
        return;
      }
      socket.write('220 rcpt.veyonix.local ESMTP\r\n');
      socket.on('data', (chunk) => {
        const line = chunk.toString('utf8');
        if (line.startsWith('EHLO')) socket.write('250 OK\r\n');
        else if (line.startsWith('MAIL FROM')) socket.write('250 OK\r\n');
        else if (line.startsWith('RCPT TO')) {
          socket.write(
            mode === 'temp421'
              ? '421 4.7.0 Rate limit exceeded, retry later\r\n'
              : '550 5.1.1 Mailbox does not exist\r\n',
          );
        }
      });
    });

    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    const port = (server.address() as net.AddressInfo).port;
    const transport = new SmtpMailTransport({
      host: '127.0.0.1',
      port,
      secure: false,
      timeoutMs: 150,
      fromName: 'Veyonix',
      fromAddress: 'noreply@veyonix.local',
    });

    try {
      mode = 'timeout';
      await expect(
        transport.send({ to: 'a@b.com', subject: 's', text: 't' }),
      ).rejects.toMatchObject({ code: 'SMTP_TIMEOUT', retryable: true });

      mode = 'disconnect';
      await expect(
        transport.send({ to: 'a@b.com', subject: 's', text: 't' }),
      ).rejects.toMatchObject({ code: 'SMTP_CLOSED', retryable: true });

      mode = 'temp421';
      await expect(
        transport.send({ to: 'a@b.com', subject: 's', text: 't' }),
      ).rejects.toMatchObject({ code: 'SMTP_RCPT_TO_ERROR', retryable: true });

      mode = 'perm550';
      await expect(
        transport.send({ to: 'a@b.com', subject: 's', text: 't' }),
      ).rejects.toMatchObject({ code: 'SMTP_RCPT_TO_ERROR', retryable: false });
    } finally {
      for (const s of openSockets) s.destroy();
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it('qualifies ResendMailTransport request contract, retry classification, timeout, HTTPS enforcement, and error sanitization', async () => {
    let statusToReturn = 200;
    let delayMs = 0;
    let lastAuthHeader = '';
    let lastBody: Record<string, unknown> = {};

    const server = http.createServer((req, res) => {
      lastAuthHeader = String(req.headers['authorization'] ?? '');
      let raw = '';
      req.on('data', (c) => (raw += c.toString('utf8')));
      req.on('end', () => {
        try {
          lastBody = JSON.parse(raw) as Record<string, unknown>;
        } catch {
          lastBody = {};
        }
        setTimeout(() => {
          res.writeHead(statusToReturn, { 'content-type': 'application/json' });
          if (statusToReturn === 200) {
            res.end(JSON.stringify({ id: 're_msg_123456' }));
          } else {
            res.end(JSON.stringify({ message: 'provider error' }));
          }
        }, delayMs);
      });
    });

    await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
    const port = (server.address() as net.AddressInfo).port;
    const baseOpts = {
      apiKey: 're_test_secret_key_999',
      fromName: 'Veyonix',
      fromAddress: 'noreply@veyonix.local',
      endpointUrl: `http://127.0.0.1:${port}/emails`,
      timeoutMs: 200,
    };

    try {
      // 1. Success 200
      const resend = new ResendMailTransport(baseOpts);
      const ok = await resend.send({
        to: 'user@example.com',
        subject: 'Verify Account',
        text: 'Hello',
      });
      expect(ok).toEqual({ provider: 'RESEND', messageId: 're_msg_123456' });
      expect(lastAuthHeader).toBe('Bearer re_test_secret_key_999');
      expect(lastBody).toMatchObject({
        from: 'Veyonix <noreply@veyonix.local>',
        to: ['user@example.com'],
        subject: 'Verify Account',
      });

      // 2. 401 unauthorized -> non-retryable
      statusToReturn = 401;
      await expect(
        resend.send({ to: 'user@example.com', subject: 'S', text: 'T' }),
      ).rejects.toMatchObject({ code: 'RESEND_HTTP_ERROR', retryable: false });

      // 3. 429 rate limit & 500 outage -> retryable
      statusToReturn = 429;
      await expect(
        resend.send({ to: 'user@example.com', subject: 'S', text: 'T' }),
      ).rejects.toMatchObject({ code: 'RESEND_HTTP_ERROR', retryable: true });

      statusToReturn = 500;
      await expect(
        resend.send({ to: 'user@example.com', subject: 'S', text: 'T' }),
      ).rejects.toMatchObject({ code: 'RESEND_HTTP_ERROR', retryable: true });

      // 4. Timeout
      statusToReturn = 200;
      delayMs = 500;
      await expect(
        resend.send({ to: 'user@example.com', subject: 'S', text: 'T' }),
      ).rejects.toMatchObject({ code: 'RESEND_REQUEST_ERROR', retryable: true });
      delayMs = 0;

      // 5. Rejects non-HTTPS external endpoint
      const insecure = new ResendMailTransport({
        ...baseOpts,
        endpointUrl: 'http://api.resend.com/emails',
      });
      await expect(
        insecure.send({ to: 'user@example.com', subject: 'S', text: 'T' }),
      ).rejects.toMatchObject({ code: 'RESEND_INSECURE_ENDPOINT', retryable: false });

      // 6. Bearer & AUTH PLAIN sanitization
      expect(
        sanitizeMailError('Upstream failed Bearer re_live_secret_token AUTH PLAIN dXNlcjpwYXNz'),
      ).toBe('Upstream failed Bearer [REDACTED] AUTH PLAIN [REDACTED]');
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });
});

describe('Tier 0D — Workstream I: Heartbeat Threshold Consistency', () => {
  it('classifies healthy (<=5m), degraded (5m..15m), and offline (>15m or null) consistently and rejects invalid threshold ordering', () => {
    const now = Date.UTC(2026, 11, 22, 12, 0, 0);
    expect(classifyDeviceHeartbeat(new Date(now - 60_000), now, 5, 15)).toBe('healthy');
    expect(classifyDeviceHeartbeat(new Date(now - 5 * 60_000), now, 5, 15)).toBe('healthy');
    expect(classifyDeviceHeartbeat(new Date(now - 5 * 60_000 - 1000), now, 5, 15)).toBe('degraded');
    expect(classifyDeviceHeartbeat(new Date(now - 15 * 60_000), now, 5, 15)).toBe('degraded');
    expect(classifyDeviceHeartbeat(new Date(now - 15 * 60_000 - 1000), now, 5, 15)).toBe('offline');
    expect(classifyDeviceHeartbeat(null, now, 5, 15)).toBe('offline');

    const badEnv = parseEnvFromRecord({
      NODE_ENV: 'test',
      DATABASE_URL: 'postgresql://user:pass@127.0.0.1:5432/veyonix_test',
      JWT_ACCESS_SECRET: 'a'.repeat(32),
      JWT_REFRESH_SECRET: 'b'.repeat(32),
      JWT_AGENT_SECRET: 'c'.repeat(32),
      HEARTBEAT_HEALTHY_MINUTES: '15',
      HEARTBEAT_DEGRADED_MINUTES: '10',
    });
    expect(badEnv.success).toBe(false);
  });
});
