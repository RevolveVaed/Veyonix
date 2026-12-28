import { describe, it, expect } from 'vitest';
import {
  sanitizeTelemetryPayload,
  sanitizeTelemetryUrl,
} from '@modules/privacy/domain/TelemetrySanitizer';
import { loggerConfig } from '@config/logger';

describe('Tier 0G — Adversarial Telemetry Sanitizer & Logger Redaction (T0G-SEC-006 / T0G-OBS-001)', () => {
  it('T0G-SEC-006: redacts consecutive JWT path segments without RegExp lastIndex state bypass', () => {
    const jwt1 =
      'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
    const jwt2 = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMiJ9.AnotherValidSignatureSegment1234567890';
    const res = sanitizeTelemetryUrl(`https://portal.scaler.edu/sso/${jwt1}/${jwt2}/profile`);
    expect(res.sanitizedUrl).toBe(
      'https://portal.scaler.edu/sso/[REDACTED_TOKEN]/[REDACTED_TOKEN]/profile',
    );
    expect(res.sanitizedUrl).not.toContain('eyJ');
  });

  it('T0G-SEC-006: strips percent-encoded and double-encoded query/fragment smuggling and unsafe schemes', () => {
    const singleEncoded = sanitizeTelemetryUrl(
      'https://auth.scaler.edu/callback%3Ftoken%3Dsecret_otp_999%23frag',
    );
    expect(singleEncoded.sanitizedUrl).toBe('https://auth.scaler.edu/callback');
    expect(singleEncoded.sanitizedUrl).not.toContain('secret_otp_999');

    const doubleEncoded = sanitizeTelemetryUrl(
      'https://auth.scaler.edu/next%253Fcode%253Dsuper_secret_code',
    );
    expect(doubleEncoded.sanitizedUrl).toBe('https://auth.scaler.edu/next');
    expect(doubleEncoded.sanitizedUrl).not.toContain('super_secret_code');

    const protoRel = sanitizeTelemetryUrl('//cdn.scaler.edu/assets?auth=leak123#hash');
    expect(protoRel.sanitizedUrl).toBe('https://cdn.scaler.edu/assets');

    for (const bad of [
      'vbscript:msgbox(1)',
      'blob:https://scaler.edu/1234',
      'file:///etc/passwd',
      'mailto:student@scaler.edu?subject=reset&body=otp1234',
      'javascript:alert(1)',
      'data:text/html;base64,abc',
    ]) {
      expect(sanitizeTelemetryUrl(bad).sanitizedUrl).toBe('[REDACTED_UNSAFE_URI]');
    }
  });

  it('T0G-SEC-006: drops prototype-pollution keys and sanitizes case-insensitive URL/header keys', () => {
    const malicious = JSON.parse(
      '{"__proto__":{"polluted":true},"constructor":{"bad":1},"prototype":{"x":2},"Referer":"https://app.scaler.edu/reset?token=leak999","URL":"ftp://admin:superpass@files.scaler.edu/dump.zip","X-Auth-Header":"secret123","pan":"ABCDE1234F","safeCount":42}',
    );
    const cleaned = sanitizeTelemetryPayload(malicious)!;
    expect(Object.prototype.hasOwnProperty.call(cleaned, '__proto__')).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(cleaned, 'constructor')).toBe(false);
    expect(Object.prototype.hasOwnProperty.call(cleaned, 'prototype')).toBe(false);
    expect(cleaned['Referer']).toBe('https://app.scaler.edu/reset');
    expect(cleaned['URL']).toBe('ftp://files.scaler.edu/dump.zip');
    expect(cleaned['X-Auth-Header']).toBe('[REDACTED]');
    expect(cleaned['pan']).toBe('[REDACTED]');
    expect(cleaned['safeCount']).toBe(42);
  });

  it('T0G-OBS-001: Pino req serializer strips raw query strings and redacts sensitive fields', () => {
    const reqSerializer = loggerConfig.serializers?.req;
    expect(reqSerializer).toBeDefined();
    const serialized = reqSerializer!({
      id: 'req-1',
      method: 'GET',
      url: '/api/v1/auth/verify-email?token=super_secret_verification_token_123',
      socket: { remoteAddress: '127.0.0.1' },
    } as never);
    expect(serialized.url).toBe('/api/v1/auth/verify-email');
    expect(serialized.url).not.toContain('super_secret_verification_token_123');
    const paths = (loggerConfig.redact as { paths: string[] }).paths;
    expect(paths).toContain('*.REDIS_PASSWORD');
    expect(paths).toContain('*.artifactPath');
    expect(paths).toContain('*.ed25519PrivateKey');
  });
});
