import { describe, it, expect } from 'vitest';
import {
  sanitizeTelemetryPayload,
  sanitizeTelemetryUrl,
} from '../../../src/modules/privacy/domain/TelemetrySanitizer';
import {
  C2_COMMAND_CAPABILITIES,
  getCommandCapability,
  isCommandDispatchable,
} from '../../../src/modules/devices/domain/c2-capabilities';

describe('Tier 0F — Workstream E2: Telemetry & URL Privacy Sanitizer', () => {
  it('strips query parameters, fragments, credentials, and hex tokens structurally via WHATWG URL', () => {
    const raw =
      'https://alice:TopSecret123@Portal.Scaler.Edu/verify/0123456789abcdef0123456789abcdef?token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig12345678&code=9988#access_token=abc';
    const result = sanitizeTelemetryUrl(raw);

    expect(result.strippedQueryOrFragment).toBe(true);
    expect(result.domain).toBe('portal.scaler.edu');
    expect(result.sanitizedUrl).toBe('https://portal.scaler.edu/verify/[REDACTED_TOKEN]');
    expect(result.sanitizedUrl).not.toContain('TopSecret123');
    expect(result.sanitizedUrl).not.toContain('token=');
    expect(result.sanitizedUrl).not.toContain('access_token');
    expect(result.sanitizedUrl).not.toContain('9988');
  });

  it('rejects javascript: and data: URIs to a static safe marker', () => {
    expect(sanitizeTelemetryUrl('javascript:alert(document.cookie)').sanitizedUrl).toBe(
      '[REDACTED_UNSAFE_URI]',
    );
    expect(sanitizeTelemetryUrl('data:text/html;base64,PHNjcmlwdD4=').sanitizedUrl).toBe(
      '[REDACTED_UNSAFE_URI]',
    );
  });

  it('recursively redacts sensitive keys, headers, inline JWTs, and Bearer credentials', () => {
    const cleaned = sanitizeTelemetryPayload({
      domain: 'docs.scaler.com',
      url: 'https://docs.scaler.com/course?session=xyz123',
      authorization: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYSJ9.abcdef123456',
      cookie: 'veyonix_refresh=secret_cookie_val',
      nested: {
        password: 'MyPassword!1',
        apiKey: 'rk_live_123456',
        aadhaar: '1234-5678-9012',
        note: 'Header was Bearer supersecret99999 and token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature123',
      },
      durationMs: 4200,
    });

    expect(cleaned).not.toBeNull();
    expect(cleaned!['domain']).toBe('docs.scaler.com');
    expect(cleaned!['url']).toBe('https://docs.scaler.com/course');
    expect(cleaned!['authorization']).toBe('[REDACTED]');
    expect(cleaned!['cookie']).toBe('[REDACTED]');
    const nested = cleaned!['nested'] as Record<string, unknown>;
    expect(nested['password']).toBe('[REDACTED]');
    expect(nested['apiKey']).toBe('[REDACTED]');
    expect(nested['aadhaar']).toBe('[REDACTED]');
    expect(String(nested['note'])).not.toContain('supersecret99999');
    expect(String(nested['note'])).toContain('[REDACTED_JWT]');
    expect(cleaned!['durationMs']).toBe(4200);
  });
});

describe('Tier 0F — Workstream C: C2 14-Command Capability Manifest', () => {
  it('inventories all 14 commands using only the 5 authoritative classifications', () => {
    const allowed = new Set([
      'SUPPORTED',
      'PARTIALLY_SUPPORTED',
      'UNSUPPORTED',
      'UNSAFE_TO_ENABLE',
      'BLOCKED_BY_PLATFORM',
    ]);
    expect(C2_COMMAND_CAPABILITIES).toHaveLength(14);
    for (const cap of C2_COMMAND_CAPABILITIES) {
      expect(allowed.has(cap.classification)).toBe(true);
      expect(cap.defaultTimeoutSecs).toBeGreaterThan(0);
    }
  });

  it('forbids dispatching UNSUPPORTED and UNSAFE_TO_ENABLE commands', () => {
    for (const blocked of [
      'QUARANTINE_DEVICE',
      'SHUTDOWN_AGENT',
      'REFRESH_CERTIFICATE',
      'UPDATE_CONFIGURATION',
    ]) {
      const check = isCommandDispatchable(blocked);
      expect(check.dispatchable).toBe(false);
      expect(getCommandCapability(blocked)).toBeDefined();
    }

    for (const allowed of [
      'GET_AGENT_STATUS',
      'REFRESH_POLICY',
      'SYNC_TELEMETRY',
      'COLLECT_DIAGNOSTICS',
      'ENABLE_FOCUS_MODE',
      'DISABLE_FOCUS_MODE',
      'RESTART_AGENT',
      'LOCK_DEVICE',
    ]) {
      expect(isCommandDispatchable(allowed).dispatchable).toBe(true);
    }
  });
});
