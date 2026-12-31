/**
 * Veyonix Backend — Signed Policy Delivery & Cross-Language Compatibility Unit Tests
 * (Mission VEYONIX-T0M.8)
 *
 * Verifies:
 * - Deterministic cross-language test vectors (`policy-envelope-v1.vectors.json`) byte-for-byte
 * - All positive and negative cryptographic, audience, schema, replay, rollback & key rotation rules
 * - Private key redaction in PolicySigningService (toJSON, util.inspect, errors)
 * - Production guard rejecting test-only key IDs and RFC 8032 test seeds
 * - Fail-closed HTTP 503 behavior when policy signing key is unavailable or revoked
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as util from 'node:util';
import { describe, expect, it } from 'vitest';
import { parseEnvFromRecord } from '@config/index';
import {
  POLICY_ENVELOPE_DOMAIN_V1,
  POLICY_ENVELOPE_FORMAT_V1,
  PolicyEnvelopeError,
  buildPolicySigningMessage,
  canonicalJsonStringify,
  computePolicyConfigurationHash,
  parseEd25519PrivateKey,
  signPolicyEnvelope,
  verifyPolicyEnvelopeJson,
  type PolicyAudience,
  type PolicyReplayState,
  type PolicyTrustStore,
} from '@modules/policies/infrastructure/crypto/PolicyEnvelopeCrypto';
import {
  PolicySigningService,
  PolicySigningUnavailableError,
} from '@modules/policies/infrastructure/crypto/PolicySigningService';

// RFC 8032 Section 7.1 TEST SEEDS ONLY — NEVER USE IN PRODUCTION
const TEST_SEED_V1 = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
const TEST_SEED_V2 = '4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb';
const TEST_SEED_REVOKED = 'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7';

const ORG_ID = '0195f2c0-0000-7000-8000-000000000001';
const OTHER_ORG_ID = '0195f2c0-0000-7000-8000-000000000099';
const DEV_ID = '0195f2c0-0000-7000-8000-000000000010';
const OTHER_DEV_ID = '0195f2c0-0000-7000-8000-000000000020';

function makeTrustStore(): PolicyTrustStore {
  const k1 = parseEd25519PrivateKey(TEST_SEED_V1);
  const k2 = parseEd25519PrivateKey(TEST_SEED_V2);
  const kRev = parseEd25519PrivateKey(TEST_SEED_REVOKED);
  return {
    trustedKeys: {
      'policy-signing-test-v1': k1.publicKeyHex,
      'policy-signing-test-v2': k2.publicKeyHex,
      'policy-signing-test-revoked': kRev.publicKeyHex,
    },
    revokedKeyIds: new Set(['policy-signing-test-revoked']),
  };
}

const AUDIENCE: PolicyAudience = {
  expectedOrganizationId: ORG_ID,
  expectedDeviceId: DEV_ID,
};

describe('VEYONIX-T0M.8 — Signed Policy Envelope Protocol & Cross-Language Vectors', () => {
  it('matches shared deterministic cross-language test vectors byte-for-byte', () => {
    const vectorsPath = path.resolve(
      __dirname,
      '../../../../../docs/engineering/policy-integrity/test-vectors/policy-envelope-v1.vectors.json',
    );
    const doc = JSON.parse(fs.readFileSync(vectorsPath, 'utf8')) as {
      protocolVersion: number;
      signingDomain: string;
      audience: { organizationId: string; deviceId: string };
      testKeys: Record<
        string,
        { rfc8032TestSeedHex: string; publicKeyHex: string; revoked: boolean }
      >;
      validVectors: Array<{
        name: string;
        expectedPolicyHash: string;
        expectedSigningMessageHex: string;
        envelope: {
          formatVersion: number;
          signingDomain: string;
          keyId: string;
          payload: string;
          signature: string;
        };
      }>;
      revokedKeyVector: {
        envelope: Record<string, unknown>;
      };
    };

    expect(doc.protocolVersion).toBe(POLICY_ENVELOPE_FORMAT_V1);
    expect(doc.signingDomain).toBe(POLICY_ENVELOPE_DOMAIN_V1);

    const trustStore: PolicyTrustStore = { trustedKeys: {}, revokedKeyIds: new Set() };
    for (const [kid, meta] of Object.entries(doc.testKeys)) {
      const parsed = parseEd25519PrivateKey(meta.rfc8032TestSeedHex);
      expect(parsed.publicKeyHex).toBe(meta.publicKeyHex);
      trustStore.trustedKeys[kid] = meta.publicKeyHex;
      if (meta.revoked) trustStore.revokedKeyIds.add(kid);
    }

    const vecAudience: PolicyAudience = {
      expectedOrganizationId: doc.audience.organizationId,
      expectedDeviceId: doc.audience.deviceId,
    };

    let replayState: PolicyReplayState | null = null;
    for (const vec of doc.validVectors) {
      const msg = buildPolicySigningMessage(
        vec.envelope.formatVersion,
        vec.envelope.keyId,
        Buffer.from(vec.envelope.payload, 'utf8'),
      );
      expect(msg.toString('hex')).toBe(vec.expectedSigningMessageHex);

      const rawJson = JSON.stringify(vec.envelope);
      const verified = verifyPolicyEnvelopeJson(
        rawJson,
        trustStore,
        vecAudience,
        replayState,
        'LIVE_SYNC',
      );
      expect(verified.payload.policyHash).toBe(vec.expectedPolicyHash);
      expect(computePolicyConfigurationHash(verified.payload.configuration)).toBe(
        vec.expectedPolicyHash,
      );

      // Re-signing with production signer yields exact same signature hex
      const key = parseEd25519PrivateKey(doc.testKeys[vec.envelope.keyId]!.rfc8032TestSeedHex);
      const resigned = signPolicyEnvelope({
        keyId: vec.envelope.keyId,
        signingKey: key,
        envelopeId: verified.payload.envelopeId,
        policyId: verified.payload.policyId,
        policyVersion: verified.payload.policyVersion,
        sequence: verified.payload.sequence,
        organizationId: verified.payload.organizationId,
        scope: verified.payload.scope,
        deviceId: verified.payload.deviceId,
        configuration: verified.payload.configuration,
        compiledAt: verified.payload.compiledAt,
        issuedAt: verified.payload.issuedAt,
        rollback: verified.payload.rollback,
      });
      expect(resigned.payload).toBe(vec.envelope.payload);
      expect(resigned.signature).toBe(vec.envelope.signature);

      replayState = {
        lastAcceptedSequence: verified.payload.sequence,
        lastAcceptedPolicyVersion: verified.payload.policyVersion,
        lastEnvelopeId: verified.payload.envelopeId,
        lastPolicyHash: verified.payload.policyHash,
      };
    }

    // Revoked vector MUST be rejected
    expect(() =>
      verifyPolicyEnvelopeJson(
        JSON.stringify(doc.revokedKeyVector.envelope),
        trustStore,
        vecAudience,
        replayState,
        'LIVE_SYNC',
      ),
    ).toThrowError(PolicyEnvelopeError);
  });

  it('canonicalJsonStringify uses locale-independent codepoint sorting (matches Rust BTreeMap)', () => {
    const a = canonicalJsonStringify({ b: 1, A: 2, a: 3, Z: 4 });
    const b = canonicalJsonStringify({ Z: 4, a: 3, A: 2, b: 1 });
    expect(a).toBe('{"A":2,"Z":4,"a":3,"b":1}');
    expect(a).toBe(b);
  });

  it('rejects tampered payload, invalid signature, malformed signature, wrong org/device, unknown/revoked keys, unsupported version, replay, and unauthorized rollback', async () => {
    const ts = makeTrustStore();
    const svc = new PolicySigningService({
      keyId: 'policy-signing-test-v1',
      privateKeyHex: TEST_SEED_V1,
      allowTestKeys: true,
    });

    const { envelope: env1 } = await svc.signDevicePolicy({
      policyId: 'pol-1',
      policyVersion: 3,
      sequence: 3,
      organizationId: ORG_ID,
      deviceId: DEV_ID,
      configuration: { website_filter: { blocked_domains: ['a.example'] } },
      compiledAt: '2026-12-28T10:00:00.000Z',
      issuedAt: '2026-12-28T10:00:01.000Z',
    });

    const v1 = verifyPolicyEnvelopeJson(JSON.stringify(env1), ts, AUDIENCE, null, 'LIVE_SYNC');
    const state3: PolicyReplayState = {
      lastAcceptedSequence: v1.payload.sequence,
      lastAcceptedPolicyVersion: v1.payload.policyVersion,
      lastEnvelopeId: v1.payload.envelopeId,
      lastPolicyHash: v1.payload.policyHash,
    };

    const expectCode = (fn: () => unknown, code: string) => {
      try {
        fn();
        expect.fail(`Expected PolicyEnvelopeError(${code})`);
      } catch (err) {
        expect(err).toBeInstanceOf(PolicyEnvelopeError);
        expect((err as PolicyEnvelopeError).code).toBe(code);
      }
    };

    // 1. Modified payload
    expectCode(
      () =>
        verifyPolicyEnvelopeJson(
          JSON.stringify(env1).replace('a.example', 'b.example'),
          ts,
          AUDIENCE,
          null,
          'LIVE_SYNC',
        ),
      'INVALID_SIGNATURE',
    );

    // 2. Invalid signature
    const badSig = {
      ...env1,
      signature: (env1.signature[0] === '0' ? '1' : '0') + env1.signature.slice(1),
    };
    expectCode(
      () => verifyPolicyEnvelopeJson(JSON.stringify(badSig), ts, AUDIENCE, null, 'LIVE_SYNC'),
      'INVALID_SIGNATURE',
    );

    // 3. Malformed signature
    expectCode(
      () =>
        verifyPolicyEnvelopeJson(
          JSON.stringify({ ...env1, signature: 'xyz-short' }),
          ts,
          AUDIENCE,
          null,
          'LIVE_SYNC',
        ),
      'MALFORMED_SIGNATURE',
    );

    // 4. Unsupported format version
    expectCode(
      () =>
        verifyPolicyEnvelopeJson(
          JSON.stringify({ ...env1, formatVersion: 99 }),
          ts,
          AUDIENCE,
          null,
          'LIVE_SYNC',
        ),
      'UNSUPPORTED_ENVELOPE_VERSION',
    );

    // 5. Wrong signing domain
    expectCode(
      () =>
        verifyPolicyEnvelopeJson(
          JSON.stringify({ ...env1, signingDomain: 'VEYONIX-UPDATE-MANIFEST-V1' }),
          ts,
          AUDIENCE,
          null,
          'LIVE_SYNC',
        ),
      'INVALID_SIGNING_DOMAIN',
    );

    // 6. Modified organizationId (signed for different org)
    const { envelope: otherOrgEnv } = await svc.signDevicePolicy({
      policyId: 'pol-1',
      policyVersion: 4,
      sequence: 4,
      organizationId: OTHER_ORG_ID,
      deviceId: DEV_ID,
      configuration: {},
      compiledAt: '2026-12-28T10:00:00.000Z',
    });
    expectCode(
      () =>
        verifyPolicyEnvelopeJson(JSON.stringify(otherOrgEnv), ts, AUDIENCE, state3, 'LIVE_SYNC'),
      'AUDIENCE_MISMATCH',
    );

    // 7. Modified device audience (signed for different device)
    const { envelope: otherDevEnv } = await svc.signDevicePolicy({
      policyId: 'pol-1',
      policyVersion: 4,
      sequence: 4,
      organizationId: ORG_ID,
      deviceId: OTHER_DEV_ID,
      configuration: {},
      compiledAt: '2026-12-28T10:00:00.000Z',
    });
    expectCode(
      () =>
        verifyPolicyEnvelopeJson(JSON.stringify(otherDevEnv), ts, AUDIENCE, state3, 'LIVE_SYNC'),
      'AUDIENCE_MISMATCH',
    );

    // 8. Unknown signing key ID
    const unkSvc = new PolicySigningService({
      keyId: 'policy-signing-unknown-999',
      privateKeyHex: TEST_SEED_V1,
      allowTestKeys: true,
    });
    const { envelope: unkEnv } = await unkSvc.signDevicePolicy({
      policyId: 'pol-1',
      policyVersion: 4,
      sequence: 4,
      organizationId: ORG_ID,
      deviceId: DEV_ID,
      configuration: {},
      compiledAt: '2026-12-28T10:00:00.000Z',
    });
    expectCode(
      () => verifyPolicyEnvelopeJson(JSON.stringify(unkEnv), ts, AUDIENCE, state3, 'LIVE_SYNC'),
      'UNTRUSTED_SIGNING_KEY',
    );

    // 9. Revoked signing key
    const revSvc = new PolicySigningService({
      keyId: 'policy-signing-test-revoked',
      privateKeyHex: TEST_SEED_REVOKED,
      allowTestKeys: true,
    });
    const { envelope: revEnv } = await revSvc.signDevicePolicy({
      policyId: 'pol-1',
      policyVersion: 4,
      sequence: 4,
      organizationId: ORG_ID,
      deviceId: DEV_ID,
      configuration: {},
      compiledAt: '2026-12-28T10:00:00.000Z',
    });
    expectCode(
      () => verifyPolicyEnvelopeJson(JSON.stringify(revEnv), ts, AUDIENCE, state3, 'LIVE_SYNC'),
      'REVOKED_SIGNING_KEY',
    );

    // 10. Replay of older envelope (sequence 1 < 3)
    const { envelope: staleEnv } = await svc.signDevicePolicy({
      policyId: 'pol-1',
      policyVersion: 1,
      sequence: 1,
      organizationId: ORG_ID,
      deviceId: DEV_ID,
      configuration: {},
      compiledAt: '2026-12-28T09:00:00.000Z',
    });
    expectCode(
      () => verifyPolicyEnvelopeJson(JSON.stringify(staleEnv), ts, AUDIENCE, state3, 'LIVE_SYNC'),
      'REPLAY_DETECTED',
    );

    // 11. Unauthorized rollback (sequence 4 > 3, policyVersion 1 < 3 without rollback auth)
    const { envelope: unauthRb } = await svc.signDevicePolicy({
      policyId: 'pol-1',
      policyVersion: 1,
      sequence: 4,
      organizationId: ORG_ID,
      deviceId: DEV_ID,
      configuration: {},
      compiledAt: '2026-12-28T10:05:00.000Z',
    });
    expectCode(
      () => verifyPolicyEnvelopeJson(JSON.stringify(unauthRb), ts, AUDIENCE, state3, 'LIVE_SYNC'),
      'UNAUTHORIZED_ROLLBACK',
    );

    // 12. Authorized administrative rollback succeeds cleanly
    const { envelope: authRb } = await svc.signDevicePolicy({
      policyId: 'pol-1',
      policyVersion: 1,
      sequence: 4,
      organizationId: ORG_ID,
      deviceId: DEV_ID,
      configuration: { website_filter: { blocked_domains: ['safe.example'] } },
      compiledAt: '2026-12-28T10:06:00.000Z',
      rollback: {
        targetPolicyVersion: 1,
        previousPolicyVersion: 3,
        reason: 'Rollback after false-positive incident',
      },
    });
    const verifiedRb = verifyPolicyEnvelopeJson(
      JSON.stringify(authRb),
      ts,
      AUDIENCE,
      state3,
      'LIVE_SYNC',
    );
    expect(verifiedRb.isAuthorizedRollback).toBe(true);
    expect(verifiedRb.payload.policyVersion).toBe(1);
    expect(verifiedRb.payload.sequence).toBe(4);
  });

  it('redacts private key material, fails closed when unavailable/revoked, and supports key rotation', async () => {
    // Unconfigured service fails closed with HTTP 503
    const unconfigured = new PolicySigningService({});
    expect(unconfigured.isAvailable()).toBe(false);
    await expect(
      unconfigured.signDevicePolicy({
        policyId: 'pol-1',
        policyVersion: 1,
        sequence: 1,
        organizationId: ORG_ID,
        deviceId: DEV_ID,
        configuration: {},
        compiledAt: new Date(),
      }),
    ).rejects.toThrowError(PolicySigningUnavailableError);

    // Configured service redacts private key in JSON & util.inspect
    const svc = new PolicySigningService({
      keyId: 'policy-signing-test-v1',
      privateKeyHex: TEST_SEED_V1,
      allowTestKeys: true,
    });
    expect(svc.isAvailable()).toBe(true);
    const jsonOut = JSON.stringify(svc);
    const inspectOut = util.inspect(svc);
    expect(jsonOut).not.toContain(TEST_SEED_V1);
    expect(inspectOut).not.toContain(TEST_SEED_V1);
    expect(inspectOut).toContain('[REDACTED]');

    // Key rotation v1 -> v2
    svc.configureKey({ keyId: 'policy-signing-test-v2', privateKeyHex: TEST_SEED_V2 });
    expect(svc.getPublicMetadata().keyId).toBe('policy-signing-test-v2');

    // Revoking active key transitions immediately to fail-closed unavailable
    svc.revokeKeyId('policy-signing-test-v2');
    expect(svc.isAvailable()).toBe(false);
    await expect(
      svc.signDevicePolicy({
        policyId: 'pol-1',
        policyVersion: 2,
        sequence: 2,
        organizationId: ORG_ID,
        deviceId: DEV_ID,
        configuration: {},
        compiledAt: new Date(),
      }),
    ).rejects.toThrowError(PolicySigningUnavailableError);
  });

  it('blocks test-only policy signing keys and RFC 8032 test seeds in production/staging env validation', () => {
    const baseProdEnv = {
      NODE_ENV: 'production',
      PROCESS_ROLE: 'api',
      DATABASE_RUNTIME_URL:
        'postgresql://veyonix_runtime:StrongProdPass987654!@pg.internal:5432/veyonix',
      REDIS_URL: 'redis://redis.internal:6379',
      REDIS_PASSWORD: 'StrongRedisPass987654!',
      JWT_ACCESS_SECRET: 'prod-access-secret-must-be-at-least-32-chars-long',
      JWT_REFRESH_SECRET: 'prod-refresh-secret-must-be-at-least-32-chars-long',
      JWT_AGENT_SECRET: 'prod-agent-secret-must-be-at-least-32-chars-long',
    };

    const testKeyIdRes = parseEnvFromRecord({
      ...baseProdEnv,
      POLICY_SIGNING_KEY_ID: 'policy-signing-test-v1',
      POLICY_SIGNING_PRIVATE_KEY_HEX: '11'.repeat(32),
    });
    expect(testKeyIdRes.success).toBe(false);

    const rfcSeedRes = parseEnvFromRecord({
      ...baseProdEnv,
      POLICY_SIGNING_KEY_ID: 'policy-signing-prod-v1',
      POLICY_SIGNING_PRIVATE_KEY_HEX: TEST_SEED_V1,
    });
    expect(rfcSeedRes.success).toBe(false);

    const halfConfigRes = parseEnvFromRecord({
      ...baseProdEnv,
      POLICY_SIGNING_KEY_ID: 'policy-signing-prod-v1',
    });
    expect(halfConfigRes.success).toBe(false);
  });
});
