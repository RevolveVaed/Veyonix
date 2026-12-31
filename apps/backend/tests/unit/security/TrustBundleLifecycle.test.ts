/**
 * Veyonix Backend — Trust Bundle Lifecycle, Cross-Language Vectors & Config Security Tests
 * (Mission VEYONIX-T0M.9 — DEF-022, DEF-024, DEF-025)
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import * as util from 'node:util';
import { describe, expect, it } from 'vitest';
import type { SignedTrustBundleEnvelope } from '@veyonix/shared-types';
import {
  buildTrustBundleSigningMessage,
  TrustBundleError,
  verifyTrustBundleEnvelopeJson,
  type TrustAnchorState,
} from '@modules/policies/infrastructure/crypto/TrustBundleCrypto';
import {
  TrustBundleSigningService,
  TrustBundleSigningUnavailableError,
} from '@modules/policies/infrastructure/crypto/TrustBundleSigningService';
import { parseEd25519PrivateKey } from '@modules/policies/infrastructure/crypto/PolicyEnvelopeCrypto';
import { parseEnvFromRecord } from '@config/index';

const RFC8032_TV1 = '9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60';
const RFC8032_TV3 = 'c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7';

interface SharedTrustVectorsFile {
  warning: string;
  protocol: string;
  formatVersion: number;
  referenceNowUtc: string;
  audience: { organizationA: string; organizationB: string };
  publicKeys: Record<string, string>;
  sequentialValidVectors: Array<{
    name: string;
    payloadSha256: string;
    envelope: SignedTrustBundleEnvelope;
  }>;
  negativeVectors: {
    signedByPolicyKeyNotAnchor: SignedTrustBundleEnvelope;
    signedByRevokedRoot1: SignedTrustBundleEnvelope;
    wrongOrganizationAudience: SignedTrustBundleEnvelope;
    invalidTransitionZeroActiveRoots: SignedTrustBundleEnvelope;
    keyRoleSeparationViolation: SignedTrustBundleEnvelope;
  };
  compromisedRootRecovery: {
    provisioningArtifact: {
      formatVersion: number;
      artifactType: string;
      provisioningId: string;
      provisioningVersion: number;
      organizationId: string;
      trustAnchors: Record<string, string>;
      initialTrustBundle: SignedTrustBundleEnvelope;
      createdAt: string;
    };
    recoveryBundlePayloadSha256: string;
  };
}

function loadSharedTrustVectors(): SharedTrustVectorsFile {
  const vectorPath = path.resolve(
    process.cwd(),
    '../../docs/engineering/policy-integrity/test-vectors/trust-bundle-v1.vectors.json',
  );
  return JSON.parse(fs.readFileSync(vectorPath, 'utf8')) as SharedTrustVectorsFile;
}

describe('VEYONIX-T0M.9 — Shared Cross-Language Trust Bundle Vectors (VEYONIX-TRUST-BUNDLE-V1)', () => {
  it('verifies sequential rotation, root transition, negative cases, clock semantics, and compromised-root recovery', () => {
    const vectors = loadSharedTrustVectors();
    expect(vectors.protocol).toBe('VEYONIX-TRUST-BUNDLE-V1');
    const nowMs = Date.parse(vectors.referenceNowUtc);
    const audience = { expectedOrganizationId: vectors.audience.organizationA };

    let state: TrustAnchorState = {
      trustAnchors: { 'trust-root-test-v1': vectors.publicKeys['trust-root-test-v1']! },
      revokedRootKeyIds: new Set(),
      activeBundleVersion: 0,
      activeBundleId: null,
      activeBundleSha256: null,
      policySigningKeys: {},
      revokedPolicyKeyIds: new Set(),
      highestObservedIssuedAt: null,
    };

    // 1. Sequential valid vectors v1 -> v2 (key rotation) -> v3 (root overlap) -> v4 (root-2 revokes root-1)
    for (let i = 0; i < vectors.sequentialValidVectors.length; i++) {
      const vec = vectors.sequentialValidVectors[i]!;
      const verified = verifyTrustBundleEnvelopeJson(
        JSON.stringify(vec.envelope),
        state,
        audience,
        'LIVE_SYNC',
        { nowMs },
      );
      expect(verified.payloadSha256).toBe(vec.payloadSha256);
      expect(verified.payload.bundleVersion).toBe(i + 1);
      expect(verified.isIdempotentRedelivery).toBe(false);
      state = verified.nextTrustState;
    }

    // After v4: root-1 is revoked, root-2 is active, policy-k2 is active, policy-k1 is revoked
    expect(state.activeBundleVersion).toBe(4);
    expect(state.revokedRootKeyIds.has('trust-root-test-v1')).toBe(true);
    expect(state.trustAnchors['trust-root-test-v2']).toBe(vectors.publicKeys['trust-root-test-v2']);
    expect(state.trustAnchors['trust-root-test-v1']).toBeUndefined();
    expect(state.revokedPolicyKeyIds.has('policy-signing-test-v1')).toBe(true);

    // 2. Idempotent redelivery of v4 succeeds without mutation
    const v4Env = vectors.sequentialValidVectors[3]!.envelope;
    const redelivery = verifyTrustBundleEnvelopeJson(
      JSON.stringify(v4Env),
      state,
      audience,
      'LIVE_SYNC',
      { nowMs },
    );
    expect(redelivery.isIdempotentRedelivery).toBe(true);

    // 3. Lower bundleVersion replay (v2 after v4) MUST fail with BUNDLE_ROLLBACK_DETECTED — even if clock moved backward!
    const v2Env = vectors.sequentialValidVectors[1]!.envelope;
    expect(() =>
      verifyTrustBundleEnvelopeJson(
        JSON.stringify(v2Env),
        {
          ...state,
          // Keep root-1 temporarily in anchors ONLY to prove rollback guard fires even if signed by valid anchor
          trustAnchors: {
            ...state.trustAnchors,
            'trust-root-test-v1': vectors.publicKeys['trust-root-test-v1']!,
          },
          revokedRootKeyIds: new Set(),
        },
        audience,
        'LIVE_SYNC',
        { nowMs: Date.UTC(2020, 0, 1) }, // Clock rolled back 6 years — MUST NOT allow downgrade!
      ),
    ).toThrowError(TrustBundleError);

    // 4. Tampered signature -> INVALID_SIGNATURE
    const badSigEnv = {
      ...v4Env,
      signature: (v4Env.signature.startsWith('a') ? 'b' : 'a') + v4Env.signature.slice(1),
    };
    expect(() =>
      verifyTrustBundleEnvelopeJson(JSON.stringify(badSigEnv), state, audience, 'LIVE_SYNC', {
        nowMs,
      }),
    ).toThrow(/signature verification failed/i);

    // 5. Wrong signing domain -> INVALID_SIGNING_DOMAIN
    const wrongDomainEnv = { ...v4Env, signingDomain: 'VEYONIX-POLICY-ENVELOPE-V1' };
    expect(() =>
      verifyTrustBundleEnvelopeJson(JSON.stringify(wrongDomainEnv), state, audience, 'LIVE_SYNC', {
        nowMs,
      }),
    ).toThrow(/Invalid trust bundle signingDomain/i);

    // 6. Duplicate outer JSON key -> DUPLICATE_JSON_FIELD
    const dupJson = `{"formatVersion":1,"formatVersion":1,"signingDomain":"VEYONIX-TRUST-BUNDLE-V1","issuerKeyId":"trust-root-test-v2","payload":"{}","signature":"${'0'.repeat(128)}"}`;
    expect(() =>
      verifyTrustBundleEnvelopeJson(dupJson, state, audience, 'LIVE_SYNC', { nowMs }),
    ).toThrow(/Duplicate JSON object key/i);

    // 7. Signed by operational policy signing key (not a trust anchor) -> UNTRUSTED_TRUST_ANCHOR
    expect(() =>
      verifyTrustBundleEnvelopeJson(
        JSON.stringify(vectors.negativeVectors.signedByPolicyKeyNotAnchor),
        state,
        audience,
        'LIVE_SYNC',
        { nowMs },
      ),
    ).toThrow(/not a pinned trust anchor/i);

    // 8. Signed by revoked root-1 -> REVOKED_TRUST_ANCHOR
    expect(() =>
      verifyTrustBundleEnvelopeJson(
        JSON.stringify(vectors.negativeVectors.signedByRevokedRoot1),
        state,
        audience,
        'LIVE_SYNC',
        { nowMs },
      ),
    ).toThrow(/revoked trust anchor/i);

    // 9. Unauthorized organization audience (Org B -> Org A) -> AUDIENCE_MISMATCH
    expect(() =>
      verifyTrustBundleEnvelopeJson(
        JSON.stringify(vectors.negativeVectors.wrongOrganizationAudience),
        state,
        audience,
        'LIVE_SYNC',
        { nowMs },
      ),
    ).toThrow(/organizationId/i);

    // 10. Invalid root transition leaving zero active anchors -> NO_ACTIVE_TRUST_ANCHOR
    expect(() =>
      verifyTrustBundleEnvelopeJson(
        JSON.stringify(vectors.negativeVectors.invalidTransitionZeroActiveRoots),
        state,
        audience,
        'LIVE_SYNC',
        { nowMs },
      ),
    ).toThrow(/zero active non-revoked trust anchors/i);

    // 11. Role separation violation (same pubkey in root & policy keys) -> KEY_ROLE_SEPARATION_VIOLATION
    expect(() =>
      verifyTrustBundleEnvelopeJson(
        JSON.stringify(vectors.negativeVectors.keyRoleSeparationViolation),
        state,
        audience,
        'LIVE_SYNC',
        { nowMs },
      ),
    ).toThrow(/strict separation/i);

    // 12. Offline boot restore AFTER bundle expiresAt preserves LKG with staleOfflineGrace=true
    const futureMs = Date.parse('2028-01-01T00:00:00.000Z');
    const offlineStale = verifyTrustBundleEnvelopeJson(
      JSON.stringify(v4Env),
      state,
      audience,
      'OFFLINE_BOOT_RESTORE',
      { nowMs: futureMs },
    );
    expect(offlineStale.staleOfflineGrace).toBe(true);
    expect(offlineStale.payload.bundleVersion).toBe(4);

    // Live sync of expired bundle is rejected fail-closed
    expect(() =>
      verifyTrustBundleEnvelopeJson(JSON.stringify(v4Env), state, audience, 'LIVE_SYNC', {
        nowMs: futureMs,
      }),
    ).toThrow(/expired/i);

    // 13. Compromised root recovery via out-of-band root-3 artifact verifies cleanly
    const recovery = vectors.compromisedRootRecovery;
    const recoveredBaseState: TrustAnchorState = {
      trustAnchors: recovery.provisioningArtifact.trustAnchors,
      revokedRootKeyIds: new Set(['trust-root-test-v1', 'trust-root-test-v2']),
      activeBundleVersion: 0,
      activeBundleId: null,
      activeBundleSha256: null,
      policySigningKeys: {},
      revokedPolicyKeyIds: new Set(),
      highestObservedIssuedAt: null,
    };
    const verifiedRecovery = verifyTrustBundleEnvelopeJson(
      JSON.stringify(recovery.provisioningArtifact.initialTrustBundle),
      recoveredBaseState,
      audience,
      'LIVE_SYNC',
      { nowMs },
    );
    expect(verifiedRecovery.payloadSha256).toBe(recovery.recoveryBundlePayloadSha256);
    expect(verifiedRecovery.issuerKeyId).toBe('trust-root-test-v3');
    expect(verifiedRecovery.nextTrustState.trustAnchors['trust-root-test-v3']).toBe(
      vectors.publicKeys['trust-root-test-v3'],
    );
  });

  it('constructs exact deterministic length-prefixed signing transcript', () => {
    const msg = buildTrustBundleSigningMessage(1, 'root-1', Buffer.from('{}', 'utf8'));
    expect(msg.subarray(0, 23).toString('ascii')).toBe('VEYONIX-TRUST-BUNDLE-V1');
    expect(msg.readUInt32BE(23)).toBe(1);
    expect(msg.readUInt32BE(27)).toBe(6);
    expect(msg.subarray(31, 37).toString('utf8')).toBe('root-1');
    expect(msg.readUInt32BE(37)).toBe(2);
    expect(msg.subarray(41).toString('utf8')).toBe('{}');
  });
});

describe('VEYONIX-T0M.9 — TrustBundleSigningService & Production Config Guards', () => {
  it('fails closed when unconfigured/revoked, enforces key separation, and redacts private keys', async () => {
    const empty = new TrustBundleSigningService({});
    expect(empty.isAvailable()).toBe(false);
    await expect(
      empty.signBundle({
        bundleId: 'b1',
        bundleVersion: 1,
        scope: 'GLOBAL',
        issuedAt: '2026-12-28T10:00:00.000Z',
        rootAnchors: [{ keyId: 'r1', publicKeyHex: 'a'.repeat(64), status: 'ACTIVE' }],
        revokedRootKeyIds: [],
        policySigningKeys: [],
        revokedPolicyKeyIds: [],
      }),
    ).rejects.toThrow(TrustBundleSigningUnavailableError);

    // Rejects sharing key fingerprint with operational PolicySigningService
    const policyKey = parseEd25519PrivateKey(RFC8032_TV1);
    const sameKeySvc = new TrustBundleSigningService({
      keyId: 'trust-root-test-same',
      privateKeyHex: RFC8032_TV1,
      allowTestKeys: true,
      disallowedPolicyKeyFingerprint: policyKey.keyFingerprint,
    });
    expect(sameKeySvc.isAvailable()).toBe(false);

    // Blocks RFC 8032 test seeds when allowTestKeys = false (production/staging)
    const prodRejected = new TrustBundleSigningService({
      keyId: 'trust-root-prod-v1',
      privateKeyHex: RFC8032_TV3,
      allowTestKeys: false,
    });
    expect(prodRejected.isAvailable()).toBe(false);

    // Valid isolated test anchor redacts private key in JSON & util.inspect
    const valid = new TrustBundleSigningService({
      keyId: 'trust-root-test-v1',
      privateKeyHex: RFC8032_TV3,
      allowTestKeys: true,
      disallowedPolicyKeyFingerprint: policyKey.keyFingerprint,
    });
    expect(valid.isAvailable()).toBe(true);
    expect(JSON.stringify(valid)).not.toContain(RFC8032_TV3);
    expect(util.inspect(valid)).toContain('[REDACTED]');
    expect(util.inspect(valid)).not.toContain(RFC8032_TV3);

    // Revoking active root key immediately transitions to fail-closed unavailable
    valid.revokeAnchorKeyId('trust-root-test-v1');
    expect(valid.isAvailable()).toBe(false);
  });

  it('rejects shared or test-only TRUST_ANCHOR env config in production mode', () => {
    const baseProdEnv: Record<string, string> = {
      NODE_ENV: 'production',
      PROCESS_ROLE: 'api',
      DATABASE_RUNTIME_URL: 'postgresql://veyonix_runtime:StrongPass99!@db:5432/veyonix',
      REDIS_URL: 'redis://redis:6379',
      REDIS_PASSWORD: 'StrongRedisPassword99!',
      JWT_ACCESS_SECRET: 'prod-access-secret-minimum-32-characters-long',
      JWT_REFRESH_SECRET: 'prod-refresh-secret-minimum-32-characters-long',
      JWT_AGENT_SECRET: 'prod-agent-secret-minimum-32-characters-long',
    };

    const sharedKeyHex = '11'.repeat(32);
    const sharedRes = parseEnvFromRecord({
      ...baseProdEnv,
      POLICY_SIGNING_KEY_ID: 'policy-prod-v1',
      POLICY_SIGNING_PRIVATE_KEY_HEX: sharedKeyHex,
      TRUST_ANCHOR_KEY_ID: 'trust-root-prod-v1',
      TRUST_ANCHOR_PRIVATE_KEY_HEX: sharedKeyHex,
    });
    expect(sharedRes.success).toBe(false);

    const testKeyIdRes = parseEnvFromRecord({
      ...baseProdEnv,
      TRUST_ANCHOR_KEY_ID: 'trust-root-test-v1',
      TRUST_ANCHOR_PRIVATE_KEY_HEX: '22'.repeat(32),
    });
    expect(testKeyIdRes.success).toBe(false);

    const rfcSeedRes = parseEnvFromRecord({
      ...baseProdEnv,
      TRUST_ANCHOR_KEY_ID: 'trust-root-prod-v1',
      TRUST_ANCHOR_PRIVATE_KEY_HEX: RFC8032_TV3,
    });
    expect(rfcSeedRes.success).toBe(false);
  });
});
