/**
 * Veyonix Backend — T0M.30 Signing Custody Guardrails & Provider Safety Regression Suite
 *
 * NOTE ON EVIDENCE BOUNDARY:
 * All external KMS/HSM transport scenarios in this file use in-memory MOCKED test doubles
 * to validate provider safety invariants, atomic rotation, production custody restrictions,
 * and secret redaction. Mocked tests NEVER substitute for real FIPS 140-2/3 Level 3 HSM
 * hardware qualification and NEVER close release gate RG-11.
 */
import * as crypto from 'node:crypto';
import { Writable } from 'node:stream';
import fastify from 'fastify';
import pino from 'pino';
import { describe, expect, it } from 'vitest';
import { parseEnvFromRecord } from '@config/index';
import { loggerConfig } from '@config/logger';
import {
  isSensitiveFieldKey,
  redactSensitiveValue,
  scrubSecretString,
} from '@shared/security/secret-redaction';
import { errorHandler } from '@/presentation/error-handler';
import {
  ExternalKmsEd25519Provider,
  LocalEnvEd25519Provider,
  OfflineCeremonyTrustAnchorProvider,
  SigningProviderUnavailableError,
  type ExternalEd25519KmsTransport,
} from '@modules/policies/infrastructure/crypto/SigningProvider';
import {
  buildPolicySigningMessage,
  canonicalJsonStringify,
  computePolicyConfigurationHash,
  isTestOrDevKeyId,
  POLICY_ENVELOPE_DOMAIN_V1,
  POLICY_ENVELOPE_FORMAT_V1,
  RFC8032_TEST_PUBLIC_KEYS,
  verifyPolicyEnvelopeJson,
} from '@modules/policies/infrastructure/crypto/PolicyEnvelopeCrypto';
import {
  PolicySigningService,
  PolicySigningUnavailableError,
} from '@modules/policies/infrastructure/crypto/PolicySigningService';
import {
  computePublicKeyFingerprint,
  signTrustBundleEnvelope,
  verifyTrustBundleEnvelopeJson,
} from '@modules/policies/infrastructure/crypto/TrustBundleCrypto';
import {
  TrustBundleSigningService,
  TrustBundleSigningUnavailableError,
} from '@modules/policies/infrastructure/crypto/TrustBundleSigningService';

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

interface GeneratedKeyPair {
  seedHex: string;
  privateKeyPem: string;
  privateKeyObject: crypto.KeyObject;
  publicKeyHex: string;
  keyFingerprint: string;
}

function generateRuntimeEd25519Key(): GeneratedKeyPair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pkcs8Der = privateKey.export({ format: 'der', type: 'pkcs8' }) as Buffer;
  const seedHex = pkcs8Der.subarray(pkcs8Der.length - 32).toString('hex');
  const privateKeyPem = privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
  const spki = publicKey.export({ format: 'der', type: 'spki' }) as Buffer;
  const publicKeyHex = spki.subarray(ED25519_SPKI_PREFIX.length).toString('hex');
  const keyFingerprint = computePublicKeyFingerprint(publicKeyHex);
  return {
    seedHex,
    privateKeyPem,
    privateKeyObject: privateKey,
    publicKeyHex,
    keyFingerprint,
  };
}

interface MockKeyEntry {
  key: GeneratedKeyPair;
  failPublicKeyError?: Error;
  failSignError?: Error;
  corruptSignature?: boolean;
  truncatedSignature?: boolean;
  signDelayMs?: number;
  overridePublicKeyHex?: string;
}

/**
 * Multi-key MOCKED in-memory transport for testing atomic rotation, concurrency,
 * self-verification, and sanitized error handling. Not a real PKCS#11 HSM.
 */
function createMultiKeyMockHsmTransport(initialKeys: Record<string, MockKeyEntry>): {
  transport: ExternalEd25519KmsTransport;
  keys: Map<string, MockKeyEntry>;
  setPingFailure: (err: Error | null) => void;
} {
  const keys = new Map<string, MockKeyEntry>(Object.entries(initialKeys));
  let pingError: Error | null = null;

  return {
    keys,
    setPingFailure: (err) => {
      pingError = err;
    },
    transport: {
      transportName: 'mock-multi-key-pkcs11-double',
      async getPublicKeyHex(externalKeyRef: string): Promise<string> {
        const entry = keys.get(externalKeyRef);
        if (!entry) {
          throw new Error(`HSM object not found for ${externalKeyRef}`);
        }
        if (entry.failPublicKeyError) {
          throw entry.failPublicKeyError;
        }
        return entry.overridePublicKeyHex ?? entry.key.publicKeyHex;
      },
      async signPureEd25519(externalKeyRef: string, rawMessage: Buffer): Promise<Buffer> {
        const entry = keys.get(externalKeyRef);
        if (!entry) {
          throw new Error(`HSM signing handle missing for ${externalKeyRef}`);
        }
        if (entry.signDelayMs && entry.signDelayMs > 0) {
          await new Promise((resolve) => setTimeout(resolve, entry.signDelayMs));
        }
        if (entry.failSignError) {
          throw entry.failSignError;
        }
        const sig = Buffer.from(crypto.sign(null, rawMessage, entry.key.privateKeyObject));
        if (entry.truncatedSignature) {
          return sig.subarray(0, 32);
        }
        if (entry.corruptSignature) {
          sig[0] = (sig[0] ?? 0) ^ 0xff;
        }
        return sig;
      },
      async ping() {
        if (pingError) {
          throw pingError;
        }
        return { ok: true, detail: 'mock-hsm-ok' };
      },
    },
  };
}

const BASE_PROD_ENV: Record<string, string> = {
  NODE_ENV: 'production',
  PROCESS_ROLE: 'api',
  DATABASE_RUNTIME_URL:
    'postgresql://veyonix_runtime:StrongProdSecret987654!@pg.internal:5432/veyonix',
  REDIS_URL: 'redis://redis.internal:6379',
  REDIS_PASSWORD: 'StrongRedisSecret987654!',
  JWT_ACCESS_SECRET: 'prod-access-secret-minimum-32-characters-long',
  JWT_REFRESH_SECRET: 'prod-refresh-secret-minimum-32-characters-long',
  JWT_AGENT_SECRET: 'prod-agent-secret-minimum-32-characters-long',
};

const BASE_DEV_ENV: Record<string, string> = {
  NODE_ENV: 'development',
  DATABASE_URL: 'postgresql://veyonix:dev_local_only_pass@localhost:5432/veyonix_dev',
  REDIS_URL: 'redis://localhost:6379',
  JWT_ACCESS_SECRET: 'dev-access-secret-minimum-32-characters-long',
  JWT_REFRESH_SECRET: 'dev-refresh-secret-minimum-32-characters-long',
  JWT_AGENT_SECRET: 'dev-agent-secret-minimum-32-characters-long',
};

describe('VEYONIX-T0M.30 Phase A — Atomic External Key Rotation (Mocked HSM Double)', () => {
  it('rotates cleanly to a validated replacement key and retires the previous key', async () => {
    const k1 = generateRuntimeEd25519Key();
    const k2 = generateRuntimeEd25519Key();
    const mock = createMultiKeyMockHsmTransport({
      'pkcs11:token=prod;object=policy-v1': { key: k1 },
      'pkcs11:token=prod;object=policy-v2': { key: k2 },
    });

    const provider = new ExternalKmsEd25519Provider({
      kind: 'PKCS11_HSM',
      role: 'POLICY_SIGNING',
      hardwareBacked: true,
      keyId: 'policy-prod-v1',
      externalKeyRef: 'pkcs11:token=prod;object=policy-v1',
      transport: mock.transport,
    });
    await provider.initialize();
    expect(provider.getKeyId()).toBe('policy-prod-v1');
    expect(provider.getPublicKeyHex()).toBe(k1.publicKeyHex);

    await provider.rotateExternalKey('policy-prod-v2', 'pkcs11:token=prod;object=policy-v2', {
      expectedPublicKeyHex: k2.publicKeyHex,
      expectedKeyFingerprint: k2.keyFingerprint,
    });

    expect(provider.isAvailable()).toBe(true);
    expect(provider.getKeyId()).toBe('policy-prod-v2');
    expect(provider.getPublicKeyHex()).toBe(k2.publicKeyHex);
    expect(provider.getKeyFingerprint()).toBe(k2.keyFingerprint);
    expect(provider.getRetiredKeyIds()).toContain('policy-prod-v1');

    // Verify signed VEYONIX-POLICY-ENVELOPE-V1 using rotated key
    const config = { website_filter: { blocked_domains: ['rotated.example'] } };
    const payloadStr = canonicalJsonStringify({
      compiledAt: '2026-12-31T17:00:00.000Z',
      configuration: config,
      deviceId: 'dev-rot-1',
      envelopeId: 'env-rot-001',
      issuedAt: '2026-12-31T17:00:01.000Z',
      organizationId: 'org-rot-1',
      policyHash: computePolicyConfigurationHash(config),
      policyId: 'pol-rot-1',
      policyVersion: 2,
      scope: 'DEVICE',
      sequence: 2,
    });
    const msg = buildPolicySigningMessage(
      POLICY_ENVELOPE_FORMAT_V1,
      'policy-prod-v2',
      Buffer.from(payloadStr, 'utf8'),
    );
    const sig = await provider.signRawMessage(msg);
    const verified = verifyPolicyEnvelopeJson(
      JSON.stringify({
        formatVersion: POLICY_ENVELOPE_FORMAT_V1,
        signingDomain: POLICY_ENVELOPE_DOMAIN_V1,
        keyId: sig.keyId,
        payload: payloadStr,
        signature: sig.signatureHex,
      }),
      { trustedKeys: { 'policy-prod-v2': k2.publicKeyHex }, revokedKeyIds: new Set() },
      { expectedOrganizationId: 'org-rot-1', expectedDeviceId: 'dev-rot-1' },
      null,
      'LIVE_SYNC',
    );
    expect(verified.keyId).toBe('policy-prod-v2');
  });

  it('preserves existing healthy active key on candidate init failure, public-key mismatch, invalid keyId, and self-verification failure', async () => {
    const k1 = generateRuntimeEd25519Key();
    const kMismatch = generateRuntimeEd25519Key();
    const kCorrupt = generateRuntimeEd25519Key();
    const kTrunc = generateRuntimeEd25519Key();

    const mock = createMultiKeyMockHsmTransport({
      'ref:v1': { key: k1 },
      'ref:init-fail': {
        key: generateRuntimeEd25519Key(),
        failPublicKeyError: new Error('CKR_TOKEN_NOT_PRESENT'),
      },
      'ref:mismatch': { key: kMismatch },
      'ref:corrupt': { key: kCorrupt, corruptSignature: true },
      'ref:truncated': { key: kTrunc, truncatedSignature: true },
    });

    const provider = new ExternalKmsEd25519Provider({
      kind: 'PKCS11_HSM',
      role: 'POLICY_SIGNING',
      hardwareBacked: true,
      keyId: 'policy-prod-v1',
      externalKeyRef: 'ref:v1',
      transport: mock.transport,
    });
    await provider.initialize();

    const assertStillHealthyOnV1 = async () => {
      expect(provider.isAvailable()).toBe(true);
      expect(provider.getKeyId()).toBe('policy-prod-v1');
      expect(provider.getPublicKeyHex()).toBe(k1.publicKeyHex);
      expect(provider.getKeyFingerprint()).toBe(k1.keyFingerprint);
      expect(provider.getRetiredKeyIds()).toEqual([]);
      const health = await provider.healthCheck();
      expect(health.status).toBe('HEALTHY');
      expect(health.keyId).toBe('policy-prod-v1');
      const sig = await provider.signRawMessage(Buffer.from('still-healthy-v1'));
      expect(sig.keyId).toBe('policy-prod-v1');
      expect(sig.publicKeyHex).toBe(k1.publicKeyHex);
    };

    // 1. Candidate initialization failure
    await expect(provider.rotateExternalKey('policy-prod-v2', 'ref:init-fail')).rejects.toThrow(
      SigningProviderUnavailableError,
    );
    await assertStillHealthyOnV1();

    // 2. Public-key mismatch against expected pinned public key
    await expect(
      provider.rotateExternalKey('policy-prod-v2', 'ref:mismatch', {
        expectedPublicKeyHex: k1.publicKeyHex,
      }),
    ).rejects.toMatchObject({ code: 'SIGNING_PROVIDER_KEY_MISMATCH' });
    await assertStillHealthyOnV1();

    // 3. Invalid key identifiers (malformed, dev-*, empty ref)
    await expect(provider.rotateExternalKey('invalid key id!', 'ref:mismatch')).rejects.toThrow();
    await assertStillHealthyOnV1();

    await expect(provider.rotateExternalKey('dev-policy-v2', 'ref:mismatch')).rejects.toThrow(
      /test\/dev/i,
    );
    await assertStillHealthyOnV1();

    await expect(provider.rotateExternalKey('policy-prod-v2', '   ')).rejects.toThrow(/non-empty/i);
    await assertStillHealthyOnV1();

    // 4. Candidate PureEdDSA self-verification failure (corrupted 64-byte sig & truncated sig)
    await expect(provider.rotateExternalKey('policy-prod-v2', 'ref:corrupt')).rejects.toMatchObject(
      { code: 'SIGNING_PROVIDER_SELF_VERIFICATION_FAILED' },
    );
    await assertStillHealthyOnV1();

    await expect(
      provider.rotateExternalKey('policy-prod-v2', 'ref:truncated'),
    ).rejects.toMatchObject({ code: 'SIGNING_PROVIDER_SELF_VERIFICATION_FAILED' });
    await assertStillHealthyOnV1();
  });

  it('guarantees zero torn reads during concurrent signing + rotation, supports repeated rotations, and recovers cleanly after failed rotation', async () => {
    const k1 = generateRuntimeEd25519Key();
    const k2 = generateRuntimeEd25519Key();
    const k3 = generateRuntimeEd25519Key();
    const kBad = generateRuntimeEd25519Key();

    const mock = createMultiKeyMockHsmTransport({
      'ref:v1': { key: k1, signDelayMs: 35 },
      'ref:v2': { key: k2, signDelayMs: 15 },
      'ref:v3': { key: k3, signDelayMs: 5 },
      'ref:bad': { key: kBad, corruptSignature: true },
    });

    const provider = new ExternalKmsEd25519Provider({
      kind: 'PKCS11_HSM',
      role: 'POLICY_SIGNING',
      hardwareBacked: true,
      keyId: 'policy-prod-v1',
      externalKeyRef: 'ref:v1',
      transport: mock.transport,
    });
    await provider.initialize();

    const pubByKeyId = new Map<string, crypto.KeyObject>([
      ['policy-prod-v1', crypto.createPublicKey(k1.privateKeyObject)],
      ['policy-prod-v2', crypto.createPublicKey(k2.privateKeyObject)],
      ['policy-prod-v3', crypto.createPublicKey(k3.privateKeyObject)],
    ]);

    // Launch concurrent in-flight signs on v1 while rotating v1 -> v2
    const messages = Array.from({ length: 8 }, (_, idx) => Buffer.from(`concurrent-msg-${idx}`));
    const firstWave = messages.slice(0, 4).map((m) => provider.signRawMessage(m));
    const rotatePromise = provider.rotateExternalKey('policy-prod-v2', 'ref:v2');
    const secondWave = messages.slice(4).map((m) => provider.signRawMessage(m));

    const [wave1Results, , wave2Results] = await Promise.all([
      Promise.all(firstWave),
      rotatePromise,
      Promise.all(secondWave),
    ]);

    // Every single signature MUST match the exact public key for its reported keyId (zero torn state)
    for (const [idx, res] of [...wave1Results, ...wave2Results].entries()) {
      const pubObj = pubByKeyId.get(res.keyId);
      expect(pubObj).toBeDefined();
      const ok = crypto.verify(null, messages[idx]!, pubObj!, Buffer.from(res.signatureHex, 'hex'));
      expect(ok).toBe(true);
    }

    // After all in-flight calls finish, v1 is safely retired and in-flight count is 0
    expect(provider.getInFlightSigningCount()).toBe(0);
    expect(provider.getRetiredKeyIds()).toContain('policy-prod-v1');
    expect(provider.getKeyId()).toBe('policy-prod-v2');

    // Failed rotation followed immediately by recovery rotation to v3
    await expect(provider.rotateExternalKey('policy-prod-bad', 'ref:bad')).rejects.toThrow(
      SigningProviderUnavailableError,
    );
    expect(provider.getKeyId()).toBe('policy-prod-v2');

    // Repeated serialized rotations (v2 -> v3 -> v3-rekey)
    const k4 = generateRuntimeEd25519Key();
    mock.keys.set('ref:v4', { key: k4 });
    await Promise.all([
      provider.rotateExternalKey('policy-prod-v3', 'ref:v3'),
      provider.rotateExternalKey('policy-prod-v4', 'ref:v4'),
    ]);
    expect(provider.getKeyId()).toBe('policy-prod-v4');
    expect(provider.getPublicKeyHex()).toBe(k4.publicKeyHex);
    expect(provider.getRetiredKeyIds()).toEqual(
      expect.arrayContaining(['policy-prod-v1', 'policy-prod-v2', 'policy-prod-v3']),
    );
  });
});

describe('VEYONIX-T0M.30 Phase B — Production Custody, Dev-Key, Cross-Role & Offline Anchor Restrictions', () => {
  it('B1: rejects LOCAL_DEV_ENV and raw env/file private keys in production/staging while preserving dev/test workflows', () => {
    const policyKey = generateRuntimeEd25519Key();
    const rootKey = generateRuntimeEd25519Key();

    for (const prodEnv of ['production', 'staging'] as const) {
      const envBase = { ...BASE_PROD_ENV, NODE_ENV: prodEnv };

      // Explicit LOCAL_DEV_ENV provider rejected
      expect(
        parseEnvFromRecord({
          ...envBase,
          POLICY_SIGNING_PROVIDER: 'LOCAL_DEV_ENV',
          POLICY_SIGNING_KEY_ID: 'policy-prod-2026',
          POLICY_SIGNING_PRIVATE_KEY_HEX: policyKey.seedHex,
        }).success,
      ).toBe(false);

      expect(
        parseEnvFromRecord({
          ...envBase,
          TRUST_ANCHOR_PROVIDER: 'LOCAL_DEV_ENV',
          TRUST_ANCHOR_KEY_ID: 'trust-root-prod-2026',
          TRUST_ANCHOR_PRIVATE_KEY_HEX: rootKey.seedHex,
        }).success,
      ).toBe(false);

      // Implicit raw private key HEX/PEM/FILE rejected in production/staging
      expect(
        parseEnvFromRecord({
          ...envBase,
          POLICY_SIGNING_KEY_ID: 'policy-prod-2026',
          POLICY_SIGNING_PRIVATE_KEY_HEX: policyKey.seedHex,
        }).success,
      ).toBe(false);

      expect(
        parseEnvFromRecord({
          ...envBase,
          POLICY_SIGNING_KEY_ID: 'policy-prod-2026',
          POLICY_SIGNING_PRIVATE_KEY_PEM: policyKey.privateKeyPem,
        }).success,
      ).toBe(false);

      expect(
        parseEnvFromRecord({
          ...envBase,
          POLICY_SIGNING_KEY_ID: 'policy-prod-2026',
          POLICY_SIGNING_PRIVATE_KEY_FILE: '/run/secrets/policy.key',
        }).success,
      ).toBe(false);

      expect(
        parseEnvFromRecord({
          ...envBase,
          TRUST_ANCHOR_KEY_ID: 'trust-root-prod-2026',
          TRUST_ANCHOR_PRIVATE_KEY_FILE: '/run/secrets/root.key',
        }).success,
      ).toBe(false);

      // Mixing external HSM provider with raw private key material rejected
      expect(
        parseEnvFromRecord({
          ...envBase,
          POLICY_SIGNING_PROVIDER: 'PKCS11_HSM',
          POLICY_SIGNING_KEY_ID: 'policy-prod-2026',
          POLICY_SIGNING_PRIVATE_KEY_HEX: policyKey.seedHex,
        }).success,
      ).toBe(false);

      // Valid external HSM policy signing + public-key-only OFFLINE_CEREMONY trust anchor accepted
      expect(
        parseEnvFromRecord({
          ...envBase,
          POLICY_SIGNING_PROVIDER: 'PKCS11_HSM',
          POLICY_SIGNING_KEY_ID: 'policy-prod-2026',
          TRUST_ANCHOR_PROVIDER: 'OFFLINE_CEREMONY',
          TRUST_ANCHOR_KEY_ID: 'trust-root-prod-2026',
          TRUST_ANCHOR_PUBLIC_KEY_HEX: rootKey.publicKeyHex,
        }).success,
      ).toBe(true);
    }

    // Legitimate local development and test workflows remain accepted
    for (const nonProdEnv of ['development', 'test'] as const) {
      expect(
        parseEnvFromRecord({
          ...BASE_DEV_ENV,
          NODE_ENV: nonProdEnv,
          POLICY_SIGNING_KEY_ID: 'policy-dev-v1',
          POLICY_SIGNING_PRIVATE_KEY_HEX: policyKey.seedHex,
          TRUST_ANCHOR_KEY_ID: 'trust-root-dev-v1',
          TRUST_ANCHOR_PRIVATE_KEY_HEX: rootKey.seedHex,
        }).success,
      ).toBe(true);
    }
  });

  it('B2: canonically rejects dev-* and test-* key IDs across config, PolicySigningService, TrustBundleSigningService, and SigningProvider without false positives', async () => {
    const devAndTestIds = [
      'dev-policy-1',
      'policy-dev-v1',
      'policy-dev',
      'policy_dev_2026',
      'policy.dev.1',
      'DEV-ROOT-01',
      'test-key-1',
      'policy-test-v1',
      'policy_test',
      'policy.test.v1',
    ];
    for (const badId of devAndTestIds) {
      expect(isTestOrDevKeyId(badId), `expected '${badId}' to be rejected`).toBe(true);
    }

    // Non-matching production identifiers MUST NOT false-positive on substring 'dev' or 'test'
    for (const validProdId of [
      'device-prod-2026',
      'latest-policy-v1',
      'policy-prod-2026-q4',
      'trust-root-2027-01',
    ]) {
      expect(isTestOrDevKeyId(validProdId), `expected '${validProdId}' to be allowed`).toBe(false);
    }

    const k1 = generateRuntimeEd25519Key();
    const k2 = generateRuntimeEd25519Key();

    // Config rejects dev-* on external provider & offline ceremony in production
    expect(
      parseEnvFromRecord({
        ...BASE_PROD_ENV,
        POLICY_SIGNING_PROVIDER: 'PKCS11_HSM',
        POLICY_SIGNING_KEY_ID: 'dev-policy-2026',
      }).success,
    ).toBe(false);

    expect(
      parseEnvFromRecord({
        ...BASE_PROD_ENV,
        TRUST_ANCHOR_PROVIDER: 'OFFLINE_CEREMONY',
        TRUST_ANCHOR_KEY_ID: 'root_dev_2026',
        TRUST_ANCHOR_PUBLIC_KEY_HEX: k2.publicKeyHex,
      }).success,
    ).toBe(false);

    // PolicySigningService rejects dev-* in constructor and configureKey()
    const policySvcBlocked = new PolicySigningService({
      keyId: 'dev-policy-v1',
      privateKeyHex: k1.seedHex,
      allowTestKeys: false,
    });
    expect(policySvcBlocked.isAvailable()).toBe(false);

    const policySvcValid = new PolicySigningService({
      keyId: 'policy-prod-v1',
      privateKeyHex: k1.seedHex,
      allowTestKeys: false,
    });
    expect(policySvcValid.isAvailable()).toBe(true);
    expect(() =>
      policySvcValid.configureKey({ keyId: 'policy_dev_v2', privateKeyHex: k2.seedHex }),
    ).toThrow(/development\/test-only/i);
    // Previous key stays healthy after rejected configureKey
    expect(policySvcValid.getPublicMetadata().keyId).toBe('policy-prod-v1');

    // TrustBundleSigningService rejects dev-* in local and offline modes
    const trustSvcBlocked = new TrustBundleSigningService({
      keyId: 'trust-dev-v1',
      privateKeyHex: k2.seedHex,
      allowTestKeys: false,
    });
    expect(trustSvcBlocked.isAvailable()).toBe(false);

    const offlineBlocked = new TrustBundleSigningService({
      providerKind: 'OFFLINE_CEREMONY',
      keyId: 'root.dev.v1',
      publicKeyHex: k2.publicKeyHex,
      allowTestKeys: false,
    });
    expect(offlineBlocked.getPublicMetadata().keyId).toBeNull();

    // Providers reject dev-* in constructor and rotation
    const mock = createMultiKeyMockHsmTransport({ 'ref:k1': { key: k1 }, 'ref:k2': { key: k2 } });
    expect(
      () =>
        new ExternalKmsEd25519Provider({
          kind: 'PKCS11_HSM',
          role: 'POLICY_SIGNING',
          hardwareBacked: true,
          keyId: 'policy_dev_1',
          externalKeyRef: 'ref:k1',
          transport: mock.transport,
        }),
    ).toThrow(/test\/dev/i);

    expect(
      () =>
        new OfflineCeremonyTrustAnchorProvider({
          keyId: 'root-dev-1',
          publicKeyHex: k2.publicKeyHex,
        }),
    ).toThrow(/dev\/test/i);
  });

  it('B3: enforces symmetric cross-role fingerprint and keyId separation across POLICY_SIGNING, TRUST_ANCHOR, and OFFLINE_CEREMONY', async () => {
    const shared = generateRuntimeEd25519Key();
    const distinct = generateRuntimeEd25519Key();

    // PolicySigningService rejects peer TRUST_ANCHOR fingerprint at init and rotation
    const policyRejectedInit = new PolicySigningService({
      keyId: 'policy-prod-1',
      privateKeyHex: shared.seedHex,
      allowTestKeys: false,
      disallowedPeerFingerprint: shared.keyFingerprint,
    });
    expect(policyRejectedInit.isAvailable()).toBe(false);

    const policyRejectedKeyId = new PolicySigningService({
      keyId: 'trust-root-prod-1',
      privateKeyHex: distinct.seedHex,
      allowTestKeys: false,
      disallowedPeerKeyIds: ['trust-root-prod-1'],
    });
    expect(policyRejectedKeyId.isAvailable()).toBe(false);

    // PolicySigningService rejects rotating into peer fingerprint and preserves prior key
    const policySvc = new PolicySigningService({
      keyId: 'policy-prod-1',
      privateKeyHex: distinct.seedHex,
      allowTestKeys: false,
      disallowedPeerFingerprint: shared.keyFingerprint,
      disallowedPeerKeyIds: ['trust-root-prod-1'],
    });
    expect(policySvc.isAvailable()).toBe(true);
    expect(() =>
      policySvc.configureKey({ keyId: 'policy-prod-2', privateKeyHex: shared.seedHex }),
    ).toThrow(/cryptographically distinct/i);
    expect(policySvc.getPublicMetadata().keyId).toBe('policy-prod-1');

    // Late peer-role separation enforcement transitions colliding active key to fail-closed
    policySvc.enforcePeerRoleSeparation({ peerKeyFingerprint: distinct.keyFingerprint });
    expect(policySvc.isAvailable()).toBe(false);

    // OfflineCeremonyTrustAnchorProvider rejects peer POLICY_SIGNING fingerprint and keyId
    expect(
      () =>
        new OfflineCeremonyTrustAnchorProvider({
          keyId: 'trust-root-prod-1',
          publicKeyHex: shared.publicKeyHex,
          disallowedPeerFingerprint: shared.keyFingerprint,
        }),
    ).toThrow(/cryptographically distinct/i);

    expect(
      () =>
        new OfflineCeremonyTrustAnchorProvider({
          keyId: 'policy-prod-1',
          publicKeyHex: distinct.publicKeyHex,
          disallowedPeerKeyIds: ['policy-prod-1'],
        }),
    ).toThrow(/incompatible signing role/i);

    // ExternalKmsEd25519Provider rejects rotating into disallowed peer fingerprint/keyId while keeping active key
    const mock = createMultiKeyMockHsmTransport({
      'ref:distinct': { key: distinct },
      'ref:shared': { key: shared },
    });
    const extProvider = new ExternalKmsEd25519Provider({
      kind: 'PKCS11_HSM',
      role: 'POLICY_SIGNING',
      hardwareBacked: true,
      keyId: 'policy-prod-1',
      externalKeyRef: 'ref:distinct',
      transport: mock.transport,
      disallowedPeerFingerprint: shared.keyFingerprint,
      disallowedPeerKeyIds: ['trust-root-prod-1'],
    });
    await extProvider.initialize();
    await expect(
      extProvider.rotateExternalKey('policy-prod-2', 'ref:shared'),
    ).rejects.toMatchObject({ code: 'SIGNING_PROVIDER_KEY_POLICY_VIOLATION' });
    expect(extProvider.getKeyId()).toBe('policy-prod-1');

    // Config cross-format detection: POLICY_SIGNING private key PEM matching TRUST_ANCHOR public key hex
    expect(
      parseEnvFromRecord({
        ...BASE_DEV_ENV,
        POLICY_SIGNING_KEY_ID: 'policy-dev-1',
        POLICY_SIGNING_PRIVATE_KEY_PEM: shared.privateKeyPem,
        TRUST_ANCHOR_PROVIDER: 'OFFLINE_CEREMONY',
        TRUST_ANCHOR_KEY_ID: 'trust-root-dev-1',
        TRUST_ANCHOR_PUBLIC_KEY_HEX: shared.publicKeyHex,
      }).success,
    ).toBe(false);
  });

  it('B4: supports public-key-only OFFLINE_CEREMONY verification while strictly blocking online signing and private-key injection', async () => {
    const offlineRoot = generateRuntimeEd25519Key();
    const policyKey = generateRuntimeEd25519Key();

    // Production config accepts public-key-only OFFLINE_CEREMONY
    const prodOfflineOk = parseEnvFromRecord({
      ...BASE_PROD_ENV,
      TRUST_ANCHOR_PROVIDER: 'OFFLINE_CEREMONY',
      TRUST_ANCHOR_KEY_ID: 'trust-root-prod-2027',
      TRUST_ANCHOR_PUBLIC_KEY_HEX: offlineRoot.publicKeyHex,
    });
    expect(prodOfflineOk.success).toBe(true);

    // Rejects OFFLINE_CEREMONY combined with private key material
    expect(
      parseEnvFromRecord({
        ...BASE_DEV_ENV,
        TRUST_ANCHOR_PROVIDER: 'OFFLINE_CEREMONY',
        TRUST_ANCHOR_KEY_ID: 'trust-root-dev-2027',
        TRUST_ANCHOR_PUBLIC_KEY_HEX: offlineRoot.publicKeyHex,
        TRUST_ANCHOR_PRIVATE_KEY_HEX: offlineRoot.seedHex,
      }).success,
    ).toBe(false);

    // Rejects OFFLINE_CEREMONY missing public key hex
    expect(
      parseEnvFromRecord({
        ...BASE_PROD_ENV,
        TRUST_ANCHOR_PROVIDER: 'OFFLINE_CEREMONY',
        TRUST_ANCHOR_KEY_ID: 'trust-root-prod-2027',
      }).success,
    ).toBe(false);

    // Rejects RFC 8032 test public key in production OFFLINE_CEREMONY
    const rfcPub = Array.from(RFC8032_TEST_PUBLIC_KEYS)[0]!;
    expect(
      parseEnvFromRecord({
        ...BASE_PROD_ENV,
        TRUST_ANCHOR_PROVIDER: 'OFFLINE_CEREMONY',
        TRUST_ANCHOR_KEY_ID: 'trust-root-prod-2027',
        TRUST_ANCHOR_PUBLIC_KEY_HEX: rfcPub,
      }).success,
    ).toBe(false);

    // TrustBundleSigningService in public-only OFFLINE_CEREMONY mode
    const offlineSvc = new TrustBundleSigningService({
      providerKind: 'OFFLINE_CEREMONY',
      keyId: 'trust-root-prod-2027',
      publicKeyHex: offlineRoot.publicKeyHex,
      allowTestKeys: false,
      disallowedPolicyKeyFingerprint: policyKey.keyFingerprint,
    });

    expect(offlineSvc.isOfflineOnly()).toBe(true);
    expect(offlineSvc.isAvailable()).toBe(false);

    const meta = offlineSvc.getPublicMetadata();
    expect(meta.available).toBe(false);
    expect(meta.offlineOnly).toBe(true);
    expect(meta.keyId).toBe('trust-root-prod-2027');
    expect(meta.publicKeyHex).toBe(offlineRoot.publicKeyHex);
    expect(meta.keyFingerprint).toBe(offlineRoot.keyFingerprint);

    const providerHealth = await offlineSvc.getProviderHealth();
    expect(providerHealth.providerKind).toBe('OFFLINE_CEREMONY');
    expect(providerHealth.hardwareBacked).toBe(true);
    expect(providerHealth.available).toBe(false);
    expect(providerHealth.status).toBe('OFFLINE_ONLY');

    // Online signing MUST fail closed with OFFLINE_SIGNING_REQUIRED (HTTP 503)
    const samplePayload = {
      bundleId: 'bundle-offline-1',
      bundleVersion: 1,
      scope: 'ORGANIZATION' as const,
      organizationId: 'org-offline-1',
      issuedAt: '2026-12-31T17:00:00.000Z',
      rootAnchors: [
        {
          keyId: 'trust-root-prod-2027',
          publicKeyHex: offlineRoot.publicKeyHex,
          status: 'ACTIVE' as const,
        },
      ],
      revokedRootKeyIds: [],
      policySigningKeys: [
        {
          keyId: 'policy-prod-2027',
          publicKeyHex: policyKey.publicKeyHex,
          status: 'ACTIVE' as const,
        },
      ],
      revokedPolicyKeyIds: [],
    };
    await expect(offlineSvc.signBundle(samplePayload)).rejects.toThrow(
      TrustBundleSigningUnavailableError,
    );
    try {
      await offlineSvc.signBundle(samplePayload);
    } catch (err) {
      expect(err).toBeInstanceOf(TrustBundleSigningUnavailableError);
      expect((err as TrustBundleSigningUnavailableError).code).toBe('OFFLINE_SIGNING_REQUIRED');
      expect((err as TrustBundleSigningUnavailableError).statusCode).toBe(503);
    }

    // Cannot downgrade OFFLINE_CEREMONY service by loading a private key
    expect(() =>
      offlineSvc.configureAnchorKey({
        keyId: 'trust-root-prod-2027',
        privateKeyHex: offlineRoot.seedHex,
      }),
    ).toThrow(/OFFLINE_CEREMONY/i);

    // Verification works using ONLY the exported public anchor metadata (no private key imported into service)
    const offlineSigned = signTrustBundleEnvelope({
      issuerKeyId: 'trust-root-prod-2027',
      signingKey: {
        privateKeyObject: offlineRoot.privateKeyObject,
        publicKeyObject: crypto.createPublicKey(offlineRoot.privateKeyObject),
        publicKeyHex: offlineRoot.publicKeyHex,
        keyFingerprint: offlineRoot.keyFingerprint,
        isRfc8032TestSeed: false,
      },
      payload: samplePayload,
    });
    const verified = verifyTrustBundleEnvelopeJson(
      JSON.stringify(offlineSigned.envelope),
      {
        trustAnchors: { [meta.keyId!]: meta.publicKeyHex! },
        revokedRootKeyIds: new Set(),
        activeBundleVersion: 0,
        activeBundleId: null,
        activeBundleSha256: null,
        policySigningKeys: {},
        revokedPolicyKeyIds: new Set(),
        highestObservedIssuedAt: null,
      },
      { expectedOrganizationId: 'org-offline-1' },
      'LIVE_SYNC',
      { nowMs: Date.parse('2026-12-31T17:01:00.000Z') },
    );
    expect(verified.issuerKeyId).toBe('trust-root-prod-2027');
    expect(verified.derivedPolicyTrustStore.trustedKeys['policy-prod-2027']).toBe(
      policyKey.publicKeyHex,
    );
  });
});

describe('VEYONIX-T0M.30 Phase C — Secret-Safe Logging Redaction & Public Error Sanitization', () => {
  it('C1/C3: redacts nested private keys, PEM blocks, HSM PINs, key import/export payloads, and vendor secrets across alternate casings in real Pino output', () => {
    const fakeKey = generateRuntimeEd25519Key();
    const fakePin = 'FAKE_HSM_PIN_948271';
    const fakeTransportSecret = 'FAKE_TRANSPORT_SECRET_ALPHA_999';
    const fakeExportPayload = 'FAKE_WRAPPED_EXPORT_BLOB_XYZ789';
    const fakePemBody = fakeKey.privateKeyPem.split('\n')[1]!;

    // Verify field-key classification preserves public key metadata while blocking private material
    expect(isSensitiveFieldKey('publicKeyHex')).toBe(false);
    expect(isSensitiveFieldKey('keyId')).toBe(false);
    expect(isSensitiveFieldKey('keyFingerprint')).toBe(false);
    expect(isSensitiveFieldKey('HSM_PIN')).toBe(true);
    expect(isSensitiveFieldKey('Private_Key_Hex')).toBe(true);
    expect(isSensitiveFieldKey('user_pin')).toBe(true);
    expect(isSensitiveFieldKey('keyImportPayload')).toBe(true);
    expect(isSensitiveFieldKey('providerCredentials')).toBe(true);

    // Capture real Pino log stream using application loggerConfig (without pretty transport)
    const lines: string[] = [];
    const sink = new Writable({
      write(chunk, _enc, cb) {
        lines.push(chunk.toString('utf8'));
        cb();
      },
    });
    const { transport: _ignoredTransport, ...streamSafeConfig } = loggerConfig;
    void _ignoredTransport;
    const logger = pino({ ...streamSafeConfig, level: 'debug' }, sink);

    const vendorErr = Object.assign(
      new Error(
        `Vendor PKCS#11 C_Login failed: pkcs11:token=prod;pin-value=${fakePin} hsm_pin=${fakePin} private_key_hex=${fakeKey.seedHex} ${fakeKey.privateKeyPem}`,
      ),
      {
        transport: {
          HSM_PIN: fakePin,
          nested: {
            Private_Key_Pem: fakeKey.privateKeyPem,
            Key_Export_Payload: fakeExportPayload,
            Provider_Credentials: {
              client_secret: fakeTransportSecret,
              soPin: fakePin,
            },
          },
        },
      },
    );

    logger.error(
      {
        keyId: 'policy-prod-2026',
        keyFingerprint: fakeKey.keyFingerprint,
        err: vendorErr,
        requestPayload: {
          privateKey: fakeKey.seedHex,
          pkcs11_pin: fakePin,
          keyImportPayload: fakeExportPayload,
          deep: {
            nested: {
              TRUST_ANCHOR_PRIVATE_KEY_HEX: fakeKey.seedHex,
              transportSecret: fakeTransportSecret,
            },
          },
        },
      },
      'Simulated HSM transport failure',
    );

    const combinedOutput = lines.join('\n');
    expect(combinedOutput).toContain('policy-prod-2026');
    expect(combinedOutput).toContain(fakeKey.keyFingerprint);
    expect(combinedOutput).not.toContain(fakeKey.seedHex);
    expect(combinedOutput).not.toContain(fakePin);
    expect(combinedOutput).not.toContain(fakeTransportSecret);
    expect(combinedOutput).not.toContain(fakeExportPayload);
    expect(combinedOutput).not.toContain(fakePemBody);
    expect(combinedOutput).toContain('[REDACTED');

    // Direct helper verification on deeply nested circular error cause
    const circular: Record<string, unknown> = { userPin: fakePin };
    circular['self'] = circular;
    const sanitized = redactSensitiveValue(circular) as Record<string, unknown>;
    expect(sanitized['userPin']).toBe('[REDACTED]');
    expect(sanitized['self']).toBe('[Circular]');
    expect(scrubSecretString(`auth pin=${fakePin} ${fakeKey.privateKeyPem}`)).not.toContain(
      fakePin,
    );
  });

  it('C2/C3: sanitizes ExternalKmsEd25519Provider errors, healthCheck details, and HTTP 503/500 responses through Fastify errorHandler', async () => {
    const fakeKey = generateRuntimeEd25519Key();
    const fakePin = 'FAKE_VENDOR_PIN_731920';
    const fakeSecret = 'FAKE_VENDOR_CREDENTIAL_OMEGA_555';
    const rawVendorMessage = `HSM_SDK_ERR_0xA2 slot=/dev/hsm0 pin-value=${fakePin} secret=${fakeSecret} private_key=${fakeKey.seedHex} ${fakeKey.privateKeyPem}`;
    const fakePemBody = fakeKey.privateKeyPem.split('\n')[1]!;

    const mock = createMultiKeyMockHsmTransport({
      'ref:v1': { key: fakeKey },
    });
    const provider = new ExternalKmsEd25519Provider({
      kind: 'PKCS11_HSM',
      role: 'POLICY_SIGNING',
      hardwareBacked: true,
      keyId: 'policy-prod-2026',
      externalKeyRef: 'ref:v1',
      transport: mock.transport,
    });
    await provider.initialize();

    // Inject raw vendor error containing PIN, credential, private key, and PEM block
    mock.keys.set('ref:v1', { key: fakeKey, failSignError: new Error(rawVendorMessage) });
    mock.setPingFailure(new Error(rawVendorMessage));

    // 1. Provider error message MUST be generic & non-sensitive; internalReason MUST be scrubbed
    let caughtError: unknown;
    try {
      await provider.signRawMessage(Buffer.from('test-payload'));
    } catch (err) {
      caughtError = err;
    }
    expect(caughtError).toBeInstanceOf(SigningProviderUnavailableError);
    const providerErr = caughtError as SigningProviderUnavailableError;
    expect(providerErr.statusCode).toBe(503);
    expect(providerErr.code).toBe('SIGNING_PROVIDER_UNAVAILABLE');
    expect(providerErr.message).not.toContain('HSM_SDK_ERR_0xA2');
    expect(providerErr.message).not.toContain(fakePin);
    expect(providerErr.message).not.toContain(fakeSecret);
    expect(providerErr.message).not.toContain(fakeKey.seedHex);
    expect(providerErr.message).not.toContain(fakePemBody);
    expect(providerErr.internalReason).toBeDefined();
    expect(providerErr.internalReason).not.toContain(fakePin);
    expect(providerErr.internalReason).not.toContain(fakeSecret);
    expect(providerErr.internalReason).not.toContain(fakeKey.seedHex);
    expect(providerErr.internalReason).not.toContain(fakePemBody);

    // 2. healthCheck() detail MUST NOT leak raw vendor message
    const downHealth = await provider.healthCheck();
    expect(downHealth.status).toBe('UNAVAILABLE');
    expect(downHealth.detail).not.toContain('HSM_SDK_ERR_0xA2');
    expect(downHealth.detail).not.toContain(fakePin);
    expect(downHealth.detail).not.toContain(fakeSecret);
    expect(downHealth.detail).not.toContain(fakeKey.seedHex);

    // 3. Fastify errorHandler HTTP 503 & HTTP 500 responses + captured server logs MUST NOT leak secrets
    const logLines: string[] = [];
    const logStream = new Writable({
      write(chunk, _enc, cb) {
        logLines.push(chunk.toString('utf8'));
        cb();
      },
    });
    const { transport: _ignored, ...safeLoggerOpts } = loggerConfig;
    void _ignored;

    const app = fastify({
      loggerInstance: pino({ ...safeLoggerOpts, level: 'debug' }, logStream),
    });
    app.setErrorHandler(errorHandler);

    app.get('/test/hsm-503', async () => {
      await provider.signRawMessage(Buffer.from('route-payload'));
    });

    app.get('/test/policy-503-with-secret-leak', async () => {
      throw new PolicySigningUnavailableError(`Internal error: ${rawVendorMessage}`);
    });

    app.get('/test/unexpected-500-with-secret', async () => {
      const err = new Error(`Unexpected transport failure: ${rawVendorMessage}`);
      (err as unknown as Record<string, unknown>)['hsmPin'] = fakePin;
      (err as unknown as Record<string, unknown>)['privateKeyPem'] = fakeKey.privateKeyPem;
      throw err;
    });

    const res503 = await app.inject({ method: 'GET', url: '/test/hsm-503' });
    expect(res503.statusCode).toBe(503);
    const body503 = res503.body;
    expect(res503.json().error.code).toBe('SIGNING_PROVIDER_UNAVAILABLE');
    expect(body503).not.toContain('HSM_SDK_ERR_0xA2');
    expect(body503).not.toContain(fakePin);
    expect(body503).not.toContain(fakeSecret);
    expect(body503).not.toContain(fakeKey.seedHex);
    expect(body503).not.toContain(fakePemBody);
    expect(body503).not.toContain('stack');

    const resPolicy503 = await app.inject({
      method: 'GET',
      url: '/test/policy-503-with-secret-leak',
    });
    expect(resPolicy503.statusCode).toBe(503);
    expect(resPolicy503.json().error.code).toBe('POLICY_SIGNING_UNAVAILABLE');
    expect(resPolicy503.body).not.toContain('HSM_SDK_ERR_0xA2');
    expect(resPolicy503.body).not.toContain(fakePin);
    expect(resPolicy503.body).not.toContain(fakeSecret);
    expect(resPolicy503.body).not.toContain(fakeKey.seedHex);
    expect(resPolicy503.body).not.toContain(fakePemBody);

    const res500 = await app.inject({
      method: 'GET',
      url: '/test/unexpected-500-with-secret?pin=FAKE_QUERY_PIN_000',
    });
    expect(res500.statusCode).toBe(500);
    expect(res500.body).not.toContain(fakePin);
    expect(res500.body).not.toContain(fakeSecret);
    expect(res500.body).not.toContain(fakeKey.seedHex);
    expect(res500.body).not.toContain(fakePemBody);
    expect(res500.body).not.toContain('FAKE_QUERY_PIN_000');

    await app.close();

    // Verify captured server-side Pino logs also contain ZERO raw secret values
    const allLogs = logLines.join('\n');
    expect(allLogs).not.toContain(fakePin);
    expect(allLogs).not.toContain(fakeSecret);
    expect(allLogs).not.toContain(fakeKey.seedHex);
    expect(allLogs).not.toContain(fakePemBody);
  });

  it('LocalEnvEd25519Provider also enforces disallowedPeerKeyIds and rejects dev-* key IDs in production mode', () => {
    const k1 = generateRuntimeEd25519Key();
    const devRejected = new LocalEnvEd25519Provider({
      role: 'POLICY_SIGNING',
      keyId: 'dev-local-1',
      privateKeyHex: k1.seedHex,
      allowTestKeys: false,
    });
    expect(devRejected.isAvailable()).toBe(false);

    const peerCollision = new LocalEnvEd25519Provider({
      role: 'POLICY_SIGNING',
      keyId: 'trust-root-1',
      privateKeyHex: k1.seedHex,
      allowTestKeys: false,
      disallowedPeerKeyIds: ['trust-root-1'],
    });
    expect(peerCollision.isAvailable()).toBe(false);
  });
});
