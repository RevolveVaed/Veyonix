/**
 * Veyonix Backend — Production Signing-Key Custody Provider Tests (VEYONIX-T0M.10 — DEF-027)
 *
 * Verifies:
 * - PureEdDSA (Ed25519) signing compatibility with existing VEYONIX-POLICY-ENVELOPE-V1
 *   and VEYONIX-TRUST-BUNDLE-V1 verifiers via ExternalKmsEd25519Provider test doubles.
 * - AWS KMS 4,096-byte RAW PureEdDSA ceiling fails closed (`KMS_PAYLOAD_LIMIT_EXCEEDED`)
 *   rather than silently downgrading algorithms.
 * - External KMS/HSM outages fail CLOSED (`503 SIGNING_PROVIDER_UNAVAILABLE`) with ZERO
 *   fallback to local environment/file signing.
 * - Corrupt/forged HSM signatures fail PureEdDSA self-verification immediately.
 * - OfflineCeremonyTrustAnchorProvider exposes public key metadata while blocking all
 *   online root signing (`OFFLINE_SIGNING_REQUIRED`).
 * - Production providers reject RFC 8032 and test/dev key IDs fail-closed.
 */
import * as crypto from 'node:crypto';
import * as util from 'node:util';
import { describe, expect, it } from 'vitest';
import {
  AWS_KMS_ED25519_RAW_MAX_BYTES,
  ExternalKmsEd25519Provider,
  LocalEnvEd25519Provider,
  OfflineCeremonyTrustAnchorProvider,
  RFC8032_TEST_PUBLIC_KEYS,
  SigningProviderPayloadLimitError,
  SigningProviderUnavailableError,
  type ExternalEd25519KmsTransport,
} from '@modules/policies/infrastructure/crypto/SigningProvider';
import {
  buildPolicySigningMessage,
  canonicalJsonStringify,
  computePolicyConfigurationHash,
  POLICY_ENVELOPE_DOMAIN_V1,
  POLICY_ENVELOPE_FORMAT_V1,
  verifyPolicyEnvelopeJson,
} from '@modules/policies/infrastructure/crypto/PolicyEnvelopeCrypto';

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function createSoftwareHsmDouble(opts: { failSign?: boolean; corruptSig?: boolean } = {}): {
  transport: ExternalEd25519KmsTransport;
  publicKeyHex: string;
  keyRef: string;
  setOffline: (offline: boolean) => void;
} {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' }) as Buffer;
  const publicKeyHex = spki.subarray(ED25519_SPKI_PREFIX.length).toString('hex');
  let offline = Boolean(opts.failSign);

  return {
    publicKeyHex,
    keyRef: 'pkcs11:token=veyonix-hsm-slot0;object=policy-signing-prod-2026',
    setOffline: (v: boolean) => {
      offline = v;
    },
    transport: {
      transportName: 'mock-pkcs11-ckm-eddsa-hsm',
      async getPublicKeyHex() {
        if (offline) throw new Error('HSM token disconnected');
        return publicKeyHex;
      },
      async signPureEd25519(_ref: string, rawMessage: Buffer) {
        if (offline) throw new Error('HSM signing endpoint unreachable');
        const sig = crypto.sign(null, rawMessage, privateKey);
        if (opts.corruptSig) {
          sig[0] = (sig[0] ?? 0) ^ 0xff;
        }
        return sig;
      },
      async ping() {
        return offline
          ? { ok: false, detail: 'HSM unreachable' }
          : { ok: true, detail: 'PKCS#11 CKM_EDDSA HSM healthy' };
      },
    },
  };
}

describe('VEYONIX-T0M.10 — DEF-027 Production Signing-Key Custody Providers', () => {
  it('verifies PKCS#11 HSM PureEdDSA signatures cleanly under VEYONIX-POLICY-ENVELOPE-V1 without protocol changes', async () => {
    const hsm = createSoftwareHsmDouble();
    const provider = new ExternalKmsEd25519Provider({
      kind: 'PKCS11_HSM',
      role: 'POLICY_SIGNING',
      hardwareBacked: true,
      keyId: 'policy-prod-2026-q4',
      externalKeyRef: hsm.keyRef,
      transport: hsm.transport,
    });
    await provider.initialize();

    const health = await provider.healthCheck();
    expect(health.available).toBe(true);
    expect(health.hardwareBacked).toBe(true);
    expect(health.status).toBe('HEALTHY');
    expect(health.algorithm).toBe('Ed25519');
    expect(health.maxRawPayloadBytes).toBeNull();

    const config = { website_filter: { blocked_domains: ['hsm-verified.example'] } };
    const payloadStr = canonicalJsonStringify({
      compiledAt: '2026-12-28T15:00:00.000Z',
      configuration: config,
      deviceId: 'dev-hsm-1',
      envelopeId: 'env-hsm-001',
      issuedAt: '2026-12-28T15:00:01.000Z',
      organizationId: 'org-hsm-1',
      policyHash: computePolicyConfigurationHash(config),
      policyId: 'pol-hsm-1',
      policyVersion: 1,
      scope: 'DEVICE',
      sequence: 1,
    });
    const signingMsg = buildPolicySigningMessage(
      POLICY_ENVELOPE_FORMAT_V1,
      'policy-prod-2026-q4',
      Buffer.from(payloadStr, 'utf8'),
    );
    const sigRes = await provider.signRawMessage(signingMsg);

    const envelopeJson = JSON.stringify({
      formatVersion: POLICY_ENVELOPE_FORMAT_V1,
      signingDomain: POLICY_ENVELOPE_DOMAIN_V1,
      keyId: sigRes.keyId,
      payload: payloadStr,
      signature: sigRes.signatureHex,
    });
    const verified = verifyPolicyEnvelopeJson(
      envelopeJson,
      { trustedKeys: { 'policy-prod-2026-q4': sigRes.publicKeyHex }, revokedKeyIds: new Set() },
      { expectedOrganizationId: 'org-hsm-1', expectedDeviceId: 'dev-hsm-1' },
      null,
      'LIVE_SYNC',
    );
    expect(verified.payload.sequence).toBe(1);
    expect(verified.keyId).toBe('policy-prod-2026-q4');

    // Outage fails closed with 503 and ZERO fallback to local signing
    hsm.setOffline(true);
    await expect(provider.signRawMessage(signingMsg)).rejects.toBeInstanceOf(
      SigningProviderUnavailableError,
    );
    const downHealth = await provider.healthCheck();
    expect(downHealth.available).toBe(false);
    expect(downHealth.status).toBe('UNAVAILABLE');
  });

  it('enforces AWS KMS 4096-byte RAW PureEdDSA ceiling and rejects corrupt external signatures fail-closed', async () => {
    const awsHsm = createSoftwareHsmDouble();
    const awsProvider = new ExternalKmsEd25519Provider({
      kind: 'AWS_KMS',
      role: 'POLICY_SIGNING',
      hardwareBacked: true,
      keyId: 'policy-aws-kms-2026',
      externalKeyRef: 'arn:aws:kms:us-east-1:111122223333:key/example-ed25519',
      transport: awsHsm.transport,
    });
    await awsProvider.initialize();
    expect(awsProvider.maxRawPayloadBytes).toBe(AWS_KMS_ED25519_RAW_MAX_BYTES);

    // Payload within 4096 bytes succeeds
    const small = Buffer.alloc(1024, 0x41);
    const okSig = await awsProvider.signRawMessage(small);
    expect(okSig.signatureHex).toHaveLength(128);

    // Payload exceeding 4096 bytes MUST fail explicitly rather than silently downgrading to Ed25519ph/ECDSA
    const oversized = Buffer.alloc(AWS_KMS_ED25519_RAW_MAX_BYTES + 1, 0x42);
    await expect(awsProvider.signRawMessage(oversized)).rejects.toBeInstanceOf(
      SigningProviderPayloadLimitError,
    );

    // Corrupt HSM signature fails PureEdDSA self-verification immediately
    const corruptHsm = createSoftwareHsmDouble({ corruptSig: true });
    const corruptProvider = new ExternalKmsEd25519Provider({
      kind: 'GCP_CLOUD_KMS',
      role: 'POLICY_SIGNING',
      hardwareBacked: false,
      keyId: 'policy-gcp-2026',
      externalKeyRef:
        'projects/veyonix/locations/global/keyRings/p/cryptoKeys/k/cryptoKeyVersions/1',
      transport: corruptHsm.transport,
    });
    await corruptProvider.initialize();
    await expect(corruptProvider.signRawMessage(small)).rejects.toThrow(/self-verification/i);
  });

  it('enforces air-gapped OfflineCeremonyTrustAnchorProvider, key rotation/revocation, and production RFC 8032 rejection', async () => {
    const prodRootPub = crypto
      .generateKeyPairSync('ed25519')
      .publicKey.export({ format: 'der', type: 'spki' })
      .subarray(ED25519_SPKI_PREFIX.length)
      .toString('hex');

    // RFC 8032 & test key IDs rejected in production mode
    const rfcPub = Array.from(RFC8032_TEST_PUBLIC_KEYS)[2]!;
    expect(
      () =>
        new OfflineCeremonyTrustAnchorProvider({
          keyId: 'root-prod-2026',
          publicKeyHex: rfcPub,
        }),
    ).toThrow(/RFC 8032/i);

    const offlineRoot = new OfflineCeremonyTrustAnchorProvider({
      keyId: 'root-prod-2026',
      publicKeyHex: prodRootPub,
    });
    expect(offlineRoot.isAvailable()).toBe(false);
    expect(offlineRoot.getPublicKeyHex()).toBe(prodRootPub);
    const offlineHealth = await offlineRoot.healthCheck();
    expect(offlineHealth.status).toBe('OFFLINE_ONLY');
    await expect(offlineRoot.signRawMessage(Buffer.from('bundle'))).rejects.toThrow(
      /offline air-gapped ceremony/i,
    );

    // LocalEnv provider strictly redacts secrets and enforces revocation
    const seed = crypto.randomBytes(32).toString('hex');
    const localProv = new LocalEnvEd25519Provider({
      role: 'POLICY_SIGNING',
      keyId: 'policy-local-2026',
      privateKeyHex: seed,
    });
    expect(localProv.isAvailable()).toBe(true);
    expect(util.inspect(localProv)).not.toContain(seed);
    expect(JSON.stringify(localProv)).not.toContain(seed);

    localProv.revokeKeyId('policy-local-2026');
    expect(localProv.isAvailable()).toBe(false);
    await expect(localProv.signRawMessage(Buffer.from('msg'))).rejects.toBeInstanceOf(
      SigningProviderUnavailableError,
    );
  });

  it('accurately classifies UNINITIALIZED, HEALTHY, UNAVAILABLE, recovering, and REVOKED states (T0M11-REV-006)', async () => {
    const hsm = createSoftwareHsmDouble();
    const provider = new ExternalKmsEd25519Provider({
      kind: 'PKCS11_HSM',
      role: 'POLICY_SIGNING',
      hardwareBacked: true,
      keyId: 'policy-hsm-lifecycle-2026',
      externalKeyRef: 'pkcs11:token=veyonix-prod;object=policy-lifecycle',
      transport: hsm.transport,
    });

    // 1. Before initialize() -> MUST report UNINITIALIZED (NEVER falsely REVOKED)
    const uninitHealth = await provider.healthCheck();
    expect(uninitHealth.status).toBe('UNINITIALIZED');
    expect(uninitHealth.available).toBe(false);
    await expect(provider.signRawMessage(Buffer.from('pre-init'))).rejects.toBeInstanceOf(
      SigningProviderUnavailableError,
    );

    // 2. After initialize() -> HEALTHY
    await provider.initialize();
    const healthy = await provider.healthCheck();
    expect(healthy.status).toBe('HEALTHY');
    expect(healthy.available).toBe(true);

    // 3. During transport outage -> UNAVAILABLE (fail-closed, zero fallback)
    hsm.setOffline(true);
    const unavailable = await provider.healthCheck();
    expect(unavailable.status).toBe('UNAVAILABLE');
    expect(unavailable.available).toBe(false);
    await expect(provider.signRawMessage(Buffer.from('outage'))).rejects.toBeInstanceOf(
      SigningProviderUnavailableError,
    );

    // 4. After transport recovery -> returns cleanly to HEALTHY and signs validly
    hsm.setOffline(false);
    const recovered = await provider.healthCheck();
    expect(recovered.status).toBe('HEALTHY');
    expect(recovered.available).toBe(true);
    const sigAfterRecovery = await provider.signRawMessage(Buffer.from('recovered-msg'));
    expect(sigAfterRecovery.signatureHex).toHaveLength(128);

    // 5. After explicit revocation -> REVOKED (and signing rejected fail-closed)
    provider.revokeKeyId('policy-hsm-lifecycle-2026');
    const revoked = await provider.healthCheck();
    expect(revoked.status).toBe('REVOKED');
    expect(revoked.available).toBe(false);
    expect(revoked.revokedKeyIds).toContain('policy-hsm-lifecycle-2026');
    await expect(provider.signRawMessage(Buffer.from('post-revoke'))).rejects.toBeInstanceOf(
      SigningProviderUnavailableError,
    );
  });
});
