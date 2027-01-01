/**
 * VEYONIX-T0M.31 — Async Signing Provider Runtime Integration & Transaction Boundary Decoupling
 *
 * IMPORTANT QUALIFICATION NOTICE:
 * All external KMS/HSM transport doubles in this unit suite are explicitly MOCKED
 * (`MOCKED_EXTERNAL_HSM_TRANSPORT — DOES NOT CLOSE RG-11 / DEF-035`). They verify
 * Veyonix's runtime DI composition, startup initialization, timeout/cancellation,
 * health/shutdown lifecycle, PostgreSQL transaction/advisory-lock decoupling, CAS
 * conflict handling, idempotency, revocation-race safety, and cross-tenant isolation
 * deterministically using barrier/deferred promises (zero sleep-based race assumptions).
 */
import * as crypto from 'node:crypto';
import Fastify from 'fastify';
import { createContainer, asValue, InjectionMode } from 'awilix';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type {
  CompiledPolicy,
  PrismaClient,
  TrustKeyRole,
  TrustKeyStatus,
} from '@/generated/prisma/client';
import type { SignedPolicyEnvelope, SignedTrustBundleEnvelope } from '@veyonix/shared-types';
import { describe, expect, it } from 'vitest';

import {
  ExternalKmsEd25519Provider,
  LocalEnvEd25519Provider,
  OfflineCeremonyTrustAnchorProvider,
  SigningProviderUnavailableError,
  UnconfiguredEd25519Provider,
  type ExternalEd25519KmsTransport,
  type SigningHealthCheckOptions,
  type SigningRequestOptions,
} from '@modules/policies/infrastructure/crypto/SigningProvider';
import {
  createSigningProvidersFromEnv,
  initializeSigningRuntime,
} from '@modules/policies/infrastructure/crypto/SigningProviderFactory';
import {
  PolicySigningService,
  PolicySigningUnavailableError,
} from '@modules/policies/infrastructure/crypto/PolicySigningService';
import {
  TrustBundleSigningService,
  TrustBundleSigningUnavailableError,
} from '@modules/policies/infrastructure/crypto/TrustBundleSigningService';
import {
  verifyPolicyEnvelopeJson,
  type PolicyTrustStore,
} from '@modules/policies/infrastructure/crypto/PolicyEnvelopeCrypto';
import {
  computePublicKeyFingerprint,
  verifyTrustBundleEnvelopeJson,
  type TrustAnchorState,
} from '@modules/policies/infrastructure/crypto/TrustBundleCrypto';
import { AgentApiController } from '@modules/devices/presentation/controllers/AgentApiController';
import { AgentPolicyController } from '@modules/policies/presentation/controllers/AgentPolicyController';
import { AdminPolicyController } from '@modules/policies/presentation/controllers/AdminPolicyController';
import { TrustLifecycleController } from '@modules/policies/presentation/controllers/TrustLifecycleController';
import { PolicyCompilerService } from '@modules/policies/domain/services/PolicyCompilerService';
import { healthRoutes } from '@modules/health/presentation/routes';
import { errorHandler } from '@/presentation/error-handler';
import { hasActiveRlsContext } from '@/bootstrap/prisma';
import { AppError } from '@shared/errors/AppError';

// ── Deterministic Test Helpers & Barrier Primitives ──────────────────────────

interface Deferred<T = void> {
  promise: Promise<T>;
  resolve: (value: T | PromiseLike<T>) => void;
  reject: (reason?: unknown) => void;
}

function createDeferred<T = void>(): Deferred<T> {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

interface GeneratedEd25519Key {
  seedHex: string;
  privateKeyObject: crypto.KeyObject;
  publicKeyHex: string;
  keyFingerprint: string;
}

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

function generateNonTestEd25519Key(): GeneratedEd25519Key {
  const seed = crypto.randomBytes(32);
  const privateKeyObject = crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: 'der',
    type: 'pkcs8',
  });
  const spki = crypto
    .createPublicKey(privateKeyObject)
    .export({ format: 'der', type: 'spki' }) as Buffer;
  const publicKeyHex = spki.subarray(ED25519_SPKI_PREFIX.length).toString('hex');
  const keyFingerprint = computePublicKeyFingerprint(publicKeyHex);
  return {
    seedHex: seed.toString('hex'),
    privateKeyObject,
    publicKeyHex,
    keyFingerprint,
  };
}

/**
 * Controlled in-memory Ed25519 external transport double.
 * EXPLICITLY MOCKED — DOES NOT QUALIFY PRODUCTION HSM/KMS (RG-11 REMAINS PENDING).
 */
class MockedExternalHsmTransport implements ExternalEd25519KmsTransport {
  public readonly transportName = 'MOCKED_EXTERNAL_HSM_TRANSPORT_DOES_NOT_CLOSE_RG11';
  public readonly keys = new Map<string, GeneratedEd25519Key>();
  public healthy = true;
  public pingError: Error | null = null;
  public initError: Error | null = null;
  public signError: Error | null = null;
  public closeCalls = 0;
  public getPublicKeyCalls = 0;
  public signCalls = 0;
  public observedSignals: AbortSignal[] = [];

  /** Optional deterministic hook invoked on every `signPureEd25519()` call before returning signature. */
  public onSignHook?: (ctx: {
    externalKeyRef: string;
    rawMessage: Buffer;
    options?: SigningRequestOptions;
    callIndex: number;
  }) => Promise<void> | void;

  constructor(initialKeys: Record<string, GeneratedEd25519Key> = {}) {
    for (const [ref, key] of Object.entries(initialKeys)) {
      this.keys.set(ref, key);
    }
  }

  public async getPublicKeyHex(
    externalKeyRef: string,
    _options?: SigningHealthCheckOptions,
  ): Promise<string> {
    this.getPublicKeyCalls += 1;
    if (this.initError) throw this.initError;
    const key = this.keys.get(externalKeyRef);
    if (!key) {
      throw new Error(`MOCKED HSM key ref '${externalKeyRef}' not found`);
    }
    return key.publicKeyHex;
  }

  public async signPureEd25519(
    externalKeyRef: string,
    rawMessage: Buffer,
    options?: SigningRequestOptions,
  ): Promise<Buffer> {
    this.signCalls += 1;
    const callIndex = this.signCalls;
    if (options?.signal) {
      this.observedSignals.push(options.signal);
    }
    if (this.onSignHook) {
      await this.onSignHook({ externalKeyRef, rawMessage, options, callIndex });
    }
    if (options?.signal?.aborted) {
      throw new Error('MOCKED HSM aborted by linked signal');
    }
    if (this.signError) {
      throw this.signError;
    }
    const key = this.keys.get(externalKeyRef);
    if (!key) {
      throw new Error(`MOCKED HSM key ref '${externalKeyRef}' not found`);
    }
    return crypto.sign(null, rawMessage, key.privateKeyObject);
  }

  public async ping(
    _options?: SigningHealthCheckOptions,
  ): Promise<{ ok: boolean; detail: string }> {
    if (this.pingError) {
      throw this.pingError;
    }
    return {
      ok: this.healthy,
      detail: this.healthy ? 'MOCKED HSM ping ok' : 'MOCKED HSM unreachable',
    };
  }

  public async close(): Promise<void> {
    this.closeCalls += 1;
    this.healthy = false;
  }
}

interface MockReplyCapture {
  statusCode: number;
  headers: Record<string, string>;
  body: unknown;
  reply: FastifyReply;
}

function createMockReply(): MockReplyCapture {
  const capture: MockReplyCapture = {
    statusCode: 200,
    headers: {},
    body: undefined,
    reply: null as unknown as FastifyReply,
  };
  const replyObj = {
    raw: { writableEnded: false, on: () => {}, off: () => {} },
    header(k: string, v: string) {
      capture.headers[k.toLowerCase()] = v;
      return replyObj;
    },
    status(code: number) {
      capture.statusCode = code;
      return replyObj;
    },
    async send(payload?: unknown) {
      capture.body = payload;
      replyObj.raw.writableEnded = true;
      return replyObj;
    },
  };
  capture.reply = replyObj as unknown as FastifyReply;
  return capture;
}

// ── In-Memory Instrumented Transactional DB Harness (Tracks Active TX & Advisory Locks) ──

interface TxStateSnapshot {
  activeTxDepth: number;
  activeAdvisoryLocks: string[];
  hasRlsContext: boolean;
}

function createInstrumentedTxTracker() {
  let activeTxDepth = 0;
  let totalTxCount = 0;
  const activeAdvisoryLocks = new Set<string>();
  const timeline: string[] = [];

  const snapshot = (): TxStateSnapshot => ({
    activeTxDepth,
    activeAdvisoryLocks: Array.from(activeAdvisoryLocks).sort(),
    hasRlsContext: hasActiveRlsContext(),
  });

  async function runTransaction<T>(
    label: string,
    body: (txHelpers: { recordLock: (lockKey: string) => void }) => Promise<T>,
  ): Promise<T> {
    const txLocks: string[] = [];
    activeTxDepth += 1;
    totalTxCount += 1;
    const txId = totalTxCount;
    timeline.push(`tx#${txId}:begin:${label}`);
    try {
      const result = await body({
        recordLock: (lockKey: string) => {
          activeAdvisoryLocks.add(lockKey);
          txLocks.push(lockKey);
          timeline.push(`tx#${txId}:lock:${lockKey}`);
        },
      });
      timeline.push(`tx#${txId}:commit:${label}`);
      return result;
    } catch (err) {
      timeline.push(`tx#${txId}:rollback:${label}`);
      throw err;
    } finally {
      for (const lock of txLocks) {
        activeAdvisoryLocks.delete(lock);
        timeline.push(`tx#${txId}:unlock:${lock}`);
      }
      activeTxDepth -= 1;
    }
  }

  return {
    snapshot,
    runTransaction,
    getTotalTxCount: () => totalTxCount,
    getTimeline: () => [...timeline],
  };
}

const TENANT_ID = '11111111-1111-4111-8111-111111111111';
const ORG_A_ID = '22222222-2222-4222-8222-222222222222';
const ORG_B_ID = '33333333-3333-4333-8333-333333333333';
const DEVICE_A_ID = '44444444-4444-4444-8444-444444444444';
const ADMIN_A_ID = '55555555-5555-4555-8555-555555555555';
const ADMIN_B_ID = '66666666-6666-4666-8666-666666666666';
const POLICY_A_ID = '77777777-7777-4777-8777-777777777777';
const VERSION_1_ID = '88888888-8888-4888-8888-888888888881';
const VERSION_2_ID = '88888888-8888-4888-8888-888888888882';

// ── Test Suite ───────────────────────────────────────────────────────────────

describe('VEYONIX-T0M.31 Phase A — Signing Provider Factory, Startup Init & Lifecycle', () => {
  it('selects correct providers per env, bans LOCAL_DEV_ENV in prod/staging, and fails closed on unprovisioned external providers with zero local fallback', async () => {
    const policyKey = generateNonTestEd25519Key();
    const rootKey = generateNonTestEd25519Key();

    // 1. Production bans LOCAL_DEV_ENV and raw local private key material
    expect(() =>
      createSigningProvidersFromEnv({
        NODE_ENV: 'production',
        POLICY_SIGNING_PROVIDER: 'LOCAL_DEV_ENV',
        POLICY_SIGNING_KEY_ID: 'policy-prod-v1',
        POLICY_SIGNING_PRIVATE_KEY_HEX: policyKey.seedHex,
      }),
    ).toThrow(/Refusing LOCAL_DEV_ENV/i);

    expect(() =>
      createSigningProvidersFromEnv({
        NODE_ENV: 'staging',
        TRUST_ANCHOR_PROVIDER: 'LOCAL_DEV_ENV',
        TRUST_ANCHOR_KEY_ID: 'trust-root-prod-v1',
        TRUST_ANCHOR_PRIVATE_KEY_HEX: rootKey.seedHex,
      }),
    ).toThrow(/Refusing LOCAL_DEV_ENV/i);

    // 2. Unprovisioned external PKCS11_HSM fails closed at initialize() with ZERO LOCAL_DEV_ENV fallback
    await expect(
      initializeSigningRuntime({
        env: {
          NODE_ENV: 'production',
          POLICY_SIGNING_PROVIDER: 'PKCS11_HSM',
          POLICY_SIGNING_KEY_ID: 'policy-prod-hsm-v1',
          TRUST_ANCHOR_PROVIDER: 'OFFLINE_CEREMONY',
          TRUST_ANCHOR_KEY_ID: 'trust-root-prod-v1',
          TRUST_ANCHOR_PUBLIC_KEY_HEX: rootKey.publicKeyHex,
        },
      }),
    ).rejects.toMatchObject({
      code: 'SIGNING_PROVIDER_UNAVAILABLE',
      statusCode: 503,
    });

    // 3. Unconfigured production boots with fail-closed UnconfiguredEd25519Provider when POLICY_SIGNING_REQUIRED=false
    const unconfRuntime = await initializeSigningRuntime({
      env: {
        NODE_ENV: 'production',
        POLICY_SIGNING_REQUIRED: false,
      },
    });
    expect(unconfRuntime.policyProvider).toBeInstanceOf(UnconfiguredEd25519Provider);
    expect(unconfRuntime.trustAnchorProvider).toBeInstanceOf(UnconfiguredEd25519Provider);
    expect(unconfRuntime.policySigningService.isReadinessMandatory()).toBe(false);
    expect(unconfRuntime.policySigningService.isAvailable()).toBe(false);
    await expect(
      unconfRuntime.policySigningService.signDevicePolicy({
        policyId: POLICY_A_ID,
        policyVersion: 1,
        sequence: 1,
        organizationId: ORG_A_ID,
        deviceId: DEVICE_A_ID,
        configuration: {},
        compiledAt: new Date(),
      }),
    ).rejects.toThrow(PolicySigningUnavailableError);
    await unconfRuntime.close();

    // 4. POLICY_SIGNING_REQUIRED=true fails startup deterministically when unconfigured
    await expect(
      initializeSigningRuntime({
        env: {
          NODE_ENV: 'production',
          POLICY_SIGNING_REQUIRED: true,
        },
      }),
    ).rejects.toMatchObject({
      code: 'SIGNING_PROVIDER_UNAVAILABLE',
      statusCode: 503,
    });

    // 5. Development mode creates LocalEnvEd25519Provider + OfflineCeremonyTrustAnchorProvider cleanly
    const devRuntime = await initializeSigningRuntime({
      env: {
        NODE_ENV: 'development',
        POLICY_SIGNING_PROVIDER: 'LOCAL_DEV_ENV',
        POLICY_SIGNING_KEY_ID: 'policy-dev-v1',
        POLICY_SIGNING_PRIVATE_KEY_HEX: policyKey.seedHex,
        TRUST_ANCHOR_PROVIDER: 'OFFLINE_CEREMONY',
        TRUST_ANCHOR_KEY_ID: 'trust-root-dev-v1',
        TRUST_ANCHOR_PUBLIC_KEY_HEX: rootKey.publicKeyHex,
      },
    });
    expect(devRuntime.policyProvider).toBeInstanceOf(LocalEnvEd25519Provider);
    expect(devRuntime.trustAnchorProvider).toBeInstanceOf(OfflineCeremonyTrustAnchorProvider);
    expect(devRuntime.policySigningService.isAvailable()).toBe(true);
    expect(devRuntime.trustBundleSigningService.isOfflineOnly()).toBe(true);
    expect(devRuntime.trustBundleSigningService.isAvailable()).toBe(false);
    await devRuntime.close();
  });

  it('eagerly initializes mocked external KMS/HSM providers, enforces post-init cross-role fingerprint separation, and closes sibling providers on failure', async () => {
    const policyKey = generateNonTestEd25519Key();
    const rootKey = generateNonTestEd25519Key();

    // 1. Happy path: external PKCS11_HSM (MOCKED) + OFFLINE_CEREMONY root anchor
    const policyTransport = new MockedExternalHsmTransport({
      'pkcs11:object=policy-prod-2027': policyKey,
    });
    const runtime = await initializeSigningRuntime({
      env: {
        NODE_ENV: 'production',
        POLICY_SIGNING_PROVIDER: 'PKCS11_HSM',
        POLICY_SIGNING_KEY_ID: 'policy-prod-2027',
        POLICY_SIGNING_EXTERNAL_KEY_REF: 'pkcs11:object=policy-prod-2027',
        TRUST_ANCHOR_PROVIDER: 'OFFLINE_CEREMONY',
        TRUST_ANCHOR_KEY_ID: 'trust-root-prod-2027',
        TRUST_ANCHOR_PUBLIC_KEY_HEX: rootKey.publicKeyHex,
      },
      externalPolicyTransport: policyTransport,
    });

    expect(policyTransport.getPublicKeyCalls).toBe(1);
    expect(runtime.policyProvider).toBeInstanceOf(ExternalKmsEd25519Provider);
    expect(runtime.policySigningService.isAvailable()).toBe(true);
    expect(runtime.policySigningService.getPublicMetadata().publicKeyHex).toBe(
      policyKey.publicKeyHex,
    );
    // Refuses injecting local software key into external provider
    expect(() =>
      runtime.policySigningService.configureKey({
        keyId: 'local-hijack-v1',
        privateKeyHex: policyKey.seedHex,
      }),
    ).toThrow(/Refusing local software key injection/i);

    // Graceful shutdown closes transport idempotently and rejects subsequent signs with SIGNING_PROVIDER_CLOSED
    await runtime.close();
    await runtime.close(); // idempotent
    expect(policyTransport.closeCalls).toBe(1);
    expect(runtime.policySigningService.isAvailable()).toBe(false);
    await expect(
      runtime.policySigningService.signDevicePolicy({
        policyId: POLICY_A_ID,
        policyVersion: 1,
        sequence: 1,
        organizationId: ORG_A_ID,
        deviceId: DEVICE_A_ID,
        configuration: {},
        compiledAt: new Date(),
      }),
    ).rejects.toMatchObject({ code: 'SIGNING_PROVIDER_CLOSED', statusCode: 503 });

    // 2. Post-init cross-role fingerprint collision between external HSM keys closes BOTH providers and aborts startup!
    const sharedKey = generateNonTestEd25519Key();
    const collidingPolicyTransport = new MockedExternalHsmTransport({
      'pkcs11:policy-ref': sharedKey,
    });
    const collidingTrustTransport = new MockedExternalHsmTransport({
      'pkcs11:root-ref': sharedKey,
    });

    await expect(
      initializeSigningRuntime({
        env: {
          NODE_ENV: 'production',
          POLICY_SIGNING_PROVIDER: 'PKCS11_HSM',
          POLICY_SIGNING_KEY_ID: 'policy-prod-2027',
          POLICY_SIGNING_EXTERNAL_KEY_REF: 'pkcs11:policy-ref',
          TRUST_ANCHOR_PROVIDER: 'PKCS11_HSM',
          TRUST_ANCHOR_KEY_ID: 'trust-root-prod-2027',
          TRUST_ANCHOR_EXTERNAL_KEY_REF: 'pkcs11:root-ref',
        },
        externalPolicyTransport: collidingPolicyTransport,
        externalTrustAnchorTransport: collidingTrustTransport,
      }),
    ).rejects.toMatchObject({
      code: 'SIGNING_PROVIDER_KEY_POLICY_VIOLATION',
      statusCode: 503,
    });
    expect(collidingPolicyTransport.closeCalls).toBe(1);
    expect(collidingTrustTransport.closeCalls).toBe(1);

    // 3. Trust anchor init failure closes already-initialized sibling policy provider
    const healthyPolicyTransport = new MockedExternalHsmTransport({ 'pkcs11:ok': policyKey });
    const failingTrustTransport = new MockedExternalHsmTransport({});
    failingTrustTransport.initError = new Error('HSM slot unreachable token=secret-pin-999');

    await expect(
      initializeSigningRuntime({
        env: {
          NODE_ENV: 'production',
          POLICY_SIGNING_PROVIDER: 'PKCS11_HSM',
          POLICY_SIGNING_KEY_ID: 'policy-prod-2027',
          POLICY_SIGNING_EXTERNAL_KEY_REF: 'pkcs11:ok',
          TRUST_ANCHOR_PROVIDER: 'PKCS11_HSM',
          TRUST_ANCHOR_KEY_ID: 'trust-root-prod-2027',
          TRUST_ANCHOR_EXTERNAL_KEY_REF: 'pkcs11:bad',
        },
        externalPolicyTransport: healthyPolicyTransport,
        externalTrustAnchorTransport: failingTrustTransport,
      }),
    ).rejects.toMatchObject({
      code: 'SIGNING_PROVIDER_UNAVAILABLE',
      statusCode: 503,
    });
    expect(healthyPolicyTransport.closeCalls).toBe(1);
    expect(failingTrustTransport.closeCalls).toBe(1);
  });
});

describe('VEYONIX-T0M.31 Phase B/C — Async Signing Services & Live Agent Delivery Call Sites (Mocked HSM)', () => {
  it('signs policy envelopes via AgentApiController.getPolicy and AgentPolicyController.fetchPolicy asynchronously with zero active DB tx, timeout & AbortSignal enforcement', async () => {
    const policyKey = generateNonTestEd25519Key();
    const transport = new MockedExternalHsmTransport({ 'hsm:pol-v1': policyKey });
    const provider = new ExternalKmsEd25519Provider({
      kind: 'PKCS11_HSM',
      role: 'POLICY_SIGNING',
      hardwareBacked: true,
      keyId: 'policy-prod-hsm-v1',
      externalKeyRef: 'hsm:pol-v1',
      transport,
      defaultTimeoutMs: 120,
    });
    await provider.initialize();
    const policySigningService = new PolicySigningService({ provider });

    const tracker = createInstrumentedTxTracker();
    const compiledRow: CompiledPolicy = {
      id: '99999999-9999-4999-8999-999999999999',
      tenantId: TENANT_ID,
      organizationId: ORG_A_ID,
      deviceId: DEVICE_A_ID,
      version: 5,
      effectivePolicyVersion: 5,
      policyHash: 'a'.repeat(64),
      payloadSha256: 'a'.repeat(64),
      configuration: { website_filter: { blocked_domains: ['malware.example'] } },
      compiledAt: new Date('2026-12-31T18:00:00.000Z'),
      rollbackMetadata: null,
    } as unknown as CompiledPolicy;

    const mockPrisma = {
      $transaction: async <T>(fn: (tx: unknown) => Promise<T>) =>
        tracker.runTransaction('device-read', async () =>
          fn({
            $executeRaw: async () => 0,
            $queryRaw: async () => [],
          }),
        ),
    } as unknown as PrismaClient;

    const mockCache = {
      getCompiledPolicy: async () => null,
      setCompiledPolicy: async () => {},
    };
    const mockCompiledRepo = {
      findByDeviceId: async () => compiledRow,
    };

    const signBarrierEntered = createDeferred<void>();
    const signBarrierRelease = createDeferred<void>();
    let observedTxStateDuringSign: TxStateSnapshot | null = null;

    transport.onSignHook = async () => {
      observedTxStateDuringSign = tracker.snapshot();
      signBarrierEntered.resolve();
      await signBarrierRelease.promise;
    };

    // 1. AgentApiController.getPolicy (Call site 1)
    const agentApi = new AgentApiController({
      prisma: mockPrisma,
      redis: {} as never,
      deviceRepository: {} as never,
      enrollmentTokenRepository: {} as never,
      jwtTokenService: {} as never,
      sessionCache: {} as never,
      auditLogger: { log: async () => {} },
      compiledPolicyRepository: mockCompiledRepo as never,
      redisPolicyCache: mockCache as never,
      policySigningService,
    });

    const req1 = {
      id: 'req-agent-api-1',
      headers: {},
      raw: { aborted: false, on: () => {}, off: () => {} },
      device: {
        id: DEVICE_A_ID,
        organizationId: ORG_A_ID,
        tenantId: TENANT_ID,
        status: 'ACTIVE',
      },
    } as unknown as FastifyRequest;
    const cap1 = createMockReply();

    const p1 = agentApi.getPolicy(req1, cap1.reply);
    await signBarrierEntered.promise;
    expect(observedTxStateDuringSign).toEqual({
      activeTxDepth: 0,
      activeAdvisoryLocks: [],
      hasRlsContext: false,
    });
    signBarrierRelease.resolve();
    await p1;

    expect(cap1.statusCode).toBe(200);
    const data1 = (cap1.body as { data: { envelope: SignedPolicyEnvelope } }).data;
    const trustStore: PolicyTrustStore = {
      trustedKeys: { 'policy-prod-hsm-v1': policyKey.publicKeyHex },
      revokedKeyIds: new Set(),
    };
    const verified1 = verifyPolicyEnvelopeJson(
      JSON.stringify(data1.envelope),
      trustStore,
      { expectedOrganizationId: ORG_A_ID, expectedDeviceId: DEVICE_A_ID },
      null,
      'LIVE_SYNC',
    );
    expect(verified1.payload.sequence).toBe(5);

    // 2. AgentPolicyController.fetchPolicy (Call site 2) — verify caller AbortSignal cancellation!
    const agentPolicy = new AgentPolicyController({
      prisma: mockPrisma,
      redisPolicyCache: mockCache as never,
      compiledPolicyRepository: mockCompiledRepo as never,
      policySigningService,
    });

    const cancelEntered = createDeferred<void>();
    const neverResolving = createDeferred<void>();
    transport.onSignHook = async ({ options }) => {
      cancelEntered.resolve();
      await new Promise<void>((_res, rej) => {
        options?.signal?.addEventListener('abort', () => rej(new Error('aborted')), { once: true });
        void neverResolving.promise;
      });
    };

    const abortController = new AbortController();
    const req2 = {
      id: 'req-agent-policy-abort',
      headers: {},
      raw: { aborted: false, on: () => {}, off: () => {} },
      signal: abortController.signal,
      device: {
        id: DEVICE_A_ID,
        organizationId: ORG_A_ID,
        tenantId: TENANT_ID,
        status: 'ACTIVE',
      },
      deviceId: DEVICE_A_ID,
    } as unknown as FastifyRequest;
    const cap2 = createMockReply();

    const p2 = agentPolicy.fetchPolicy(req2, cap2.reply);
    await cancelEntered.promise;
    abortController.abort();
    await expect(p2).rejects.toMatchObject({
      code: 'SIGNING_PROVIDER_CANCELLED',
      statusCode: 503,
    });

    // 3. Per-call provider timeout enforcement -> SIGNING_PROVIDER_TIMEOUT (503)
    const timeoutProvider = new ExternalKmsEd25519Provider({
      kind: 'PKCS11_HSM',
      role: 'POLICY_SIGNING',
      hardwareBacked: true,
      keyId: 'policy-prod-hsm-v1',
      externalKeyRef: 'hsm:pol-v1',
      transport,
      defaultTimeoutMs: 40,
    });
    transport.onSignHook = undefined;
    await timeoutProvider.initialize();
    transport.onSignHook = async () => new Promise<void>(() => {});
    const timeoutService = new PolicySigningService({ provider: timeoutProvider });

    await expect(
      timeoutService.signDevicePolicy(
        {
          policyId: POLICY_A_ID,
          policyVersion: 5,
          sequence: 5,
          organizationId: ORG_A_ID,
          deviceId: DEVICE_A_ID,
          configuration: {},
          compiledAt: new Date(),
        },
        { timeoutMs: 30 },
      ),
    ).rejects.toMatchObject({
      code: 'SIGNING_PROVIDER_TIMEOUT',
      statusCode: 503,
    });

    await policySigningService.close();
    await timeoutService.close();
  });

  it('guarantees transcript keyId consistency across concurrent external key rotation via bounded 1-retry guard', async () => {
    const keyV1 = generateNonTestEd25519Key();
    const keyV2 = generateNonTestEd25519Key();
    const transport = new MockedExternalHsmTransport({
      'hsm:v1': keyV1,
      'hsm:v2': keyV2,
    });
    const provider = new ExternalKmsEd25519Provider({
      kind: 'PKCS11_HSM',
      role: 'POLICY_SIGNING',
      hardwareBacked: true,
      keyId: 'policy-prod-v1',
      externalKeyRef: 'hsm:v1',
      transport,
    });
    await provider.initialize();
    const service = new PolicySigningService({ provider });

    // Force getKeyId() to return v1 on first call while rotateExternalKey already swapped active slot to v2
    await provider.rotateExternalKey('policy-prod-v2', 'hsm:v2');
    let firstGetKeyId = true;
    const origGetKeyId = provider.getKeyId.bind(provider);
    provider.getKeyId = () => {
      if (firstGetKeyId) {
        firstGetKeyId = false;
        return 'policy-prod-v1';
      }
      return origGetKeyId();
    };

    const { envelope } = await service.signDevicePolicy({
      policyId: POLICY_A_ID,
      policyVersion: 2,
      sequence: 2,
      organizationId: ORG_A_ID,
      deviceId: DEVICE_A_ID,
      configuration: { website_filter: { blocked_domains: ['rot.example'] } },
      compiledAt: '2026-12-31T18:00:00.000Z',
    });

    expect(envelope.keyId).toBe('policy-prod-v2');
    const trustStore: PolicyTrustStore = {
      trustedKeys: {
        'policy-prod-v1': keyV1.publicKeyHex,
        'policy-prod-v2': keyV2.publicKeyHex,
      },
      revokedKeyIds: new Set(),
    };
    const verified = verifyPolicyEnvelopeJson(
      JSON.stringify(envelope),
      trustStore,
      { expectedOrganizationId: ORG_A_ID, expectedDeviceId: DEVICE_A_ID },
      null,
      'LIVE_SYNC',
    );
    expect(verified.envelope.keyId).toBe('policy-prod-v2');
    await service.close();
  });
});

// ── Phase D: Deterministic Rollback Transaction-Decoupling & Concurrency Proofs ──

interface RollbackHarnessState {
  versions: Array<{
    id: string;
    policyId: string;
    versionNumber: number;
    configuration: Record<string, unknown>;
    createdBy: string;
    createdAt: Date;
    isRollback?: boolean;
  }>;
  compiledPolicies: CompiledPolicy[];
  rollbacks: Array<Record<string, unknown>>;
  revokedPolicyKeyIdsInDb: Set<string>;
  auditLogs: Array<Record<string, unknown>>;
}

function createRollbackHarness(options: {
  policySigningService: PolicySigningService;
  casMaxRetries?: number;
}) {
  const tracker = createInstrumentedTxTracker();
  const state: RollbackHarnessState = {
    versions: [
      {
        id: VERSION_1_ID,
        policyId: POLICY_A_ID,
        versionNumber: 1,
        configuration: { website_filter: { blocked_domains: ['safe-v1.example'] } },
        createdBy: ADMIN_A_ID,
        createdAt: new Date('2026-12-31T10:00:00.000Z'),
      },
      {
        id: VERSION_2_ID,
        policyId: POLICY_A_ID,
        versionNumber: 2,
        configuration: { website_filter: { blocked_domains: ['overbroad-v2.example'] } },
        createdBy: ADMIN_A_ID,
        createdAt: new Date('2026-12-31T11:00:00.000Z'),
      },
    ],
    compiledPolicies: [
      {
        id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1',
        tenantId: TENANT_ID,
        organizationId: ORG_A_ID,
        deviceId: DEVICE_A_ID,
        version: 2,
        effectivePolicyVersion: 2,
        policyHash: 'b'.repeat(64),
        payloadSha256: 'b'.repeat(64),
        configuration: { website_filter: { blocked_domains: ['overbroad-v2.example'] } },
        compiledAt: new Date('2026-12-31T11:00:01.000Z'),
        rollbackMetadata: null,
      } as unknown as CompiledPolicy,
    ],
    rollbacks: [],
    revokedPolicyKeyIdsInDb: new Set<string>(),
    auditLogs: [],
  };

  const makeTxClient = (recordLock: (k: string) => void) => ({
    $executeRaw: async (strings: TemplateStringsArray, ...values: unknown[]) => {
      const sql = strings.join('?');
      if (sql.includes('pg_advisory_xact_lock')) {
        recordLock(String(values[0] ?? 'advisory-lock'));
      }
      return 1;
    },
    organization: {
      findUnique: async () => ({ id: ORG_A_ID, tenantId: TENANT_ID }),
    },
    policy: {
      findFirst: async () => ({
        id: POLICY_A_ID,
        name: 'T0M31 Policy',
        organizationId: ORG_A_ID,
        tenantId: TENANT_ID,
        status: 'ACTIVE',
      }),
      update: async () => ({ id: POLICY_A_ID }),
    },
    policyVersion: {
      findFirst: async (args: {
        where?: { id?: string; versionNumber?: number };
        orderBy?: { versionNumber?: 'asc' | 'desc' };
      }) => {
        let rows = [...state.versions];
        if (args.where?.id) rows = rows.filter((v) => v.id === args.where!.id);
        if (args.where?.versionNumber !== undefined) {
          rows = rows.filter((v) => v.versionNumber === args.where!.versionNumber);
        }
        if (args.orderBy?.versionNumber === 'desc') {
          rows.sort((a, b) => b.versionNumber - a.versionNumber);
        } else if (args.orderBy?.versionNumber === 'asc') {
          rows.sort((a, b) => a.versionNumber - b.versionNumber);
        }
        return rows[0] ?? null;
      },
      create: async (args: {
        data: {
          id?: string;
          policyId: string;
          versionNumber: number;
          configuration: Record<string, unknown>;
          createdBy: string;
        };
      }) => {
        const created = {
          id: args.data.id ?? crypto.randomUUID(),
          policyId: args.data.policyId,
          versionNumber: args.data.versionNumber,
          configuration: args.data.configuration,
          createdBy: args.data.createdBy,
          createdAt: new Date(),
          isRollback: true,
        };
        state.versions.push(created);
        return created;
      },
    },
    policyAssignment: {
      findMany: async () => [{ targetType: 'DEVICE', targetId: DEVICE_A_ID }],
    },
    device: {
      findMany: async () => [
        {
          id: DEVICE_A_ID,
          organizationId: ORG_A_ID,
          tenantId: TENANT_ID,
          siteId: null,
          groupMemberships: [],
          assignments: [],
        },
      ],
    },
    policyRollback: {
      findUnique: async (args: {
        where: {
          organizationId_idempotencyKey: { organizationId: string; idempotencyKey: string };
        };
      }) =>
        state.rollbacks.find(
          (r) =>
            r['organizationId'] === args.where.organizationId_idempotencyKey.organizationId &&
            r['idempotencyKey'] === args.where.organizationId_idempotencyKey.idempotencyKey,
        ) ?? null,
      create: async (args: { data: Record<string, unknown> }) => {
        const rec = { ...args.data, createdAt: new Date() };
        state.rollbacks.push(rec);
        return rec;
      },
    },
    policyTrustKey: {
      findFirst: async (args: { where: { keyId?: { in?: string[] }; status?: string } }) => {
        const ids = args.where.keyId?.in ?? [];
        for (const kid of ids) {
          if (args.where.status === 'REVOKED' && state.revokedPolicyKeyIdsInDb.has(kid)) {
            return { keyId: kid };
          }
        }
        return null;
      },
    },
  });

  const mockPrisma = {
    organization: {
      findFirst: async () => ({ id: ORG_A_ID, tenantId: TENANT_ID }),
      findUnique: async () => ({ id: ORG_A_ID, tenantId: TENANT_ID }),
    },
    $transaction: async <T>(fn: (tx: unknown) => Promise<T>) =>
      tracker.runTransaction('rollback', async ({ recordLock }) => fn(makeTxClient(recordLock))),
  } as unknown as PrismaClient;

  const controller = new AdminPolicyController(
    {
      prisma: mockPrisma,
      policyRepository: {} as never,
      policyAssignmentRepository: {
        findAllActiveForOrganization: async () => {
          const latest = [...state.versions].sort((a, b) => b.versionNumber - a.versionNumber)[0]!;
          return [
            {
              id: 'assign-1',
              policyId: POLICY_A_ID,
              organizationId: ORG_A_ID,
              targetType: 'DEVICE',
              targetId: DEVICE_A_ID,
              priority: 100,
              createdAt: new Date('2026-12-31T09:00:00.000Z'),
              policy: {
                id: POLICY_A_ID,
                organizationId: ORG_A_ID,
                status: 'ACTIVE',
                deletedAt: null,
                versions: [latest],
              },
            },
          ];
        },
      } as never,
      compiledPolicyRepository: {
        findByDeviceId: async (deviceId: string) =>
          [...state.compiledPolicies]
            .filter((c) => c.deviceId === deviceId)
            .sort((a, b) => b.version - a.version)[0] ?? null,
        create: async (data: Record<string, unknown>) => {
          const saved = {
            ...data,
            compiledAt: data['compiledAt'] ?? new Date(),
          } as unknown as CompiledPolicy;
          state.compiledPolicies.push(saved);
          return saved;
        },
      } as never,
      redisPolicyCache: {
        setCompiledPolicyIfNewer: async () => {},
        invalidate: async () => {},
      } as never,
      policyCompilerService: new PolicyCompilerService(),
      policySigningService: options.policySigningService,
      deviceRepository: {} as never,
      membershipRepository: {} as never,
      auditLogger: {
        log: async (entry) => {
          state.auditLogs.push(entry as unknown as Record<string, unknown>);
        },
      },
    },
    options.casMaxRetries !== undefined ? { casMaxRetries: options.casMaxRetries } : undefined,
  );

  const makeRollbackRequest = (overrides?: {
    idempotencyKey?: string;
    targetVersionNumber?: number;
    reason?: string;
    signal?: AbortSignal;
  }) =>
    ({
      id: 'req-rb',
      ip: '127.0.0.1',
      headers: overrides?.idempotencyKey ? { 'idempotency-key': overrides.idempotencyKey } : {},
      raw: { aborted: false, on: () => {}, off: () => {} },
      signal: overrides?.signal,
      user: { id: ADMIN_A_ID, organizationId: ORG_A_ID },
      params: { id: POLICY_A_ID },
      body: {
        targetVersionNumber: overrides?.targetVersionNumber ?? 1,
        reason: overrides?.reason ?? 'Revert overbroad blocklist safely',
      },
    }) as unknown as FastifyRequest;

  return { controller, state, tracker, makeRollbackRequest };
}

describe('VEYONIX-T0M.31 Phase D1 — AdminPolicyController.rollbackPolicy Transaction Boundary & Concurrency Proofs (Mocked HSM)', () => {
  it('holds ZERO PostgreSQL transaction and ZERO advisory locks during external HSM signing, then commits atomically', async () => {
    const policyKey = generateNonTestEd25519Key();
    const transport = new MockedExternalHsmTransport({ 'hsm:pol': policyKey });
    const provider = new ExternalKmsEd25519Provider({
      kind: 'PKCS11_HSM',
      role: 'POLICY_SIGNING',
      hardwareBacked: true,
      keyId: 'policy-prod-hsm-v1',
      externalKeyRef: 'hsm:pol',
      transport,
    });
    await provider.initialize();
    const policySigningService = new PolicySigningService({ provider });

    const { controller, state, tracker, makeRollbackRequest } = createRollbackHarness({
      policySigningService,
    });

    const enteredHsm = createDeferred<void>();
    const releaseHsm = createDeferred<void>();
    let txStateAtSign: TxStateSnapshot | null = null;
    let versionsCountAtSign = -1;
    let rollbacksCountAtSign = -1;

    transport.onSignHook = async () => {
      txStateAtSign = tracker.snapshot();
      versionsCountAtSign = state.versions.length;
      rollbacksCountAtSign = state.rollbacks.length;
      enteredHsm.resolve();
      await releaseHsm.promise;
    };

    const cap = createMockReply();
    const reqPromise = controller.rollbackPolicy(makeRollbackRequest(), cap.reply);

    await enteredHsm.promise;
    // PROVEN DETERMINISTICALLY: Tx 1 closed, ALL advisory locks released, ZERO writes before HSM completes!
    expect(txStateAtSign).toEqual({
      activeTxDepth: 0,
      activeAdvisoryLocks: [],
      hasRlsContext: false,
    });
    expect(versionsCountAtSign).toBe(2);
    expect(rollbacksCountAtSign).toBe(0);
    expect(tracker.getTotalTxCount()).toBe(1);

    releaseHsm.resolve();
    await reqPromise;

    expect(cap.statusCode).toBe(201);
    expect(tracker.getTotalTxCount()).toBe(2);
    expect(state.versions.length).toBe(3);
    expect(state.rollbacks.length).toBe(1);
    expect(state.compiledPolicies.length).toBe(2);
    expect(state.auditLogs.length).toBe(1);

    const body = cap.body as {
      data: {
        resultingVersionNumber: number;
        signedEnvelopes: Array<{ envelope: SignedPolicyEnvelope }>;
      };
    };
    expect(body.data.resultingVersionNumber).toBe(3);
    const verified = verifyPolicyEnvelopeJson(
      JSON.stringify(body.data.signedEnvelopes[0]!.envelope),
      { trustedKeys: { 'policy-prod-hsm-v1': policyKey.publicKeyHex }, revokedKeyIds: new Set() },
      { expectedOrganizationId: ORG_A_ID, expectedDeviceId: DEVICE_A_ID },
      {
        lastAcceptedSequence: 2,
        lastAcceptedPolicyVersion: 2,
        lastEnvelopeId: 'prev-env',
        lastPolicyHash: 'b'.repeat(64),
      },
      'LIVE_SYNC',
    );
    expect(verified.isAuthorizedRollback).toBe(true);
    expect(verified.payload.policyVersion).toBe(1);
    expect(verified.payload.sequence).toBe(3);
    // Signed policyId matches persisted CompiledPolicy.id!
    expect(verified.payload.policyId).toBe(state.compiledPolicies[1]!.id);
    await policySigningService.close();
  });

  it('rejects stale pre-signed rollback envelopes with 409 POLICY_ROLLBACK_CONFLICT when policy advances during Stage 2 (zero stale commit)', async () => {
    const policyKey = generateNonTestEd25519Key();
    const transport = new MockedExternalHsmTransport({ 'hsm:pol': policyKey });
    const provider = new ExternalKmsEd25519Provider({
      kind: 'PKCS11_HSM',
      role: 'POLICY_SIGNING',
      hardwareBacked: true,
      keyId: 'policy-prod-hsm-v1',
      externalKeyRef: 'hsm:pol',
      transport,
    });
    await provider.initialize();
    const policySigningService = new PolicySigningService({ provider });

    // Case A: casMaxRetries = 0 -> immediate 409 POLICY_ROLLBACK_CONFLICT, ZERO stale writes
    const h1 = createRollbackHarness({ policySigningService, casMaxRetries: 0 });
    const entered = createDeferred<void>();
    const release = createDeferred<void>();
    transport.onSignHook = async () => {
      entered.resolve();
      await release.promise;
    };

    const cap1 = createMockReply();
    const p1 = h1.controller.rollbackPolicy(h1.makeRollbackRequest(), cap1.reply);
    await entered.promise;

    // Concurrent admin commits v3 while rollback is paused outside DB Tx waiting on HSM!
    h1.state.versions.push({
      id: '88888888-8888-4888-8888-888888888883',
      policyId: POLICY_A_ID,
      versionNumber: 3,
      configuration: { website_filter: { blocked_domains: ['concurrent-v3.example'] } },
      createdBy: ADMIN_A_ID,
      createdAt: new Date(),
    });
    release.resolve();

    await expect(p1).rejects.toMatchObject({
      code: 'POLICY_ROLLBACK_CONFLICT',
      statusCode: 409,
    });
    expect(h1.state.rollbacks.length).toBe(0);
    expect(h1.state.compiledPolicies.length).toBe(1); // Only original v2 compiled row exists!

    // Case B: default casMaxRetries = 1 -> discards stale v3-based signature, re-signs fresh v4 outside TX, commits ONLY v4!
    const h2 = createRollbackHarness({ policySigningService, casMaxRetries: 1 });
    const enteredAttempt1 = createDeferred<void>();
    const releaseAttempt1 = createDeferred<void>();
    const txStates: TxStateSnapshot[] = [];

    transport.onSignHook = async ({ callIndex }) => {
      txStates.push(h2.tracker.snapshot());
      if (callIndex === 2) {
        // First call of Case B (callIndex 1 was Case A)
        enteredAttempt1.resolve();
        await releaseAttempt1.promise;
      }
    };

    const cap2 = createMockReply();
    const p2 = h2.controller.rollbackPolicy(h2.makeRollbackRequest(), cap2.reply);
    await enteredAttempt1.promise;
    // Inject concurrent v3 while attempt 1 is paused in HSM
    h2.state.versions.push({
      id: '88888888-8888-4888-8888-888888888883',
      policyId: POLICY_A_ID,
      versionNumber: 3,
      configuration: { website_filter: { blocked_domains: ['concurrent-v3.example'] } },
      createdBy: ADMIN_A_ID,
      createdAt: new Date(),
    });
    releaseAttempt1.resolve();
    await p2;

    expect(cap2.statusCode).toBe(201);
    const body2 = cap2.body as {
      data: { previousVersionNumber: number; resultingVersionNumber: number };
    };
    expect(body2.data.previousVersionNumber).toBe(3);
    expect(body2.data.resultingVersionNumber).toBe(4);
    expect(h2.state.rollbacks.length).toBe(1);
    // BOTH signing attempts executed with ZERO DB tx and ZERO advisory locks!
    for (const snap of txStates) {
      expect(snap).toEqual({ activeTxDepth: 0, activeAdvisoryLocks: [], hasRlsContext: false });
    }
    await policySigningService.close();
  });

  it('deduplicates concurrent identical idempotency keys cleanly and aborts commit on mid-flight key revocation or caller abort', async () => {
    const policyKey = generateNonTestEd25519Key();
    const transport = new MockedExternalHsmTransport({ 'hsm:pol': policyKey });
    const provider = new ExternalKmsEd25519Provider({
      kind: 'PKCS11_HSM',
      role: 'POLICY_SIGNING',
      hardwareBacked: true,
      keyId: 'policy-prod-hsm-v1',
      externalKeyRef: 'hsm:pol',
      transport,
    });
    await provider.initialize();
    const policySigningService = new PolicySigningService({ provider });

    // 1. Two concurrent identical idempotency keys paused simultaneously in Stage 2 HSM signing
    const h1 = createRollbackHarness({ policySigningService });
    const entered1 = createDeferred<void>();
    const entered2 = createDeferred<void>();
    const release1 = createDeferred<void>();
    const release2 = createDeferred<void>();
    let signCounter = 0;

    transport.onSignHook = async () => {
      signCounter += 1;
      if (signCounter === 1) {
        entered1.resolve();
        await release1.promise;
      } else {
        entered2.resolve();
        await release2.promise;
      }
    };

    const capA = createMockReply();
    const capB = createMockReply();
    const pA = h1.controller.rollbackPolicy(
      h1.makeRollbackRequest({ idempotencyKey: 't0m31-concurrent-idem-001' }),
      capA.reply,
    );
    const pB = h1.controller.rollbackPolicy(
      h1.makeRollbackRequest({ idempotencyKey: 't0m31-concurrent-idem-001' }),
      capB.reply,
    );

    await Promise.all([entered1.promise, entered2.promise]);
    release1.resolve();
    await pA;
    release2.resolve();
    await pB;

    expect(capA.statusCode).toBe(201);
    expect((capA.body as { data: { idempotentReplay: boolean } }).data.idempotentReplay).toBe(
      false,
    );
    expect(capB.statusCode).toBe(200);
    expect((capB.body as { data: { idempotentReplay: boolean } }).data.idempotentReplay).toBe(true);
    expect((capB.body as { data: { rollbackId: string } }).data.rollbackId).toBe(
      (capA.body as { data: { rollbackId: string } }).data.rollbackId,
    );
    expect(h1.state.rollbacks.length).toBe(1);
    expect(h1.state.versions.length).toBe(3); // Zero duplicate versions!

    // 2. Key revocation racing with in-flight signing aborts Stage 3 commit with 503 and ZERO DB writes
    const h2 = createRollbackHarness({ policySigningService });
    const revEntered = createDeferred<void>();
    const revRelease = createDeferred<void>();
    transport.onSignHook = async () => {
      revEntered.resolve();
      await revRelease.promise;
    };

    const capRev = createMockReply();
    const pRev = h2.controller.rollbackPolicy(h2.makeRollbackRequest(), capRev.reply);
    await revEntered.promise;
    // Admin revokes signing key while HSM signing is in flight!
    policySigningService.revokeKeyId('policy-prod-hsm-v1');
    h2.state.revokedPolicyKeyIdsInDb.add('policy-prod-hsm-v1');
    revRelease.resolve();

    await expect(pRev).rejects.toThrow(PolicySigningUnavailableError);
    expect(h2.state.rollbacks.length).toBe(0);
    expect(h2.state.versions.length).toBe(2);
    expect(h2.state.compiledPolicies.length).toBe(1);

    await policySigningService.close();
  });

  it('aborts rollbackPolicy and publishBundle cleanly with zero DB writes on external signing timeout or caller AbortSignal cancellation', async () => {
    const policyKey = generateNonTestEd25519Key();
    const rootKey = generateNonTestEd25519Key();

    // 1. rollbackPolicy caller AbortSignal cancellation -> 503 SIGNING_PROVIDER_CANCELLED, zero DB writes
    const polTransport = new MockedExternalHsmTransport({ 'hsm:pol': policyKey });
    const polProvider = new ExternalKmsEd25519Provider({
      kind: 'PKCS11_HSM',
      role: 'POLICY_SIGNING',
      hardwareBacked: true,
      keyId: 'policy-prod-hsm-v1',
      externalKeyRef: 'hsm:pol',
      transport: polTransport,
      defaultTimeoutMs: 500,
    });
    await polProvider.initialize();
    const polSvc = new PolicySigningService({ provider: polProvider });
    const rbHarness = createRollbackHarness({ policySigningService: polSvc });

    const enteredCancel = createDeferred<void>();
    polTransport.onSignHook = async ({ options }) => {
      enteredCancel.resolve();
      await new Promise<void>((_res, rej) => {
        options?.signal?.addEventListener('abort', () => rej(new Error('aborted')), { once: true });
      });
    };

    const rbAbort = new AbortController();
    const rbPromise = rbHarness.controller.rollbackPolicy(
      rbHarness.makeRollbackRequest({ signal: rbAbort.signal }),
      createMockReply().reply,
    );
    await enteredCancel.promise;
    rbAbort.abort();

    await expect(rbPromise).rejects.toMatchObject({
      code: 'SIGNING_PROVIDER_CANCELLED',
      statusCode: 503,
    });
    expect(rbHarness.state.rollbacks.length).toBe(0);
    expect(rbHarness.state.versions.length).toBe(2);
    expect(rbHarness.tracker.snapshot().activeTxDepth).toBe(0);

    // 2. publishBundle external HSM timeout -> 503 SIGNING_PROVIDER_TIMEOUT, zero DB writes
    const rootTransport = new MockedExternalHsmTransport({ 'hsm:root': rootKey });
    const rootProvider = new ExternalKmsEd25519Provider({
      kind: 'PKCS11_HSM',
      role: 'TRUST_ANCHOR',
      hardwareBacked: true,
      keyId: 'trust-root-hsm-v1',
      externalKeyRef: 'hsm:root',
      transport: rootTransport,
      defaultTimeoutMs: 35,
    });
    await rootProvider.initialize();
    rootTransport.onSignHook = async () => new Promise<void>(() => {});
    const trustSvc = new TrustBundleSigningService({ provider: rootProvider });
    const trustHarness = createTrustLifecycleHarness({
      trustBundleSigningService: trustSvc,
      policySigningService: polSvc,
    });

    await expect(
      trustHarness.controller.publishBundle(
        {
          id: 'req-pub-timeout',
          ip: '127.0.0.1',
          headers: {},
          raw: { aborted: false, on: () => {}, off: () => {} },
          user: { id: ADMIN_A_ID, organizationId: ORG_A_ID },
          body: { changeSummary: 'Timeout test bundle' },
        } as unknown as FastifyRequest,
        createMockReply().reply,
      ),
    ).rejects.toMatchObject({
      code: 'SIGNING_PROVIDER_TIMEOUT',
      statusCode: 503,
    });
    expect(trustHarness.bundles.length).toBe(0);
    expect(trustHarness.keys.length).toBe(0);
    expect(trustHarness.tracker.snapshot().activeTxDepth).toBe(0);

    // 3. Awilix InjectionMode.PROXY resolution regression guard: resolving AdminPolicyController
    //    from a real Awilix proxy container must never fail on optional constructor tuning knobs.
    const awilixContainer = createContainer({ injectionMode: InjectionMode.PROXY });
    awilixContainer.register({
      prisma: asValue({
        organization: { findFirst: async () => ({ id: ORG_A_ID, tenantId: TENANT_ID }) },
        $transaction: async <T>(fn: (tx: unknown) => Promise<T>) =>
          fn({
            $executeRaw: async () => 1,
            policy: { findFirst: async () => null },
          }),
      }),
      policyRepository: asValue({}),
      policyAssignmentRepository: asValue({}),
      compiledPolicyRepository: asValue({}),
      redisPolicyCache: asValue({}),
      policyCompilerService: asValue(new PolicyCompilerService()),
      policySigningService: asValue(polSvc),
      deviceRepository: asValue({}),
      membershipRepository: asValue({}),
      auditLogger: asValue({ log: async () => {} }),
      hierarchicalAuth: asValue(undefined),
    });
    const proxyController = new AdminPolicyController(
      awilixContainer.cradle as ConstructorParameters<typeof AdminPolicyController>[0],
    );
    await expect(
      proxyController.rollbackPolicy(rbHarness.makeRollbackRequest(), createMockReply().reply),
    ).rejects.toMatchObject({ statusCode: 404 });

    await trustSvc.close();
    await polSvc.close();
  });
});

// ── Phase D2: TrustLifecycleController Decoupling, Conflicts, Offline Mode & Tenant Isolation ──

interface TrustKeyDbRow {
  id: string;
  tenantId: string;
  organizationId: string;
  keyId: string;
  role: TrustKeyRole;
  publicKeyHex: string;
  keyFingerprint: string;
  status: TrustKeyStatus;
  notBefore: Date | null;
  notAfter: Date | null;
  revokedAt: Date | null;
  revocationReason: string | null;
  createdBy: string;
  createdAt: Date;
  updatedAt: Date;
}

function createTrustLifecycleHarness(params: {
  trustBundleSigningService: TrustBundleSigningService;
  policySigningService: PolicySigningService;
  initialKeys?: TrustKeyDbRow[];
}) {
  const tracker = createInstrumentedTxTracker();
  const keys: TrustKeyDbRow[] = [...(params.initialKeys ?? [])];
  const bundles: Array<{
    id: string;
    tenantId: string;
    organizationId: string;
    bundleVersion: number;
    issuerKeyId: string;
    payloadSha256: string;
    envelopeJson: SignedTrustBundleEnvelope;
    issuedAt: Date;
    expiresAt: Date | null;
    publishedBy: string;
    changeSummary: string;
  }> = [];
  const auditLogs: Array<Record<string, unknown>> = [];

  const makeTxClient = (recordLock: (k: string) => void) => ({
    $executeRaw: async (strings: TemplateStringsArray, ...values: unknown[]) => {
      const sql = strings.join('?');
      if (sql.includes('pg_advisory_xact_lock')) {
        recordLock(String(values[0] ?? 'trust-lock'));
      }
      return 1;
    },
    policyTrustKey: {
      findMany: async (args: { where: { organizationId: string } }) =>
        keys
          .filter((k) => k.organizationId === args.where.organizationId)
          .sort((a, b) =>
            a.role !== b.role ? a.role.localeCompare(b.role) : a.keyId.localeCompare(b.keyId),
          ),
      upsert: async (args: {
        where: { organizationId_keyId: { organizationId: string; keyId: string } };
        update: Partial<TrustKeyDbRow>;
        create: Omit<TrustKeyDbRow, 'id' | 'createdAt' | 'updatedAt'>;
      }) => {
        const idx = keys.findIndex(
          (k) =>
            k.organizationId === args.where.organizationId_keyId.organizationId &&
            k.keyId === args.where.organizationId_keyId.keyId,
        );
        if (idx >= 0) {
          keys[idx] = { ...keys[idx]!, ...args.update, updatedAt: new Date() };
          return keys[idx]!;
        }
        const row: TrustKeyDbRow = {
          id: crypto.randomUUID(),
          ...args.create,
          createdAt: new Date(),
          updatedAt: new Date(),
        };
        keys.push(row);
        return row;
      },
      update: async (args: { where: { id: string }; data: Partial<TrustKeyDbRow> }) => {
        const idx = keys.findIndex((k) => k.id === args.where.id);
        if (idx >= 0) {
          keys[idx] = { ...keys[idx]!, ...args.data, updatedAt: new Date() };
          return keys[idx]!;
        }
        throw new Error('key not found');
      },
      updateMany: async (args: {
        where: {
          organizationId: string;
          role: TrustKeyRole;
          keyId: { in: string[] };
          status?: { not: TrustKeyStatus };
        };
        data: Partial<TrustKeyDbRow>;
      }) => {
        let count = 0;
        for (let i = 0; i < keys.length; i += 1) {
          const k = keys[i]!;
          if (
            k.organizationId === args.where.organizationId &&
            k.role === args.where.role &&
            args.where.keyId.in.includes(k.keyId) &&
            (!args.where.status?.not || k.status !== args.where.status.not)
          ) {
            keys[i] = { ...k, ...args.data, updatedAt: new Date() };
            count += 1;
          }
        }
        return { count };
      },
    },
    signedTrustBundle: {
      findFirst: async (args: { where: { organizationId: string } }) =>
        bundles
          .filter((b) => b.organizationId === args.where.organizationId)
          .sort((a, b) => b.bundleVersion - a.bundleVersion)[0] ?? null,
      create: async (args: {
        data: {
          id: string;
          tenantId: string;
          organizationId: string;
          bundleVersion: number;
          issuerKeyId: string;
          payloadSha256: string;
          envelopeJson: SignedTrustBundleEnvelope;
          issuedAt: Date;
          expiresAt: Date | null;
          publishedBy: string;
          changeSummary: string;
        };
      }) => {
        bundles.push(args.data);
        return args.data;
      },
    },
  });

  const mockPrisma = {
    organization: {
      findFirst: async (args: { where: { id: string } }) => ({
        id: args.where.id,
        tenantId: TENANT_ID,
      }),
      findUnique: async (args: { where: { id: string } }) => ({
        id: args.where.id,
        tenantId: TENANT_ID,
      }),
    },
    $transaction: async <T>(fn: (tx: unknown) => Promise<T>) =>
      tracker.runTransaction('trust', async ({ recordLock }) => fn(makeTxClient(recordLock))),
  } as unknown as PrismaClient;

  const controller = new TrustLifecycleController({
    prisma: mockPrisma,
    trustBundleSigningService: params.trustBundleSigningService,
    policySigningService: params.policySigningService,
    redisTrustBundleCache: {
      setLatestIfNewer: async () => {},
      invalidate: async () => {},
    } as never,
    auditLogger: {
      log: async (entry) => {
        auditLogs.push(entry as unknown as Record<string, unknown>);
      },
    },
  });

  return { controller, keys, bundles, auditLogs, tracker };
}

describe('VEYONIX-T0M.31 Phase D2 — TrustLifecycleController Decoupling, Conflicts, Offline Mode & Multi-Tenant Isolation (Mocked HSM)', () => {
  it('decouples signing from PostgreSQL transactions across publishBundle, rotateKey, and revokeKey, rejects stale concurrent bundles (409), and isolates Org A vs Org B', async () => {
    const rootKey = generateNonTestEd25519Key();
    const policyKeyV1 = generateNonTestEd25519Key();
    const policyKeyV2 = generateNonTestEd25519Key();

    const rootTransport = new MockedExternalHsmTransport({ 'hsm:root-v1': rootKey });
    const rootProvider = new ExternalKmsEd25519Provider({
      kind: 'PKCS11_HSM',
      role: 'TRUST_ANCHOR',
      hardwareBacked: true,
      keyId: 'trust-root-hsm-v1',
      externalKeyRef: 'hsm:root-v1',
      transport: rootTransport,
    });
    await rootProvider.initialize();
    const trustSvc = new TrustBundleSigningService({ provider: rootProvider });

    const policySvc = new PolicySigningService({
      keyId: 'policy-prod-v1',
      privateKeyHex: policyKeyV1.seedHex,
      allowTestKeys: false,
    });

    const harness = createTrustLifecycleHarness({
      trustBundleSigningService: trustSvc,
      policySigningService: policySvc,
    });

    // 1. publishBundle (Org A): prove ZERO active TX and ZERO advisory locks during Stage 2 HSM sign!
    const pubEntered = createDeferred<void>();
    const pubRelease = createDeferred<void>();
    let snapAtPublishSign: TxStateSnapshot | null = null;
    let dbKeysAtSign = -1;
    let dbBundlesAtSign = -1;

    rootTransport.onSignHook = async () => {
      snapAtPublishSign = harness.tracker.snapshot();
      dbKeysAtSign = harness.keys.length;
      dbBundlesAtSign = harness.bundles.length;
      pubEntered.resolve();
      await pubRelease.promise;
    };

    const reqPubA = {
      id: 'req-pub-a',
      ip: '127.0.0.1',
      headers: {},
      raw: { aborted: false, on: () => {}, off: () => {} },
      user: { id: ADMIN_A_ID, organizationId: ORG_A_ID },
      body: { changeSummary: 'Initial Org A trust bundle v1' },
    } as unknown as FastifyRequest;
    const capPubA = createMockReply();

    const pPubA = harness.controller.publishBundle(reqPubA, capPubA.reply);
    await pubEntered.promise;
    expect(snapAtPublishSign).toEqual({
      activeTxDepth: 0,
      activeAdvisoryLocks: [],
      hasRlsContext: false,
    });
    expect(dbKeysAtSign).toBe(0);
    expect(dbBundlesAtSign).toBe(0);
    pubRelease.resolve();
    await pPubA;

    expect(capPubA.statusCode).toBe(201);
    const b1Data = (
      capPubA.body as { data: { bundleVersion: number; envelope: SignedTrustBundleEnvelope } }
    ).data;
    expect(b1Data.bundleVersion).toBe(1);

    // Cryptographically verify bundle v1 for Org A and confirm Org B rejects Org A's bundle!
    const initAnchorState: TrustAnchorState = {
      trustAnchors: { 'trust-root-hsm-v1': rootKey.publicKeyHex },
      revokedRootKeyIds: new Set(),
      activeBundleVersion: 0,
      activeBundleId: null,
      activeBundleSha256: null,
      policySigningKeys: {},
      revokedPolicyKeyIds: new Set(),
      highestObservedIssuedAt: null,
    };
    const verA = verifyTrustBundleEnvelopeJson(
      JSON.stringify(b1Data.envelope),
      initAnchorState,
      { expectedOrganizationId: ORG_A_ID },
      'LIVE_SYNC',
    );
    expect(verA.payload.bundleVersion).toBe(1);
    expect(() =>
      verifyTrustBundleEnvelopeJson(
        JSON.stringify(b1Data.envelope),
        initAnchorState,
        { expectedOrganizationId: ORG_B_ID },
        'LIVE_SYNC',
      ),
    ).toThrow(/organization/i);

    // 2. Concurrent rotateKey vs publishBundle on Org A -> winner commits v2 (201), loser rejects stale bundle (409 TRUST_BUNDLE_VERSION_CONFLICT)!
    const e1 = createDeferred<void>();
    const e2 = createDeferred<void>();
    const r1 = createDeferred<void>();
    const r2 = createDeferred<void>();
    let raceCalls = 0;

    rootTransport.onSignHook = async () => {
      expect(harness.tracker.snapshot()).toEqual({
        activeTxDepth: 0,
        activeAdvisoryLocks: [],
        hasRlsContext: false,
      });
      raceCalls += 1;
      if (raceCalls === 1) {
        e1.resolve();
        await r1.promise;
      } else {
        e2.resolve();
        await r2.promise;
      }
    };

    const reqRot = {
      id: 'req-rot-a',
      ip: '127.0.0.1',
      headers: {},
      raw: { aborted: false, on: () => {}, off: () => {} },
      user: { id: ADMIN_A_ID, organizationId: ORG_A_ID },
      body: {
        role: 'POLICY_SIGNING',
        newKeyId: 'policy-prod-v2',
        newPublicKeyHex: policyKeyV2.publicKeyHex,
        newStatus: 'ACTIVE',
        reason: 'Quarterly rotation',
      },
    } as unknown as FastifyRequest;
    const reqPubRace = {
      id: 'req-pub-race-a',
      ip: '127.0.0.1',
      headers: {},
      raw: { aborted: false, on: () => {}, off: () => {} },
      user: { id: ADMIN_A_ID, organizationId: ORG_A_ID },
      body: { changeSummary: 'Competing publish during rotation' },
    } as unknown as FastifyRequest;

    const capRot = createMockReply();
    const capRace = createMockReply();
    const pRot = harness.controller.rotateKey(reqRot, capRot.reply);
    const pRace = harness.controller.publishBundle(reqPubRace, capRace.reply);

    await Promise.all([e1.promise, e2.promise]);
    r1.resolve();
    await pRot;
    r2.resolve();

    await expect(pRace).rejects.toMatchObject({
      code: 'TRUST_BUNDLE_VERSION_CONFLICT',
      statusCode: 409,
    });
    expect(capRot.statusCode).toBe(201);
    expect(harness.bundles.filter((b) => b.organizationId === ORG_A_ID).length).toBe(2);

    // 3. Concurrent Org B publish does NOT collide with Org A and commits independently at Org B bundleVersion=1!
    rootTransport.onSignHook = async () => {
      expect(harness.tracker.snapshot().activeTxDepth).toBe(0);
    };
    const reqPubB = {
      id: 'req-pub-b',
      ip: '127.0.0.1',
      headers: {},
      raw: { aborted: false, on: () => {}, off: () => {} },
      user: { id: ADMIN_B_ID, organizationId: ORG_B_ID },
      body: { changeSummary: 'Org B independent initial bundle' },
    } as unknown as FastifyRequest;
    const capPubB = createMockReply();
    await harness.controller.publishBundle(reqPubB, capPubB.reply);
    expect(capPubB.statusCode).toBe(201);
    expect((capPubB.body as { data: { bundleVersion: number } }).data.bundleVersion).toBe(1);

    // 4. revokeKey on Org A: revokes policy-prod-v2 outside DB tx and commits v3 cleanly
    const reqRev = {
      id: 'req-rev-a',
      ip: '127.0.0.1',
      headers: {},
      raw: { aborted: false, on: () => {}, off: () => {} },
      user: { id: ADMIN_A_ID, organizationId: ORG_A_ID },
      params: { keyId: 'policy-prod-v2' },
      body: { reason: 'Incident response revocation' },
    } as unknown as FastifyRequest;
    const capRev = createMockReply();
    await harness.controller.revokeKey(reqRev, capRev.reply);
    expect(capRev.statusCode).toBe(200);
    expect((capRev.body as { data: { bundleVersion: number } }).data.bundleVersion).toBe(3);

    // 5. Issuer trust anchor revocation racing with Stage 2 signing aborts Stage 3 commit with 503!
    const revRaceEntered = createDeferred<void>();
    const revRaceRelease = createDeferred<void>();
    rootTransport.onSignHook = async () => {
      revRaceEntered.resolve();
      await revRaceRelease.promise;
    };
    const reqRevRace = {
      id: 'req-issuer-rev-race',
      ip: '127.0.0.1',
      headers: {},
      raw: { aborted: false, on: () => {}, off: () => {} },
      user: { id: ADMIN_A_ID, organizationId: ORG_A_ID },
      body: { changeSummary: 'Should abort because issuer revoked mid-flight' },
    } as unknown as FastifyRequest;
    const pRevRace = harness.controller.publishBundle(reqRevRace, createMockReply().reply);
    await revRaceEntered.promise;
    trustSvc.revokeAnchorKeyId('trust-root-hsm-v1');
    revRaceRelease.resolve();

    await expect(pRevRace).rejects.toThrow(TrustBundleSigningUnavailableError);
    expect(harness.bundles.filter((b) => b.organizationId === ORG_A_ID).length).toBe(3);

    await trustSvc.close();
    await policySvc.close();
  });

  it('rejects all mutating trust endpoints with 503 OFFLINE_SIGNING_REQUIRED and ZERO DB transactions in OFFLINE_CEREMONY mode', async () => {
    const rootKey = generateNonTestEd25519Key();
    const policyKey = generateNonTestEd25519Key();

    const offlineRuntime = await initializeSigningRuntime({
      env: {
        NODE_ENV: 'production',
        TRUST_ANCHOR_PROVIDER: 'OFFLINE_CEREMONY',
        TRUST_ANCHOR_KEY_ID: 'trust-root-prod-2027',
        TRUST_ANCHOR_PUBLIC_KEY_HEX: rootKey.publicKeyHex,
      },
    });
    const harness = createTrustLifecycleHarness({
      trustBundleSigningService: offlineRuntime.trustBundleSigningService,
      policySigningService: offlineRuntime.policySigningService,
    });

    const baseReq = {
      id: 'req-offline',
      ip: '127.0.0.1',
      headers: {},
      raw: { aborted: false, on: () => {}, off: () => {} },
      user: { id: ADMIN_A_ID, organizationId: ORG_A_ID },
    };

    await expect(
      harness.controller.publishBundle(
        { ...baseReq, body: { changeSummary: 'Offline blocked' } } as unknown as FastifyRequest,
        createMockReply().reply,
      ),
    ).rejects.toMatchObject({ code: 'OFFLINE_SIGNING_REQUIRED', statusCode: 503 });

    await expect(
      harness.controller.rotateKey(
        {
          ...baseReq,
          body: {
            role: 'POLICY_SIGNING',
            newKeyId: 'policy-prod-v2',
            newPublicKeyHex: policyKey.publicKeyHex,
            reason: 'Offline blocked rotation',
          },
        } as unknown as FastifyRequest,
        createMockReply().reply,
      ),
    ).rejects.toMatchObject({ code: 'OFFLINE_SIGNING_REQUIRED', statusCode: 503 });

    await expect(
      harness.controller.revokeKey(
        {
          ...baseReq,
          params: { keyId: 'policy-prod-v1' },
          body: { reason: 'Offline blocked revocation' },
        } as unknown as FastifyRequest,
        createMockReply().reply,
      ),
    ).rejects.toMatchObject({ code: 'OFFLINE_SIGNING_REQUIRED', statusCode: 503 });

    expect(harness.tracker.getTotalTxCount()).toBe(0);
    await offlineRuntime.close();
  });
});

describe('VEYONIX-T0M.31 Phase E — Health Probes (/live, /startup, /ready, /) & Public Error Sanitization', () => {
  async function buildHealthApp(params: {
    policySigningService: PolicySigningService;
    trustBundleSigningService: TrustBundleSigningService;
  }) {
    const app = Fastify({ logger: false });
    const container = createContainer({ injectionMode: InjectionMode.PROXY });
    container.register({
      prisma: asValue({ $queryRaw: async () => [{ '?column?': 1 }] }),
      redis: asValue({ ping: async () => 'PONG' }),
      policySigningService: asValue(params.policySigningService),
      trustBundleSigningService: asValue(params.trustBundleSigningService),
    });
    app.decorate('container', container);
    app.decorateRequest('container', null as unknown as ReturnType<typeof createContainer>);
    app.addHook('onRequest', (req, _reply, done) => {
      req.container = container.createScope();
      done();
    });
    app.setErrorHandler(errorHandler);
    await app.register(healthRoutes, { prefix: '/health' });
    // Test route to verify sanitized signing error handler output
    app.get('/test-signing-err/:kind', async (req) => {
      const kind = (req.params as { kind: string }).kind;
      if (kind === 'timeout') {
        throw new SigningProviderUnavailableError(
          'Timeout with secret=SUPER_SECRET_PIN_999',
          'SIGNING_PROVIDER_TIMEOUT',
          'PKCS11 CKR_GENERAL_ERROR pin=SUPER_SECRET_PIN_999',
        );
      }
      if (kind === 'cancelled') {
        throw new SigningProviderUnavailableError(
          'Cancelled token=JWT_LEAK_XYZ',
          'SIGNING_PROVIDER_CANCELLED',
        );
      }
      if (kind === 'closed') {
        throw new SigningProviderUnavailableError(
          'Closed vault_token=VAULT_LEAK_ABC',
          'SIGNING_PROVIDER_CLOSED',
        );
      }
      throw new AppError({ code: 'INTERNAL_ERROR', message: 'unexpected', statusCode: 500 });
    });
    await app.ready();
    return app;
  }

  it('reports redacted signing health across /live, /startup, /ready, /health/, degrades readiness on outage while keeping /live=200, and leaks zero secrets', async () => {
    const policyKey = generateNonTestEd25519Key();
    const rootKey = generateNonTestEd25519Key();
    const transport = new MockedExternalHsmTransport({ 'hsm:pol': policyKey });

    const runtime = await initializeSigningRuntime({
      env: {
        NODE_ENV: 'production',
        POLICY_SIGNING_PROVIDER: 'PKCS11_HSM',
        POLICY_SIGNING_KEY_ID: 'policy-prod-2027',
        POLICY_SIGNING_EXTERNAL_KEY_REF: 'hsm:pol',
        TRUST_ANCHOR_PROVIDER: 'OFFLINE_CEREMONY',
        TRUST_ANCHOR_KEY_ID: 'trust-root-prod-2027',
        TRUST_ANCHOR_PUBLIC_KEY_HEX: rootKey.publicKeyHex,
      },
      externalPolicyTransport: transport,
    });

    const app = await buildHealthApp({
      policySigningService: runtime.policySigningService,
      trustBundleSigningService: runtime.trustBundleSigningService,
    });

    // 1. Healthy external HSM + OFFLINE_CEREMONY trust anchor -> ALL probes 200
    const liveOk = await app.inject({ method: 'GET', url: '/health/live' });
    const startupOk = await app.inject({ method: 'GET', url: '/health/startup' });
    const readyOk = await app.inject({ method: 'GET', url: '/health/ready' });
    const summaryOk = await app.inject({ method: 'GET', url: '/health' });

    expect(liveOk.statusCode).toBe(200);
    expect(startupOk.statusCode).toBe(200);
    expect(readyOk.statusCode).toBe(200);
    expect(summaryOk.statusCode).toBe(200);

    const readyBody = readyOk.json() as {
      checks: Record<string, string>;
      signing: Record<string, { providerKind: string; status: string; keyId: string | null }>;
    };
    expect(readyBody.checks['policySigning']).toBe('ok');
    expect(readyBody.checks['trustAnchor']).toBe('offline-only');
    expect(readyBody.signing['policySigning']?.providerKind).toBe('PKCS11_HSM');
    expect(readyBody.signing['trustAnchor']?.status).toBe('OFFLINE_ONLY');
    expect(readyOk.body).not.toContain(policyKey.seedHex);
    expect(readyOk.body).not.toContain(rootKey.seedHex);

    // 2. External HSM outage with secret-bearing vendor error -> /live=200, /ready=503, /health=503, ZERO secret leakage!
    transport.pingError = new Error('PKCS#11 CKR_PIN_INCORRECT pin=HSM_TOP_SECRET_12345');
    const liveOutage = await app.inject({ method: 'GET', url: '/health/live' });
    const readyOutage = await app.inject({ method: 'GET', url: '/health/ready' });
    const summaryOutage = await app.inject({ method: 'GET', url: '/health' });

    expect(liveOutage.statusCode).toBe(200);
    expect(readyOutage.statusCode).toBe(503);
    expect(summaryOutage.statusCode).toBe(503);
    expect(readyOutage.json().checks.policySigning).toBe('error');
    expect(readyOutage.body).not.toContain('HSM_TOP_SECRET_12345');
    expect(readyOutage.body).not.toContain('CKR_PIN_INCORRECT');
    expect(summaryOutage.body).not.toContain('HSM_TOP_SECRET_12345');

    // 3. Error handler sanitizes TIMEOUT / CANCELLED / CLOSED 503 responses
    for (const [kind, expectedCode, leakedSecret] of [
      ['timeout', 'SIGNING_PROVIDER_TIMEOUT', 'SUPER_SECRET_PIN_999'],
      ['cancelled', 'SIGNING_PROVIDER_CANCELLED', 'JWT_LEAK_XYZ'],
      ['closed', 'SIGNING_PROVIDER_CLOSED', 'VAULT_LEAK_ABC'],
    ] as const) {
      const res = await app.inject({ method: 'GET', url: `/test-signing-err/${kind}` });
      expect(res.statusCode).toBe(503);
      expect(res.json().error.code).toBe(expectedCode);
      expect(res.body).not.toContain(leakedSecret);
    }

    await app.close();
    await runtime.close();

    // 4. Uninitialized mandatory external provider -> /startup=503 & /ready=503
    const brokenTransport = new MockedExternalHsmTransport({});
    brokenTransport.initError = new Error('HSM offline during boot');
    const uninitRuntime = await initializeSigningRuntime({
      env: {
        NODE_ENV: 'production',
        POLICY_SIGNING_PROVIDER: 'PKCS11_HSM',
        POLICY_SIGNING_KEY_ID: 'policy-prod-2027',
        POLICY_SIGNING_EXTERNAL_KEY_REF: 'hsm:missing',
      },
      externalPolicyTransport: brokenTransport,
      failFastOnInitError: false,
    });
    const uninitApp = await buildHealthApp({
      policySigningService: uninitRuntime.policySigningService,
      trustBundleSigningService: uninitRuntime.trustBundleSigningService,
    });
    expect((await uninitApp.inject({ method: 'GET', url: '/health/startup' })).statusCode).toBe(
      503,
    );
    expect((await uninitApp.inject({ method: 'GET', url: '/health/ready' })).statusCode).toBe(503);
    expect((await uninitApp.inject({ method: 'GET', url: '/health/live' })).statusCode).toBe(200);
    await uninitApp.close();
    await uninitRuntime.close();

    // 5. Unconfigured runtime (POLICY_SIGNING_REQUIRED=false) keeps /ready=200 (Docker SIGTERM compatibility)
    const unconfRuntime = await initializeSigningRuntime({
      env: { NODE_ENV: 'production', POLICY_SIGNING_REQUIRED: false },
    });
    const unconfApp = await buildHealthApp({
      policySigningService: unconfRuntime.policySigningService,
      trustBundleSigningService: unconfRuntime.trustBundleSigningService,
    });
    const unconfReady = await unconfApp.inject({ method: 'GET', url: '/health/ready' });
    expect(unconfReady.statusCode).toBe(200);
    expect(unconfReady.json().checks.policySigning).toBe('unconfigured');
    expect(unconfReady.json().checks.trustAnchor).toBe('unconfigured');
    await unconfApp.close();
    await unconfRuntime.close();
  });
});
