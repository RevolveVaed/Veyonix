/**
 * VEYONIX-T0M.32 — Signing Revocation Reliability, Multi-Replica Consistency & Observability
 *
 * IMPORTANT QUALIFICATION NOTICE:
 * All external KMS/HSM transport doubles in this unit suite are explicitly MOCKED
 * (`MOCKED_EXTERNAL_HSM_TRANSPORT_DOES_NOT_CLOSE_RG11`) and the multi-replica bus /
 * store doubles are in-memory deterministic harnesses (live PostgreSQL + Redis multi-replica
 * verification executes in `tests/e2e/security/SigningRevocationMultiReplica.e2e.test.ts`).
 * This suite DOES NOT qualify production HSM custody or close `RG-11`.
 *
 * Synchronization discipline: uses controlled Deferred barriers and virtual clocks
 * (zero arbitrary `setTimeout` race sleeps).
 */
import * as crypto from 'node:crypto';
import Fastify from 'fastify';
import { createContainer, asValue, InjectionMode } from 'awilix';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { PrismaClient, TrustKeyRole, TrustKeyStatus } from '@/generated/prisma/client';
import type { SignedTrustBundleEnvelope } from '@veyonix/shared-types';
import { describe, expect, it } from 'vitest';

import {
  ExternalKmsEd25519Provider,
  type ExternalEd25519KmsTransport,
  type SigningHealthCheckOptions,
  type SigningRequestOptions,
} from '@modules/policies/infrastructure/crypto/SigningProvider';
import { initializeSigningRuntime } from '@modules/policies/infrastructure/crypto/SigningProviderFactory';
import {
  PolicySigningService,
  PolicySigningUnavailableError,
} from '@modules/policies/infrastructure/crypto/PolicySigningService';
import { TrustBundleSigningService } from '@modules/policies/infrastructure/crypto/TrustBundleSigningService';
import { computePublicKeyFingerprint } from '@modules/policies/infrastructure/crypto/TrustBundleCrypto';
import {
  SigningRevocationCoordinator,
  type AuthoritativeKeyLookupResult,
  type RevocationAuthoritativeStore,
  type RevocationPubSubAdapter,
} from '@modules/policies/infrastructure/revocation/SigningRevocationCoordinator';
import {
  buildSigningRevocationEvent,
  parseSigningRevocationEvent,
  SIGNING_REVOCATION_MAX_EVENT_BYTES,
} from '@modules/policies/infrastructure/revocation/SigningRevocationEvent';
import { LogSigningAuditEmitter } from '@modules/policies/infrastructure/revocation/SigningAuditEmitter';
import { metricsRegister, setSigningStalenessProvider } from '@modules/metrics/metrics.registry';
import { boundedErrorCode, prometheusSigningMetrics } from '@modules/metrics/signing-metrics';
import { metricsRoutes } from '@modules/metrics/presentation/routes';
import { healthRoutes } from '@modules/health/presentation/routes';
import { errorHandler } from '@/presentation/error-handler';
import { TrustLifecycleController } from '@modules/policies/presentation/controllers/TrustLifecycleController';

// ── Deterministic Test Helpers & Doubles ─────────────────────────────────────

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

function generateKey(): GeneratedEd25519Key {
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
  return {
    seedHex: seed.toString('hex'),
    privateKeyObject,
    publicKeyHex,
    keyFingerprint: computePublicKeyFingerprint(publicKeyHex),
  };
}

/** EXPLICITLY MOCKED — DOES NOT CLOSE RG-11 / DEF-035. */
class MockedHsmTransport implements ExternalEd25519KmsTransport {
  public readonly transportName = 'MOCKED_EXTERNAL_HSM_TRANSPORT_DOES_NOT_CLOSE_RG11';
  public readonly keys = new Map<string, GeneratedEd25519Key>();
  public healthy = true;
  public closeCalls = 0;
  public onSignHook?: (ctx: {
    externalKeyRef: string;
    options?: SigningRequestOptions;
  }) => Promise<void> | void;

  constructor(initial: Record<string, GeneratedEd25519Key>) {
    for (const [k, v] of Object.entries(initial)) this.keys.set(k, v);
  }

  public async getPublicKeyHex(ref: string): Promise<string> {
    const k = this.keys.get(ref);
    if (!k) throw new Error(`MOCKED HSM missing key '${ref}'`);
    return k.publicKeyHex;
  }

  public async signPureEd25519(
    ref: string,
    rawMessage: Buffer,
    options?: SigningRequestOptions,
  ): Promise<Buffer> {
    if (this.onSignHook) await this.onSignHook({ externalKeyRef: ref, options });
    if (options?.signal?.aborted) throw new Error('MOCKED HSM aborted');
    const k = this.keys.get(ref);
    if (!k) throw new Error(`MOCKED HSM missing key '${ref}'`);
    return crypto.sign(null, rawMessage, k.privateKeyObject);
  }

  public async ping(_o?: SigningHealthCheckOptions): Promise<{ ok: boolean; detail: string }> {
    return { ok: this.healthy, detail: this.healthy ? 'MOCKED ok' : 'MOCKED down' };
  }

  public async close(): Promise<void> {
    this.closeCalls += 1;
    this.healthy = false;
  }
}

interface SubscriberSlot {
  id: string;
  channel: string;
  connected: boolean;
  onMessage: (raw: string) => void;
  onDisconnect: () => void;
  onReconnect: () => void;
}

/** Deterministic in-memory multi-replica Pub/Sub bus with controllable failure & disconnect hooks. */
class InMemoryRevocationBus {
  public readonly subscribers = new Map<string, SubscriberSlot>();
  public readonly publishedMessages: Array<{ channel: string; payload: string }> = [];
  public failPublish = false;
  public failSubscribeFor = new Set<string>();
  public closeCountByReplica = new Map<string, number>();

  public createAdapter(replicaId: string): RevocationPubSubAdapter {
    return {
      publish: async (channel: string, payload: string) => {
        if (this.failPublish) {
          throw new Error('MOCKED Redis ECONNREFUSED on publish');
        }
        this.publishedMessages.push({ channel, payload });
        for (const slot of this.subscribers.values()) {
          if (slot.connected && slot.channel === channel) {
            slot.onMessage(payload);
          }
        }
      },
      subscribe: async (channel, handlers) => {
        if (this.failSubscribeFor.has(replicaId)) {
          throw new Error('MOCKED Redis unavailable on startup subscribe');
        }
        this.subscribers.set(replicaId, {
          id: replicaId,
          channel,
          connected: true,
          ...handlers,
        });
      },
      isSubscriberReady: () => this.subscribers.get(replicaId)?.connected === true,
      close: async () => {
        this.subscribers.delete(replicaId);
        this.closeCountByReplica.set(replicaId, (this.closeCountByReplica.get(replicaId) ?? 0) + 1);
      },
    };
  }

  public disconnect(replicaId: string): void {
    const slot = this.subscribers.get(replicaId);
    if (!slot) return;
    slot.connected = false;
    slot.onDisconnect();
  }

  public reconnect(replicaId: string): void {
    const slot = this.subscribers.get(replicaId);
    if (!slot) return;
    slot.connected = true;
    slot.onReconnect();
  }
}

interface SharedDbRow {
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

class InMemoryAuthoritativeTrustDb {
  public readonly knownOrgs = new Set<string>();
  public readonly rows: SharedDbRow[] = [];
  public readonly bundles: Array<{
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
  public lookupCount = 0;
  public failLookups = false;
  public onLookupHook?: (params: { organizationId: string; keyId: string }) => Promise<void> | void;

  public createStore(): RevocationAuthoritativeStore {
    return {
      lookupKeyForOrganization: async ({
        organizationId,
        keyId,
      }): Promise<AuthoritativeKeyLookupResult> => {
        this.lookupCount += 1;
        if (this.onLookupHook) {
          await this.onLookupHook({ organizationId, keyId });
        }
        if (this.failLookups) {
          throw new Error('MOCKED PostgreSQL connection refused');
        }
        if (!this.knownOrgs.has(organizationId)) {
          return { kind: 'UNKNOWN_ORG' };
        }
        const row = this.rows.find((r) => r.organizationId === organizationId && r.keyId === keyId);
        if (!row) return { kind: 'NOT_FOUND' };
        return {
          kind: 'FOUND',
          record: {
            status: row.status,
            role: row.role,
            keyFingerprint: row.keyFingerprint.toLowerCase(),
          },
        };
      },
    };
  }

  public createMockPrisma(tenantId: string): PrismaClient {
    const makeTx = () => ({
      $executeRaw: async () => 1,
      policyTrustKey: {
        findMany: async (args: { where: { organizationId: string } }) =>
          this.rows
            .filter((r) => r.organizationId === args.where.organizationId)
            .sort((a, b) =>
              a.role !== b.role ? a.role.localeCompare(b.role) : a.keyId.localeCompare(b.keyId),
            ),
        upsert: async (args: {
          where: { organizationId_keyId: { organizationId: string; keyId: string } };
          update: Partial<SharedDbRow>;
          create: Omit<SharedDbRow, 'id' | 'createdAt' | 'updatedAt'>;
        }) => {
          const idx = this.rows.findIndex(
            (r) =>
              r.organizationId === args.where.organizationId_keyId.organizationId &&
              r.keyId === args.where.organizationId_keyId.keyId,
          );
          if (idx >= 0) {
            this.rows[idx] = { ...this.rows[idx]!, ...args.update, updatedAt: new Date() };
            return this.rows[idx]!;
          }
          const created: SharedDbRow = {
            id: crypto.randomUUID(),
            ...args.create,
            createdAt: new Date(),
            updatedAt: new Date(),
          };
          this.rows.push(created);
          return created;
        },
        update: async (args: { where: { id: string }; data: Partial<SharedDbRow> }) => {
          const idx = this.rows.findIndex((r) => r.id === args.where.id);
          if (idx < 0) throw new Error('row not found');
          this.rows[idx] = { ...this.rows[idx]!, ...args.data, updatedAt: new Date() };
          return this.rows[idx]!;
        },
        updateMany: async (args: {
          where: {
            organizationId: string;
            role: TrustKeyRole;
            keyId: { in: string[] };
            status?: { not: TrustKeyStatus };
          };
          data: Partial<SharedDbRow>;
        }) => {
          let count = 0;
          for (let i = 0; i < this.rows.length; i += 1) {
            const row = this.rows[i]!;
            if (
              row.organizationId === args.where.organizationId &&
              row.role === args.where.role &&
              args.where.keyId.in.includes(row.keyId) &&
              (!args.where.status?.not || row.status !== args.where.status.not)
            ) {
              this.rows[i] = { ...row, ...args.data, updatedAt: new Date() };
              count += 1;
            }
          }
          return { count };
        },
      },
      signedTrustBundle: {
        findFirst: async (args: { where: { organizationId: string } }) =>
          this.bundles
            .filter((b) => b.organizationId === args.where.organizationId)
            .sort((a, b) => b.bundleVersion - a.bundleVersion)[0] ?? null,
        create: async (args: {
          data: (typeof InMemoryAuthoritativeTrustDb.prototype.bundles)[number];
        }) => {
          this.bundles.push(args.data);
          return args.data;
        },
      },
    });

    return {
      organization: {
        findFirst: async (args: { where: { id: string } }) =>
          this.knownOrgs.has(args.where.id) ? { id: args.where.id, tenantId } : null,
      },
      $transaction: async <T>(fn: (tx: unknown) => Promise<T>) => fn(makeTx()),
    } as unknown as PrismaClient;
  }
}

function createAuditCapture() {
  const entries: Array<{ level: string; obj: Record<string, unknown>; msg?: string }> = [];
  const emitter = new LogSigningAuditEmitter({
    info: (obj, msg) => entries.push({ level: 'info', obj, msg }),
    warn: (obj, msg) => entries.push({ level: 'warn', obj, msg }),
    error: (obj, msg) => entries.push({ level: 'error', obj, msg }),
  });
  return { entries, emitter };
}

function createMockReply() {
  const capture = {
    statusCode: 200,
    body: undefined as unknown,
    reply: null as unknown as FastifyReply,
  };
  const rawState = { writableEnded: false, on: () => {}, off: () => {} };
  const reply = {
    raw: rawState,
    header: () => reply,
    status(code: number) {
      capture.statusCode = code;
      return reply;
    },
    async send(body?: unknown) {
      capture.body = body;
      rawState.writableEnded = true;
      return reply;
    },
  } as unknown as FastifyReply;
  capture.reply = reply;
  return capture;
}

const TENANT_ID = '11111111-1111-4111-8111-111111111111';
const ORG_A_ID = '22222222-2222-4222-8222-222222222222';
const ORG_B_ID = '33333333-3333-4333-8333-333333333333';
const UNKNOWN_ORG_ID = '99999999-9999-4999-8999-999999999999';
const ADMIN_A_ID = '55555555-5555-4555-8555-555555555555';
const DEVICE_A_ID = '44444444-4444-4444-8444-444444444444';
const DEVICE_B_ID = '44444444-4444-4444-8444-444444444445';
const CHANNEL = 'veyonix:signing:revocation:v1';

// ── Test Suite ───────────────────────────────────────────────────────────────

describe('VEYONIX-T0M.32 — Multi-Replica Signing Revocation, Consistency, Failure Recovery & Observability', () => {
  it('converges revocations from Replica A to Replica B while isolating Org B (zero cross-tenant DoS) and enforcing terminal REVOKED semantics', async () => {
    const policyKey = generateKey();
    const retiredKey = generateKey();
    const rootKey = generateKey();
    const db = new InMemoryAuthoritativeTrustDb();
    db.knownOrgs.add(ORG_A_ID);
    db.knownOrgs.add(ORG_B_ID);
    const bus = new InMemoryRevocationBus();
    const auditA = createAuditCapture();
    const auditB = createAuditCapture();

    let clockMs = 1_798_800_000_000;
    const now = () => clockMs;

    const buildReplica = async (
      replicaId: string,
      audit: ReturnType<typeof createAuditCapture>,
    ) => {
      const coord = new SigningRevocationCoordinator({
        enabled: true,
        channel: CHANNEL,
        store: db.createStore(),
        pubSub: bus.createAdapter(replicaId),
        maxStalenessMs: 15_000,
        auditEmitter: audit.emitter,
        metrics: prometheusSigningMetrics,
        now,
      });
      await coord.start();
      const polTransport = new MockedHsmTransport({ 'hsm:pol': policyKey });
      const rootTransport = new MockedHsmTransport({ 'hsm:root': rootKey });
      const runtime = await initializeSigningRuntime({
        env: {
          NODE_ENV: 'production',
          POLICY_SIGNING_PROVIDER: 'PKCS11_HSM',
          POLICY_SIGNING_KEY_ID: 'policy-prod-v1',
          POLICY_SIGNING_EXTERNAL_KEY_REF: 'hsm:pol',
          TRUST_ANCHOR_PROVIDER: 'PKCS11_HSM',
          TRUST_ANCHOR_KEY_ID: 'trust-root-prod-v1',
          TRUST_ANCHOR_EXTERNAL_KEY_REF: 'hsm:root',
        },
        externalPolicyTransport: polTransport,
        externalTrustAnchorTransport: rootTransport,
        revocationCoordinator: coord,
        metrics: prometheusSigningMetrics,
        auditEmitter: audit.emitter,
      });
      const trustCtrl = new TrustLifecycleController({
        prisma: db.createMockPrisma(TENANT_ID),
        trustBundleSigningService: runtime.trustBundleSigningService,
        policySigningService: runtime.policySigningService,
        redisTrustBundleCache: {
          setLatestIfNewer: async () => {},
          invalidate: async () => {},
        } as never,
        auditLogger: { log: async () => {} },
        signingRevocationCoordinator: coord,
      });
      return { coord, runtime, trustCtrl, polTransport, rootTransport };
    };

    const replicaA = await buildReplica('replica-a', auditA);
    const replicaB = await buildReplica('replica-b', auditB);

    // Seed Org A trust inventory (root + active policy-prod-v1 + retired policy-prod-v0)
    const pubReq = {
      id: 'req-pub-a',
      ip: '127.0.0.1',
      headers: { 'x-correlation-id': 'corr-pub-a' },
      raw: { aborted: false, on: () => {}, off: () => {} },
      user: { id: ADMIN_A_ID, organizationId: ORG_A_ID },
      body: {
        rootAnchors: [
          { keyId: 'trust-root-prod-v1', publicKeyHex: rootKey.publicKeyHex, status: 'ACTIVE' },
        ],
        policySigningKeys: [
          { keyId: 'policy-prod-v1', publicKeyHex: policyKey.publicKeyHex, status: 'ACTIVE' },
          { keyId: 'policy-prod-v0', publicKeyHex: retiredKey.publicKeyHex, status: 'RETIRED' },
        ],
        changeSummary: 'Seed Org A keys',
      },
    } as unknown as FastifyRequest;
    const pubCap = createMockReply();
    await replicaA.trustCtrl.publishBundle(pubReq, pubCap.reply);
    expect(pubCap.statusCode).toBe(201);
    expect(bus.publishedMessages.length).toBe(0); // No revocation yet!

    // Both replicas sign cleanly for Org A and Org B before revocation (RETIRED key does NOT block active signer)
    const signInput = (orgId: string, deviceId: string) => ({
      policyId: '77777777-7777-4777-8777-777777777777',
      policyVersion: 1,
      sequence: 1,
      organizationId: orgId,
      deviceId,
      configuration: { website_filter: { blocked_domains: ['bad.example'] } },
      compiledAt: '2027-01-01T00:00:00.000Z',
    });
    expect(
      (
        await replicaA.runtime.policySigningService.signDevicePolicy(
          signInput(ORG_A_ID, DEVICE_A_ID),
        )
      ).envelope.keyId,
    ).toBe('policy-prod-v1');
    expect(
      (
        await replicaB.runtime.policySigningService.signDevicePolicy(
          signInput(ORG_A_ID, DEVICE_A_ID),
        )
      ).envelope.keyId,
    ).toBe('policy-prod-v1');
    expect(
      (
        await replicaB.runtime.policySigningService.signDevicePolicy(
          signInput(ORG_B_ID, DEVICE_B_ID),
        )
      ).envelope.keyId,
    ).toBe('policy-prod-v1');

    // 1. Revoking RETIRED unrelated key 'policy-prod-v0' on Replica A must NOT block active 'policy-prod-v1' on Replica A or B!
    const revRetiredCap = createMockReply();
    await replicaA.trustCtrl.revokeKey(
      {
        id: 'req-rev-v0',
        ip: '127.0.0.1',
        headers: {},
        raw: { aborted: false, on: () => {}, off: () => {} },
        user: { id: ADMIN_A_ID, organizationId: ORG_A_ID },
        params: { keyId: 'policy-prod-v0' },
        body: { reason: 'Retiring old compromised key v0' },
      } as unknown as FastifyRequest,
      revRetiredCap.reply,
    );
    expect(revRetiredCap.statusCode).toBe(200);
    // Allow async event task on replicaB to settle deterministically
    await Promise.resolve();
    await Promise.resolve();
    expect(
      (
        await replicaA.runtime.policySigningService.signDevicePolicy(
          signInput(ORG_A_ID, DEVICE_A_ID),
        )
      ).envelope.keyId,
    ).toBe('policy-prod-v1');
    expect(
      (
        await replicaB.runtime.policySigningService.signDevicePolicy(
          signInput(ORG_A_ID, DEVICE_A_ID),
        )
      ).envelope.keyId,
    ).toBe('policy-prod-v1');

    // 2. Revoking active 'policy-prod-v1' in Org A on Replica A converges immediately on Replica B!
    const revActiveCap = createMockReply();
    await replicaA.trustCtrl.revokeKey(
      {
        id: 'req-rev-v1',
        ip: '127.0.0.1',
        headers: { 'x-correlation-id': 'corr-rev-v1' },
        raw: { aborted: false, on: () => {}, off: () => {} },
        user: { id: ADMIN_A_ID, organizationId: ORG_A_ID },
        params: { keyId: 'policy-prod-v1' },
        body: { reason: 'Compromised operational key for Org A' },
      } as unknown as FastifyRequest,
      revActiveCap.reply,
    );
    expect(revActiveCap.statusCode).toBe(200);
    expect(
      (revActiveCap.body as { data: { revocationPropagation: string } }).data.revocationPropagation,
    ).toBe('PUBLISHED');

    // Wait deterministically for Replica B's Pub/Sub lookup task to complete
    await replicaB.coord.handleIncomingMessage(
      bus.publishedMessages[bus.publishedMessages.length - 1]!.payload,
    );

    // Both Replica A and Replica B now refuse signing for Org A (503)
    await expect(
      replicaA.runtime.policySigningService.signDevicePolicy(signInput(ORG_A_ID, DEVICE_A_ID)),
    ).rejects.toThrow(PolicySigningUnavailableError);
    await expect(
      replicaB.runtime.policySigningService.signDevicePolicy(signInput(ORG_A_ID, DEVICE_A_ID)),
    ).rejects.toThrow(PolicySigningUnavailableError);

    // 3. Cross-tenant isolation (F2 fix): Org B STILL signs cleanly on BOTH Replica A and Replica B!
    expect(
      (
        await replicaA.runtime.policySigningService.signDevicePolicy(
          signInput(ORG_B_ID, DEVICE_B_ID),
        )
      ).envelope.keyId,
    ).toBe('policy-prod-v1');
    expect(
      (
        await replicaB.runtime.policySigningService.signDevicePolicy(
          signInput(ORG_B_ID, DEVICE_B_ID),
        )
      ).envelope.keyId,
    ).toBe('policy-prod-v1');

    // 4. Terminal REVOKED invariant (F5): cannot re-revoke (409) or reactivate via publishBundle (409)
    await expect(
      replicaA.trustCtrl.revokeKey(
        {
          id: 'req-rev-again',
          ip: '127.0.0.1',
          headers: {},
          raw: { aborted: false, on: () => {}, off: () => {} },
          user: { id: ADMIN_A_ID, organizationId: ORG_A_ID },
          params: { keyId: 'policy-prod-v1' },
          body: { reason: 'Duplicate revoke should fail 409' },
        } as unknown as FastifyRequest,
        createMockReply().reply,
      ),
    ).rejects.toMatchObject({ code: 'TRUST_KEY_ALREADY_REVOKED', statusCode: 409 });

    await expect(
      replicaA.trustCtrl.publishBundle(
        {
          id: 'req-reactivate',
          ip: '127.0.0.1',
          headers: {},
          raw: { aborted: false, on: () => {}, off: () => {} },
          user: { id: ADMIN_A_ID, organizationId: ORG_A_ID },
          body: {
            policySigningKeys: [
              { keyId: 'policy-prod-v1', publicKeyHex: policyKey.publicKeyHex, status: 'ACTIVE' },
            ],
            changeSummary: 'Attempt to un-revoke',
          },
        } as unknown as FastifyRequest,
        createMockReply().reply,
      ),
    ).rejects.toMatchObject({ code: 'REVOKED_KEY_REUSE_PROHIBITED', statusCode: 409 });

    // 5. Verify zero private keys or secrets leaked into any propagation audit record
    const allAuditJson = JSON.stringify([...auditA.entries, ...auditB.entries]);
    expect(allAuditJson).not.toContain(policyKey.seedHex);
    expect(allAuditJson).not.toContain(rootKey.seedHex);
    expect(allAuditJson).toContain('SIGNING_REVOCATION_APPLIED');
    expect(allAuditJson).toContain('SIGNING_REVOCATION_PUBLISHED');

    // 6. Restarted Replica C reconstructs authoritative revocation state on first Org A sign
    const replicaC = await buildReplica('replica-c', createAuditCapture());
    await expect(
      replicaC.runtime.policySigningService.signDevicePolicy(signInput(ORG_A_ID, DEVICE_A_ID)),
    ).rejects.toThrow(PolicySigningUnavailableError);
    expect(
      (
        await replicaC.runtime.policySigningService.signDevicePolicy(
          signInput(ORG_B_ID, DEVICE_B_ID),
        )
      ).envelope.keyId,
    ).toBe('policy-prod-v1');

    clockMs += 1000;
    await Promise.all([
      replicaA.coord.close(),
      replicaB.coord.close(),
      replicaC.coord.close(),
      replicaA.runtime.close(),
      replicaB.runtime.close(),
      replicaC.runtime.close(),
    ]);
  });

  it('handles duplicate, malformed, oversized, unsupported-version, forged, fingerprint-mismatch, unknown-org, and out-of-order events safely', async () => {
    const activeKey = generateKey();
    const otherKey = generateKey();
    const db = new InMemoryAuthoritativeTrustDb();
    db.knownOrgs.add(ORG_A_ID);
    db.rows.push({
      id: crypto.randomUUID(),
      tenantId: TENANT_ID,
      organizationId: ORG_A_ID,
      keyId: 'policy-prod-v1',
      role: 'POLICY_SIGNING',
      publicKeyHex: activeKey.publicKeyHex,
      keyFingerprint: activeKey.keyFingerprint,
      status: 'ACTIVE',
      notBefore: null,
      notAfter: null,
      revokedAt: null,
      revocationReason: null,
      createdBy: ADMIN_A_ID,
      createdAt: new Date(),
      updatedAt: new Date(),
    });

    const bus = new InMemoryRevocationBus();
    const audit = createAuditCapture();
    const coord = new SigningRevocationCoordinator({
      enabled: true,
      channel: CHANNEL,
      store: db.createStore(),
      pubSub: bus.createAdapter('replica-validate'),
      auditEmitter: audit.emitter,
      metrics: prometheusSigningMetrics,
    });
    await coord.start();

    // Malformed / oversized / unsupported-version / unknown-field events
    expect(parseSigningRevocationEvent('not-json')).toEqual({ ok: false, reason: 'malformed' });
    expect(parseSigningRevocationEvent('x'.repeat(SIGNING_REVOCATION_MAX_EVENT_BYTES + 1))).toEqual(
      {
        ok: false,
        reason: 'oversized',
      },
    );
    expect(parseSigningRevocationEvent(JSON.stringify({ v: 99 }))).toEqual({
      ok: false,
      reason: 'unsupported_version',
    });
    expect(await coord.handleIncomingMessage('{"v":1,"extra":"forged_secret_PIN_999"}')).toBe(
      'malformed',
    );
    expect(
      await coord.handleIncomingMessage('x'.repeat(SIGNING_REVOCATION_MAX_EVENT_BYTES + 10)),
    ).toBe('oversized');
    expect(await coord.handleIncomingMessage(JSON.stringify({ v: 2 }))).toBe('unsupported_version');
    expect(JSON.stringify(audit.entries)).not.toContain('forged_secret_PIN_999');

    // Forged event for ACTIVE key (not revoked in DB) -> rejected, zero latch!
    const forgedActive = buildSigningRevocationEvent({
      eventId: crypto.randomUUID(),
      organizationId: ORG_A_ID,
      role: 'POLICY_SIGNING',
      keyId: 'policy-prod-v1',
      keyFingerprint: activeKey.keyFingerprint,
      now: new Date(),
    });
    expect(await coord.handleIncomingMessage(JSON.stringify(forgedActive))).toBe(
      'not_revoked_in_db',
    );
    expect(coord.isRevokedInMemory(ORG_A_ID, 'POLICY_SIGNING', 'policy-prod-v1')).toBe(false);

    // Unknown org event -> rejected!
    const unknownOrgEvt = buildSigningRevocationEvent({
      eventId: crypto.randomUUID(),
      organizationId: UNKNOWN_ORG_ID,
      role: 'POLICY_SIGNING',
      keyId: 'policy-prod-v1',
      keyFingerprint: activeKey.keyFingerprint,
      now: new Date(),
    });
    expect(await coord.handleIncomingMessage(JSON.stringify(unknownOrgEvt))).toBe('unknown_org');

    // Commit REVOKED in DB, then test fingerprint mismatch vs valid event vs duplicate vs out-of-order
    db.rows[0]!.status = 'REVOKED';
    db.rows[0]!.revokedAt = new Date();

    const wrongFpEvt = buildSigningRevocationEvent({
      eventId: crypto.randomUUID(),
      organizationId: ORG_A_ID,
      role: 'POLICY_SIGNING',
      keyId: 'policy-prod-v1',
      keyFingerprint: otherKey.keyFingerprint,
      now: new Date(),
    });
    expect(await coord.handleIncomingMessage(JSON.stringify(wrongFpEvt))).toBe(
      'fingerprint_mismatch',
    );
    expect(coord.isRevokedInMemory(ORG_A_ID, 'POLICY_SIGNING', 'policy-prod-v1')).toBe(false);

    const validEvt = buildSigningRevocationEvent({
      eventId: crypto.randomUUID(),
      organizationId: ORG_A_ID,
      role: 'POLICY_SIGNING',
      keyId: 'policy-prod-v1',
      keyFingerprint: activeKey.keyFingerprint,
      now: new Date('2027-01-01T00:05:00.000Z'),
    });
    const lookupsBefore = db.lookupCount;
    expect(await coord.handleIncomingMessage(JSON.stringify(validEvt))).toBe('applied');
    expect(db.lookupCount).toBe(lookupsBefore + 1);
    expect(coord.isRevokedInMemory(ORG_A_ID, 'POLICY_SIGNING', 'policy-prod-v1')).toBe(true);

    // Duplicate same eventId -> idempotent, zero extra DB lookup
    expect(await coord.handleIncomingMessage(JSON.stringify(validEvt))).toBe('duplicate');
    expect(db.lookupCount).toBe(lookupsBefore + 1);

    // Older/out-of-order event with different eventId -> already_revoked, latch stays permanent!
    const olderEvt = buildSigningRevocationEvent({
      eventId: crypto.randomUUID(),
      organizationId: ORG_A_ID,
      role: 'POLICY_SIGNING',
      keyId: 'policy-prod-v1',
      keyFingerprint: activeKey.keyFingerprint,
      now: new Date('2027-01-01T00:00:01.000Z'),
    });
    expect(await coord.handleIncomingMessage(JSON.stringify(olderEvt))).toBe('already_revoked');
    expect(coord.isRevokedInMemory(ORG_A_ID, 'POLICY_SIGNING', 'policy-prod-v1')).toBe(true);

    await coord.close();
  });

  it('recovers from Redis startup outage, publish failure, missed-message disconnect/reconnect, DB outage fail-closed, and provider local callback failure', async () => {
    const policyKey = generateKey();
    const rootKey = generateKey();
    const db = new InMemoryAuthoritativeTrustDb();
    db.knownOrgs.add(ORG_A_ID);
    db.rows.push(
      {
        id: crypto.randomUUID(),
        tenantId: TENANT_ID,
        organizationId: ORG_A_ID,
        keyId: 'trust-root-prod-v1',
        role: 'TRUST_ANCHOR',
        publicKeyHex: rootKey.publicKeyHex,
        keyFingerprint: rootKey.keyFingerprint,
        status: 'ACTIVE',
        notBefore: null,
        notAfter: null,
        revokedAt: null,
        revocationReason: null,
        createdBy: ADMIN_A_ID,
        createdAt: new Date(),
        updatedAt: new Date(),
      },
      {
        id: crypto.randomUUID(),
        tenantId: TENANT_ID,
        organizationId: ORG_A_ID,
        keyId: 'policy-prod-v1',
        role: 'POLICY_SIGNING',
        publicKeyHex: policyKey.publicKeyHex,
        keyFingerprint: policyKey.keyFingerprint,
        status: 'ACTIVE',
        notBefore: null,
        notAfter: null,
        revokedAt: null,
        revocationReason: null,
        createdBy: ADMIN_A_ID,
        createdAt: new Date(),
        updatedAt: new Date(),
      },
    );

    let virtualClock = 1_798_900_000_000;
    const bus = new InMemoryRevocationBus();

    // 1. Redis unavailable at startup -> coordinator enters DEGRADED cleanly (does not throw)
    bus.failSubscribeFor.add('replica-redis-down');
    const downCoord = new SigningRevocationCoordinator({
      enabled: true,
      channel: CHANNEL,
      store: db.createStore(),
      pubSub: bus.createAdapter('replica-redis-down'),
      maxStalenessMs: 5_000,
      now: () => virtualClock,
    });
    await downCoord.start();
    expect(downCoord.getHealthSnapshot().status).toBe('DEGRADED');
    expect(downCoord.getHealthSnapshot().subscriberReady).toBe(false);
    // Bounded-staleness DB check STILL works while PG is healthy
    await expect(
      downCoord.assertNotRevoked({
        organizationId: ORG_A_ID,
        role: 'POLICY_SIGNING',
        keyId: 'policy-prod-v1',
      }),
    ).resolves.toBeUndefined();

    // Advance virtual clock past maxStalenessMs + break PostgreSQL -> MUST fail closed!
    virtualClock += 6_000;
    db.failLookups = true;
    await expect(
      downCoord.assertNotRevoked({
        organizationId: ORG_A_ID,
        role: 'POLICY_SIGNING',
        keyId: 'policy-prod-v1',
      }),
    ).rejects.toMatchObject({ code: 'SIGNING_REVOCATION_STATE_UNVERIFIED', statusCode: 503 });
    expect(downCoord.getHealthSnapshot().unresolvedFailureCount).toBe(1);
    db.failLookups = false;
    await downCoord.close();

    // 2. Replica B disconnects -> misses Replica A's published revocation -> reconnects -> bumps epoch & reconciles!
    let callbackFailedCount = 0;
    const coordB = new SigningRevocationCoordinator({
      enabled: true,
      channel: CHANNEL,
      store: db.createStore(),
      pubSub: bus.createAdapter('replica-b-reconn'),
      maxStalenessMs: 60_000,
      now: () => virtualClock,
      onRevocationLatched: () => {
        callbackFailedCount += 1;
        throw new Error('Simulated provider local revocation callback error');
      },
    });
    await coordB.start();
    const providerB = new ExternalKmsEd25519Provider({
      kind: 'PKCS11_HSM',
      role: 'POLICY_SIGNING',
      hardwareBacked: true,
      keyId: 'policy-prod-v1',
      externalKeyRef: 'hsm:pol',
      transport: new MockedHsmTransport({ 'hsm:pol': policyKey }),
    });
    await providerB.initialize();
    const svcB = new PolicySigningService({ provider: providerB, revocationCoordinator: coordB });

    // Prime freshness on Replica B while active
    await svcB.signDevicePolicy({
      policyId: '77777777-7777-4777-8777-777777777777',
      policyVersion: 1,
      sequence: 1,
      organizationId: ORG_A_ID,
      deviceId: DEVICE_A_ID,
      configuration: {},
      compiledAt: '2027-01-01T00:00:00.000Z',
    });

    // Disconnect Replica B subscriber (simulating dropped Redis socket)
    bus.disconnect('replica-b-reconn');
    expect(coordB.getHealthSnapshot().status).toBe('DEGRADED');

    // Replica A commits revocation while Redis publish ALSO fails!
    bus.failPublish = true;
    const coordA = new SigningRevocationCoordinator({
      enabled: true,
      channel: CHANNEL,
      store: db.createStore(),
      pubSub: bus.createAdapter('replica-a-pubfail'),
      maxStalenessMs: 5_000,
      now: () => virtualClock,
    });
    await coordA.start();
    const rootProviderA = new ExternalKmsEd25519Provider({
      kind: 'PKCS11_HSM',
      role: 'TRUST_ANCHOR',
      hardwareBacked: true,
      keyId: 'trust-root-prod-v1',
      externalKeyRef: 'hsm:root',
      transport: new MockedHsmTransport({ 'hsm:root': rootKey }),
    });
    await rootProviderA.initialize();
    const trustCtrlA = new TrustLifecycleController({
      prisma: db.createMockPrisma(TENANT_ID),
      trustBundleSigningService: new TrustBundleSigningService({ provider: rootProviderA }),
      policySigningService: svcB,
      redisTrustBundleCache: {
        setLatestIfNewer: async () => {},
        invalidate: async () => {},
      } as never,
      auditLogger: { log: async () => {} },
      signingRevocationCoordinator: coordA,
    });
    const revCap = createMockReply();
    await trustCtrlA.revokeKey(
      {
        id: 'req-pub-fail',
        ip: '127.0.0.1',
        headers: {},
        raw: { aborted: false, on: () => {}, off: () => {} },
        user: { id: ADMIN_A_ID, organizationId: ORG_A_ID },
        params: { keyId: 'policy-prod-v1' },
        body: { reason: 'Revoke during Redis publish failure' },
      } as unknown as FastifyRequest,
      revCap.reply,
    );
    // DB revocation stayed committed & local latch applied even though Redis publish failed!
    expect(revCap.statusCode).toBe(200);
    expect(
      (revCap.body as { data: { revocationPropagation: string } }).data.revocationPropagation,
    ).toBe('LOCAL_ONLY_RECONCILIATION_PENDING');
    expect(coordA.isRevokedInMemory(ORG_A_ID, 'POLICY_SIGNING', 'policy-prod-v1')).toBe(true);
    expect(db.rows.find((r) => r.keyId === 'policy-prod-v1')?.status).toBe('REVOKED');

    // Replica B reconnects -> freshnessEpoch bumped -> forces authoritative DB reconciliation -> latches even though onRevocationLatched throws!
    bus.failPublish = false;
    const epochBefore = coordB.getFreshnessEpoch();
    bus.reconnect('replica-b-reconn');
    expect(coordB.getFreshnessEpoch()).toBeGreaterThan(epochBefore);
    expect(coordB.getHealthSnapshot().status).toBe('HEALTHY');

    await expect(
      svcB.signDevicePolicy({
        policyId: '77777777-7777-4777-8777-777777777777',
        policyVersion: 2,
        sequence: 2,
        organizationId: ORG_A_ID,
        deviceId: DEVICE_A_ID,
        configuration: {},
        compiledAt: '2027-01-01T00:01:00.000Z',
      }),
    ).rejects.toThrow(PolicySigningUnavailableError);
    expect(callbackFailedCount).toBe(1);
    expect(coordB.isRevokedInMemory(ORG_A_ID, 'POLICY_SIGNING', 'policy-prod-v1')).toBe(true);

    await Promise.all([coordA.close(), coordB.close(), svcB.close(), rootProviderA.close()]);
  });

  it('withholds signed response when revocation arrives mid-sign (G2 barrier proof), blocks concurrent double-revoke, and never publishes rolled-back revocations', async () => {
    const policyKey = generateKey();
    const rootKey = generateKey();
    const db = new InMemoryAuthoritativeTrustDb();
    db.knownOrgs.add(ORG_A_ID);
    db.rows.push(
      {
        id: crypto.randomUUID(),
        tenantId: TENANT_ID,
        organizationId: ORG_A_ID,
        keyId: 'trust-root-prod-v1',
        role: 'TRUST_ANCHOR',
        publicKeyHex: rootKey.publicKeyHex,
        keyFingerprint: rootKey.keyFingerprint,
        status: 'ACTIVE',
        notBefore: null,
        notAfter: null,
        revokedAt: null,
        revocationReason: null,
        createdBy: ADMIN_A_ID,
        createdAt: new Date(),
        updatedAt: new Date(),
      },
      {
        id: crypto.randomUUID(),
        tenantId: TENANT_ID,
        organizationId: ORG_A_ID,
        keyId: 'policy-prod-v1',
        role: 'POLICY_SIGNING',
        publicKeyHex: policyKey.publicKeyHex,
        keyFingerprint: policyKey.keyFingerprint,
        status: 'ACTIVE',
        notBefore: null,
        notAfter: null,
        revokedAt: null,
        revocationReason: null,
        createdBy: ADMIN_A_ID,
        createdAt: new Date(),
        updatedAt: new Date(),
      },
    );

    const bus = new InMemoryRevocationBus();
    const coordA = new SigningRevocationCoordinator({
      enabled: true,
      channel: CHANNEL,
      store: db.createStore(),
      pubSub: bus.createAdapter('race-a'),
    });
    const coordB = new SigningRevocationCoordinator({
      enabled: true,
      channel: CHANNEL,
      store: db.createStore(),
      pubSub: bus.createAdapter('race-b'),
    });
    await Promise.all([coordA.start(), coordB.start()]);

    // 1. Rolled-back revocation (sole active trust anchor -> 400) MUST publish ZERO events!
    const rootTransport = new MockedHsmTransport({ 'hsm:root': rootKey });
    const rootProvider = new ExternalKmsEd25519Provider({
      kind: 'PKCS11_HSM',
      role: 'TRUST_ANCHOR',
      hardwareBacked: true,
      keyId: 'trust-root-prod-v1',
      externalKeyRef: 'hsm:root',
      transport: rootTransport,
    });
    await rootProvider.initialize();
    const polTransportB = new MockedHsmTransport({ 'hsm:pol': policyKey });
    const polProviderB = new ExternalKmsEd25519Provider({
      kind: 'PKCS11_HSM',
      role: 'POLICY_SIGNING',
      hardwareBacked: true,
      keyId: 'policy-prod-v1',
      externalKeyRef: 'hsm:pol',
      transport: polTransportB,
    });
    await polProviderB.initialize();
    const polSvcB = new PolicySigningService({
      provider: polProviderB,
      revocationCoordinator: coordB,
    });
    const trustCtrlA = new TrustLifecycleController({
      prisma: db.createMockPrisma(TENANT_ID),
      trustBundleSigningService: new TrustBundleSigningService({ provider: rootProvider }),
      policySigningService: polSvcB,
      redisTrustBundleCache: {
        setLatestIfNewer: async () => {},
        invalidate: async () => {},
      } as never,
      auditLogger: { log: async () => {} },
      signingRevocationCoordinator: coordA,
    });

    await expect(
      trustCtrlA.revokeKey(
        {
          id: 'req-sole-root',
          ip: '127.0.0.1',
          headers: {},
          raw: { aborted: false, on: () => {}, off: () => {} },
          user: { id: ADMIN_A_ID, organizationId: ORG_A_ID },
          params: { keyId: 'trust-root-prod-v1' },
          body: { reason: 'Unsafe sole root revocation must abort' },
        } as unknown as FastifyRequest,
        createMockReply().reply,
      ),
    ).rejects.toMatchObject({ code: 'NO_ACTIVE_TRUST_ANCHOR', statusCode: 400 });
    expect(bus.publishedMessages.length).toBe(0);

    // 2. Simultaneous signing on Replica B + concurrent revocation from two admins on Replica A!
    const signEntered = createDeferred<void>();
    const signRelease = createDeferred<void>();
    polTransportB.onSignHook = async () => {
      signEntered.resolve();
      await signRelease.promise;
    };

    const signPromiseB = polSvcB.signDevicePolicy({
      policyId: '77777777-7777-4777-8777-777777777777',
      policyVersion: 3,
      sequence: 3,
      organizationId: ORG_A_ID,
      deviceId: DEVICE_A_ID,
      configuration: {},
      compiledAt: '2027-01-01T00:02:00.000Z',
    });
    await signEntered.promise;

    // Pause two concurrent admin revocations on root HSM signing barrier!
    const rev1Entered = createDeferred<void>();
    const rev2Entered = createDeferred<void>();
    const rev1Release = createDeferred<void>();
    const rev2Release = createDeferred<void>();
    let rootSignCount = 0;
    rootTransport.onSignHook = async () => {
      rootSignCount += 1;
      if (rootSignCount === 1) {
        rev1Entered.resolve();
        await rev1Release.promise;
      } else {
        rev2Entered.resolve();
        await rev2Release.promise;
      }
    };

    const mkRevReq = (id: string) =>
      ({
        id,
        ip: '127.0.0.1',
        headers: {},
        raw: { aborted: false, on: () => {}, off: () => {} },
        user: { id: ADMIN_A_ID, organizationId: ORG_A_ID },
        params: { keyId: 'policy-prod-v1' },
        body: { reason: `Concurrent admin revoke ${id}` },
      }) as unknown as FastifyRequest;

    const capRev1 = createMockReply();
    const capRev2 = createMockReply();
    const pRev1 = trustCtrlA.revokeKey(mkRevReq('adm-1'), capRev1.reply);
    const pRev2 = trustCtrlA.revokeKey(mkRevReq('adm-2'), capRev2.reply);
    await Promise.all([rev1Entered.promise, rev2Entered.promise]);

    rev1Release.resolve();
    await pRev1;
    rev2Release.resolve();
    await expect(pRev2).rejects.toMatchObject({
      code: 'TRUST_BUNDLE_VERSION_CONFLICT',
      statusCode: 409,
    });
    // Exactly ONE event published (winner only, never loser!)
    expect(bus.publishedMessages.length).toBe(1);

    // Ensure Replica B has processed the published event before releasing the paused HSM sign
    await coordB.handleIncomingMessage(bus.publishedMessages[0]!.payload);
    expect(coordB.isRevokedInMemory(ORG_A_ID, 'POLICY_SIGNING', 'policy-prod-v1')).toBe(true);

    // Release Replica B's in-flight HSM sign -> G2 post-sign guard WITHHOLDS the signed envelope!
    signRelease.resolve();
    await expect(signPromiseB).rejects.toThrow(PolicySigningUnavailableError);

    await Promise.all([coordA.close(), coordB.close(), polSvcB.close(), rootProvider.close()]);
  });

  it('exposes bounded-cardinality signing metrics on protected /metrics, reflects sync degradation in /health/ready, and cleans up resources on shutdown during active work', async () => {
    const policyKey = generateKey();
    const rootKey = generateKey();
    const db = new InMemoryAuthoritativeTrustDb();
    db.knownOrgs.add(ORG_A_ID);
    const bus = new InMemoryRevocationBus();

    // Verify error-code whitelist prevents arbitrary vendor error cardinality explosion
    expect(boundedErrorCode('SIGNING_REVOCATION_STATE_UNVERIFIED')).toBe(
      'SIGNING_REVOCATION_STATE_UNVERIFIED',
    );
    expect(boundedErrorCode('AWS_KMS_RAW_ERR_12345_SECRET_TOKEN')).toBe('other');

    const coord = new SigningRevocationCoordinator({
      enabled: true,
      channel: CHANNEL,
      store: db.createStore(),
      pubSub: bus.createAdapter('obs-replica'),
      metrics: prometheusSigningMetrics,
    });
    await coord.start();
    setSigningStalenessProvider(() => coord.getStalenessSeconds());

    const polTransport = new MockedHsmTransport({ 'hsm:pol': policyKey });
    const runtime = await initializeSigningRuntime({
      env: {
        NODE_ENV: 'production',
        POLICY_SIGNING_PROVIDER: 'PKCS11_HSM',
        POLICY_SIGNING_KEY_ID: 'policy-prod-obs-v1',
        POLICY_SIGNING_EXTERNAL_KEY_REF: 'hsm:pol',
        TRUST_ANCHOR_PROVIDER: 'OFFLINE_CEREMONY',
        TRUST_ANCHOR_KEY_ID: 'trust-root-obs-v1',
        TRUST_ANCHOR_PUBLIC_KEY_HEX: rootKey.publicKeyHex,
      },
      externalPolicyTransport: polTransport,
      revocationCoordinator: coord,
      metrics: prometheusSigningMetrics,
    });

    // Execute one signing operation so histograms & counters populate
    await runtime.policySigningService.signDevicePolicy(
      {
        policyId: '77777777-7777-4777-8777-777777777777',
        policyVersion: 1,
        sequence: 1,
        organizationId: ORG_A_ID,
        deviceId: DEVICE_A_ID,
        configuration: {},
        compiledAt: '2027-01-01T00:00:00.000Z',
      },
      { correlationId: 'corr-never-in-prometheus-label-12345' },
    );

    const app = Fastify({ logger: false });
    const container = createContainer({ injectionMode: InjectionMode.PROXY });
    container.register({
      prisma: asValue({ $queryRaw: async () => [{ '?column?': 1 }] }),
      redis: asValue({ ping: async () => 'PONG' }),
      policySigningService: asValue(runtime.policySigningService),
      trustBundleSigningService: asValue(runtime.trustBundleSigningService),
      signingRevocationCoordinator: asValue(coord),
    });
    app.decorate('container', container);
    app.decorateRequest('container', null as unknown as ReturnType<typeof createContainer>);
    app.addHook('onRequest', (req, _reply, done) => {
      req.container = container.createScope();
      done();
    });
    app.setErrorHandler(errorHandler);
    await app.register(healthRoutes, { prefix: '/health' });
    await app.register(metricsRoutes, {
      prefix: '/metrics',
      authMiddlewareDeps: {
        tokenService: {
          verifyAccessToken: (tok: string) => {
            if (tok !== 'valid-superadmin-jwt') throw new Error('invalid token');
            return {
              sub: ADMIN_A_ID,
              email: 'superadmin@veyonix.test',
              orgId: ORG_A_ID,
              roles: ['SUPER_ADMIN'],
              permissions: [],
              sessionId: 'sess-ops-1',
            };
          },
        } as never,
        sessionCache: {
          isSessionValid: async () => true,
          invalidateSession: async () => {},
        } as never,
        userRepository: {
          findById: async () => ({
            id: ADMIN_A_ID,
            isActive: true,
            isEmailVerified: true,
            deletedAt: null,
          }),
        } as never,
        sessionRepository: {
          findById: async () => ({
            id: 'sess-ops-1',
            userId: ADMIN_A_ID,
            organizationId: ORG_A_ID,
            isValid: () => true,
          }),
        } as never,
      },
      roleRepository: {
        isSuperAdmin: async (uid: string) => uid === ADMIN_A_ID,
      } as never,
    });
    await app.ready();

    // 1. /metrics rejects unauthenticated requests (401) and exposes all 6 metric families to authorized scraper
    expect((await app.inject({ method: 'GET', url: '/metrics' })).statusCode).toBe(401);
    const metricsRes = await app.inject({
      method: 'GET',
      url: '/metrics',
      headers: { authorization: 'Bearer valid-superadmin-jwt' },
    });
    expect(metricsRes.statusCode).toBe(200);
    const text = metricsRes.body;
    expect(text).toContain('veyonix_signing_operations_total');
    expect(text).toContain('veyonix_signing_duration_seconds');
    expect(text).toContain('veyonix_signing_provider_up');
    expect(text).toContain('veyonix_signing_revocation_events_total');
    expect(text).toContain('veyonix_signing_reconciliation_total');
    expect(text).toContain('veyonix_signing_revocation_sync_staleness_seconds');
    // Zero high-cardinality / sensitive labels ever leaked into Prometheus!
    expect(text).not.toContain(ORG_A_ID);
    expect(text).not.toContain(DEVICE_A_ID);
    expect(text).not.toContain('corr-never-in-prometheus-label-12345');
    expect(text).not.toContain(policyKey.keyFingerprint);
    expect(text).not.toContain(policyKey.seedHex);
    expect(text).not.toContain('hsm:pol');

    // 2. /health/ready healthy when sync healthy; degrades to 503 on subscriber disconnect while /health/live stays 200
    const readyOk = await app.inject({ method: 'GET', url: '/health/ready' });
    expect(readyOk.statusCode).toBe(200);
    expect(readyOk.json().checks.signingRevocationSync).toBe('ok');

    bus.disconnect('obs-replica');
    const readyDegraded = await app.inject({ method: 'GET', url: '/health/ready' });
    const liveStillOk = await app.inject({ method: 'GET', url: '/health/live' });
    const summaryDegraded = await app.inject({ method: 'GET', url: '/health' });
    expect(liveStillOk.statusCode).toBe(200);
    expect(readyDegraded.statusCode).toBe(503);
    expect(readyDegraded.json().checks.signingRevocationSync).toBe('error');
    expect(summaryDegraded.statusCode).toBe(503);
    expect(summaryDegraded.json().dependencies.signingRevocationSync.status).toBe('error');
    bus.reconnect('obs-replica');
    expect((await app.inject({ method: 'GET', url: '/health/ready' })).statusCode).toBe(200);

    // 3. Shutdown during active event handling & active signing drains cleanly with zero leaked subscribers/resources
    const lookupEntered = createDeferred<void>();
    const lookupRelease = createDeferred<void>();
    db.onLookupHook = async () => {
      lookupEntered.resolve();
      await lookupRelease.promise;
    };
    const inFlightEvt = buildSigningRevocationEvent({
      eventId: crypto.randomUUID(),
      organizationId: ORG_A_ID,
      role: 'POLICY_SIGNING',
      keyId: 'policy-prod-obs-v1',
      keyFingerprint: policyKey.keyFingerprint,
      now: new Date(),
    });
    // Trigger via bus subscriber so it enters `inFlightEventTasks`
    await bus.createAdapter('publisher').publish(CHANNEL, JSON.stringify(inFlightEvt));
    await lookupEntered.promise;

    const closePromise = coord.close();
    lookupRelease.resolve();
    await closePromise;
    expect(bus.subscribers.has('obs-replica')).toBe(false);
    expect(bus.closeCountByReplica.get('obs-replica')).toBe(1);

    // Repeated init/shutdown cycles leave zero accumulated subscribers or leaked transports
    for (let i = 0; i < 3; i += 1) {
      const c = new SigningRevocationCoordinator({
        enabled: true,
        channel: CHANNEL,
        store: db.createStore(),
        pubSub: bus.createAdapter(`cycle-${i}`),
      });
      await c.start();
      await c.close();
      await c.close(); // idempotent
    }
    expect(bus.subscribers.size).toBe(0);

    // 3b. Shutdown during an active signing operation closes transport cleanly & rejects subsequent signs with SIGNING_PROVIDER_CLOSED
    const activeSignEntered = createDeferred<void>();
    const activeSignRelease = createDeferred<void>();
    polTransport.onSignHook = async () => {
      activeSignEntered.resolve();
      await activeSignRelease.promise;
    };
    const inFlightSign = runtime.policySigningService.signDevicePolicy({
      policyId: '77777777-7777-4777-8777-777777777777',
      policyVersion: 2,
      sequence: 2,
      organizationId: ORG_A_ID,
      deviceId: DEVICE_A_ID,
      configuration: {},
      compiledAt: '2027-01-01T00:01:00.000Z',
    });
    await activeSignEntered.promise;
    const shutdownRuntimePromise = runtime.close();
    activeSignRelease.resolve();
    await Promise.allSettled([inFlightSign, shutdownRuntimePromise]);
    expect(polTransport.closeCalls).toBe(1);
    await expect(
      runtime.policySigningService.signDevicePolicy({
        policyId: '77777777-7777-4777-8777-777777777777',
        policyVersion: 3,
        sequence: 3,
        organizationId: ORG_A_ID,
        deviceId: DEVICE_A_ID,
        configuration: {},
        compiledAt: '2027-01-01T00:02:00.000Z',
      }),
    ).rejects.toMatchObject({ code: 'SIGNING_PROVIDER_CLOSED', statusCode: 503 });

    // Verify metrics register still produces clean text after staleness provider cleared
    setSigningStalenessProvider(null);
    await app.close();
    expect(await metricsRegister.metrics()).toContain(
      'veyonix_signing_revocation_sync_staleness_seconds 0',
    );
  });
});
