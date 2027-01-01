/**
 * Veyonix Trust Root & Signing Key Lifecycle Controller (VEYONIX-T0M.9 — DEF-022)
 *
 * Manages organization-scoped public trust anchors, policy signing keys, key rotation,
 * revocation, and versioned signed `VEYONIX-TRUST-BUNDLE-V1` publication.
 *
 * Security invariants:
 * - Requires ORGANIZATION-scoped `policies.manage` (site/group-only admins rejected 403).
 * - PostgreSQL (`policy_trust_keys` + append-only `signed_trust_bundles`) is the durable
 *   source of truth; Redis cache is strictly an invalidatable read-through accelerator.
 * - Private keys are NEVER accepted, stored in PostgreSQL, logged, or returned in responses.
 * - All bundle publications serialize per organization via `pg_advisory_xact_lock`, sign
 *   BEFORE transaction commit, and abort with zero mutation if signing fails (HTTP 503).
 */
import * as crypto from 'node:crypto';
import type { FastifyRequest, FastifyReply } from 'fastify';
import type { Prisma, PrismaClient, TrustKeyRole, TrustKeyStatus } from '@/generated/prisma/client';
import { z } from 'zod';
import { uuidv7 } from 'uuidv7';
import type {
  DeviceRevocationObservabilityEntry,
  FleetRevocationObservabilitySummary,
  OrganizationTrustFreshnessPolicy,
  RevocationSyncStatus,
  SignedTrustBundleEnvelope,
  TrustBundleObservabilityStatus,
  TrustBundlePayload,
  TrustPolicySigningKeyEntry,
  TrustRootAnchorEntry,
} from '@veyonix/shared-types';
import { withOrgContextForOrg } from '@/bootstrap/prisma';
import { AppError } from '@shared/errors/AppError';
import { InsufficientPermissionsError } from '../../../organizations/domain/errors/OrganizationDomainError';
import type { IAuditLogger } from '../../../identity/domain/services/IAuditLogger';
import type { HierarchicalAuthorizationService } from '../../../identity/application/services/HierarchicalAuthorizationService';
import type { PolicySigningService } from '../../infrastructure/crypto/PolicySigningService';
import {
  TrustBundleSigningUnavailableError,
  type TrustBundleSigningService,
} from '../../infrastructure/crypto/TrustBundleSigningService';
import { canonicalJsonStringify } from '../../infrastructure/crypto/PolicyEnvelopeCrypto';
import {
  computePublicKeyFingerprint,
  TrustBundleError,
} from '../../infrastructure/crypto/TrustBundleCrypto';
import { createRequestSigningSignal } from '../../infrastructure/crypto/request-abort-signal';
import type {
  RevocationPropagationOutcome,
  SigningRevocationCoordinator,
} from '../../infrastructure/revocation/SigningRevocationCoordinator';
import type {
  CachedSignedTrustBundle,
  RedisTrustBundleCache,
} from '../../infrastructure/redis/RedisTrustBundleCache';

const KEY_ID_REGEX = /^[A-Za-z0-9._-]{1,128}$/;
const HEX_64_REGEX = /^[0-9a-fA-F]{64}$/;

const TrustKeyInputSchema = z.object({
  keyId: z.string().trim().regex(KEY_ID_REGEX, 'Invalid keyId format'),
  publicKeyHex: z.string().trim().regex(HEX_64_REGEX, 'publicKeyHex must be 64 hex chars'),
  status: z.enum(['ACTIVE', 'NEXT', 'RETIRED', 'REVOKED']).default('ACTIVE'),
  notBefore: z.string().datetime({ offset: true }).optional(),
  notAfter: z.string().datetime({ offset: true }).optional(),
  revocationReason: z.string().trim().max(500).optional(),
});

const PublishTrustBundleBodySchema = z.object({
  rootAnchors: z.array(TrustKeyInputSchema).min(1).optional(),
  policySigningKeys: z.array(TrustKeyInputSchema).optional(),
  revokedRootKeyIds: z.array(z.string().trim().regex(KEY_ID_REGEX)).optional(),
  revokedPolicyKeyIds: z.array(z.string().trim().regex(KEY_ID_REGEX)).optional(),
  validityDays: z.coerce.number().int().min(1).max(3650).optional().default(90),
  changeSummary: z.string().trim().min(3).max(500).optional(),
  organizationId: z.string().uuid().optional(),
});

const RotateKeyBodySchema = z.object({
  role: z.enum(['POLICY_SIGNING', 'TRUST_ANCHOR']),
  newKeyId: z.string().trim().regex(KEY_ID_REGEX),
  newPublicKeyHex: z.string().trim().regex(HEX_64_REGEX),
  newStatus: z.enum(['ACTIVE', 'NEXT']).default('ACTIVE'),
  retireKeyIds: z.array(z.string().trim().regex(KEY_ID_REGEX)).optional().default([]),
  notBefore: z.string().datetime({ offset: true }).optional(),
  notAfter: z.string().datetime({ offset: true }).optional(),
  validityDays: z.coerce.number().int().min(1).max(3650).optional().default(90),
  reason: z.string().trim().min(3).max(500),
  organizationId: z.string().uuid().optional(),
});

const RevokeKeyParamsSchema = z.object({
  keyId: z.string().trim().regex(KEY_ID_REGEX),
});

const RevokeKeyBodySchema = z.object({
  reason: z.string().trim().min(3).max(500),
  validityDays: z.coerce.number().int().min(1).max(3650).optional().default(90),
  organizationId: z.string().uuid().optional(),
});

const UpdateFreshnessPolicyBodySchema = z.object({
  maxTrustBundleStalenessHours: z.coerce.number().int().min(1).max(87600).nullable().optional(),
  offlineAlertThresholdHours: z.coerce.number().int().min(1).max(8760).optional(),
  checkinExpectedIntervalMins: z.coerce.number().int().min(1).max(10080).optional(),
  enforceStaleBundleExpiry: z.boolean().optional(),
  escalationSeverity: z.enum(['INFO', 'WARNING', 'CRITICAL']).optional(),
  organizationId: z.string().uuid().optional(),
});

const VALID_OBSERVABILITY_STATUSES = new Set<TrustBundleObservabilityStatus>([
  'FRESH',
  'AUTHENTIC_STALE',
  'EXPIRED_BY_POLICY',
  'INVALID',
  'REVOKED',
  'UNAVAILABLE',
  'UNPROVISIONED',
]);

function normalizeObservabilityStatus(
  raw: string | null | undefined,
  bundleVersion: number | null,
): TrustBundleObservabilityStatus {
  if (raw && VALID_OBSERVABILITY_STATUSES.has(raw as TrustBundleObservabilityStatus)) {
    return raw as TrustBundleObservabilityStatus;
  }
  return bundleVersion && bundleVersion > 0 ? 'FRESH' : 'UNPROVISIONED';
}

export interface TrustLifecycleControllerDeps {
  prisma: PrismaClient;
  trustBundleSigningService: TrustBundleSigningService;
  policySigningService: PolicySigningService;
  redisTrustBundleCache: RedisTrustBundleCache;
  auditLogger: IAuditLogger;
  hierarchicalAuth?: HierarchicalAuthorizationService;
  signingRevocationCoordinator?: SigningRevocationCoordinator;
}

export class TrustLifecycleController {
  constructor(private readonly deps: TrustLifecycleControllerDeps) {}

  private requireOrgId(request: FastifyRequest): string {
    if (!request.user?.organizationId) {
      throw new InsufficientPermissionsError('An active organization context is required.');
    }
    return request.user.organizationId;
  }

  private async assertOrgScopedTrustAdmin(
    userId: string,
    orgId: string,
    permission: 'policies.read' | 'policies.manage',
  ): Promise<void> {
    if (!this.deps.hierarchicalAuth) return;
    await this.deps.hierarchicalAuth.assertAccess(userId, permission, {
      type: 'ORGANIZATION',
      organizationId: orgId,
    });
  }

  private assertNotForgedOrg(orgId: string, bodyOrgId?: string): void {
    if (bodyOrgId && bodyOrgId !== orgId) {
      throw new InsufficientPermissionsError(
        'Cannot manage trust bundles for another organization.',
      );
    }
  }

  private mapDbKeysToBundleEntries(
    rows: Array<{
      keyId: string;
      role: TrustKeyRole;
      publicKeyHex: string;
      status: TrustKeyStatus;
      notBefore: Date | null;
      notAfter: Date | null;
      revokedAt: Date | null;
      revocationReason: string | null;
    }>,
  ): {
    rootAnchors: TrustRootAnchorEntry[];
    revokedRootKeyIds: string[];
    policySigningKeys: TrustPolicySigningKeyEntry[];
    revokedPolicyKeyIds: string[];
  } {
    const rootAnchors: TrustRootAnchorEntry[] = [];
    const revokedRootKeyIds: string[] = [];
    const policySigningKeys: TrustPolicySigningKeyEntry[] = [];
    const revokedPolicyKeyIds: string[] = [];

    for (const row of rows) {
      const entry = {
        keyId: row.keyId,
        publicKeyHex: row.publicKeyHex.toLowerCase(),
        status: row.status,
        ...(row.notBefore ? { notBefore: row.notBefore.toISOString() } : {}),
        ...(row.notAfter ? { notAfter: row.notAfter.toISOString() } : {}),
        ...(row.revokedAt ? { revokedAt: row.revokedAt.toISOString() } : {}),
        ...(row.revocationReason ? { revocationReason: row.revocationReason } : {}),
      };
      if (row.role === 'TRUST_ANCHOR') {
        rootAnchors.push(entry);
        if (row.status === 'REVOKED') {
          revokedRootKeyIds.push(row.keyId);
        }
      } else {
        policySigningKeys.push(entry);
        if (row.status === 'REVOKED') {
          revokedPolicyKeyIds.push(row.keyId);
        }
      }
    }

    return { rootAnchors, revokedRootKeyIds, policySigningKeys, revokedPolicyKeyIds };
  }

  private assertTrustBundleSignerReady(): void {
    if (this.deps.trustBundleSigningService.isOfflineOnly()) {
      throw new TrustBundleSigningUnavailableError(
        'Trust Anchor signing requires an offline air-gapped ceremony; online signing is prohibited in OFFLINE_CEREMONY custody mode.',
        'OFFLINE_SIGNING_REQUIRED',
      );
    }
    if (!this.deps.trustBundleSigningService.isAvailable()) {
      throw new TrustBundleSigningUnavailableError();
    }
  }

  private computeTrustInventoryStateHash(
    latestBundleVersion: number,
    keys: Array<{
      keyId: string;
      role: TrustKeyRole;
      publicKeyHex: string;
      status: TrustKeyStatus;
      notBefore: Date | null;
      notAfter: Date | null;
      revokedAt: Date | null;
      revocationReason: string | null;
    }>,
  ): string {
    const normalized = {
      latestBundleVersion,
      keys: [...keys]
        .sort((a, b) =>
          a.role !== b.role ? a.role.localeCompare(b.role) : a.keyId.localeCompare(b.keyId),
        )
        .map((k) => ({
          keyId: k.keyId,
          role: k.role,
          publicKeyHex: k.publicKeyHex.toLowerCase(),
          status: k.status,
          notBefore: k.notBefore ? k.notBefore.toISOString() : null,
          notAfter: k.notAfter ? k.notAfter.toISOString() : null,
          revokedAt: k.revokedAt ? k.revokedAt.toISOString() : null,
          revocationReason: k.revocationReason ?? null,
        })),
    };
    return crypto.createHash('sha256').update(canonicalJsonStringify(normalized)).digest('hex');
  }

  /**
   * Three-stage transaction-decoupled trust bundle mutation pipeline (T0M.31):
   *   1. Stage 1 (Short Tx 1): Acquire `trust-bundle:<orgId>` advisory lock briefly to read
   *      the authoritative key inventory & latest bundle version, compute `baselineStateHash`,
   *      project the mutated key inventory in memory, validate invariants, and release Tx 1 + lock.
   *   2. Stage 2 (Outside DB Tx): Sign `VEYONIX-TRUST-BUNDLE-V1` asynchronously with caller
   *      `AbortSignal` and provider timeout enforcement (ZERO DB tx or advisory lock held).
   *   3. Stage 3 (Short Atomic CAS Tx 2): Re-acquire `trust-bundle:<orgId>` lock, verify
   *      `latestBundleVersion` + `baselineStateHash` unchanged (409 `TRUST_BUNDLE_VERSION_CONFLICT`
   *      on drift — stale signatures NEVER committed), verify issuer key non-revocation, and
   *      persist key mutations, `SignedTrustBundle`, and `AuditLog` atomically.
   */
  private async executeStagedTrustBundleMutation<TExtra>(params: {
    request: FastifyRequest;
    reply: FastifyReply;
    orgId: string;
    actorId: string;
    validityDays: number;
    auditAction: 'TRUST_BUNDLE_PUBLISHED' | 'TRUST_KEY_ROTATED' | 'TRUST_KEY_REVOKED';
    auditSeverity: 'INFO' | 'WARNING' | 'CRITICAL';
    projectMutation: (ctx: {
      existingKeys: Array<{
        id: string;
        keyId: string;
        role: TrustKeyRole;
        publicKeyHex: string;
        keyFingerprint: string;
        status: TrustKeyStatus;
        notBefore: Date | null;
        notAfter: Date | null;
        revokedAt: Date | null;
        revocationReason: string | null;
      }>;
      tenantId: string;
      now: Date;
    }) => {
      projectedKeys: Array<{
        keyId: string;
        role: TrustKeyRole;
        publicKeyHex: string;
        status: TrustKeyStatus;
        notBefore: Date | null;
        notAfter: Date | null;
        revokedAt: Date | null;
        revocationReason: string | null;
      }>;
      changeSummary: string;
      applyDbWrites: (tx: Prisma.TransactionClient, tenantId: string, now: Date) => Promise<void>;
      buildAuditDetails: (bundle: CachedSignedTrustBundle) => Record<string, unknown>;
      extra: TExtra;
    };
  }): Promise<{ published: CachedSignedTrustBundle; extra: TExtra }> {
    this.assertTrustBundleSignerReady();

    // ── STAGE 1: Short Read-Only Preparation Transaction (Tx 1) ──────────────
    const staged = await withOrgContextForOrg(
      this.deps.prisma,
      params.orgId,
      async (tx, rlsCtx) => {
        await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${`trust-bundle:${params.orgId}`}, 0))`;

        const existingKeys = await tx.policyTrustKey.findMany({
          where: { organizationId: params.orgId },
          orderBy: [{ role: 'asc' }, { keyId: 'asc' }],
        });

        const latest = await tx.signedTrustBundle.findFirst({
          where: { organizationId: params.orgId },
          orderBy: { bundleVersion: 'desc' },
          select: { bundleVersion: true },
        });
        const expectedLatestBundleVersion = latest?.bundleVersion ?? 0;
        const baselineStateHash = this.computeTrustInventoryStateHash(
          expectedLatestBundleVersion,
          existingKeys,
        );

        const now = new Date();
        const projection = params.projectMutation({
          existingKeys,
          tenantId: rlsCtx.tenantId,
          now,
        });

        const sortedProjectedKeys = [...projection.projectedKeys].sort((a, b) =>
          a.role !== b.role ? a.role.localeCompare(b.role) : a.keyId.localeCompare(b.keyId),
        );
        const { rootAnchors, revokedRootKeyIds, policySigningKeys, revokedPolicyKeyIds } =
          this.mapDbKeysToBundleEntries(sortedProjectedKeys);

        const activeRoots = rootAnchors.filter((r) => r.status === 'ACTIVE');
        if (activeRoots.length === 0) {
          throw new AppError({
            code: 'NO_ACTIVE_TRUST_ANCHOR',
            message: 'Cannot publish a trust bundle with zero ACTIVE trust anchors.',
            statusCode: 400,
          });
        }

        const nextBundleVersion = expectedLatestBundleVersion + 1;
        const expiresAt = new Date(now.getTime() + params.validityDays * 86_400_000);
        const bundleId = uuidv7();

        const payload: TrustBundlePayload = {
          bundleId,
          bundleVersion: nextBundleVersion,
          scope: 'ORGANIZATION',
          organizationId: params.orgId,
          issuedAt: now.toISOString(),
          expiresAt: expiresAt.toISOString(),
          rootAnchors,
          revokedRootKeyIds,
          policySigningKeys,
          revokedPolicyKeyIds,
        };

        return {
          expectedLatestBundleVersion,
          baselineStateHash,
          nextBundleVersion,
          bundleId,
          now,
          expiresAt,
          payload,
          projection,
        };
      },
    );

    // ── STAGE 2: External Asynchronous Signing (OUTSIDE DB Tx & ZERO Locks) ──
    const signingSignal = createRequestSigningSignal(params.request, params.reply);
    let signed: {
      envelope: SignedTrustBundleEnvelope;
      payloadSha256: string;
      issuerKeyId: string;
    };
    try {
      signed = await this.deps.trustBundleSigningService.signBundle(staged.payload, {
        signal: signingSignal.signal,
        correlationId: signingSignal.correlationId,
      });
    } catch (err) {
      if (err instanceof TrustBundleError) {
        throw new AppError({
          code: err.code,
          message: err.message,
          statusCode: 400,
        });
      }
      throw err;
    } finally {
      signingSignal.cleanup();
    }

    // ── STAGE 3: Short Atomic CAS Commit Transaction (Tx 2) ──────────────────
    const published = await withOrgContextForOrg(
      this.deps.prisma,
      params.orgId,
      async (tx, rlsCtx) => {
        await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${`trust-bundle:${params.orgId}`}, 0))`;

        const currentKeys = await tx.policyTrustKey.findMany({
          where: { organizationId: params.orgId },
          orderBy: [{ role: 'asc' }, { keyId: 'asc' }],
        });
        const currentLatest = await tx.signedTrustBundle.findFirst({
          where: { organizationId: params.orgId },
          orderBy: { bundleVersion: 'desc' },
          select: { bundleVersion: true },
        });
        const currentLatestVersion = currentLatest?.bundleVersion ?? 0;
        const currentStateHash = this.computeTrustInventoryStateHash(
          currentLatestVersion,
          currentKeys,
        );

        // CAS precondition: reject stale pre-signed trust bundle if any concurrent change occurred
        if (
          currentLatestVersion !== staged.expectedLatestBundleVersion ||
          currentStateHash !== staged.baselineStateHash
        ) {
          throw new AppError({
            code: 'TRUST_BUNDLE_VERSION_CONFLICT',
            message:
              'Organization trust inventory or bundle version changed concurrently while signing; stale pre-signed bundle rejected. Please retry.',
            statusCode: 409,
          });
        }

        // Revocation-race guard: refuse commit if the issuer anchor key was revoked while signing was in flight
        const inMemoryRevoked = new Set(
          this.deps.trustBundleSigningService.getPublicMetadata().revokedKeyIds,
        );
        const issuerRevokedInDb = currentKeys.some(
          (k) =>
            k.role === 'TRUST_ANCHOR' && k.keyId === signed.issuerKeyId && k.status === 'REVOKED',
        );
        if (inMemoryRevoked.has(signed.issuerKeyId) || issuerRevokedInDb) {
          throw new TrustBundleSigningUnavailableError(
            'Trust anchor issuer key was revoked while bundle signing was in flight; publication aborted.',
          );
        }

        await staged.projection.applyDbWrites(tx, rlsCtx.tenantId, staged.now);

        const created = await tx.signedTrustBundle.create({
          data: {
            id: staged.bundleId,
            tenantId: rlsCtx.tenantId,
            organizationId: params.orgId,
            bundleVersion: staged.nextBundleVersion,
            issuerKeyId: signed.issuerKeyId,
            payloadSha256: signed.payloadSha256,
            envelopeJson: signed.envelope as unknown as Prisma.InputJsonValue,
            issuedAt: staged.now,
            expiresAt: staged.expiresAt,
            publishedBy: params.actorId,
            changeSummary: staged.projection.changeSummary,
          },
        });

        const bundleRecord: CachedSignedTrustBundle = {
          id: created.id,
          organizationId: created.organizationId,
          bundleVersion: created.bundleVersion,
          issuerKeyId: created.issuerKeyId,
          payloadSha256: created.payloadSha256,
          envelope: signed.envelope,
          issuedAt: created.issuedAt.toISOString(),
          expiresAt: created.expiresAt ? created.expiresAt.toISOString() : null,
        };

        await this.deps.auditLogger.log({
          action: params.auditAction,
          actorId: params.actorId,
          targetId: bundleRecord.id,
          organizationId: params.orgId,
          source: 'WEB',
          severity: params.auditSeverity,
          correlationId: (params.request.headers['x-correlation-id'] as string) ?? null,
          ipAddress: params.request.ip,
          details: staged.projection.buildAuditDetails(bundleRecord),
        });

        return bundleRecord;
      },
    );

    return { published, extra: staged.projection.extra };
  }

  private async publishCachePostCommit(
    orgId: string,
    record: CachedSignedTrustBundle,
  ): Promise<void> {
    try {
      await this.deps.redisTrustBundleCache.setLatestIfNewer(orgId, record);
    } catch {
      await this.deps.redisTrustBundleCache.invalidate(orgId).catch(() => undefined);
    }
  }

  /**
   * GET /api/v1/policies/trust/bundles/current
   */
  async getCurrentBundle(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }
    const orgId = this.requireOrgId(request);
    await this.assertOrgScopedTrustAdmin(request.user.id, orgId, 'policies.read');

    const result = await withOrgContextForOrg(this.deps.prisma, orgId, async (tx) => {
      const [latestBundle, keys] = await Promise.all([
        tx.signedTrustBundle.findFirst({
          where: { organizationId: orgId },
          orderBy: { bundleVersion: 'desc' },
        }),
        tx.policyTrustKey.findMany({
          where: { organizationId: orgId },
          orderBy: [{ role: 'asc' }, { createdAt: 'desc' }],
        }),
      ]);
      return { latestBundle, keys };
    });

    await reply.status(200).send({
      success: true,
      data: {
        organizationId: orgId,
        activeTrustAnchorSigner: this.deps.trustBundleSigningService.getPublicMetadata(),
        activePolicySigner: this.deps.policySigningService.getPublicMetadata(),
        currentBundle: result.latestBundle
          ? {
              id: result.latestBundle.id,
              bundleVersion: result.latestBundle.bundleVersion,
              issuerKeyId: result.latestBundle.issuerKeyId,
              payloadSha256: result.latestBundle.payloadSha256,
              issuedAt: result.latestBundle.issuedAt.toISOString(),
              expiresAt: result.latestBundle.expiresAt
                ? result.latestBundle.expiresAt.toISOString()
                : null,
              changeSummary: result.latestBundle.changeSummary,
              envelope: result.latestBundle.envelopeJson,
            }
          : null,
        keys: result.keys.map((k) => ({
          id: k.id,
          keyId: k.keyId,
          role: k.role,
          publicKeyHex: k.publicKeyHex,
          keyFingerprint: k.keyFingerprint,
          status: k.status,
          notBefore: k.notBefore ? k.notBefore.toISOString() : null,
          notAfter: k.notAfter ? k.notAfter.toISOString() : null,
          revokedAt: k.revokedAt ? k.revokedAt.toISOString() : null,
          revocationReason: k.revocationReason,
          createdAt: k.createdAt.toISOString(),
          updatedAt: k.updatedAt.toISOString(),
        })),
      },
    });
  }

  /**
   * GET /api/v1/policies/trust/bundles
   */
  async listBundles(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }
    const orgId = this.requireOrgId(request);
    await this.assertOrgScopedTrustAdmin(request.user.id, orgId, 'policies.read');

    const bundles = await withOrgContextForOrg(this.deps.prisma, orgId, async (tx) => {
      return tx.signedTrustBundle.findMany({
        where: { organizationId: orgId },
        orderBy: { bundleVersion: 'desc' },
        take: 100,
      });
    });

    await reply.status(200).send({
      success: true,
      data: bundles.map((b) => ({
        id: b.id,
        bundleVersion: b.bundleVersion,
        issuerKeyId: b.issuerKeyId,
        payloadSha256: b.payloadSha256,
        issuedAt: b.issuedAt.toISOString(),
        expiresAt: b.expiresAt ? b.expiresAt.toISOString() : null,
        publishedBy: b.publishedBy,
        changeSummary: b.changeSummary,
        envelope: b.envelopeJson,
        createdAt: b.createdAt.toISOString(),
      })),
    });
  }

  /**
   * POST /api/v1/policies/trust/bundles
   */
  async publishBundle(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const orgId = this.requireOrgId(request);
    const dto = PublishTrustBundleBodySchema.parse(request.body ?? {});
    this.assertNotForgedOrg(orgId, dto.organizationId);
    await this.assertOrgScopedTrustAdmin(request.user.id, orgId, 'policies.manage');

    const actorId = request.user.id;
    const anchorMeta = this.deps.trustBundleSigningService.getPublicMetadata();
    const policyMeta = this.deps.policySigningService.getPublicMetadata();

    interface NewlyRevokedKeyInfo {
      keyId: string;
      role: TrustKeyRole;
      keyFingerprint: string;
      revokedAt: Date;
    }

    const { published, extra: newlyRevokedKeys } = await this.executeStagedTrustBundleMutation<
      NewlyRevokedKeyInfo[]
    >({
      request,
      reply,
      orgId,
      actorId,
      validityDays: dto.validityDays,
      auditAction: 'TRUST_BUNDLE_PUBLISHED',
      auditSeverity: 'INFO',
      projectMutation: ({ existingKeys, now }) => {
        const existingByKeyId = new Map(existingKeys.map((k) => [k.keyId, k]));
        const existingRoots = existingKeys.filter((k) => k.role === 'TRUST_ANCHOR');
        const rootInputs =
          dto.rootAnchors ??
          (existingRoots.length === 0 && anchorMeta.keyId && anchorMeta.publicKeyHex
            ? [
                {
                  keyId: anchorMeta.keyId,
                  publicKeyHex: anchorMeta.publicKeyHex,
                  status: 'ACTIVE' as const,
                },
              ]
            : []);

        const existingPolicyKeys = existingKeys.filter((k) => k.role === 'POLICY_SIGNING');
        const policyInputs =
          dto.policySigningKeys ??
          (existingPolicyKeys.length === 0 && policyMeta.keyId && policyMeta.publicKeyHex
            ? [
                {
                  keyId: policyMeta.keyId,
                  publicKeyHex: policyMeta.publicKeyHex,
                  status: 'ACTIVE' as const,
                },
              ]
            : []);

        // Terminal REVOKED invariant (T0M.32 F5): publishBundle must never reactivate a revoked key
        for (const candidate of [...rootInputs, ...policyInputs]) {
          const prior = existingByKeyId.get(candidate.keyId);
          if (prior && prior.status === 'REVOKED' && candidate.status !== 'REVOKED') {
            throw new AppError({
              code: 'REVOKED_KEY_REUSE_PROHIBITED',
              message: `Cannot reactivate revoked key '${candidate.keyId}'.`,
              statusCode: 409,
            });
          }
        }

        const projectedMap = new Map<
          string,
          {
            keyId: string;
            role: TrustKeyRole;
            publicKeyHex: string;
            status: TrustKeyStatus;
            notBefore: Date | null;
            notAfter: Date | null;
            revokedAt: Date | null;
            revocationReason: string | null;
          }
        >();
        for (const row of existingKeys) {
          projectedMap.set(row.keyId, {
            keyId: row.keyId,
            role: row.role,
            publicKeyHex: row.publicKeyHex.toLowerCase(),
            status: row.status,
            notBefore: row.notBefore,
            notAfter: row.notAfter,
            revokedAt: row.revokedAt,
            revocationReason: row.revocationReason,
          });
        }

        const newlyRevokedMap = new Map<string, NewlyRevokedKeyInfo>();

        for (const r of rootInputs) {
          const pubHex = r.publicKeyHex.toLowerCase();
          const fp = computePublicKeyFingerprint(pubHex);
          const prior = existingByKeyId.get(r.keyId);
          const alreadyRevoked = prior?.status === 'REVOKED';
          projectedMap.set(r.keyId, {
            keyId: r.keyId,
            role: 'TRUST_ANCHOR',
            publicKeyHex: pubHex,
            status: r.status,
            notBefore: r.notBefore ? new Date(r.notBefore) : null,
            notAfter: r.notAfter ? new Date(r.notAfter) : null,
            revokedAt: r.status === 'REVOKED' ? (prior?.revokedAt ?? now) : null,
            revocationReason:
              r.status === 'REVOKED'
                ? (prior?.revocationReason ?? r.revocationReason ?? null)
                : (r.revocationReason ?? null),
          });
          if (r.status === 'REVOKED' && !alreadyRevoked) {
            newlyRevokedMap.set(`TRUST_ANCHOR:${r.keyId}`, {
              keyId: r.keyId,
              role: 'TRUST_ANCHOR',
              keyFingerprint: fp,
              revokedAt: now,
            });
          }
        }

        for (const pk of policyInputs) {
          const pubHex = pk.publicKeyHex.toLowerCase();
          const fp = computePublicKeyFingerprint(pubHex);
          const prior = existingByKeyId.get(pk.keyId);
          const alreadyRevoked = prior?.status === 'REVOKED';
          projectedMap.set(pk.keyId, {
            keyId: pk.keyId,
            role: 'POLICY_SIGNING',
            publicKeyHex: pubHex,
            status: pk.status,
            notBefore: pk.notBefore ? new Date(pk.notBefore) : null,
            notAfter: pk.notAfter ? new Date(pk.notAfter) : null,
            revokedAt: pk.status === 'REVOKED' ? (prior?.revokedAt ?? now) : null,
            revocationReason:
              pk.status === 'REVOKED'
                ? (prior?.revocationReason ?? pk.revocationReason ?? null)
                : (pk.revocationReason ?? null),
          });
          if (pk.status === 'REVOKED' && !alreadyRevoked) {
            newlyRevokedMap.set(`POLICY_SIGNING:${pk.keyId}`, {
              keyId: pk.keyId,
              role: 'POLICY_SIGNING',
              keyFingerprint: fp,
              revokedAt: now,
            });
          }
        }

        if (dto.revokedRootKeyIds?.length) {
          for (const kid of dto.revokedRootKeyIds) {
            const entry = projectedMap.get(kid);
            if (entry && entry.role === 'TRUST_ANCHOR' && entry.status !== 'REVOKED') {
              entry.status = 'REVOKED';
              entry.revokedAt = now;
              newlyRevokedMap.set(`TRUST_ANCHOR:${kid}`, {
                keyId: kid,
                role: 'TRUST_ANCHOR',
                keyFingerprint: computePublicKeyFingerprint(entry.publicKeyHex),
                revokedAt: now,
              });
            }
          }
        }
        if (dto.revokedPolicyKeyIds?.length) {
          for (const kid of dto.revokedPolicyKeyIds) {
            const entry = projectedMap.get(kid);
            if (entry && entry.role === 'POLICY_SIGNING' && entry.status !== 'REVOKED') {
              entry.status = 'REVOKED';
              entry.revokedAt = now;
              newlyRevokedMap.set(`POLICY_SIGNING:${kid}`, {
                keyId: kid,
                role: 'POLICY_SIGNING',
                keyFingerprint: computePublicKeyFingerprint(entry.publicKeyHex),
                revokedAt: now,
              });
            }
          }
        }

        const changeSummary = dto.changeSummary ?? 'Trust bundle published';

        return {
          projectedKeys: Array.from(projectedMap.values()),
          changeSummary,
          extra: Array.from(newlyRevokedMap.values()),
          applyDbWrites: async (tx, tenantId, writeNow) => {
            for (const r of rootInputs) {
              const pubHex = r.publicKeyHex.toLowerCase();
              const fp = computePublicKeyFingerprint(pubHex);
              const prior = existingByKeyId.get(r.keyId);
              await tx.policyTrustKey.upsert({
                where: { organizationId_keyId: { organizationId: orgId, keyId: r.keyId } },
                update: {
                  role: 'TRUST_ANCHOR',
                  publicKeyHex: pubHex,
                  keyFingerprint: fp,
                  status: r.status,
                  notBefore: r.notBefore ? new Date(r.notBefore) : null,
                  notAfter: r.notAfter ? new Date(r.notAfter) : null,
                  revokedAt: r.status === 'REVOKED' ? (prior?.revokedAt ?? writeNow) : null,
                  revocationReason:
                    r.status === 'REVOKED'
                      ? (prior?.revocationReason ?? r.revocationReason ?? null)
                      : (r.revocationReason ?? null),
                },
                create: {
                  tenantId,
                  organizationId: orgId,
                  keyId: r.keyId,
                  role: 'TRUST_ANCHOR',
                  publicKeyHex: pubHex,
                  keyFingerprint: fp,
                  status: r.status,
                  notBefore: r.notBefore ? new Date(r.notBefore) : null,
                  notAfter: r.notAfter ? new Date(r.notAfter) : null,
                  revokedAt: r.status === 'REVOKED' ? writeNow : null,
                  revocationReason: r.revocationReason ?? null,
                  createdBy: actorId,
                },
              });
            }

            for (const pk of policyInputs) {
              const pubHex = pk.publicKeyHex.toLowerCase();
              const fp = computePublicKeyFingerprint(pubHex);
              const prior = existingByKeyId.get(pk.keyId);
              await tx.policyTrustKey.upsert({
                where: { organizationId_keyId: { organizationId: orgId, keyId: pk.keyId } },
                update: {
                  role: 'POLICY_SIGNING',
                  publicKeyHex: pubHex,
                  keyFingerprint: fp,
                  status: pk.status,
                  notBefore: pk.notBefore ? new Date(pk.notBefore) : null,
                  notAfter: pk.notAfter ? new Date(pk.notAfter) : null,
                  revokedAt: pk.status === 'REVOKED' ? (prior?.revokedAt ?? writeNow) : null,
                  revocationReason:
                    pk.status === 'REVOKED'
                      ? (prior?.revocationReason ?? pk.revocationReason ?? null)
                      : (pk.revocationReason ?? null),
                },
                create: {
                  tenantId,
                  organizationId: orgId,
                  keyId: pk.keyId,
                  role: 'POLICY_SIGNING',
                  publicKeyHex: pubHex,
                  keyFingerprint: fp,
                  status: pk.status,
                  notBefore: pk.notBefore ? new Date(pk.notBefore) : null,
                  notAfter: pk.notAfter ? new Date(pk.notAfter) : null,
                  revokedAt: pk.status === 'REVOKED' ? writeNow : null,
                  revocationReason: pk.revocationReason ?? null,
                  createdBy: actorId,
                },
              });
            }

            if (dto.revokedRootKeyIds?.length) {
              await tx.policyTrustKey.updateMany({
                where: {
                  organizationId: orgId,
                  role: 'TRUST_ANCHOR',
                  keyId: { in: dto.revokedRootKeyIds },
                  status: { not: 'REVOKED' },
                },
                data: { status: 'REVOKED', revokedAt: writeNow },
              });
            }
            if (dto.revokedPolicyKeyIds?.length) {
              await tx.policyTrustKey.updateMany({
                where: {
                  organizationId: orgId,
                  role: 'POLICY_SIGNING',
                  keyId: { in: dto.revokedPolicyKeyIds },
                  status: { not: 'REVOKED' },
                },
                data: { status: 'REVOKED', revokedAt: writeNow },
              });
            }
          },
          buildAuditDetails: (bundle) => ({
            bundleId: bundle.id,
            bundleVersion: bundle.bundleVersion,
            issuerKeyId: bundle.issuerKeyId,
            payloadSha256: bundle.payloadSha256,
            changeSummary,
          }),
        };
      },
    });

    // Post-commit multi-replica revocation propagation for any keys transitioned to REVOKED
    let revocationPropagation: RevocationPropagationOutcome | undefined;
    if (newlyRevokedKeys.length > 0 && this.deps.signingRevocationCoordinator) {
      const correlationId =
        typeof request.headers['x-correlation-id'] === 'string'
          ? request.headers['x-correlation-id']
          : undefined;
      let allPublished = true;
      for (const rev of newlyRevokedKeys) {
        const outcome =
          await this.deps.signingRevocationCoordinator.recordCommittedRevocationAndPublish({
            organizationId: orgId,
            role: rev.role,
            keyId: rev.keyId,
            keyFingerprint: rev.keyFingerprint,
            committedAt: rev.revokedAt,
            correlationId,
          });
        if (outcome !== 'PUBLISHED') {
          allPublished = false;
        }
      }
      revocationPropagation = allPublished ? 'PUBLISHED' : 'LOCAL_ONLY_RECONCILIATION_PENDING';
    }

    await this.publishCachePostCommit(orgId, published);
    await reply.status(201).send({
      success: true,
      data: revocationPropagation ? { ...published, revocationPropagation } : published,
    });
  }

  /**
   * POST /api/v1/policies/trust/keys/rotate
   */
  async rotateKey(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const orgId = this.requireOrgId(request);
    const dto = RotateKeyBodySchema.parse(request.body);
    this.assertNotForgedOrg(orgId, dto.organizationId);
    await this.assertOrgScopedTrustAdmin(request.user.id, orgId, 'policies.manage');

    const actorId = request.user.id;
    const pubHex = dto.newPublicKeyHex.toLowerCase();
    const fp = computePublicKeyFingerprint(pubHex);

    const { published } = await this.executeStagedTrustBundleMutation({
      request,
      reply,
      orgId,
      actorId,
      validityDays: dto.validityDays,
      auditAction: 'TRUST_KEY_ROTATED',
      auditSeverity: 'WARNING',
      projectMutation: ({ existingKeys }) => {
        const existingConflict = existingKeys.find((k) => k.keyId === dto.newKeyId);
        if (existingConflict && existingConflict.status === 'REVOKED') {
          throw new AppError({
            code: 'REVOKED_KEY_REUSE_PROHIBITED',
            message: `Cannot reactivate revoked key '${dto.newKeyId}'.`,
            statusCode: 409,
          });
        }
        if (existingConflict && existingConflict.role !== dto.role) {
          throw new AppError({
            code: 'KEY_ROLE_SEPARATION_VIOLATION',
            message: `Key '${dto.newKeyId}' is already registered under role '${existingConflict.role}'.`,
            statusCode: 409,
          });
        }

        const pubReuse = existingKeys.find(
          (k) => k.publicKeyHex.toLowerCase() === pubHex && k.role !== dto.role,
        );
        if (pubReuse) {
          throw new AppError({
            code: 'KEY_ROLE_SEPARATION_VIOLATION',
            message:
              'Public key material cannot be shared between TRUST_ANCHOR and POLICY_SIGNING roles.',
            statusCode: 409,
          });
        }

        const retireSet = new Set(dto.retireKeyIds);
        const projectedMap = new Map<
          string,
          {
            keyId: string;
            role: TrustKeyRole;
            publicKeyHex: string;
            status: TrustKeyStatus;
            notBefore: Date | null;
            notAfter: Date | null;
            revokedAt: Date | null;
            revocationReason: string | null;
          }
        >();

        for (const row of existingKeys) {
          const shouldRetire =
            row.role === dto.role && retireSet.has(row.keyId) && row.status !== 'REVOKED';
          projectedMap.set(row.keyId, {
            keyId: row.keyId,
            role: row.role,
            publicKeyHex: row.publicKeyHex.toLowerCase(),
            status: shouldRetire ? 'RETIRED' : row.status,
            notBefore: row.notBefore,
            notAfter: row.notAfter,
            revokedAt: row.revokedAt,
            revocationReason: row.revocationReason,
          });
        }

        projectedMap.set(dto.newKeyId, {
          keyId: dto.newKeyId,
          role: dto.role,
          publicKeyHex: pubHex,
          status: dto.newStatus,
          notBefore: dto.notBefore ? new Date(dto.notBefore) : null,
          notAfter: dto.notAfter ? new Date(dto.notAfter) : null,
          revokedAt: null,
          revocationReason: null,
        });

        return {
          projectedKeys: Array.from(projectedMap.values()),
          changeSummary: `Key rotation (${dto.role}): +${dto.newKeyId} (${dto.reason})`,
          extra: undefined,
          applyDbWrites: async (tx, tenantId) => {
            await tx.policyTrustKey.upsert({
              where: { organizationId_keyId: { organizationId: orgId, keyId: dto.newKeyId } },
              update: {
                publicKeyHex: pubHex,
                keyFingerprint: fp,
                status: dto.newStatus,
                notBefore: dto.notBefore ? new Date(dto.notBefore) : null,
                notAfter: dto.notAfter ? new Date(dto.notAfter) : null,
              },
              create: {
                tenantId,
                organizationId: orgId,
                keyId: dto.newKeyId,
                role: dto.role,
                publicKeyHex: pubHex,
                keyFingerprint: fp,
                status: dto.newStatus,
                notBefore: dto.notBefore ? new Date(dto.notBefore) : null,
                notAfter: dto.notAfter ? new Date(dto.notAfter) : null,
                createdBy: actorId,
              },
            });

            if (dto.retireKeyIds.length > 0) {
              await tx.policyTrustKey.updateMany({
                where: {
                  organizationId: orgId,
                  role: dto.role,
                  keyId: { in: dto.retireKeyIds },
                  status: { not: 'REVOKED' },
                },
                data: { status: 'RETIRED' },
              });
            }
          },
          buildAuditDetails: (bundle) => ({
            role: dto.role,
            newKeyId: dto.newKeyId,
            newKeyFingerprint: fp,
            newStatus: dto.newStatus,
            retiredKeyIds: dto.retireKeyIds,
            bundleVersion: bundle.bundleVersion,
            issuerKeyId: bundle.issuerKeyId,
            reason: dto.reason,
          }),
        };
      },
    });

    await this.publishCachePostCommit(orgId, published);
    await reply.status(201).send({ success: true, data: published });
  }

  /**
   * POST /api/v1/policies/trust/keys/:keyId/revoke
   */
  async revokeKey(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const orgId = this.requireOrgId(request);
    const { keyId } = RevokeKeyParamsSchema.parse(request.params);
    const dto = RevokeKeyBodySchema.parse(request.body);
    this.assertNotForgedOrg(orgId, dto.organizationId);
    await this.assertOrgScopedTrustAdmin(request.user.id, orgId, 'policies.manage');

    const actorId = request.user.id;

    const { published, extra: revokedInfo } = await this.executeStagedTrustBundleMutation<{
      role: TrustKeyRole;
      keyFingerprint: string;
      revokedAt: Date;
    }>({
      request,
      reply,
      orgId,
      actorId,
      validityDays: dto.validityDays,
      auditAction: 'TRUST_KEY_REVOKED',
      auditSeverity: 'CRITICAL',
      projectMutation: ({ existingKeys, now }) => {
        const keyRecord = existingKeys.find((k) => k.keyId === keyId);
        if (!keyRecord) {
          throw new AppError({
            code: 'TRUST_KEY_NOT_FOUND',
            message: `Trust key '${keyId}' was not found in this organization.`,
            statusCode: 404,
          });
        }
        // Terminal REVOKED invariant (T0M.32 F5): preserve original revocation timestamp & reason
        if (keyRecord.status === 'REVOKED') {
          throw new AppError({
            code: 'TRUST_KEY_ALREADY_REVOKED',
            message: `Trust key '${keyId}' is already revoked.`,
            statusCode: 409,
          });
        }

        const projectedKeys = existingKeys.map((row) =>
          row.id === keyRecord.id
            ? {
                keyId: row.keyId,
                role: row.role,
                publicKeyHex: row.publicKeyHex.toLowerCase(),
                status: 'REVOKED' as TrustKeyStatus,
                notBefore: row.notBefore,
                notAfter: row.notAfter,
                revokedAt: now,
                revocationReason: dto.reason,
              }
            : {
                keyId: row.keyId,
                role: row.role,
                publicKeyHex: row.publicKeyHex.toLowerCase(),
                status: row.status,
                notBefore: row.notBefore,
                notAfter: row.notAfter,
                revokedAt: row.revokedAt,
                revocationReason: row.revocationReason,
              },
        );

        return {
          projectedKeys,
          changeSummary: `Key revoked (${keyRecord.role}): ${keyId} (${dto.reason})`,
          extra: {
            role: keyRecord.role,
            keyFingerprint: keyRecord.keyFingerprint.toLowerCase(),
            revokedAt: now,
          },
          applyDbWrites: async (tx, _tenantId, writeNow) => {
            await tx.policyTrustKey.update({
              where: { id: keyRecord.id },
              data: {
                status: 'REVOKED',
                revokedAt: writeNow,
                revocationReason: dto.reason,
              },
            });
          },
          buildAuditDetails: (bundle) => ({
            revokedKeyId: keyId,
            role: keyRecord.role,
            keyFingerprint: keyRecord.keyFingerprint,
            bundleVersion: bundle.bundleVersion,
            issuerKeyId: bundle.issuerKeyId,
            reason: dto.reason,
          }),
        };
      },
    });

    // Post-commit org-scoped multi-replica revocation propagation (T0M.32 F2):
    // Latches locally for (orgId, role, keyId) without disabling other organizations on the
    // shared platform signer, then publishes an invalidation hint to peer replicas over Redis.
    let revocationPropagation: RevocationPropagationOutcome | undefined;
    if (this.deps.signingRevocationCoordinator) {
      const correlationId =
        typeof request.headers['x-correlation-id'] === 'string'
          ? request.headers['x-correlation-id']
          : undefined;
      revocationPropagation =
        await this.deps.signingRevocationCoordinator.recordCommittedRevocationAndPublish({
          organizationId: orgId,
          role: revokedInfo.role,
          keyId,
          keyFingerprint: revokedInfo.keyFingerprint,
          committedAt: revokedInfo.revokedAt,
          correlationId,
        });
    }

    await this.publishCachePostCommit(orgId, published);
    await reply.status(200).send({
      success: true,
      data: revocationPropagation ? { ...published, revocationPropagation } : published,
    });
  }

  /**
   * GET /api/v1/policies/trust/freshness-policy (DEF-030)
   * Returns organization-configurable offline trust-bundle staleness & alert thresholds.
   */
  async getFreshnessPolicy(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const orgId = this.requireOrgId(request);
    await this.assertOrgScopedTrustAdmin(request.user.id, orgId, 'policies.read');

    const policy = await withOrgContextForOrg(this.deps.prisma, orgId, async (tx) => {
      const row = await tx.organizationTrustPolicy.findUnique({
        where: { organizationId: orgId },
      });
      return this.formatFreshnessPolicy(orgId, row);
    });

    await reply.status(200).send({ success: true, data: policy });
  }

  /**
   * PUT /api/v1/policies/trust/freshness-policy (DEF-030)
   * Updates organization-configurable offline staleness, alert, and escalation settings.
   */
  async updateFreshnessPolicy(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const orgId = this.requireOrgId(request);
    const dto = UpdateFreshnessPolicyBodySchema.parse(request.body ?? {});
    this.assertNotForgedOrg(orgId, dto.organizationId);
    await this.assertOrgScopedTrustAdmin(request.user.id, orgId, 'policies.manage');

    const updated = await withOrgContextForOrg(this.deps.prisma, orgId, async (tx, rlsCtx) => {
      const row = await tx.organizationTrustPolicy.upsert({
        where: { organizationId: orgId },
        update: {
          ...(dto.maxTrustBundleStalenessHours !== undefined
            ? { maxTrustBundleStalenessHours: dto.maxTrustBundleStalenessHours }
            : {}),
          ...(dto.offlineAlertThresholdHours !== undefined
            ? { offlineAlertThresholdHours: dto.offlineAlertThresholdHours }
            : {}),
          ...(dto.checkinExpectedIntervalMins !== undefined
            ? { checkinExpectedIntervalMins: dto.checkinExpectedIntervalMins }
            : {}),
          ...(dto.enforceStaleBundleExpiry !== undefined
            ? { enforceStaleBundleExpiry: dto.enforceStaleBundleExpiry }
            : {}),
          ...(dto.escalationSeverity !== undefined
            ? { escalationSeverity: dto.escalationSeverity }
            : {}),
          updatedBy: request.user!.id,
        },
        create: {
          tenantId: rlsCtx.tenantId,
          organizationId: orgId,
          maxTrustBundleStalenessHours:
            dto.maxTrustBundleStalenessHours === undefined ? 720 : dto.maxTrustBundleStalenessHours,
          offlineAlertThresholdHours: dto.offlineAlertThresholdHours ?? 72,
          checkinExpectedIntervalMins: dto.checkinExpectedIntervalMins ?? 60,
          enforceStaleBundleExpiry: dto.enforceStaleBundleExpiry ?? false,
          escalationSeverity: dto.escalationSeverity ?? 'WARNING',
          updatedBy: request.user!.id,
        },
      });

      const formatted = this.formatFreshnessPolicy(orgId, row);
      await this.deps.auditLogger.log({
        action: 'TRUST_POLICY_UPDATED',
        actorId: request.user!.id,
        targetId: row.id,
        organizationId: orgId,
        source: 'WEB',
        severity: 'INFO',
        correlationId: (request.headers['x-correlation-id'] as string) ?? null,
        ipAddress: request.ip,
        details: {
          maxTrustBundleStalenessHours: formatted.maxTrustBundleStalenessHours,
          offlineAlertThresholdHours: formatted.offlineAlertThresholdHours,
          checkinExpectedIntervalMins: formatted.checkinExpectedIntervalMins,
          enforceStaleBundleExpiry: formatted.enforceStaleBundleExpiry,
          escalationSeverity: formatted.escalationSeverity,
        },
      });

      return formatted;
    });

    await reply.status(200).send({ success: true, data: updated });
  }

  /**
   * GET /api/v1/policies/trust/observability (DEF-030)
   * Returns privacy-preserving, tenant-isolated fleet revocation freshness and offline
   * posture observability (zero secrets, zero raw keys, zero policy payloads).
   */
  async getRevocationObservability(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const orgId = this.requireOrgId(request);
    await this.assertOrgScopedTrustAdmin(request.user.id, orgId, 'policies.read');

    const nowMs = Date.now();
    const summary: FleetRevocationObservabilitySummary = await withOrgContextForOrg(
      this.deps.prisma,
      orgId,
      async (tx) => {
        const [latestBundle, policyRow, devices] = await Promise.all([
          tx.signedTrustBundle.findFirst({
            where: { organizationId: orgId },
            orderBy: { bundleVersion: 'desc' },
            select: { bundleVersion: true, issuedAt: true },
          }),
          tx.organizationTrustPolicy.findUnique({ where: { organizationId: orgId } }),
          tx.device.findMany({
            where: { organizationId: orgId, deletedAt: null },
            orderBy: { lastSeenAt: 'asc' },
            take: 500,
            select: {
              id: true,
              hostname: true,
              status: true,
              lastSeenAt: true,
              trustBundleVersion: true,
              trustBundleSyncedAt: true,
              trustBundleStatus: true,
              lastPolicySequence: true,
              clockRollbackDetectedAt: true,
              lastOfflineDurationSecs: true,
              lastReconnectedAt: true,
            },
          }),
        ]);

        const policy = this.formatFreshnessPolicy(orgId, policyRow);
        const latestVer = latestBundle?.bundleVersion ?? null;
        const offlineAlertSecs = policy.offlineAlertThresholdHours * 3600;
        const maxStaleSecs =
          policy.maxTrustBundleStalenessHours !== null
            ? policy.maxTrustBundleStalenessHours * 3600
            : null;

        const counts = {
          totalDevices: devices.length,
          fresh: 0,
          authenticStale: 0,
          expiredByPolicy: 0,
          invalid: 0,
          revoked: 0,
          unavailable: 0,
          unprovisioned: 0,
          revocationLagging: 0,
          offlineAlertDevices: 0,
          clockRollbackAlerts: 0,
        };

        const entries: DeviceRevocationObservabilityEntry[] = devices.map((d) => {
          const observedOfflineSecs = Math.max(
            0,
            Math.floor((nowMs - d.lastSeenAt.getTime()) / 1000),
          );
          const timeOfflineSecs = Math.max(observedOfflineSecs, d.lastOfflineDurationSecs ?? 0);
          let bundleStatus = normalizeObservabilityStatus(
            d.trustBundleStatus,
            d.trustBundleVersion,
          );

          if (
            bundleStatus === 'AUTHENTIC_STALE' &&
            policy.enforceStaleBundleExpiry &&
            maxStaleSecs !== null &&
            timeOfflineSecs > maxStaleSecs
          ) {
            bundleStatus = 'EXPIRED_BY_POLICY';
          }

          let syncStatus: RevocationSyncStatus;
          if (latestVer === null) {
            syncStatus = 'NOT_PUBLISHED';
          } else if (d.trustBundleVersion === null || d.trustBundleVersion === 0) {
            syncStatus = 'UNPROVISIONED';
          } else if (d.trustBundleVersion < latestVer) {
            syncStatus = 'LAGGING';
          } else {
            syncStatus = 'SYNCHRONIZED';
          }

          const alertReasons: string[] = [];
          if (syncStatus === 'LAGGING') {
            counts.revocationLagging += 1;
            alertReasons.push(
              `Trust bundle behind organization latest (device v${d.trustBundleVersion} < org v${latestVer})`,
            );
          }
          if (timeOfflineSecs >= offlineAlertSecs) {
            counts.offlineAlertDevices += 1;
            alertReasons.push(
              `Offline duration (${timeOfflineSecs}s) meets/exceeds alert threshold (${offlineAlertSecs}s)`,
            );
          }
          if (d.clockRollbackDetectedAt) {
            counts.clockRollbackAlerts += 1;
            alertReasons.push('Host clock rollback detected');
          }
          if (
            bundleStatus === 'EXPIRED_BY_POLICY' ||
            bundleStatus === 'INVALID' ||
            bundleStatus === 'REVOKED'
          ) {
            alertReasons.push(`Trust bundle state is ${bundleStatus}`);
          }

          switch (bundleStatus) {
            case 'FRESH':
              counts.fresh += 1;
              break;
            case 'AUTHENTIC_STALE':
              counts.authenticStale += 1;
              break;
            case 'EXPIRED_BY_POLICY':
              counts.expiredByPolicy += 1;
              break;
            case 'INVALID':
              counts.invalid += 1;
              break;
            case 'REVOKED':
              counts.revoked += 1;
              break;
            case 'UNAVAILABLE':
              counts.unavailable += 1;
              break;
            case 'UNPROVISIONED':
              counts.unprovisioned += 1;
              break;
          }

          return {
            deviceId: d.id,
            hostname: d.hostname,
            status: d.status,
            trustBundleVersion: d.trustBundleVersion,
            latestOrgBundleVersion: latestVer,
            revocationSyncStatus: syncStatus,
            trustBundleStatus: bundleStatus,
            lastTrustSyncAt: d.trustBundleSyncedAt ? d.trustBundleSyncedAt.toISOString() : null,
            lastPolicySequence: d.lastPolicySequence,
            lastSeenAt: d.lastSeenAt.toISOString(),
            timeOfflineSecs,
            clockRollbackDetectedAt: d.clockRollbackDetectedAt
              ? d.clockRollbackDetectedAt.toISOString()
              : null,
            lastReconnectedAt: d.lastReconnectedAt ? d.lastReconnectedAt.toISOString() : null,
            alertTriggered: alertReasons.length > 0,
            alertReasons,
          };
        });

        return {
          organizationId: orgId,
          latestOrgBundleVersion: latestVer,
          latestOrgBundleIssuedAt: latestBundle ? latestBundle.issuedAt.toISOString() : null,
          policy,
          counts,
          devices: entries,
        };
      },
    );

    await reply.status(200).send({ success: true, data: summary });
  }

  private formatFreshnessPolicy(
    organizationId: string,
    row: {
      maxTrustBundleStalenessHours: number | null;
      offlineAlertThresholdHours: number;
      checkinExpectedIntervalMins: number;
      enforceStaleBundleExpiry: boolean;
      escalationSeverity: string;
      updatedAt: Date;
    } | null,
  ): OrganizationTrustFreshnessPolicy {
    if (!row) {
      return {
        organizationId,
        maxTrustBundleStalenessHours: 720,
        offlineAlertThresholdHours: 72,
        checkinExpectedIntervalMins: 60,
        enforceStaleBundleExpiry: false,
        escalationSeverity: 'WARNING',
        updatedAt: null,
      };
    }
    const sev =
      row.escalationSeverity === 'INFO' || row.escalationSeverity === 'CRITICAL'
        ? row.escalationSeverity
        : 'WARNING';
    return {
      organizationId,
      maxTrustBundleStalenessHours: row.maxTrustBundleStalenessHours,
      offlineAlertThresholdHours: row.offlineAlertThresholdHours,
      checkinExpectedIntervalMins: row.checkinExpectedIntervalMins,
      enforceStaleBundleExpiry: row.enforceStaleBundleExpiry,
      escalationSeverity: sev,
      updatedAt: row.updatedAt.toISOString(),
    };
  }
}
