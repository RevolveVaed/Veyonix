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
import {
  computePublicKeyFingerprint,
  TrustBundleError,
} from '../../infrastructure/crypto/TrustBundleCrypto';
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

  private async signAndPersistBundleInTx(
    tx: Prisma.TransactionClient,
    params: {
      tenantId: string;
      organizationId: string;
      actorId: string;
      validityDays: number;
      changeSummary: string;
    },
  ): Promise<CachedSignedTrustBundle> {
    if (!this.deps.trustBundleSigningService.isAvailable()) {
      throw new TrustBundleSigningUnavailableError();
    }

    const keys = await tx.policyTrustKey.findMany({
      where: { organizationId: params.organizationId },
      orderBy: [{ role: 'asc' }, { keyId: 'asc' }],
    });

    const { rootAnchors, revokedRootKeyIds, policySigningKeys, revokedPolicyKeyIds } =
      this.mapDbKeysToBundleEntries(keys);

    const activeRoots = rootAnchors.filter((r) => r.status === 'ACTIVE');
    if (activeRoots.length === 0) {
      throw new AppError({
        code: 'NO_ACTIVE_TRUST_ANCHOR',
        message: 'Cannot publish a trust bundle with zero ACTIVE trust anchors.',
        statusCode: 400,
      });
    }

    const latest = await tx.signedTrustBundle.findFirst({
      where: { organizationId: params.organizationId },
      orderBy: { bundleVersion: 'desc' },
      select: { bundleVersion: true },
    });
    const nextBundleVersion = (latest?.bundleVersion ?? 0) + 1;

    const now = new Date();
    const expiresAt = new Date(now.getTime() + params.validityDays * 86_400_000);
    const bundleId = uuidv7();

    const payload: TrustBundlePayload = {
      bundleId,
      bundleVersion: nextBundleVersion,
      scope: 'ORGANIZATION',
      organizationId: params.organizationId,
      issuedAt: now.toISOString(),
      expiresAt: expiresAt.toISOString(),
      rootAnchors,
      revokedRootKeyIds,
      policySigningKeys,
      revokedPolicyKeyIds,
    };

    let signed: {
      envelope: SignedTrustBundleEnvelope;
      payloadSha256: string;
      issuerKeyId: string;
    };
    try {
      signed = this.deps.trustBundleSigningService.signBundle(payload);
    } catch (err) {
      if (err instanceof TrustBundleError) {
        throw new AppError({
          code: err.code,
          message: err.message,
          statusCode: 400,
        });
      }
      throw err;
    }

    const created = await tx.signedTrustBundle.create({
      data: {
        id: bundleId,
        tenantId: params.tenantId,
        organizationId: params.organizationId,
        bundleVersion: nextBundleVersion,
        issuerKeyId: signed.issuerKeyId,
        payloadSha256: signed.payloadSha256,
        envelopeJson: signed.envelope as unknown as Prisma.InputJsonValue,
        issuedAt: now,
        expiresAt,
        publishedBy: params.actorId,
        changeSummary: params.changeSummary,
      },
    });

    return {
      id: created.id,
      organizationId: created.organizationId,
      bundleVersion: created.bundleVersion,
      issuerKeyId: created.issuerKeyId,
      payloadSha256: created.payloadSha256,
      envelope: signed.envelope,
      issuedAt: created.issuedAt.toISOString(),
      expiresAt: created.expiresAt ? created.expiresAt.toISOString() : null,
    };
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

    if (!this.deps.trustBundleSigningService.isAvailable()) {
      throw new TrustBundleSigningUnavailableError();
    }

    const published = await withOrgContextForOrg(this.deps.prisma, orgId, async (tx, rlsCtx) => {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${`trust-bundle:${orgId}`}, 0))`;

      const anchorMeta = this.deps.trustBundleSigningService.getPublicMetadata();
      const policyMeta = this.deps.policySigningService.getPublicMetadata();

      // Seed active anchor key into inventory if caller omitted explicit rootAnchors and none exist yet
      const existingRoots = await tx.policyTrustKey.findMany({
        where: { organizationId: orgId, role: 'TRUST_ANCHOR' },
      });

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

      for (const r of rootInputs) {
        const pubHex = r.publicKeyHex.toLowerCase();
        const fp = computePublicKeyFingerprint(pubHex);
        await tx.policyTrustKey.upsert({
          where: { organizationId_keyId: { organizationId: orgId, keyId: r.keyId } },
          update: {
            role: 'TRUST_ANCHOR',
            publicKeyHex: pubHex,
            keyFingerprint: fp,
            status: r.status,
            notBefore: r.notBefore ? new Date(r.notBefore) : null,
            notAfter: r.notAfter ? new Date(r.notAfter) : null,
            revokedAt: r.status === 'REVOKED' ? new Date() : null,
            revocationReason: r.revocationReason ?? null,
          },
          create: {
            tenantId: rlsCtx.tenantId,
            organizationId: orgId,
            keyId: r.keyId,
            role: 'TRUST_ANCHOR',
            publicKeyHex: pubHex,
            keyFingerprint: fp,
            status: r.status,
            notBefore: r.notBefore ? new Date(r.notBefore) : null,
            notAfter: r.notAfter ? new Date(r.notAfter) : null,
            revokedAt: r.status === 'REVOKED' ? new Date() : null,
            revocationReason: r.revocationReason ?? null,
            createdBy: request.user!.id,
          },
        });
      }

      const existingPolicyKeys = await tx.policyTrustKey.findMany({
        where: { organizationId: orgId, role: 'POLICY_SIGNING' },
      });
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

      for (const pk of policyInputs) {
        const pubHex = pk.publicKeyHex.toLowerCase();
        const fp = computePublicKeyFingerprint(pubHex);
        await tx.policyTrustKey.upsert({
          where: { organizationId_keyId: { organizationId: orgId, keyId: pk.keyId } },
          update: {
            role: 'POLICY_SIGNING',
            publicKeyHex: pubHex,
            keyFingerprint: fp,
            status: pk.status,
            notBefore: pk.notBefore ? new Date(pk.notBefore) : null,
            notAfter: pk.notAfter ? new Date(pk.notAfter) : null,
            revokedAt: pk.status === 'REVOKED' ? new Date() : null,
            revocationReason: pk.revocationReason ?? null,
          },
          create: {
            tenantId: rlsCtx.tenantId,
            organizationId: orgId,
            keyId: pk.keyId,
            role: 'POLICY_SIGNING',
            publicKeyHex: pubHex,
            keyFingerprint: fp,
            status: pk.status,
            notBefore: pk.notBefore ? new Date(pk.notBefore) : null,
            notAfter: pk.notAfter ? new Date(pk.notAfter) : null,
            revokedAt: pk.status === 'REVOKED' ? new Date() : null,
            revocationReason: pk.revocationReason ?? null,
            createdBy: request.user!.id,
          },
        });
      }

      if (dto.revokedRootKeyIds?.length) {
        await tx.policyTrustKey.updateMany({
          where: {
            organizationId: orgId,
            role: 'TRUST_ANCHOR',
            keyId: { in: dto.revokedRootKeyIds },
          },
          data: { status: 'REVOKED', revokedAt: new Date() },
        });
      }
      if (dto.revokedPolicyKeyIds?.length) {
        await tx.policyTrustKey.updateMany({
          where: {
            organizationId: orgId,
            role: 'POLICY_SIGNING',
            keyId: { in: dto.revokedPolicyKeyIds },
          },
          data: { status: 'REVOKED', revokedAt: new Date() },
        });
      }

      const bundle = await this.signAndPersistBundleInTx(tx, {
        tenantId: rlsCtx.tenantId,
        organizationId: orgId,
        actorId: request.user!.id,
        validityDays: dto.validityDays,
        changeSummary: dto.changeSummary ?? 'Trust bundle published',
      });

      await this.deps.auditLogger.log({
        action: 'TRUST_BUNDLE_PUBLISHED',
        actorId: request.user!.id,
        targetId: bundle.id,
        organizationId: orgId,
        source: 'WEB',
        severity: 'INFO',
        correlationId: (request.headers['x-correlation-id'] as string) ?? null,
        ipAddress: request.ip,
        details: {
          bundleId: bundle.id,
          bundleVersion: bundle.bundleVersion,
          issuerKeyId: bundle.issuerKeyId,
          payloadSha256: bundle.payloadSha256,
          changeSummary: dto.changeSummary ?? 'Trust bundle published',
        },
      });

      return bundle;
    });

    await this.publishCachePostCommit(orgId, published);
    await reply.status(201).send({ success: true, data: published });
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

    if (!this.deps.trustBundleSigningService.isAvailable()) {
      throw new TrustBundleSigningUnavailableError();
    }

    const published = await withOrgContextForOrg(this.deps.prisma, orgId, async (tx, rlsCtx) => {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${`trust-bundle:${orgId}`}, 0))`;

      const existingConflict = await tx.policyTrustKey.findUnique({
        where: { organizationId_keyId: { organizationId: orgId, keyId: dto.newKeyId } },
      });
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

      const pubHex = dto.newPublicKeyHex.toLowerCase();
      const pubReuse = await tx.policyTrustKey.findFirst({
        where: {
          organizationId: orgId,
          publicKeyHex: pubHex,
          role: { not: dto.role },
        },
      });
      if (pubReuse) {
        throw new AppError({
          code: 'KEY_ROLE_SEPARATION_VIOLATION',
          message:
            'Public key material cannot be shared between TRUST_ANCHOR and POLICY_SIGNING roles.',
          statusCode: 409,
        });
      }

      const fp = computePublicKeyFingerprint(pubHex);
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
          tenantId: rlsCtx.tenantId,
          organizationId: orgId,
          keyId: dto.newKeyId,
          role: dto.role,
          publicKeyHex: pubHex,
          keyFingerprint: fp,
          status: dto.newStatus,
          notBefore: dto.notBefore ? new Date(dto.notBefore) : null,
          notAfter: dto.notAfter ? new Date(dto.notAfter) : null,
          createdBy: request.user!.id,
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

      const bundle = await this.signAndPersistBundleInTx(tx, {
        tenantId: rlsCtx.tenantId,
        organizationId: orgId,
        actorId: request.user!.id,
        validityDays: dto.validityDays,
        changeSummary: `Key rotation (${dto.role}): +${dto.newKeyId} (${dto.reason})`,
      });

      await this.deps.auditLogger.log({
        action: 'TRUST_KEY_ROTATED',
        actorId: request.user!.id,
        targetId: bundle.id,
        organizationId: orgId,
        source: 'WEB',
        severity: 'WARNING',
        correlationId: (request.headers['x-correlation-id'] as string) ?? null,
        ipAddress: request.ip,
        details: {
          role: dto.role,
          newKeyId: dto.newKeyId,
          newKeyFingerprint: fp,
          newStatus: dto.newStatus,
          retiredKeyIds: dto.retireKeyIds,
          bundleVersion: bundle.bundleVersion,
          issuerKeyId: bundle.issuerKeyId,
          reason: dto.reason,
        },
      });

      return bundle;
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

    if (!this.deps.trustBundleSigningService.isAvailable()) {
      throw new TrustBundleSigningUnavailableError();
    }

    const { published, revokedRole } = await withOrgContextForOrg(
      this.deps.prisma,
      orgId,
      async (tx, rlsCtx) => {
        await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${`trust-bundle:${orgId}`}, 0))`;

        const keyRecord = await tx.policyTrustKey.findUnique({
          where: { organizationId_keyId: { organizationId: orgId, keyId } },
        });
        if (!keyRecord) {
          throw new AppError({
            code: 'TRUST_KEY_NOT_FOUND',
            message: `Trust key '${keyId}' was not found in this organization.`,
            statusCode: 404,
          });
        }

        await tx.policyTrustKey.update({
          where: { id: keyRecord.id },
          data: {
            status: 'REVOKED',
            revokedAt: new Date(),
            revocationReason: dto.reason,
          },
        });

        // signAndPersistBundleInTx enforces >= 1 ACTIVE non-revoked trust anchor —
        // revoking the sole active trust anchor rolls back automatically with 400!
        const bundle = await this.signAndPersistBundleInTx(tx, {
          tenantId: rlsCtx.tenantId,
          organizationId: orgId,
          actorId: request.user!.id,
          validityDays: dto.validityDays,
          changeSummary: `Key revoked (${keyRecord.role}): ${keyId} (${dto.reason})`,
        });

        await this.deps.auditLogger.log({
          action: 'TRUST_KEY_REVOKED',
          actorId: request.user!.id,
          targetId: bundle.id,
          organizationId: orgId,
          source: 'WEB',
          severity: 'CRITICAL',
          correlationId: (request.headers['x-correlation-id'] as string) ?? null,
          ipAddress: request.ip,
          details: {
            revokedKeyId: keyId,
            role: keyRecord.role,
            keyFingerprint: keyRecord.keyFingerprint,
            bundleVersion: bundle.bundleVersion,
            issuerKeyId: bundle.issuerKeyId,
            reason: dto.reason,
          },
        });

        return { published: bundle, revokedRole: keyRecord.role };
      },
    );

    // If the revoked operational key matches this node's active PolicySigningService key,
    // fail closed immediately in memory as well.
    if (revokedRole === 'POLICY_SIGNING') {
      const activePolicyMeta = this.deps.policySigningService.getPublicMetadata();
      if (activePolicyMeta.keyId === keyId) {
        this.deps.policySigningService.revokeKeyId(keyId);
      }
    }

    await this.publishCachePostCommit(orgId, published);
    await reply.status(200).send({ success: true, data: published });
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
