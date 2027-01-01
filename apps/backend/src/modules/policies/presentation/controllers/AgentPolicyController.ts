import type { FastifyRequest, FastifyReply } from 'fastify';
import type { CompiledPolicy, PrismaClient } from '@/generated/prisma/client';
import { withDeviceContext } from '@/bootstrap/prisma';
import { AppError } from '@shared/errors/AppError';
import type { RedisPolicyCache } from '../../infrastructure/redis/RedisPolicyCache';
import type { PrismaCompiledPolicyRepository } from '../../infrastructure/prisma/PrismaCompiledPolicyRepository';
import {
  PolicySigningUnavailableError,
  type PolicySigningService,
} from '../../infrastructure/crypto/PolicySigningService';
import { computePolicyConfigurationHash } from '../../infrastructure/crypto/PolicyEnvelopeCrypto';
import { createRequestSigningSignal } from '../../infrastructure/crypto/request-abort-signal';
import type {
  CompiledPolicyRollbackMetadata,
  PolicyRollbackAuthorization,
} from '@veyonix/shared-types';

function extractWireRollbackAuthorization(raw: unknown): PolicyRollbackAuthorization | undefined {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined;
  const meta = raw as Partial<CompiledPolicyRollbackMetadata>;
  if (
    typeof meta.targetPolicyVersion === 'number' &&
    Number.isSafeInteger(meta.targetPolicyVersion) &&
    meta.targetPolicyVersion >= 0 &&
    typeof meta.reason === 'string' &&
    meta.reason.trim().length > 0
  ) {
    return {
      targetPolicyVersion: meta.targetPolicyVersion,
      reason: meta.reason.trim(),
    };
  }
  return undefined;
}

export interface AgentPolicyControllerDeps {
  prisma: PrismaClient;
  redisPolicyCache: RedisPolicyCache;
  compiledPolicyRepository: PrismaCompiledPolicyRepository;
  policySigningService: PolicySigningService;
}

export class AgentPolicyController {
  constructor(private readonly deps: AgentPolicyControllerDeps) {}

  async fetchPolicy(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    const device = request.device;
    const deviceId = device?.id ?? request.deviceId;

    if (!device || !deviceId) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Device authentication required.' },
      });
      return;
    }

    // Fail closed immediately if policy signing is unavailable — never emit unsigned policy
    if (!this.deps.policySigningService.isAvailable()) {
      throw new PolicySigningUnavailableError();
    }

    let policy: CompiledPolicy | null = null;
    try {
      policy = await this.deps.redisPolicyCache.getCompiledPolicy(deviceId, device.organizationId);
    } catch {
      // Cache read failure degrades safely to PostgreSQL source of truth
      policy = null;
    }

    if (!policy) {
      policy = await withDeviceContext(
        this.deps.prisma,
        {
          tenantId: device.tenantId,
          organizationId: device.organizationId,
          deviceId,
        },
        () => this.deps.compiledPolicyRepository.findByDeviceId(deviceId),
      );
      if (policy) {
        try {
          await this.deps.redisPolicyCache.setCompiledPolicy(deviceId, policy);
        } catch {
          // Best-effort cache warm
        }
      }
    }

    if (!policy) {
      await reply.status(404).send({
        success: false,
        error: {
          code: 'NO_COMPILED_POLICY',
          message: 'No compiled policy exists for this device yet.',
        },
      });
      return;
    }

    if (policy.organizationId && policy.organizationId !== device.organizationId) {
      throw new AppError({
        code: 'CROSS_TENANT_POLICY_MISMATCH',
        message: 'Compiled policy does not belong to the authenticated device organization.',
        statusCode: 403,
      });
    }

    const configuration = (policy.configuration ?? {}) as Record<string, unknown>;
    const canonicalHash = computePolicyConfigurationHash(configuration);
    const etag = `"${canonicalHash}"`;
    const ifNoneMatch = request.headers['if-none-match'];
    const normalizedClientHash =
      typeof ifNoneMatch === 'string'
        ? ifNoneMatch.replace(/^W\//, '').replace(/^"|"$/g, '')
        : null;

    void reply.header('ETag', etag);

    if (normalizedClientHash && normalizedClientHash === canonicalHash) {
      await reply.status(304).send();
      return;
    }

    const compiledAtIso =
      policy.compiledAt instanceof Date
        ? policy.compiledAt.toISOString()
        : new Date(policy.compiledAt).toISOString();

    const effectivePolicyVersion = policy.effectivePolicyVersion ?? policy.version;
    const rollbackAuth = extractWireRollbackAuthorization(policy.rollbackMetadata);

    const signingSignal = createRequestSigningSignal(request, reply);
    let envelope: Awaited<ReturnType<PolicySigningService['signDevicePolicy']>>['envelope'];
    let policyHash: string;
    try {
      const signed = await this.deps.policySigningService.signDevicePolicy(
        {
          policyId: policy.id,
          policyVersion: effectivePolicyVersion,
          sequence: policy.version,
          organizationId: device.organizationId,
          deviceId,
          configuration,
          compiledAt: compiledAtIso,
          ...(rollbackAuth ? { rollback: rollbackAuth } : {}),
        },
        {
          signal: signingSignal.signal,
          correlationId: signingSignal.correlationId,
        },
      );
      envelope = signed.envelope;
      policyHash = signed.policyHash;
    } finally {
      signingSignal.cleanup();
    }

    await reply.status(200).send({
      success: true,
      data: {
        id: policy.id,
        deviceId: policy.deviceId,
        version: effectivePolicyVersion,
        sequence: policy.version,
        policyHash,
        configuration,
        compiledAt: compiledAtIso,
        ...(rollbackAuth ? { rollback: rollbackAuth } : {}),
        envelope,
      },
    });
  }
}
