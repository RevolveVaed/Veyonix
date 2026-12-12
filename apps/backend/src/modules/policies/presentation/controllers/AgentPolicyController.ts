import type { FastifyRequest, FastifyReply } from 'fastify';
import type { CompiledPolicy } from '@/generated/prisma/client';
import type { RedisPolicyCache } from '../../infrastructure/redis/RedisPolicyCache';
import type { PrismaCompiledPolicyRepository } from '../../infrastructure/prisma/PrismaCompiledPolicyRepository';

export interface AgentPolicyControllerDeps {
  redisPolicyCache: RedisPolicyCache;
  compiledPolicyRepository: PrismaCompiledPolicyRepository;
}

export class AgentPolicyController {
  constructor(private readonly deps: AgentPolicyControllerDeps) {}

  async fetchPolicy(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    const deviceId = request.deviceId ?? request.device?.id;

    if (!deviceId) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Device authentication required.' },
      });
      return;
    }

    let policy: CompiledPolicy | null = null;
    try {
      policy = await this.deps.redisPolicyCache.getCompiledPolicy(deviceId);
    } catch {
      // Cache read failure degrades safely to PostgreSQL source of truth
      policy = null;
    }

    if (!policy) {
      policy = await this.deps.compiledPolicyRepository.findByDeviceId(deviceId);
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

    const etag = `"${policy.policyHash}"`;
    const ifNoneMatch = request.headers['if-none-match'];
    const normalizedClientHash =
      typeof ifNoneMatch === 'string'
        ? ifNoneMatch.replace(/^W\//, '').replace(/^"|"$/g, '')
        : null;

    void reply.header('ETag', etag);

    if (normalizedClientHash && normalizedClientHash === policy.policyHash) {
      await reply.status(304).send();
      return;
    }

    await reply.status(200).send({
      success: true,
      data: {
        id: policy.id,
        deviceId: policy.deviceId,
        version: policy.version,
        policyHash: policy.policyHash,
        configuration: policy.configuration,
        compiledAt:
          policy.compiledAt instanceof Date ? policy.compiledAt.toISOString() : policy.compiledAt,
      },
    });
  }
}
