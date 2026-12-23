import type { FastifyRequest, FastifyReply } from 'fastify';
import type { PrismaClient } from '@/generated/prisma/client';
import { withOrgContextForOrg } from '@/bootstrap/prisma';
import type { IRoleRepository } from '../../domain/repositories/IRoleRepository';
import type { RedisSessionCache } from '../../infrastructure/services/RedisSessionCache';
import type { HierarchicalAuthorizationService } from '../../application/services/HierarchicalAuthorizationService';

export interface PermissionMiddlewareDeps {
  roleRepository: IRoleRepository;
  sessionCache: RedisSessionCache;
  prisma?: PrismaClient;
  hierarchicalAuth?: HierarchicalAuthorizationService;
}

/**
 * Resolves the target organizationId for authorization checks:
 * prefers an explicit route parameter (`orgId` or `id` when org-scoped),
 * falling back to the caller's JWT `organizationId`.
 */
function resolveTargetOrgId(request: FastifyRequest, orgParamName?: 'orgId' | 'id'): string {
  if (orgParamName) {
    const params = request.params as Record<string, string | undefined> | undefined;
    const paramOrg = params?.[orgParamName];
    if (paramOrg) return paramOrg;
  }
  return request.user?.organizationId ?? '';
}

/**
 * Organization-scope isolation guard.
 *
 * Ensures an authenticated user can ONLY access resources belonging to their
 * own organization (`request.user.organizationId`), unless verified in the DB
 * as a system SUPER_ADMIN.
 */
export function createRequireOrgScope(deps: PermissionMiddlewareDeps) {
  return function requireOrgScope(paramName: 'orgId' | 'id' = 'orgId') {
    return async function checkOrgScope(
      request: FastifyRequest,
      reply: FastifyReply,
    ): Promise<void> {
      if (!request.user) {
        await reply.status(401).send({
          success: false,
          error: { code: 'UNAUTHORIZED', message: 'Authentication is required.' },
        });
        return;
      }

      const params = request.params as Record<string, string | undefined> | undefined;
      const body = request.body as Record<string, unknown> | undefined;
      const targetOrgId =
        params?.[paramName] ??
        (typeof body?.['organizationId'] === 'string' ? body['organizationId'] : undefined);

      if (!targetOrgId) {
        await reply.status(400).send({
          success: false,
          error: { code: 'MISSING_ORGANIZATION_SCOPE', message: 'Organization scope is required.' },
        });
        return;
      }

      if (request.user.organizationId === targetOrgId) {
        return;
      }

      // Only a DB-verified system SUPER_ADMIN may access another organization
      const isSuperAdmin = deps.roleRepository.isSuperAdmin
        ? await deps.roleRepository.isSuperAdmin(request.user.id)
        : false;

      if (!isSuperAdmin) {
        await reply.status(403).send({
          success: false,
          error: {
            code: 'CROSS_TENANT_ACCESS_DENIED',
            message: 'You do not have permission to access resources in this organization.',
          },
        });
      }
    };
  };
}

/**
 * Organization-scoped RBAC permission middleware factory.
 *
 * Checks whether the authenticated user holds `permissionKey` strictly inside
 * the target organization (or is a DB-verified SUPER_ADMIN).
 * Caches permissions in Redis keyed by `(userId, organizationId)`.
 * Fails closed (503) if Redis is unavailable.
 */
export function createRequirePermission(deps: PermissionMiddlewareDeps) {
  return function requirePermission(permissionKey: string, orgParamName?: 'orgId' | 'id') {
    return async function check(request: FastifyRequest, reply: FastifyReply): Promise<void> {
      if (!request.user) {
        await reply.status(401).send({
          success: false,
          error: { code: 'UNAUTHORIZED', message: 'Authentication is required.' },
        });
        return;
      }

      const userId = request.user.id;
      const targetOrgId = resolveTargetOrgId(request, orgParamName);

      if (!targetOrgId) {
        await reply.status(403).send({
          success: false,
          error: {
            code: 'PERMISSION_DENIED',
            message: 'No active organization context for permission verification.',
          },
        });
        return;
      }

      // System SUPER_ADMIN bypass (verified against DB, never blindly from JWT)
      const isSuperAdmin = deps.roleRepository.isSuperAdmin
        ? await deps.roleRepository.isSuperAdmin(userId)
        : false;
      if (isSuperAdmin) {
        return;
      }

      // Prevent checking permissions inside a different organization
      if (request.user.organizationId !== targetOrgId) {
        await reply.status(403).send({
          success: false,
          error: {
            code: 'CROSS_TENANT_ACCESS_DENIED',
            message: 'You do not have permission to access resources in this organization.',
          },
        });
        return;
      }

      // 1. Verify Redis availability (fail-closed 503 if Redis down) and consult org-scoped cache
      let permissions = await deps.sessionCache.getPermissions(userId, targetOrgId);

      // 2. Cache miss — load strictly org-scoped permissions from DB
      if (!permissions) {
        permissions = await deps.roleRepository.getPermissionsForUser(userId, targetOrgId);
        await deps.sessionCache.cachePermissions(userId, targetOrgId, permissions, 1, 300);
      }

      // 3. Helper for exact or wildcard permission match
      const matchKey = (key: string): boolean => {
        if (key === permissionKey) return true;
        if (key.endsWith('.*')) {
          const prefix = key.slice(0, -2);
          return permissionKey.startsWith(`${prefix}.`);
        }
        return false;
      };

      // 4. When HierarchicalAuthorizationService is wired, evaluate authoritative DB state
      //    (prevents 300s stale-role cache window after legacy UserRole revocation — T0G-SEC-004,
      //    enforces user/org/membership active status, explicit DENY overrides, and admits
      //    active SITE/GROUP/DEVICE ALLOW grants to controller-level resource scope enforcement).
      let hasPermission: boolean;
      if (deps.hierarchicalAuth && deps.prisma) {
        const summary = await withOrgContextForOrg(deps.prisma, targetOrgId, () =>
          deps.hierarchicalAuth!.getUserScopeSummary(userId, targetOrgId),
        );
        if (!summary.membershipActive) {
          hasPermission = false;
        } else if (summary.deniedOrgPermissions.some(matchKey)) {
          hasPermission = false;
        } else if (summary.orgPermissions.some(matchKey)) {
          hasPermission = true;
        } else {
          hasPermission = summary.scopedGrants.some(
            (g) => g.effect === 'ALLOW' && g.permissions.some(matchKey),
          );
        }
      } else {
        hasPermission = permissions.some(matchKey);
      }

      if (!hasPermission) {
        await reply.status(403).send({
          success: false,
          error: {
            code: 'PERMISSION_DENIED',
            message: `You do not have the required permission: '${permissionKey}'.`,
          },
        });
      }
    };
  };
}
