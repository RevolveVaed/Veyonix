import type { FastifyInstance } from 'fastify';
import type { OrganizationsController } from './controllers/OrganizationsController';
import type { AuthMiddlewareDeps } from '../../identity/presentation/middlewares/authenticate.middleware';
import { createAuthMiddleware } from '../../identity/presentation/middlewares/authenticate.middleware';
import {
  createRequireOrgScope,
  createRequirePermission,
  type PermissionMiddlewareDeps,
} from '../../identity/presentation/middlewares/requirePermission.middleware';

export interface OrganizationRoutesDeps {
  organizationsController: OrganizationsController;
  authMiddlewareDeps: AuthMiddlewareDeps;
  permissionMiddlewareDeps: PermissionMiddlewareDeps;
}

/**
 * Registers all Organizations API routes onto the Fastify instance.
 *
 * Every route enforces:
 * 1. JWT + fail-closed session verification (`authenticate`)
 * 2. Strict organization boundary isolation (`requireOrgScope`)
 * 3. Organization-scoped RBAC permission check (`requirePermission`)
 */
export async function registerOrganizationRoutes(
  fastify: FastifyInstance,
  deps: OrganizationRoutesDeps,
): Promise<void> {
  const authenticate = createAuthMiddleware(deps.authMiddlewareDeps);
  const requireOrgScope = createRequireOrgScope(deps.permissionMiddlewareDeps);
  const requirePermission = createRequirePermission(deps.permissionMiddlewareDeps);

  fastify.post(
    '/api/v1/organizations',
    {
      preHandler: [authenticate, requirePermission('organizations.manage')],
      schema: { tags: ['Organizations'], summary: 'Create a new organization' },
    },
    (req, reply) => deps.organizationsController.create(req, reply),
  );

  fastify.patch(
    '/api/v1/organizations/:id',
    {
      preHandler: [
        authenticate,
        requireOrgScope('id'),
        requirePermission('organizations.manage', 'id'),
      ],
      schema: { tags: ['Organizations'], summary: 'Update an organization' },
    },
    (req, reply) => deps.organizationsController.update(req as never, reply),
  );

  fastify.post(
    '/api/v1/organizations/:id/invitations',
    {
      preHandler: [authenticate, requireOrgScope('id'), requirePermission('users.write', 'id')],
      schema: {
        tags: ['Organizations'],
        summary: 'Create a single-use registration invitation token for an email address',
      },
    },
    (req, reply) => deps.organizationsController.createInvitation(req as never, reply),
  );

  fastify.post(
    '/api/v1/organizations/members/invite',
    {
      preHandler: [authenticate, requireOrgScope('id'), requirePermission('users.write')],
      schema: {
        tags: ['Organizations'],
        summary: 'Add an existing user to an organization',
      },
    },
    (req, reply) => deps.organizationsController.inviteUser(req, reply),
  );

  fastify.post(
    '/api/v1/organizations/:id/roles/assign',
    {
      preHandler: [authenticate, requireOrgScope('id'), requirePermission('roles.manage', 'id')],
      schema: { tags: ['Organizations'], summary: 'Assign a role to a membership' },
    },
    (req, reply) => deps.organizationsController.assignRole(req as never, reply),
  );

  fastify.get(
    '/api/v1/organizations/:id/members',
    {
      preHandler: [authenticate, requireOrgScope('id'), requirePermission('users.read', 'id')],
      schema: { tags: ['Organizations'], summary: 'List members of an organization' },
    },
    (req, reply) => deps.organizationsController.listMembers(req as never, reply),
  );

  fastify.get(
    '/api/v1/organizations/:id',
    {
      preHandler: [
        authenticate,
        requireOrgScope('id'),
        requirePermission('organizations.read', 'id'),
      ],
      schema: { tags: ['Organizations'], summary: 'Get organization details' },
    },
    (req, reply) => deps.organizationsController.getOrganization(req as never, reply),
  );

  fastify.get(
    '/api/v1/organizations/:id/sites',
    {
      preHandler: [authenticate, requireOrgScope('id'), requirePermission('sites.read', 'id')],
      schema: { tags: ['Organizations'], summary: 'List sites in an organization' },
    },
    (req, reply) => deps.organizationsController.listSites(req as never, reply),
  );

  fastify.post(
    '/api/v1/organizations/:id/sites',
    {
      preHandler: [authenticate, requireOrgScope('id'), requirePermission('sites.manage', 'id')],
      schema: { tags: ['Organizations'], summary: 'Create a site in an organization' },
    },
    (req, reply) => deps.organizationsController.createSite(req as never, reply),
  );

  fastify.get(
    '/api/v1/organizations/:id/groups',
    {
      preHandler: [authenticate, requireOrgScope('id'), requirePermission('groups.read', 'id')],
      schema: { tags: ['Organizations'], summary: 'List device groups in an organization' },
    },
    (req, reply) => deps.organizationsController.listGroups(req as never, reply),
  );

  fastify.post(
    '/api/v1/organizations/:id/groups',
    {
      preHandler: [authenticate, requireOrgScope('id'), requirePermission('groups.manage', 'id')],
      schema: { tags: ['Organizations'], summary: 'Create a device group in an organization' },
    },
    (req, reply) => deps.organizationsController.createGroup(req as never, reply),
  );

  fastify.get(
    '/api/v1/organizations/:id/roles',
    {
      preHandler: [authenticate, requireOrgScope('id'), requirePermission('roles.read', 'id')],
      schema: { tags: ['Organizations'], summary: 'List available RBAC roles and permissions' },
    },
    (req, reply) => deps.organizationsController.listRoles(req as never, reply),
  );

  fastify.get(
    '/api/v1/organizations/:id/scoped-roles',
    {
      preHandler: [authenticate, requireOrgScope('id'), requirePermission('roles.read', 'id')],
      schema: { tags: ['Organizations'], summary: 'List hierarchical scoped role assignments' },
    },
    (req, reply) => deps.organizationsController.listScopedRoles(req as never, reply),
  );

  fastify.post(
    '/api/v1/organizations/:id/scoped-roles',
    {
      preHandler: [authenticate, requireOrgScope('id'), requirePermission('roles.manage', 'id')],
      schema: {
        tags: ['Organizations'],
        summary: 'Assign a hierarchical scoped role (ORGANIZATION/SITE/GROUP/DEVICE)',
      },
    },
    (req, reply) => deps.organizationsController.assignScopedRole(req as never, reply),
  );

  fastify.delete(
    '/api/v1/organizations/:id/scoped-roles/:assignmentId',
    {
      preHandler: [authenticate, requireOrgScope('id'), requirePermission('roles.manage', 'id')],
      schema: { tags: ['Organizations'], summary: 'Revoke a hierarchical scoped role assignment' },
    },
    (req, reply) => deps.organizationsController.revokeScopedRole(req as never, reply),
  );

  fastify.get(
    '/api/v1/organizations/:id/audit-logs',
    {
      preHandler: [authenticate, requireOrgScope('id'), requirePermission('audit.read', 'id')],
      schema: { tags: ['Organizations'], summary: 'List organization audit logs' },
    },
    (req, reply) => deps.organizationsController.listAuditLogs(req as never, reply),
  );

  fastify.get(
    '/api/v1/organizations/:id/dashboard-stats',
    {
      preHandler: [
        authenticate,
        requireOrgScope('id'),
        requirePermission('organizations.read', 'id'),
      ],
      schema: {
        tags: ['Organizations'],
        summary: 'Get real-time dashboard statistics for an organization',
      },
    },
    (req, reply) => deps.organizationsController.getDashboardStats(req as never, reply),
  );
}
