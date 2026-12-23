import type { FastifyRequest, FastifyReply } from 'fastify';
import type { PrismaClient } from '@/generated/prisma/client';
import { withOrgContextForOrg } from '@/bootstrap/prisma';
import type { IUserRepository } from '../../domain/repositories/IUserRepository';
import type { IRoleRepository } from '../../domain/repositories/IRoleRepository';
import type { ISessionRepository } from '../../domain/repositories/ISessionRepository';
import type { HierarchicalAuthorizationService } from '../../application/services/HierarchicalAuthorizationService';

export interface UsersControllerDeps {
  prisma: PrismaClient;
  userRepository: IUserRepository;
  roleRepository: IRoleRepository;
  sessionRepository: ISessionRepository;
  hierarchicalAuth: HierarchicalAuthorizationService;
}

export class IdentityUsersController {
  constructor(private readonly deps: UsersControllerDeps) {}

  async getMe(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const user = await this.deps.userRepository.findById(request.user.id);
    if (!user) {
      await reply.status(404).send({
        success: false,
        error: { code: 'USER_NOT_FOUND', message: 'User not found.' },
      });
      return;
    }

    const permissions = request.user.organizationId
      ? await this.deps.roleRepository.getPermissionsForUser(user.id, request.user.organizationId)
      : [];

    const orgId = request.user.organizationId;
    const { scopeSummary, assignedDevices } = orgId
      ? await withOrgContextForOrg(this.deps.prisma, orgId, async () => {
          const summary = await this.deps.hierarchicalAuth.getUserScopeSummary(user.id, orgId);
          const assignments = await this.deps.prisma.deviceAssignment.findMany({
            where: { organizationId: orgId, userId: user.id, removedAt: null },
            include: {
              device: {
                select: {
                  id: true,
                  hostname: true,
                  os: true,
                  status: true,
                  agentVersion: true,
                  lastSeenAt: true,
                },
              },
            },
            take: 20,
          });
          return {
            scopeSummary: summary,
            assignedDevices: assignments.map((a) => ({
              id: a.device.id,
              hostname: a.device.hostname,
              os: a.device.os,
              status: a.device.status,
              agentVersion: a.device.agentVersion,
              lastSeenAt: a.device.lastSeenAt.toISOString(),
            })),
          };
        })
      : { scopeSummary: null, assignedDevices: [] };

    await reply.status(200).send({
      success: true,
      data: {
        id: user.id,
        email: user.email,
        firstName: user.firstName,
        lastName: user.lastName,
        isEmailVerified: user.isEmailVerified,
        lastLoginAt: user.lastLoginAt?.toISOString() ?? null,
        organizationId: request.user.organizationId,
        role: request.user.role,
        permissions,
        scopeSummary,
        assignedDevices,
      },
    });
  }

  async getSessions(request: FastifyRequest, reply: FastifyReply): Promise<void> {
    if (!request.user) {
      await reply.status(401).send({
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Not authenticated.' },
      });
      return;
    }

    const sessions = await this.deps.sessionRepository.findActiveByUserId(request.user.id);
    await reply.status(200).send({
      success: true,
      data: {
        sessions: sessions.map((s) => ({
          id: s.id,
          deviceName: s.deviceName,
          deviceType: s.deviceType,
          platform: s.platform,
          browser: s.browser,
          ipAddress: s.ipAddress,
          createdAt: s.createdAt.toISOString(),
          lastActiveAt: s.lastActiveAt.toISOString(),
          expiresAt: s.expiresAt.toISOString(),
          isCurrent: s.id === request.user?.sessionId,
        })),
      },
    });
  }
}
