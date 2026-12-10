import type { FastifyRequest, FastifyReply } from 'fastify';
import type { IUserRepository } from '../../domain/repositories/IUserRepository';
import type { IRoleRepository } from '../../domain/repositories/IRoleRepository';
import type { ISessionRepository } from '../../domain/repositories/ISessionRepository';

export interface UsersControllerDeps {
  userRepository: IUserRepository;
  roleRepository: IRoleRepository;
  sessionRepository: ISessionRepository;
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
