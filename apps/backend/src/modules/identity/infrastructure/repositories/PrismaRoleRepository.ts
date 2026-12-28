import type { PrismaClient } from '@/generated/prisma/client';
import type { IRoleRepository, UserRoleSummary } from '../../domain/repositories/IRoleRepository';
import { RoleEntity } from '../../domain/entities/Role.entity';
import { PermissionEntity } from '../../domain/entities/Permission.entity';

type PrismaRoleWithPermissions = {
  id: string;
  organizationId: string | null;
  name: string;
  description: string | null;
  isSystem: boolean;
  isDefault: boolean;
  priority: number;
  version: number;
  createdAt: Date;
  updatedAt: Date;
  deletedAt: Date | null;
  permissions: Array<{
    permission: {
      id: string;
      key: string;
      description: string | null;
      createdAt: Date;
    };
  }>;
};

export class PrismaRoleRepository implements IRoleRepository {
  constructor(private readonly prisma: PrismaClient) {}

  private toDomain(record: PrismaRoleWithPermissions): RoleEntity {
    return RoleEntity.reconstitute({
      id: record.id,
      organizationId: record.organizationId,
      name: record.name,
      description: record.description,
      isSystem: record.isSystem,
      isDefault: record.isDefault,
      priority: record.priority,
      version: record.version,
      permissions: record.permissions.map((rp) =>
        PermissionEntity.reconstitute({
          id: rp.permission.id,
          key: rp.permission.key,
          description: rp.permission.description,
          createdAt: rp.permission.createdAt,
        }),
      ),
      createdAt: record.createdAt,
      updatedAt: record.updatedAt,
      deletedAt: record.deletedAt,
    });
  }

  private readonly includePermissions = {
    permissions: {
      include: { permission: true },
    },
  } as const;

  async findById(id: string): Promise<RoleEntity | null> {
    const record = await this.prisma.role.findFirst({
      where: { id, deletedAt: null },
      include: this.includePermissions,
    });
    return record ? this.toDomain(record) : null;
  }

  async findByName(name: string, organizationId?: string | null): Promise<RoleEntity | null> {
    const record = await this.prisma.role.findFirst({
      where: {
        name,
        organizationId: organizationId ?? null,
        deletedAt: null,
      },
      include: this.includePermissions,
    });
    return record ? this.toDomain(record) : null;
  }

  async findDefaultForOrganization(organizationId: string): Promise<RoleEntity | null> {
    const record = await this.prisma.role.findFirst({
      where: { organizationId, isDefault: true, deletedAt: null },
      include: this.includePermissions,
      orderBy: { priority: 'desc' },
    });
    return record ? this.toDomain(record) : null;
  }

  async findSystemRole(name: string): Promise<RoleEntity | null> {
    const record = await this.prisma.role.findFirst({
      where: { name, isSystem: true, organizationId: null, deletedAt: null },
      include: this.includePermissions,
    });
    return record ? this.toDomain(record) : null;
  }

  /**
   * Returns permission keys strictly scoped to the specified organization.
   * When organizationId is omitted (legacy call sites), returns empty array
   * rather than aggregating permissions across unrelated organizations.
   */
  async getPermissionsForUser(userId: string, organizationId?: string): Promise<string[]> {
    if (!organizationId) {
      return [];
    }

    const memberships = await this.prisma.organizationMembership.findMany({
      where: { userId, organizationId, isActive: true },
      include: {
        roles: {
          include: {
            role: {
              include: {
                permissions: { include: { permission: true } },
              },
            },
          },
        },
      },
    });

    const permissionKeys = new Set<string>();
    for (const membership of memberships) {
      for (const userRole of membership.roles) {
        if (userRole.role.deletedAt) continue;
        for (const rp of userRole.role.permissions) {
          permissionKeys.add(rp.permission.key);
        }
      }
    }
    return Array.from(permissionKeys);
  }

  async getRolesForUserInOrganization(
    userId: string,
    organizationId: string,
  ): Promise<UserRoleSummary[]> {
    const membership = await this.prisma.organizationMembership.findFirst({
      where: { userId, organizationId, isActive: true },
      include: {
        roles: {
          include: {
            role: {
              select: { id: true, name: true, priority: true, isSystem: true, deletedAt: true },
            },
          },
        },
      },
    });

    if (!membership) return [];

    return membership.roles
      .filter((ur) => ur.role.deletedAt === null)
      .map((ur) => ({
        id: ur.role.id,
        name: ur.role.name,
        priority: ur.role.priority,
        isSystem: ur.role.isSystem,
      }))
      .sort((a, b) => b.priority - a.priority);
  }

  async isSuperAdmin(userId: string): Promise<boolean> {
    const match = await this.prisma.userRole.findFirst({
      where: {
        membership: { userId, isActive: true },
        role: { name: 'SUPER_ADMIN', isSystem: true, deletedAt: null },
      },
      select: { roleId: true },
    });
    return match !== null;
  }
}
