import 'dotenv/config';
import pg from 'pg';
import { PrismaPg } from '@prisma/adapter-pg';
import {
  PrismaClient,
  OrganizationType,
  ProductEdition,
  IdentityAuditAction,
  AuditSource,
  AuditSeverity,
} from '../src/generated/prisma/client';
import * as argon2 from 'argon2';

const databaseUrl = process.env['DATABASE_URL'];
if (!databaseUrl) {
  throw new Error('DATABASE_URL is required to run prisma/seed.ts');
}
const pool = new pg.Pool({ connectionString: databaseUrl });
const prisma = new PrismaClient({ adapter: new PrismaPg(pool) });

async function ensureSystemRole(input: {
  name: string;
  description: string;
  isDefault: boolean;
  priority: number;
}) {
  const existing = await prisma.role.findFirst({
    where: { name: input.name, organizationId: null },
  });
  if (existing) {
    return prisma.role.update({
      where: { id: existing.id },
      data: {
        description: input.description,
        isSystem: true,
        isDefault: input.isDefault,
        priority: input.priority,
      },
    });
  }
  return prisma.role.create({
    data: {
      name: input.name,
      description: input.description,
      isSystem: true,
      isDefault: input.isDefault,
      priority: input.priority,
      organizationId: null,
    },
  });
}

async function main() {
  console.log('🌱 Starting Veyonix database seed...');

  const adminEmail = process.env['SEED_ADMIN_EMAIL'] ?? 'admin@veyonix.com';
  const adminPassword = process.env['SEED_ADMIN_PASSWORD'] ?? 'VeyonixAdmin!2026';
  if (process.env['NODE_ENV'] === 'production' && !process.env['SEED_ADMIN_PASSWORD']) {
    throw new Error('SEED_ADMIN_PASSWORD must be explicitly configured in production.');
  }

  // 1. Create Base Tenants & Sample Organizations (Enterprise + Education)
  const enterpriseTenantSlug = process.env['SEED_ENTERPRISE_TENANT_SLUG'] ?? 'veyonix-system';
  const enterpriseOrgSlug = process.env['SEED_ENTERPRISE_ORG_SLUG'] ?? 'veyonix-hq';
  const educationTenantSlug =
    process.env['SEED_EDUCATION_TENANT_SLUG'] ?? 'veyonix-education-sample';
  const educationOrgSlug = process.env['SEED_EDUCATION_ORG_SLUG'] ?? 'veyonix-academy';

  const enterpriseTenant = await prisma.tenant.upsert({
    where: { slug: enterpriseTenantSlug },
    update: {},
    create: {
      name: 'Veyonix System',
      slug: enterpriseTenantSlug,
    },
  });

  const enterpriseOrg = await prisma.organization.upsert({
    where: { slug: enterpriseOrgSlug },
    update: { productEdition: ProductEdition.ENTERPRISE },
    create: {
      tenantId: enterpriseTenant.id,
      name: 'Veyonix HQ',
      slug: enterpriseOrgSlug,
      type: OrganizationType.ENTERPRISE,
      productEdition: ProductEdition.ENTERPRISE,
    },
  });
  console.log(
    `✅ Seeded ENTERPRISE Organization: ${enterpriseOrg.name} (${enterpriseOrg.productEdition})`,
  );

  const educationTenant = await prisma.tenant.upsert({
    where: { slug: educationTenantSlug },
    update: {},
    create: {
      name: 'Veyonix Education Sample',
      slug: educationTenantSlug,
    },
  });

  const educationOrg = await prisma.organization.upsert({
    where: { slug: educationOrgSlug },
    update: { productEdition: ProductEdition.EDUCATION },
    create: {
      tenantId: educationTenant.id,
      name: 'Veyonix Academy',
      slug: educationOrgSlug,
      type: OrganizationType.SCHOOL,
      productEdition: ProductEdition.EDUCATION,
    },
  });
  console.log(
    `✅ Seeded EDUCATION Organization: ${educationOrg.name} (${educationOrg.productEdition})`,
  );

  // 2. Define System Permissions
  const permissionDefs = [
    { key: 'users.read', description: 'Can read user profiles within the organization' },
    { key: 'users.write', description: 'Can invite and manage users within the organization' },
    { key: 'users.delete', description: 'Can deactivate or remove users within the organization' },
    { key: 'roles.read', description: 'Can view roles' },
    { key: 'roles.manage', description: 'Can assign roles within the organization' },
    { key: 'organizations.read', description: 'Can view organization details and dashboard stats' },
    { key: 'organizations.manage', description: 'Can manage organization settings' },
    { key: 'devices.read', description: 'Can view devices within the organization' },
    { key: 'devices.manage', description: 'Can enroll, assign, and revoke devices' },
    { key: 'policies.read', description: 'Can view organization policies' },
    { key: 'policies.manage', description: 'Can create, update, assign, and delete policies' },
    { key: 'analytics.read', description: 'Can view device telemetry and activity analytics' },
    { key: 'audit.read', description: 'Can view organization audit logs' },
  ];

  const permissionMap = new Map<string, string>();
  for (const p of permissionDefs) {
    const perm = await prisma.permission.upsert({
      where: { key: p.key },
      update: { description: p.description },
      create: p,
    });
    permissionMap.set(perm.key, perm.id);
  }
  console.log(`✅ Upserted ${permissionDefs.length} system permissions`);

  // 3. Create System Roles (least privilege by default — MEMBER is default, NEVER admin)
  const superAdminRole = await ensureSystemRole({
    name: 'SUPER_ADMIN',
    description: 'Platform-wide super administrator with unrestricted access',
    isDefault: false,
    priority: 1000,
  });

  const orgAdminRole = await ensureSystemRole({
    name: 'ORG_ADMIN',
    description: 'Organization administrator with full control within their organization',
    isDefault: false,
    priority: 800,
  });

  const memberRole = await ensureSystemRole({
    name: 'MEMBER',
    description: 'Standard organization member with read-only visibility',
    isDefault: true,
    priority: 100,
  });

  const studentRole = await ensureSystemRole({
    name: 'STUDENT',
    description: 'Managed education endpoint student role with minimal access',
    isDefault: false,
    priority: 50,
  });

  // Ensure legacy TENANT_ADMIN is never marked as isDefault
  await prisma.role.updateMany({
    where: { name: 'TENANT_ADMIN', organizationId: null },
    data: { isDefault: false },
  });

  const rolePermissions: Array<{ roleId: string; keys: string[] }> = [
    { roleId: superAdminRole.id, keys: permissionDefs.map((p) => p.key) },
    { roleId: orgAdminRole.id, keys: permissionDefs.map((p) => p.key) },
    {
      roleId: memberRole.id,
      keys: ['organizations.read', 'devices.read', 'policies.read', 'analytics.read'],
    },
    { roleId: studentRole.id, keys: [] },
  ];

  for (const mapping of rolePermissions) {
    for (const key of mapping.keys) {
      const permissionId = permissionMap.get(key);
      if (!permissionId) continue;
      await prisma.rolePermission.upsert({
        where: { roleId_permissionId: { roleId: mapping.roleId, permissionId } },
        update: {},
        create: { roleId: mapping.roleId, permissionId },
      });
    }
  }
  console.log('✅ Upserted system roles and permission mappings');

  // 4. Create Initial Platform Admin User
  const hashedPassword = await argon2.hash(adminPassword, {
    type: argon2.argon2id,
    memoryCost: 65536,
    timeCost: 3,
    parallelism: 4,
  });

  const admin = await prisma.user.upsert({
    where: { normalizedEmail: adminEmail.toLowerCase() },
    update: {},
    create: {
      email: adminEmail,
      normalizedEmail: adminEmail.toLowerCase(),
      firstName: 'System',
      lastName: 'Administrator',
      passwordHash: hashedPassword,
      isActive: true,
      isEmailVerified: true,
    },
  });
  console.log(`✅ Upserted Admin User: ${admin.email}`);

  const membership = await prisma.organizationMembership.upsert({
    where: { userId_organizationId: { userId: admin.id, organizationId: enterpriseOrg.id } },
    update: {},
    create: {
      userId: admin.id,
      organizationId: enterpriseOrg.id,
    },
  });

  await prisma.userRole.upsert({
    where: { membershipId_roleId: { membershipId: membership.id, roleId: superAdminRole.id } },
    update: {},
    create: {
      membershipId: membership.id,
      roleId: superAdminRole.id,
    },
  });

  await prisma.auditLog.create({
    data: {
      action: IdentityAuditAction.USER_CREATED,
      source: AuditSource.SYSTEM,
      severity: AuditSeverity.INFO,
      actorId: admin.id,
      targetId: admin.id,
      organizationId: enterpriseOrg.id,
      details: { message: 'System bootstrap seed completed' },
    },
  });

  console.log('✅ Seeding completed successfully!');
}

main()
  .catch((e) => {
    console.error(e);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
    await pool.end();
  });
