export const ROLES = ['owner', 'admin', 'staff'] as const;
export type Role = (typeof ROLES)[number];

export const PERMISSIONS = [
  'business.view',
  'business.update_legal_identity',
  'members.read',
  'members.invite',
  'members.invite_admin',
  'members.manage_roles',
  'members.remove',
  'storefront.read',
  'storefront.write',
  'audit.read',
] as const;
export type Permission = (typeof PERMISSIONS)[number];

/**
 * Role -> permission matrix, enforced on the backend for every business-scoped route.
 *
 * Per the product spec, employees never automatically gain authority to transfer ownership, change
 * legal identity, change settlement details or billing, or reach other legal entities. Those are
 * owner-only and are simply absent from the admin/staff sets.
 */
const MATRIX: Record<Role, ReadonlySet<Permission>> = {
  owner: new Set(PERMISSIONS),
  admin: new Set<Permission>([
    'business.view',
    'members.read',
    'members.invite',
    'storefront.read',
    'storefront.write',
    'audit.read',
  ]),
  staff: new Set<Permission>(['business.view', 'storefront.read']),
};

export function can(role: Role, permission: Permission): boolean {
  return MATRIX[role].has(permission);
}
