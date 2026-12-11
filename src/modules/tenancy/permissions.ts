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

/**
 * Actions that need MORE than a valid session: two-factor authentication enabled AND a second factor proven
 * recently (step-up). Spec Part E.2/E.3: "additional verification for sensitive actions". These are the
 * owner-only actions that change who controls a legal business or what it is.
 */
export const SENSITIVE_PERMISSIONS: ReadonlySet<Permission> = new Set<Permission>([
  'business.update_legal_identity',
  'members.manage_roles',
  'members.invite_admin',
  'members.remove',
]);

export interface SecurityState {
  mfaEnabled: boolean;
  /** Seconds since this session last proved a second factor, measured on the database clock. */
  stepUpAgeSeconds: number | null;
  stepUpTtlSeconds: number;
}

export type SensitiveGate = 'mfa_enrollment_required' | 'step_up_required';

export function sensitiveGate(permission: Permission, s: SecurityState): SensitiveGate | null {
  if (!SENSITIVE_PERMISSIONS.has(permission)) return null;
  if (!s.mfaEnabled) return 'mfa_enrollment_required';
  if (s.stepUpAgeSeconds === null || s.stepUpAgeSeconds > s.stepUpTtlSeconds) return 'step_up_required';
  return null;
}
