/**
 * Platform Administrator permissions. Individually granted (there is no "super admin" role), and the same
 * list is enforced by a CHECK constraint in db/migrations/0005_platform_admin.sql (a test keeps them in sync).
 *
 * Note what is ABSENT: there is no permission to read business revenue, orders, customers, products,
 * inventory or financial reports. Those are reachable only through time-limited, second-administrator-approved
 * exceptional access (spec Part E.5).
 */
export const ADMIN_PERMISSIONS = [
  'admin.invite', // invite new administrators (only with permissions you hold yourself)
  'admin.manage', // disable administrators, change their permissions (only those no more powerful than you)
  'directory.read', // routine directory: owner identity, registration date, status
  'business.suspend', // suspend / reinstate a legal business, with a recorded reason
  'access.request', // request exceptional access to a business's private data
  'access.approve', // approve (never your own) or revoke exceptional access
  'platform_audit.read', // read the platform audit trail
] as const;
export type AdminPermission = (typeof ADMIN_PERMISSIONS)[number];

/** Actions that need a recent second-factor confirmation, mirrored by the database (p_high_impact = true). */
export const HIGH_IMPACT: ReadonlySet<AdminPermission> = new Set<AdminPermission>([
  'admin.invite',
  'admin.manage',
  'business.suspend',
  'access.approve',
]);
