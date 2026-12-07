import type pg from 'pg';
import type { Db } from '../../db/client.js';
import { DbError, forbidden, notFound, pgCode } from '../../platform/errors.js';
import { writeAudit } from '../audit/audit.js';
import { uuidParam } from '../../platform/validation.js';
import { can, type Permission, type Role } from './permissions.js';

export interface Actor {
  userId: string;
  requestId: string;
}

/**
 * The single entry point for every business-scoped operation.
 *
 *  1. Enters the business via elan.enter_business(): the database itself verifies an active
 *     membership. A non-member gets 404 (not 403), so business ids cannot be probed.
 *  2. Checks the role's permission on the backend; a denial is audited and returns 403.
 *  3. Runs fn inside the same transaction, with row-level security confined to that business.
 */
export async function withBusiness<T>(
  db: Db,
  actor: Actor,
  rawBusinessId: unknown,
  permission: Permission,
  fn: (client: pg.PoolClient, ctx: { businessId: string; role: Role }) => Promise<T>,
): Promise<T> {
  const businessId = uuidParam(rawBusinessId, 'business_not_found');
  try {
    const outcome = await db.tx({ userId: actor.userId, businessId }, async (client, { role }) => {
      if (!role) throw new Error('invariant: role missing after entering business');
      if (!can(role, permission)) {
        await writeAudit(client, {
          businessId,
          actorUserId: actor.userId,
          action: 'permission.denied',
          resourceType: 'permission',
          resourceId: permission,
          outcome: 'denied',
          requestId: actor.requestId,
          metadata: { role },
        });
        return { denied: true as const };
      }
      return { denied: false as const, value: await fn(client, { businessId, role }) };
    });
    if (outcome.denied) throw forbidden();
    return outcome.value;
  } catch (err) {
    if (pgCode(err) === DbError.NotAMember) {
      // Recorded globally (business_id NULL): the actor has no standing in that business, so the
      // event must not be attributed to it. Useful for detecting cross-tenant probing.
      await db.tx({ userId: actor.userId }, (client) =>
        writeAudit(client, {
          actorUserId: actor.userId,
          action: 'tenant.access_denied',
          resourceType: 'legal_business',
          resourceId: businessId,
          outcome: 'denied',
          requestId: actor.requestId,
        }),
      );
      throw notFound('business_not_found', 'Business not found');
    }
    throw err;
  }
}
