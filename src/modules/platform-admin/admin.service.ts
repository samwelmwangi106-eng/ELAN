import type pg from 'pg';
import type { Db, TxContext } from '../../db/client.js';
import type { Config } from '../../config.js';
import type { AdminAuthInfo } from '../../http/types.js';
import { AppError, DbError, badRequest, forbidden, pgCode } from '../../platform/errors.js';
import { newToken } from '../../platform/crypto.js';
import { sendSafely, type Mailer } from '../../platform/mailer.js';
import type { Log } from '../identity/account.service.js';
import type { AdminPermission } from './permissions.js';

export interface AdminOpsDeps {
  db: Db;
  config: Config;
  mailer: Mailer;
  log: Log;
}

/**
 * Every privileged operation is a call to a SECURITY DEFINER function that re-checks, inside the database,
 * the administrator's permission, that THIS SESSION has proven a second factor, and (for high-impact actions)
 * that it did so recently. The context below is what lets it do that; the route-level checks are a courtesy
 * that gives friendlier errors, not the security boundary.
 */
function ctx(auth: AdminAuthInfo, config: Config, requestId: string): TxContext {
  return {
    adminId: auth.adminId,
    adminSessionId: auth.sessionId,
    adminFreshMinutes: config.ADMIN_STEP_UP_TTL_MINUTES,
    requestId,
  };
}

export const stepUpRequiredAdmin = () =>
  new AppError(403, 'step_up_required', 'Confirm a two-factor code to perform this action');

function mapError(err: unknown): unknown {
  switch (pgCode(err)) {
    case DbError.AdminPermissionDenied:
      return forbidden();
    case DbError.AdminStepUpRequired:
      return stepUpRequiredAdmin();
    case DbError.AdminInvalidState:
      return badRequest('invalid_request', (err as Error).message);
    case DbError.AdminAccessGrantInvalid:
      return new AppError(403, 'no_valid_access_grant', 'There is no valid, approved, unexpired access grant for this request');
    case '23514': // CHECK violation, e.g. a justification that is too short
    case '22P02': // malformed value
      return badRequest('invalid_request', 'The request is not valid');
    default:
      return err;
  }
}

async function run<T>(db: Db, context: TxContext, fn: (c: pg.PoolClient) => Promise<T>): Promise<T> {
  try {
    return await db.tx(context, fn);
  } catch (err) {
    throw mapError(err);
  }
}

/** `out_owner_email` -> `ownerEmail` */
const camel = (row: Record<string, unknown>) =>
  Object.fromEntries(
    Object.entries(row).map(([k, v]) => [k.replace(/^out_/, '').replace(/_([a-z])/g, (_, ch: string) => ch.toUpperCase()), v]),
  );

// ---------------------------------------------------------------------------
// Routine, privacy-preserving visibility
// ---------------------------------------------------------------------------
export async function directory(
  deps: AdminOpsDeps,
  auth: AdminAuthInfo,
  q: { query?: string | undefined; limit: number; offset: number },
  requestId: string,
) {
  return run(deps.db, ctx(auth, deps.config, requestId), async (c) => {
    const r = await c.query('SELECT * FROM elan.admin_directory($1, $2, $3)', [q.query ?? null, q.limit, q.offset]);
    return r.rows.map(camel);
  });
}

export async function setBusinessStatus(
  deps: AdminOpsDeps,
  auth: AdminAuthInfo,
  businessId: string,
  status: 'active' | 'suspended',
  reason: string,
  requestId: string,
) {
  return run(deps.db, ctx(auth, deps.config, requestId), async (c) => {
    await c.query('SELECT elan.admin_set_business_status($1, $2, $3)', [businessId, status, reason]);
    return { businessId, status };
  });
}

// ---------------------------------------------------------------------------
// Administrators
// ---------------------------------------------------------------------------
export async function inviteAdmin(
  deps: AdminOpsDeps,
  auth: AdminAuthInfo,
  input: { email: string; permissions: AdminPermission[] },
  requestId: string,
) {
  const { token, hash } = newToken();
  const id = await run(deps.db, ctx(auth, deps.config, requestId), async (c) => {
    const r = await c.query<{ id: string }>('SELECT elan.admin_invite($1, $2, $3, make_interval(secs => $4)) AS id', [
      input.email,
      input.permissions,
      hash,
      deps.config.ADMIN_INVITATION_TTL_HOURS * 3600,
    ]);
    return r.rows[0]!.id;
  });
  await sendSafely(
    deps.mailer,
    {
      to: input.email,
      subject: 'You have been invited to administer ELAN',
      text:
        `You have been invited to the ELAN platform administration with these permissions: ${input.permissions.join(', ')}.\n\n` +
        `Accept with this one-time code:\n${token}\n\n${deps.config.APP_BASE_URL}/admin/accept-invitation\n` +
        `It expires in ${deps.config.ADMIN_INVITATION_TTL_HOURS} hours. You will be required to set up two-factor authentication.`,
    },
    deps.log,
  );
  return { id, email: input.email, permissions: input.permissions };
}

export const listAdmins = (deps: AdminOpsDeps, auth: AdminAuthInfo, requestId: string) =>
  run(deps.db, ctx(auth, deps.config, requestId), async (c) => (await c.query('SELECT * FROM elan.admin_list_admins()')).rows.map(camel));

export const setAdminStatus = (deps: AdminOpsDeps, auth: AdminAuthInfo, adminId: string, status: 'active' | 'disabled', requestId: string) =>
  run(deps.db, ctx(auth, deps.config, requestId), async (c) => {
    await c.query('SELECT elan.admin_set_admin_status($1, $2)', [adminId, status]);
    return { adminId, status };
  });

export const setAdminPermissions = (deps: AdminOpsDeps, auth: AdminAuthInfo, adminId: string, permissions: AdminPermission[], requestId: string) =>
  run(deps.db, ctx(auth, deps.config, requestId), async (c) => {
    await c.query('SELECT elan.admin_set_permissions($1, $2)', [adminId, permissions]);
    return { adminId, permissions };
  });

// ---------------------------------------------------------------------------
// Exceptional access
// ---------------------------------------------------------------------------
export async function requestAccess(
  deps: AdminOpsDeps,
  auth: AdminAuthInfo,
  input: { businessId: string; scope: 'read_storefronts' | 'read_audit'; justification: string; minutes: number },
  requestId: string,
) {
  if (input.minutes > deps.config.EXCEPTIONAL_ACCESS_MAX_MINUTES) {
    throw badRequest('invalid_request', `Access can be requested for at most ${deps.config.EXCEPTIONAL_ACCESS_MAX_MINUTES} minutes`);
  }
  return run(deps.db, ctx(auth, deps.config, requestId), async (c) => {
    const r = await c.query<{ id: string }>('SELECT elan.admin_request_access($1, $2, $3, $4) AS id', [
      input.businessId,
      input.scope,
      input.justification,
      input.minutes,
    ]);
    return { id: r.rows[0]!.id };
  });
}

export const approveAccess = (deps: AdminOpsDeps, auth: AdminAuthInfo, grantId: string, requestId: string) =>
  run(deps.db, ctx(auth, deps.config, requestId), async (c) => {
    const r = await c.query<{ expires_at: Date }>('SELECT elan.admin_approve_access($1) AS expires_at', [grantId]);
    return { id: grantId, expiresAt: r.rows[0]!.expires_at };
  });

export const revokeAccess = (deps: AdminOpsDeps, auth: AdminAuthInfo, grantId: string, requestId: string) =>
  run(deps.db, ctx(auth, deps.config, requestId), async (c) => {
    await c.query('SELECT elan.admin_revoke_access($1)', [grantId]);
  });

export const listAccessGrants = (deps: AdminOpsDeps, auth: AdminAuthInfo, requestId: string) =>
  run(deps.db, ctx(auth, deps.config, requestId), async (c) => (await c.query('SELECT * FROM elan.admin_list_access_grants()')).rows.map(camel));

export const readStorefronts = (deps: AdminOpsDeps, auth: AdminAuthInfo, grantId: string, requestId: string) =>
  run(deps.db, ctx(auth, deps.config, requestId), async (c) => (await c.query('SELECT * FROM elan.admin_read_storefronts($1)', [grantId])).rows.map(camel));

export const readBusinessAudit = (deps: AdminOpsDeps, auth: AdminAuthInfo, grantId: string, requestId: string) =>
  run(deps.db, ctx(auth, deps.config, requestId), async (c) => (await c.query('SELECT * FROM elan.admin_read_business_audit($1)', [grantId])).rows.map(camel));

export const platformAuditLog = (deps: AdminOpsDeps, auth: AdminAuthInfo, q: { limit: number; before?: string | undefined }, requestId: string) =>
  run(deps.db, ctx(auth, deps.config, requestId), async (c) => {
    const r = await c.query('SELECT * FROM elan.admin_platform_audit($1, $2)', [q.limit, q.before ?? null]);
    return r.rows.map((row) => ({ ...camel(row), id: String(row.out_id) }));
  });
