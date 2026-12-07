import type pg from 'pg';
import type { Db } from '../../db/client.js';
import type { Config } from '../../config.js';
import { DbError, conflict, notFound, pgCode, badRequest } from '../../platform/errors.js';
import { newToken, hashToken } from '../../platform/crypto.js';
import type { Mailer } from '../../platform/mailer.js';
import { writeAudit } from '../audit/audit.js';
import { withBusiness, type Actor } from './context.js';

export interface BusinessView {
  id: string;
  legalName: string;
  tradingName: string | null;
  countryCode: string;
  status: string;
  role?: string;
}

const toBusiness = (r: Record<string, unknown>, role?: string): BusinessView => ({
  id: r.id as string,
  legalName: r.legal_name as string,
  tradingName: (r.trading_name as string | null) ?? null,
  countryCode: (r.country_code as string).trim(),
  status: r.status as string,
  ...(role ? { role } : {}),
});

export async function createBusiness(
  db: Db,
  actor: Actor,
  input: { legalName: string; tradingName?: string | undefined; countryCode: string },
): Promise<BusinessView> {
  return db.tx({ userId: actor.userId }, async (c) => {
    const r = await c.query<{ id: string }>('SELECT elan.create_business($1, $2, $3) AS id', [
      input.legalName,
      input.tradingName ?? null,
      input.countryCode,
    ]);
    const b = await c.query('SELECT * FROM legal_businesses WHERE id = $1', [r.rows[0]!.id]);
    return toBusiness(b.rows[0]!, 'owner');
  });
}

export async function listMyBusinesses(db: Db, actor: Actor): Promise<BusinessView[]> {
  return db.tx({ userId: actor.userId }, async (c) => {
    const r = await c.query(
      `SELECT b.*, m.role FROM memberships m JOIN legal_businesses b ON b.id = m.business_id
        WHERE m.user_id = $1 AND m.status = 'active' AND b.status = 'active' ORDER BY b.legal_name`,
      [actor.userId],
    );
    return r.rows.map((row) => toBusiness(row, row.role as string));
  });
}

export function getBusiness(db: Db, actor: Actor, businessId: unknown): Promise<BusinessView> {
  return withBusiness(db, actor, businessId, 'business.view', async (c, ctx) => {
    const r = await c.query('SELECT * FROM legal_businesses WHERE id = $1', [ctx.businessId]);
    if (!r.rows[0]) throw notFound('business_not_found', 'Business not found');
    return toBusiness(r.rows[0], ctx.role);
  });
}

export function updateBusiness(
  db: Db,
  actor: Actor,
  businessId: unknown,
  patch: { legalName?: string | undefined; tradingName?: string | null | undefined },
): Promise<BusinessView> {
  return withBusiness(db, actor, businessId, 'business.update_legal_identity', async (c, ctx) => {
    const sets: string[] = [];
    const params: unknown[] = [ctx.businessId];
    if (patch.legalName !== undefined) {
      params.push(patch.legalName);
      sets.push(`legal_name = $${params.length}`);
    }
    if (patch.tradingName !== undefined) {
      params.push(patch.tradingName);
      sets.push(`trading_name = $${params.length}`);
    }
    const r = await c.query(`UPDATE legal_businesses SET ${sets.join(', ')} WHERE id = $1 RETURNING *`, params);
    await writeAudit(c, {
      businessId: ctx.businessId,
      actorUserId: actor.userId,
      action: 'business.update',
      resourceType: 'legal_business',
      resourceId: ctx.businessId,
      outcome: 'success',
      requestId: actor.requestId,
      metadata: { fields: Object.keys(patch).filter((k) => patch[k as keyof typeof patch] !== undefined) },
    });
    return toBusiness(r.rows[0]!, ctx.role);
  });
}

// ---------------------------------------------------------------------------
// Members
// ---------------------------------------------------------------------------
export interface MemberView {
  userId: string;
  email: string;
  fullName: string;
  role: string;
  joinedAt: Date;
}

export function listMembers(db: Db, actor: Actor, businessId: unknown): Promise<MemberView[]> {
  return withBusiness(db, actor, businessId, 'members.read', async (c, ctx) => {
    const r = await c.query(
      `SELECT m.user_id, u.email, u.full_name, m.role, m.created_at
         FROM memberships m JOIN users u ON u.id = m.user_id
        WHERE m.business_id = $1 AND m.status = 'active' ORDER BY m.created_at`,
      [ctx.businessId],
    );
    return r.rows.map((m) => ({
      userId: m.user_id,
      email: m.email,
      fullName: m.full_name,
      role: m.role,
      joinedAt: m.created_at,
    }));
  });
}

export function changeMemberRole(
  db: Db,
  actor: Actor,
  businessId: unknown,
  targetUserId: string,
  role: 'admin' | 'staff',
): Promise<{ userId: string; role: string }> {
  return withBusiness(db, actor, businessId, 'members.manage_roles', async (c, ctx) => {
    const target = await findActiveMember(c, ctx.businessId, targetUserId);
    if (target.role === 'owner') throw conflict('owner_immutable', 'The owner role cannot be changed');
    await c.query('UPDATE memberships SET role = $3 WHERE business_id = $1 AND user_id = $2', [
      ctx.businessId,
      targetUserId,
      role,
    ]);
    await writeAudit(c, {
      businessId: ctx.businessId,
      actorUserId: actor.userId,
      action: 'member.role_change',
      resourceType: 'membership',
      resourceId: targetUserId,
      outcome: 'success',
      requestId: actor.requestId,
      metadata: { from: target.role, to: role },
    });
    return { userId: targetUserId, role };
  });
}

export function removeMember(db: Db, actor: Actor, businessId: unknown, targetUserId: string): Promise<void> {
  return withBusiness(db, actor, businessId, 'members.remove', async (c, ctx) => {
    const target = await findActiveMember(c, ctx.businessId, targetUserId);
    if (target.role === 'owner') throw conflict('owner_immutable', 'The owner cannot be removed');
    await c.query("UPDATE memberships SET status = 'removed' WHERE business_id = $1 AND user_id = $2", [
      ctx.businessId,
      targetUserId,
    ]);
    await writeAudit(c, {
      businessId: ctx.businessId,
      actorUserId: actor.userId,
      action: 'member.remove',
      resourceType: 'membership',
      resourceId: targetUserId,
      outcome: 'success',
      requestId: actor.requestId,
      metadata: { role: target.role },
    });
  });
}

async function findActiveMember(c: pg.PoolClient, businessId: string, userId: string): Promise<{ role: string }> {
  const r = await c.query<{ role: string }>(
    "SELECT role FROM memberships WHERE business_id = $1 AND user_id = $2 AND status = 'active'",
    [businessId, userId],
  );
  if (!r.rows[0]) throw notFound('member_not_found', 'Member not found');
  return r.rows[0];
}

// ---------------------------------------------------------------------------
// Invitations
// ---------------------------------------------------------------------------
export async function inviteMember(
  db: Db,
  config: Config,
  mailer: Mailer,
  actor: Actor,
  businessId: unknown,
  input: { email: string; role: 'admin' | 'staff' },
): Promise<{ id: string; email: string; role: string; expiresAt: Date }> {
  // Inviting an admin is itself a more sensitive permission than inviting staff.
  const permission = input.role === 'admin' ? 'members.invite_admin' : 'members.invite';
  const { token, hash } = newToken();

  const { invitation, businessName } = await withBusiness(db, actor, businessId, permission, async (c, ctx) => {
    const existing = await c.query(
      `SELECT 1 FROM memberships m JOIN users u ON u.id = m.user_id
        WHERE m.business_id = $1 AND m.status = 'active' AND u.email = $2`,
      [ctx.businessId, input.email],
    );
    if (existing.rowCount) throw conflict('already_member', 'This person is already a member of the business');

    const r = await c.query<{ id: string; expires_at: Date }>(
      `INSERT INTO invitations (business_id, email, role, token_hash, invited_by, expires_at)
       VALUES ($1, $2, $3, $4, $5, now() + make_interval(days => $6))
       RETURNING id, expires_at`,
      [ctx.businessId, input.email, input.role, hash, actor.userId, config.INVITATION_TTL_DAYS],
    );
    const b = await c.query<{ legal_name: string }>('SELECT legal_name FROM legal_businesses WHERE id = $1', [
      ctx.businessId,
    ]);
    await writeAudit(c, {
      businessId: ctx.businessId,
      actorUserId: actor.userId,
      action: 'invitation.create',
      resourceType: 'invitation',
      resourceId: r.rows[0]!.id,
      outcome: 'success',
      requestId: actor.requestId,
      metadata: { role: input.role },
    });
    return { invitation: r.rows[0]!, businessName: b.rows[0]!.legal_name };
  });

  // Sent after commit. The raw token exists only in this email; the database holds its hash.
  await mailer.send({
    to: input.email,
    subject: `You have been invited to join ${businessName} on ELAN`,
    text:
      `You have been invited to join ${businessName} as ${input.role}.\n\n` +
      `Sign in (or register with this email address), then accept the invitation with this code:\n${token}\n\n` +
      `${config.APP_BASE_URL}/accept-invitation\nThis invitation expires in ${config.INVITATION_TTL_DAYS} days.`,
  });

  return { id: invitation.id, email: input.email, role: input.role, expiresAt: invitation.expires_at };
}

export async function acceptInvitation(
  db: Db,
  actor: Actor,
  token: string,
): Promise<{ businessId: string; role: string }> {
  try {
    return await db.tx({ userId: actor.userId }, async (c) => {
      const r = await c.query<{ out_business_id: string; out_role: string }>(
        'SELECT * FROM elan.accept_invitation($1)',
        [hashToken(token)],
      );
      return { businessId: r.rows[0]!.out_business_id, role: r.rows[0]!.out_role };
    });
  } catch (err) {
    if (pgCode(err) === DbError.InvalidInvitation) {
      // One generic error for unknown / expired / used / revoked / wrong-recipient.
      throw badRequest('invalid_invitation', 'This invitation is invalid or has expired');
    }
    throw err;
  }
}

// ---------------------------------------------------------------------------
// Audit log
// ---------------------------------------------------------------------------
export function listAuditEvents(
  db: Db,
  actor: Actor,
  businessId: unknown,
  opts: { limit: number; before?: string | undefined },
) {
  return withBusiness(db, actor, businessId, 'audit.read', async (c, ctx) => {
    const params: unknown[] = [ctx.businessId, opts.limit];
    let cursor = '';
    if (opts.before) {
      params.push(opts.before);
      cursor = `AND id < $${params.length}`;
    }
    const r = await c.query(
      `SELECT id, occurred_at, actor_user_id, action, resource_type, resource_id, outcome, request_id, metadata
         FROM audit_events WHERE business_id = $1 ${cursor} ORDER BY id DESC LIMIT $2`,
      params,
    );
    return r.rows.map((e) => ({
      id: String(e.id),
      occurredAt: e.occurred_at as Date,
      actorUserId: e.actor_user_id as string | null,
      action: e.action as string,
      resourceType: e.resource_type as string,
      resourceId: e.resource_id as string | null,
      outcome: e.outcome as string,
      requestId: e.request_id as string | null,
      metadata: e.metadata as Record<string, unknown>,
    }));
  });
}
