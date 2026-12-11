import type { Db } from '../../db/client.js';
import type { Config } from '../../config.js';
import { DbError, conflict, invalidCredentials, pgCode, tooManyRequests, unauthenticated } from '../../platform/errors.js';
import { hashToken, newToken } from '../../platform/crypto.js';
import { writeAudit } from '../audit/audit.js';
import { burnPasswordCheck, hashPassword, passwordProblem, verifyPassword } from './passwords.js';
import { badRequest } from '../../platform/errors.js';
import { insertSession, recordAttempt, type RequestMeta } from './session.js';
import { issueEmailVerification, type AccountDeps } from './account.service.js';
import * as mfa from './mfa.service.js';
import type { AuthInfo } from '../../http/types.js';

export type { RequestMeta };

interface LoginRow {
  id: string;
  email: string;
  full_name: string;
  password_hash: string;
  status: string;
  locked_until: Date | null;
}

export interface UserView {
  id: string;
  email: string;
  fullName: string;
}

export async function registerUser(
  deps: AccountDeps,
  input: { email: string; fullName: string; password: string },
  meta: RequestMeta,
): Promise<UserView> {
  const { db } = deps;
  const problem = passwordProblem(input.password, input.email);
  if (problem) throw badRequest('weak_password', problem);

  const passwordHash = await hashPassword(input.password);
  let userId: string;
  try {
    userId = await db.tx({}, async (c) => {
      const r = await c.query<{ id: string }>('SELECT elan.register_user($1, $2, $3) AS id', [
        input.email,
        input.fullName,
        passwordHash,
      ]);
      return r.rows[0]!.id;
    });
  } catch (err) {
    if (pgCode(err) === DbError.UniqueViolation) {
      throw conflict('email_taken', 'An account with this email already exists');
    }
    throw err;
  }
  await db.tx({ userId }, (c) =>
    writeAudit(c, {
      action: 'user.register',
      resourceType: 'user',
      resourceId: userId,
      outcome: 'success',
      actorUserId: userId,
      requestId: meta.requestId,
    }),
  );
  await issueEmailVerification(deps, userId, input.email, meta.requestId);
  return { id: userId, email: input.email, fullName: input.fullName };
}

export type LoginResult =
  | { kind: 'session'; token: string; expiresAt: Date; user: UserView }
  | { kind: 'mfa_required'; challengeToken: string; expiresAt: Date };

export async function login(
  deps: AccountDeps,
  input: { email: string; password: string },
  meta: RequestMeta,
): Promise<LoginResult> {
  const { db, config } = deps;
  const user = await db.tx({}, async (c) => {
    const r = await c.query<LoginRow>('SELECT * FROM elan.find_user_for_login($1)', [input.email]);
    return r.rows[0] ?? null;
  });

  const auditFailure = (reason: string, actorUserId: string | null) =>
    db.tx(actorUserId ? { userId: actorUserId } : {}, (c) =>
      writeAudit(c, {
        action: 'auth.login',
        resourceType: 'session',
        outcome: 'failure',
        actorUserId,
        requestId: meta.requestId,
        metadata: { reason },
      }),
    );

  if (!user || user.status !== 'active') {
    await burnPasswordCheck(input.password);
    await auditFailure(user ? 'account_disabled' : 'unknown_account', user?.id ?? null);
    throw invalidCredentials();
  }

  if (user.locked_until && user.locked_until.getTime() > Date.now()) {
    await auditFailure('account_locked', user.id);
    throw tooManyRequests('account_locked', 'Too many failed attempts. Try again later.');
  }

  const ok = await verifyPassword(user.password_hash, input.password);
  if (!ok) {
    await db.tx({ userId: user.id }, (c) => recordAttempt(c, config, user.id, false));
    await auditFailure('bad_password', user.id);
    throw invalidCredentials();
  }

  // Does this account require a second factor?
  const mfaOn = await db.tx({ userId: user.id }, (c) => mfa.mfaEnabled(c, 'user', user.id));
  if (mfaOn) {
    // The failure counter is deliberately NOT reset by a correct password here: it is reset only when the
    // second factor also succeeds, so password-then-wrong-code cycles cannot dodge the lockout.
    const { token, hash } = newToken();
    await db.tx({ userId: user.id }, async (c) => {
      await c.query('SELECT elan.create_mfa_challenge($1, $2, make_interval(secs => $3))', [
        user.id,
        hash,
        config.MFA_CHALLENGE_TTL_MINUTES * 60,
      ]);
      await writeAudit(c, {
        action: 'auth.login_password_verified',
        resourceType: 'session',
        outcome: 'success',
        actorUserId: user.id,
        requestId: meta.requestId,
        metadata: { mfaRequired: true },
      });
    });
    return {
      kind: 'mfa_required',
      challengeToken: token,
      expiresAt: new Date(Date.now() + config.MFA_CHALLENGE_TTL_MINUTES * 60_000),
    };
  }

  const session = await db.tx({ userId: user.id }, async (c) => {
    await recordAttempt(c, config, user.id, true);
    const s = await insertSession(c, config, user.id, meta, { stepUp: false });
    await writeAudit(c, {
      action: 'auth.login',
      resourceType: 'session',
      outcome: 'success',
      actorUserId: user.id,
      requestId: meta.requestId,
    });
    return s;
  });

  return {
    kind: 'session',
    ...session,
    user: { id: user.id, email: user.email, fullName: user.full_name },
  };
}

export async function authenticate(db: Db, config: Config, token: string): Promise<AuthInfo> {
  const row = await db.tx({}, async (c) => {
    const r = await c.query<{
      out_session_id: string;
      out_user_id: string;
      out_step_up_age_seconds: number | null;
      out_email_verified: boolean;
      out_mfa_enabled: boolean;
    }>('SELECT * FROM elan.authenticate_session($1, make_interval(hours => $2))', [
      hashToken(token),
      config.SESSION_IDLE_TTL_HOURS,
    ]);
    return r.rows[0] ?? null;
  });
  if (!row) throw unauthenticated();
  return {
    userId: row.out_user_id,
    sessionId: row.out_session_id,
    emailVerified: row.out_email_verified,
    mfaEnabled: row.out_mfa_enabled,
    stepUpAgeSeconds: row.out_step_up_age_seconds,
  };
}

export async function logout(db: Db, userId: string, sessionId: string, requestId: string): Promise<void> {
  await db.tx({ userId }, async (c) => {
    await c.query('UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL', [sessionId]);
    await writeAudit(c, {
      action: 'auth.logout',
      resourceType: 'session',
      resourceId: sessionId,
      outcome: 'success',
      actorUserId: userId,
      requestId,
    });
  });
}

/** "Sign out of other devices": revokes every live session of this user except the current one. */
export async function logoutOtherSessions(
  db: Db,
  userId: string,
  currentSessionId: string,
  requestId: string,
): Promise<number> {
  return db.tx({ userId }, async (c) => {
    const r = await c.query('UPDATE sessions SET revoked_at = now() WHERE revoked_at IS NULL AND id <> $1', [
      currentSessionId,
    ]);
    await writeAudit(c, {
      action: 'auth.logout_others',
      resourceType: 'session',
      outcome: 'success',
      actorUserId: userId,
      requestId,
      metadata: { revoked: r.rowCount ?? 0 },
    });
    return r.rowCount ?? 0;
  });
}

export interface SessionView {
  id: string;
  createdAt: Date;
  lastSeenAt: Date;
  expiresAt: Date;
  ip: string | null;
  userAgent: string | null;
  current: boolean;
}

export async function listSessions(db: Db, userId: string, currentSessionId: string): Promise<SessionView[]> {
  return db.tx({ userId }, async (c) => {
    const r = await c.query(
      `SELECT id, created_at, last_seen_at, expires_at, ip, user_agent
         FROM sessions WHERE revoked_at IS NULL AND expires_at > now() ORDER BY created_at DESC`,
    );
    return r.rows.map((s) => ({
      id: s.id,
      createdAt: s.created_at,
      lastSeenAt: s.last_seen_at,
      expiresAt: s.expires_at,
      ip: s.ip,
      userAgent: s.user_agent,
      current: s.id === currentSessionId,
    }));
  });
}

export async function revokeSession(db: Db, userId: string, sessionId: string, requestId: string): Promise<boolean> {
  return db.tx({ userId }, async (c) => {
    const r = await c.query('UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL', [sessionId]);
    if (r.rowCount) {
      await writeAudit(c, {
        action: 'auth.session_revoke',
        resourceType: 'session',
        resourceId: sessionId,
        outcome: 'success',
        actorUserId: userId,
        requestId,
      });
    }
    return (r.rowCount ?? 0) > 0;
  });
}

export async function getMe(db: Db, userId: string) {
  return db.tx({ userId }, async (c) => {
    const u = await c.query<{ id: string; email: string; full_name: string; email_verified_at: Date | null }>(
      'SELECT id, email, full_name, email_verified_at FROM users WHERE id = $1',
      [userId],
    );
    const m = await c.query(
      `SELECT m.business_id, m.role, b.legal_name, b.trading_name
         FROM memberships m JOIN legal_businesses b ON b.id = m.business_id
        WHERE m.user_id = $1 AND m.status = 'active' AND b.status = 'active'
        ORDER BY b.legal_name`,
      [userId],
    );
    const user = u.rows[0]!;
    return {
      id: user.id,
      email: user.email,
      fullName: user.full_name,
      emailVerified: user.email_verified_at !== null,
      mfaEnabled: await mfa.mfaEnabled(c, 'user', userId),
      businesses: m.rows.map((r) => ({
        businessId: r.business_id as string,
        role: r.role as string,
        legalName: r.legal_name as string,
        tradingName: (r.trading_name as string | null) ?? null,
      })),
    };
  });
}
