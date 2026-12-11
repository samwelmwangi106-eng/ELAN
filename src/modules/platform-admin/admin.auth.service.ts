import type pg from 'pg';
import type { Db } from '../../db/client.js';
import type { Config } from '../../config.js';
import type { AdminAuthInfo } from '../../http/types.js';
import { AppError, DbError, badRequest, pgCode, tooManyRequests, unauthenticated } from '../../platform/errors.js';
import { hashToken, newToken } from '../../platform/crypto.js';
import { burnPasswordCheck, hashPassword, passwordProblem, verifyPassword } from '../identity/passwords.js';
import * as mfa from '../identity/mfa.service.js';
import type { RequestMeta } from '../identity/session.js';

export interface AdminDeps {
  db: Db;
  config: Config;
  mfa: mfa.MfaDeps;
}

interface AuditInput {
  adminId?: string | null;
  action: string;
  resourceType: string;
  resourceId?: string | null;
  outcome: 'success' | 'denied' | 'failure';
  requestId?: string | null;
  metadata?: Record<string, unknown>;
}

/** Append-only platform audit entry, on the caller's transaction. */
export async function platformAudit(c: pg.PoolClient, e: AuditInput): Promise<void> {
  await c.query(
    `INSERT INTO platform_audit_events (admin_id, action, resource_type, resource_id, outcome, request_id, metadata)
     VALUES ($1, $2, $3, $4, $5, $6, $7)`,
    [e.adminId ?? null, e.action, e.resourceType, e.resourceId ?? null, e.outcome, e.requestId ?? null, JSON.stringify(e.metadata ?? {})],
  );
}

const invalidCode = () => badRequest('invalid_code', 'The verification code is incorrect or has already been used');
const lockedError = () => tooManyRequests('account_locked', 'Too many failed attempts. Try again later.');
const invalidCredentials = () => new AppError(401, 'invalid_credentials', 'Invalid email or password');

async function insertAdminSession(
  c: pg.PoolClient,
  config: Config,
  adminId: string,
  meta: RequestMeta,
  mfaVerified: boolean,
): Promise<{ token: string; expiresAt: Date }> {
  const { token, hash } = newToken();
  const r = await c.query<{ expires_at: Date }>(
    `INSERT INTO admin_sessions (admin_id, token_hash, expires_at, ip, user_agent, mfa_verified_at)
     VALUES ($1, $2, now() + make_interval(secs => $3), $4, $5, CASE WHEN $6 THEN now() END)
     RETURNING expires_at`,
    [adminId, hash, config.ADMIN_SESSION_ABSOLUTE_TTL_HOURS * 3600, meta.ip, meta.userAgent?.slice(0, 300) ?? null, mfaVerified],
  );
  return { token, expiresAt: r.rows[0]!.expires_at };
}

const recordAttempt = (c: pg.PoolClient, config: Config, adminId: string, ok: boolean) =>
  c.query('SELECT elan.admin_record_login_attempt($1, $2, $3, make_interval(mins => $4))', [
    adminId,
    ok,
    config.LOGIN_MAX_FAILURES,
    config.LOGIN_LOCK_MINUTES,
  ]);

const locked = async (c: pg.PoolClient) => (await c.query<{ l: boolean }>('SELECT elan.admin_account_locked() AS l')).rows[0]!.l;

// ---------------------------------------------------------------------------
// Invitation acceptance: the only way an administrator account is created.
// ---------------------------------------------------------------------------
export async function acceptInvitation(
  deps: AdminDeps,
  input: { token: string; fullName: string; password: string },
  meta: RequestMeta,
): Promise<{ token: string; expiresAt: Date }> {
  const problem = passwordProblem(input.password, '');
  if (problem) throw badRequest('weak_password', problem);
  const passwordHash = await hashPassword(input.password);
  let adminId: string;
  try {
    adminId = await deps.db.tx({}, async (c) => {
      const r = await c.query<{ id: string }>('SELECT elan.admin_accept_invitation($1, $2, $3) AS id', [
        hashToken(input.token),
        input.fullName,
        passwordHash,
      ]);
      return r.rows[0]!.id;
    });
  } catch (err) {
    if (pgCode(err) === DbError.InvalidToken) throw badRequest('invalid_invitation', 'This invitation is invalid or has expired');
    throw err;
  }
  // Enrolment-only session: it can set up two-factor authentication and do nothing else.
  return deps.db.tx({ adminId, requestId: meta.requestId }, (c) => insertAdminSession(c, deps.config, adminId, meta, false));
}

// ---------------------------------------------------------------------------
// Sign-in
// ---------------------------------------------------------------------------
export type AdminLoginResult =
  | { kind: 'mfa_required'; challengeToken: string; expiresAt: Date }
  | { kind: 'enrolment_session'; token: string; expiresAt: Date };

export async function login(deps: AdminDeps, input: { email: string; password: string }, meta: RequestMeta): Promise<AdminLoginResult> {
  const { db, config } = deps;
  const admin = await db.tx({}, async (c) => {
    const r = await c.query<{ id: string; password_hash: string; status: string; locked_until: Date | null }>(
      'SELECT * FROM elan.admin_find_for_login($1)',
      [input.email],
    );
    return r.rows[0] ?? null;
  });
  const fail = (reason: string, adminId: string | null) =>
    db.tx(adminId ? { adminId } : {}, (c) =>
      platformAudit(c, { adminId, action: 'admin.login', resourceType: 'session', outcome: 'failure', requestId: meta.requestId, metadata: { reason } }),
    );

  if (!admin || admin.status !== 'active') {
    await burnPasswordCheck(input.password);
    await fail(admin ? 'account_disabled' : 'unknown_account', admin?.id ?? null);
    throw invalidCredentials();
  }
  if (admin.locked_until && admin.locked_until.getTime() > Date.now()) {
    await fail('account_locked', admin.id);
    throw lockedError();
  }
  if (!(await verifyPassword(admin.password_hash, input.password))) {
    await db.tx({ adminId: admin.id }, (c) => recordAttempt(c, config, admin.id, false));
    await fail('bad_password', admin.id);
    throw invalidCredentials();
  }

  const enrolled = await db.tx({ adminId: admin.id }, (c) => mfa.mfaEnabled(c, 'admin', admin.id));
  if (enrolled) {
    const { token, hash } = newToken();
    await db.tx({ adminId: admin.id }, async (c) => {
      await c.query('SELECT elan.admin_create_mfa_challenge($1, $2, make_interval(secs => $3))', [admin.id, hash, config.MFA_CHALLENGE_TTL_MINUTES * 60]);
      await platformAudit(c, { adminId: admin.id, action: 'admin.login_password_verified', resourceType: 'session', outcome: 'success', requestId: meta.requestId });
    });
    return { kind: 'mfa_required', challengeToken: token, expiresAt: new Date(Date.now() + config.MFA_CHALLENGE_TTL_MINUTES * 60_000) };
  }

  // Not enrolled yet: an enrolment-only session. Nothing privileged works until a second factor is proven.
  const s = await db.tx({ adminId: admin.id, requestId: meta.requestId }, async (c) => {
    await recordAttempt(c, config, admin.id, true);
    const sess = await insertAdminSession(c, config, admin.id, meta, false);
    await platformAudit(c, { adminId: admin.id, action: 'admin.login', resourceType: 'session', outcome: 'success', requestId: meta.requestId, metadata: { enrolmentOnly: true } });
    return sess;
  });
  return { kind: 'enrolment_session', ...s };
}

export async function loginWithMfa(
  deps: AdminDeps,
  input: { challengeToken: string; code: string },
  meta: RequestMeta,
): Promise<{ token: string; expiresAt: Date }> {
  const { db, config } = deps;
  const challengeHash = hashToken(input.challengeToken);

  let attempt: { adminId: string; locked: boolean };
  try {
    attempt = await db.tx({}, async (c) => {
      const r = await c.query<{ out_admin_id: string; out_locked: boolean }>('SELECT * FROM elan.admin_begin_mfa_attempt($1, $2)', [
        challengeHash,
        config.MFA_CHALLENGE_MAX_ATTEMPTS,
      ]);
      return { adminId: r.rows[0]!.out_admin_id, locked: r.rows[0]!.out_locked };
    });
  } catch (err) {
    if (pgCode(err) === DbError.InvalidToken) throw new AppError(401, 'invalid_challenge', 'This sign-in attempt has expired. Sign in again.');
    throw err;
  }
  if (attempt.locked) throw lockedError();

  const out = await db.tx({ adminId: attempt.adminId, requestId: meta.requestId }, async (c) => {
    if (!(await mfa.verifySecondFactor(c, deps.mfa, 'admin', attempt.adminId, input.code))) return null;
    await c.query('SELECT elan.admin_complete_mfa_challenge($1)', [challengeHash]);
    await recordAttempt(c, config, attempt.adminId, true);
    const s = await insertAdminSession(c, config, attempt.adminId, meta, true);
    await platformAudit(c, { adminId: attempt.adminId, action: 'admin.login', resourceType: 'session', outcome: 'success', requestId: meta.requestId, metadata: { mfa: true } });
    return s;
  });
  if (!out) {
    await db.tx({ adminId: attempt.adminId }, async (c) => {
      await recordAttempt(c, config, attempt.adminId, false);
      await platformAudit(c, { adminId: attempt.adminId, action: 'admin.login_mfa_failed', resourceType: 'session', outcome: 'failure', requestId: meta.requestId });
    });
    throw invalidCode();
  }
  return out;
}

export async function authenticate(db: Db, config: Config, token: string): Promise<AdminAuthInfo> {
  const row = await db.tx({}, async (c) => {
    const r = await c.query<{
      out_session_id: string;
      out_admin_id: string;
      out_mfa_age_seconds: number | null;
      out_permissions: string[];
      out_mfa_enrolled: boolean;
    }>('SELECT * FROM elan.admin_authenticate_session($1, make_interval(mins => $2))', [hashToken(token), config.ADMIN_SESSION_IDLE_TTL_MINUTES]);
    return r.rows[0] ?? null;
  });
  if (!row) throw unauthenticated();
  return {
    adminId: row.out_admin_id,
    sessionId: row.out_session_id,
    permissions: row.out_permissions,
    mfaAgeSeconds: row.out_mfa_age_seconds,
    mfaEnrolled: row.out_mfa_enrolled,
  };
}

export async function logout(deps: AdminDeps, auth: AdminAuthInfo, requestId: string): Promise<void> {
  await deps.db.tx({ adminId: auth.adminId }, async (c) => {
    await c.query('UPDATE admin_sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL', [auth.sessionId]);
    await platformAudit(c, { adminId: auth.adminId, action: 'admin.logout', resourceType: 'session', resourceId: auth.sessionId, outcome: 'success', requestId });
  });
}

// ---------------------------------------------------------------------------
// Mandatory two-factor enrolment and step-up
// ---------------------------------------------------------------------------
async function reauthenticate(deps: AdminDeps, adminId: string, password: string, requestId: string): Promise<void> {
  const row = await deps.db.tx({ adminId }, async (c) => {
    const a = await c.query<{ email: string }>('SELECT email FROM platform_admins WHERE id = $1', [adminId]);
    const f = await c.query<{ password_hash: string }>('SELECT * FROM elan.admin_find_for_login($1)', [a.rows[0]!.email]);
    return { hash: f.rows[0]!.password_hash, isLocked: await locked(c) };
  });
  if (row.isLocked) throw lockedError();
  if (!(await verifyPassword(row.hash, password))) {
    await deps.db.tx({ adminId }, async (c) => {
      await recordAttempt(c, deps.config, adminId, false);
      await platformAudit(c, { adminId, action: 'admin.reauth_failed', resourceType: 'platform_admin', resourceId: adminId, outcome: 'failure', requestId });
    });
    throw new AppError(403, 'invalid_password', 'The password is incorrect');
  }
}

export async function startMfaEnrollment(deps: AdminDeps, auth: AdminAuthInfo, password: string, requestId: string) {
  await reauthenticate(deps, auth.adminId, password, requestId);
  return deps.db.tx({ adminId: auth.adminId }, async (c) => {
    const a = await c.query<{ email: string }>('SELECT email FROM platform_admins WHERE id = $1', [auth.adminId]);
    const r = await mfa.beginEnrollment(c, deps.mfa, 'admin', auth.adminId, a.rows[0]!.email);
    await platformAudit(c, { adminId: auth.adminId, action: 'admin.mfa_enroll_started', resourceType: 'platform_admin', resourceId: auth.adminId, outcome: 'success', requestId });
    return r;
  });
}

export async function confirmMfaEnrollment(deps: AdminDeps, auth: AdminAuthInfo, code: string, requestId: string) {
  const out = await deps.db.tx({ adminId: auth.adminId }, async (c) => {
    if (await locked(c)) return { isLocked: true as const };
    const codes = await mfa.confirmEnrollment(c, deps.mfa, 'admin', auth.adminId, code);
    if (!codes) return null;
    // This session has now proven the factor: it becomes a full session. Every other one is revoked.
    await c.query('UPDATE admin_sessions SET mfa_verified_at = now() WHERE id = $1', [auth.sessionId]);
    const revoked = await c.query('UPDATE admin_sessions SET revoked_at = now() WHERE revoked_at IS NULL AND id <> $1', [auth.sessionId]);
    await platformAudit(c, { adminId: auth.adminId, action: 'admin.mfa_enabled', resourceType: 'platform_admin', resourceId: auth.adminId, outcome: 'success', requestId, metadata: { otherSessionsRevoked: revoked.rowCount ?? 0 } });
    return { recoveryCodes: codes };
  });
  if (out && 'isLocked' in out) throw lockedError();
  if (!out) throw invalidCode();
  return out;
}

export async function stepUp(deps: AdminDeps, auth: AdminAuthInfo, code: string, requestId: string): Promise<void> {
  const out = await deps.db.tx({ adminId: auth.adminId }, async (c) => {
    if (await locked(c)) return 'locked' as const;
    if (!(await mfa.verifySecondFactor(c, deps.mfa, 'admin', auth.adminId, code))) return 'bad' as const;
    await c.query('UPDATE admin_sessions SET mfa_verified_at = now() WHERE id = $1', [auth.sessionId]);
    await platformAudit(c, { adminId: auth.adminId, action: 'admin.step_up', resourceType: 'session', resourceId: auth.sessionId, outcome: 'success', requestId });
    return 'ok' as const;
  });
  if (out === 'locked') throw lockedError();
  if (out === 'bad') {
    await deps.db.tx({ adminId: auth.adminId }, async (c) => {
      await recordAttempt(c, deps.config, auth.adminId, false);
      await platformAudit(c, { adminId: auth.adminId, action: 'admin.step_up_failed', resourceType: 'session', resourceId: auth.sessionId, outcome: 'failure', requestId });
    });
    throw invalidCode();
  }
}
