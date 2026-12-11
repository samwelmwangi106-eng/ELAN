import type pg from 'pg';
import type { Db } from '../../db/client.js';
import type { Config } from '../../config.js';
import {
  DbError,
  AppError,
  badRequest,
  pgCode,
  tooManyRequests,
} from '../../platform/errors.js';
import { hashToken, newToken } from '../../platform/crypto.js';
import { sendSafely, type Mailer } from '../../platform/mailer.js';
import { writeAudit } from '../audit/audit.js';
import * as mfa from './mfa.service.js';
import { hashPassword, passwordProblem, verifyPassword } from './passwords.js';
import { accountLocked, insertSession, recordAttempt, type RequestMeta } from './session.js';

export interface Log {
  error: (obj: unknown, msg?: string) => void;
}

export interface AccountDeps {
  db: Db;
  config: Config;
  mailer: Mailer;
  mfa: mfa.MfaDeps;
  log: Log;
}

// ---------------------------------------------------------------------------
// Email verification
// ---------------------------------------------------------------------------
export async function issueEmailVerification(
  deps: AccountDeps,
  userId: string,
  email: string,
  requestId: string,
): Promise<void> {
  const { token, hash } = newToken();
  await deps.db.tx({ userId }, async (c) => {
    // Serialise per user so concurrent requests cannot slip past the hourly cap together.
    await c.query('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))', [`emailverif:${userId}`]);
    const n = await c.query<{ n: string }>(
      "SELECT count(*) AS n FROM email_verification_tokens WHERE created_at > now() - interval '1 hour'",
    );
    if (Number(n.rows[0]!.n) >= deps.config.EMAIL_VERIFICATION_MAX_PER_HOUR) {
      throw tooManyRequests('verification_rate_limited', 'Too many verification emails requested. Try again later.');
    }
    await c.query(
      `INSERT INTO email_verification_tokens (user_id, email, token_hash, expires_at)
       VALUES ($1, $2, $3, now() + make_interval(secs => $4))`,
      [userId, email, hash, deps.config.EMAIL_VERIFICATION_TTL_HOURS * 3600],
    );
    await writeAudit(c, {
      actorUserId: userId,
      action: 'auth.email_verification_sent',
      resourceType: 'user',
      resourceId: userId,
      outcome: 'success',
      requestId,
    });
  });
  await sendSafely(
    deps.mailer,
    {
      to: email,
      subject: 'Confirm your email address for ELAN',
      text:
        `Confirm your email address with this code:\n${token}\n\n` +
        `${deps.config.APP_BASE_URL}/verify-email\n` +
        `The code expires in ${deps.config.EMAIL_VERIFICATION_TTL_HOURS} hours and works once. ` +
        `If you did not create an ELAN account, ignore this message.`,
    },
    deps.log,
  );
}

export async function resendEmailVerification(
  deps: AccountDeps,
  userId: string,
  requestId: string,
): Promise<{ alreadyVerified: boolean }> {
  const u = await deps.db.tx({ userId }, async (c) => {
    const r = await c.query<{ email: string; email_verified_at: Date | null }>(
      'SELECT email, email_verified_at FROM users WHERE id = $1',
      [userId],
    );
    return r.rows[0]!;
  });
  if (u.email_verified_at) return { alreadyVerified: true };
  await issueEmailVerification(deps, userId, u.email, requestId);
  return { alreadyVerified: false };
}

export async function verifyEmail(deps: AccountDeps, token: string): Promise<void> {
  try {
    await deps.db.tx({}, (c) => c.query('SELECT elan.verify_email($1)', [hashToken(token)]));
  } catch (err) {
    if (pgCode(err) === DbError.InvalidToken) {
      throw badRequest('invalid_token', 'This verification code is invalid or has expired');
    }
    throw err;
  }
}

// ---------------------------------------------------------------------------
// Re-authentication and the "second factor gate"
// ---------------------------------------------------------------------------
const invalidCode = () => badRequest('invalid_code', 'The verification code is incorrect or has already been used');
const lockedError = () => tooManyRequests('account_locked', 'Too many failed attempts. Try again later.');

async function recordFailure(deps: AccountDeps, userId: string, action: string, requestId: string): Promise<void> {
  await deps.db.tx({ userId }, async (c) => {
    await recordAttempt(c, deps.config, userId, false);
    await writeAudit(c, {
      actorUserId: userId,
      action,
      resourceType: 'user',
      resourceId: userId,
      outcome: 'failure',
      requestId,
    });
  });
}

/**
 * Runs `fn` only if `code` is a valid second factor, in ONE transaction with the consumption of that code.
 * A wrong code feeds the same lockout counter as a wrong password.
 */
async function withSecondFactor<T>(
  deps: AccountDeps,
  userId: string,
  code: string,
  action: string,
  requestId: string,
  fn: (c: pg.PoolClient) => Promise<T>,
): Promise<T> {
  const out = await deps.db.tx({ userId }, async (c) => {
    if (await accountLocked(c)) return { kind: 'locked' as const };
    if (!(await mfa.verifySecondFactor(c, deps.mfa, 'user', userId, code))) return { kind: 'bad' as const };
    return { kind: 'ok' as const, value: await fn(c) };
  });
  if (out.kind === 'locked') throw lockedError();
  if (out.kind === 'bad') {
    await recordFailure(deps, userId, `${action}.code_failed`, requestId);
    throw invalidCode();
  }
  return out.value;
}

/** Confirms the signed-in person still knows their password (used before security-critical changes). */
async function reauthenticate(deps: AccountDeps, userId: string, password: string, requestId: string): Promise<void> {
  const row = await deps.db.tx({ userId }, async (c) => {
    const u = await c.query<{ email: string }>('SELECT email FROM users WHERE id = $1', [userId]);
    const f = await c.query<{ password_hash: string }>('SELECT * FROM elan.find_user_for_login($1)', [u.rows[0]!.email]);
    return { hash: f.rows[0]!.password_hash, locked: await accountLocked(c) };
  });
  if (row.locked) throw lockedError();
  if (!(await verifyPassword(row.hash, password))) {
    await recordFailure(deps, userId, 'auth.reauth_failed', requestId);
    throw new AppError(403, 'invalid_password', 'The password is incorrect');
  }
}

// ---------------------------------------------------------------------------
// Two-factor management
// ---------------------------------------------------------------------------
export async function startMfaEnrollment(
  deps: AccountDeps,
  userId: string,
  password: string,
  requestId: string,
): Promise<{ secret: string; otpauthUri: string }> {
  // The password is required so a stolen session token alone cannot bind an attacker's authenticator.
  await reauthenticate(deps, userId, password, requestId);
  return deps.db.tx({ userId }, async (c) => {
    const u = await c.query<{ email: string }>('SELECT email FROM users WHERE id = $1', [userId]);
    const r = await mfa.beginEnrollment(c, deps.mfa, 'user', userId, u.rows[0]!.email);
    await writeAudit(c, {
      actorUserId: userId,
      action: 'mfa.enroll_started',
      resourceType: 'user',
      resourceId: userId,
      outcome: 'success',
      requestId,
    });
    return r;
  });
}

export async function confirmMfaEnrollment(
  deps: AccountDeps,
  auth: { userId: string; sessionId: string },
  code: string,
  requestId: string,
): Promise<{ recoveryCodes: string[]; otherSessionsRevoked: number }> {
  const out = await deps.db.tx({ userId: auth.userId }, async (c) => {
    if (await accountLocked(c)) return { locked: true as const };
    const codes = await mfa.confirmEnrollment(c, deps.mfa, 'user', auth.userId, code);
    if (!codes) return null;
    // This session just proved the factor, so it is stepped up. Every OTHER session is revoked: a session
    // stolen before 2FA existed must not outlive the moment 2FA is turned on.
    await c.query('UPDATE sessions SET step_up_at = now() WHERE id = $1', [auth.sessionId]);
    const revoked = await c.query('UPDATE sessions SET revoked_at = now() WHERE revoked_at IS NULL AND id <> $1', [
      auth.sessionId,
    ]);
    await writeAudit(c, {
      actorUserId: auth.userId,
      action: 'mfa.enabled',
      resourceType: 'user',
      resourceId: auth.userId,
      outcome: 'success',
      requestId,
      metadata: { otherSessionsRevoked: revoked.rowCount ?? 0 },
    });
    return { recoveryCodes: codes, otherSessionsRevoked: revoked.rowCount ?? 0 };
  });
  if (out && 'locked' in out) throw lockedError();
  if (!out) throw invalidCode();
  return out;
}

export async function stepUp(
  deps: AccountDeps,
  auth: { userId: string; sessionId: string },
  code: string,
  requestId: string,
): Promise<void> {
  await withSecondFactor(deps, auth.userId, code, 'auth.step_up', requestId, async (c) => {
    await c.query('UPDATE sessions SET step_up_at = now() WHERE id = $1', [auth.sessionId]);
    await writeAudit(c, {
      actorUserId: auth.userId,
      action: 'auth.step_up',
      resourceType: 'session',
      resourceId: auth.sessionId,
      outcome: 'success',
      requestId,
    });
  });
}

export async function regenerateRecoveryCodes(
  deps: AccountDeps,
  userId: string,
  code: string,
  requestId: string,
): Promise<string[]> {
  return withSecondFactor(deps, userId, code, 'mfa.recovery_regenerate', requestId, async (c) => {
    const codes = await mfa.generateRecoveryCodes(c, deps.mfa, 'user', userId);
    await writeAudit(c, {
      actorUserId: userId,
      action: 'mfa.recovery_codes_regenerated',
      resourceType: 'user',
      resourceId: userId,
      outcome: 'success',
      requestId,
    });
    return codes;
  });
}

export async function disableMfa(
  deps: AccountDeps,
  auth: { userId: string; sessionId: string },
  password: string,
  code: string,
  requestId: string,
): Promise<{ otherSessionsRevoked: number }> {
  await reauthenticate(deps, auth.userId, password, requestId);
  return withSecondFactor(deps, auth.userId, code, 'mfa.disable', requestId, async (c) => {
    await mfa.disable(c, 'user', auth.userId);
    const revoked = await c.query('UPDATE sessions SET revoked_at = now() WHERE revoked_at IS NULL AND id <> $1', [
      auth.sessionId,
    ]);
    await writeAudit(c, {
      actorUserId: auth.userId,
      action: 'mfa.disabled',
      resourceType: 'user',
      resourceId: auth.userId,
      outcome: 'success',
      requestId,
      metadata: { otherSessionsRevoked: revoked.rowCount ?? 0 },
    });
    return { otherSessionsRevoked: revoked.rowCount ?? 0 };
  });
}

// ---------------------------------------------------------------------------
// Sign-in, second step
// ---------------------------------------------------------------------------
export async function loginWithMfa(
  deps: AccountDeps,
  input: { challengeToken: string; code: string },
  meta: RequestMeta,
): Promise<{ token: string; expiresAt: Date; userId: string }> {
  const challengeHash = hashToken(input.challengeToken);

  // 1. Count the attempt FIRST and commit it, so a guess can never be retried for free.
  let attempt: { userId: string; locked: boolean };
  try {
    attempt = await deps.db.tx({}, async (c) => {
      const r = await c.query<{ out_user_id: string; out_locked: boolean }>(
        'SELECT * FROM elan.begin_mfa_attempt($1, $2)',
        [challengeHash, deps.config.MFA_CHALLENGE_MAX_ATTEMPTS],
      );
      return { userId: r.rows[0]!.out_user_id, locked: r.rows[0]!.out_locked };
    });
  } catch (err) {
    if (pgCode(err) === DbError.InvalidToken) {
      throw new AppError(401, 'invalid_challenge', 'This sign-in attempt has expired. Sign in again.');
    }
    throw err;
  }
  if (attempt.locked) throw lockedError();

  // 2. Verify the factor, consume the challenge and open the session in one transaction.
  const out = await deps.db.tx({ userId: attempt.userId }, async (c) => {
    if (!(await mfa.verifySecondFactor(c, deps.mfa, 'user', attempt.userId, input.code))) return null;
    await c.query('SELECT elan.complete_mfa_challenge($1)', [challengeHash]);
    await recordAttempt(c, deps.config, attempt.userId, true);
    const s = await insertSession(c, deps.config, attempt.userId, meta, { stepUp: true });
    await writeAudit(c, {
      actorUserId: attempt.userId,
      action: 'auth.login',
      resourceType: 'session',
      outcome: 'success',
      requestId: meta.requestId,
      metadata: { mfa: true },
    });
    return s;
  });

  if (!out) {
    await recordFailure(deps, attempt.userId, 'auth.login_mfa_failed', meta.requestId);
    throw invalidCode();
  }
  return { ...out, userId: attempt.userId };
}

// ---------------------------------------------------------------------------
// Password recovery
// ---------------------------------------------------------------------------
export async function requestPasswordReset(deps: AccountDeps, email: string): Promise<void> {
  const { token, hash } = newToken();
  const target = await deps.db.tx({}, async (c) => {
    const r = await c.query<{ email: string | null }>('SELECT elan.request_password_reset($1, $2, make_interval(secs => $3), $4) AS email', [
      email,
      hash,
      deps.config.PASSWORD_RESET_TTL_MINUTES * 60,
      deps.config.PASSWORD_RESET_MAX_PER_HOUR,
    ]);
    return r.rows[0]!.email;
  });
  if (!target) return; // unknown, disabled or rate-limited: indistinguishable to the caller
  // Deliberately NOT awaited: the response time must not reveal whether an email was sent.
  void sendSafely(
    deps.mailer,
    {
      to: target,
      subject: 'Reset your ELAN password',
      text:
        `Use this code to reset your password:\n${token}\n\n` +
        `${deps.config.APP_BASE_URL}/reset-password\n` +
        `The code expires in ${deps.config.PASSWORD_RESET_TTL_MINUTES} minutes and works once. ` +
        `If you did not ask for this, ignore this message: your password has not changed.`,
    },
    deps.log,
  );
}

export async function resetPassword(
  deps: AccountDeps,
  input: { token: string; newPassword: string; mfaCode?: string | undefined },
  requestId: string,
): Promise<void> {
  const tokenHash = hashToken(input.token);
  const invalidToken = () => badRequest('invalid_token', 'This reset code is invalid or has expired');

  // 1. Who does this token belong to, and does that account require a second factor?
  let info: { userId: string; locked: boolean; email: string; mfaOn: boolean };
  try {
    const peek = await deps.db.tx({}, async (c) => {
      const r = await c.query<{ out_user_id: string; out_locked: boolean }>('SELECT * FROM elan.peek_password_reset($1)', [tokenHash]);
      return r.rows[0]!;
    });
    info = await deps.db.tx({ userId: peek.out_user_id }, async (c) => {
      const u = await c.query<{ email: string }>('SELECT email FROM users WHERE id = $1', [peek.out_user_id]);
      return {
        userId: peek.out_user_id,
        locked: peek.out_locked,
        email: u.rows[0]!.email,
        mfaOn: await mfa.mfaEnabled(c, 'user', peek.out_user_id),
      };
    });
  } catch (err) {
    if (pgCode(err) === DbError.InvalidToken) throw invalidToken();
    throw err;
  }
  // Lockout exists to stop GUESSING. A reset token proves control of the inbox, so a locked-out person who
  // simply forgot their password must still be able to recover (that is usually why they are locked out).
  // But while locked, nobody may keep guessing second-factor codes through this endpoint.
  if (info.locked && info.mfaOn) throw lockedError();

  // A reset link alone must never be enough to defeat two-factor authentication.
  if (info.mfaOn && !input.mfaCode) {
    throw badRequest('mfa_code_required', 'Enter a two-factor or recovery code to reset this password');
  }
  const problem = passwordProblem(input.newPassword, info.email);
  if (problem) throw badRequest('weak_password', problem);
  const newHash = await hashPassword(input.newPassword);

  // 2. Verify the factor (if any) and consume the token in one transaction.
  let outcome: 'ok' | 'bad_code' | 'bad_token';
  try {
    outcome = await deps.db.tx({ userId: info.userId }, async (c) => {
      if (info.mfaOn && !(await mfa.verifySecondFactor(c, deps.mfa, 'user', info.userId, input.mfaCode!))) {
        return 'bad_code' as const;
      }
      await c.query('SELECT elan.complete_password_reset($1, $2)', [tokenHash, newHash]);
      return 'ok' as const;
    });
  } catch (err) {
    if (pgCode(err) === DbError.InvalidToken) throw invalidToken();
    throw err;
  }
  if (outcome === 'bad_code') {
    await recordFailure(deps, info.userId, 'auth.password_reset.code_failed', requestId);
    throw invalidCode();
  }

  void sendSafely(
    deps.mailer,
    {
      to: info.email,
      subject: 'Your ELAN password was changed',
      text:
        'The password for your ELAN account was just changed and every signed-in device was signed out.\n' +
        'If this was not you, reset your password again immediately and contact support.',
    },
    deps.log,
  );
}
