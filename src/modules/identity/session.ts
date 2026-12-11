import type pg from 'pg';
import type { Config } from '../../config.js';
import { newToken } from '../../platform/crypto.js';

export interface RequestMeta {
  requestId: string;
  ip: string | null;
  userAgent: string | null;
}

/** Creates a session on the caller's transaction (which must carry the user context). */
export async function insertSession(
  c: pg.PoolClient,
  config: Config,
  userId: string,
  meta: RequestMeta,
  opts: { stepUp: boolean },
): Promise<{ token: string; expiresAt: Date }> {
  const { token, hash } = newToken();
  const r = await c.query<{ expires_at: Date }>(
    `INSERT INTO sessions (user_id, token_hash, expires_at, ip, user_agent, step_up_at)
     VALUES ($1, $2, now() + make_interval(hours => $3), $4, $5, CASE WHEN $6 THEN now() END)
     RETURNING expires_at`,
    [userId, hash, config.SESSION_ABSOLUTE_TTL_HOURS, meta.ip, meta.userAgent?.slice(0, 300) ?? null, opts.stepUp],
  );
  return { token, expiresAt: r.rows[0]!.expires_at };
}

/** Feeds the account lockout counter (5 consecutive failures lock the account for 15 minutes by default). */
export function recordAttempt(c: pg.PoolClient, config: Config, userId: string, success: boolean): Promise<unknown> {
  return c.query('SELECT elan.record_login_attempt($1, $2, $3, make_interval(mins => $4))', [
    userId,
    success,
    config.LOGIN_MAX_FAILURES,
    config.LOGIN_LOCK_MINUTES,
  ]);
}

export async function accountLocked(c: pg.PoolClient): Promise<boolean> {
  const r = await c.query<{ locked: boolean }>('SELECT elan.current_account_locked() AS locked');
  return r.rows[0]!.locked;
}
