import { randomBytes } from 'node:crypto';
import type pg from 'pg';
import { badRequest, conflict } from '../../platform/errors.js';
import type { SecretBox } from '../../platform/secretbox.js';
import { generateTotpSecret, matchTotp, otpauthUri } from '../../platform/totp.js';

/**
 * Two-factor authentication, shared by the customer/owner world ('user') and the Platform Administrator
 * environment ('admin'). Each kind has its OWN tables and its own database role; only this code is shared.
 * Table and column names below are compile-time constants, never user input.
 */
export type SubjectKind = 'user' | 'admin';

const T = {
  user: { mfa: 'user_mfa', codes: 'mfa_recovery_codes', col: 'user_id', useCode: 'elan.use_recovery_code' },
  admin: { mfa: 'admin_mfa', codes: 'admin_mfa_recovery_codes', col: 'admin_id', useCode: 'elan.admin_use_recovery_code' },
} as const;

export const RECOVERY_CODE_COUNT = 10;
const RECOVERY_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; // 32 symbols: byte & 31 is unbiased

export interface MfaDeps {
  box: SecretBox;
  issuer: string;
}

const aad = (kind: SubjectKind, id: string) => `${T[kind].mfa}:${id}`;

interface MfaRow {
  secret_enc: Buffer;
  confirmed_at: Date | null;
  disabled_at: Date | null;
  last_used_step: string;
}

async function getRow(c: pg.PoolClient, kind: SubjectKind, id: string): Promise<MfaRow | null> {
  const t = T[kind];
  const r = await c.query<MfaRow>(
    `SELECT secret_enc, confirmed_at, disabled_at, last_used_step FROM ${t.mfa} WHERE ${t.col} = $1`,
    [id],
  );
  return r.rows[0] ?? null;
}

export const isEnabled = (row: MfaRow | null): boolean => !!row && row.confirmed_at !== null && row.disabled_at === null;

export async function mfaEnabled(c: pg.PoolClient, kind: SubjectKind, id: string): Promise<boolean> {
  return isEnabled(await getRow(c, kind, id));
}

/** Starts (or restarts an unfinished) enrolment. The secret is shown ONCE, here. */
export async function beginEnrollment(
  c: pg.PoolClient,
  deps: MfaDeps,
  kind: SubjectKind,
  id: string,
  account: string,
): Promise<{ secret: string; otpauthUri: string }> {
  const t = T[kind];
  const row = await getRow(c, kind, id);
  if (isEnabled(row)) throw conflict('mfa_already_enabled', 'Two-factor authentication is already enabled');

  const secret = generateTotpSecret();
  const sealed = deps.box.seal(secret, aad(kind, id));
  if (row) {
    await c.query(
      `UPDATE ${t.mfa} SET secret_enc = $2, confirmed_at = NULL, disabled_at = NULL, last_used_step = 0 WHERE ${t.col} = $1`,
      [id, sealed],
    );
  } else {
    await c.query(`INSERT INTO ${t.mfa} (${t.col}, secret_enc) VALUES ($1, $2)`, [id, sealed]);
  }
  return { secret, otpauthUri: otpauthUri({ issuer: deps.issuer, account, secret }) };
}

/** Proves the authenticator works, activates 2FA and issues the one-time recovery codes. */
export async function confirmEnrollment(
  c: pg.PoolClient,
  deps: MfaDeps,
  kind: SubjectKind,
  id: string,
  code: string,
  nowMs = Date.now(),
): Promise<string[] | null> {
  const t = T[kind];
  const row = await getRow(c, kind, id);
  if (!row || row.confirmed_at !== null) throw badRequest('mfa_not_pending', 'There is no two-factor enrolment to confirm');
  const step = matchTotp(deps.box.open(row.secret_enc, aad(kind, id)), code.trim(), nowMs);
  if (step === null) return null;
  await c.query(`UPDATE ${t.mfa} SET confirmed_at = now(), last_used_step = $2 WHERE ${t.col} = $1`, [id, step]);
  return generateRecoveryCodes(c, deps, kind, id);
}

/** Replaces every outstanding recovery code with a fresh set. Returned in the clear exactly once. */
export async function generateRecoveryCodes(
  c: pg.PoolClient,
  deps: MfaDeps,
  kind: SubjectKind,
  id: string,
): Promise<string[]> {
  const t = T[kind];
  await c.query(`UPDATE ${t.codes} SET revoked_at = now() WHERE ${t.col} = $1 AND used_at IS NULL AND revoked_at IS NULL`, [id]);
  const codes: string[] = [];
  for (let i = 0; i < RECOVERY_CODE_COUNT; i++) {
    const raw = Array.from(randomBytes(10), (b) => RECOVERY_ALPHABET[b & 31]).join('');
    codes.push(`${raw.slice(0, 5)}-${raw.slice(5)}`);
    await c.query(`INSERT INTO ${t.codes} (${t.col}, code_hash) VALUES ($1, $2)`, [id, recoveryHash(deps.box, kind, raw)]);
  }
  return codes;
}

const recoveryHash = (box: SecretBox, kind: SubjectKind, normalized: string) => box.keyedHash(`recovery:${kind}`, normalized);

/**
 * Checks a TOTP code or a recovery code and CONSUMES it: a TOTP time-step can never be accepted twice and a
 * recovery code works once. The consumption is atomic in SQL, so two simultaneous requests cannot both win.
 * Runs on the caller's transaction, so the action it unlocks commits or rolls back together with it.
 */
export async function verifySecondFactor(
  c: pg.PoolClient,
  deps: MfaDeps,
  kind: SubjectKind,
  id: string,
  rawCode: string,
  nowMs = Date.now(),
): Promise<boolean> {
  const t = T[kind];
  const code = rawCode.trim();
  const row = await getRow(c, kind, id);
  if (!isEnabled(row)) return false;

  if (/^\d{6}$/.test(code)) {
    const step = matchTotp(deps.box.open(row!.secret_enc, aad(kind, id)), code, nowMs);
    if (step === null) return false;
    const r = await c.query(`UPDATE ${t.mfa} SET last_used_step = $2 WHERE ${t.col} = $1 AND last_used_step < $2`, [id, step]);
    return r.rowCount === 1;
  }

  const normalized = code.replace(/[\s-]/g, '').toUpperCase();
  if (!/^[A-Z2-7]{10}$/.test(normalized)) return false;
  const r = await c.query<{ ok: boolean }>(`SELECT ${t.useCode}($1) AS ok`, [recoveryHash(deps.box, kind, normalized)]);
  return r.rows[0]!.ok;
}

export async function disable(c: pg.PoolClient, kind: SubjectKind, id: string): Promise<void> {
  const t = T[kind];
  await c.query(`UPDATE ${t.mfa} SET disabled_at = now() WHERE ${t.col} = $1`, [id]);
  await c.query(`UPDATE ${t.codes} SET revoked_at = now() WHERE ${t.col} = $1 AND used_at IS NULL AND revoked_at IS NULL`, [id]);
}

export async function unusedRecoveryCodeCount(c: pg.PoolClient, kind: SubjectKind, id: string): Promise<number> {
  const t = T[kind];
  const r = await c.query<{ n: string }>(
    `SELECT count(*) AS n FROM ${t.codes} WHERE ${t.col} = $1 AND used_at IS NULL AND revoked_at IS NULL`,
    [id],
  );
  return Number(r.rows[0]!.n);
}
