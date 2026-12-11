import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import pg from 'pg';
import { Api, PASSWORD, appClient, codeFor, makeApp, uniqueEmail, type Session, type TestApp } from './helpers.js';
import { OWNER_URL } from './env.js';

let t: TestApp;
let api: Api;
let owner: pg.Client;

beforeAll(async () => {
  t = await makeApp();
  api = new Api(t);
  owner = new pg.Client({ connectionString: OWNER_URL });
  await owner.connect();
});
afterAll(async () => {
  await owner.end();
  await t.close();
});

const login = (email: string, password = PASSWORD) => api.call('POST', '/v1/auth/login', undefined, { email, password });
const sessionOf = async (label: string, opts: { verify?: boolean; mfa?: boolean } = {}) => api.signUp(label, opts);
const me = async (s: Session) => (await api.call('GET', '/v1/me', s.token)).body;

// ===========================================================================
describe('email verification', () => {
  it('sends a verification email on registration and leaves the account unverified', async () => {
    const s = await sessionOf('ev1', { verify: false });
    expect(t.mailer.sent.filter((m) => m.to === s.email && m.subject.includes('Confirm your email'))).toHaveLength(1);
    expect((await me(s)).emailVerified).toBe(false);
  });

  it('verifies with the emailed code, exactly once', async () => {
    const s = await sessionOf('ev2', { verify: false });
    const token = api.tokenFromMail(s.email, 'Confirm your email');
    expect((await api.call('POST', '/v1/auth/email/verify', undefined, { token })).status).toBe(200);
    expect((await me(s)).emailVerified).toBe(true);
    const again = await api.call('POST', '/v1/auth/email/verify', undefined, { token });
    expect(again.status).toBe(400);
    expect(again.body.error.code).toBe('invalid_token');
  });

  it('rejects unknown, expired and superseded codes with one generic error', async () => {
    const s = await sessionOf('ev3', { verify: false });
    const first = api.tokenFromMail(s.email, 'Confirm your email');
    await api.call('POST', '/v1/auth/email/resend', s.token);
    const second = api.tokenFromMail(s.email, 'Confirm your email');
    expect(second).not.toBe(first);

    const garbage = await api.call('POST', '/v1/auth/email/verify', undefined, { token: 'x'.repeat(43) });
    expect(garbage.body.error.code).toBe('invalid_token');

    await owner.query("UPDATE email_verification_tokens SET expires_at = now() - interval '1 minute' WHERE user_id = $1", [s.userId]);
    const expired = await api.call('POST', '/v1/auth/email/verify', undefined, { token: second });
    expect(expired.body.error.code).toBe('invalid_token');
    expect((await me(s)).emailVerified).toBe(false);
  });

  it('voids all outstanding codes once one is used', async () => {
    const s = await sessionOf('ev4', { verify: false });
    const first = api.tokenFromMail(s.email, 'Confirm your email');
    await api.call('POST', '/v1/auth/email/resend', s.token);
    const second = api.tokenFromMail(s.email, 'Confirm your email');
    expect((await api.call('POST', '/v1/auth/email/verify', undefined, { token: second })).status).toBe(200);
    expect((await api.call('POST', '/v1/auth/email/verify', undefined, { token: first })).status).toBe(400);
  });

  it('a code issued for an old address cannot verify a changed address', async () => {
    const s = await sessionOf('ev5', { verify: false });
    const token = api.tokenFromMail(s.email, 'Confirm your email');
    await owner.query('UPDATE users SET email = $2 WHERE id = $1', [s.userId, uniqueEmail('changed')]);
    expect((await api.call('POST', '/v1/auth/email/verify', undefined, { token })).status).toBe(400);
  });

  it('stores only a hash of the code', async () => {
    const s = await sessionOf('ev6', { verify: false });
    const token = api.tokenFromMail(s.email, 'Confirm your email');
    const rows = await owner.query('SELECT encode(token_hash, \'hex\') AS h FROM email_verification_tokens WHERE user_id = $1', [s.userId]);
    expect(JSON.stringify(rows.rows)).not.toContain(token);
  });

  it('limits how many verification emails can be requested per hour', async () => {
    const s = await sessionOf('ev7', { verify: false }); // registration sent #1
    expect((await api.call('POST', '/v1/auth/email/resend', s.token)).status).toBe(200); // #2
    expect((await api.call('POST', '/v1/auth/email/resend', s.token)).status).toBe(200); // #3
    const blocked = await api.call('POST', '/v1/auth/email/resend', s.token);
    expect(blocked.status).toBe(429);
    expect(blocked.body.error.code).toBe('verification_rate_limited');
  });

  it('resend on a verified account is a harmless no-op', async () => {
    const s = await sessionOf('ev8');
    const before = t.mailer.sent.length;
    const r = await api.call('POST', '/v1/auth/email/resend', s.token);
    expect(r.body).toEqual({ alreadyVerified: true });
    expect(t.mailer.sent.length).toBe(before);
  });

  it('unverified accounts cannot create a business, invite, or accept an invitation', async () => {
    const unverified = await sessionOf('ev9', { verify: false });
    const create = await api.call('POST', '/v1/businesses', unverified.token, { legalName: 'Nope Traders Ltd' });
    expect(create.status).toBe(403);
    expect(create.body.error.code).toBe('email_not_verified');

    // Invitation acceptance is also enforced in the DATABASE, not only on the route.
    const boss = await sessionOf('ev10');
    const biz = await api.createBusiness(boss);
    const invitee = await sessionOf('ev11', { verify: false });
    const before = t.mailer.sent.length;
    const inv = await api.call('POST', `/v1/businesses/${biz}/invitations`, boss.token, { email: invitee.email, role: 'staff' });
    expect(inv.status).toBe(201);
    const token = /\n([A-Za-z0-9_-]{43})\n/.exec(t.mailer.sent.slice(before).find((m) => m.to === invitee.email)!.text)![1]!;
    expect((await api.call('POST', '/v1/invitations/accept', invitee.token, { token })).status).toBe(403);

    const c = await appClient();
    try {
      await c.query('BEGIN');
      await c.query("SELECT set_config('elan.user_id', $1, true)", [invitee.userId]);
      await expect(c.query('SELECT * FROM elan.accept_invitation(decode($1, \'hex\'))', ['00'.repeat(32)])).rejects.toMatchObject({ code: 'EL002' });
      await c.query('ROLLBACK');
    } finally {
      await c.end();
    }

    await api.verifyEmail(invitee);
    expect((await api.call('POST', '/v1/invitations/accept', invitee.token, { token })).status).toBe(200);
  });
});

// ===========================================================================
describe('two-factor enrolment', () => {
  it('requires a verified email and the current password', async () => {
    const unverified = await sessionOf('mf1', { verify: false });
    expect((await api.call('POST', '/v1/auth/mfa/enroll', unverified.token, { password: PASSWORD })).body.error.code).toBe('email_not_verified');

    const s = await sessionOf('mf2');
    const wrong = await api.call('POST', '/v1/auth/mfa/enroll', s.token, { password: 'not-the-password-123' });
    expect(wrong.status).toBe(403);
    expect(wrong.body.error.code).toBe('invalid_password');
  });

  it('shows the secret once, confirms with a valid code and returns 10 well-formed recovery codes', async () => {
    const s = await sessionOf('mf3');
    const enroll = await api.call('POST', '/v1/auth/mfa/enroll', s.token, { password: PASSWORD });
    expect(enroll.status).toBe(200);
    expect(enroll.body.otpauthUri).toContain(`secret=${enroll.body.secret}`);
    expect((await me(s)).mfaEnabled).toBe(false); // not active until confirmed

    const bad = await api.call('POST', '/v1/auth/mfa/confirm', s.token, { code: '000000' });
    expect(bad.body.error.code).toBe('invalid_code');

    const ok = await api.call('POST', '/v1/auth/mfa/confirm', s.token, { code: codeFor(enroll.body.secret) });
    expect(ok.status).toBe(200);
    expect(ok.body.recoveryCodes).toHaveLength(10);
    for (const code of ok.body.recoveryCodes) expect(code).toMatch(/^[A-Z2-7]{5}-[A-Z2-7]{5}$/);
    expect(new Set(ok.body.recoveryCodes).size).toBe(10);
    expect((await me(s)).mfaEnabled).toBe(true);

    expect((await api.call('POST', '/v1/auth/mfa/enroll', s.token, { password: PASSWORD })).status).toBe(409);
  });

  it('turning 2FA on signs out every other session', async () => {
    const s = await sessionOf('mf4');
    const other = (await login(s.email)).body.token as string;
    expect((await api.call('GET', '/v1/me', other)).status).toBe(200);
    await api.enableMfa(s);
    expect((await api.call('GET', '/v1/me', other)).status).toBe(401);
    expect((await api.call('GET', '/v1/me', s.token)).status).toBe(200);
  });

  it('never stores the seed or the recovery codes in the clear', async () => {
    const s = await sessionOf('mf5', { mfa: true });
    const row = await owner.query('SELECT secret_enc FROM user_mfa WHERE user_id = $1', [s.userId]);
    const blob = row.rows[0].secret_enc as Buffer;
    expect(blob.toString('latin1')).not.toContain(s.mfa!.secret);
    expect(blob.toString('utf8')).not.toContain(s.mfa!.secret);
    const codes = await owner.query("SELECT encode(code_hash, 'hex') AS h FROM mfa_recovery_codes WHERE user_id = $1", [s.userId]);
    expect(codes.rowCount).toBe(10);
    for (const c of s.mfa!.recoveryCodes) expect(JSON.stringify(codes.rows)).not.toContain(c.replace('-', ''));
  });
});

// ===========================================================================
describe('signing in with two-factor authentication', () => {
  it('a correct password alone yields a challenge, never a session', async () => {
    const s = await sessionOf('lg1', { mfa: true });
    const r = await login(s.email);
    expect(r.status).toBe(200);
    expect(r.body.mfaRequired).toBe(true);
    expect(r.body.token).toBeUndefined();
    expect(r.body.challengeToken).toMatch(/^[A-Za-z0-9_-]{43}$/);
  });

  it('completes with a valid code; the new session is already stepped up', async () => {
    const s = await sessionOf('lg2', { mfa: true });
    const ch = (await login(s.email)).body.challengeToken;
    const done = await api.call('POST', '/v1/auth/login/mfa', undefined, { challengeToken: ch, code: await api.freshCode(s) });
    expect(done.status).toBe(200);
    expect((await api.call('GET', '/v1/me', done.body.token)).body.mfaEnabled).toBe(true);
    const sessions = await owner.query('SELECT step_up_at FROM sessions WHERE user_id = $1 ORDER BY created_at DESC LIMIT 1', [s.userId]);
    expect(sessions.rows[0].step_up_at).not.toBeNull();
  });

  it('a TOTP code works once: replaying it fails', async () => {
    const s = await sessionOf('lg3', { mfa: true });
    const code = await api.freshCode(s);
    const ch1 = (await login(s.email)).body.challengeToken;
    expect((await api.call('POST', '/v1/auth/login/mfa', undefined, { challengeToken: ch1, code })).status).toBe(200);
    const ch2 = (await login(s.email)).body.challengeToken;
    const replay = await api.call('POST', '/v1/auth/login/mfa', undefined, { challengeToken: ch2, code });
    expect(replay.status).toBe(400);
    expect(replay.body.error.code).toBe('invalid_code');
  });

  it('a challenge is single-use and expires', async () => {
    const s = await sessionOf('lg4', { mfa: true });
    const ch = (await login(s.email)).body.challengeToken;
    expect((await api.call('POST', '/v1/auth/login/mfa', undefined, { challengeToken: ch, code: await api.freshCode(s) })).status).toBe(200);
    const reuse = await api.call('POST', '/v1/auth/login/mfa', undefined, { challengeToken: ch, code: await api.freshCode(s) });
    expect(reuse.status).toBe(401);
    expect(reuse.body.error.code).toBe('invalid_challenge');

    const ch2 = (await login(s.email)).body.challengeToken;
    await owner.query("UPDATE mfa_challenges SET expires_at = now() - interval '1 second' WHERE user_id = $1 AND consumed_at IS NULL", [s.userId]);
    const late = await api.call('POST', '/v1/auth/login/mfa', undefined, { challengeToken: ch2, code: await api.freshCode(s) });
    expect(late.body.error.code).toBe('invalid_challenge');
  });

  it('five wrong codes burn the challenge and lock the account, even against the right code afterwards', async () => {
    const s = await sessionOf('lg5', { mfa: true });
    const ch = (await login(s.email)).body.challengeToken;
    for (let i = 0; i < 5; i++) {
      const r = await api.call('POST', '/v1/auth/login/mfa', undefined, { challengeToken: ch, code: '000000' });
      expect(r.status).toBe(400);
    }
    const right = await api.call('POST', '/v1/auth/login/mfa', undefined, { challengeToken: ch, code: await api.freshCode(s) });
    expect(right.status).toBe(401);
    expect(right.body.error.code).toBe('invalid_challenge');
    const relogin = await login(s.email);
    expect(relogin.status).toBe(429);
    expect(relogin.body.error.code).toBe('account_locked');
  });

  it('a correct password does not wash away earlier failures (lockout cannot be dodged)', async () => {
    const s = await sessionOf('lg6', { mfa: true });
    for (let i = 0; i < 4; i++) expect((await login(s.email, 'wrong-password-1234')).status).toBe(401);
    const ch = (await login(s.email)).body.challengeToken; // password right, factor still required
    const wrong = await api.call('POST', '/v1/auth/login/mfa', undefined, { challengeToken: ch, code: '000000' });
    expect(wrong.status).toBe(400); // 5th failure overall
    expect((await login(s.email)).status).toBe(429);
  });

  it('recovery codes sign in once, in any formatting, and then stop working', async () => {
    const s = await sessionOf('lg7', { mfa: true });
    const code = s.mfa!.recoveryCodes[0]!;
    const ch1 = (await login(s.email)).body.challengeToken;
    const lowerNoDash = code.replace('-', '').toLowerCase();
    expect((await api.call('POST', '/v1/auth/login/mfa', undefined, { challengeToken: ch1, code: lowerNoDash })).status).toBe(200);
    const ch2 = (await login(s.email)).body.challengeToken;
    expect((await api.call('POST', '/v1/auth/login/mfa', undefined, { challengeToken: ch2, code })).status).toBe(400);
  });

  it('rejects a challenge token that was never issued', async () => {
    const r = await api.call('POST', '/v1/auth/login/mfa', undefined, { challengeToken: 'z'.repeat(43), code: '123456' });
    expect(r.status).toBe(401);
    expect(r.body.error.code).toBe('invalid_challenge');
  });
});

// ===========================================================================
describe('step-up for sensitive actions', () => {
  const rename = (s: Session, biz: string) => api.call('PATCH', `/v1/businesses/${biz}`, s.token, { legalName: 'Renamed Traders Ltd' });

  it('an owner without 2FA cannot change the legal identity', async () => {
    const s = await sessionOf('su1');
    const biz = await api.createBusiness(s);
    const r = await rename(s, biz);
    expect(r.status).toBe(403);
    expect(r.body.error.code).toBe('mfa_enrollment_required');
    const audit = await owner.query("SELECT 1 FROM audit_events WHERE business_id = $1 AND action = 'step_up.required'", [biz]);
    expect(audit.rowCount).toBeGreaterThan(0);
  });

  it('a stale session must step up first, then the action succeeds', async () => {
    const s = await sessionOf('su2', { mfa: true });
    const biz = await api.createBusiness(s);
    expect((await rename(s, biz)).status).toBe(200); // fresh from enrolment

    await owner.query("UPDATE sessions SET step_up_at = now() - interval '1 hour' WHERE user_id = $1", [s.userId]);
    const stale = await rename(s, biz);
    expect(stale.status).toBe(403);
    expect(stale.body.error.code).toBe('step_up_required');

    const up = await api.call('POST', '/v1/auth/step-up', s.token, { code: await api.freshCode(s) });
    expect(up.status).toBe(204);
    expect((await rename(s, biz)).status).toBe(200);
  });

  it('a session that never stepped up is blocked, and a bad code is refused and counted', async () => {
    const s = await sessionOf('su3', { mfa: true });
    const biz = await api.createBusiness(s);
    const fresh = (await login(s.email)).body; // password only
    await owner.query('UPDATE sessions SET step_up_at = NULL WHERE user_id = $1', [s.userId]);
    const loginTwo = await api.call('POST', '/v1/auth/login/mfa', undefined, { challengeToken: fresh.challengeToken, code: await api.freshCode(s) });
    await owner.query('UPDATE sessions SET step_up_at = NULL WHERE id IN (SELECT id FROM sessions WHERE user_id = $1)', [s.userId]);
    const tok = loginTwo.body.token as string;
    expect((await api.call('PATCH', `/v1/businesses/${biz}`, tok, { legalName: 'X Traders Ltd' })).body.error.code).toBe('step_up_required');
    const bad = await api.call('POST', '/v1/auth/step-up', tok, { code: '111111' });
    expect(bad.status).toBe(400);
    expect(bad.body.error.code).toBe('invalid_code');
  });

  it('staff are refused as forbidden before step-up is even considered', async () => {
    const boss = await sessionOf('su4', { mfa: true });
    const biz = await api.createBusiness(boss);
    const worker = await sessionOf('su5');
    await api.addMember(boss, biz, worker, 'staff');
    const r = await rename(worker, biz);
    expect(r.status).toBe(403);
    expect(r.body.error.code).toBe('forbidden');
  });

  it('inviting an admin and removing a member are also gated; inviting staff is not', async () => {
    const boss = await sessionOf('su6');
    const biz = await api.createBusiness(boss);
    const inviteAdmin = await api.call('POST', `/v1/businesses/${biz}/invitations`, boss.token, { email: uniqueEmail('x'), role: 'admin' });
    expect(inviteAdmin.body.error.code).toBe('mfa_enrollment_required');
    const inviteStaff = await api.call('POST', `/v1/businesses/${biz}/invitations`, boss.token, { email: uniqueEmail('y'), role: 'staff' });
    expect(inviteStaff.status).toBe(201);
  });

  it('step-up needs 2FA to exist', async () => {
    const s = await sessionOf('su7');
    const r = await api.call('POST', '/v1/auth/step-up', s.token, { code: '123456' });
    expect(r.status).toBe(400);
  });
});

// ===========================================================================
describe('managing two-factor authentication', () => {
  it('disabling needs the password AND a code, signs out other sessions and removes the requirement', async () => {
    const s = await sessionOf('dm1', { mfa: true });
    const other = (await api.call('POST', '/v1/auth/login/mfa', undefined, {
      challengeToken: (await login(s.email)).body.challengeToken,
      code: await api.freshCode(s),
    })).body.token as string;

    const noPw = await api.call('POST', '/v1/auth/mfa/disable', s.token, { password: 'wrong-password-1234', code: await api.freshCode(s) });
    expect(noPw.body.error.code).toBe('invalid_password');
    const noCode = await api.call('POST', '/v1/auth/mfa/disable', s.token, { password: PASSWORD, code: '000000' });
    expect(noCode.body.error.code).toBe('invalid_code');

    const ok = await api.call('POST', '/v1/auth/mfa/disable', s.token, { password: PASSWORD, code: await api.freshCode(s) });
    expect(ok.status).toBe(200);
    expect((await api.call('GET', '/v1/me', other)).status).toBe(401);
    expect((await login(s.email)).body.token).toBeDefined();
    expect((await me(s)).mfaEnabled).toBe(false);
    const leftover = await owner.query('SELECT count(*)::int AS n FROM mfa_recovery_codes WHERE user_id = $1 AND used_at IS NULL AND revoked_at IS NULL', [s.userId]);
    expect(leftover.rows[0].n).toBe(0);
  });

  it('can be re-enabled after disabling, with a brand-new secret', async () => {
    const s = await sessionOf('dm2', { mfa: true });
    await api.call('POST', '/v1/auth/mfa/disable', s.token, { password: PASSWORD, code: await api.freshCode(s) });
    const again = await api.enableMfa(s);
    expect(again.secret).not.toBe(s.mfa!.secret);
  });

  it('regenerating recovery codes invalidates the old set', async () => {
    const s = await sessionOf('dm3', { mfa: true });
    const r = await api.call('POST', '/v1/auth/mfa/recovery-codes', s.token, { code: await api.freshCode(s) });
    expect(r.body.recoveryCodes).toHaveLength(10);
    const ch = (await login(s.email)).body.challengeToken;
    const old = await api.call('POST', '/v1/auth/login/mfa', undefined, { challengeToken: ch, code: s.mfa!.recoveryCodes[0] });
    expect(old.status).toBe(400);
    const fresh = await api.call('POST', '/v1/auth/login/mfa', undefined, { challengeToken: ch, code: r.body.recoveryCodes[0] });
    expect(fresh.status).toBe(200);
  });
});

// ===========================================================================
describe('password recovery', () => {
  const forgot = (email: string) => api.call('POST', '/v1/auth/password/forgot', undefined, { email });
  const reset = (token: string, newPassword: string, mfaCode?: string) =>
    api.call('POST', '/v1/auth/password/reset', undefined, { token, newPassword, ...(mfaCode ? { mfaCode } : {}) });
  const NEW_PASSWORD = 'a-brand-new-passphrase-42';

  it('answers identically for known and unknown addresses, and only mails the known one', async () => {
    const s = await sessionOf('pr1');
    const before = t.mailer.sent.length;
    const known = await forgot(s.email);
    const unknown = await forgot(uniqueEmail('nobody'));
    expect(known.status).toBe(202);
    expect(unknown.status).toBe(202);
    expect(known.body).toEqual(unknown.body);
    expect(t.mailer.sent.length - before).toBe(1);
    expect(t.mailer.sent[before]!.to).toBe(s.email);
  });

  it('resets the password, signs out every session, and the token works once', async () => {
    const s = await sessionOf('pr2');
    await forgot(s.email);
    const token = api.tokenFromMail(s.email, 'Reset your ELAN password');
    expect((await reset(token, NEW_PASSWORD)).status).toBe(200);

    expect((await api.call('GET', '/v1/me', s.token)).status).toBe(401);
    expect((await login(s.email, PASSWORD)).status).toBe(401);
    expect((await login(s.email, NEW_PASSWORD)).status).toBe(200);
    const again = await reset(token, 'yet-another-passphrase-77');
    expect(again.status).toBe(400);
    expect(again.body.error.code).toBe('invalid_token');
    expect(api.mailTo(s.email, 'password was changed')).toBeDefined();
  });

  it('rejects a weak password without spending the token', async () => {
    const s = await sessionOf('pr3');
    await forgot(s.email);
    const token = api.tokenFromMail(s.email, 'Reset your ELAN password');
    const weak = await reset(token, 'short');
    expect(weak.body.error.code).toBe('weak_password');
    expect((await reset(token, NEW_PASSWORD)).status).toBe(200);
  });

  it('rejects unknown and expired tokens identically', async () => {
    const s = await sessionOf('pr4');
    await forgot(s.email);
    const token = api.tokenFromMail(s.email, 'Reset your ELAN password');
    await owner.query("UPDATE password_reset_tokens SET expires_at = now() - interval '1 second' WHERE user_id = $1", [s.userId]);
    const expired = await reset(token, NEW_PASSWORD);
    const unknown = await reset('q'.repeat(43), NEW_PASSWORD);
    expect(expired.body.error).toMatchObject({ code: 'invalid_token' });
    expect(unknown.body.error).toMatchObject({ code: 'invalid_token' });
    expect(expired.status).toBe(unknown.status);
  });

  it('a newer request does not leave older codes usable after one is used', async () => {
    const s = await sessionOf('pr5');
    await forgot(s.email);
    const first = api.tokenFromMail(s.email, 'Reset your ELAN password');
    await forgot(s.email);
    const second = api.tokenFromMail(s.email, 'Reset your ELAN password');
    expect((await reset(second, NEW_PASSWORD)).status).toBe(200);
    expect((await reset(first, 'yet-another-passphrase-77')).status).toBe(400);
  });

  it('caps reset emails per account per hour without telling the caller', async () => {
    const s = await sessionOf('pr6');
    const before = t.mailer.sent.length;
    for (let i = 0; i < 5; i++) expect((await forgot(s.email)).status).toBe(202);
    expect(t.mailer.sent.length - before).toBe(3);
  });

  it('clears a lockout and verifies the address the code was sent to', async () => {
    const s = await sessionOf('pr7', { verify: false });
    for (let i = 0; i < 5; i++) await login(s.email, 'wrong-password-1234');
    expect((await login(s.email)).status).toBe(429);
    await forgot(s.email);
    expect((await reset(api.tokenFromMail(s.email, 'Reset your ELAN password'), NEW_PASSWORD)).status).toBe(200);
    expect((await login(s.email, NEW_PASSWORD)).status).toBe(200);
    expect(((await me({ ...s, token: (await login(s.email, NEW_PASSWORD)).body.token }))).emailVerified).toBe(true);
  });

  it('stores only a hash of the code', async () => {
    const s = await sessionOf('pr8');
    await forgot(s.email);
    const token = api.tokenFromMail(s.email, 'Reset your ELAN password');
    const rows = await owner.query("SELECT encode(token_hash, 'hex') AS h FROM password_reset_tokens WHERE user_id = $1", [s.userId]);
    expect(JSON.stringify(rows.rows)).not.toContain(token);
  });

  describe('for accounts with two-factor authentication', () => {
    it('the emailed link alone is NOT enough', async () => {
      const s = await sessionOf('pr9', { mfa: true });
      await forgot(s.email);
      const token = api.tokenFromMail(s.email, 'Reset your ELAN password');
      const none = await reset(token, NEW_PASSWORD);
      expect(none.status).toBe(400);
      expect(none.body.error.code).toBe('mfa_code_required');
      const wrong = await reset(token, NEW_PASSWORD, '000000');
      expect(wrong.body.error.code).toBe('invalid_code');
      expect((await login(s.email, PASSWORD)).status).toBe(200); // password unchanged
    });

    it('succeeds with a valid code, and a wrong code leaves the token usable', async () => {
      const s = await sessionOf('pr10', { mfa: true });
      await forgot(s.email);
      const token = api.tokenFromMail(s.email, 'Reset your ELAN password');
      expect((await reset(token, NEW_PASSWORD, '111111')).status).toBe(400);
      expect((await reset(token, NEW_PASSWORD, await api.freshCode(s))).status).toBe(200);
      expect((await login(s.email, NEW_PASSWORD)).body.mfaRequired).toBe(true); // 2FA stays on
    });

    it('also accepts a recovery code, once', async () => {
      const s = await sessionOf('pr11', { mfa: true });
      await forgot(s.email);
      const token = api.tokenFromMail(s.email, 'Reset your ELAN password');
      expect((await reset(token, NEW_PASSWORD, s.mfa!.recoveryCodes[0])).status).toBe(200);
      await forgot(s.email);
      const token2 = api.tokenFromMail(s.email, 'Reset your ELAN password');
      expect((await reset(token2, 'one-more-passphrase-99', s.mfa!.recoveryCodes[0])).status).toBe(400);
    });

    it('guessing codes against a reset token locks the account', async () => {
      const s = await sessionOf('pr12', { mfa: true });
      await forgot(s.email);
      const token = api.tokenFromMail(s.email, 'Reset your ELAN password');
      for (let i = 0; i < 5; i++) expect((await reset(token, NEW_PASSWORD, '000000')).status).toBe(400);
      const locked = await reset(token, NEW_PASSWORD, await api.freshCode(s));
      expect(locked.status).toBe(429);
    });
  });
});

// ===========================================================================
describe('database protections for the new tables', () => {
  it('a user can never read another user\'s 2FA row, and secrets-by-hash columns are unreadable', async () => {
    const a = await sessionOf('db1', { mfa: true });
    const b = await sessionOf('db2', { mfa: true });
    const c = await appClient();
    try {
      await c.query('BEGIN');
      await c.query("SELECT set_config('elan.user_id', $1, true)", [b.userId]);
      expect((await c.query('SELECT 1 FROM user_mfa WHERE user_id = $1', [a.userId])).rowCount).toBe(0);
      expect((await c.query('SELECT 1 FROM user_mfa WHERE user_id = $1', [b.userId])).rowCount).toBe(1);
      expect((await c.query('SELECT 1 FROM mfa_recovery_codes WHERE user_id = $1', [a.userId])).rowCount).toBe(0);
      await expect(c.query('SELECT code_hash FROM mfa_recovery_codes')).rejects.toMatchObject({ code: '42501' });
      await c.query('ROLLBACK');

      await c.query('BEGIN'); // no context at all: fail closed
      expect((await c.query('SELECT 1 FROM user_mfa')).rowCount).toBe(0);
      await c.query('ROLLBACK');
    } finally {
      await c.end();
    }
  });

  it('pre-auth token tables are reachable only through their functions', async () => {
    const c = await appClient();
    try {
      for (const table of ['mfa_challenges', 'password_reset_tokens']) {
        await expect(c.query(`SELECT * FROM ${table}`)).rejects.toMatchObject({ code: '42501' });
        await expect(c.query(`INSERT INTO ${table} DEFAULT VALUES`)).rejects.toMatchObject({ code: '42501' });
      }
      await expect(c.query('SELECT token_hash FROM email_verification_tokens')).rejects.toMatchObject({ code: '42501' });
    } finally {
      await c.end();
    }
  });

  it('one user cannot plant a recovery code or TOTP row on another user', async () => {
    const a = await sessionOf('db3');
    const b = await sessionOf('db4');
    const c = await appClient();
    try {
      await c.query('BEGIN');
      await c.query("SELECT set_config('elan.user_id', $1, true)", [b.userId]);
      await expect(
        c.query('INSERT INTO mfa_recovery_codes (user_id, code_hash) VALUES ($1, $2)', [a.userId, Buffer.alloc(32, 1)]),
      ).rejects.toMatchObject({ code: '42501' });
      await c.query('ROLLBACK');
      await c.query('BEGIN');
      await c.query("SELECT set_config('elan.user_id', $1, true)", [b.userId]);
      await expect(
        c.query('INSERT INTO user_mfa (user_id, secret_enc) VALUES ($1, $2)', [a.userId, Buffer.alloc(40, 1)]),
      ).rejects.toMatchObject({ code: '42501' });
      await c.query('ROLLBACK');
    } finally {
      await c.end();
    }
  });
});
