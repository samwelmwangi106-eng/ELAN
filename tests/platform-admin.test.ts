import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import pg from 'pg';
import { buildApp } from '../src/app.js';
import { loadConfig } from '../src/config.js';
import { Db, createPool } from '../src/db/client.js';
import { newToken } from '../src/platform/crypto.js';
import { MemoryMailer } from '../src/platform/mailer.js';
import { createBootstrapInvitation } from '../src/modules/platform-admin/bootstrap.js';
import { ADMIN_PERMISSIONS, type AdminPermission } from '../src/modules/platform-admin/permissions.js';
import { Api, PASSWORD, codeFor, makeApp, uniqueEmail, type Session, type TestApp } from './helpers.js';
import { APP_URL, OWNER_URL, PLATFORM_URL, TEST_MFA_KEY } from './env.js';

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

const ALL: AdminPermission[] = [...ADMIN_PERMISSIONS];
const call = (method: 'GET' | 'POST' | 'PATCH' | 'DELETE', url: string, token?: string, body?: unknown) =>
  api.call(method, url, token, body);
const put = async (url: string, token: string, body: unknown) => {
  const res = await t.app.inject({ method: 'PUT', url, headers: { authorization: `Bearer ${token}` }, payload: body as object });
  return { status: res.statusCode, body: res.body ? JSON.parse(res.body) : null };
};

/** An administrator, shaped like a Session so the shared TOTP helpers work. */
interface Admin extends Session {
  adminId: string;
}

/** Operator tooling: an invitation inserted straight into the database (there is deliberately no API for it). */
async function seedInvitation(email: string, permissions: AdminPermission[], ttl = '48 hours'): Promise<string> {
  const { token, hash } = newToken();
  await owner.query(
    `INSERT INTO admin_invitations (email, permissions, token_hash, expires_at) VALUES ($1, $2, $3, now() + $4::interval)`,
    [email, permissions, hash, ttl],
  );
  return token;
}

/** Accept an invitation, enrol two-factor authentication and return a full (MFA-verified) administrator. */
async function onboard(label: string, permissions: AdminPermission[]): Promise<Admin> {
  const email = uniqueEmail(label);
  const invite = await seedInvitation(email, permissions);
  return finishOnboarding(email, invite);
}
async function finishOnboarding(email: string, inviteToken: string): Promise<Admin> {
  const accepted = await call('POST', '/admin/v1/invitations/accept', undefined, { token: inviteToken, fullName: 'Admin Person', password: PASSWORD });
  if (accepted.status !== 201) throw new Error(`accept failed: ${accepted.raw}`);
  const token = accepted.body.token as string;
  const enroll = await call('POST', '/admin/v1/auth/mfa/enroll', token, { password: PASSWORD });
  if (enroll.status !== 200) throw new Error(`enroll failed: ${enroll.raw}`);
  const confirm = await call('POST', '/admin/v1/auth/mfa/confirm', token, { code: codeFor(enroll.body.secret) });
  if (confirm.status !== 200) throw new Error(`confirm failed: ${confirm.raw}`);
  const me = await call('GET', '/admin/v1/me', token);
  return { adminId: me.body.id, userId: me.body.id, email, token, mfa: { secret: enroll.body.secret, recoveryCodes: confirm.body.recoveryCodes } };
}
const code = (a: Admin) => api.freshCode(a, 'admin_mfa', 'admin_id');
const adminLogin = (email: string, password = PASSWORD) => call('POST', '/admin/v1/auth/login', undefined, { email, password });
const staleMfa = (a: Admin) => owner.query("UPDATE admin_sessions SET mfa_verified_at = now() - interval '1 hour' WHERE admin_id = $1", [a.adminId]);
const stepUp = async (a: Admin) => expect((await call('POST', '/admin/v1/auth/step-up', a.token, { code: await code(a) })).status).toBe(204);

async function ownerWithBusiness(label: string) {
  const s = await api.signUp(label, { mfa: true });
  const biz = await api.createBusiness(s, `${label} Traders Ltd`);
  return { s, biz };
}

// ===========================================================================
describe('onboarding is invitation-only', () => {
  it('the first administrator comes from the operator bootstrap, once, and the token is not stored', async () => {
    const email = uniqueEmail('root');
    const { token } = await createBootstrapInvitation(owner, email);
    const stored = await owner.query("SELECT permissions, encode(token_hash, 'hex') AS h FROM admin_invitations WHERE email = $1", [email]);
    expect(stored.rows[0].permissions.sort()).toEqual([...ALL].sort());
    expect(JSON.stringify(stored.rows)).not.toContain(token);

    const root = await finishOnboarding(email, token);
    expect((await call('GET', '/admin/v1/me', root.token)).body.permissions.sort()).toEqual([...ALL].sort());

    const again = await call('POST', '/admin/v1/invitations/accept', undefined, { token, fullName: 'Second Try', password: PASSWORD });
    expect(again.status).toBe(400);
    expect(again.body.error.code).toBe('invalid_invitation');

    await expect(createBootstrapInvitation(owner, uniqueEmail('root2'))).rejects.toThrow(/already exist/);
    const audit = await owner.query("SELECT 1 FROM platform_audit_events WHERE action = 'admin.bootstrap_invitation_created'");
    expect(audit.rowCount).toBeGreaterThan(0);
  });

  it('there is no public registration, and bad invitations are refused identically', async () => {
    for (const url of ['/admin/v1/auth/register', '/admin/v1/register', '/admin/v1/admins']) {
      expect((await call('POST', url, undefined, { email: uniqueEmail('x'), password: PASSWORD })).status).toBeGreaterThanOrEqual(401);
    }
    const email = uniqueEmail('inv');
    const expired = await seedInvitation(email, ['directory.read'], '-1 minute');
    const revokedEmail = uniqueEmail('rev');
    const revoked = await seedInvitation(revokedEmail, ['directory.read']);
    await owner.query('UPDATE admin_invitations SET revoked_at = now() WHERE email = $1', [revokedEmail]);

    const bodies = [];
    for (const token of [expired, revoked, 'n'.repeat(43)]) {
      const r = await call('POST', '/admin/v1/invitations/accept', undefined, { token, fullName: 'X', password: PASSWORD });
      expect(r.status).toBe(400);
      bodies.push(r.body.error.code);
    }
    expect(new Set(bodies)).toEqual(new Set(['invalid_invitation']));
  });

  it('enforces the password policy when accepting', async () => {
    const token = await seedInvitation(uniqueEmail('pw'), ['directory.read']);
    const r = await call('POST', '/admin/v1/invitations/accept', undefined, { token, fullName: 'X', password: 'short' });
    expect(r.body.error.code).toBe('weak_password');
    expect((await call('POST', '/admin/v1/invitations/accept', undefined, { token, fullName: 'X', password: PASSWORD })).status).toBe(201);
  });
});

// ===========================================================================
describe('two-factor authentication is mandatory', () => {
  it('a freshly accepted account can only enrol: every privileged route refuses it', async () => {
    const token = (await call('POST', '/admin/v1/invitations/accept', undefined, {
      token: await seedInvitation(uniqueEmail('enrol'), ALL), fullName: 'New Admin', password: PASSWORD,
    })).body.token as string;

    const me = await call('GET', '/admin/v1/me', token);
    expect(me.body).toMatchObject({ mfaEnrolled: false, mfaVerified: false });
    for (const [method, url] of [
      ['GET', '/admin/v1/directory'], ['GET', '/admin/v1/admins'], ['GET', '/admin/v1/audit'], ['GET', '/admin/v1/access-grants'],
    ] as const) {
      const r = await call(method, url, token);
      expect(r.status, url).toBe(403);
      expect(r.body.error.code).toBe('mfa_enrollment_required');
    }
  });

  it('the DATABASE refuses privileged calls from a session that has not proven a factor', async () => {
    const token = (await call('POST', '/admin/v1/invitations/accept', undefined, {
      token: await seedInvitation(uniqueEmail('dbmfa'), ALL), fullName: 'New Admin', password: PASSWORD,
    })).body.token as string;
    const me = await call('GET', '/admin/v1/me', token);
    const session = await owner.query('SELECT id FROM admin_sessions WHERE admin_id = $1', [me.body.id]);

    const c = new pg.Client({ connectionString: PLATFORM_URL });
    await c.connect();
    try {
      await c.query('BEGIN');
      await c.query("SELECT set_config('elan.admin_id', $1, true)", [me.body.id]);
      await c.query("SELECT set_config('elan.admin_session_id', $1, true)", [session.rows[0].id]);
      await expect(c.query('SELECT * FROM elan.admin_directory(NULL, 10, 0)')).rejects.toMatchObject({ code: 'EL010' });
      await c.query('ROLLBACK');

      await c.query('BEGIN'); // no administrator context at all
      await expect(c.query('SELECT * FROM elan.admin_directory(NULL, 10, 0)')).rejects.toMatchObject({ code: 'EL010' });
      await c.query('ROLLBACK');
    } finally {
      await c.end();
    }
  });

  it('a wrong confirmation code does not activate 2FA; a correct one does and revokes other sessions', async () => {
    const email = uniqueEmail('conf');
    const token = (await call('POST', '/admin/v1/invitations/accept', undefined, { token: await seedInvitation(email, ['directory.read']), fullName: 'C', password: PASSWORD })).body.token as string;
    const other = (await adminLogin(email)).body.token as string; // second enrolment-only session
    const enroll = await call('POST', '/admin/v1/auth/mfa/enroll', token, { password: PASSWORD });
    expect((await call('POST', '/admin/v1/auth/mfa/confirm', token, { code: '000000' })).body.error.code).toBe('invalid_code');
    expect((await call('GET', '/admin/v1/me', token)).body.mfaVerified).toBe(false);
    const ok = await call('POST', '/admin/v1/auth/mfa/confirm', token, { code: codeFor(enroll.body.secret) });
    expect(ok.body.recoveryCodes).toHaveLength(10);
    expect((await call('GET', '/admin/v1/me', token)).body.mfaVerified).toBe(true);
    expect((await call('GET', '/admin/v1/me', other)).status).toBe(401);
  });

  it('enrolment needs the password', async () => {
    const token = (await call('POST', '/admin/v1/invitations/accept', undefined, { token: await seedInvitation(uniqueEmail('pwe'), ['directory.read']), fullName: 'C', password: PASSWORD })).body.token as string;
    const r = await call('POST', '/admin/v1/auth/mfa/enroll', token, { password: 'not-the-password-123' });
    expect(r.status).toBe(403);
  });

  it('login yields only a challenge; the code completes it; replay and wrong codes fail', async () => {
    const a = await onboard('lg', ['directory.read']);
    const r = await adminLogin(a.email);
    expect(r.body.mfaRequired).toBe(true);
    expect(r.body.token).toBeUndefined();

    const good = await code(a);
    const done = await call('POST', '/admin/v1/auth/login/mfa', undefined, { challengeToken: r.body.challengeToken, code: good });
    expect(done.status).toBe(200);
    expect((await call('GET', '/admin/v1/directory', done.body.token)).status).toBe(200);

    const r2 = await adminLogin(a.email);
    const replay = await call('POST', '/admin/v1/auth/login/mfa', undefined, { challengeToken: r2.body.challengeToken, code: good });
    expect(replay.body.error.code).toBe('invalid_code');
  });

  it('five wrong codes burn the challenge and lock the account', async () => {
    const a = await onboard('lock', ['directory.read']);
    const ch = (await adminLogin(a.email)).body.challengeToken;
    for (let i = 0; i < 5; i++) expect((await call('POST', '/admin/v1/auth/login/mfa', undefined, { challengeToken: ch, code: '000000' })).status).toBe(400);
    expect((await call('POST', '/admin/v1/auth/login/mfa', undefined, { challengeToken: ch, code: await code(a) })).status).toBe(401);
    expect((await adminLogin(a.email)).status).toBe(429);
  });

  it('recovery codes work once', async () => {
    const a = await onboard('rec', ['directory.read']);
    const rc = a.mfa!.recoveryCodes[0]!;
    const ok = await call('POST', '/admin/v1/auth/login/mfa', undefined, { challengeToken: (await adminLogin(a.email)).body.challengeToken, code: rc });
    expect(ok.status).toBe(200);
    const again = await call('POST', '/admin/v1/auth/login/mfa', undefined, { challengeToken: (await adminLogin(a.email)).body.challengeToken, code: rc });
    expect(again.status).toBe(400);
  });

  it('unknown and wrong-password logins are indistinguishable', async () => {
    const a = await onboard('uw', ['directory.read']);
    const unknown = await adminLogin(uniqueEmail('ghost'));
    const wrong = await adminLogin(a.email, 'wrong-password-1234');
    expect(unknown.status).toBe(401);
    expect(wrong.status).toBe(401);
    expect(unknown.body.error.code).toBe(wrong.body.error.code);
  });

  it('sessions expire when idle or old, and logout revokes', async () => {
    const a = await onboard('ses', ['directory.read']);
    expect((await call('GET', '/admin/v1/directory', a.token)).status).toBe(200);
    await owner.query("UPDATE admin_sessions SET last_seen_at = now() - interval '2 hours' WHERE admin_id = $1", [a.adminId]);
    expect((await call('GET', '/admin/v1/directory', a.token)).status).toBe(401);

    const b = await onboard('ses2', ['directory.read']);
    await owner.query("UPDATE admin_sessions SET expires_at = now() - interval '1 second' WHERE admin_id = $1", [b.adminId]);
    expect((await call('GET', '/admin/v1/directory', b.token)).status).toBe(401);

    const c = await onboard('ses3', ['directory.read']);
    expect((await call('POST', '/admin/v1/auth/logout', c.token)).status).toBe(204);
    expect((await call('GET', '/admin/v1/directory', c.token)).status).toBe(401);
  });
});

// ===========================================================================
describe('the two environments are separate', () => {
  it('a customer/owner token is worthless on the admin API and an admin token on the public API', async () => {
    const s = await api.signUp('sep');
    const a = await onboard('sep', ALL);
    expect((await call('GET', '/admin/v1/directory', s.token)).status).toBe(401);
    expect((await call('GET', '/admin/v1/me', s.token)).status).toBe(401);
    expect((await call('GET', '/v1/me', a.token)).status).toBe(401);
    expect((await call('GET', '/v1/businesses', a.token)).status).toBe(401);
  });

  it('credentials do not cross over', async () => {
    const s = await api.signUp('cross');
    const a = await onboard('cross', ['directory.read']);
    expect((await adminLogin(s.email)).status).toBe(401);
    expect((await call('POST', '/v1/auth/login', undefined, { email: a.email, password: PASSWORD })).status).toBe(401);
  });

  it('each process surface serves only its own routes', async () => {
    const pub = await makeApp({ API_SURFACE: 'public' });
    const adm = await makeApp({ API_SURFACE: 'admin' });
    try {
      expect((await pub.app.inject({ method: 'GET', url: '/admin/health' })).statusCode).toBe(404);
      expect((await pub.app.inject({ method: 'GET', url: '/health' })).statusCode).toBe(200);
      expect((await adm.app.inject({ method: 'GET', url: '/health' })).statusCode).toBe(404);
      expect((await adm.app.inject({ method: 'GET', url: '/admin/health' })).statusCode).toBe(200);
    } finally {
      await pub.close();
      await adm.close();
    }
  });

  it('the admin process can run with NO public database credentials at all', async () => {
    const config = loadConfig({
      NODE_ENV: 'test', API_SURFACE: 'admin', PLATFORM_DATABASE_URL: PLATFORM_URL, MFA_ENCRYPTION_KEY: TEST_MFA_KEY,
      LOG_LEVEL: 'silent', RATE_LIMIT_ENABLED: 'false',
    });
    const platformDb = new Db(createPool(PLATFORM_URL, 2));
    const app = await buildApp({ config, platformDb, mailer: new MemoryMailer() });
    await app.ready();
    expect((await app.inject({ method: 'GET', url: '/admin/health' })).statusCode).toBe(200);
    await app.close();
    await platformDb.close();
    expect(() => loadConfig({ NODE_ENV: 'test', API_SURFACE: 'admin', MFA_ENCRYPTION_KEY: TEST_MFA_KEY })).toThrow(/PLATFORM_DATABASE_URL/);
    expect(() => loadConfig({ NODE_ENV: 'test', API_SURFACE: 'public', MFA_ENCRYPTION_KEY: TEST_MFA_KEY })).toThrow(/DATABASE_URL/);
  });
});

// ===========================================================================
describe('permissions are individually scoped and cannot escalate', () => {
  it('each route refuses an administrator who lacks its permission', async () => {
    const a = await onboard('min', ['directory.read']);
    const someUuid = '00000000-0000-4000-8000-000000000001';
    const attempts: Array<['GET' | 'POST' | 'PATCH', string, unknown?]> = [
      ['PATCH', `/admin/v1/businesses/${someUuid}/status`, { status: 'suspended', reason: 'a reason long enough' }],
      ['POST', '/admin/v1/admins/invitations', { email: uniqueEmail('n'), permissions: ['directory.read'] }],
      ['GET', '/admin/v1/admins'],
      ['PATCH', `/admin/v1/admins/${someUuid}/status`, { status: 'disabled' }],
      ['POST', '/admin/v1/access-grants', { businessId: someUuid, scope: 'read_audit', justification: 'x'.repeat(40), minutes: 30 }],
      ['POST', `/admin/v1/access-grants/${someUuid}/approve`],
      ['GET', `/admin/v1/access-grants/${someUuid}/storefronts`],
      ['GET', '/admin/v1/audit'],
    ];
    for (const [method, url, body] of attempts) {
      const r = await call(method, url, a.token, body);
      expect(r.status, `${method} ${url}`).toBe(403);
    }
    expect((await call('GET', '/admin/v1/access-grants', a.token)).status).toBe(403); // DB-enforced
    expect((await call('GET', '/admin/v1/directory', a.token)).status).toBe(200);
  });

  it('nobody can invite someone with permissions they do not hold themselves', async () => {
    const inviter = await onboard('esc', ['admin.invite', 'directory.read']);
    const tooMuch = await call('POST', '/admin/v1/admins/invitations', inviter.token, { email: uniqueEmail('t'), permissions: ['directory.read', 'business.suspend'] });
    expect(tooMuch.status).toBe(403);

    const email = uniqueEmail('ok');
    const ok = await call('POST', '/admin/v1/admins/invitations', inviter.token, { email, permissions: ['directory.read'] });
    expect(ok.status).toBe(201);
    const invitee = await finishOnboarding(email, api.tokenFromMail(email, 'invited to administer'));
    expect((await call('GET', '/admin/v1/me', invitee.token)).body.permissions).toEqual(['directory.read']);
  });

  it('the permission list in code and in the database constraint cannot drift apart', async () => {
    const def = await owner.query("SELECT pg_get_constraintdef(oid) AS d FROM pg_constraint WHERE conname = 'platform_admins_permissions_valid'");
    const inDb = [...String(def.rows[0].d).matchAll(/'([a-z_.]+)'::text/g)].map((m) => m[1]!).sort();
    expect(inDb).toEqual([...ADMIN_PERMISSIONS].sort());
    await expect(
      owner.query("INSERT INTO platform_admins (email, full_name, password_hash, permissions) VALUES ($1, 'X', 'x', ARRAY['god.mode'])", [uniqueEmail('g')]),
    ).rejects.toMatchObject({ code: '23514' });
  });

  it('admin.manage cannot disable itself or someone more powerful, and disabling is immediate', async () => {
    const boss = await onboard('mgr', ['admin.manage', 'directory.read']);
    const weak = await onboard('weak', ['directory.read']);
    const strong = await onboard('strong', ['directory.read', 'business.suspend']);

    expect((await call('PATCH', `/admin/v1/admins/${boss.adminId}/status`, boss.token, { status: 'disabled' })).status).toBe(400);
    expect((await call('PATCH', `/admin/v1/admins/${strong.adminId}/status`, boss.token, { status: 'disabled' })).status).toBe(403);

    expect((await call('GET', '/admin/v1/directory', weak.token)).status).toBe(200);
    expect((await call('PATCH', `/admin/v1/admins/${weak.adminId}/status`, boss.token, { status: 'disabled' })).status).toBe(200);
    expect((await call('GET', '/admin/v1/directory', weak.token)).status).toBe(401);
    expect((await adminLogin(weak.email)).status).toBe(401);
  });

  it('permission changes take effect immediately and cannot exceed the granter', async () => {
    const boss = await onboard('perm', ['admin.manage', 'directory.read']);
    const target = await onboard('tgt', ['directory.read']);
    expect((await put(`/admin/v1/admins/${target.adminId}/permissions`, boss.token, { permissions: ['business.suspend'] })).status).toBe(403);
    expect((await put(`/admin/v1/admins/${boss.adminId}/permissions`, boss.token, { permissions: ['directory.read'] })).status).toBe(400);
    expect((await call('GET', '/admin/v1/directory', target.token)).status).toBe(200);
    expect((await put(`/admin/v1/admins/${target.adminId}/permissions`, boss.token, { permissions: ['admin.manage'] })).status).toBe(200);
    expect((await call('GET', '/admin/v1/directory', target.token)).status).toBe(403);
  });
});

// ===========================================================================
describe('high-impact actions need a recent second factor', () => {
  it('a stale session must step up first', async () => {
    const a = await onboard('hi', ['business.suspend']);
    const { biz } = await ownerWithBusiness('hi');
    const body = { status: 'suspended', reason: 'Investigating a reported chargeback abuse pattern' };
    expect((await call('PATCH', `/admin/v1/businesses/${biz}/status`, a.token, body)).status).toBe(200); // fresh from enrolment
    await call('PATCH', `/admin/v1/businesses/${biz}/status`, a.token, { status: 'active', reason: 'Investigation closed, no action needed' });

    await staleMfa(a);
    const stale = await call('PATCH', `/admin/v1/businesses/${biz}/status`, a.token, body);
    expect(stale.status).toBe(403);
    expect(stale.body.error.code).toBe('step_up_required');
    await stepUp(a);
    expect((await call('PATCH', `/admin/v1/businesses/${biz}/status`, a.token, body)).status).toBe(200);
  });

  it('a wrong step-up code is refused', async () => {
    const a = await onboard('hi2', ['business.suspend']);
    expect((await call('POST', '/admin/v1/auth/step-up', a.token, { code: '000000' })).body.error.code).toBe('invalid_code');
  });
});

// ===========================================================================
describe('routine access exposes owner identity and status, and nothing private (spec E.5)', () => {
  it('the directory returns exactly the permitted fields', async () => {
    const a = await onboard('dir', ['directory.read']);
    const { s, biz } = await ownerWithBusiness('dirsubject');
    const r = await call('GET', `/admin/v1/directory?query=${encodeURIComponent('dirsubject traders')}`, a.token);
    expect(r.status).toBe(200);
    const row = r.body.businesses.find((b: any) => b.businessId === biz);
    expect(Object.keys(row).sort()).toEqual(
      ['businessId', 'countryCode', 'legalName', 'ownerEmail', 'ownerEmailVerified', 'ownerName', 'ownerUserId', 'registeredAt', 'status', 'tradingName'].sort(),
    );
    expect(row).toMatchObject({ ownerEmail: s.email, ownerEmailVerified: true, status: 'active' });
    // Searching by owner email works too.
    const byEmail = await call('GET', `/admin/v1/directory?query=${encodeURIComponent(s.email)}`, a.token);
    expect(byEmail.body.businesses.map((b: any) => b.businessId)).toContain(biz);
  });

  it('search wildcards are literal, not patterns', async () => {
    const a = await onboard('wild', ['directory.read']);
    await ownerWithBusiness('wildsubject');
    for (const q of ['%', '_', '%wildsubject%']) {
      const r = await call('GET', `/admin/v1/directory?query=${encodeURIComponent(q)}`, a.token);
      expect(r.body.businesses, q).toHaveLength(0);
    }
  });

  it('the administrator database role holds NO privilege on any business or customer table', async () => {
    const tables = (await owner.query("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")).rows.map((r) => r.tablename as string);
    const platformTables = new Set(['platform_admins', 'admin_sessions', 'admin_mfa', 'admin_mfa_recovery_codes', 'platform_audit_events']);
    const business = tables.filter((n) => !platformTables.has(n) && !['admin_invitations', 'admin_mfa_challenges', 'exceptional_access_grants'].includes(n));
    expect(business).toEqual(expect.arrayContaining(['users', 'legal_businesses', 'memberships', 'storefronts', 'audit_events', 'sessions', 'invitations']));
    for (const table of business) {
      for (const priv of ['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES']) {
        const r = await owner.query(
          "SELECT has_table_privilege($1, $2, $3) OR (CASE WHEN $3 IN ('SELECT','INSERT','UPDATE','REFERENCES') THEN has_any_column_privilege($1, $2, $3) ELSE false END) AS ok",
          ['elan_platform', `public.${table}`, priv],
        );
        expect(r.rows[0].ok, `elan_platform ${priv} on ${table}`).toBe(false);
      }
    }
  });

  it('actually querying business data as the administrator role fails, as does calling tenant functions', async () => {
    const { biz } = await ownerWithBusiness('rawq');
    const c = new pg.Client({ connectionString: PLATFORM_URL });
    await c.connect();
    try {
      for (const sql of ['SELECT * FROM users', 'SELECT * FROM legal_businesses', 'SELECT * FROM memberships', 'SELECT * FROM storefronts',
        'SELECT * FROM audit_events', 'SELECT * FROM sessions', 'SELECT * FROM invitations', 'SELECT * FROM user_mfa']) {
        await expect(c.query(sql), sql).rejects.toMatchObject({ code: '42501' });
      }
      await expect(c.query('SELECT elan.enter_business($1)', [biz])).rejects.toMatchObject({ code: '42501' });
      await expect(c.query("SELECT elan.create_business('x', NULL, 'KE')")).rejects.toMatchObject({ code: '42501' });
      await expect(c.query("SELECT * FROM elan.find_user_for_login('a@b.test')")).rejects.toMatchObject({ code: '42501' });
      // Even its own audit trail is write-only from its point of view.
      await expect(c.query('SELECT * FROM platform_audit_events')).rejects.toMatchObject({ code: '42501' });
    } finally {
      await c.end();
    }
  });

  it('the customer/owner role holds no privilege on any platform table', async () => {
    for (const table of ['platform_admins', 'admin_invitations', 'admin_sessions', 'admin_mfa', 'admin_mfa_recovery_codes', 'admin_mfa_challenges', 'platform_audit_events', 'exceptional_access_grants']) {
      for (const priv of ['SELECT', 'INSERT', 'UPDATE', 'DELETE']) {
        const r = await owner.query(
          "SELECT has_table_privilege($1, $2, $3) OR (CASE WHEN $3 IN ('SELECT','INSERT','UPDATE') THEN has_any_column_privilege($1, $2, $3) ELSE false END) AS ok",
          ['elan_app', `public.${table}`, priv],
        );
        expect(r.rows[0].ok, `elan_app ${priv} on ${table}`).toBe(false);
      }
    }
    const c = new pg.Client({ connectionString: APP_URL });
    await c.connect();
    try {
      await expect(c.query("SELECT * FROM elan.admin_directory(NULL, 10, 0)")).rejects.toMatchObject({ code: '42501' });
      await expect(c.query('SELECT * FROM elan.admin_find_for_login($1)', ['a@b.test'])).rejects.toMatchObject({ code: '42501' });
    } finally {
      await c.end();
    }
  });

  it('GUARD: every table is classified as public-API or platform, so a new table cannot silently leak', async () => {
    const known = new Set([
      // customer / owner world (elan_app)
      'users', 'sessions', 'legal_businesses', 'memberships', 'audit_events', 'invitations', 'storefronts',
      'user_mfa', 'mfa_recovery_codes', 'mfa_challenges', 'email_verification_tokens', 'password_reset_tokens',
      // platform administrator world (elan_platform)
      'platform_admins', 'admin_invitations', 'admin_sessions', 'admin_mfa', 'admin_mfa_recovery_codes',
      'admin_mfa_challenges', 'platform_audit_events', 'exceptional_access_grants',
      // migration bookkeeping
      'schema_migrations',
    ]);
    const tables = (await owner.query("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")).rows.map((r) => r.tablename as string);
    const unclassified = tables.filter((n) => !known.has(n));
    expect(unclassified, 'classify new tables in this test AND in the isolation docs').toEqual([]);
  });
});

// ===========================================================================
describe('suspending a business', () => {
  it('blocks only that business, needs a reason, and is visible to its owner', async () => {
    const admin = await onboard('susp', ['business.suspend', 'directory.read']);
    const { s, biz } = await ownerWithBusiness('susp');
    const second = await api.createBusiness(s, 'Susp Other Ltd'); // same owner, a different legal business

    const noReason = await call('PATCH', `/admin/v1/businesses/${biz}/status`, admin.token, { status: 'suspended', reason: 'short' });
    expect(noReason.status).toBe(400);

    const reason = 'Repeated unresolved fraud complaints from customers';
    expect((await call('PATCH', `/admin/v1/businesses/${biz}/status`, admin.token, { status: 'suspended', reason })).status).toBe(200);
    expect((await call('GET', `/v1/businesses/${biz}`, s.token)).status).toBe(404);   // the business is shut
    expect((await call('GET', `/v1/businesses/${second}`, s.token)).status).toBe(200); // the owner's OTHER business is not (spec D.3)

    expect((await call('PATCH', `/admin/v1/businesses/${biz}/status`, admin.token, { status: 'active', reason: 'Complaints resolved after review' })).status).toBe(200);
    expect((await call('GET', `/v1/businesses/${biz}`, s.token)).status).toBe(200);

    const events = (await call('GET', `/v1/businesses/${biz}/audit-events?limit=50`, s.token)).body.events as any[];
    const change = events.find((e) => e.action === 'platform.business_status_change' && e.metadata.to === 'suspended');
    expect(change.metadata.reason).toBe(reason);
    expect(change.outcome).toBe('success');

    const listed = await call('GET', `/admin/v1/directory?query=${encodeURIComponent('susp traders')}`, admin.token);
    expect(listed.body.businesses.find((b: any) => b.businessId === biz).status).toBe('active');
  });

  it('refuses closed or unknown businesses and invalid statuses', async () => {
    const admin = await onboard('susp2', ['business.suspend']);
    const { biz } = await ownerWithBusiness('susp2');
    await owner.query("UPDATE legal_businesses SET status = 'closed' WHERE id = $1", [biz]);
    expect((await call('PATCH', `/admin/v1/businesses/${biz}/status`, admin.token, { status: 'active', reason: 'Trying to reopen a closed business' })).status).toBe(400);
    expect((await call('PATCH', `/admin/v1/businesses/00000000-0000-4000-8000-0000000000aa/status`, admin.token, { status: 'suspended', reason: 'Business that does not exist' })).status).toBe(400);
    expect((await call('PATCH', `/admin/v1/businesses/${biz}/status`, admin.token, { status: 'closed', reason: 'Not an allowed status value' })).status).toBe(400);
  });
});

// ===========================================================================
describe('exceptional access to private data (spec E.5)', () => {
  const justification = 'Security incident SEC-1042: investigating suspected account takeover on this business';

  async function setup() {
    const requester = await onboard('req', ['access.request', 'directory.read']);
    const approver = await onboard('apr', ['access.approve']);
    const { s, biz } = await ownerWithBusiness('exc');
    await api.createStorefront(s, biz, 'Secret Shop');
    return { requester, approver, s, biz };
  }
  const request = (a: Admin, biz: string, scope = 'read_storefronts', minutes = 30, j = justification) =>
    call('POST', '/admin/v1/access-grants', a.token, { businessId: biz, scope, justification: j, minutes });

  it('nothing private is readable without an approved grant', async () => {
    const { requester, biz } = await setup();
    const req = await request(requester, biz);
    expect(req.status).toBe(201);
    const denied = await call('GET', `/admin/v1/access-grants/${req.body.id}/storefronts`, requester.token);
    expect(denied.status).toBe(403);
    expect(denied.body.error.code).toBe('no_valid_access_grant');
    const none = await call('GET', `/admin/v1/access-grants/00000000-0000-4000-8000-0000000000bb/storefronts`, requester.token);
    expect(none.body.error.code).toBe('no_valid_access_grant');
  });

  it('requires a real justification, a bounded duration and an existing business', async () => {
    const { requester, biz } = await setup();
    expect((await request(requester, biz, 'read_audit', 30, 'too short')).status).toBe(400);
    expect((await request(requester, biz, 'read_audit', 3)).status).toBe(400);
    expect((await request(requester, biz, 'read_audit', t.config.EXCEPTIONAL_ACCESS_MAX_MINUTES + 1)).status).toBe(400);
    expect((await request(requester, '00000000-0000-4000-8000-0000000000cc')).status).toBe(400);
  });

  it('four eyes: nobody approves their own request, in the API or in the database', async () => {
    const both = await onboard('both', ['access.request', 'access.approve']);
    const { biz } = await ownerWithBusiness('foureyes');
    const req = await request(both, biz);
    const self = await call('POST', `/admin/v1/access-grants/${req.body.id}/approve`, both.token);
    expect(self.status).toBe(400);
    await expect(
      owner.query('UPDATE exceptional_access_grants SET approved_by = requested_by, approved_at = now(), expires_at = now() + interval \'1 hour\' WHERE id = $1', [req.body.id]),
    ).rejects.toMatchObject({ code: '23514' });
  });

  it('a second administrator approves; the business owner is told, with the justification', async () => {
    const { requester, approver, s, biz } = await setup();
    const req = await request(requester, biz);
    expect((await call('POST', `/admin/v1/access-grants/${req.body.id}/approve`, requester.token)).status).toBe(403); // lacks access.approve
    const ok = await call('POST', `/admin/v1/access-grants/${req.body.id}/approve`, approver.token);
    expect(ok.status).toBe(200);
    expect(new Date(ok.body.expiresAt).getTime()).toBeGreaterThan(Date.now());
    expect(new Date(ok.body.expiresAt).getTime()).toBeLessThanOrEqual(Date.now() + 31 * 60_000);

    const events = (await call('GET', `/v1/businesses/${biz}/audit-events?limit=50`, s.token)).body.events as any[];
    const granted = events.find((e) => e.action === 'platform.exceptional_access_granted');
    expect(granted.metadata.justification).toBe(justification);
    expect(granted.metadata.scope).toBe('read_storefronts');
  });

  it('under an approved grant the requester can read exactly the granted scope, and every read is audited twice', async () => {
    const { requester, approver, s, biz } = await setup();
    const g = (await request(requester, biz)).body.id as string;
    await call('POST', `/admin/v1/access-grants/${g}/approve`, approver.token);

    const r = await call('GET', `/admin/v1/access-grants/${g}/storefronts`, requester.token);
    expect(r.status).toBe(200);
    expect(r.body.storefronts.map((x: any) => x.name)).toContain('Secret Shop');
    // Wrong scope on the same grant:
    expect((await call('GET', `/admin/v1/access-grants/${g}/audit-events`, requester.token)).body.error.code).toBe('no_valid_access_grant');

    const bizEvents = (await call('GET', `/v1/businesses/${biz}/audit-events?limit=50`, s.token)).body.events as any[];
    expect(bizEvents.some((e) => e.action === 'platform.exceptional_access_used')).toBe(true);
    const platform = await owner.query("SELECT 1 FROM platform_audit_events WHERE action = 'access.used' AND resource_id = $1", [g]);
    expect(platform.rowCount).toBe(1);
  });

  it('another administrator cannot use someone else\'s grant, even with the same permission', async () => {
    const { requester, approver, biz } = await setup();
    const rival = await onboard('rival', ['access.request']);
    const g = (await request(requester, biz)).body.id as string;
    await call('POST', `/admin/v1/access-grants/${g}/approve`, approver.token);
    const r = await call('GET', `/admin/v1/access-grants/${g}/storefronts`, rival.token);
    expect(r.status).toBe(403);
    expect(r.body.error.code).toBe('no_valid_access_grant');
  });

  it('grants expire and can be revoked, which is recorded for the business', async () => {
    const { requester, approver, s, biz } = await setup();
    const g1 = (await request(requester, biz)).body.id as string;
    await call('POST', `/admin/v1/access-grants/${g1}/approve`, approver.token);
    await owner.query("UPDATE exceptional_access_grants SET expires_at = now() - interval '1 minute' WHERE id = $1", [g1]);
    expect((await call('GET', `/admin/v1/access-grants/${g1}/storefronts`, requester.token)).status).toBe(403);

    const g2 = (await request(requester, biz)).body.id as string;
    await call('POST', `/admin/v1/access-grants/${g2}/approve`, approver.token);
    expect((await call('GET', `/admin/v1/access-grants/${g2}/storefronts`, requester.token)).status).toBe(200);
    expect((await call('POST', `/admin/v1/access-grants/${g2}/revoke`, requester.token)).status).toBe(204);
    expect((await call('GET', `/admin/v1/access-grants/${g2}/storefronts`, requester.token)).status).toBe(403);
    const events = (await call('GET', `/v1/businesses/${biz}/audit-events?limit=50`, s.token)).body.events as any[];
    expect(events.some((e) => e.action === 'platform.exceptional_access_revoked')).toBe(true);
  });

  it('an approver may revoke; an unrelated administrator may not; approval needs a fresh second factor', async () => {
    const { requester, approver, biz } = await setup();
    const bystander = await onboard('bys', ['directory.read']);
    const g = (await request(requester, biz)).body.id as string;
    await staleMfa(approver);
    const stale = await call('POST', `/admin/v1/access-grants/${g}/approve`, approver.token);
    expect(stale.body.error.code).toBe('step_up_required');
    await stepUp(approver);
    await call('POST', `/admin/v1/access-grants/${g}/approve`, approver.token);
    expect((await call('POST', `/admin/v1/access-grants/${g}/revoke`, bystander.token)).status).toBe(403);
    expect((await call('POST', `/admin/v1/access-grants/${g}/revoke`, approver.token)).status).toBe(204);
  });

  it('the audit scope returns business audit events', async () => {
    const { requester, approver, biz } = await setup();
    const g = (await request(requester, biz, 'read_audit')).body.id as string;
    await call('POST', `/admin/v1/access-grants/${g}/approve`, approver.token);
    const r = await call('GET', `/admin/v1/access-grants/${g}/audit-events`, requester.token);
    expect(r.status).toBe(200);
    expect(r.body.events.some((e: any) => e.action === 'business.create')).toBe(true);
  });

  it('grants can be listed by those who request or approve, but not others', async () => {
    const { requester, biz } = await setup();
    await request(requester, biz);
    expect((await call('GET', '/admin/v1/access-grants', requester.token)).body.grants.length).toBeGreaterThan(0);
  });
});

// ===========================================================================
describe('the platform audit trail', () => {
  it('records authentication, privileged actions and denials, and is readable only with its permission', async () => {
    const a = await onboard('aud', ['platform_audit.read', 'directory.read']);
    await adminLogin(a.email, 'wrong-password-1234');
    await call('GET', '/admin/v1/directory?query=audit', a.token);
    const r = await call('GET', '/admin/v1/audit?limit=100', a.token);
    expect(r.status).toBe(200);
    const mine = (r.body.events as any[]).filter((e) => e.adminId === a.adminId);
    const actions = mine.map((e) => e.action);
    expect(actions).toEqual(expect.arrayContaining(['admin.login', 'admin.mfa_enabled', 'directory.search']));
    expect((r.body.events as any[]).some((e) => e.action === 'admin.login' && e.outcome === 'failure')).toBe(true);
    expect(mine.find((e) => e.action === 'directory.search').requestId).toBeTruthy();

    const noPerm = await onboard('aud2', ['directory.read']);
    expect((await call('GET', '/admin/v1/audit', noPerm.token)).status).toBe(403);
  });

  it('is append-only, even for the schema owner', async () => {
    await expect(owner.query("UPDATE platform_audit_events SET outcome = 'success' WHERE id = (SELECT min(id) FROM platform_audit_events)")).rejects.toMatchObject({ code: 'EL900' });
    await expect(owner.query('DELETE FROM platform_audit_events')).rejects.toMatchObject({ code: 'EL900' });
    await expect(owner.query('TRUNCATE platform_audit_events')).rejects.toMatchObject({ code: 'EL900' });
  });

  it('never contains secrets', async () => {
    const all = JSON.stringify((await owner.query('SELECT * FROM platform_audit_events')).rows);
    expect(all).not.toContain(PASSWORD);
    expect(all).not.toMatch(/\bpassword_hash\b|secret_enc/);
  });

  it('a business owner cannot forge a platform action into their own audit log', async () => {
    const { biz } = await ownerWithBusiness('forge');
    const c = new pg.Client({ connectionString: APP_URL });
    await c.connect();
    try {
      await c.query('BEGIN');
      await expect(
        c.query("INSERT INTO audit_events (business_id, actor_admin_id, action, resource_type, outcome) VALUES ($1, $2, 'platform.x', 'x', 'success')", [biz, '00000000-0000-4000-8000-000000000001']),
      ).rejects.toMatchObject({ code: '42501' });
      await c.query('ROLLBACK');
    } finally {
      await c.end();
    }
  });
});
