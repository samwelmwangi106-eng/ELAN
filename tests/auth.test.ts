import { createHash } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import pg from 'pg';
import { Api, PASSWORD, makeApp, uniqueEmail, type TestApp } from './helpers.js';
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

describe('registration', () => {
  it('creates an account and never returns secrets', async () => {
    const email = uniqueEmail('reg');
    const r = await api.call('POST', '/v1/auth/register', undefined, { email, fullName: 'Reg User', password: PASSWORD });
    expect(r.status).toBe(201);
    expect(r.body.user.email).toBe(email);
    expect(r.raw).not.toMatch(/password|hash/i);
  });

  it('normalises email case and whitespace, and rejects duplicates', async () => {
    const email = uniqueEmail('dup');
    await api.call('POST', '/v1/auth/register', undefined, { email, fullName: 'A', password: PASSWORD });
    const again = await api.call('POST', '/v1/auth/register', undefined, {
      email: `  ${email.toUpperCase()}  `,
      fullName: 'B',
      password: PASSWORD,
    });
    expect(again.status).toBe(409);
    expect(again.body.error.code).toBe('email_taken');
  });

  it('stores an Argon2id hash, never the password', async () => {
    const email = uniqueEmail('hash');
    await api.call('POST', '/v1/auth/register', undefined, { email, fullName: 'H', password: PASSWORD });
    const r = await owner.query('SELECT password_hash FROM users WHERE email = $1', [email]);
    expect(r.rows[0].password_hash).toMatch(/^\$argon2id\$/);
    expect(r.rows[0].password_hash).not.toContain(PASSWORD);
  });

  it.each([
    ['short password', { password: 'short' }],
    ['common password', { password: 'password1234' }],
    ['password equal to email', { password: 'same@example.test', email: 'same@example.test' }],
  ] as [string, Record<string, string>][])('rejects %s', async (_label, patch) => {
    const r = await api.call('POST', '/v1/auth/register', undefined, {
      email: uniqueEmail('weak'),
      fullName: 'W',
      password: PASSWORD,
      ...patch,
    });
    expect(r.status).toBe(400);
    expect(r.body.error.code).toBe('weak_password');
  });

  it.each([
    ['invalid email', { email: 'nope' }],
    ['unknown field', { isAdmin: true }],
    ['empty name', { fullName: '' }],
    ['oversized password', { password: 'x'.repeat(129) }],
  ])('rejects %s', async (_label, patch) => {
    const r = await api.call('POST', '/v1/auth/register', undefined, {
      email: uniqueEmail('bad'),
      fullName: 'V',
      password: PASSWORD,
      ...patch,
    });
    expect(r.status).toBe(400);
    expect(r.body.error.code).toBe('validation_error');
  });

  it('does not echo submitted values in validation errors', async () => {
    const r = await api.call('POST', '/v1/auth/register', undefined, {
      email: 'not-an-email',
      fullName: 'V',
      password: 'my-secret-value-12345',
      extra: 'leak-me',
    });
    expect(r.raw).not.toContain('my-secret-value-12345');
    expect(r.raw).not.toContain('leak-me');
  });
});

describe('login', () => {
  it('returns a token; only its SHA-256 hash is stored', async () => {
    const s = await api.signUp('login');
    const r = await owner.query('SELECT token_hash FROM sessions WHERE user_id = $1', [s.userId]);
    expect(r.rows).toHaveLength(1);
    expect(r.rows[0].token_hash.equals(createHash('sha256').update(s.token).digest())).toBe(true);
    expect(r.rows[0].token_hash.toString('utf8')).not.toContain(s.token);
  });

  it('gives identical errors for a wrong password and an unknown account', async () => {
    const s = await api.signUp('enum');
    const wrong = await api.call('POST', '/v1/auth/login', undefined, { email: s.email, password: 'definitely-wrong-pw' });
    const unknown = await api.call('POST', '/v1/auth/login', undefined, { email: uniqueEmail('ghost'), password: 'definitely-wrong-pw' });
    expect(wrong.status).toBe(401);
    expect(unknown.status).toBe(401);
    expect(wrong.body.error.code).toBe(unknown.body.error.code);
    expect(wrong.body.error.message).toBe(unknown.body.error.message);
  });

  it('locks the account after repeated failures, even for the correct password, then recovers', async () => {
    const s = await api.signUp('lock');
    for (let i = 0; i < t.config.LOGIN_MAX_FAILURES; i++) {
      const r = await api.call('POST', '/v1/auth/login', undefined, { email: s.email, password: 'wrong-password-123' });
      expect(r.status).toBe(401);
    }
    const locked = await api.call('POST', '/v1/auth/login', undefined, { email: s.email, password: PASSWORD });
    expect(locked.status).toBe(429);
    expect(locked.body.error.code).toBe('account_locked');

    await owner.query("UPDATE users SET locked_until = now() - interval '1 second' WHERE id = $1", [s.userId]);
    const ok = await api.call('POST', '/v1/auth/login', undefined, { email: s.email, password: PASSWORD });
    expect(ok.status).toBe(200);
    const row = await owner.query('SELECT failed_login_count, locked_until FROM users WHERE id = $1', [s.userId]);
    expect(row.rows[0]).toEqual({ failed_login_count: 0, locked_until: null });
  });

  it('a disabled account cannot log in and existing tokens stop working', async () => {
    const s = await api.signUp('disabled');
    await owner.query("UPDATE users SET status = 'disabled' WHERE id = $1", [s.userId]);
    expect((await api.call('GET', '/v1/me', s.token)).status).toBe(401);
    const r = await api.call('POST', '/v1/auth/login', undefined, { email: s.email, password: PASSWORD });
    expect(r.status).toBe(401);
  });
});

describe('sessions', () => {
  it('logout revokes the token immediately', async () => {
    const s = await api.signUp('logout');
    expect((await api.call('GET', '/v1/me', s.token)).status).toBe(200);
    expect((await api.call('POST', '/v1/auth/logout', s.token)).status).toBe(204);
    expect((await api.call('GET', '/v1/me', s.token)).status).toBe(401);
  });

  it('"sign out of other devices" revokes all but the current session', async () => {
    const s = await api.signUp('devices');
    const second = await api.call('POST', '/v1/auth/login', undefined, { email: s.email, password: PASSWORD });
    const third = await api.call('POST', '/v1/auth/login', undefined, { email: s.email, password: PASSWORD });
    const r = await api.call('POST', '/v1/auth/logout-others', second.body.token);
    expect(r.body.revoked).toBe(2);
    expect((await api.call('GET', '/v1/me', second.body.token)).status).toBe(200);
    expect((await api.call('GET', '/v1/me', s.token)).status).toBe(401);
    expect((await api.call('GET', '/v1/me', third.body.token)).status).toBe(401);
  });

  it('lists own sessions, marks the current one, and revokes one by id', async () => {
    const s = await api.signUp('list');
    const other = await api.call('POST', '/v1/auth/login', undefined, { email: s.email, password: PASSWORD });
    const list = await api.call('GET', '/v1/sessions', s.token);
    expect(list.body.sessions).toHaveLength(2);
    expect(list.body.sessions.filter((x: any) => x.current)).toHaveLength(1);
    const target = list.body.sessions.find((x: any) => !x.current);
    expect((await api.call('DELETE', `/v1/sessions/${target.id}`, s.token)).status).toBe(204);
    expect((await api.call('GET', '/v1/me', other.body.token)).status).toBe(401);
  });

  it("cannot see or revoke another user's session", async () => {
    const a = await api.signUp('sa');
    const b = await api.signUp('sb');
    const bSessions = await api.call('GET', '/v1/sessions', b.token);
    const bId = bSessions.body.sessions[0].id;
    expect((await api.call('DELETE', `/v1/sessions/${bId}`, a.token)).status).toBe(404);
    expect((await api.call('GET', '/v1/me', b.token)).status).toBe(200);
    const aSessions = await api.call('GET', '/v1/sessions', a.token);
    expect(aSessions.body.sessions.map((x: any) => x.id)).not.toContain(bId);
  });

  it('expires after the absolute lifetime', async () => {
    const s = await api.signUp('abs');
    await owner.query("UPDATE sessions SET expires_at = now() - interval '1 minute' WHERE user_id = $1", [s.userId]);
    expect((await api.call('GET', '/v1/me', s.token)).status).toBe(401);
  });

  it('expires after the idle timeout', async () => {
    const s = await api.signUp('idle');
    await owner.query("UPDATE sessions SET last_seen_at = now() - interval '25 hours' WHERE user_id = $1", [s.userId]);
    expect((await api.call('GET', '/v1/me', s.token)).status).toBe(401);
  });
});

describe('transport hygiene', () => {
  it('echoes a safe request id, sets security headers, and disables caching', async () => {
    const res = await t.app.inject({ method: 'GET', url: '/health', headers: { 'x-request-id': 'abc-12345678' } });
    expect(res.headers['x-request-id']).toBe('abc-12345678');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('replaces an unsafe request id', async () => {
    const res = await t.app.inject({ method: 'GET', url: '/health', headers: { 'x-request-id': 'bad id\twith spaces' } });
    expect(res.headers['x-request-id']).toMatch(/^[0-9a-f-]{36}$/);
  });

  it('returns a consistent JSON error for unknown routes and never leaks internals', async () => {
    const res = await api.call('GET', '/v1/nope');
    expect(res.status).toBe(404);
    expect(res.body.error.code).toBe('not_found');
    expect(res.raw).not.toMatch(/stack|node_modules|at \w+ \(/);
  });

  it('readiness probe reaches the database', async () => {
    const r = await api.call('GET', '/health/ready');
    expect(r.status).toBe(200);
  });

  it('rejects oversized bodies', async () => {
    const res = await t.app.inject({
      method: 'POST',
      url: '/v1/auth/register',
      payload: { email: uniqueEmail('big'), fullName: 'x'.repeat(200_000), password: PASSWORD },
    });
    expect(res.statusCode).toBe(413);
  });
});

describe('rate limiting', () => {
  it('throttles repeated credential attempts per client', async () => {
    const limited = await makeApp({ RATE_LIMIT_ENABLED: 'true' });
    try {
      const statuses: number[] = [];
      for (let i = 0; i < 12; i++) {
        const res = await limited.app.inject({
          method: 'POST',
          url: '/v1/auth/login',
          payload: { email: uniqueEmail('rl'), password: 'whatever-password' },
        });
        statuses.push(res.statusCode);
      }
      expect(statuses.slice(0, 10).every((s) => s === 401)).toBe(true);
      expect(statuses.slice(10)).toEqual([429, 429]);
    } finally {
      await limited.close();
    }
  });
});
