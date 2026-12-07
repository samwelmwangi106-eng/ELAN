import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import pg from 'pg';
import { Api, appClient, makeApp, uniqueSlug, type Session, type TestApp } from './helpers.js';
import { OWNER_URL } from './env.js';

/**
 * These tests bypass the API entirely and speak raw SQL as the application database role.
 * They prove what the DATABASE enforces even if application code is buggy or forgets a WHERE clause.
 */
let t: TestApp;
let api: Api;
let alice: Session;
let bob: Session;
let bizA: string;
let bizB: string;
let storeA: string;
let storeB: string;
let client: pg.Client;

/** Runs sql in a rolled-back transaction with the given request context applied. */
async function inContext<T>(
  ctx: { userId?: string; businessId?: string },
  fn: (c: pg.Client) => Promise<T>,
): Promise<T> {
  await client.query('BEGIN');
  try {
    if (ctx.userId) await client.query("SELECT set_config('elan.user_id', $1, true)", [ctx.userId]);
    if (ctx.businessId) await client.query('SELECT elan.enter_business($1)', [ctx.businessId]);
    return await fn(client);
  } finally {
    await client.query('ROLLBACK');
  }
}

async function expectSqlError(p: Promise<unknown>, code: string): Promise<void> {
  await expect(p).rejects.toMatchObject({ code });
}

beforeAll(async () => {
  t = await makeApp();
  api = new Api(t);
  alice = await api.signUp('alice');
  bob = await api.signUp('bob');
  bizA = await api.createBusiness(alice, 'Alice Traders Ltd');
  bizB = await api.createBusiness(bob, 'Bob Electronics Ltd');
  storeA = await api.createStorefront(alice, bizA, 'Alice shop');
  storeB = await api.createStorefront(bob, bizB, 'Bob shop');
  client = await appClient();
});

afterAll(async () => {
  await client.end();
  await t.close();
});

describe('application database role', () => {
  it('is not a superuser, cannot bypass RLS, and owns no tables', async () => {
    const r = await client.query('SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb FROM pg_roles WHERE rolname = current_user');
    expect(r.rows[0]).toEqual({ rolsuper: false, rolbypassrls: false, rolcreaterole: false, rolcreatedb: false });
    const owned = await client.query("SELECT count(*)::int AS n FROM pg_tables WHERE tableowner = current_user");
    expect(owned.rows[0].n).toBe(0);
  });

  it('cannot create objects or alter tables (cannot disable RLS)', async () => {
    await expectSqlError(client.query('CREATE TABLE public.sneaky (id int)'), '42501');
    await expectSqlError(client.query('ALTER TABLE public.storefronts DISABLE ROW LEVEL SECURITY'), '42501');
  });

  it('GUARD: every table in the public schema has row-level security enabled', async () => {
    const r = await client.query(
      `SELECT relname FROM pg_class
        WHERE relkind = 'r' AND relnamespace = 'public'::regnamespace AND NOT relrowsecurity
        ORDER BY relname`,
    );
    // schema_migrations is migration bookkeeping that the app role has no privileges on at all.
    expect(r.rows.map((x) => x.relname)).toEqual(['schema_migrations']);
    await expectSqlError(client.query('SELECT * FROM schema_migrations'), '42501');
  });

  it('GUARD: every tenant-owned table (has business_id) is protected by RLS', async () => {
    const r = await client.query(
      `SELECT c.relname, c.relrowsecurity
         FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'business_id' AND NOT a.attisdropped
        WHERE c.relkind = 'r' AND c.relnamespace = 'public'::regnamespace`,
    );
    expect(r.rows.length).toBeGreaterThanOrEqual(4);
    for (const row of r.rows) expect(row.relrowsecurity, row.relname).toBe(true);
  });

  it('cannot read password hashes or login counters', async () => {
    await expectSqlError(client.query('SELECT password_hash FROM users'), '42501');
    await expectSqlError(client.query('SELECT failed_login_count FROM users'), '42501');
    await expectSqlError(client.query('SELECT token_hash FROM sessions'), '42501');
    await expectSqlError(client.query('SELECT token_hash FROM invitations'), '42501');
  });

  it('cannot create businesses or memberships directly, and can never DELETE', async () => {
    await expectSqlError(
      client.query("INSERT INTO legal_businesses (legal_name, created_by) VALUES ('Rogue Ltd', $1)", [alice.userId]),
      '42501',
    );
    await expectSqlError(
      client.query("INSERT INTO memberships (business_id, user_id, role) VALUES ($1, $2, 'staff')", [bizA, bob.userId]),
      '42501',
    );
    await expectSqlError(client.query('DELETE FROM storefronts'), '42501');
    await expectSqlError(client.query('DELETE FROM legal_businesses'), '42501');
    await expectSqlError(client.query('DELETE FROM memberships'), '42501');
  });
});

describe('fail-closed with no request context', () => {
  it.each(['users', 'sessions', 'legal_businesses', 'memberships', 'invitations', 'storefronts', 'audit_events'])(
    'sees zero rows in %s',
    async (table) => {
      const r = await inContext({}, (c) => c.query(`SELECT count(*)::int AS n FROM ${table}`));
      expect(r.rows[0].n).toBe(0);
    },
  );

  it('cannot insert tenant rows without a context', async () => {
    await expectSqlError(
      inContext({}, (c) =>
        c.query("INSERT INTO storefronts (business_id, name, slug) VALUES ($1, 'x', $2)", [bizA, uniqueSlug()]),
      ),
      '42501',
    );
  });

  it('cannot enter a business without an authenticated user', async () => {
    await expectSqlError(inContext({}, (c) => c.query('SELECT elan.enter_business($1)', [bizA])), 'EL000');
  });
});

describe('user context without a business context', () => {
  it('user sees only themself and only their own memberships', async () => {
    const users = await inContext({ userId: alice.userId }, (c) => c.query('SELECT id FROM users'));
    expect(users.rows.map((r) => r.id)).toEqual([alice.userId]);
    const m = await inContext({ userId: alice.userId }, (c) => c.query('SELECT business_id FROM memberships'));
    expect(m.rows.map((r) => r.business_id)).toEqual([bizA]);
  });

  it('tenant data stays hidden until a business is entered, even for its owner', async () => {
    const r = await inContext({ userId: alice.userId }, (c) => c.query('SELECT count(*)::int AS n FROM storefronts'));
    expect(r.rows[0].n).toBe(0);
  });
});

describe('inside business A (explicit filters removed on purpose)', () => {
  it('SELECT * returns only business A rows in every tenant table', async () => {
    await inContext({ userId: alice.userId, businessId: bizA }, async (c) => {
      const stores = await c.query('SELECT id, business_id FROM storefronts');
      expect(stores.rows).toEqual([{ id: storeA, business_id: bizA }]);
      const biz = await c.query('SELECT id FROM legal_businesses');
      expect(biz.rows.map((r) => r.id)).toEqual([bizA]);
      const mem = await c.query('SELECT DISTINCT business_id FROM memberships');
      expect(mem.rows.map((r) => r.business_id)).toEqual([bizA]);
      const audit = await c.query('SELECT DISTINCT business_id FROM audit_events');
      expect(audit.rows.map((r) => r.business_id)).toEqual([bizA]);
    });
  });

  it("explicitly asking for business B's rows returns nothing", async () => {
    await inContext({ userId: alice.userId, businessId: bizA }, async (c) => {
      expect((await c.query('SELECT * FROM storefronts WHERE business_id = $1', [bizB])).rowCount).toBe(0);
      expect((await c.query('SELECT * FROM storefronts WHERE id = $1', [storeB])).rowCount).toBe(0);
      expect((await c.query('SELECT * FROM legal_businesses WHERE id = $1', [bizB])).rowCount).toBe(0);
      expect((await c.query('SELECT * FROM memberships WHERE business_id = $1', [bizB])).rowCount).toBe(0);
      expect((await c.query('SELECT * FROM audit_events WHERE business_id = $1', [bizB])).rowCount).toBe(0);
      expect((await c.query('SELECT id FROM users WHERE id = $1', [bob.userId])).rowCount).toBe(0);
    });
  });

  it("cannot write a row into business B (WITH CHECK)", async () => {
    await expectSqlError(
      inContext({ userId: alice.userId, businessId: bizA }, (c) =>
        c.query("INSERT INTO storefronts (business_id, name, slug) VALUES ($1, 'stolen', $2)", [bizB, uniqueSlug()]),
      ),
      '42501',
    );
  });

  it("cannot move her own row into business B", async () => {
    // business_id is not an updatable column for the app role at all.
    await expectSqlError(
      inContext({ userId: alice.userId, businessId: bizA }, (c) =>
        c.query('UPDATE storefronts SET business_id = $1 WHERE id = $2', [bizB, storeA]),
      ),
      '42501',
    );
  });

  it("UPDATE of business B's rows affects nothing", async () => {
    await inContext({ userId: alice.userId, businessId: bizA }, async (c) => {
      expect((await c.query("UPDATE storefronts SET name = 'pwned' WHERE id = $1", [storeB])).rowCount).toBe(0);
      expect((await c.query("UPDATE legal_businesses SET legal_name = 'pwned' WHERE id = $1", [bizB])).rowCount).toBe(0);
      expect((await c.query("UPDATE memberships SET role = 'staff' WHERE business_id = $1", [bizB])).rowCount).toBe(0);
    });
  });

  it('cannot enter business B (not a member)', async () => {
    await expectSqlError(inContext({ userId: alice.userId }, (c) => c.query('SELECT elan.enter_business($1)', [bizB])), 'EL001');
  });
});

describe('one owner, two legal businesses stay separate', () => {
  it('context for X never exposes Y, for the same user', async () => {
    const dave = await api.signUp('dave');
    const bizX = await api.createBusiness(dave, 'Dave Fashion Ltd');
    const bizY = await api.createBusiness(dave, 'Dave Furniture Ltd');
    const storeX = await api.createStorefront(dave, bizX);
    const storeY = await api.createStorefront(dave, bizY);

    await inContext({ userId: dave.userId, businessId: bizX }, async (c) => {
      expect((await c.query('SELECT id FROM storefronts')).rows.map((r) => r.id)).toEqual([storeX]);
      expect((await c.query('SELECT id FROM storefronts WHERE id = $1', [storeY])).rowCount).toBe(0);
    });
    await inContext({ userId: dave.userId, businessId: bizY }, async (c) => {
      expect((await c.query('SELECT id FROM storefronts')).rows.map((r) => r.id)).toEqual([storeY]);
    });
  });
});

describe('append-only audit trail', () => {
  it('the application role cannot UPDATE, DELETE or TRUNCATE audit events', async () => {
    await expectSqlError(inContext({ userId: alice.userId, businessId: bizA }, (c) => c.query("UPDATE audit_events SET outcome = 'success'")), '42501');
    await expectSqlError(inContext({ userId: alice.userId, businessId: bizA }, (c) => c.query('DELETE FROM audit_events')), '42501');
    await expectSqlError(inContext({ userId: alice.userId, businessId: bizA }, (c) => c.query('TRUNCATE audit_events')), '42501');
  });

  it('even the schema owner is blocked by the database trigger', async () => {
    const owner = new pg.Client({ connectionString: OWNER_URL });
    await owner.connect();
    try {
      await expectSqlError(owner.query("UPDATE audit_events SET outcome = 'success'"), 'EL900');
      await expectSqlError(owner.query('DELETE FROM audit_events'), 'EL900');
      await expectSqlError(owner.query('TRUNCATE audit_events'), 'EL900');
    } finally {
      await owner.end();
    }
  });

  it('cannot forge an event attributed to another actor or into another business', async () => {
    await expectSqlError(
      inContext({ userId: alice.userId, businessId: bizA }, (c) =>
        c.query("INSERT INTO audit_events (business_id, actor_user_id, action, resource_type, outcome) VALUES ($1, $2, 'x', 'x', 'success')", [bizA, bob.userId]),
      ),
      '42501',
    );
    await expectSqlError(
      inContext({ userId: alice.userId, businessId: bizA }, (c) =>
        c.query("INSERT INTO audit_events (business_id, actor_user_id, action, resource_type, outcome) VALUES ($1, $2, 'x', 'x', 'success')", [bizB, alice.userId]),
      ),
      '42501',
    );
  });
});

describe('ownership guards', () => {
  it('the owner membership cannot be demoted, removed or duplicated by UPDATE', async () => {
    await expectSqlError(
      inContext({ userId: alice.userId, businessId: bizA }, (c) =>
        c.query("UPDATE memberships SET role = 'staff' WHERE user_id = $1", [alice.userId]),
      ),
      'EL902',
    );
    await expectSqlError(
      inContext({ userId: alice.userId, businessId: bizA }, (c) =>
        c.query("UPDATE memberships SET status = 'removed' WHERE user_id = $1", [alice.userId]),
      ),
      'EL902',
    );
  });
});

describe('request context never leaks between pooled connections', () => {
  it('a single reused connection carries nothing over from the previous transaction', async () => {
    // Force one connection to be reused for every transaction.
    const { Db, createPool } = await import('../src/db/client.js');
    const { APP_URL } = await import('./env.js');
    const single = new Db(createPool(APP_URL, 1));
    try {
      const inA = await single.tx({ userId: alice.userId, businessId: bizA }, (c) => c.query('SELECT count(*)::int AS n FROM storefronts'));
      expect(inA.rows[0].n).toBe(1);
      const after = await single.tx({}, (c) =>
        c.query(`SELECT (SELECT count(*)::int FROM storefronts) AS stores,
                        coalesce(current_setting('elan.business_id', true), '') AS biz,
                        coalesce(current_setting('elan.user_id', true), '') AS usr`),
      );
      expect(after.rows[0]).toEqual({ stores: 0, biz: '', usr: '' });
    } finally {
      await single.close();
    }
  });

  it('interleaved concurrent transactions for different tenants never see each other', async () => {
    const jobs: Promise<void>[] = [];
    for (let i = 0; i < 60; i++) {
      const [user, biz, store, other] = i % 2 === 0 ? [alice, bizA, storeA, storeB] : [bob, bizB, storeB, storeA];
      jobs.push(
        t.db
          .tx({ userId: user.userId, businessId: biz }, async (c) => {
            await c.query('SELECT pg_sleep(0.005)');
            const r = await c.query('SELECT id FROM storefronts');
            expect(r.rows.map((x) => x.id)).toEqual([store]);
            expect(r.rows.map((x) => x.id)).not.toContain(other);
          })
          .then(() => undefined),
      );
    }
    await Promise.all(jobs);
  });
});
