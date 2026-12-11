import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import pg from 'pg';
import { Api, makeApp, uniqueSlug, type Session, type TestApp } from './helpers.js';
import { OWNER_URL } from './env.js';

/**
 * PHASE 1 CRITICAL ACCEPTANCE CRITERION:
 * users from one legal business cannot access another legal business's data, including through
 * direct API requests (direct object IDs, modified parameters, different memberships/storefronts).
 */
let t: TestApp;
let api: Api;
let owner: pg.Client;
let alice: Session; // owner of A
let bob: Session; // owner of B
let carol: Session; // staff in A
let dave: Session; // owner of BOTH X and Y
let bizA: string, bizB: string, bizX: string, bizY: string;
let storeA: string, storeB: string, storeX: string, storeY: string;

const MISSING = '00000000-0000-4000-8000-000000000000';

beforeAll(async () => {
  t = await makeApp();
  api = new Api(t);
  owner = new pg.Client({ connectionString: OWNER_URL });
  await owner.connect();

  [alice, bob, carol, dave] = await Promise.all([api.signUp('alice', { mfa: true }), api.signUp('bob'), api.signUp('carol'), api.signUp('dave')]);
  bizA = await api.createBusiness(alice, 'Alice Traders Ltd');
  bizB = await api.createBusiness(bob, 'Bob Electronics Ltd');
  bizX = await api.createBusiness(dave, 'Dave Fashion Ltd');
  bizY = await api.createBusiness(dave, 'Dave Furniture Ltd');
  storeA = await api.createStorefront(alice, bizA, 'Alice shop');
  storeB = await api.createStorefront(bob, bizB, 'Bob shop');
  storeX = await api.createStorefront(dave, bizX, 'Fashion shop');
  storeY = await api.createStorefront(dave, bizY, 'Furniture shop');
  await api.addMember(alice, bizA, carol, 'staff');
});

afterAll(async () => {
  await owner.end();
  await t.close();
});

describe('direct object access to another business is indistinguishable from "not found"', () => {
  it("bob cannot read alice's business, and the response equals a truly missing business", async () => {
    const real = await api.call('GET', `/v1/businesses/${bizA}`, bob.token);
    const fake = await api.call('GET', `/v1/businesses/${MISSING}`, bob.token);
    expect(real.status).toBe(404);
    expect(real.body.error.code).toBe('business_not_found');
    expect(fake.status).toBe(404);
    expect(real.body.error.code).toBe(fake.body.error.code);
    expect(real.body.error.message).toBe(fake.body.error.message);
  });

  it.each([
    ['GET', (b: string) => `/v1/businesses/${b}/storefronts`, undefined],
    ['GET', (b: string) => `/v1/businesses/${b}/members`, undefined],
    ['GET', (b: string) => `/v1/businesses/${b}/audit-events`, undefined],
    ['POST', (b: string) => `/v1/businesses/${b}/storefronts`, { name: 'x', slug: 'steal-shop' }],
    ['POST', (b: string) => `/v1/businesses/${b}/invitations`, { email: 'x@example.test', role: 'staff' }],
    ['PATCH', (b: string) => `/v1/businesses/${b}`, { legalName: 'Hijacked Ltd' }],
  ] as const)('bob gets 404 for %s on A-scoped route #%#', async (method, path, body) => {
    const r = await api.call(method, path(bizA), bob.token, body);
    expect(r.status).toBe(404);
    expect(r.body.error.code).toBe('business_not_found');
  });

  it("bob cannot reach alice's storefront by id, via his own or her business path", async () => {
    const viaMine = await api.call('GET', `/v1/businesses/${bizB}/storefronts/${storeA}`, bob.token);
    const viaHers = await api.call('GET', `/v1/businesses/${bizA}/storefronts/${storeA}`, bob.token);
    expect(viaMine.status).toBe(404);
    expect(viaMine.body.error.code).toBe('storefront_not_found');
    expect(viaHers.status).toBe(404);
    expect(viaHers.body.error.code).toBe('business_not_found');
  });

  it("bob cannot modify alice's storefront or business, and nothing changes", async () => {
    const attempts = [
      api.call('PATCH', `/v1/businesses/${bizB}/storefronts/${storeA}`, bob.token, { name: 'pwned' }),
      api.call('PATCH', `/v1/businesses/${bizA}/storefronts/${storeA}`, bob.token, { name: 'pwned' }),
      api.call('PATCH', `/v1/businesses/${bizA}`, bob.token, { legalName: 'Pwned Ltd' }),
    ];
    for (const r of await Promise.all(attempts)) expect(r.status).toBe(404);

    const store = await api.call('GET', `/v1/businesses/${bizA}/storefronts/${storeA}`, alice.token);
    expect(store.body.storefront.name).toBe('Alice shop');
    const biz = await api.call('GET', `/v1/businesses/${bizA}`, alice.token);
    expect(biz.body.business.legalName).toBe('Alice Traders Ltd');
  });

  it("bob cannot manage alice's team", async () => {
    const role = await api.call('PATCH', `/v1/businesses/${bizA}/members/${carol.userId}`, bob.token, { role: 'admin' });
    const remove = await api.call('DELETE', `/v1/businesses/${bizA}/members/${carol.userId}`, bob.token);
    expect(role.status).toBe(404);
    expect(remove.status).toBe(404);
    const members = await api.call('GET', `/v1/businesses/${bizA}/members`, alice.token);
    expect(members.body.members.map((m: any) => m.role).sort()).toEqual(['owner', 'staff']);
  });

  it('malformed identifiers are reported as not found, not as server errors', async () => {
    for (const bad of ['not-a-uuid', '1', "'; DROP TABLE users;--", '../../etc/passwd']) {
      const r = await api.call('GET', `/v1/businesses/${encodeURIComponent(bad)}`, alice.token);
      expect(r.status).toBe(404);
    }
    const r = await api.call('GET', `/v1/businesses/${bizA}/storefronts/not-a-uuid`, alice.token);
    expect(r.status).toBe(404);
  });
});

describe('modified request parameters and bodies', () => {
  it('rejects a body that tries to choose the business id (mass assignment)', async () => {
    const r = await api.call('POST', `/v1/businesses/${bizA}/storefronts`, alice.token, {
      name: 'Sneaky',
      slug: uniqueSlug(),
      businessId: bizB,
      business_id: bizB,
    });
    expect(r.status).toBe(400);
    expect(r.body.error.code).toBe('validation_error');
  });

  it('rejects attempts to set protected business fields', async () => {
    for (const body of [{ status: 'active' }, { id: bizB }, { createdBy: bob.userId }, { countryCode: 'US' }]) {
      const r = await api.call('PATCH', `/v1/businesses/${bizA}`, alice.token, body);
      expect(r.status).toBe(400);
    }
  });

  it('a storefront id from another of the SAME OWNER\'s businesses is not reachable through this one', async () => {
    const wrongParent = await api.call('GET', `/v1/businesses/${bizX}/storefronts/${storeY}`, dave.token);
    expect(wrongParent.status).toBe(404);
    expect(wrongParent.body.error.code).toBe('storefront_not_found');
    const patch = await api.call('PATCH', `/v1/businesses/${bizX}/storefronts/${storeY}`, dave.token, { name: 'moved' });
    expect(patch.status).toBe(404);
    const untouched = await api.call('GET', `/v1/businesses/${bizY}/storefronts/${storeY}`, dave.token);
    expect(untouched.body.storefront.name).toBe('Furniture shop');
  });
});

describe('sharing an owner does not merge legal businesses', () => {
  it('lists are separate per business', async () => {
    const x = await api.call('GET', `/v1/businesses/${bizX}/storefronts`, dave.token);
    const y = await api.call('GET', `/v1/businesses/${bizY}/storefronts`, dave.token);
    expect(x.body.storefronts.map((s: any) => s.id)).toEqual([storeX]);
    expect(y.body.storefronts.map((s: any) => s.id)).toEqual([storeY]);
  });

  it('suspending one business does not affect the other', async () => {
    await owner.query("UPDATE legal_businesses SET status = 'suspended' WHERE id = $1", [bizX]);
    try {
      const x = await api.call('GET', `/v1/businesses/${bizX}`, dave.token);
      const y = await api.call('GET', `/v1/businesses/${bizY}`, dave.token);
      expect(x.status).toBe(404);
      expect(y.status).toBe(200);
      const list = await api.call('GET', '/v1/businesses', dave.token);
      expect(list.body.businesses.map((b: any) => b.id)).toEqual([bizY]);
    } finally {
      await owner.query("UPDATE legal_businesses SET status = 'active' WHERE id = $1", [bizX]);
    }
  });
});

describe('listings only ever contain the caller\'s own businesses', () => {
  it('GET /v1/businesses', async () => {
    const a = await api.call('GET', '/v1/businesses', alice.token);
    const b = await api.call('GET', '/v1/businesses', bob.token);
    expect(a.body.businesses.map((x: any) => x.id)).toEqual([bizA]);
    expect(b.body.businesses.map((x: any) => x.id)).toEqual([bizB]);
  });

  it('GET /v1/me', async () => {
    const me = await api.call('GET', '/v1/me', carol.token);
    expect(me.body.businesses.map((x: any) => x.businessId)).toEqual([bizA]);
    expect(me.body.businesses[0].role).toBe('staff');
  });
});

describe('membership changes take effect immediately', () => {
  it('a removed member loses access on the very next request', async () => {
    const erin = await api.signUp('erin');
    await api.addMember(alice, bizA, erin, 'staff');
    expect((await api.call('GET', `/v1/businesses/${bizA}`, erin.token)).status).toBe(200);
    const rm = await api.call('DELETE', `/v1/businesses/${bizA}/members/${erin.userId}`, alice.token);
    expect(rm.status).toBe(204);
    expect((await api.call('GET', `/v1/businesses/${bizA}`, erin.token)).status).toBe(404);
    expect((await api.call('GET', `/v1/businesses/${bizA}/storefronts`, erin.token)).status).toBe(404);
    expect((await api.call('GET', '/v1/businesses', erin.token)).body.businesses).toEqual([]);
  });

  it('an invitation to business A grants nothing in business B', async () => {
    const frank = await api.signUp('frank');
    await api.addMember(alice, bizA, frank, 'admin');
    expect((await api.call('GET', `/v1/businesses/${bizA}/storefronts`, frank.token)).status).toBe(200);
    expect((await api.call('GET', `/v1/businesses/${bizB}/storefronts`, frank.token)).status).toBe(404);
  });
});

describe('invitation tokens cannot be used across tenants or accounts', () => {
  it("another user cannot accept an invitation addressed to someone else", async () => {
    const grace = await api.signUp('grace');
    const before = t.mailer.sent.length;
    await api.call('POST', `/v1/businesses/${bizA}/invitations`, alice.token, { email: grace.email, role: 'staff' });
    const token = /\n([A-Za-z0-9_-]{43})\n/.exec(t.mailer.sent[before]!.text)![1]!;

    const stolen = await api.call('POST', '/v1/invitations/accept', bob.token, { token });
    expect(stolen.status).toBe(400);
    expect(stolen.body.error.code).toBe('invalid_invitation');
    expect((await api.call('GET', `/v1/businesses/${bizA}`, bob.token)).status).toBe(404);

    const legit = await api.call('POST', '/v1/invitations/accept', grace.token, { token });
    expect(legit.status).toBe(200);
  });
});

describe('authentication is required everywhere', () => {
  const protectedRoutes: [string, string][] = [
    ['GET', '/v1/me'],
    ['GET', '/v1/sessions'],
    ['GET', '/v1/businesses'],
    ['POST', '/v1/businesses'],
    ['GET', `/v1/businesses/${'00000000-0000-4000-8000-000000000001'}`],
    ['GET', `/v1/businesses/${'00000000-0000-4000-8000-000000000001'}/storefronts`],
    ['POST', '/v1/invitations/accept'],
    ['POST', '/v1/auth/logout'],
  ];
  it.each(protectedRoutes)('%s %s returns 401 without a token', async (method, url) => {
    const r = await api.call(method as 'GET', url, undefined, method === 'POST' ? {} : undefined);
    expect(r.status).toBe(401);
    expect(r.body.error.code).toBe('unauthenticated');
  });

  it.each(['Bearer', 'Bearer ', 'Basic abc', 'Bearer short', 'bearer ' + 'a'.repeat(43), 'Bearer ' + 'a'.repeat(43)])(
    'rejects malformed or unknown credential %#',
    async (header) => {
      const res = await t.app.inject({ method: 'GET', url: '/v1/me', headers: { authorization: header } });
      expect(res.statusCode).toBe(401);
    },
  );
});

describe('audit evidence of cross-tenant probing', () => {
  it("records bob's attempts globally and never inside alice's audit trail", async () => {
    await api.call('GET', `/v1/businesses/${bizA}`, bob.token);
    const r = await owner.query(
      "SELECT business_id, outcome, resource_id FROM audit_events WHERE actor_user_id = $1 AND action = 'tenant.access_denied'",
      [bob.userId],
    );
    expect(r.rowCount).toBeGreaterThan(0);
    for (const row of r.rows) {
      expect(row.business_id).toBeNull();
      expect(row.outcome).toBe('denied');
    }
    expect(r.rows.some((row) => row.resource_id === bizA)).toBe(true);

    const aliceTrail = await api.call('GET', `/v1/businesses/${bizA}/audit-events?limit=100`, alice.token);
    expect(aliceTrail.status).toBe(200);
    expect(aliceTrail.body.events.some((e: any) => e.action === 'tenant.access_denied')).toBe(false);
    expect(aliceTrail.body.events.some((e: any) => e.actorUserId === bob.userId)).toBe(false);
  });
});

describe('concurrent traffic from different tenants', () => {
  it('120 interleaved requests each see only their own tenant', async () => {
    const calls: Promise<void>[] = [];
    for (let i = 0; i < 120; i++) {
      const [s, biz, store] = i % 3 === 0 ? [alice, bizA, storeA] : i % 3 === 1 ? [bob, bizB, storeB] : [dave, bizY, storeY];
      calls.push(
        api.call('GET', `/v1/businesses/${biz}/storefronts`, s.token).then((r) => {
          expect(r.status).toBe(200);
          expect(r.body.storefronts.map((x: any) => x.id)).toEqual([store]);
        }),
      );
    }
    await Promise.all(calls);
  });
});
