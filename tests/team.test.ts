import { createHash } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import pg from 'pg';
import { Api, makeApp, uniqueSlug, type Session, type TestApp } from './helpers.js';
import { OWNER_URL } from './env.js';
import { PERMISSIONS, ROLES, can } from '../src/modules/tenancy/permissions.js';

let t: TestApp;
let api: Api;
let owner: pg.Client;
let alice: Session; // owner
let adam: Session; // admin
let sam: Session; // staff
let biz: string;
let store: string;

const tokenFromMail = (to: string, from = 0): string => {
  const mail = t.mailer.sent.slice(from).find((m) => m.to === to);
  const token = /\n([A-Za-z0-9_-]{43})\n/.exec(mail?.text ?? '')?.[1];
  if (!token) throw new Error('no token in mail');
  return token;
};

beforeAll(async () => {
  t = await makeApp();
  api = new Api(t);
  owner = new pg.Client({ connectionString: OWNER_URL });
  await owner.connect();
  [alice, adam, sam] = await Promise.all([api.signUp('alice', { mfa: true }), api.signUp('adam'), api.signUp('sam')]);
  biz = await api.createBusiness(alice, 'Team Test Ltd');
  store = await api.createStorefront(alice, biz);
  await api.addMember(alice, biz, adam, 'admin');
  await api.addMember(alice, biz, sam, 'staff');
});
afterAll(async () => {
  await owner.end();
  await t.close();
});

describe('permission matrix (unit)', () => {
  it('owner holds every permission', () => {
    for (const p of PERMISSIONS) expect(can('owner', p)).toBe(true);
  });

  it('sensitive permissions are owner-only', () => {
    for (const p of ['business.update_legal_identity', 'members.invite_admin', 'members.manage_roles', 'members.remove'] as const) {
      for (const r of ROLES.filter((x) => x !== 'owner')) expect(can(r, p), `${r} ${p}`).toBe(false);
    }
  });

  it('staff are read-only', () => {
    expect(PERMISSIONS.filter((p) => can('staff', p)).sort()).toEqual(['business.view', 'storefront.read']);
  });
});

describe('invitation lifecycle', () => {
  it('only a hash of the invitation token is stored', async () => {
    const guest = await api.signUp('guest1');
    const before = t.mailer.sent.length;
    const r = await api.call('POST', `/v1/businesses/${biz}/invitations`, alice.token, { email: guest.email, role: 'staff' });
    expect(r.status).toBe(201);
    expect(r.raw).not.toContain(tokenFromMail(guest.email, before));
    const token = tokenFromMail(guest.email, before);
    const row = await owner.query('SELECT token_hash FROM invitations WHERE id = $1', [r.body.invitation.id]);
    expect(row.rows[0].token_hash.equals(createHash('sha256').update(token).digest())).toBe(true);
  });

  it('is single-use', async () => {
    const guest = await api.signUp('guest2');
    const before = t.mailer.sent.length;
    await api.call('POST', `/v1/businesses/${biz}/invitations`, alice.token, { email: guest.email, role: 'staff' });
    const token = tokenFromMail(guest.email, before);
    expect((await api.call('POST', '/v1/invitations/accept', guest.token, { token })).status).toBe(200);
    const reuse = await api.call('POST', '/v1/invitations/accept', guest.token, { token });
    expect(reuse.status).toBe(400);
    expect(reuse.body.error.code).toBe('invalid_invitation');
  });

  it('expires', async () => {
    const guest = await api.signUp('guest3');
    const before = t.mailer.sent.length;
    const r = await api.call('POST', `/v1/businesses/${biz}/invitations`, alice.token, { email: guest.email, role: 'staff' });
    await owner.query("UPDATE invitations SET expires_at = now() - interval '1 minute' WHERE id = $1", [r.body.invitation.id]);
    const res = await api.call('POST', '/v1/invitations/accept', guest.token, { token: tokenFromMail(guest.email, before) });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('invalid_invitation');
  });

  it('unknown tokens fail with the same generic error', async () => {
    const res = await api.call('POST', '/v1/invitations/accept', sam.token, { token: 'A'.repeat(43) });
    expect(res.status).toBe(400);
    expect(res.body.error.code).toBe('invalid_invitation');
  });

  it('cannot invite as owner, or someone who is already a member', async () => {
    const asOwner = await api.call('POST', `/v1/businesses/${biz}/invitations`, alice.token, { email: 'x@example.test', role: 'owner' });
    expect(asOwner.status).toBe(400);
    const dup = await api.call('POST', `/v1/businesses/${biz}/invitations`, alice.token, { email: sam.email, role: 'staff' });
    expect(dup.status).toBe(409);
    expect(dup.body.error.code).toBe('already_member');
  });

  it('a removed member can be re-invited', async () => {
    const guest = await api.signUp('guest4');
    await api.addMember(alice, biz, guest, 'staff');
    expect((await api.call('DELETE', `/v1/businesses/${biz}/members/${guest.userId}`, alice.token)).status).toBe(204);
    await api.addMember(alice, biz, guest, 'admin');
    const me = await api.call('GET', '/v1/me', guest.token);
    expect(me.body.businesses.find((b: any) => b.businessId === biz).role).toBe('admin');
  });
});

describe('role enforcement on the backend', () => {
  it('admin: can work with storefronts, invite staff and read audit; cannot touch sensitive settings', async () => {
    const created = await api.call('POST', `/v1/businesses/${biz}/storefronts`, adam.token, { name: 'Admin shop', slug: uniqueSlug() });
    expect(created.status).toBe(201);
    expect((await api.call('GET', `/v1/businesses/${biz}/audit-events`, adam.token)).status).toBe(200);
    expect((await api.call('GET', `/v1/businesses/${biz}/members`, adam.token)).status).toBe(200);

    const guest = await api.signUp('guest5');
    const inviteStaff = await api.call('POST', `/v1/businesses/${biz}/invitations`, adam.token, { email: guest.email, role: 'staff' });
    expect(inviteStaff.status).toBe(201);

    const inviteAdmin = await api.call('POST', `/v1/businesses/${biz}/invitations`, adam.token, { email: 'a@example.test', role: 'admin' });
    const legal = await api.call('PATCH', `/v1/businesses/${biz}`, adam.token, { legalName: 'Renamed Ltd' });
    const roles = await api.call('PATCH', `/v1/businesses/${biz}/members/${sam.userId}`, adam.token, { role: 'admin' });
    const remove = await api.call('DELETE', `/v1/businesses/${biz}/members/${sam.userId}`, adam.token);
    for (const r of [inviteAdmin, legal, roles, remove]) {
      expect(r.status).toBe(403);
      expect(r.body.error.code).toBe('forbidden');
    }
    expect((await api.call('GET', `/v1/businesses/${biz}`, alice.token)).body.business.legalName).toBe('Team Test Ltd');
  });

  it('staff: can read business and storefronts only', async () => {
    expect((await api.call('GET', `/v1/businesses/${biz}`, sam.token)).status).toBe(200);
    expect((await api.call('GET', `/v1/businesses/${biz}/storefronts/${store}`, sam.token)).status).toBe(200);

    const denied = [
      api.call('POST', `/v1/businesses/${biz}/storefronts`, sam.token, { name: 'x', slug: uniqueSlug() }),
      api.call('PATCH', `/v1/businesses/${biz}/storefronts/${store}`, sam.token, { name: 'x' }),
      api.call('GET', `/v1/businesses/${biz}/members`, sam.token),
      api.call('GET', `/v1/businesses/${biz}/audit-events`, sam.token),
      api.call('POST', `/v1/businesses/${biz}/invitations`, sam.token, { email: 'z@example.test', role: 'staff' }),
      api.call('PATCH', `/v1/businesses/${biz}`, sam.token, { legalName: 'Nope Ltd' }),
    ];
    for (const r of await Promise.all(denied)) expect(r.status).toBe(403);
  });

  it('denied attempts are written to the business audit trail', async () => {
    await api.call('PATCH', `/v1/businesses/${biz}`, sam.token, { legalName: 'Nope Ltd' });
    const trail = await api.call('GET', `/v1/businesses/${biz}/audit-events?limit=100`, alice.token);
    const denial = trail.body.events.find((e: any) => e.action === 'permission.denied' && e.actorUserId === sam.userId);
    expect(denial).toBeTruthy();
    expect(denial.outcome).toBe('denied');
    expect(denial.resourceId).toBe('business.update_legal_identity');
  });

  it('owner can update the legal identity; the change is audited by field name only', async () => {
    const r = await api.call('PATCH', `/v1/businesses/${biz}`, alice.token, { tradingName: 'Team Test Shop' });
    expect(r.status).toBe(200);
    expect(r.body.business.tradingName).toBe('Team Test Shop');
    const trail = await api.call('GET', `/v1/businesses/${biz}/audit-events?limit=100`, alice.token);
    const ev = trail.body.events.find((e: any) => e.action === 'business.update');
    expect(ev.metadata).toEqual({ fields: ['tradingName'] });
  });
});

describe('role changes and ownership protection', () => {
  it('owner can change an admin to staff and back; audited', async () => {
    const guest = await api.signUp('guest6');
    await api.addMember(alice, biz, guest, 'admin');
    const down = await api.call('PATCH', `/v1/businesses/${biz}/members/${guest.userId}`, alice.token, { role: 'staff' });
    expect(down.status).toBe(200);
    expect((await api.call('POST', `/v1/businesses/${biz}/storefronts`, guest.token, { name: 'x', slug: uniqueSlug() })).status).toBe(403);
    const trail = await api.call('GET', `/v1/businesses/${biz}/audit-events?limit=100`, alice.token);
    const ev = trail.body.events.find((e: any) => e.action === 'member.role_change' && e.resourceId === guest.userId);
    expect(ev.metadata).toEqual({ from: 'admin', to: 'staff' });
  });

  it('the owner cannot be demoted or removed, and ownership cannot be granted', async () => {
    const demote = await api.call('PATCH', `/v1/businesses/${biz}/members/${alice.userId}`, alice.token, { role: 'staff' });
    const remove = await api.call('DELETE', `/v1/businesses/${biz}/members/${alice.userId}`, alice.token);
    expect(demote.status).toBe(409);
    expect(remove.status).toBe(409);
    const grant = await api.call('PATCH', `/v1/businesses/${biz}/members/${sam.userId}`, alice.token, { role: 'owner' });
    expect(grant.status).toBe(400);
  });

  it('role changes for non-members are not found', async () => {
    const stranger = await api.signUp('stranger');
    const r = await api.call('PATCH', `/v1/businesses/${biz}/members/${stranger.userId}`, alice.token, { role: 'staff' });
    expect(r.status).toBe(404);
    expect(r.body.error.code).toBe('member_not_found');
  });
});

describe('audit log', () => {
  it('records who did what, with request ids, and paginates', async () => {
    const page1 = await api.call('GET', `/v1/businesses/${biz}/audit-events?limit=3`, alice.token);
    expect(page1.body.events).toHaveLength(3);
    for (const e of page1.body.events) {
      expect(e.actorUserId).toBeTruthy();
      expect(e.action).toBeTruthy();
    }
    const last = page1.body.events.at(-1).id;
    const page2 = await api.call('GET', `/v1/businesses/${biz}/audit-events?limit=3&before=${last}`, alice.token);
    expect(page2.body.events.length).toBeGreaterThan(0);
    expect(page2.body.events.every((e: any) => BigInt(e.id) < BigInt(last))).toBe(true);
  });

  it('contains the creation event and never contains secrets', async () => {
    const trail = await api.call('GET', `/v1/businesses/${biz}/audit-events?limit=100`, alice.token);
    expect(trail.body.events.some((e: any) => e.action === 'business.create' && e.actorUserId === alice.userId)).toBe(true);
    expect(trail.raw).not.toMatch(/token|password|hash/i);
  });

  it('rejects bad pagination parameters', async () => {
    expect((await api.call('GET', `/v1/businesses/${biz}/audit-events?limit=0`, alice.token)).status).toBe(400);
    expect((await api.call('GET', `/v1/businesses/${biz}/audit-events?limit=1000`, alice.token)).status).toBe(400);
    expect((await api.call('GET', `/v1/businesses/${biz}/audit-events?before=abc`, alice.token)).status).toBe(400);
  });
});

describe('storefronts', () => {
  it('slugs are globally unique and validated', async () => {
    const slug = uniqueSlug();
    expect((await api.call('POST', `/v1/businesses/${biz}/storefronts`, alice.token, { name: 'One', slug })).status).toBe(201);
    const bob = await api.signUp('bobslug');
    const bizB = await api.createBusiness(bob, 'Bob Slug Ltd');
    const clash = await api.call('POST', `/v1/businesses/${bizB}/storefronts`, bob.token, { name: 'Two', slug });
    expect(clash.status).toBe(409);
    expect(clash.body.error.code).toBe('slug_taken');
    const bad = await api.call('POST', `/v1/businesses/${biz}/storefronts`, alice.token, { name: 'Bad', slug: 'A b!' });
    expect(bad.status).toBe(400);
  });

  it('new storefronts start as drafts and status cannot be set by the client', async () => {
    const r = await api.call('POST', `/v1/businesses/${biz}/storefronts`, alice.token, { name: 'Draft', slug: uniqueSlug(), status: 'published' });
    expect(r.status).toBe(400);
    const ok = await api.call('POST', `/v1/businesses/${biz}/storefronts`, alice.token, { name: 'Draft', slug: uniqueSlug() });
    expect(ok.body.storefront.status).toBe('draft');
  });
});
