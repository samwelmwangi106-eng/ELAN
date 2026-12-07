import type { FastifyInstance } from 'fastify';
import pg from 'pg';
import { buildApp } from '../src/app.js';
import { loadConfig, type Config } from '../src/config.js';
import { Db, createPool } from '../src/db/client.js';
import { MemoryMailer } from '../src/platform/mailer.js';
import { APP_URL } from './env.js';

export const PASSWORD = 'correct-horse-battery-staple';

export interface TestApp {
  app: FastifyInstance;
  db: Db;
  mailer: MemoryMailer;
  config: Config;
  close(): Promise<void>;
}

export async function makeApp(overrides: Record<string, string> = {}): Promise<TestApp> {
  const config = loadConfig({
    NODE_ENV: 'test',
    DATABASE_URL: APP_URL,
    LOG_LEVEL: 'silent',
    MAIL_ADAPTER: 'memory',
    RATE_LIMIT_ENABLED: 'false',
    ...overrides,
  });
  const db = new Db(createPool(APP_URL, 10));
  const mailer = new MemoryMailer();
  const app = await buildApp({ config, db, mailer });
  await app.ready();
  return {
    app,
    db,
    mailer,
    config,
    close: async () => {
      await app.close();
      await db.close();
    },
  };
}

let counter = 0;
export const uniqueEmail = (label = 'user') => `${label}-${Date.now()}-${++counter}@example.test`;
export const uniqueSlug = (label = 'shop') => `${label}-${Date.now().toString(36)}-${++counter}`;

export interface Session {
  userId: string;
  email: string;
  token: string;
}

export class Api {
  constructor(private readonly t: TestApp) {}

  async call(method: 'GET' | 'POST' | 'PATCH' | 'DELETE', url: string, token?: string, body?: unknown) {
    const res = await this.t.app.inject({
      method,
      url,
      headers: token ? { authorization: `Bearer ${token}` } : {},
      ...(body !== undefined ? { payload: body as object } : {}),
    });
    let json: any;
    try {
      json = res.body ? JSON.parse(res.body) : null;
    } catch {
      json = null;
    }
    return { status: res.statusCode, body: json, raw: res.body, headers: res.headers };
  }

  async signUp(label = 'user'): Promise<Session> {
    const email = uniqueEmail(label);
    const reg = await this.call('POST', '/v1/auth/register', undefined, {
      email,
      fullName: `Test ${label}`,
      password: PASSWORD,
    });
    if (reg.status !== 201) throw new Error(`register failed: ${reg.raw}`);
    const login = await this.call('POST', '/v1/auth/login', undefined, { email, password: PASSWORD });
    if (login.status !== 200) throw new Error(`login failed: ${login.raw}`);
    return { userId: reg.body.user.id, email, token: login.body.token };
  }

  async createBusiness(s: Session, legalName = 'Acme Traders Ltd'): Promise<string> {
    const r = await this.call('POST', '/v1/businesses', s.token, { legalName });
    if (r.status !== 201) throw new Error(`create business failed: ${r.raw}`);
    return r.body.business.id;
  }

  async createStorefront(s: Session, businessId: string, name = 'Main shop'): Promise<string> {
    const r = await this.call('POST', `/v1/businesses/${businessId}/storefronts`, s.token, {
      name,
      slug: uniqueSlug(),
    });
    if (r.status !== 201) throw new Error(`create storefront failed: ${r.raw}`);
    return r.body.storefront.id;
  }

  /** Owner invites `member` into `businessId` with `role`; member accepts. Returns nothing. */
  async addMember(owner: Session, businessId: string, member: Session, role: 'admin' | 'staff'): Promise<void> {
    const before = this.t.mailer.sent.length;
    const inv = await this.call('POST', `/v1/businesses/${businessId}/invitations`, owner.token, {
      email: member.email,
      role,
    });
    if (inv.status !== 201) throw new Error(`invite failed: ${inv.raw}`);
    const mail = this.t.mailer.sent.slice(before).find((m) => m.to === member.email);
    const token = /\n([A-Za-z0-9_-]{43})\n/.exec(mail?.text ?? '')?.[1];
    if (!token) throw new Error('invitation token not found in email');
    const acc = await this.call('POST', '/v1/invitations/accept', member.token, { token });
    if (acc.status !== 200) throw new Error(`accept failed: ${acc.raw}`);
  }
}

/** A raw connection as the application role, for proving what the DATABASE itself enforces. */
export async function appClient(): Promise<pg.Client> {
  const c = new pg.Client({ connectionString: APP_URL });
  await c.connect();
  return c;
}
