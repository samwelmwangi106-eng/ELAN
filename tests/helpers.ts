import type { FastifyInstance } from 'fastify';
import pg from 'pg';
import { buildApp } from '../src/app.js';
import { loadConfig, type Config } from '../src/config.js';
import { Db, createPool } from '../src/db/client.js';
import { MemoryMailer } from '../src/platform/mailer.js';
import { timeStep, totpCode } from '../src/platform/totp.js';
import { APP_URL, OWNER_URL, PLATFORM_URL, TEST_MFA_KEY } from './env.js';

export const PASSWORD = 'correct-horse-battery-staple';

export interface TestApp {
  app: FastifyInstance;
  db: Db;
  platformDb: Db;
  mailer: MemoryMailer;
  config: Config;
  close(): Promise<void>;
}

export async function makeApp(overrides: Record<string, string> = {}): Promise<TestApp> {
  const config = loadConfig({
    NODE_ENV: 'test',
    DATABASE_URL: APP_URL,
    PLATFORM_DATABASE_URL: PLATFORM_URL,
    MFA_ENCRYPTION_KEY: TEST_MFA_KEY,
    LOG_LEVEL: 'silent',
    MAIL_ADAPTER: 'memory',
    RATE_LIMIT_ENABLED: 'false',
    ...overrides,
  });
  const db = new Db(createPool(APP_URL, 10));
  const platformDb = new Db(createPool(PLATFORM_URL, 5));
  const mailer = new MemoryMailer();
  const app = await buildApp({ config, db, platformDb, mailer });
  await app.ready();
  return {
    app,
    db,
    platformDb,
    mailer,
    config,
    close: async () => {
      await app.close();
      await db.close();
      await platformDb.close();
    },
  };
}

let counter = 0;
export const uniqueEmail = (label = 'user') => `${label}-${Date.now()}-${++counter}@example.test`;
export const uniqueSlug = (label = 'shop') => `${label}-${Date.now().toString(36)}-${++counter}`;

export interface MfaMaterial {
  secret: string;
  recoveryCodes: string[];
}

export interface Session {
  userId: string;
  email: string;
  token: string;
  mfa?: MfaMaterial;
}

/** TOTP code for `secret`, `delta` 30-second steps from now (the server accepts -1..+1). */
export const codeFor = (secret: string, delta = 0) => totpCode(secret, timeStep(Date.now()) + delta);

const TOKEN_IN_MAIL = /\n([A-Za-z0-9_-]{43})\n/;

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

  /** Latest mail to `email` whose subject contains `subject`, searched from the end. */
  mailTo(email: string, subject: string) {
    return [...this.t.mailer.sent].reverse().find((m) => m.to === email && m.subject.includes(subject));
  }

  tokenFromMail(email: string, subject: string): string {
    const token = TOKEN_IN_MAIL.exec(this.mailTo(email, subject)?.text ?? '')?.[1];
    if (!token) throw new Error(`no "${subject}" token mailed to ${email}`);
    return token;
  }

  async verifyEmail(s: Session): Promise<void> {
    const r = await this.call('POST', '/v1/auth/email/verify', undefined, {
      token: this.tokenFromMail(s.email, 'Confirm your email'),
    });
    if (r.status !== 200) throw new Error(`verify email failed: ${r.raw}`);
  }

  /** Registers and signs in. Email is verified by default; pass `mfa: true` for an owner who will do sensitive actions. */
  async signUp(label = 'user', opts: { verify?: boolean; mfa?: boolean } = {}): Promise<Session> {
    const email = uniqueEmail(label);
    const reg = await this.call('POST', '/v1/auth/register', undefined, {
      email,
      fullName: `Test ${label}`,
      password: PASSWORD,
    });
    if (reg.status !== 201) throw new Error(`register failed: ${reg.raw}`);
    const login = await this.call('POST', '/v1/auth/login', undefined, { email, password: PASSWORD });
    if (login.status !== 200) throw new Error(`login failed: ${login.raw}`);
    const session: Session = { userId: reg.body.user.id, email, token: login.body.token };
    if (opts.verify !== false || opts.mfa) await this.verifyEmail(session);
    if (opts.mfa) session.mfa = await this.enableMfa(session);
    return session;
  }

  /** Enrols and confirms two-factor authentication. The confirming session becomes stepped-up. */
  async enableMfa(s: Session): Promise<MfaMaterial> {
    const enroll = await this.call('POST', '/v1/auth/mfa/enroll', s.token, { password: PASSWORD });
    if (enroll.status !== 200) throw new Error(`mfa enroll failed: ${enroll.raw}`);
    const confirm = await this.call('POST', '/v1/auth/mfa/confirm', s.token, { code: codeFor(enroll.body.secret) });
    if (confirm.status !== 200) throw new Error(`mfa confirm failed: ${confirm.raw}`);
    return { secret: enroll.body.secret, recoveryCodes: confirm.body.recoveryCodes };
  }

  /**
   * A TOTP code the server has not yet seen. Replay protection means each 30 s step works once, so tests that
   * need several codes "let time pass" by clearing the stored last-used step through the owner connection.
   */
  async freshCode(s: Session, table: 'user_mfa' | 'admin_mfa' = 'user_mfa', idColumn = 'user_id'): Promise<string> {
    const owner = new pg.Client({ connectionString: OWNER_URL });
    await owner.connect();
    try {
      await owner.query(`UPDATE ${table} SET last_used_step = 0 WHERE ${idColumn} = $1`, [s.userId]);
    } finally {
      await owner.end();
    }
    return codeFor(s.mfa!.secret);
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
