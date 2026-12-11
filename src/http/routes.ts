import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { emailNotVerified, unauthenticated, notFound } from '../platform/errors.js';
import { SecretBox } from '../platform/secretbox.js';
import { emailSchema, parse, uuidParam } from '../platform/validation.js';
import type { Config } from '../config.js';
import type { Db } from '../db/client.js';
import type { Mailer } from '../platform/mailer.js';
import * as identity from '../modules/identity/identity.service.js';
import * as account from '../modules/identity/account.service.js';
import * as tenancy from '../modules/tenancy/tenancy.service.js';
import * as storefronts from '../modules/storefront/storefront.service.js';
import type { Actor } from '../modules/tenancy/context.js';

// Stricter per-IP limit for credential-style endpoints. Ignored when the rate-limit plugin is not
// registered (RATE_LIMIT_ENABLED=false, used by most tests).
const authLimit = () => ({ rateLimit: { max: 10, timeWindow: '1 minute' } });

const meta = (req: FastifyRequest): identity.RequestMeta => ({
  requestId: req.id,
  ip: req.ip ?? null,
  userAgent: (req.headers['user-agent'] as string | undefined) ?? null,
});

export interface PublicDeps {
  config: Config;
  db: Db;
  mailer: Mailer;
}

const tokenField = z.string().min(20).max(100);
const codeField = z.string().trim().min(6).max(16);

export function registerPublicRoutes(app: FastifyInstance, deps: PublicDeps): void {
  const { db, config, mailer } = deps;
  const box = SecretBox.fromBase64(config.MFA_ENCRYPTION_KEY);
  const accountDeps = (req: FastifyRequest): account.AccountDeps => ({
    db,
    config,
    mailer,
    mfa: { box, issuer: config.MFA_ISSUER },
    log: req.log,
  });

  /** Bearer-token authentication. Attaches request.auth or throws 401. */
  const requireAuth = async (req: FastifyRequest): Promise<void> => {
    const header = req.headers.authorization;
    const match = typeof header === 'string' ? /^Bearer ([A-Za-z0-9_-]{20,100})$/.exec(header) : null;
    if (!match) throw unauthenticated();
    req.auth = await identity.authenticate(db, config, match[1]!);
  };
  /** Authenticated AND email verified: required before creating or joining a legal business. */
  const requireVerified = async (req: FastifyRequest): Promise<void> => {
    await requireAuth(req);
    if (!req.auth!.emailVerified) throw emailNotVerified();
  };
  const actorOf = (req: FastifyRequest): Actor => ({
    userId: req.auth!.userId,
    requestId: req.id,
    security: {
      mfaEnabled: req.auth!.mfaEnabled,
      stepUpAgeSeconds: req.auth!.stepUpAgeSeconds,
      stepUpTtlSeconds: config.STEP_UP_TTL_MINUTES * 60,
    },
  });
  const authed = { preHandler: requireAuth };
  const verified = { preHandler: requireVerified };

  // --- health -----------------------------------------------------------
  app.get('/health', async () => ({ status: 'ok' }));
  app.get('/health/ready', async (_req, reply) => {
    try {
      await db.pool.query('SELECT 1');
      return { status: 'ready' };
    } catch {
      return reply.code(503).send({ status: 'unavailable' });
    }
  });

  // --- authentication -----------------------------------------------------
  const registerBody = z.strictObject({
    email: emailSchema,
    fullName: z.string().trim().min(1).max(200),
    password: z.string().max(128),
  });
  app.post('/v1/auth/register', { config: authLimit() }, async (req, reply) => {
    const body = parse(registerBody, req.body);
    const user = await identity.registerUser(accountDeps(req), body, meta(req));
    return reply.code(201).send({ user });
  });

  const loginBody = z.strictObject({ email: emailSchema, password: z.string().min(1).max(128) });
  app.post('/v1/auth/login', { config: authLimit() }, async (req) => {
    const body = parse(loginBody, req.body);
    const r = await identity.login(accountDeps(req), body, meta(req));
    if (r.kind === 'mfa_required') {
      return { mfaRequired: true, challengeToken: r.challengeToken, expiresAt: r.expiresAt };
    }
    return { token: r.token, expiresAt: r.expiresAt, user: r.user };
  });

  const loginMfaBody = z.strictObject({ challengeToken: tokenField, code: codeField });
  app.post('/v1/auth/login/mfa', { config: authLimit() }, async (req) => {
    const body = parse(loginMfaBody, req.body);
    const r = await account.loginWithMfa(accountDeps(req), body, meta(req));
    return { token: r.token, expiresAt: r.expiresAt };
  });

  app.post('/v1/auth/logout', authed, async (req, reply) => {
    await identity.logout(db, req.auth!.userId, req.auth!.sessionId, req.id);
    return reply.code(204).send();
  });

  app.post('/v1/auth/logout-others', authed, async (req) => ({
    revoked: await identity.logoutOtherSessions(db, req.auth!.userId, req.auth!.sessionId, req.id),
  }));

  // --- email verification -------------------------------------------------
  app.post('/v1/auth/email/verify', { config: authLimit() }, async (req, reply) => {
    const body = parse(z.strictObject({ token: tokenField }), req.body);
    await account.verifyEmail(accountDeps(req), body.token);
    return reply.code(200).send({ verified: true });
  });
  app.post('/v1/auth/email/resend', { ...authed, config: authLimit() }, async (req) =>
    account.resendEmailVerification(accountDeps(req), req.auth!.userId, req.id),
  );

  // --- password recovery --------------------------------------------------
  app.post('/v1/auth/password/forgot', { config: authLimit() }, async (req, reply) => {
    const body = parse(z.strictObject({ email: emailSchema }), req.body);
    await account.requestPasswordReset(accountDeps(req), body.email);
    // Always the same answer, whether or not the address is registered.
    return reply.code(202).send({ accepted: true });
  });
  app.post('/v1/auth/password/reset', { config: authLimit() }, async (req, reply) => {
    const body = parse(
      z.strictObject({ token: tokenField, newPassword: z.string().max(128), mfaCode: codeField.optional() }),
      req.body,
    );
    await account.resetPassword(accountDeps(req), body, req.id);
    return reply.code(200).send({ reset: true });
  });

  // --- two-factor authentication -------------------------------------------
  app.post('/v1/auth/mfa/enroll', { ...verified, config: authLimit() }, async (req) => {
    const body = parse(z.strictObject({ password: z.string().min(1).max(128) }), req.body);
    return account.startMfaEnrollment(accountDeps(req), req.auth!.userId, body.password, req.id);
  });
  app.post('/v1/auth/mfa/confirm', { ...authed, config: authLimit() }, async (req) => {
    const body = parse(z.strictObject({ code: codeField }), req.body);
    return account.confirmMfaEnrollment(accountDeps(req), req.auth!, body.code, req.id);
  });
  app.post('/v1/auth/mfa/disable', { ...authed, config: authLimit() }, async (req) => {
    const body = parse(z.strictObject({ password: z.string().min(1).max(128), code: codeField }), req.body);
    return account.disableMfa(accountDeps(req), req.auth!, body.password, body.code, req.id);
  });
  app.post('/v1/auth/mfa/recovery-codes', { ...authed, config: authLimit() }, async (req) => {
    const body = parse(z.strictObject({ code: codeField }), req.body);
    return { recoveryCodes: await account.regenerateRecoveryCodes(accountDeps(req), req.auth!.userId, body.code, req.id) };
  });
  app.post('/v1/auth/step-up', { ...authed, config: authLimit() }, async (req, reply) => {
    const body = parse(z.strictObject({ code: codeField }), req.body);
    await account.stepUp(accountDeps(req), req.auth!, body.code, req.id);
    return reply.code(204).send();
  });

  app.get('/v1/me', authed, async (req) => identity.getMe(db, req.auth!.userId));

  app.get('/v1/sessions', authed, async (req) => ({
    sessions: await identity.listSessions(db, req.auth!.userId, req.auth!.sessionId),
  }));

  app.delete<{ Params: { sessionId: string } }>('/v1/sessions/:sessionId', authed, async (req, reply) => {
    const id = uuidParam(req.params.sessionId, 'session_not_found');
    const revoked = await identity.revokeSession(db, req.auth!.userId, id, req.id);
    if (!revoked) throw notFound('session_not_found', 'Session not found');
    return reply.code(204).send();
  });

  // --- businesses ---------------------------------------------------------
  const createBusinessBody = z.strictObject({
    legalName: z.string().trim().min(2).max(200),
    tradingName: z.string().trim().min(1).max(200).optional(),
    countryCode: z
      .string()
      .trim()
      .toUpperCase()
      .regex(/^[A-Z]{2}$/)
      .default('KE'),
  });
  app.post('/v1/businesses', verified, async (req, reply) => {
    const body = parse(createBusinessBody, req.body);
    return reply.code(201).send({ business: await tenancy.createBusiness(db, actorOf(req), body) });
  });

  app.get('/v1/businesses', authed, async (req) => ({
    businesses: await tenancy.listMyBusinesses(db, actorOf(req)),
  }));

  type BizParams = { Params: { businessId: string } };

  app.get<BizParams>('/v1/businesses/:businessId', authed, async (req) => ({
    business: await tenancy.getBusiness(db, actorOf(req), req.params.businessId),
  }));

  const updateBusinessBody = z
    .strictObject({
      legalName: z.string().trim().min(2).max(200).optional(),
      tradingName: z.string().trim().min(1).max(200).nullable().optional(),
    })
    .refine((v) => Object.values(v).some((x) => x !== undefined), { message: 'Provide at least one field' });
  app.patch<BizParams>('/v1/businesses/:businessId', authed, async (req) => {
    const body = parse(updateBusinessBody, req.body);
    return { business: await tenancy.updateBusiness(db, actorOf(req), req.params.businessId, body) };
  });

  // --- team ---------------------------------------------------------------
  app.get<BizParams>('/v1/businesses/:businessId/members', authed, async (req) => ({
    members: await tenancy.listMembers(db, actorOf(req), req.params.businessId),
  }));

  const inviteBody = z.strictObject({ email: emailSchema, role: z.enum(['admin', 'staff']) });
  app.post<BizParams>('/v1/businesses/:businessId/invitations', verified, async (req, reply) => {
    const body = parse(inviteBody, req.body);
    const invitation = await tenancy.inviteMember(db, config, mailer, actorOf(req), req.params.businessId, body);
    return reply.code(201).send({ invitation });
  });

  const acceptBody = z.strictObject({ token: z.string().min(20).max(100) });
  app.post('/v1/invitations/accept', { ...verified, config: authLimit() }, async (req) => {
    const body = parse(acceptBody, req.body);
    return tenancy.acceptInvitation(db, actorOf(req), body.token);
  });

  const roleBody = z.strictObject({ role: z.enum(['admin', 'staff']) });
  type MemberParams = { Params: { businessId: string; userId: string } };
  app.patch<MemberParams>('/v1/businesses/:businessId/members/:userId', authed, async (req) => {
    const body = parse(roleBody, req.body);
    const userId = uuidParam(req.params.userId, 'member_not_found');
    return tenancy.changeMemberRole(db, actorOf(req), req.params.businessId, userId, body.role);
  });
  app.delete<MemberParams>('/v1/businesses/:businessId/members/:userId', authed, async (req, reply) => {
    const userId = uuidParam(req.params.userId, 'member_not_found');
    await tenancy.removeMember(db, actorOf(req), req.params.businessId, userId);
    return reply.code(204).send();
  });

  // --- audit --------------------------------------------------------------
  const auditQuery = z.object({
    limit: z.coerce.number().int().min(1).max(100).default(50),
    before: z.string().regex(/^\d{1,18}$/).optional(),
  });
  app.get<BizParams>('/v1/businesses/:businessId/audit-events', authed, async (req) => {
    const q = parse(auditQuery, req.query);
    return { events: await tenancy.listAuditEvents(db, actorOf(req), req.params.businessId, q) };
  });

  // --- storefronts --------------------------------------------------------
  const storefrontBody = z.strictObject({
    name: z.string().trim().min(1).max(120),
    slug: z
      .string()
      .trim()
      .toLowerCase()
      .regex(/^[a-z0-9]([a-z0-9-]{1,38}[a-z0-9])$/, 'Use 3-40 lowercase letters, digits or hyphens'),
    description: z.string().max(2000).optional(),
  });
  app.post<BizParams>('/v1/businesses/:businessId/storefronts', authed, async (req, reply) => {
    const body = parse(storefrontBody, req.body);
    const storefront = await storefronts.createStorefront(db, actorOf(req), req.params.businessId, body);
    return reply.code(201).send({ storefront });
  });
  app.get<BizParams>('/v1/businesses/:businessId/storefronts', authed, async (req) => ({
    storefronts: await storefronts.listStorefronts(db, actorOf(req), req.params.businessId),
  }));

  type StoreParams = { Params: { businessId: string; storefrontId: string } };
  app.get<StoreParams>('/v1/businesses/:businessId/storefronts/:storefrontId', authed, async (req) => ({
    storefront: await storefronts.getStorefront(db, actorOf(req), req.params.businessId, req.params.storefrontId),
  }));

  const storefrontPatch = z
    .strictObject({
      name: z.string().trim().min(1).max(120).optional(),
      description: z.string().max(2000).nullable().optional(),
    })
    .refine((v) => Object.values(v).some((x) => x !== undefined), { message: 'Provide at least one field' });
  app.patch<StoreParams>('/v1/businesses/:businessId/storefronts/:storefrontId', authed, async (req) => {
    const body = parse(storefrontPatch, req.body);
    return {
      storefront: await storefronts.updateStorefront(
        db,
        actorOf(req),
        req.params.businessId,
        req.params.storefrontId,
        body,
      ),
    };
  });
}

export type { FastifyReply };
