import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { unauthenticated, notFound } from '../platform/errors.js';
import { emailSchema, parse, uuidParam } from '../platform/validation.js';
import type { AppDeps } from './types.js';
import * as identity from '../modules/identity/identity.service.js';
import * as tenancy from '../modules/tenancy/tenancy.service.js';
import * as storefronts from '../modules/storefront/storefront.service.js';

// Stricter per-IP limit for credential-style endpoints. Ignored when the rate-limit plugin is not
// registered (RATE_LIMIT_ENABLED=false, used by most tests).
const authLimit = () => ({ rateLimit: { max: 10, timeWindow: '1 minute' } });

const meta = (req: FastifyRequest): identity.RequestMeta => ({
  requestId: req.id,
  ip: req.ip ?? null,
  userAgent: (req.headers['user-agent'] as string | undefined) ?? null,
});

export function registerRoutes(app: FastifyInstance, deps: AppDeps): void {
  const { db, config, mailer } = deps;

  /** Bearer-token authentication. Attaches request.auth or throws 401. */
  const requireAuth = async (req: FastifyRequest): Promise<void> => {
    const header = req.headers.authorization;
    const match = typeof header === 'string' ? /^Bearer ([A-Za-z0-9_-]{20,100})$/.exec(header) : null;
    if (!match) throw unauthenticated();
    req.auth = await identity.authenticate(db, config, match[1]!);
  };
  const actorOf = (req: FastifyRequest) => ({ userId: req.auth!.userId, requestId: req.id });
  const authed = { preHandler: requireAuth };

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
    const user = await identity.registerUser(db, body, meta(req));
    return reply.code(201).send({ user });
  });

  const loginBody = z.strictObject({ email: emailSchema, password: z.string().min(1).max(128) });
  app.post('/v1/auth/login', { config: authLimit() }, async (req) => {
    const body = parse(loginBody, req.body);
    const { token, expiresAt, user } = await identity.login(db, config, body, meta(req));
    return { token, expiresAt, user };
  });

  app.post('/v1/auth/logout', authed, async (req, reply) => {
    await identity.logout(db, req.auth!.userId, req.auth!.sessionId, req.id);
    return reply.code(204).send();
  });

  app.post('/v1/auth/logout-others', authed, async (req) => ({
    revoked: await identity.logoutOtherSessions(db, req.auth!.userId, req.auth!.sessionId, req.id),
  }));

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
  app.post('/v1/businesses', authed, async (req, reply) => {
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
  app.post<BizParams>('/v1/businesses/:businessId/invitations', authed, async (req, reply) => {
    const body = parse(inviteBody, req.body);
    const invitation = await tenancy.inviteMember(db, config, mailer, actorOf(req), req.params.businessId, body);
    return reply.code(201).send({ invitation });
  });

  const acceptBody = z.strictObject({ token: z.string().min(20).max(100) });
  app.post('/v1/invitations/accept', { ...authed, config: authLimit() }, async (req) => {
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
