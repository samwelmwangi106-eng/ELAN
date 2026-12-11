import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import type { Config } from '../config.js';
import type { Db } from '../db/client.js';
import { AppError, forbidden, unauthenticated } from '../platform/errors.js';
import type { Mailer } from '../platform/mailer.js';
import { SecretBox } from '../platform/secretbox.js';
import { emailSchema, parse, uuidParam } from '../platform/validation.js';
import * as auth from '../modules/platform-admin/admin.auth.service.js';
import * as ops from '../modules/platform-admin/admin.service.js';
import { ADMIN_PERMISSIONS, type AdminPermission } from '../modules/platform-admin/permissions.js';
import type { RequestMeta } from '../modules/identity/session.js';

export interface AdminRouteDeps {
  config: Config;
  platformDb: Db;
  mailer: Mailer;
}

// The administrator surface is rate-limited much harder than the public one.
const adminAuthLimit = () => ({ rateLimit: { max: 5, timeWindow: '1 minute' } });
const tokenField = z.string().min(20).max(100);
const codeField = z.string().trim().min(6).max(16);
const permissionList = z
  .array(z.enum(ADMIN_PERMISSIONS))
  .min(1)
  .max(ADMIN_PERMISSIONS.length)
  .refine((l) => new Set(l).size === l.length, 'duplicate permissions');

const meta = (req: FastifyRequest): RequestMeta => ({
  requestId: req.id,
  ip: req.ip ?? null,
  userAgent: (req.headers['user-agent'] as string | undefined) ?? null,
});

export function registerAdminRoutes(app: FastifyInstance, deps: AdminRouteDeps): void {
  const { config, platformDb: db, mailer } = deps;
  const box = SecretBox.fromBase64(config.MFA_ENCRYPTION_KEY);
  const authDeps: auth.AdminDeps = { db, config, mfa: { box, issuer: `${config.MFA_ISSUER} Admin` } };
  const opsDeps = (req: FastifyRequest): ops.AdminOpsDeps => ({ db, config, mailer, log: req.log });

  /** Any live administrator session, including an enrolment-only one. */
  const requireSession = async (req: FastifyRequest): Promise<void> => {
    const header = req.headers.authorization;
    const match = typeof header === 'string' ? /^Bearer ([A-Za-z0-9_-]{20,100})$/.exec(header) : null;
    if (!match) throw unauthenticated();
    req.adminAuth = await auth.authenticate(db, config, match[1]!);
  };
  /** A session that has proven a second factor. The database re-checks this on every privileged call. */
  const requireMfa = async (req: FastifyRequest): Promise<void> => {
    await requireSession(req);
    if (req.adminAuth!.mfaAgeSeconds === null) {
      throw new AppError(403, 'mfa_enrollment_required', 'Set up and confirm two-factor authentication first');
    }
  };
  const requirePermission = (permission: AdminPermission) => ({
    preHandler: async (req: FastifyRequest) => {
      await requireMfa(req);
      if (!req.adminAuth!.permissions.includes(permission)) throw forbidden();
    },
  });
  const session = { preHandler: requireSession };
  const mfaOnly = { preHandler: requireMfa };
  const me = (req: FastifyRequest) => req.adminAuth!;

  app.get('/admin/health', async () => ({ status: 'ok' }));

  // --- invitation-only onboarding ----------------------------------------
  app.post('/admin/v1/invitations/accept', { config: adminAuthLimit() }, async (req, reply) => {
    const body = parse(z.strictObject({ token: tokenField, fullName: z.string().trim().min(1).max(200), password: z.string().max(128) }), req.body);
    const s = await auth.acceptInvitation(authDeps, body, meta(req));
    return reply.code(201).send({ ...s, mfaEnrollmentRequired: true });
  });

  // --- authentication -------------------------------------------------------
  app.post('/admin/v1/auth/login', { config: adminAuthLimit() }, async (req) => {
    const body = parse(z.strictObject({ email: emailSchema, password: z.string().min(1).max(128) }), req.body);
    const r = await auth.login(authDeps, body, meta(req));
    return r.kind === 'mfa_required'
      ? { mfaRequired: true, challengeToken: r.challengeToken, expiresAt: r.expiresAt }
      : { token: r.token, expiresAt: r.expiresAt, mfaEnrollmentRequired: true };
  });
  app.post('/admin/v1/auth/login/mfa', { config: adminAuthLimit() }, async (req) => {
    const body = parse(z.strictObject({ challengeToken: tokenField, code: codeField }), req.body);
    return auth.loginWithMfa(authDeps, body, meta(req));
  });
  app.post('/admin/v1/auth/logout', session, async (req, reply) => {
    await auth.logout(authDeps, me(req), req.id);
    return reply.code(204).send();
  });
  app.post('/admin/v1/auth/mfa/enroll', { ...session, config: adminAuthLimit() }, async (req) => {
    const body = parse(z.strictObject({ password: z.string().min(1).max(128) }), req.body);
    return auth.startMfaEnrollment(authDeps, me(req), body.password, req.id);
  });
  app.post('/admin/v1/auth/mfa/confirm', { ...session, config: adminAuthLimit() }, async (req) => {
    const body = parse(z.strictObject({ code: codeField }), req.body);
    return auth.confirmMfaEnrollment(authDeps, me(req), body.code, req.id);
  });
  app.post('/admin/v1/auth/step-up', { ...mfaOnly, config: adminAuthLimit() }, async (req, reply) => {
    const body = parse(z.strictObject({ code: codeField }), req.body);
    await auth.stepUp(authDeps, me(req), body.code, req.id);
    return reply.code(204).send();
  });

  app.get('/admin/v1/me', session, async (req) => {
    const a = me(req);
    const row = await db.tx({ adminId: a.adminId }, async (c) => (await c.query('SELECT id, email, full_name FROM platform_admins WHERE id = $1', [a.adminId])).rows[0]);
    return {
      id: row.id,
      email: row.email,
      fullName: row.full_name,
      permissions: a.permissions,
      mfaEnrolled: a.mfaEnrolled,
      mfaVerified: a.mfaAgeSeconds !== null,
    };
  });

  // --- routine directory: no private business data ----------------------------
  app.get('/admin/v1/directory', requirePermission('directory.read'), async (req) => {
    const q = parse(
      z.object({
        query: z.string().trim().max(100).optional(),
        limit: z.coerce.number().int().min(1).max(100).default(25),
        offset: z.coerce.number().int().min(0).max(100_000).default(0),
      }),
      req.query,
    );
    return { businesses: await ops.directory(opsDeps(req), me(req), q, req.id) };
  });

  app.patch<{ Params: { businessId: string } }>('/admin/v1/businesses/:businessId/status', requirePermission('business.suspend'), async (req) => {
    const body = parse(z.strictObject({ status: z.enum(['active', 'suspended']), reason: z.string().trim().min(10).max(500) }), req.body);
    const id = uuidParam(req.params.businessId, 'business_not_found');
    return ops.setBusinessStatus(opsDeps(req), me(req), id, body.status, body.reason, req.id);
  });

  // --- administrators -------------------------------------------------------
  app.post('/admin/v1/admins/invitations', requirePermission('admin.invite'), async (req, reply) => {
    const body = parse(z.strictObject({ email: emailSchema, permissions: permissionList }), req.body);
    return reply.code(201).send({ invitation: await ops.inviteAdmin(opsDeps(req), me(req), body, req.id) });
  });
  app.get('/admin/v1/admins', requirePermission('admin.manage'), async (req) => ({
    admins: await ops.listAdmins(opsDeps(req), me(req), req.id),
  }));
  app.patch<{ Params: { adminId: string } }>('/admin/v1/admins/:adminId/status', requirePermission('admin.manage'), async (req) => {
    const body = parse(z.strictObject({ status: z.enum(['active', 'disabled']) }), req.body);
    return ops.setAdminStatus(opsDeps(req), me(req), uuidParam(req.params.adminId, 'admin_not_found'), body.status, req.id);
  });
  app.put<{ Params: { adminId: string } }>('/admin/v1/admins/:adminId/permissions', requirePermission('admin.manage'), async (req) => {
    const body = parse(z.strictObject({ permissions: permissionList }), req.body);
    return ops.setAdminPermissions(opsDeps(req), me(req), uuidParam(req.params.adminId, 'admin_not_found'), body.permissions, req.id);
  });

  // --- exceptional access -----------------------------------------------------
  app.post('/admin/v1/access-grants', requirePermission('access.request'), async (req, reply) => {
    const body = parse(
      z.strictObject({
        businessId: z.uuid(),
        scope: z.enum(['read_storefronts', 'read_audit']),
        justification: z.string().trim().min(30).max(1000),
        minutes: z.number().int().min(5).max(1440),
      }),
      req.body,
    );
    return reply.code(201).send(await ops.requestAccess(opsDeps(req), me(req), body, req.id));
  });
  app.get('/admin/v1/access-grants', mfaOnly, async (req) => ({
    grants: await ops.listAccessGrants(opsDeps(req), me(req), req.id),
  }));
  app.post<{ Params: { grantId: string } }>('/admin/v1/access-grants/:grantId/approve', requirePermission('access.approve'), async (req) =>
    ops.approveAccess(opsDeps(req), me(req), uuidParam(req.params.grantId, 'grant_not_found'), req.id),
  );
  app.post<{ Params: { grantId: string } }>('/admin/v1/access-grants/:grantId/revoke', mfaOnly, async (req, reply) => {
    await ops.revokeAccess(opsDeps(req), me(req), uuidParam(req.params.grantId, 'grant_not_found'), req.id);
    return reply.code(204).send();
  });
  app.get<{ Params: { grantId: string } }>('/admin/v1/access-grants/:grantId/storefronts', requirePermission('access.request'), async (req) => ({
    storefronts: await ops.readStorefronts(opsDeps(req), me(req), uuidParam(req.params.grantId, 'grant_not_found'), req.id),
  }));
  app.get<{ Params: { grantId: string } }>('/admin/v1/access-grants/:grantId/audit-events', requirePermission('access.request'), async (req) => ({
    events: await ops.readBusinessAudit(opsDeps(req), me(req), uuidParam(req.params.grantId, 'grant_not_found'), req.id),
  }));

  // --- platform audit ---------------------------------------------------------
  app.get('/admin/v1/audit', requirePermission('platform_audit.read'), async (req) => {
    const q = parse(z.object({ limit: z.coerce.number().int().min(1).max(200).default(50), before: z.string().regex(/^\d{1,18}$/).optional() }), req.query);
    return { events: await ops.platformAuditLog(opsDeps(req), me(req), q, req.id) };
  });
}
