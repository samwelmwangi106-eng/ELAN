import { randomUUID } from 'node:crypto';
import Fastify, { type FastifyInstance } from 'fastify';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import { AppError } from './platform/errors.js';
import { registerPublicRoutes } from './http/routes.js';
import { registerAdminRoutes } from './http/admin-routes.js';
import type { AppDeps } from './http/types.js';

const REQUEST_ID = /^[A-Za-z0-9-]{8,64}$/;

export async function buildApp(deps: AppDeps): Promise<FastifyInstance> {
  const { config } = deps;
  const app = Fastify({
    trustProxy: config.TRUST_PROXY,
    bodyLimit: 100 * 1024,
    genReqId: (req) => {
      const supplied = req.headers['x-request-id'];
      return typeof supplied === 'string' && REQUEST_ID.test(supplied) ? supplied : randomUUID();
    },
    logger:
      config.LOG_LEVEL === 'silent'
        ? false
        : {
            level: config.LOG_LEVEL,
            // Credentials must never reach logs.
            redact: ['req.headers.authorization', 'req.headers.cookie'],
          },
  });

  app.decorateRequest('auth', null);
  app.decorateRequest('adminAuth', null);
  app.addHook('onSend', async (req, reply) => {
    reply.header('x-request-id', req.id);
    reply.header('cache-control', 'no-store');
  });

  await app.register(helmet);
  if (config.RATE_LIMIT_ENABLED) {
    await app.register(rateLimit, { global: true, max: 300, timeWindow: '1 minute' });
  }

  app.setNotFoundHandler((req, reply) =>
    reply.code(404).send({ error: { code: 'not_found', message: 'Route not found', requestId: req.id } }),
  );

  app.setErrorHandler((err, req, reply) => {
    if (err instanceof AppError) {
      return reply.code(err.status).send({
        error: { code: err.code, message: err.message, details: err.details, requestId: req.id },
      });
    }
    const status = (err as { statusCode?: number }).statusCode;
    if (typeof status === 'number' && status >= 400 && status < 500) {
      const code = status === 429 ? 'rate_limited' : 'bad_request';
      return reply.code(status).send({ error: { code, message: (err as Error).message, requestId: req.id } });
    }
    req.log.error({ err }, 'unhandled error');
    return reply
      .code(500)
      .send({ error: { code: 'internal_error', message: 'Internal server error', requestId: req.id } });
  });

  // The public and admin surfaces are separate route sets that need DIFFERENT database credentials. In
  // production they run as separate processes (API_SURFACE=public | admin); 'all' is for dev and tests.
  if (config.API_SURFACE !== 'admin') {
    if (!deps.db) throw new Error('The public API surface requires a database connection');
    registerPublicRoutes(app, { config, db: deps.db, mailer: deps.mailer });
  }
  if (config.API_SURFACE !== 'public') {
    if (!deps.platformDb) throw new Error('The admin API surface requires a platform database connection');
    registerAdminRoutes(app, { config, platformDb: deps.platformDb, mailer: deps.mailer });
  }
  return app;
}
