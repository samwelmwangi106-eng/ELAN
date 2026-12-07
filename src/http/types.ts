import type { Config } from '../config.js';
import type { Db } from '../db/client.js';
import type { Mailer } from '../platform/mailer.js';

export interface AppDeps {
  config: Config;
  db: Db;
  mailer: Mailer;
}

export interface AuthInfo {
  userId: string;
  sessionId: string;
}

declare module 'fastify' {
  interface FastifyRequest {
    auth: AuthInfo | null;
  }
}
