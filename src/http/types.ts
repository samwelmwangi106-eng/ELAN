import type { Config } from '../config.js';
import type { Db } from '../db/client.js';
import type { Mailer } from '../platform/mailer.js';

export interface AppDeps {
  config: Config;
  mailer: Mailer;
  /** Public-surface database (role elan_app). Absent when only the admin surface is served. */
  db?: Db | undefined;
  /** Admin-surface database (role elan_platform). Absent when only the public surface is served. */
  platformDb?: Db | undefined;
}

export interface AuthInfo {
  userId: string;
  sessionId: string;
  emailVerified: boolean;
  mfaEnabled: boolean;
  /** Seconds since this session last proved a second factor (database clock), or null if it never has. */
  stepUpAgeSeconds: number | null;
}

export interface AdminAuthInfo {
  adminId: string;
  sessionId: string;
  permissions: string[];
  /** Seconds since the last second-factor proof; null while the session is still enrolment-only. */
  mfaAgeSeconds: number | null;
  mfaEnrolled: boolean;
}

declare module 'fastify' {
  interface FastifyRequest {
    auth: AuthInfo | null;
    adminAuth: AdminAuthInfo | null;
  }
}
