import { z } from 'zod';

const bool = (def: boolean) =>
  z
    .enum(['true', 'false'])
    .default(def ? 'true' : 'false')
    .transform((v) => v === 'true');

const schema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent']).default('info'),
  // Which HTTP surface this process serves. In production run 'public' and 'admin' as SEPARATE processes
  // on separate hosts, each holding only its own database credentials. 'all' is for development/tests.
  API_SURFACE: z.enum(['all', 'public', 'admin']).default('all'),
  DATABASE_URL: z.string().min(1).optional(),
  PLATFORM_DATABASE_URL: z.string().min(1).optional(),
  SESSION_ABSOLUTE_TTL_HOURS: z.coerce.number().positive().default(168),
  SESSION_IDLE_TTL_HOURS: z.coerce.number().positive().default(24),
  LOGIN_MAX_FAILURES: z.coerce.number().int().positive().default(5),
  LOGIN_LOCK_MINUTES: z.coerce.number().int().positive().default(15),
  INVITATION_TTL_DAYS: z.coerce.number().int().positive().default(7),
  EMAIL_VERIFICATION_TTL_HOURS: z.coerce.number().positive().default(24),
  EMAIL_VERIFICATION_MAX_PER_HOUR: z.coerce.number().int().positive().default(3),
  PASSWORD_RESET_TTL_MINUTES: z.coerce.number().positive().default(60),
  PASSWORD_RESET_MAX_PER_HOUR: z.coerce.number().int().positive().default(3),
  MFA_ISSUER: z.string().min(1).max(60).default('ELAN'),
  MFA_CHALLENGE_TTL_MINUTES: z.coerce.number().positive().default(5),
  MFA_CHALLENGE_MAX_ATTEMPTS: z.coerce.number().int().positive().default(5),
  // 32 random bytes, base64. Encrypts TOTP seeds and keys recovery-code hashes. Generate with:
  //   node -e "console.log(require('crypto').randomBytes(32).toString('base64'))"
  MFA_ENCRYPTION_KEY: z
    .string()
    .refine((v) => Buffer.from(v, 'base64').length === 32, 'must be 32 bytes, base64-encoded'),
  // How recently a second factor must have been proven to perform a sensitive action.
  STEP_UP_TTL_MINUTES: z.coerce.number().positive().default(10),
  // Platform administrator environment (deliberately stricter than customer sessions).
  ADMIN_SESSION_ABSOLUTE_TTL_HOURS: z.coerce.number().positive().default(8),
  ADMIN_SESSION_IDLE_TTL_MINUTES: z.coerce.number().positive().default(30),
  ADMIN_INVITATION_TTL_HOURS: z.coerce.number().positive().default(48),
  ADMIN_STEP_UP_TTL_MINUTES: z.coerce.number().positive().default(15),
  EXCEPTIONAL_ACCESS_MAX_MINUTES: z.coerce.number().int().min(5).max(1440).default(240),
  MAIL_ADAPTER: z.enum(['memory', 'console']).default('console'),
  APP_BASE_URL: z.url().default('http://localhost:3000'),
  RATE_LIMIT_ENABLED: bool(true),
  TRUST_PROXY: bool(false),
});

export type Config = z.infer<typeof schema>;

export function loadConfig(env: Record<string, string | undefined> = process.env): Config {
  const parsed = schema.safeParse(env);
  if (!parsed.success) {
    const problems = parsed.error.issues.map((i) => `${i.path.join('.')}: ${i.message}`).join('; ');
    throw new Error(`Invalid configuration: ${problems}`);
  }
  const config = parsed.data;
  if ((config.API_SURFACE === 'all' || config.API_SURFACE === 'public') && !config.DATABASE_URL) {
    throw new Error('Invalid configuration: DATABASE_URL is required for the public API surface');
  }
  if ((config.API_SURFACE === 'all' || config.API_SURFACE === 'admin') && !config.PLATFORM_DATABASE_URL) {
    throw new Error('Invalid configuration: PLATFORM_DATABASE_URL is required for the admin API surface');
  }
  // The only mail adapters that exist are the memory and console test/dev adapters. Refuse to start
  // in production with a fake one rather than silently dropping invitation emails.
  if (config.NODE_ENV === 'production') {
    throw new Error('Production is blocked: no real mail adapter is implemented yet (see docs/adr/0006).');
  }
  return config;
}
