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
  DATABASE_URL: z.string().min(1),
  SESSION_ABSOLUTE_TTL_HOURS: z.coerce.number().positive().default(168),
  SESSION_IDLE_TTL_HOURS: z.coerce.number().positive().default(24),
  LOGIN_MAX_FAILURES: z.coerce.number().int().positive().default(5),
  LOGIN_LOCK_MINUTES: z.coerce.number().int().positive().default(15),
  INVITATION_TTL_DAYS: z.coerce.number().int().positive().default(7),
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
  // The only mail adapters that exist are the memory and console test/dev adapters. Refuse to start
  // in production with a fake one rather than silently dropping invitation emails.
  if (config.NODE_ENV === 'production') {
    throw new Error('Production is blocked: no real mail adapter is implemented yet (see docs/adr/0006).');
  }
  return config;
}
