import { hash, verify } from '@node-rs/argon2';
import { randomBytes } from 'node:crypto';

// Argon2id (algorithm 2) with OWASP-recommended minimum parameters: 19 MiB, 2 iterations, 1 lane.
const OPTIONS = { algorithm: 2, memoryCost: 19_456, timeCost: 2, parallelism: 1 } as const;

export function hashPassword(password: string): Promise<string> {
  return hash(password, OPTIONS);
}

export async function verifyPassword(passwordHash: string, password: string): Promise<boolean> {
  try {
    return await verify(passwordHash, password);
  } catch {
    return false;
  }
}

let dummyHash: Promise<string> | undefined;
/**
 * Verifies against a throwaway hash so that unknown-email logins cost the same as known-email
 * logins, preventing account enumeration by response time.
 */
export async function burnPasswordCheck(password: string): Promise<void> {
  dummyHash ??= hashPassword(randomBytes(16).toString('hex'));
  await verifyPassword(await dummyHash, password);
}

const COMMON = new Set(['password1234', 'passw0rd1234', '123456789012', 'qwertyuiop12', 'iloveyou1234', 'administrator']);

/** Returns a problem description, or null if the password is acceptable. */
export function passwordProblem(password: string, email: string): string | null {
  if (password.length < 12) return 'Password must be at least 12 characters';
  if (password.length > 128) return 'Password must be at most 128 characters';
  const lower = password.toLowerCase();
  if (COMMON.has(lower)) return 'Password is too common';
  if (lower === email.toLowerCase()) return 'Password must not be your email address';
  if (/^(.)\1+$/.test(password)) return 'Password must not be a single repeated character';
  return null;
}
