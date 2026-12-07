export class AppError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly details?: unknown,
  ) {
    super(message);
    this.name = 'AppError';
  }
}

export const badRequest = (code: string, message: string, details?: unknown) =>
  new AppError(400, code, message, details);
export const unauthenticated = () => new AppError(401, 'unauthenticated', 'Authentication required');
export const invalidCredentials = () => new AppError(401, 'invalid_credentials', 'Invalid email or password');
export const forbidden = () => new AppError(403, 'forbidden', 'You do not have permission to perform this action');
export const notFound = (code = 'not_found', message = 'Resource not found') => new AppError(404, code, message);
export const conflict = (code: string, message: string) => new AppError(409, code, message);
export const tooManyRequests = (code: string, message: string) => new AppError(429, code, message);

/** SQLSTATE of a pg error, if any. */
export function pgCode(err: unknown): string | undefined {
  return typeof err === 'object' && err !== null && 'code' in err ? String((err as { code: unknown }).code) : undefined;
}

/** Custom SQLSTATEs raised by the database schema (see db/migrations). */
export const DbError = {
  NoUserContext: 'EL000',
  NotAMember: 'EL001',
  InvalidInvitation: 'EL002',
  AuditImmutable: 'EL900',
  MembershipImmutable: 'EL901',
  OwnerImmutable: 'EL902',
  UniqueViolation: '23505',
} as const;
