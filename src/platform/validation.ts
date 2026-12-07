import { z } from 'zod';
import { AppError, notFound } from './errors.js';

export function parse<S extends z.ZodType>(schema: S, data: unknown): z.infer<S> {
  const result = schema.safeParse(data);
  if (!result.success) {
    throw new AppError(
      400,
      'validation_error',
      'Request validation failed',
      // Paths and messages only; never echo submitted values (they may be secrets).
      result.error.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
    );
  }
  return result.data;
}

const uuidSchema = z.uuid();

/** Path-parameter UUID. A malformed id is reported exactly like a missing resource. */
export function uuidParam(value: unknown, notFoundCode: string): string {
  const r = uuidSchema.safeParse(value);
  if (!r.success) throw notFound(notFoundCode);
  return r.data;
}

export const emailSchema = z.string().trim().toLowerCase().max(254).pipe(z.email());
