import pg from 'pg';
import type { Role } from '../modules/tenancy/permissions.js';

export interface TxContext {
  /** Authenticated user. Sets elan.user_id for the transaction. */
  userId?: string;
  /** Enter this business (requires userId). Throws SQLSTATE EL001 if the user is not an active member. */
  businessId?: string;
}

export interface TxInfo {
  /** The caller's role in the entered business, or null if no business was entered. */
  role: Role | null;
}

export class Db {
  constructor(readonly pool: pg.Pool) {}

  /**
   * Runs fn in a transaction with the request context applied.
   *
   * Context is set with set_config(..., is_local = true), so it is discarded at COMMIT/ROLLBACK and
   * can never leak to the next request that reuses this pooled connection.
   */
  async tx<T>(ctx: TxContext, fn: (client: pg.PoolClient, info: TxInfo) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    let poisoned = false;
    try {
      await client.query('BEGIN');
      await client.query("SELECT set_config('statement_timeout', '10000', true)");
      if (ctx.userId) {
        await client.query("SELECT set_config('elan.user_id', $1, true)", [ctx.userId]);
      }
      let role: Role | null = null;
      if (ctx.businessId) {
        if (!ctx.userId) throw new Error('A business context requires an authenticated user');
        const r = await client.query<{ role: Role }>('SELECT elan.enter_business($1) AS role', [ctx.businessId]);
        role = r.rows[0]?.role ?? null;
      }
      const result = await fn(client, { role });
      await client.query('COMMIT');
      return result;
    } catch (err) {
      try {
        await client.query('ROLLBACK');
      } catch {
        poisoned = true; // connection state unknown: destroy it rather than return it to the pool
      }
      throw err;
    } finally {
      client.release(poisoned ? true : undefined);
    }
  }

  async close(): Promise<void> {
    await this.pool.end();
  }
}

export function createPool(connectionString: string, max = 10): pg.Pool {
  return new pg.Pool({ connectionString, max });
}
