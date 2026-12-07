import type { Db } from '../../db/client.js';
import { DbError, conflict, notFound, pgCode } from '../../platform/errors.js';
import { uuidParam } from '../../platform/validation.js';
import { writeAudit } from '../audit/audit.js';
import { withBusiness, type Actor } from '../tenancy/context.js';

export interface StorefrontView {
  id: string;
  businessId: string;
  name: string;
  slug: string;
  description: string | null;
  status: string;
  createdAt: Date;
}

const toView = (r: Record<string, unknown>): StorefrontView => ({
  id: r.id as string,
  businessId: r.business_id as string,
  name: r.name as string,
  slug: r.slug as string,
  description: (r.description as string | null) ?? null,
  status: r.status as string,
  createdAt: r.created_at as Date,
});

export function createStorefront(
  db: Db,
  actor: Actor,
  businessId: unknown,
  input: { name: string; slug: string; description?: string | undefined },
): Promise<StorefrontView> {
  return withBusiness(db, actor, businessId, 'storefront.write', async (c, ctx) => {
    try {
      const r = await c.query(
        'INSERT INTO storefronts (business_id, name, slug, description) VALUES ($1, $2, $3, $4) RETURNING *',
        [ctx.businessId, input.name, input.slug, input.description ?? null],
      );
      await writeAudit(c, {
        businessId: ctx.businessId,
        actorUserId: actor.userId,
        action: 'storefront.create',
        resourceType: 'storefront',
        resourceId: r.rows[0]!.id,
        outcome: 'success',
        requestId: actor.requestId,
      });
      return toView(r.rows[0]!);
    } catch (err) {
      if (pgCode(err) === DbError.UniqueViolation) throw conflict('slug_taken', 'This storefront URL is already in use');
      throw err;
    }
  });
}

export function listStorefronts(db: Db, actor: Actor, businessId: unknown): Promise<StorefrontView[]> {
  return withBusiness(db, actor, businessId, 'storefront.read', async (c, ctx) => {
    const r = await c.query('SELECT * FROM storefronts WHERE business_id = $1 ORDER BY created_at', [ctx.businessId]);
    return r.rows.map(toView);
  });
}

export function getStorefront(db: Db, actor: Actor, businessId: unknown, storefrontId: unknown): Promise<StorefrontView> {
  const id = uuidParam(storefrontId, 'storefront_not_found');
  return withBusiness(db, actor, businessId, 'storefront.read', async (c, ctx) => {
    const r = await c.query('SELECT * FROM storefronts WHERE id = $1 AND business_id = $2', [id, ctx.businessId]);
    if (!r.rows[0]) throw notFound('storefront_not_found', 'Storefront not found');
    return toView(r.rows[0]);
  });
}

export function updateStorefront(
  db: Db,
  actor: Actor,
  businessId: unknown,
  storefrontId: unknown,
  patch: { name?: string | undefined; description?: string | null | undefined },
): Promise<StorefrontView> {
  const id = uuidParam(storefrontId, 'storefront_not_found');
  return withBusiness(db, actor, businessId, 'storefront.write', async (c, ctx) => {
    const sets: string[] = [];
    const params: unknown[] = [id, ctx.businessId];
    if (patch.name !== undefined) {
      params.push(patch.name);
      sets.push(`name = $${params.length}`);
    }
    if (patch.description !== undefined) {
      params.push(patch.description);
      sets.push(`description = $${params.length}`);
    }
    const r = await c.query(
      `UPDATE storefronts SET ${sets.join(', ')} WHERE id = $1 AND business_id = $2 RETURNING *`,
      params,
    );
    if (!r.rows[0]) throw notFound('storefront_not_found', 'Storefront not found');
    await writeAudit(c, {
      businessId: ctx.businessId,
      actorUserId: actor.userId,
      action: 'storefront.update',
      resourceType: 'storefront',
      resourceId: id,
      outcome: 'success',
      requestId: actor.requestId,
    });
    return toView(r.rows[0]);
  });
}
