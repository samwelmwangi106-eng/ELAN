import type pg from 'pg';

export interface AuditInput {
  action: string;
  resourceType: string;
  resourceId?: string | null;
  outcome: 'success' | 'denied' | 'failure';
  businessId?: string | null;
  actorUserId?: string | null;
  requestId?: string | null;
  /** Never put secrets, tokens, passwords or unnecessary personal data here. */
  metadata?: Record<string, unknown>;
}

/** Append-only. Must run on the same client/transaction as the action it records. */
export async function writeAudit(client: pg.PoolClient, e: AuditInput): Promise<void> {
  await client.query(
    `INSERT INTO audit_events
       (business_id, actor_user_id, action, resource_type, resource_id, outcome, request_id, metadata)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
    [
      e.businessId ?? null,
      e.actorUserId ?? null,
      e.action,
      e.resourceType,
      e.resourceId ?? null,
      e.outcome,
      e.requestId ?? null,
      JSON.stringify(e.metadata ?? {}),
    ],
  );
}
