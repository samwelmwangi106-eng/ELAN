import type pg from 'pg';
import { newToken } from '../../platform/crypto.js';
import { ADMIN_PERMISSIONS } from './permissions.js';

/**
 * Creates the invitation for the FIRST platform administrator.
 *
 * There is deliberately no HTTP route for this: public registration of administrators must be impossible.
 * It runs with the schema-owner connection from an operator's shell, refuses to run once any administrator
 * exists (further administrators are invited by existing ones), and is recorded in the platform audit trail.
 * The raw token is returned once and never stored.
 */
export async function createBootstrapInvitation(
  owner: pg.Pool | pg.Client,
  email: string,
  ttlHours = 48,
): Promise<{ token: string; expiresAt: Date }> {
  const normalized = email.trim().toLowerCase();
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(normalized)) throw new Error('A valid email address is required');
  const existing = await owner.query('SELECT 1 FROM platform_admins LIMIT 1');
  if (existing.rowCount) {
    throw new Error('Platform administrators already exist. Invite further administrators through the admin API.');
  }
  const { token, hash } = newToken();
  const r = await owner.query<{ expires_at: Date; id: string }>(
    `INSERT INTO admin_invitations (email, permissions, token_hash, invited_by, expires_at)
     VALUES ($1, $2, $3, NULL, now() + make_interval(hours => $4)) RETURNING id, expires_at`,
    [normalized, [...ADMIN_PERMISSIONS], hash, ttlHours],
  );
  await owner.query(
    `INSERT INTO platform_audit_events (action, resource_type, resource_id, outcome, metadata)
     VALUES ('admin.bootstrap_invitation_created', 'admin_invitation', $1, 'success', '{}'::jsonb)`,
    [r.rows[0]!.id],
  );
  return { token, expiresAt: r.rows[0]!.expires_at };
}
