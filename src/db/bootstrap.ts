import pg from 'pg';

export interface BootstrapOptions {
  /** Superuser (or CREATEROLE + CREATEDB) connection to the maintenance database. Local/CI only. */
  adminUrl: string;
  dbName: string;
  ownerPassword: string;
  appPassword: string;
  /** Password for elan_platform, the role used ONLY by the Platform Administrator API. */
  platformPassword: string;
  /** Drop and recreate the database. Refuses unless explicitly set; used by the test harness. */
  recreate?: boolean;
}

const OWNER_ROLE = 'elan_owner';
const APP_ROLE = 'elan_app';
const PLATFORM_ROLE = 'elan_platform';

/**
 * Idempotently creates the three database roles and the database.
 *
 *  - elan_owner: owns the schema; used only for migrations. Exempt from RLS (as table owner).
 *  - elan_app:   used by the running API. NOSUPERUSER, NOBYPASSRLS, owns nothing, so it is always
 *                subject to row-level security and can only do what migrations explicitly GRANT.
 *  - elan_platform: used ONLY by the Platform Administrator API. Same restrictions as elan_app, and it is
 *                granted NOTHING on business data: administrator privacy is enforced by the database.
 */
export async function bootstrapDatabase(opts: BootstrapOptions): Promise<void> {
  const admin = new pg.Client({ connectionString: opts.adminUrl });
  await admin.connect();
  try {
    const lit = (v: string) => admin.escapeLiteral(v);
    const ident = (v: string) => admin.escapeIdentifier(v);

    for (const [role, password] of [
      [OWNER_ROLE, opts.ownerPassword],
      [APP_ROLE, opts.appPassword],
      [PLATFORM_ROLE, opts.platformPassword],
    ] as const) {
      const exists = await admin.query('SELECT 1 FROM pg_roles WHERE rolname = $1', [role]);
      const attrs = 'LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS NOREPLICATION';
      await admin.query(
        exists.rowCount
          ? `ALTER ROLE ${ident(role)} WITH ${attrs} PASSWORD ${lit(password)}`
          : `CREATE ROLE ${ident(role)} WITH ${attrs} PASSWORD ${lit(password)}`,
      );
    }
    // The admin must be able to hand ownership to elan_owner.
    await admin.query(`GRANT ${ident(OWNER_ROLE)} TO CURRENT_USER`).catch(() => undefined);

    if (opts.recreate) {
      await admin.query(`DROP DATABASE IF EXISTS ${ident(opts.dbName)} WITH (FORCE)`);
    }
    const db = await admin.query('SELECT 1 FROM pg_database WHERE datname = $1', [opts.dbName]);
    if (!db.rowCount) {
      await admin.query(`CREATE DATABASE ${ident(opts.dbName)} OWNER ${ident(OWNER_ROLE)}`);
    }
    await admin.query(`REVOKE ALL ON DATABASE ${ident(opts.dbName)} FROM PUBLIC`);
    await admin.query(`GRANT CONNECT ON DATABASE ${ident(opts.dbName)} TO ${ident(APP_ROLE)}`);
    await admin.query(`GRANT CONNECT ON DATABASE ${ident(opts.dbName)} TO ${ident(PLATFORM_ROLE)}`);
  } finally {
    await admin.end();
  }

  // Schema-level privileges inside the new database.
  const url = new URL(opts.adminUrl);
  url.pathname = `/${opts.dbName}`;
  const inDb = new pg.Client({ connectionString: url.toString() });
  await inDb.connect();
  try {
    await inDb.query('REVOKE CREATE ON SCHEMA public FROM PUBLIC');
    await inDb.query(`GRANT USAGE ON SCHEMA public TO ${inDb.escapeIdentifier(APP_ROLE)}`);
    await inDb.query(`GRANT USAGE ON SCHEMA public TO ${inDb.escapeIdentifier(PLATFORM_ROLE)}`);
  } finally {
    await inDb.end();
  }
}
