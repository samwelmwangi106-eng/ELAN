import pg from 'pg';
import { createBootstrapInvitation } from '../src/modules/platform-admin/bootstrap.js';

// Usage: DATABASE_MIGRATE_URL=... npm run admin:bootstrap -- first.admin@example.com
const email = process.argv[2];
const url = process.env.DATABASE_MIGRATE_URL;
if (!email || !url) {
  console.error('Usage: DATABASE_MIGRATE_URL=postgres://... npm run admin:bootstrap -- <email>');
  process.exit(2);
}
const owner = new pg.Pool({ connectionString: url, max: 1 });
try {
  const { token, expiresAt } = await createBootstrapInvitation(owner, email);
  console.log(`Invitation created for ${email} (expires ${expiresAt.toISOString()}).`);
  console.log('Give this one-time code to that person over a trusted channel. It is not stored and cannot be shown again:');
  console.log(token);
} finally {
  await owner.end();
}
