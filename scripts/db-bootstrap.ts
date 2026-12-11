import { bootstrapDatabase } from '../src/db/bootstrap.js';

function required(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`Missing required environment variable ${name}`);
  return v;
}

await bootstrapDatabase({
  adminUrl: required('DATABASE_ADMIN_URL'),
  dbName: process.env.ELAN_DB_NAME ?? 'elan',
  ownerPassword: required('ELAN_OWNER_PASSWORD'),
  appPassword: required('ELAN_APP_PASSWORD'),
  platformPassword: required('ELAN_PLATFORM_PASSWORD'),
});
console.log('Database roles and database are ready.');
