import { fileURLToPath } from 'node:url';
import { bootstrapDatabase } from '../src/db/bootstrap.js';
import { migrate } from '../src/db/migrate.js';
import { ADMIN_URL, OWNER_URL, TEST_APP_PASSWORD, TEST_DB_NAME, TEST_OWNER_PASSWORD, TEST_PLATFORM_PASSWORD } from './env.js';

/** Builds a pristine database from migrations on every run, so tests prove the real schema. */
export default async function setup(): Promise<void> {
  await bootstrapDatabase({
    adminUrl: ADMIN_URL,
    dbName: TEST_DB_NAME,
    ownerPassword: TEST_OWNER_PASSWORD,
    appPassword: TEST_APP_PASSWORD,
    platformPassword: TEST_PLATFORM_PASSWORD,
    recreate: true,
  });
  await migrate(OWNER_URL, fileURLToPath(new URL('../db/migrations', import.meta.url)));
}
