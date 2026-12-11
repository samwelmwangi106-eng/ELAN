// Connection settings for the throwaway test database. Local/CI only; these are not secrets.
const host = process.env.ELAN_TEST_PG_HOST ?? '127.0.0.1';
const port = process.env.ELAN_TEST_PG_PORT ?? '5432';

export const TEST_DB_NAME = 'elan_test';
export const TEST_OWNER_PASSWORD = 'elan_test_owner_pw';
export const TEST_APP_PASSWORD = 'elan_test_app_pw';
export const TEST_PLATFORM_PASSWORD = 'elan_test_platform_pw';

export const ADMIN_URL =
  process.env.ELAN_TEST_ADMIN_URL ?? `postgres://postgres:elan_test_admin@${host}:${port}/postgres`;
export const OWNER_URL = `postgres://elan_owner:${TEST_OWNER_PASSWORD}@${host}:${port}/${TEST_DB_NAME}`;
export const APP_URL = `postgres://elan_app:${TEST_APP_PASSWORD}@${host}:${port}/${TEST_DB_NAME}`;
export const PLATFORM_URL = `postgres://elan_platform:${TEST_PLATFORM_PASSWORD}@${host}:${port}/${TEST_DB_NAME}`;
/** Fixed 32-byte key for tests only. Real deployments generate their own and keep it in a secret manager. */
export const TEST_MFA_KEY = Buffer.alloc(32, 7).toString('base64');
