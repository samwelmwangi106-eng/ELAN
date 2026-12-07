import { fileURLToPath } from 'node:url';
import { migrate } from '../src/db/migrate.js';

const url = process.env.DATABASE_MIGRATE_URL;
if (!url) throw new Error('Missing required environment variable DATABASE_MIGRATE_URL');

const dir = fileURLToPath(new URL('../db/migrations', import.meta.url));
const { applied, skipped } = await migrate(url, dir);
console.log(`Applied: ${applied.length ? applied.join(', ') : 'none'}; already applied: ${skipped.length}`);
