import { buildApp } from './app.js';
import { loadConfig } from './config.js';
import { Db, createPool } from './db/client.js';
import { ConsoleMailer, MemoryMailer } from './platform/mailer.js';

const config = loadConfig();
// Each surface connects with ONLY its own database role. A process serving API_SURFACE=admin never holds the
// public credentials and vice versa, so compromising one cannot reach the other's data.
const db = config.API_SURFACE !== 'admin' ? new Db(createPool(config.DATABASE_URL!)) : undefined;
const platformDb = config.API_SURFACE !== 'public' ? new Db(createPool(config.PLATFORM_DATABASE_URL!, 5)) : undefined;
const mailer = config.MAIL_ADAPTER === 'memory' ? new MemoryMailer() : new ConsoleMailer();
const app = await buildApp({ config, db, platformDb, mailer });

const shutdown = async (signal: string) => {
  app.log.info({ signal }, 'shutting down');
  await app.close();
  await db?.close();
  await platformDb?.close();
  process.exit(0);
};
process.on('SIGINT', () => void shutdown('SIGINT'));
process.on('SIGTERM', () => void shutdown('SIGTERM'));

await app.listen({ port: config.PORT, host: '0.0.0.0' });
