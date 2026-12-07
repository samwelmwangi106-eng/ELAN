import { buildApp } from './app.js';
import { loadConfig } from './config.js';
import { Db, createPool } from './db/client.js';
import { ConsoleMailer, MemoryMailer } from './platform/mailer.js';

const config = loadConfig();
const db = new Db(createPool(config.DATABASE_URL));
const mailer = config.MAIL_ADAPTER === 'memory' ? new MemoryMailer() : new ConsoleMailer();
const app = await buildApp({ config, db, mailer });

const shutdown = async (signal: string) => {
  app.log.info({ signal }, 'shutting down');
  await app.close();
  await db.close();
  process.exit(0);
};
process.on('SIGINT', () => void shutdown('SIGINT'));
process.on('SIGTERM', () => void shutdown('SIGTERM'));

await app.listen({ port: config.PORT, host: '0.0.0.0' });
