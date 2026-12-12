import http from 'node:http';
import dotenv from 'dotenv';
// crypto.ts loads the encryption key at import time; keep it imported before
// dotenv.config() so the key source is the same as in earlier versions.
import { loadOrCreateSessionSecret } from './server/crypto.ts';
import { DB_PATH } from './server/dbPath.ts';
import { restoreDatabaseFromCloud, startCloudSync, stopCloudSync } from './server/cloudSync.ts';

dotenv.config();

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST?.trim() || '0.0.0.0';

async function startServer() {
  const isProd = process.env.NODE_ENV === 'production';

  // Restore the database from Turso (if configured) BEFORE it is opened.
  const restore = await restoreDatabaseFromCloud({ dbPath: DB_PATH });
  if (restore.status === 'restored') {
    console.log(`[cloud-sync] Restored database from Turso (${restore.bytes} bytes, saved ${restore.createdAt}).`);
  } else if (restore.status === 'empty') {
    console.log('[cloud-sync] No database copy in Turso yet; starting fresh. A copy will be stored shortly.');
  } else if (restore.status === 'local_exists') {
    console.log('[cloud-sync] Using the existing local database; it will be copied to Turso.');
  }

  // Everything that opens the database is imported only after the restore.
  const { createApp } = await import('./server/app.ts');
  const { startScheduler, stopScheduler } = await import('./server/scheduler.ts');
  const { validateRuntimeConfiguration } = await import('./server/security.ts');
  const { db } = await import('./server/db.ts');

  const sessionSecret = loadOrCreateSessionSecret();
  const validation = validateRuntimeConfiguration({ isProd, sessionSecret });

  for (const warn of validation.warnings) {
    console.warn(`[config warning] ${warn}`);
  }
  if (!validation.ok) {
    for (const err of validation.errors) {
      console.error(`[config error] ${err}`);
    }
    throw new Error(`Runtime configuration validation failed: ${validation.errors.join(' | ')}`);
  }

  const httpServer = http.createServer();
  const app = await createApp({ isProd, httpServer });
  httpServer.on('request', app);

  httpServer.listen(PORT, HOST, () => {
    const displayHost = HOST === '0.0.0.0' ? '0.0.0.0' : HOST;
    console.log(`Privacy Monitor running at http://${displayHost}:${PORT}`);
    startScheduler();
    // Logs memory use when it gets high, to show what runs out of memory.
    setInterval(() => {
      const m = process.memoryUsage();
      if (m.rss > 300 * 1024 * 1024) {
        console.warn(`[mem] rss=${Math.round(m.rss / 1048576)}MB heap=${Math.round(m.heapUsed / 1048576)}MB external=${Math.round(m.external / 1048576)}MB`);
      }
    }, 10_000).unref();
    if (startCloudSync(db)) {
      console.log('[cloud-sync] Turso storage is on: changes are copied about once a minute and on shutdown.');
    }
  });

  let shuttingDown = false;
  const shutdown = () => {
    if (shuttingDown) return;
    shuttingDown = true;
    stopScheduler();
    httpServer.close();
    // Store the latest changes before the host stops the app.
    void stopCloudSync().finally(() => process.exit(0));
  };
  process.once('SIGTERM', shutdown);
  process.once('SIGINT', shutdown);
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
