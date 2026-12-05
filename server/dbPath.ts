// Where the SQLite database lives. Kept separate from db.ts so the database
// can be restored from cloud storage before it is opened (see cloudSync.ts).
import fs from 'node:fs';
import path from 'node:path';

export const INSTANCE_DIR = process.env.PRIVACY_INSTANCE_DIR
  ? path.resolve(process.env.PRIVACY_INSTANCE_DIR)
  : path.resolve(process.cwd(), 'instance');
fs.mkdirSync(INSTANCE_DIR, { recursive: true });

export const DB_PATH = process.env.PRIVACY_DB_PATH
  ? path.resolve(process.env.PRIVACY_DB_PATH)
  : path.join(INSTANCE_DIR, 'privacy.sqlite3');
