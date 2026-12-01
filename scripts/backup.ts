// Operator-only encrypted backup tool. Run on the server that holds the database.
// There is intentionally no HTTP endpoint for backup or restore.
//
//   BACKUP_PASSPHRASE='…12+ chars…' npm run backup -- export backups/pm.pmbackup
//   BACKUP_PASSPHRASE='…'           npm run backup -- verify backups/pm.pmbackup
//   BACKUP_PASSPHRASE='…'           npm run backup -- restore backups/pm.pmbackup   (stop the server first)
import fs from 'node:fs';
import path from 'node:path';
import {
  createEncryptedBackup,
  decryptAndValidateBackup,
  restoreEncryptedBackupLive,
} from '../server/backup.ts';

const [command, file] = process.argv.slice(2);
const passphrase = process.env.BACKUP_PASSPHRASE || '';

function fail(message: string): never {
  console.error(message);
  process.exit(1);
}

if (!command || !file || !['export', 'verify', 'restore'].includes(command)) {
  fail('Usage: BACKUP_PASSPHRASE=… npm run backup -- <export|verify|restore> <file.pmbackup>');
}
if (!passphrase) fail('Set BACKUP_PASSPHRASE (at least 12 characters).');

try {
  if (command === 'export') {
    const target = path.resolve(file);
    if (fs.existsSync(target)) fail(`Refusing to overwrite existing file: ${target}`);
    const backup = createEncryptedBackup(passphrase);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, backup.archiveBuffer, { mode: 0o600 });
    console.log(`Backup written: ${target}`);
    console.log(`Created: ${backup.createdAt}  SHA-256 of snapshot: ${backup.dbSha256}`);
  } else {
    const buf = fs.readFileSync(path.resolve(file));
    if (command === 'verify') {
      const v = decryptAndValidateBackup(buf, passphrase);
      console.log(`Backup is valid. Created: ${v.createdAt}  SHA-256: ${v.dbSha256}`);
      console.log('Row counts:', v.tableCounts);
    } else {
      const r = restoreEncryptedBackupLive(buf, passphrase);
      console.log(`Restored at ${r.restoredAt}. SHA-256: ${r.dbSha256}`);
      console.log('Row counts:', r.tableCounts);
    }
  }
} catch (err) {
  fail(err instanceof Error ? err.message : 'Backup operation failed.');
}
