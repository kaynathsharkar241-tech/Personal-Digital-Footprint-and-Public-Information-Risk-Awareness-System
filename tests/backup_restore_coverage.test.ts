import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import {
  TEST_INSTANCE_DIR,
  apiFetch,
  cleanupTestInstance,
  makeValidPngDataUrl,
  startIsolatedServer,
} from './helpers.ts';

let baseUrl = '';
let closeServer: (() => Promise<void>) | null = null;
const PASSPHRASE = 'backup-passphrase-2026';

describe('Encrypted backup covers every table', () => {
  before(async () => {
    const { DB_PATH } = await import('../server/db.ts');
    assert.ok(DB_PATH.startsWith(TEST_INSTANCE_DIR), 'Test must never touch live instance DB');
    const srv = await startIsolatedServer(false);
    baseUrl = srv.baseUrl;
    closeServer = srv.close;
  });

  after(async () => {
    if (closeServer) await closeServer();
    cleanupTestInstance();
  });

  it('restores identity identifiers, image search history, review history and case timelines', async () => {
    const { db, utcNow } = await import('../server/db.ts');
    const { createEncryptedBackup, restoreEncryptedBackupLive } = await import('../server/backup.ts');

    const reg = await apiFetch(baseUrl, '/api/auth/register', {
      method: 'POST',
      body: {
        fullName: 'Restore Subject', email: 'restore@example.test', password: 'correct-horse-battery-1',
        biometricConsent: true, selfieDataUrl: makeValidPngDataUrl(),
      },
    });
    assert.equal(reg.status, 201);
    const { token, user } = reg.data as { token: string; user: { id: number } };

    await apiFetch(baseUrl, '/api/identity-assets', { method: 'POST', token, body: { type: 'username', value: 'restore_me', authorized: true } });
    const caseId = ((await apiFetch(baseUrl, '/api/cases', {
      method: 'POST', token, body: { title: 'Restore case', category: 'Public Records', description: 'd' },
    })).data as { caseItem: { id: number } }).caseItem.id;
    await apiFetch(baseUrl, `/api/cases/${caseId}`, { method: 'PATCH', token, body: { status: 'Under Review' } });

    const scanId = Number(db.prepare(
      `INSERT INTO scans (user_id, created_at, mode, status, findings_count, provider_summary, authorized_at)
       VALUES (?, ?, 'live', 'Completed', 0, '[]', ?)`
    ).run(user.id, utcNow(), utcNow()).lastInsertRowid);
    const findingId = Number(db.prepare(
      `INSERT INTO findings (user_id, scan_id, signature, title, category, source, found_at, risk, explanation, priority)
       VALUES (?, ?, 'sig-restore', 't', 'Public Records', 'https://x.example', ?, 'Low', 'e', 0)`
    ).run(user.id, scanId, utcNow()).lastInsertRowid);
    await apiFetch(baseUrl, `/api/findings/${findingId}/verify`, { method: 'POST', token, body: { verification_status: 'False Positive', note: 'not me' } });
    const runId = Number(db.prepare(
      `INSERT INTO image_discovery_runs (user_id, provider, query, status, result_count, message, created_at)
       VALUES (?, 'google_custom_search_images', '"restore_me"', 'completed', 1, '', ?)`
    ).run(user.id, utcNow()).lastInsertRowid);
    db.prepare(
      `INSERT INTO image_discovery_results (user_id, run_id, image_url, source_url, created_at)
       VALUES (?, ?, 'https://img.example/r.jpg', 'https://site.example/r', ?)`
    ).run(user.id, runId, utcNow());

    const tables = ['identity_assets', 'case_events', 'finding_review_events', 'image_discovery_runs', 'image_discovery_results'];
    const countAll = () => Object.fromEntries(tables.map((t) => [t, (db.prepare(`SELECT COUNT(*) AS n FROM ${t}`).get() as { n: number }).n]));
    const before = countAll();
    for (const t of tables) assert.ok(before[t] > 0, `${t} has data before the backup`);

    const backup = createEncryptedBackup(PASSPHRASE);

    // Simulate data loss: delete the account (cascades to everything it owns).
    db.prepare('DELETE FROM users WHERE id = ?').run(user.id);
    for (const t of tables) assert.equal(countAll()[t], 0, `${t} is empty after the loss`);

    restoreEncryptedBackupLive(backup.archiveBuffer, PASSPHRASE);
    assert.deepEqual(countAll(), before, 'every table is restored');
    const restoredUser = db.prepare('SELECT email FROM users WHERE id = ?').get(user.id) as { email: string } | undefined;
    assert.equal(restoredUser?.email, 'restore@example.test');
  });

  it('clears temporary security state on restore instead of bringing it back', async () => {
    const { db, utcNow } = await import('../server/db.ts');
    const { createEncryptedBackup, restoreEncryptedBackupLive } = await import('../server/backup.ts');
    db.prepare(
      `INSERT INTO auth_rate_limits (bucket, attempts, window_started_at, locked_until, last_attempt_at)
       VALUES ('auth_login_fail:victim@example.test:1.2.3.4', 5, ?, '2999-01-01T00:00:00Z', ?)`
    ).run(utcNow(), utcNow());
    const backup = createEncryptedBackup(PASSPHRASE);
    restoreEncryptedBackupLive(backup.archiveBuffer, PASSPHRASE);
    assert.equal((db.prepare('SELECT COUNT(*) AS n FROM auth_rate_limits').get() as { n: number }).n, 0, 'old lockouts do not survive a restore');
  });

  it('uses a stronger key derivation for new backups and still reads older ones', async () => {
    const crypto = await import('node:crypto');
    const { createEncryptedBackup, decryptAndValidateBackup } = await import('../server/backup.ts');
    const fresh = createEncryptedBackup(PASSPHRASE);
    const envelope = JSON.parse(fresh.archiveBuffer.toString('utf8'));
    assert.equal(envelope.kdfParams.N, 131072);
    assert.ok(decryptAndValidateBackup(fresh.archiveBuffer, PASSPHRASE).tableCounts.users >= 0);

    // Re-encrypt the same payload the way older versions did (N = 16384).
    const freshKey = crypto.scryptSync(PASSPHRASE, Buffer.from(envelope.saltB64, 'base64'), 32, { N: 131072, r: 8, p: 1, maxmem: 256 * 1024 * 1024 });
    const decipher = crypto.createDecipheriv('aes-256-gcm', freshKey, Buffer.from(envelope.ivB64, 'base64'));
    decipher.setAAD(Buffer.from('PRIVACY_MONITOR_ENC_BACKUP_V1'));
    decipher.setAuthTag(Buffer.from(envelope.authTagB64, 'base64'));
    const payload = Buffer.concat([decipher.update(Buffer.from(envelope.ciphertextB64, 'base64')), decipher.final()]);
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const oldKey = crypto.scryptSync(PASSPHRASE, salt, 32, { N: 16384, r: 8, p: 1 });
    const cipher = crypto.createCipheriv('aes-256-gcm', oldKey, iv);
    cipher.setAAD(Buffer.from('PRIVACY_MONITOR_ENC_BACKUP_V1'));
    const ct = Buffer.concat([cipher.update(payload), cipher.final()]);
    const legacy = {
      ...envelope, kdfParams: { N: 16384, r: 8, p: 1, keyLen: 32 },
      saltB64: salt.toString('base64'), ivB64: iv.toString('base64'),
      authTagB64: cipher.getAuthTag().toString('base64'), ciphertextB64: ct.toString('base64'),
    };
    const legacyBuf = Buffer.from(JSON.stringify(legacy));
    assert.equal(decryptAndValidateBackup(legacyBuf, PASSPHRASE).dbSha256, fresh.dbSha256, 'an older backup still restores');

    // A tampered envelope cannot demand an enormous key-derivation cost.
    const hostile = Buffer.from(JSON.stringify({ ...legacy, kdfParams: { N: 2 ** 30, r: 8, p: 1, keyLen: 32 } }));
    assert.throws(() => decryptAndValidateBackup(hostile, PASSPHRASE), /key-derivation parameters/);
  });
});
