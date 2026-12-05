// Tests for storing the database in Turso. Turso's HTTP API is faked with a
// real in-memory SQLite database, so uploads and restores run end to end
// without network access.
process.env.EVIDENCE_KEY = process.env.EVIDENCE_KEY || 'cloud-sync-test-evidence-key-0123456789';
import { cleanupTestInstance, TEST_INSTANCE_DIR } from './helpers.ts';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, before, beforeEach, describe, it } from 'node:test';

type Mod = typeof import('../server/cloudSync.ts');
let cs: Mod;

const ENV = {
  TURSO_DATABASE_URL: 'libsql://pm-test-org.turso.io',
  TURSO_AUTH_TOKEN: 'turso-SECRET',
  EVIDENCE_KEY: process.env.EVIDENCE_KEY,
} as NodeJS.ProcessEnv;

// --- Fake Turso: executes pipeline requests against an in-memory SQLite DB ---
let cloud: DatabaseSync;
let requests = 0;
let failNextWith: number | null = null;

function decodeArg(a: { type: string; value?: string; base64?: string }) {
  if (a.type === 'null') return null;
  if (a.type === 'integer') return Number(a.value);
  if (a.type === 'float') return Number(a.value);
  if (a.type === 'blob') return Buffer.from(a.base64 ?? '', 'base64');
  return a.value ?? '';
}

function encodeCell(v: unknown) {
  if (v === null || v === undefined) return { type: 'null' };
  if (v instanceof Uint8Array) return { type: 'blob', base64: Buffer.from(v).toString('base64') };
  if (typeof v === 'number' || typeof v === 'bigint') return { type: Number.isInteger(Number(v)) ? 'integer' : 'float', value: String(v) };
  return { type: 'text', value: String(v) };
}

const fakeTurso: typeof fetch = (async (input: string | URL | Request, init?: RequestInit) => {
  requests++;
  assert.equal(String(input), 'https://pm-test-org.turso.io/v2/pipeline', 'libsql:// is turned into the HTTPS pipeline URL');
  assert.equal(new Headers(init?.headers).get('authorization'), 'Bearer turso-SECRET');
  if (failNextWith) {
    const status = failNextWith;
    failNextWith = null;
    return new Response('{}', { status });
  }
  const body = JSON.parse(String(init?.body)) as { requests: Array<{ type: string; stmt?: { sql: string; args: Array<{ type: string; value?: string; base64?: string }> } }> };
  const results = body.requests.map((r) => {
    if (r.type === 'close') return { type: 'ok', response: { type: 'close' } };
    try {
      const stmt = cloud.prepare(r.stmt!.sql);
      const args = r.stmt!.args.map(decodeArg);
      const isRead = /^\s*select/i.test(r.stmt!.sql);
      const rows = isRead ? (stmt.all(...(args as never[])) as Array<Record<string, unknown>>) : (stmt.run(...(args as never[])), []);
      return {
        type: 'ok',
        response: { type: 'execute', result: { cols: [], rows: rows.map((row) => Object.values(row).map(encodeCell)) } },
      };
    } catch (error) {
      return { type: 'error', error: { message: (error as Error).message } };
    }
  });
  return new Response(JSON.stringify({ baton: null, results }), { status: 200, headers: { 'Content-Type': 'application/json' } });
}) as typeof fetch;

let counter = 0;
function freshLocalDb(rows: string[]) {
  counter++;
  const file = path.join(TEST_INSTANCE_DIR, `local-${counter}.sqlite3`);
  const db = new DatabaseSync(file);
  db.exec('PRAGMA journal_mode = WAL; CREATE TABLE people (id INTEGER PRIMARY KEY, name TEXT, photo BLOB);');
  const insert = db.prepare('INSERT INTO people (name, photo) VALUES (?, ?)');
  for (const name of rows) insert.run(name, Buffer.from(`photo-of-${name}`));
  return { db, file };
}

describe('Database storage in Turso (encrypted copy, restore on start)', () => {
  before(async () => {
    cs = await import('../server/cloudSync.ts');
  });

  beforeEach(() => {
    cloud = new DatabaseSync(':memory:');
    requests = 0;
    failNextWith = null;
  });

  after(() => cleanupTestInstance());

  it('reads the Turso settings and turns libsql:// into an HTTPS address', () => {
    assert.deepEqual(cs.getTursoConfig(ENV), { url: 'https://pm-test-org.turso.io', token: 'turso-SECRET' });
    assert.equal(cs.getTursoConfig({}), null);
    assert.equal(cs.getTursoConfig({ TURSO_DATABASE_URL: 'libsql://x.turso.io' }), null, 'both settings are needed');
  });

  it('does nothing when Turso is not configured', async () => {
    const result = await cs.restoreDatabaseFromCloud({ dbPath: path.join(TEST_INSTANCE_DIR, 'none.sqlite3'), env: {}, fetchImpl: fakeTurso });
    assert.deepEqual(result, { status: 'disabled' });
    assert.equal(requests, 0);
  });

  it('refuses to run without EVIDENCE_KEY, so the copy can always be decrypted', async () => {
    await assert.rejects(
      cs.restoreDatabaseFromCloud({ dbPath: path.join(TEST_INSTANCE_DIR, 'nokey.sqlite3'), env: { ...ENV, EVIDENCE_KEY: '' }, fetchImpl: fakeTurso }),
      /EVIDENCE_KEY/
    );
  });

  it('starts fresh when Turso has no copy yet', async () => {
    const result = await cs.restoreDatabaseFromCloud({ dbPath: path.join(TEST_INSTANCE_DIR, 'fresh.sqlite3'), env: ENV, fetchImpl: fakeTurso });
    assert.deepEqual(result, { status: 'empty' });
  });

  it('uploads an encrypted copy and restores it exactly after the disk is wiped', async () => {
    const names = Array.from({ length: 500 }, (_, i) => `Person number ${i} with a long name to fill pages`);
    const { db, file } = freshLocalDb(names);
    const upload = await cs.uploadSnapshot({ db, env: ENV, fetchImpl: fakeTurso });
    assert.ok(upload.chunks >= 1);
    db.close();

    // Turso only ever holds ciphertext.
    const stored = Buffer.concat(
      (cloud.prepare('SELECT data FROM pm_snapshot_chunks ORDER BY idx').all() as Array<{ data: Uint8Array }>).map((r) => Buffer.from(r.data))
    );
    assert.ok(!stored.includes(Buffer.from('Person number')), 'names are not readable in Turso');
    assert.ok(!stored.includes(Buffer.from('SQLite format 3')), 'the database file is not stored in plain form');

    // Simulate Render wiping the disk.
    for (const suffix of ['', '-wal', '-shm']) fs.rmSync(file + suffix, { force: true });
    const result = await cs.restoreDatabaseFromCloud({ dbPath: file, env: ENV, fetchImpl: fakeTurso });
    assert.equal(result.status, 'restored');

    const restored = new DatabaseSync(file);
    const rows = restored.prepare('SELECT name, photo FROM people ORDER BY id').all() as Array<{ name: string; photo: Uint8Array }>;
    assert.equal(rows.length, 500);
    assert.equal(rows[0].name, names[0]);
    assert.equal(Buffer.from(rows[499].photo).toString(), `photo-of-${names[499]}`);
    restored.close();
  });

  it('includes changes not yet checkpointed from the WAL file', async () => {
    const { db, file } = freshLocalDb(['Alice']);
    db.prepare('INSERT INTO people (name) VALUES (?)').run('Bob, written just now');
    await cs.uploadSnapshot({ db, env: ENV, fetchImpl: fakeTurso });
    db.close();
    for (const suffix of ['', '-wal', '-shm']) fs.rmSync(file + suffix, { force: true });
    await cs.restoreDatabaseFromCloud({ dbPath: file, env: ENV, fetchImpl: fakeTurso });
    const restored = new DatabaseSync(file);
    assert.equal((restored.prepare('SELECT COUNT(*) AS n FROM people').get() as { n: number }).n, 2);
    restored.close();
  });

  it('keeps only the newest copy and never overwrites an existing local database', async () => {
    const { db, file } = freshLocalDb(['First']);
    const first = await cs.uploadSnapshot({ db, env: ENV, fetchImpl: fakeTurso });
    db.prepare('INSERT INTO people (name) VALUES (?)').run('Second');
    const second = await cs.uploadSnapshot({ db, env: ENV, fetchImpl: fakeTurso });
    const generations = cloud.prepare('SELECT DISTINCT generation FROM pm_snapshot_chunks').all() as Array<{ generation: string }>;
    assert.deepEqual(generations.map((g) => g.generation), [second.generation]);
    assert.notEqual(first.generation, second.generation);

    const result = await cs.restoreDatabaseFromCloud({ dbPath: file, env: ENV, fetchImpl: fakeTurso });
    assert.deepEqual(result, { status: 'local_exists' }, 'a local database is used as is');
    db.close();
  });

  it('keeps the previous copy when an upload fails half-way', async () => {
    const { db, file } = freshLocalDb(['Kept']);
    await cs.uploadSnapshot({ db, env: ENV, fetchImpl: fakeTurso });
    db.prepare('INSERT INTO people (name) VALUES (?)').run('Lost in failed upload');
    let calls = 0;
    const failing: typeof fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      calls++;
      if (calls === 3) return new Response('{}', { status: 500 }); // after schema + first chunk batch
      return fakeTurso(input, init);
    }) as typeof fetch;
    // Random bytes do not compress, so this forces several chunk batches.
    db.prepare('INSERT INTO people (name, photo) VALUES (?, ?)').run('big', crypto.randomBytes(1_500_000));
    await assert.rejects(cs.uploadSnapshot({ db, env: ENV, fetchImpl: failing }), /HTTP 500/);
    db.close();

    for (const suffix of ['', '-wal', '-shm']) fs.rmSync(file + suffix, { force: true });
    await cs.restoreDatabaseFromCloud({ dbPath: file, env: ENV, fetchImpl: fakeTurso });
    const restored = new DatabaseSync(file);
    const names = (restored.prepare('SELECT name FROM people').all() as Array<{ name: string }>).map((r) => r.name);
    assert.deepEqual(names, ['Kept'], 'the last complete copy is restored');
    restored.close();
  });

  it('rejects a tampered copy and reports a bad token clearly', async () => {
    const { db, file } = freshLocalDb(['Tamper target']);
    await cs.uploadSnapshot({ db, env: ENV, fetchImpl: fakeTurso });
    db.close();
    const chunk = cloud.prepare('SELECT data FROM pm_snapshot_chunks WHERE idx = 0').get() as { data: Uint8Array };
    const flipped = Buffer.from(chunk.data);
    flipped[flipped.length - 1] ^= 0xff; // change one byte
    cloud.prepare('UPDATE pm_snapshot_chunks SET data = ? WHERE idx = 0').run(flipped);
    for (const suffix of ['', '-wal', '-shm']) fs.rmSync(file + suffix, { force: true });
    await assert.rejects(cs.restoreDatabaseFromCloud({ dbPath: file, env: ENV, fetchImpl: fakeTurso }), /integrity/);
    assert.equal(fs.existsSync(file), false, 'nothing is written when the copy is bad');

    failNextWith = 401;
    await assert.rejects(cs.restoreDatabaseFromCloud({ dbPath: file, env: ENV, fetchImpl: fakeTurso }), /TURSO_AUTH_TOKEN/);
  });
});
