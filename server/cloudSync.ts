// Keeps the SQLite database safe on hosts whose disk is wiped on restart
// (such as Render's free plan) by storing an encrypted copy in Turso.
//
// - On start-up, before the database is opened, the latest copy is downloaded
//   from Turso and written to DB_PATH (only when no local database exists).
// - While the app runs, a fresh copy is uploaded about once a minute if
//   anything changed, and once more when the host shuts the app down.
//
// The copy is a consistent snapshot (VACUUM INTO), gzip-compressed and
// encrypted with AES-256-GCM using EVIDENCE_KEY, so Turso only ever stores
// ciphertext. It is split into chunks; a new copy becomes current only after
// all of its chunks are stored, so an interrupted upload never replaces a
// good copy. Turso is used only through its HTTP API (no extra package).
//
// Enabled when TURSO_DATABASE_URL and TURSO_AUTH_TOKEN are set. EVIDENCE_KEY
// must then be set as well: a key generated on a wiped disk would be lost and
// the copy could never be decrypted.
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import type { DatabaseSync } from 'node:sqlite';
import { decryptBuffer, encryptBuffer } from './crypto.ts';

const CHUNK_BYTES = 256 * 1024;
const CHUNKS_PER_REQUEST = 4;
// Uploads send one chunk per request: smaller requests use less memory and
// are less likely to be cut off by the network.
const UPLOAD_CHUNKS_PER_REQUEST = 1;
export const DEFAULT_SYNC_INTERVAL_MS = 60_000;

type FetchLike = typeof fetch;
type Cell = null | number | string | Buffer;

export interface TursoConfig {
  url: string;
  token: string;
}

export function getTursoConfig(env: NodeJS.ProcessEnv = process.env): TursoConfig | null {
  const rawUrl = env.TURSO_DATABASE_URL?.trim();
  const token = env.TURSO_AUTH_TOKEN?.trim();
  if (!rawUrl || !token) return null;
  const url = rawUrl.replace(/^(libsql|turso|wss?):\/\//i, 'https://').replace(/\/+$/, '');
  if (!/^https:\/\//i.test(url)) throw new Error('TURSO_DATABASE_URL must be a libsql:// or https:// address.');
  return { url, token };
}

// ---------------------------------------------------------------------------
// Minimal Turso HTTP client (Hrana over HTTP, /v2/pipeline)
// ---------------------------------------------------------------------------
function encodeArg(value: Cell): Record<string, string> {
  if (value === null) return { type: 'null' };
  if (Buffer.isBuffer(value)) return { type: 'blob', base64: value.toString('base64') };
  if (typeof value === 'number') {
    return Number.isInteger(value) ? { type: 'integer', value: String(value) } : { type: 'float', value: String(value) };
  }
  return { type: 'text', value };
}

function decodeCell(cell: unknown): Cell {
  const c = (cell ?? {}) as { type?: string; value?: unknown; base64?: string };
  switch (c.type) {
    case 'integer':
    case 'float':
      return Number(c.value);
    case 'text':
      return String(c.value ?? '');
    case 'blob':
      return Buffer.from(String(c.base64 ?? c.value ?? ''), 'base64');
    default:
      return null;
  }
}

export interface Statement {
  sql: string;
  args?: Cell[];
}

export class TursoClient {
  private readonly config: TursoConfig;
  private readonly fetchImpl: FetchLike;

  constructor(config: TursoConfig, fetchImpl: FetchLike = fetch) {
    this.config = config;
    this.fetchImpl = fetchImpl;
  }

  /** Runs the statements in one request and returns each statement's rows. */
  async execute(statements: Statement[]): Promise<Cell[][][]> {
    const body = JSON.stringify({
      requests: [
        ...statements.map((s) => ({ type: 'execute', stmt: { sql: s.sql, args: (s.args ?? []).map(encodeArg) } })),
        { type: 'close' },
      ],
    });
    // Turso closes idle keep-alive connections; Node's fetch then fails a
    // POST with "fetch failed (other side closed)" instead of retrying it.
    // Every statement we send is safe to repeat, so retry network errors.
    let response: Response | undefined;
    for (let attempt = 0; ; attempt++) {
      try {
        response = await this.fetchImpl(`${this.config.url}/v2/pipeline`, {
          method: 'POST',
          headers: { Authorization: `Bearer ${this.config.token}`, 'Content-Type': 'application/json' },
          body,
          signal: AbortSignal.timeout(60_000),
        });
        break;
      } catch (error) {
        const isNetworkError = error instanceof TypeError;
        if (!isNetworkError || attempt >= 3) throw error;
        await new Promise((resolve) => setTimeout(resolve, 300 * (attempt + 1)));
      }
    }
    if (response.status === 401 || response.status === 403) {
      throw new Error(`Turso rejected the auth token (HTTP ${response.status}). Check TURSO_AUTH_TOKEN.`);
    }
    if (!response.ok) throw new Error(`Turso returned HTTP ${response.status}.`);
    const payload = (await response.json()) as { results?: Array<{ type?: string; error?: { message?: string }; response?: { result?: { rows?: unknown[][] } } }> };
    const results = payload.results ?? [];
    return statements.map((_, i) => {
      const r = results[i];
      if (!r || r.type !== 'ok') throw new Error(`Turso statement failed: ${r?.error?.message ?? 'no result'}`);
      return (r.response?.result?.rows ?? []).map((row) => row.map(decodeCell));
    });
  }
}

const SCHEMA: Statement[] = [
  {
    sql: `CREATE TABLE IF NOT EXISTS pm_snapshot_head (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      generation TEXT NOT NULL,
      chunk_count INTEGER NOT NULL,
      sha256 TEXT NOT NULL,
      iv BLOB NOT NULL,
      auth_tag BLOB NOT NULL,
      bytes INTEGER NOT NULL,
      created_at TEXT NOT NULL
    )`,
  },
  {
    sql: `CREATE TABLE IF NOT EXISTS pm_snapshot_chunks (
      generation TEXT NOT NULL,
      idx INTEGER NOT NULL,
      data BLOB NOT NULL,
      PRIMARY KEY (generation, idx)
    )`,
  },
];

function requireEvidenceKey(env: NodeJS.ProcessEnv) {
  if (!env.EVIDENCE_KEY?.trim()) {
    throw new Error(
      'Turso storage is configured, but EVIDENCE_KEY is not set. Set EVIDENCE_KEY (it encrypts the stored copy); ' +
        'without it the copy could not be decrypted after a restart.'
    );
  }
}

// ---------------------------------------------------------------------------
// Restore (before the database is opened)
// ---------------------------------------------------------------------------
export type RestoreResult =
  | { status: 'disabled' }
  | { status: 'local_exists' }
  | { status: 'empty' }
  | { status: 'restored'; bytes: number; createdAt: string };

export async function restoreDatabaseFromCloud(options: {
  dbPath: string;
  env?: NodeJS.ProcessEnv;
  fetchImpl?: FetchLike;
}): Promise<RestoreResult> {
  const env = options.env ?? process.env;
  const config = getTursoConfig(env);
  if (!config) return { status: 'disabled' };
  requireEvidenceKey(env);
  if (fs.existsSync(options.dbPath) && fs.statSync(options.dbPath).size > 0) return { status: 'local_exists' };

  const client = new TursoClient(config, options.fetchImpl);
  await client.execute(SCHEMA);
  const [headRows] = await client.execute([
    { sql: 'SELECT generation, chunk_count, sha256, iv, auth_tag, created_at FROM pm_snapshot_head WHERE id = 1' },
  ]);
  if (!headRows.length) return { status: 'empty' };
  const [generation, chunkCount, sha256, iv, authTag, createdAt] = headRows[0] as [string, number, string, Buffer, Buffer, string];

  const parts: Buffer[] = [];
  for (let start = 0; start < chunkCount; start += CHUNKS_PER_REQUEST) {
    const end = Math.min(chunkCount, start + CHUNKS_PER_REQUEST);
    const [rows] = await client.execute([
      { sql: 'SELECT idx, data FROM pm_snapshot_chunks WHERE generation = ? AND idx >= ? AND idx < ? ORDER BY idx', args: [generation, start, end] },
    ]);
    if (rows.length !== end - start) throw new Error('The stored database copy is incomplete.');
    for (const [, data] of rows) {
      if (!Buffer.isBuffer(data)) throw new Error('The stored database copy is damaged.');
      parts.push(data);
    }
  }
  const ciphertext = Buffer.concat(parts);
  if (crypto.createHash('sha256').update(ciphertext).digest('hex') !== sha256) {
    throw new Error('The stored database copy failed its integrity check.');
  }
  const plain = zlib.gunzipSync(decryptBuffer(ciphertext, iv, authTag));

  fs.mkdirSync(path.dirname(options.dbPath), { recursive: true });
  for (const suffix of ['-wal', '-shm']) fs.rmSync(`${options.dbPath}${suffix}`, { force: true });
  const tmp = `${options.dbPath}.restore-${process.pid}`;
  fs.writeFileSync(tmp, plain, { mode: 0o600 });
  fs.renameSync(tmp, options.dbPath);
  return { status: 'restored', bytes: plain.length, createdAt: String(createdAt) };
}

// ---------------------------------------------------------------------------
// Upload
// ---------------------------------------------------------------------------
export async function uploadSnapshot(options: {
  db: DatabaseSync;
  env?: NodeJS.ProcessEnv;
  fetchImpl?: FetchLike;
}): Promise<{ bytes: number; chunks: number; generation: string }> {
  const env = options.env ?? process.env;
  const config = getTursoConfig(env);
  if (!config) throw new Error('Turso storage is not configured.');
  requireEvidenceKey(env);

  // A consistent copy of the live database, including uncommitted WAL pages.
  const tmp = path.join(os.tmpdir(), `pm-snapshot-${process.pid}-${crypto.randomBytes(6).toString('hex')}.sqlite3`);
  try {
    options.db.exec(`VACUUM INTO '${tmp.replace(/'/g, "''")}'`);
    const plain = fs.readFileSync(tmp);
    const { encrypted, iv, authTag } = encryptBuffer(zlib.gzipSync(plain, { level: 6 }));
    const sha256 = crypto.createHash('sha256').update(encrypted).digest('hex');
    const generation = `${Date.now()}-${crypto.randomBytes(6).toString('hex')}`;
    const chunks: Buffer[] = [];
    for (let i = 0; i < encrypted.length; i += CHUNK_BYTES) chunks.push(encrypted.subarray(i, i + CHUNK_BYTES));
    if (!chunks.length) chunks.push(Buffer.alloc(0));

    const client = new TursoClient(config, options.fetchImpl);
    await client.execute(SCHEMA);
    for (let start = 0; start < chunks.length; start += UPLOAD_CHUNKS_PER_REQUEST) {
      await client.execute(
        chunks.slice(start, start + UPLOAD_CHUNKS_PER_REQUEST).map((data, j) => ({
          sql: 'INSERT OR REPLACE INTO pm_snapshot_chunks (generation, idx, data) VALUES (?, ?, ?)',
          args: [generation, start + j, data],
        }))
      );
    }
    // Switch to the new copy only now that every chunk is stored, then drop older copies.
    await client.execute([
      {
        sql: `INSERT INTO pm_snapshot_head (id, generation, chunk_count, sha256, iv, auth_tag, bytes, created_at)
              VALUES (1, ?, ?, ?, ?, ?, ?, ?)
              ON CONFLICT(id) DO UPDATE SET generation = excluded.generation, chunk_count = excluded.chunk_count,
                sha256 = excluded.sha256, iv = excluded.iv, auth_tag = excluded.auth_tag, bytes = excluded.bytes,
                created_at = excluded.created_at`,
        args: [generation, chunks.length, sha256, iv, authTag, plain.length, new Date().toISOString()],
      },
      { sql: 'DELETE FROM pm_snapshot_chunks WHERE generation <> ?', args: [generation] },
    ]);
    return { bytes: plain.length, chunks: chunks.length, generation };
  } finally {
    fs.rmSync(tmp, { force: true });
  }
}

// ---------------------------------------------------------------------------
// Background sync
// ---------------------------------------------------------------------------
let timer: ReturnType<typeof setInterval> | null = null;
let syncedChanges = -1;
let inFlight: Promise<void> | null = null;
let syncDb: DatabaseSync | null = null;

function totalChanges(db: DatabaseSync): number {
  const row = db.prepare('SELECT total_changes() AS n').get() as { n: number | bigint } | undefined;
  return Number(row?.n ?? 0);
}

/**
 * True when Turso is not used, or when the copy in Turso includes every change
 * made so far. Used to avoid work that must survive a restart while uploads fail.
 */
export function isCloudCopyCurrent(): boolean {
  if (!syncDb || !getTursoConfig()) return true;
  return totalChanges(syncDb) === syncedChanges;
}

/** Uploads a copy if anything changed since the last upload. Never throws. */
export function syncNow(): Promise<void> {
  if (!syncDb || !getTursoConfig()) return Promise.resolve();
  if (inFlight) return inFlight;
  const db = syncDb;
  const changes = totalChanges(db);
  if (changes === syncedChanges) return Promise.resolve();
  inFlight = uploadSnapshot({ db })
    .then((r) => {
      syncedChanges = changes;
      console.log(`[cloud-sync] Stored database copy in Turso (${r.bytes} bytes, ${r.chunks} chunk(s)).`);
    })
    .catch((error) => {
      // "fetch failed" hides the real network error in error.cause.
      const cause = error instanceof Error && error.cause ? ` (cause: ${String((error.cause as Error).message ?? error.cause)})` : '';
      console.error('[cloud-sync] Upload failed:', (error instanceof Error ? error.message : String(error)) + cause);
    })
    .finally(() => {
      inFlight = null;
    });
  return inFlight;
}

export function startCloudSync(db: DatabaseSync, intervalMs = DEFAULT_SYNC_INTERVAL_MS): boolean {
  if (!getTursoConfig()) return false;
  syncDb = db;
  if (!timer) {
    timer = setInterval(() => void syncNow(), intervalMs);
    timer.unref?.();
  }
  void syncNow();
  return true;
}

/** Stops the timer and uploads any last changes (waits at most timeoutMs). */
export async function stopCloudSync(timeoutMs = 25_000): Promise<void> {
  if (timer) clearInterval(timer);
  timer = null;
  if (!syncDb) return;
  // Finish any upload in progress, then upload the very latest changes.
  await Promise.race([
    syncNow().then(() => syncNow()),
    new Promise<void>((resolve) => {
      setTimeout(resolve, timeoutMs).unref?.();
    }),
  ]);
}
