// Free face search for photo-vault uploads.
//
// For a vault photo that the local face check has already verified as the
// account owner's face:
//   1. run Google image searches for the owner's authorized name and username
//      (Serper, SerpApi and/or Tavily, whichever keys are configured);
//   2. download the candidate images safely (public hosts only, size and type
//      limits, no redirects to private networks);
//   3. compare every face in each candidate with the face in the vault photo,
//      locally, with the same YuNet + SFace models used for identity checks;
//   4. store the candidates whose face matches.
//
// The vault photo and the face data never leave this server. Only the search
// terms (name and username, already authorized for monitoring scans) are sent
// to the search providers.
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { db, utcNow } from './db.ts';
import { decryptBuffer } from './crypto.ts';
import { fetchWithRetry, getCachedValue, setCachedValue } from './providers/http.ts';

export interface ImageCandidate {
  imageUrl: string;
  pageUrl: string;
  title: string;
  source: string;
}

export interface FaceComparison {
  id: string;
  faces: number;
  bestSimilarity: number | null;
}

export type FaceComparator = (
  referenceBase64: string,
  candidates: Array<{ id: string; image: string }>,
  enrolledBase64?: string
) =>
  Promise<{ status: 'ok'; results: FaceComparison[] } | { status: 'inconclusive'; message: string }>;
export type ImageDownloader = (url: string) => Promise<Buffer | null>;

export const FACE_SEARCH_MAX_QUERIES = 2;
export const FACE_SEARCH_MAX_CANDIDATES = 30;
// Each candidate can be up to 4 MB; 12 per batch meant a ~65 MB JSON string
// in Node plus the same again in Python. 4 keeps the peak small.
const COMPARE_BATCH_SIZE = 4;
const DOWNLOAD_CONCURRENCY = 4;
const MAX_DOWNLOAD_BYTES = 4 * 1024 * 1024;
const DOWNLOAD_TIMEOUT_MS = 10_000;
const MAX_REDIRECTS = 3;
const CACHE_TTL_SECONDS = 6 * 60 * 60;
const ALLOWED_IMAGE_TYPES = new Set(['image/jpeg', 'image/jpg', 'image/png', 'image/webp']);

function env(name: string): string {
  return process.env[name]?.trim() ?? '';
}

function str(value: unknown, max: number): string {
  return typeof value === 'string' ? value.slice(0, max) : '';
}

function isHttpUrl(value: string): boolean {
  try {
    const u = new URL(value);
    return u.protocol === 'https:' || u.protocol === 'http:';
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Image search providers
// ---------------------------------------------------------------------------
interface ImageSearchProvider {
  id: string;
  name: string;
  isConfigured(): boolean;
  search(query: string): Promise<ImageCandidate[]>;
}

async function cachedJson(cacheKey: string, providerId: string, load: () => Promise<unknown>): Promise<unknown> {
  const cached = getCachedValue<unknown>(cacheKey);
  if (cached) return cached.value;
  const value = await load();
  setCachedValue(cacheKey, providerId, value, CACHE_TTL_SECONDS);
  return value;
}

async function readJson(response: Response, providerName: string): Promise<unknown> {
  if (response.status === 429 || response.status === 402) {
    throw new Error(`${providerName} free quota or rate limit reached (HTTP ${response.status}).`);
  }
  if (response.status === 401 || response.status === 403) {
    throw new Error(`${providerName} rejected the API key (HTTP ${response.status}).`);
  }
  if (!response.ok) throw new Error(`${providerName} returned HTTP ${response.status}.`);
  return response.json();
}

function toCandidates(
  items: unknown,
  keys: { image: string; page: string; title?: string; source?: string }
): ImageCandidate[] {
  if (!Array.isArray(items)) return [];
  const out: ImageCandidate[] = [];
  for (const raw of items) {
    if (!raw || typeof raw !== 'object') continue;
    const item = raw as Record<string, unknown>;
    const imageUrl = str(item[keys.image], 2048);
    if (!isHttpUrl(imageUrl)) continue;
    const pageUrl = str(item[keys.page], 2048);
    out.push({
      imageUrl,
      pageUrl: isHttpUrl(pageUrl) ? pageUrl : imageUrl,
      title: str(item[keys.title ?? 'title'], 240),
      source: str(item[keys.source ?? 'source'], 120),
    });
  }
  return out;
}

export const serperImageSearch: ImageSearchProvider = {
  id: 'serper_images',
  name: 'Serper Google Images',
  isConfigured: () => env('SERPER_API_KEY') !== '',
  async search(query) {
    const payload = await cachedJson(`serper_images:${query.toLowerCase()}`, this.id, async () => {
      const { response } = await fetchWithRetry('https://google.serper.dev/images', {
        method: 'POST',
        headers: { 'X-API-KEY': env('SERPER_API_KEY'), 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ q: query, num: 20 }),
        providerId: this.id,
        minIntervalMs: 250,
        maxRetries: 1,
        timeoutMs: 20_000,
      });
      return readJson(response, this.name);
    });
    return toCandidates((payload as Record<string, unknown>)?.images, { image: 'imageUrl', page: 'link' });
  },
};

export const serpApiImageSearch: ImageSearchProvider = {
  id: 'serpapi_images',
  name: 'SerpApi Google Images',
  isConfigured: () => env('SERPAPI_API_KEY') !== '',
  async search(query) {
    const payload = await cachedJson(`serpapi_images:${query.toLowerCase()}`, this.id, async () => {
      const url = new URL('https://serpapi.com/search');
      url.searchParams.set('engine', 'google_images');
      url.searchParams.set('q', query);
      url.searchParams.set('hl', 'en');
      url.searchParams.set('api_key', env('SERPAPI_API_KEY'));
      const { response } = await fetchWithRetry(url.toString(), {
        method: 'GET',
        headers: { Accept: 'application/json' },
        providerId: this.id,
        minIntervalMs: 500,
        maxRetries: 1,
        timeoutMs: 20_000,
      });
      const json = (await readJson(response, this.name)) as Record<string, unknown>;
      if (typeof json.error === 'string' && !Array.isArray(json.images_results)) {
        if (/hasn't returned any results/i.test(json.error)) return { images_results: [] };
        throw new Error(`SerpApi error: ${json.error.slice(0, 200)}`);
      }
      return json;
    });
    return toCandidates((payload as Record<string, unknown>)?.images_results, { image: 'original', page: 'link' });
  },
};

export const tavilyImageSearch: ImageSearchProvider = {
  id: 'tavily_images',
  name: 'Tavily image search',
  isConfigured: () => env('TAVILY_API_KEY') !== '',
  async search(query) {
    const payload = await cachedJson(`tavily_images:${query.toLowerCase()}`, this.id, async () => {
      const { response } = await fetchWithRetry('https://api.tavily.com/search', {
        method: 'POST',
        headers: { Authorization: `Bearer ${env('TAVILY_API_KEY')}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ query, search_depth: 'basic', max_results: 10, include_images: true }),
        providerId: this.id,
        minIntervalMs: 1000,
        maxRetries: 1,
        timeoutMs: 20_000,
      });
      return readJson(response, this.name);
    });
    const p = (payload ?? {}) as Record<string, unknown>;
    const out: ImageCandidate[] = [];
    // Images attached to a specific result keep the page they came from.
    for (const result of Array.isArray(p.results) ? p.results : []) {
      const r = (result ?? {}) as Record<string, unknown>;
      const pageUrl = str(r.url, 2048);
      for (const img of Array.isArray(r.images) ? r.images : []) {
        const imageUrl = typeof img === 'string' ? img : str((img as Record<string, unknown>)?.url, 2048);
        if (isHttpUrl(imageUrl)) {
          out.push({ imageUrl, pageUrl: isHttpUrl(pageUrl) ? pageUrl : imageUrl, title: str(r.title, 240), source: '' });
        }
      }
    }
    // Top-level images have no page; the image address is the link.
    for (const img of Array.isArray(p.images) ? p.images : []) {
      const imageUrl = typeof img === 'string' ? img : str((img as Record<string, unknown>)?.url, 2048);
      if (isHttpUrl(imageUrl)) out.push({ imageUrl, pageUrl: imageUrl, title: '', source: '' });
    }
    return out;
  },
};

export const IMAGE_SEARCH_PROVIDERS: ImageSearchProvider[] = [serperImageSearch, serpApiImageSearch, tavilyImageSearch];

export function isFaceWebSearchConfigured(): boolean {
  return IMAGE_SEARCH_PROVIDERS.some((p) => p.isConfigured());
}

export function buildFaceSearchQueries(fullName: string, username: string): string[] {
  const queries: string[] = [];
  const name = fullName.trim().replace(/"/g, '');
  const handle = username.trim().replace(/^@/, '').replace(/"/g, '');
  if (name.length >= 3) queries.push(`"${name}"`);
  if (handle.length >= 3 && handle.toLowerCase() !== name.toLowerCase()) queries.push(`"${handle}"`);
  return queries.slice(0, FACE_SEARCH_MAX_QUERIES);
}

// ---------------------------------------------------------------------------
// Safe image download (blocks private networks, enforces type and size)
// ---------------------------------------------------------------------------
/** True only for publicly routable unicast addresses. */
export function isPublicAddress(address: string): boolean {
  const family = net.isIP(address);
  if (family === 4) {
    const [a, b] = address.split('.').map(Number);
    if (a === 0 || a === 10 || a === 127) return false; // this-network, private, loopback
    if (a === 100 && b >= 64 && b <= 127) return false; // carrier-grade NAT
    if (a === 169 && b === 254) return false; // link-local, cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return false; // private
    if (a === 192 && b === 168) return false; // private
    if (a === 192 && b === 0) return false; // IETF protocol assignments
    if (a === 198 && (b === 18 || b === 19)) return false; // benchmarking
    if (a >= 224) return false; // multicast and reserved
    return true;
  }
  if (family === 6) {
    const lower = address.toLowerCase();
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(lower);
    if (mapped) return isPublicAddress(mapped[1]);
    if (lower === '::' || lower === '::1') return false;
    if (/^f[cd]/.test(lower)) return false; // unique local
    if (/^fe[89ab]/.test(lower)) return false; // link-local
    if (/^ff/.test(lower)) return false; // multicast
    if (lower.startsWith('2001:db8')) return false; // documentation
    if (lower.startsWith('64:ff9b')) return false; // NAT64
    return true;
  }
  return false;
}

/** DNS lookup that refuses non-public addresses, so the connection itself is pinned to a checked address. */
function publicOnlyLookup(
  hostname: string,
  options: dns.LookupOptions,
  callback: (err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void
): void {
  dns.lookup(hostname, { ...options, all: true }, (err, addresses) => {
    if (err) return callback(err, '', 0);
    const list = (addresses as dns.LookupAddress[]).filter((a) => isPublicAddress(a.address));
    if (!list.length) {
      const blocked = new Error(`Refusing to download from a non-public address (${hostname}).`) as NodeJS.ErrnoException;
      blocked.code = 'EBLOCKED';
      return callback(blocked, '', 0);
    }
    if (options.all) return callback(null, list);
    return callback(null, list[0].address, list[0].family);
  });
}

function requestOnce(url: URL): Promise<{ status: number; location?: string; type: string; body?: Buffer }> {
  return new Promise((resolve, reject) => {
    const lib = url.protocol === 'https:' ? https : http;
    const req = lib.request(
      url,
      {
        method: 'GET',
        lookup: publicOnlyLookup as unknown as typeof dns.lookup,
        headers: { 'User-Agent': 'PrivacyMonitor-FaceSearch/1.0', Accept: 'image/jpeg,image/png,image/webp' },
        timeout: DOWNLOAD_TIMEOUT_MS,
      },
      (res) => {
        const status = res.statusCode ?? 0;
        const type = String(res.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
        if (status >= 300 && status < 400) {
          res.resume();
          resolve({ status, location: res.headers.location, type });
          return;
        }
        if (status !== 200 || !ALLOWED_IMAGE_TYPES.has(type)) {
          res.resume();
          resolve({ status, type });
          return;
        }
        const declared = Number(res.headers['content-length'] || 0);
        if (declared > MAX_DOWNLOAD_BYTES) {
          res.destroy();
          resolve({ status: 413, type });
          return;
        }
        const chunks: Buffer[] = [];
        let size = 0;
        res.on('data', (chunk: Buffer) => {
          size += chunk.length;
          if (size > MAX_DOWNLOAD_BYTES) {
            res.destroy();
            resolve({ status: 413, type });
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => resolve({ status, type, body: Buffer.concat(chunks) }));
        res.on('error', reject);
      }
    );
    req.on('timeout', () => req.destroy(new Error('download timed out')));
    req.on('error', reject);
    req.end();
  });
}

export const safeDownloadImage: ImageDownloader = async (rawUrl) => {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return null;
  }
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
    if (url.username || url.password) return null;
    if (url.port && url.port !== '80' && url.port !== '443') return null;
    if (net.isIP(url.hostname.replace(/^\[|\]$/g, '')) && !isPublicAddress(url.hostname.replace(/^\[|\]$/g, ''))) {
      return null;
    }
    try {
      const res = await requestOnce(url);
      if (res.location && res.status >= 300 && res.status < 400) {
        url = new URL(res.location, url);
        continue;
      }
      if (res.status === 200 && res.body && res.body.length >= 256) return res.body;
      return null;
    } catch {
      return null;
    }
  }
  return null;
};

// ---------------------------------------------------------------------------
// Local face comparison (python-ai/face_search_cli.py)
// ---------------------------------------------------------------------------
export const localFaceComparator: FaceComparator = (referenceBase64, candidates, enrolledBase64) =>
  new Promise((resolve) => {
    let settled = false;
    let output = '';
    const finish = (value: Awaited<ReturnType<FaceComparator>>) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(value);
    };
    const python = process.env.FACE_PYTHON_PATH || path.resolve('.venv-face/bin/python');
    const child = spawn(python, [path.resolve('python-ai/face_search_cli.py')], { stdio: ['pipe', 'pipe', 'pipe'] });
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      finish({ status: 'inconclusive', message: 'Face comparison timed out.' });
    }, 120_000);
    child.stdout.on('data', (chunk) => {
      output += chunk.toString();
      if (output.length > 200_000) {
        child.kill('SIGKILL');
        finish({ status: 'inconclusive', message: 'Face comparison returned an invalid response.' });
      }
    });
    child.stderr.on('data', () => {
      /* Diagnostics only; never contains image data. */
    });
    child.on('error', () => finish({ status: 'inconclusive', message: 'The local face comparison engine is unavailable.' }));
    child.stdin.on('error', () => finish({ status: 'inconclusive', message: 'Face comparison request failed.' }));
    child.on('close', () => {
      try {
        const parsed = JSON.parse(output) as { status?: string; results?: unknown; message?: string };
        if (parsed.status === 'ok' && Array.isArray(parsed.results)) {
          const results: FaceComparison[] = [];
          for (const r of parsed.results as Array<Record<string, unknown>>) {
            const best = r.bestSimilarity;
            results.push({
              id: String(r.id),
              faces: typeof r.faces === 'number' ? r.faces : 0,
              bestSimilarity: typeof best === 'number' && Number.isFinite(best) && best >= -1 && best <= 1 ? best : null,
            });
          }
          finish({ status: 'ok', results });
          return;
        }
        finish({ status: 'inconclusive', message: parsed.message || 'Face comparison could not be completed.' });
      } catch {
        finish({ status: 'inconclusive', message: 'Face comparison could not be completed.' });
      }
    });
    child.stdin.end(JSON.stringify({ reference: referenceBase64, candidates, ...(enrolledBase64 ? { enrolled: enrolledBase64 } : {}) }));
  });

// ---------------------------------------------------------------------------
// Orchestration
// ---------------------------------------------------------------------------
let comparator: FaceComparator = localFaceComparator;
let downloader: ImageDownloader = safeDownloadImage;

/** Test hook: replace the network downloader and the Python comparator. */
export function setFaceSearchDependenciesForTests(deps: { comparator?: FaceComparator; downloader?: ImageDownloader }) {
  comparator = deps.comparator ?? localFaceComparator;
  downloader = deps.downloader ?? safeDownloadImage;
}

function setStatus(photoId: number, status: string, message: string) {
  db.prepare(
    'UPDATE monitoring_photos SET face_search_status = ?, face_search_message = ?, face_searched_at = ? WHERE id = ?'
  ).run(status, message.slice(0, 400), utcNow(), photoId);
}

async function mapLimit<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const index = next++;
      results[index] = await fn(items[index]);
    }
  });
  await Promise.all(workers);
  return results;
}

const running = new Set<number>();

function enrolledSelfieBase64(userId: number): string | undefined {
  try {
    const row = db
      .prepare("SELECT encrypted_selfie, iv, auth_tag FROM identity_enrollments WHERE user_id = ? AND status = 'biometric_verified'")
      .get(userId) as { encrypted_selfie: Uint8Array; iv: Uint8Array; auth_tag: Uint8Array } | undefined;
    if (!row) return undefined;
    const plain = decryptBuffer(row.encrypted_selfie, row.iv, row.auth_tag);
    const encoded = plain.toString('base64');
    plain.fill(0);
    return encoded;
  } catch {
    return undefined;
  }
}

/**
 * Search the public web for the face in one vault photo. Never throws: the
 * outcome is written to the photo's face_search_* columns.
 */
export async function runFaceWebSearch(userId: number, photoId: number, photo: Buffer): Promise<void> {
  if (running.has(photoId)) return;
  running.add(photoId);
  try {
    const threshold = Number(env('SFACE_COSINE_THRESHOLD'));
    if (!Number.isFinite(threshold) || threshold <= 0 || threshold >= 1) {
      setStatus(photoId, 'unavailable', 'Face search needs a calibrated SFACE_COSINE_THRESHOLD on the server.');
      return;
    }
    const providers = IMAGE_SEARCH_PROVIDERS.filter((p) => p.isConfigured());
    if (!providers.length) {
      setStatus(photoId, 'unavailable', 'No image search provider is configured (SERPER_API_KEY, SERPAPI_API_KEY or TAVILY_API_KEY).');
      return;
    }
    const monitor = db
      .prepare('SELECT full_name, username, authorization_confirmed FROM monitors WHERE user_id = ?')
      .get(userId) as { full_name: string | null; username: string | null; authorization_confirmed: number } | undefined;
    if (!monitor?.authorization_confirmed || !monitor.full_name?.trim()) {
      setStatus(photoId, 'needs_authorization', 'Save and authorize your monitoring profile so your name can be used to look for photos of you.');
      return;
    }
    const queries = buildFaceSearchQueries(monitor.full_name, monitor.username || '');

    setStatus(photoId, 'searching', 'Looking for photos of you online...');

    // 1. Candidate images from every configured provider, de-duplicated.
    const seen = new Set<string>();
    const candidates: ImageCandidate[] = [];
    const errors: string[] = [];
    for (const provider of providers) {
      for (const query of queries) {
        try {
          for (const c of await provider.search(query)) {
            if (candidates.length >= FACE_SEARCH_MAX_CANDIDATES) break;
            if (seen.has(c.imageUrl)) continue;
            seen.add(c.imageUrl);
            candidates.push(c);
          }
        } catch (error) {
          errors.push(error instanceof Error ? error.message : `${provider.name} failed.`);
        }
      }
    }
    if (!candidates.length) {
      setStatus(
        photoId,
        errors.length ? 'error' : 'done',
        errors.length ? `Image search failed: ${errors[0]}` : 'No public photos were found for your name or username.'
      );
      return;
    }

    // 2. Download candidates safely.
    const downloaded = await mapLimit(candidates, DOWNLOAD_CONCURRENCY, async (c) => ({ c, body: await downloader(c.imageUrl) }));
    const usable = downloaded.filter((d): d is { c: ImageCandidate; body: Buffer } => Boolean(d.body));
    if (!usable.length) {
      setStatus(photoId, 'done', `Found ${candidates.length} public photo(s), but none could be downloaded for comparison.`);
      return;
    }

    // 3. Compare locally, in batches.
    const reference = photo.toString('base64');
    // The vault photo may show several people: the enrolled selfie tells the
    // comparison which face in it is the account owner's.
    const enrolled = enrolledSelfieBase64(userId);
    const matches: Array<{ c: ImageCandidate; similarity: number }> = [];
    let compared = 0;
    for (let i = 0; i < usable.length; i += COMPARE_BATCH_SIZE) {
      const batch = usable.slice(i, i + COMPARE_BATCH_SIZE);
      const result = await comparator(
        reference,
        batch.map((d, j) => ({ id: String(i + j), image: d.body.toString('base64') })),
        enrolled
      );
      if (result.status !== 'ok') {
        if (compared === 0 && i + COMPARE_BATCH_SIZE >= usable.length) {
          setStatus(photoId, 'error', result.message);
          return;
        }
        continue;
      }
      for (const r of result.results) {
        const item = usable[Number(r.id)];
        if (!item) continue;
        compared++;
        if (r.bestSimilarity !== null && r.bestSimilarity >= threshold) matches.push({ c: item.c, similarity: r.bestSimilarity });
      }
    }

    // 4. Store matches (replace any earlier result for this photo).
    const now = utcNow();
    const insert = db.prepare(
      `INSERT INTO photo_face_matches (user_id, photo_id, image_url, page_url, title, source, similarity, found_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    );
    db.exec('BEGIN');
    try {
      db.prepare('DELETE FROM photo_face_matches WHERE photo_id = ? AND user_id = ?').run(photoId, userId);
      for (const m of matches.sort((a, b) => b.similarity - a.similarity)) {
        insert.run(userId, photoId, m.c.imageUrl, m.c.pageUrl, m.c.title, m.c.source, Math.round(m.similarity * 1e6) / 1e6, now);
      }
      db.exec('COMMIT');
    } catch (error) {
      db.exec('ROLLBACK');
      throw error;
    }

    const summary = matches.length
      ? `Your face was found in ${matches.length} of ${compared} public photo(s) checked.`
      : `Checked ${compared} public photo(s) found for your name; your face was not found in any of them.`;
    setStatus(photoId, 'done', summary);
    if (matches.length) {
      db.prepare('INSERT INTO notifications (user_id, body, created_at) VALUES (?, ?, ?)').run(
        userId,
        `Face search: ${summary} Open the Photo Vault to review them. A face match is not proof of identity.`,
        now
      );
    }
  } catch (error) {
    console.error('[face-search] failed:', error instanceof Error ? error.message : 'unknown error');
    try {
      setStatus(photoId, 'error', 'Face search could not be completed.');
    } catch {
      /* photo may have been deleted */
    }
  } finally {
    running.delete(photoId);
  }
}
