// Reverse image search of the enrollment selfie with SerpApi's Google Lens API.
//
// 1. The selfie is shrunk to fit SerpApi's 500 KB upload limit (locally, with
//    python-ai/shrink_image_cli.py).
// 2. It is uploaded to SerpApi's Image API (free), which returns an image_id
//    valid for 10 minutes.
// 3. A Google Lens "exact matches" search with that image_id returns public
//    pages that show copies of the photo (1 SerpApi search credit).
//
// Only exact matches are used: they are copies of this picture, not other
// photos of the person and not lookalikes. SerpApi keeps uploaded images for
// up to 30 days, which the user is told before consenting.
import path from 'node:path';
import { spawn } from 'node:child_process';

export const SERPAPI_UPLOAD_LIMIT_BYTES = 480_000; // SerpApi accepts up to 500 KB.

export interface LensMatch {
  imageUrl: string;
  sourceUrl: string;
  title: string;
  source: string;
}

export class LensQuotaError extends Error {}
export class LensKeyError extends Error {}

export type ImageShrinker = (image: Buffer) => Promise<Buffer | null>;

/** Shrinks an image with the local Python helper. Returns null on failure. */
export const pythonImageShrinker: ImageShrinker = (image) =>
  new Promise((resolve) => {
    let output = '';
    let settled = false;
    const done = (value: Buffer | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(value);
    };
    const python = process.env.FACE_PYTHON_PATH || path.resolve('.venv-face/bin/python');
    const child = spawn(python, [path.resolve('python-ai/shrink_image_cli.py')], { stdio: ['pipe', 'pipe', 'pipe'] });
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      done(null);
    }, 30_000);
    child.stdout.on('data', (chunk) => {
      output += chunk.toString();
      if (output.length > 2_000_000) {
        child.kill('SIGKILL');
        done(null);
      }
    });
    child.stderr.on('data', () => {
      /* diagnostics only */
    });
    child.on('error', () => done(null));
    child.stdin.on('error', () => done(null));
    child.on('close', () => {
      try {
        const parsed = JSON.parse(output) as { status?: string; image?: string };
        if (parsed.status === 'ok' && typeof parsed.image === 'string') {
          const data = Buffer.from(parsed.image, 'base64');
          done(data.length > 0 && data.length <= SERPAPI_UPLOAD_LIMIT_BYTES ? data : null);
          return;
        }
      } catch {
        /* fall through */
      }
      done(null);
    });
    child.stdin.end(JSON.stringify({ image: image.toString('base64'), maxBytes: SERPAPI_UPLOAD_LIMIT_BYTES }));
  });

let shrinker: ImageShrinker = pythonImageShrinker;

/** Test hook: replace the Python image shrinker. */
export function setImageShrinkerForTests(fn?: ImageShrinker) {
  shrinker = fn ?? pythonImageShrinker;
}

export function isSelfieLensSearchConfigured(): boolean {
  return Boolean(process.env.SERPAPI_API_KEY?.trim());
}

function isHttps(value: unknown): value is string {
  return typeof value === 'string' && /^https:\/\//i.test(value) && value.length <= 2000;
}

function checkStatus(status: number, step: string) {
  if (status === 429 || status === 402) throw new LensQuotaError(`SerpApi ${step}: free quota or rate limit reached (HTTP ${status}).`);
  if (status === 401 || status === 403) throw new LensKeyError(`SerpApi ${step}: API key rejected (HTTP ${status}).`);
  if (status < 200 || status >= 300) throw new Error(`SerpApi ${step} returned HTTP ${status}.`);
}

/** Parse Google Lens exact matches into page/image links (HTTPS only). */
export function parseLensExactMatches(payload: unknown): LensMatch[] {
  const p = (payload ?? {}) as Record<string, unknown>;
  const items = Array.isArray(p.exact_matches) ? p.exact_matches : [];
  const out: LensMatch[] = [];
  const seen = new Set<string>();
  for (const raw of items) {
    if (!raw || typeof raw !== 'object') continue;
    const item = raw as Record<string, unknown>;
    const page = item.link;
    if (!isHttps(page) || seen.has(page)) continue;
    seen.add(page);
    const image = [item.image, item.original, item.thumbnail].find(isHttps) ?? page;
    out.push({
      imageUrl: image,
      sourceUrl: page,
      title: typeof item.title === 'string' ? item.title.slice(0, 220) : '',
      source: typeof item.source === 'string' ? item.source.slice(0, 120) : '',
    });
  }
  return out;
}

/** Upload the selfie to SerpApi and return Google Lens exact matches. */
export async function searchSelfieWithLens(selfie: Buffer, mime: string): Promise<LensMatch[]> {
  const apiKey = process.env.SERPAPI_API_KEY?.trim();
  if (!apiKey) throw new LensKeyError('SERPAPI_API_KEY is not configured.');

  let upload = selfie;
  let uploadMime = mime || 'image/jpeg';
  if (upload.length > SERPAPI_UPLOAD_LIMIT_BYTES || !['image/jpeg', 'image/png', 'image/webp'].includes(uploadMime)) {
    const smaller = await shrinker(selfie);
    if (!smaller) throw new Error('The selfie could not be reduced below SerpApi’s 500 KB upload limit.');
    upload = smaller;
    uploadMime = 'image/jpeg';
  }

  // 1. Upload (free). The key goes in the form body, not the URL.
  const form = new FormData();
  form.append('image', new Blob([upload], { type: uploadMime }), uploadMime === 'image/png' ? 'selfie.png' : 'selfie.jpg');
  form.append('api_key', apiKey);
  const uploadRes = await fetch('https://serpapi.com/image', { method: 'POST', body: form, signal: AbortSignal.timeout(30_000) });
  checkStatus(uploadRes.status, 'image upload');
  const uploaded = (await uploadRes.json().catch(() => ({}))) as { image_id?: unknown; error?: unknown };
  if (typeof uploaded.image_id !== 'string' || !uploaded.image_id) {
    throw new Error('SerpApi image upload did not return an image ID.');
  }

  // 2. Google Lens exact matches (1 search credit).
  const url = new URL('https://serpapi.com/search.json');
  url.searchParams.set('engine', 'google_lens');
  url.searchParams.set('type', 'exact_matches');
  url.searchParams.set('image_id', uploaded.image_id);
  url.searchParams.set('hl', 'en');
  url.searchParams.set('api_key', apiKey);
  const lensRes = await fetch(url, { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(45_000) });
  checkStatus(lensRes.status, 'Google Lens search');
  const lens = (await lensRes.json().catch(() => ({}))) as Record<string, unknown>;
  if (typeof lens.error === 'string' && !Array.isArray(lens.exact_matches)) {
    if (/hasn't returned any results|no results/i.test(lens.error)) return [];
    throw new Error('SerpApi Google Lens returned an error.');
  }
  return parseLensExactMatches(lens);
}
