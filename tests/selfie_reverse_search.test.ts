import assert from 'node:assert/strict';
import { after, before, beforeEach, describe, it } from 'node:test';
import {
  TEST_INSTANCE_DIR,
  apiFetch,
  cleanupTestInstance,
  makeValidPngBuffer,
  markBiometricVerified,
  startIsolatedServer,
} from './helpers.ts';

let baseUrl = '';
let closeServer: (() => Promise<void>) | null = null;

// SerpApi (image upload + Google Lens) is faked at the network level inside this test process.
const realFetch = globalThis.fetch;
const uploads: Array<{ apiKey: unknown; image: Blob | null; url: string }> = [];
const lensCalls: URL[] = [];
let lensReply: () => Response = () => json({ exact_matches: [] });
let uploadReply: () => Response = () => json({ message: 'Image uploaded successfully.', image_id: 'img-123' });

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

const SELFIE = makeValidPngBuffer(40, 90, 160);

async function register(email: string, verified = true) {
  const { db } = await import('../server/db.ts');
  db.prepare("DELETE FROM auth_rate_limits WHERE bucket LIKE 'auth_register_ip:%'").run();
  const res = await apiFetch(baseUrl, '/api/auth/register', {
    method: 'POST',
    body: {
      fullName: 'Selfie Tester', email, password: 'correct-horse-battery-1', biometricConsent: true,
      selfieDataUrl: `data:image/png;base64,${SELFIE.toString('base64')}`,
    },
  });
  assert.equal(res.status, 201, JSON.stringify(res.data));
  const account = res.data as { token: string; user: { id: number } };
  if (verified) {
    db.prepare("UPDATE users SET email_verified_at = '2026-01-01T00:00:00Z' WHERE id = ?").run(account.user.id);
    await markBiometricVerified(email);
  }
  return account;
}

const search = (token: string, consent: unknown = true) =>
  apiFetch(baseUrl, '/api/image-discovery/selfie-search', { method: 'POST', token, body: { consent } });

describe('Reverse image search of the enrollment selfie (SerpApi Google Lens)', () => {
  const saved = process.env.SERPAPI_API_KEY;

  before(async () => {
    const { DB_PATH } = await import('../server/db.ts');
    assert.ok(DB_PATH.startsWith(TEST_INSTANCE_DIR), 'Test must never touch live instance DB');
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const href = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      const url = new URL(href);
      if (url.hostname === 'serpapi.com' && url.pathname === '/image') {
        const form = init?.body as FormData;
        uploads.push({ apiKey: form.get('api_key'), image: form.get('image') as Blob | null, url: href });
        return uploadReply();
      }
      if (url.hostname === 'serpapi.com' && url.pathname === '/search.json') {
        lensCalls.push(url);
        return lensReply();
      }
      return realFetch(input, init);
    }) as typeof fetch;
    const srv = await startIsolatedServer(false);
    baseUrl = srv.baseUrl;
    closeServer = srv.close;
  });

  beforeEach(() => {
    process.env.SERPAPI_API_KEY = 'test-serpapi-key-SECRET';
    uploads.length = 0;
    lensCalls.length = 0;
    lensReply = () => json({ exact_matches: [] });
    uploadReply = () => json({ message: 'Image uploaded successfully.', image_id: 'img-123' });
  });

  after(async () => {
    globalThis.fetch = realFetch;
    if (saved === undefined) delete process.env.SERPAPI_API_KEY;
    else process.env.SERPAPI_API_KEY = saved;
    if (closeServer) await closeServer();
    cleanupTestInstance();
  });

  it('uploads the decrypted selfie, runs a Lens exact-match search and stores the copies', async () => {
    const { token } = await register('selfie-run@example.test');
    lensReply = () => json({
      exact_matches: [
        { position: 1, title: 'Profile of someone', link: 'https://forum.example/profile/42', source: 'forum.example', thumbnail: 'https://cdn.example/a.png' },
        { position: 2, title: 'A post', link: 'https://blog.example/post', source: 'blog.example' },
        { position: 3, title: 'Insecure', link: 'http://insecure.example/x' },
        { position: 4, title: 'Duplicate', link: 'https://forum.example/profile/42' },
      ],
      visual_matches: [{ link: 'https://someone-else.example/face', title: 'Lookalike' }],
    });

    const res = await search(token);
    assert.equal(res.status, 200, JSON.stringify(res.data));
    assert.equal((res.data as { resultCount: number }).resultCount, 2);
    assert.ok(!JSON.stringify(res.data).includes('SECRET'));

    assert.equal(uploads.length, 1);
    assert.equal(uploads[0].url, 'https://serpapi.com/image', 'the key is not put in the upload URL');
    assert.equal(uploads[0].apiKey, 'test-serpapi-key-SECRET');
    const sent = Buffer.from(await uploads[0].image!.arrayBuffer());
    assert.equal(Buffer.compare(sent, SELFIE), 0, 'the real selfie is sent, decrypted');

    assert.equal(lensCalls.length, 1);
    assert.equal(lensCalls[0].searchParams.get('engine'), 'google_lens');
    assert.equal(lensCalls[0].searchParams.get('type'), 'exact_matches');
    assert.equal(lensCalls[0].searchParams.get('image_id'), 'img-123');

    const listed = await apiFetch(baseUrl, '/api/image-discovery/results', { token });
    const data = listed.data as { results: Array<{ image_url: string; source_url: string; title: string; match_kind: string }>; runs: Array<{ status: string }> };
    const bySource = Object.fromEntries(data.results.map((r) => [r.source_url, r]));
    assert.equal(bySource['https://forum.example/profile/42'].match_kind, 'selfie_full');
    assert.equal(bySource['https://forum.example/profile/42'].image_url, 'https://cdn.example/a.png');
    assert.equal(bySource['https://blog.example/post'].image_url, 'https://blog.example/post', 'without an image, the page is the link');
    assert.ok(!data.results.some((r) => r.source_url.startsWith('http:')), 'non-HTTPS pages are dropped');
    assert.ok(!data.results.some((r) => r.source_url.includes('someone-else')), 'visually similar images are not stored');
    assert.equal(data.runs[0].status, 'completed');

    // Searching again does not duplicate results.
    assert.equal(((await search(token)).data as { resultCount: number }).resultCount, 0);
  });

  it('requires consent, verification and a configured key', async () => {
    const verified = await register('selfie-gates@example.test');
    const unverified = await register('selfie-unverified@example.test', false);
    assert.equal((await search(verified.token, false)).status, 400);
    assert.equal((await search(verified.token, 'yes')).status, 400);
    assert.equal((await search(unverified.token)).status, 403);

    delete process.env.SERPAPI_API_KEY;
    const off = await search(verified.token);
    assert.equal(off.status, 503);
    const listed = await apiFetch(baseUrl, '/api/image-discovery/results', { token: verified.token });
    assert.equal((listed.data as { selfieSearchConfigured: boolean }).selfieSearchConfigured, false);
    assert.equal(uploads.length, 0, 'refused searches never reach SerpApi');
  });

  it('limits searches to 3 per day per user and records SerpApi errors as unavailable', async () => {
    const { token } = await register('selfie-limit@example.test');
    uploadReply = () => json({ error: 'Your account has run out of searches.' }, 429);
    const limited = await search(token);
    assert.equal(limited.status, 503);
    assert.match((limited.data as { error: string }).error, /quota or rate limit/);

    uploadReply = () => { throw new TypeError('fetch failed'); };
    assert.equal((await search(token)).status, 502);
    uploadReply = () => json({ image_id: 'img-456' });
    assert.equal((await search(token)).status, 200);
    assert.equal((await search(token)).status, 429);
    assert.equal(uploads.length, 3);

    const runs = ((await apiFetch(baseUrl, '/api/image-discovery/results', { token })).data as { runs: Array<{ status: string }> }).runs;
    assert.deepEqual(runs.map((r) => r.status), ['completed', 'unavailable', 'unavailable']);
  });
});
