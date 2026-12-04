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

// Google Cloud Vision is faked at the network level inside this test process.
const realFetch = globalThis.fetch;
const visionCalls: Array<{ url: string; headers: Headers; body: any }> = [];
let visionReply: () => Response = () => visionJson({});

function visionJson(webDetection: unknown) {
  return new Response(JSON.stringify({ responses: [{ webDetection }] }), { status: 200, headers: { 'Content-Type': 'application/json' } });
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

describe('Reverse image search of the enrollment selfie (Google Cloud Vision)', () => {
  const saved = { vision: process.env.GOOGLE_VISION_API_KEY, google: process.env.GOOGLE_API_KEY };

  before(async () => {
    const { DB_PATH } = await import('../server/db.ts');
    assert.ok(DB_PATH.startsWith(TEST_INSTANCE_DIR), 'Test must never touch live instance DB');
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const href = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (new URL(href).hostname === 'vision.googleapis.com') {
        visionCalls.push({ url: href, headers: new Headers(init?.headers), body: JSON.parse(String(init?.body)) });
        return visionReply();
      }
      return realFetch(input, init);
    }) as typeof fetch;
    const srv = await startIsolatedServer(false);
    baseUrl = srv.baseUrl;
    closeServer = srv.close;
  });

  beforeEach(() => {
    process.env.GOOGLE_VISION_API_KEY = 'test-vision-key-SECRET';
    delete process.env.GOOGLE_API_KEY;
    visionCalls.length = 0;
    visionReply = () => visionJson({});
  });

  after(async () => {
    globalThis.fetch = realFetch;
    for (const [name, value] of [['GOOGLE_VISION_API_KEY', saved.vision], ['GOOGLE_API_KEY', saved.google]] as const) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    if (closeServer) await closeServer();
    cleanupTestInstance();
  });

  it('sends the decrypted selfie to Vision web detection and stores exact and edited copies', async () => {
    const { token } = await register('selfie-run@example.test');
    visionReply = () => visionJson({
      pagesWithMatchingImages: [
        { url: 'https://forum.example/profile/42', pageTitle: 'Profile of <b>someone</b> &amp; friends', fullMatchingImages: [{ url: 'https://cdn.example/a.png' }] },
        { url: 'https://blog.example/post', pageTitle: 'A post', partialMatchingImages: [{ url: 'https://cdn.example/b-cropped.png' }] },
        { url: 'http://insecure.example/x', fullMatchingImages: [{ url: 'https://cdn.example/x.png' }] },
        { url: 'https://nopic.example/' },
      ],
      fullMatchingImages: [{ url: 'https://cdn.example/a.png' }, { url: 'https://mirror.example/a.png' }],
      visuallySimilarImages: [{ url: 'https://someone-else.example/face.jpg' }],
    });

    const res = await search(token);
    assert.equal(res.status, 200, JSON.stringify(res.data));
    assert.equal((res.data as { resultCount: number }).resultCount, 3);
    assert.ok(!JSON.stringify(res.data).includes('SECRET'));

    assert.equal(visionCalls.length, 1);
    const call = visionCalls[0];
    assert.equal(call.url, 'https://vision.googleapis.com/v1/images:annotate', 'the key is never put in the URL');
    assert.equal(call.headers.get('x-goog-api-key'), 'test-vision-key-SECRET');
    assert.deepEqual(call.body.requests[0].features, [{ type: 'WEB_DETECTION', maxResults: 30 }]);
    assert.equal(Buffer.compare(Buffer.from(call.body.requests[0].image.content, 'base64'), SELFIE), 0, 'the real selfie is sent, decrypted');

    const listed = await apiFetch(baseUrl, '/api/image-discovery/results', { token });
    const data = listed.data as { results: Array<{ image_url: string; source_url: string; title: string; match_kind: string }>; runs: Array<{ status: string }> };
    const bySource = Object.fromEntries(data.results.map((r) => [r.source_url, r]));
    assert.equal(bySource['https://forum.example/profile/42'].match_kind, 'selfie_full');
    assert.equal(bySource['https://forum.example/profile/42'].title, 'Profile of someone & friends', 'HTML is stripped from page titles');
    assert.equal(bySource['https://blog.example/post'].match_kind, 'selfie_partial');
    assert.equal(bySource['https://mirror.example/a.png'].match_kind, 'selfie_full', 'a copy with no page is kept, linking to the image');
    assert.ok(!data.results.some((r) => r.source_url.startsWith('http:')), 'non-HTTPS pages are dropped');
    assert.ok(!data.results.some((r) => r.image_url.includes('someone-else')), 'visually similar images are not stored');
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

    delete process.env.GOOGLE_VISION_API_KEY;
    const off = await search(verified.token);
    assert.equal(off.status, 503);
    const listed = await apiFetch(baseUrl, '/api/image-discovery/results', { token: verified.token });
    assert.equal((listed.data as { selfieSearchConfigured: boolean }).selfieSearchConfigured, false);

    process.env.GOOGLE_API_KEY = 'shared-google-key';
    assert.equal((await search(verified.token)).status, 200, 'falls back to GOOGLE_API_KEY');
    assert.equal(visionCalls.at(-1)!.headers.get('x-goog-api-key'), 'shared-google-key');
    assert.equal(visionCalls.length, 1, 'refused searches never reach Google');
  });

  it('limits searches to 3 per day per user and records Vision errors as unavailable', async () => {
    const { token } = await register('selfie-limit@example.test');
    visionReply = () => new Response(JSON.stringify({ error: { code: 403, message: 'Cloud Vision API has not been used in project 123' } }), { status: 403 });
    const denied = await search(token);
    assert.equal(denied.status, 503);
    assert.match((denied.data as { error: string }).error, /Vision API is enabled/);
    assert.ok(!JSON.stringify(denied.data).includes('project 123'), 'raw provider text stays in the log');

    visionReply = () => { throw new TypeError('fetch failed'); };
    assert.equal((await search(token)).status, 502);
    visionReply = () => visionJson({});
    assert.equal((await search(token)).status, 200);
    assert.equal((await search(token)).status, 429);
    assert.equal(visionCalls.length, 3);

    const runs = ((await apiFetch(baseUrl, '/api/image-discovery/results', { token })).data as { runs: Array<{ status: string }> }).runs;
    assert.deepEqual(runs.map((r) => r.status), ['completed', 'unavailable', 'unavailable']);
  });
});
