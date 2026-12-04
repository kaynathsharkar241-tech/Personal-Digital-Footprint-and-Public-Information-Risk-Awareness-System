import assert from 'node:assert/strict';
import { after, before, beforeEach, describe, it } from 'node:test';
import {
  TEST_INSTANCE_DIR,
  apiFetch,
  cleanupTestInstance,
  makeValidPngDataUrl,
  markBiometricVerified,
  startIsolatedServer,
} from './helpers.ts';

let baseUrl = '';
let closeServer: (() => Promise<void>) | null = null;

// Google Programmable Search is replaced by a fake inside this test process.
// Requests to the local test server go through the real fetch.
const realFetch = globalThis.fetch;
const googleRequests: URL[] = [];
let googleResponse: () => Response = () => new Response('{}', { status: 200 });

function installGoogleFake() {
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
    if (url.hostname === 'www.googleapis.com') {
      googleRequests.push(url);
      return googleResponse();
    }
    return realFetch(input, init);
  }) as typeof fetch;
}

const googleItems = (items: unknown[]) => () =>
  new Response(JSON.stringify({ items }), { status: 200, headers: { 'Content-Type': 'application/json' } });

async function register(email: string) {
  const { db } = await import('../server/db.ts');
  db.prepare("DELETE FROM auth_rate_limits WHERE bucket LIKE 'auth_register_ip:%'").run();
  const res = await apiFetch(baseUrl, '/api/auth/register', {
    method: 'POST',
    body: {
      fullName: 'Asset Tester',
      email,
      password: 'correct-horse-battery-1',
      biometricConsent: true,
      selfieDataUrl: makeValidPngDataUrl(),
    },
  });
  assert.equal(res.status, 201, JSON.stringify(res.data));
  return res.data as { token: string; user: { id: number } };
}

async function registerVerified(email: string) {
  const { db } = await import('../server/db.ts');
  const account = await register(email);
  db.prepare("UPDATE users SET email_verified_at = '2026-01-01T00:00:00Z' WHERE id = ?").run(account.user.id);
  await markBiometricVerified(email);
  return account;
}

async function addAsset(token: string, type: string, value: string) {
  return apiFetch(baseUrl, '/api/identity-assets', { method: 'POST', token, body: { type, value, authorized: true } });
}

function runDiscovery(token: string, assetIds: unknown, authorized: unknown = true) {
  return apiFetch(baseUrl, '/api/image-discovery/run', { method: 'POST', token, body: { assetIds, authorized } });
}

describe('Identity Manager and public image discovery', () => {
  const saved = { key: process.env.GOOGLE_API_KEY, cx: process.env.GOOGLE_CSE_ID };

  before(async () => {
    const { DB_PATH } = await import('../server/db.ts');
    assert.ok(DB_PATH.startsWith(TEST_INSTANCE_DIR), 'Test must never touch live instance DB');
    installGoogleFake();
    const srv = await startIsolatedServer(false);
    baseUrl = srv.baseUrl;
    closeServer = srv.close;
  });

  beforeEach(() => {
    process.env.GOOGLE_API_KEY = 'test-google-key-SECRET';
    process.env.GOOGLE_CSE_ID = 'test-engine-id';
    googleRequests.length = 0;
    googleResponse = googleItems([]);
  });

  after(async () => {
    globalThis.fetch = realFetch;
    for (const [envName, value] of [['GOOGLE_API_KEY', saved.key], ['GOOGLE_CSE_ID', saved.cx]] as const) {
      if (value === undefined) delete process.env[envName];
      else process.env[envName] = value;
    }
    if (closeServer) await closeServer();
    cleanupTestInstance();
  });

  it('saves, validates, de-duplicates, lists and deletes identifiers per user', async () => {
    const a = await register('assets-a@example.test');
    const b = await register('assets-b@example.test');

    const noAuth = await apiFetch(baseUrl, '/api/identity-assets', {
      method: 'POST', token: a.token, body: { type: 'email', value: 'me@example.test' },
    });
    assert.equal(noAuth.status, 400, 'authorization checkbox is required');

    for (const [type, value] of [
      ['email', 'not-an-email'], ['phone', '12-34'], ['domain', 'not a domain'],
      ['social_profile', 'http://insecure.example/me'], ['passport', 'X123'], ['username', 'x'],
    ]) {
      assert.equal((await addAsset(a.token, type, value)).status, 400, `${type}=${value}`);
    }

    const email = await addAsset(a.token, 'email', 'Me@Example.test');
    assert.equal(email.status, 201);
    const emailId = (email.data as { asset: { id: number } }).asset.id;
    assert.equal((await addAsset(a.token, 'email', 'me@example.TEST')).status, 409, 'case-insensitive duplicate');
    assert.equal((await addAsset(b.token, 'email', 'me@example.test')).status, 201, 'other users may save the same value');
    assert.equal((await addAsset(a.token, 'phone', '+1 (555) 010-9999')).status, 201);

    const list = await apiFetch(baseUrl, '/api/identity-assets', { token: a.token });
    const assets = (list.data as { assets: Array<{ type: string; value: string }> }).assets;
    assert.deepEqual(assets.map((x) => x.type).sort(), ['email', 'phone']);
    assert.ok(assets.some((x) => x.value === 'Me@Example.test'), 'display value is kept as typed');

    assert.equal((await apiFetch(baseUrl, `/api/identity-assets/${emailId}`, { method: 'DELETE', token: b.token })).status, 404);
    assert.equal((await apiFetch(baseUrl, '/api/identity-assets/abc', { method: 'DELETE', token: a.token })).status, 400);
    assert.equal((await apiFetch(baseUrl, `/api/identity-assets/${emailId}`, { method: 'DELETE', token: a.token })).status, 200);
    assert.equal((await apiFetch(baseUrl, `/api/identity-assets/${emailId}`, { method: 'DELETE', token: a.token })).status, 404);
  });

  it('stores domains as bare lowercase hostnames, so URL forms are duplicates', async () => {
    const { token } = await register('assets-domain@example.test');
    const saved = await addAsset(token, 'domain', 'https://Example.com/about');
    assert.equal(saved.status, 201);
    assert.equal((saved.data as { asset: { value: string } }).asset.value, 'example.com');
    assert.equal((await addAsset(token, 'domain', 'EXAMPLE.com')).status, 409);
    assert.equal((await addAsset(token, 'domain', 'http://example.com')).status, 409);
  });

  it('caps each account at 50 identifiers', async () => {
    const { token } = await register('assets-cap@example.test');
    for (let i = 0; i < 50; i++) assert.equal((await addAsset(token, 'username', `handle${i}`)).status, 201);
    assert.equal((await addAsset(token, 'username', 'handle50')).status, 429);
  });

  it('refuses image discovery without consent, verification, configuration or valid identifiers', async () => {
    const unverified = await register('disc-unverified@example.test');
    const ua = (await addAsset(unverified.token, 'full_name', 'Una Verified')).data as { asset: { id: number } };
    assert.equal((await runDiscovery(unverified.token, [ua.asset.id], false)).status, 400, 'per-search consent');
    assert.equal((await runDiscovery(unverified.token, [ua.asset.id])).status, 403, 'needs email + biometric verification');

    const owner = await registerVerified('disc-owner@example.test');
    const intruder = await registerVerified('disc-intruder@example.test');
    const ownerAsset = ((await addAsset(owner.token, 'full_name', 'Owner Person')).data as { asset: { id: number } }).asset.id;

    delete process.env.GOOGLE_API_KEY;
    const unconfigured = await runDiscovery(owner.token, [ownerAsset]);
    assert.equal(unconfigured.status, 503);
    assert.ok(!JSON.stringify(unconfigured.data).includes('GOOGLE'), 'no configuration details are exposed');
    process.env.GOOGLE_API_KEY = 'test-google-key-SECRET';

    assert.equal((await runDiscovery(owner.token, [])).status, 400);
    assert.equal((await runDiscovery(owner.token, ['abc'])).status, 400);
    assert.equal((await runDiscovery(intruder.token, [ownerAsset])).status, 403, 'cannot search another user\'s identifiers');
    assert.equal(googleRequests.length, 0, 'no refused request reached Google');
  });

  it('searches Google with quoted identifiers, stores only HTTPS results, and reports the run as completed', async () => {
    const a = await registerVerified('disc-run-a@example.test');
    const b = await registerVerified('disc-run-b@example.test');
    const idName = ((await addAsset(a.token, 'full_name', 'Ada "The Count" Lovelace')).data as { asset: { id: number } }).asset.id;
    const idUser = ((await addAsset(a.token, 'username', 'ada_l')).data as { asset: { id: number } }).asset.id;

    googleResponse = googleItems([
      { title: 'Good', link: 'https://img.example/a.jpg', snippet: 's', image: { contextLink: 'https://site.example/a', thumbnailLink: 'https://thumb.example/a' } },
      { title: 'Insecure image', link: 'http://img.example/b.jpg', image: { contextLink: 'https://site.example/b' } },
      { title: 'Script source', link: 'https://img.example/c.jpg', image: { contextLink: 'javascript:alert(1)' } },
      { title: 'Bad thumb', link: 'https://img.example/d.jpg', image: { contextLink: 'https://site.example/d', thumbnailLink: 'data:image/png;base64,AA' } },
    ]);

    const run = await runDiscovery(a.token, [idUser, idName]);
    assert.equal(run.status, 200, JSON.stringify(run.data));
    assert.equal((run.data as { resultCount: number }).resultCount, 2);
    assert.ok(!JSON.stringify(run.data).includes('SECRET'), 'API key is never returned');

    assert.equal(googleRequests.length, 1);
    const sent = googleRequests[0];
    assert.equal(sent.searchParams.get('searchType'), 'image');
    assert.equal(sent.searchParams.get('q'), '"Ada  The Count  Lovelace" OR "ada_l"');

    const listed = await apiFetch(baseUrl, '/api/image-discovery/results', { token: a.token });
    const data = listed.data as {
      results: Array<{ image_url: string; thumbnail_url: string }>;
      runs: Array<{ status: string; result_count: number; message: string }>;
    };
    assert.deepEqual(data.results.map((r) => r.image_url).sort(), ['https://img.example/a.jpg', 'https://img.example/d.jpg']);
    assert.equal(data.results.find((r) => r.image_url.endsWith('d.jpg'))?.thumbnail_url, '', 'non-HTTPS thumbnail dropped');
    assert.equal(data.runs.length, 1);
    assert.equal(data.runs[0].status, 'completed', 'a successful search is shown as completed');
    assert.equal(data.runs[0].result_count, 2);
    assert.doesNotMatch(data.runs[0].message, /could not be completed/);

    const other = await apiFetch(baseUrl, '/api/image-discovery/results', { token: b.token });
    assert.deepEqual((other.data as { results: unknown[] }).results, [], 'results are private to the account');
  });

  it('links each image result to the identifier that matched it', async () => {
    const { token } = await registerVerified('disc-link@example.test');
    const idName = ((await addAsset(token, 'full_name', 'Grace Hopper')).data as { asset: { id: number } }).asset.id;
    const idUser = ((await addAsset(token, 'username', 'ghopper')).data as { asset: { id: number } }).asset.id;
    googleResponse = googleItems([
      { title: 'Portrait of Grace Hopper', link: 'https://img.example/g1.jpg', image: { contextLink: 'https://site.example/g1' } },
      { title: 'Avatar', link: 'https://img.example/g2.jpg', image: { contextLink: 'https://social.example/GHopper' } },
      { title: 'Unrelated', link: 'https://img.example/g3.jpg', image: { contextLink: 'https://site.example/g3' } },
    ]);
    assert.equal((await runDiscovery(token, [idName, idUser])).status, 200);

    const listed = await apiFetch(baseUrl, '/api/image-discovery/results', { token });
    const byUrl = Object.fromEntries((listed.data as { results: Array<{ image_url: string; asset_id: number | null; identifier_value: string | null }> })
      .results.map((r) => [r.image_url, r]));
    assert.equal(byUrl['https://img.example/g1.jpg'].asset_id, idName, 'matched by title');
    assert.equal(byUrl['https://img.example/g1.jpg'].identifier_value, 'Grace Hopper');
    assert.equal(byUrl['https://img.example/g2.jpg'].asset_id, idUser, 'matched by page URL, case-insensitively');
    assert.equal(byUrl['https://img.example/g3.jpg'].asset_id, null, 'no guess when nothing matches');

    // With a single identifier searched, every result belongs to it.
    googleResponse = googleItems([{ title: 'Unrelated 2', link: 'https://img.example/g4.jpg', image: { contextLink: 'https://site.example/g4' } }]);
    assert.equal((await runDiscovery(token, [idUser])).status, 200);
    const again = await apiFetch(baseUrl, '/api/image-discovery/results', { token });
    const g4 = (again.data as { results: Array<{ image_url: string; asset_id: number | null }> }).results.find((r) => r.image_url.endsWith('g4.jpg'));
    assert.equal(g4?.asset_id, idUser);
  });

  it('limits image discovery to 3 searches per hour and reports Google quota errors', async () => {
    const { token } = await registerVerified('disc-limit@example.test');
    const id = ((await addAsset(token, 'username', 'limit_user')).data as { asset: { id: number } }).asset.id;

    googleResponse = () => new Response('{}', { status: 429 });
    const quota = await runDiscovery(token, [id]);
    assert.equal(quota.status, 503);
    assert.equal((quota.data as { providerStatus: string }).providerStatus, 'rate_limited');

    googleResponse = googleItems([]);
    assert.equal((await runDiscovery(token, [id])).status, 200);
    assert.equal((await runDiscovery(token, [id])).status, 200);
    const blocked = await runDiscovery(token, [id]);
    assert.equal(blocked.status, 429);
    assert.equal(googleRequests.length, 3);

    const history = await apiFetch(baseUrl, '/api/image-discovery/results', { token });
    const runs = (history.data as { runs: Array<{ status: string; message: string }> }).runs;
    assert.deepEqual(runs.map((r) => r.status), ['completed', 'completed', 'unavailable'], 'newest first; the failed search is kept');
    assert.match(runs[2].message, /could not be completed/);
    assert.ok(!JSON.stringify(history.data).includes('HTTP 429'), 'internal failure detail is not shown');
  });

  it('records searches that fail with a Google error or a network failure', async () => {
    const { token } = await registerVerified('disc-failures@example.test');
    const id = ((await addAsset(token, 'username', 'failure_user')).data as { asset: { id: number } }).asset.id;

    googleResponse = () => new Response('oops', { status: 500 });
    assert.equal((await runDiscovery(token, [id])).status, 502);
    googleResponse = () => { throw new TypeError('fetch failed'); };
    assert.equal((await runDiscovery(token, [id])).status, 502);

    const history = await apiFetch(baseUrl, '/api/image-discovery/results', { token });
    const runs = (history.data as { runs: Array<{ status: string }> }).runs;
    assert.deepEqual(runs.map((r) => r.status), ['unavailable', 'unavailable']);
  });
});
