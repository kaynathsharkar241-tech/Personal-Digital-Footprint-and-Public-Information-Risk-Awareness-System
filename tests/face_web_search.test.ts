// Tests for Photo Vault face search. The network and the Python face engine
// are replaced with fakes, so no real API, download or model is used.
import { cleanupTestInstance, TEST_INSTANCE_DIR } from './helpers.ts';
import assert from 'node:assert/strict';
import { after, before, beforeEach, describe, it } from 'node:test';

type Mod = typeof import('../server/faceWebSearch.ts');
let fws: Mod;
let db: typeof import('../server/db.ts')['db'];

const ENV = ['SERPER_API_KEY', 'SERPAPI_API_KEY', 'TAVILY_API_KEY', 'SFACE_COSINE_THRESHOLD'] as const;
const savedEnv: Record<string, string | undefined> = {};
const realFetch = globalThis.fetch;
let fetchCalls: string[] = [];
let fetchResponder: (url: string, init: RequestInit) => { status: number; json: unknown } = () => ({ status: 404, json: {} });

function installFakeFetch() {
  globalThis.fetch = (async (input: string | URL | Request, init: RequestInit = {}) => {
    const url = String(input);
    fetchCalls.push(url);
    const { status, json } = fetchResponder(url, init);
    return new Response(JSON.stringify(json), { status, headers: { 'Content-Type': 'application/json' } });
  }) as typeof fetch;
}

let userCounter = 0;
function createUserWithPhoto(opts: { authorized?: boolean; fullName?: string; username?: string } = {}) {
  userCounter += 1;
  const now = '2026-12-04T00:00:00Z';
  const user = db
    .prepare('INSERT INTO users (name, email, password_hash, email_verified_at, created_at) VALUES (?, ?, ?, ?, ?)')
    .run('Test User', `face-search-${userCounter}@example.test`, 'x', now, now);
  const userId = Number(user.lastInsertRowid);
  db.prepare(
    'INSERT INTO monitors (user_id, full_name, username, authorization_confirmed, authorization_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)'
  ).run(userId, opts.fullName ?? `Rahim Uddin ${userCounter}`, opts.username ?? `rahim_u${userCounter}`, opts.authorized === false ? 0 : 1, now, now);
  const photo = db
    .prepare(
      `INSERT INTO monitoring_photos (user_id, encrypted_image, iv, auth_tag, mime, sha256, label, status, match_result, created_at)
       VALUES (?, ?, ?, ?, 'image/jpeg', 'hash', 'Test', 'verified', 'match', ?)`
    )
    .run(userId, Buffer.from('enc'), Buffer.from('iv'), Buffer.from('tag'), now);
  return { userId, photoId: Number(photo.lastInsertRowid) };
}

function photoRow(photoId: number) {
  return db.prepare('SELECT face_search_status, face_search_message FROM monitoring_photos WHERE id = ?').get(photoId) as {
    face_search_status: string;
    face_search_message: string;
  };
}

function matchRows(photoId: number) {
  return (db.prepare('SELECT image_url, page_url, similarity FROM photo_face_matches WHERE photo_id = ? ORDER BY similarity DESC').all(photoId) as Array<{
    image_url: string;
    page_url: string;
    similarity: number;
  }>).map((r) => ({ ...r }));
}

describe('Photo Vault face search', () => {
  before(async () => {
    for (const name of ENV) savedEnv[name] = process.env[name];
    const dbMod = await import('../server/db.ts');
    assert.ok(dbMod.DB_PATH.startsWith(TEST_INSTANCE_DIR), 'Test must never touch the live database');
    db = dbMod.db;
    fws = await import('../server/faceWebSearch.ts');
    installFakeFetch();
  });

  beforeEach(() => {
    for (const name of ENV) delete process.env[name];
    process.env.SFACE_COSINE_THRESHOLD = '0.363';
    fetchCalls = [];
    fetchResponder = () => ({ status: 404, json: {} });
    fws.setFaceSearchDependenciesForTests({});
  });

  after(() => {
    globalThis.fetch = realFetch;
    fws.setFaceSearchDependenciesForTests({});
    for (const name of ENV) {
      if (savedEnv[name] === undefined) delete process.env[name];
      else process.env[name] = savedEnv[name];
    }
    cleanupTestInstance();
  });

  it('allows downloads only from public internet addresses', () => {
    for (const address of ['8.8.8.8', '1.1.1.1', '142.250.72.14', '2606:4700:4700::1111']) {
      assert.equal(fws.isPublicAddress(address), true, address);
    }
    for (const address of [
      '127.0.0.1', '10.0.0.5', '172.16.3.4', '172.31.255.255', '192.168.1.1', '169.254.169.254',
      '100.64.0.1', '0.0.0.0', '224.0.0.1', '::1', '::', 'fd00::1', 'fe80::1', '::ffff:127.0.0.1',
      '::ffff:10.0.0.1', 'not-an-ip',
    ]) {
      assert.equal(fws.isPublicAddress(address), false, address);
    }
  });

  it('refuses unsafe download addresses without connecting', async () => {
    for (const url of [
      'http://127.0.0.1/a.jpg', 'http://169.254.169.254/latest/meta-data', 'http://[::1]/a.jpg',
      'http://localhost/a.jpg', 'file:///etc/passwd', 'ftp://example.com/a.jpg',
      'http://user:pass@example.com/a.jpg', 'http://example.com:8080/a.jpg', 'not a url',
    ]) {
      assert.equal(await fws.safeDownloadImage(url), null, url);
    }
  });

  it('builds name and username queries, skipping duplicates', () => {
    assert.deepEqual(fws.buildFaceSearchQueries('Rahim Uddin', '@rahim.u'), ['"Rahim Uddin"', '"rahim.u"']);
    assert.deepEqual(fws.buildFaceSearchQueries('rahim', 'rahim'), ['"rahim"']);
    assert.deepEqual(fws.buildFaceSearchQueries('', ''), []);
  });

  it('reads image results from Serper, SerpApi and Tavily', async () => {
    process.env.SERPER_API_KEY = 'serper-SECRET';
    process.env.SERPAPI_API_KEY = 'serpapi-SECRET';
    process.env.TAVILY_API_KEY = 'tavily-SECRET';
    fetchResponder = (url, init) => {
      const host = new URL(url).hostname;
      if (host === 'google.serper.dev') {
        assert.equal(new URL(url).pathname, '/images');
        assert.equal((init.headers as Record<string, string>)['X-API-KEY'], 'serper-SECRET');
        return { status: 200, json: { images: [{ title: 'A', imageUrl: 'https://img.example/a.jpg', link: 'https://page.example/a', source: 'page.example' }, { imageUrl: 'javascript:x' }] } };
      }
      if (host === 'serpapi.com') {
        assert.equal(new URL(url).searchParams.get('engine'), 'google_images');
        return { status: 200, json: { images_results: [{ title: 'B', original: 'https://img.example/b.jpg', link: 'https://page.example/b', source: 'Example' }] } };
      }
      if (host === 'api.tavily.com') {
        assert.equal(JSON.parse(String(init.body)).include_images, true);
        return { status: 200, json: { images: ['https://img.example/c.jpg'], results: [{ url: 'https://page.example/d', title: 'D', images: ['https://img.example/d.jpg'] }] } };
      }
      return { status: 404, json: {} };
    };
    const serper = await fws.serperImageSearch.search('"Serper Test"');
    assert.deepEqual(serper, [{ imageUrl: 'https://img.example/a.jpg', pageUrl: 'https://page.example/a', title: 'A', source: 'page.example' }]);
    const serpapi = await fws.serpApiImageSearch.search('"SerpApi Test"');
    assert.equal(serpapi[0].imageUrl, 'https://img.example/b.jpg');
    assert.equal(serpapi[0].pageUrl, 'https://page.example/b');
    const tavily = await fws.tavilyImageSearch.search('"Tavily Test"');
    assert.deepEqual(tavily.map((c) => [c.imageUrl, c.pageUrl]), [
      ['https://img.example/d.jpg', 'https://page.example/d'],
      ['https://img.example/c.jpg', 'https://img.example/c.jpg'],
    ]);
  });

  it('finds the face, stores only matches above the threshold, and notifies the user', async () => {
    process.env.SERPER_API_KEY = 'serper-SECRET';
    const { userId, photoId } = createUserWithPhoto();
    fetchResponder = () => ({
      status: 200,
      json: {
        images: [
          { title: 'Match', imageUrl: 'https://img.example/match.jpg', link: 'https://news.example/story' },
          { title: 'Other person', imageUrl: 'https://img.example/other.jpg', link: 'https://other.example' },
          { title: 'Broken', imageUrl: 'https://img.example/broken.jpg', link: 'https://broken.example' },
        ],
      },
    });
    const downloaded: string[] = [];
    let referenceSeen = '';
    fws.setFaceSearchDependenciesForTests({
      downloader: async (url) => {
        downloaded.push(url);
        return url.includes('broken') ? null : Buffer.from(url);
      },
      comparator: async (reference, candidates) => {
        referenceSeen = reference;
        return {
          status: 'ok',
          results: candidates.map((c) => {
            const url = Buffer.from(c.image, 'base64').toString();
            return { id: c.id, faces: 1, bestSimilarity: url.includes('match') ? 0.72 : 0.1 };
          }),
        };
      },
    });

    await fws.runFaceWebSearch(userId, photoId, Buffer.from('vault-photo'));

    assert.equal(referenceSeen, Buffer.from('vault-photo').toString('base64'), 'the vault photo is the face searched for');
    assert.equal(downloaded.length, 3);
    const row = photoRow(photoId);
    assert.equal(row.face_search_status, 'done', row.face_search_message);
    assert.match(row.face_search_message, /found in 1 of 2/);
    assert.deepEqual(matchRows(photoId), [{ image_url: 'https://img.example/match.jpg', page_url: 'https://news.example/story', similarity: 0.72 }]);
    const note = db.prepare('SELECT body FROM notifications WHERE user_id = ?').get(userId) as { body: string } | undefined;
    assert.match(note?.body ?? '', /Face search/);
    assert.ok(fetchCalls.every((u) => !u.includes('vault-photo')), 'the vault photo is never sent to the search provider');
  });

  it('does not search without an authorized monitoring profile, a provider key or a threshold', async () => {
    let compared = false;
    fws.setFaceSearchDependenciesForTests({
      comparator: async () => {
        compared = true;
        return { status: 'ok', results: [] };
      },
      downloader: async () => Buffer.from('x'),
    });

    const noKey = createUserWithPhoto();
    await fws.runFaceWebSearch(noKey.userId, noKey.photoId, Buffer.from('p'));
    assert.equal(photoRow(noKey.photoId).face_search_status, 'unavailable');

    process.env.SERPER_API_KEY = 'serper-SECRET';
    const unauthorized = createUserWithPhoto({ authorized: false });
    await fws.runFaceWebSearch(unauthorized.userId, unauthorized.photoId, Buffer.from('p'));
    assert.equal(photoRow(unauthorized.photoId).face_search_status, 'needs_authorization');

    delete process.env.SFACE_COSINE_THRESHOLD;
    const noThreshold = createUserWithPhoto();
    await fws.runFaceWebSearch(noThreshold.userId, noThreshold.photoId, Buffer.from('p'));
    assert.equal(photoRow(noThreshold.photoId).face_search_status, 'unavailable');

    assert.equal(compared, false);
    assert.equal(fetchCalls.length, 0, 'no search request was sent');
  });

  it('reports an image search failure instead of crashing', async () => {
    process.env.SERPAPI_API_KEY = 'serpapi-SECRET';
    fetchResponder = () => ({ status: 429, json: { error: 'out of searches' } });
    const { userId, photoId } = createUserWithPhoto();
    await fws.runFaceWebSearch(userId, photoId, Buffer.from('p'));
    const row = photoRow(photoId);
    assert.equal(row.face_search_status, 'error');
    assert.match(row.face_search_message, /rate limit/i);
    assert.ok(!row.face_search_message.includes('SECRET'));
  });

  it('records "none found" when no face matches', async () => {
    process.env.SERPER_API_KEY = 'serper-SECRET';
    fetchResponder = () => ({ status: 200, json: { images: [{ imageUrl: 'https://img.example/x.jpg', link: 'https://x.example' }] } });
    fws.setFaceSearchDependenciesForTests({
      downloader: async () => Buffer.from('img'),
      comparator: async (_r, c) => ({ status: 'ok', results: c.map((x) => ({ id: x.id, faces: 0, bestSimilarity: null })) }),
    });
    const { userId, photoId } = createUserWithPhoto();
    await fws.runFaceWebSearch(userId, photoId, Buffer.from('p'));
    assert.equal(photoRow(photoId).face_search_status, 'done');
    assert.match(photoRow(photoId).face_search_message, /not found/);
    assert.equal(matchRows(photoId).length, 0);
  });

  it('deletes stored matches when the vault photo is deleted', async () => {
    const { userId, photoId } = createUserWithPhoto();
    db.prepare(
      "INSERT INTO photo_face_matches (user_id, photo_id, image_url, page_url, similarity, found_at) VALUES (?, ?, 'https://a', 'https://b', 0.5, 'now')"
    ).run(userId, photoId);
    db.prepare('DELETE FROM monitoring_photos WHERE id = ?').run(photoId);
    assert.equal(matchRows(photoId).length, 0);
  });
});
