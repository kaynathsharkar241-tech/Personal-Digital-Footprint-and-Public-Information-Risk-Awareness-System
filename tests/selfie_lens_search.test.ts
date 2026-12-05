// Unit tests for the SerpApi Google Lens selfie search client. The network and
// the Python image shrinker are faked; no real API or image tool is used.
import { cleanupTestInstance } from './helpers.ts';
import assert from 'node:assert/strict';
import { after, afterEach, before, describe, it } from 'node:test';

type Mod = typeof import('../server/selfieLensSearch.ts');
let lens: Mod;
const realFetch = globalThis.fetch;
const savedKey = process.env.SERPAPI_API_KEY;

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

describe('SerpApi Google Lens selfie search client', () => {
  before(async () => {
    lens = await import('../server/selfieLensSearch.ts');
  });

  afterEach(() => {
    globalThis.fetch = realFetch;
    lens.setImageShrinkerForTests();
    process.env.SERPAPI_API_KEY = 'serpapi-SECRET';
  });

  after(() => {
    globalThis.fetch = realFetch;
    if (savedKey === undefined) delete process.env.SERPAPI_API_KEY;
    else process.env.SERPAPI_API_KEY = savedKey;
    cleanupTestInstance();
  });

  it('keeps only HTTPS exact matches, once per page', () => {
    const parsed = lens.parseLensExactMatches({
      exact_matches: [
        { title: 'A', link: 'https://a.example/p', source: 'a.example', thumbnail: 'https://cdn.example/a.jpg' },
        { title: 'A again', link: 'https://a.example/p' },
        { title: 'Insecure', link: 'http://b.example' },
        null,
        'text',
      ],
      visual_matches: [{ link: 'https://lookalike.example' }],
    });
    assert.deepEqual(parsed, [{ imageUrl: 'https://cdn.example/a.jpg', sourceUrl: 'https://a.example/p', title: 'A', source: 'a.example' }]);
    assert.deepEqual(lens.parseLensExactMatches({}), []);
  });

  it('shrinks large selfies before upload and never puts the key in the upload URL', async () => {
    process.env.SERPAPI_API_KEY = 'serpapi-SECRET';
    let shrinkCalls = 0;
    lens.setImageShrinkerForTests(async () => {
      shrinkCalls++;
      return Buffer.alloc(1000, 1);
    });
    const seen: string[] = [];
    let uploadedSize = 0;
    globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input);
      seen.push(url);
      if (url === 'https://serpapi.com/image') {
        const form = init?.body as FormData;
        assert.equal(form.get('api_key'), 'serpapi-SECRET');
        uploadedSize = ((form.get('image') as Blob).size);
        return json({ image_id: 'abc' });
      }
      return json({ exact_matches: [{ title: 'Copy', link: 'https://copy.example/1' }] });
    }) as typeof fetch;

    const matches = await lens.searchSelfieWithLens(Buffer.alloc(900_000, 7), 'image/jpeg');
    assert.equal(shrinkCalls, 1);
    assert.equal(uploadedSize, 1000, 'the shrunk image is uploaded');
    assert.equal(matches.length, 1);
    assert.equal(seen[0], 'https://serpapi.com/image');
    const lensUrl = new URL(seen[1]);
    assert.equal(lensUrl.searchParams.get('type'), 'exact_matches');
    assert.equal(lensUrl.searchParams.get('image_id'), 'abc');
  });

  it('reports quota and bad keys as typed errors, and "no results" as empty', async () => {
    process.env.SERPAPI_API_KEY = 'serpapi-SECRET';
    globalThis.fetch = (async () => json({ error: 'out of searches' }, 429)) as typeof fetch;
    await assert.rejects(lens.searchSelfieWithLens(Buffer.alloc(100), 'image/png'), lens.LensQuotaError);

    globalThis.fetch = (async () => json({ error: 'Invalid API key' }, 401)) as typeof fetch;
    await assert.rejects(lens.searchSelfieWithLens(Buffer.alloc(100), 'image/png'), lens.LensKeyError);

    globalThis.fetch = (async (input: string | URL | Request) =>
      String(input).endsWith('/image')
        ? json({ image_id: 'x' })
        : json({ error: "Google Lens hasn't returned any results for this query." })) as typeof fetch;
    assert.deepEqual(await lens.searchSelfieWithLens(Buffer.alloc(100), 'image/png'), []);

    delete process.env.SERPAPI_API_KEY;
    assert.equal(lens.isSelfieLensSearchConfigured(), false);
    await assert.rejects(lens.searchSelfieWithLens(Buffer.alloc(100), 'image/png'), lens.LensKeyError);
  });

  it('fails clearly when the selfie cannot be shrunk below 500 KB', async () => {
    process.env.SERPAPI_API_KEY = 'serpapi-SECRET';
    lens.setImageShrinkerForTests(async () => null);
    globalThis.fetch = (async () => {
      throw new Error('must not upload');
    }) as typeof fetch;
    await assert.rejects(lens.searchSelfieWithLens(Buffer.alloc(900_000), 'image/jpeg'), /500 KB/);
  });
});
