// Tests for the Google-results ("SERP") providers: Bright Data, Decodo, Serper,
// SerpApi and Zenserp. Network calls are replaced by a fake fetch, so these
// tests never contact a real API and need no real keys.
import { cleanupTestInstance, TEST_INSTANCE_DIR } from './helpers.ts';
import assert from 'node:assert/strict';
import { after, before, beforeEach, describe, it } from 'node:test';

type Serp = typeof import('../server/providers/serpApis.ts');
let serp: Serp;

const ENV_NAMES = [
  'BRIGHTDATA_API_KEY',
  'BRIGHTDATA_SERP_ZONE',
  'DECODO_API_KEY',
  'SERPER_API_KEY',
  'SERPAPI_API_KEY',
  'ZENSERP_API_KEY',
  'EXA_API_KEY',
  'LINKUP_API_KEY',
] as const;
const savedEnv: Record<string, string | undefined> = {};
const realFetch = globalThis.fetch;

interface Captured {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: unknown;
}
let requests: Captured[] = [];
let responder: (req: Captured) => { status: number; json: unknown } = () => ({ status: 404, json: {} });

function installFakeFetch() {
  globalThis.fetch = (async (input: string | URL | Request, init: RequestInit = {}) => {
    const headers: Record<string, string> = {};
    new Headers(init.headers).forEach((v, k) => {
      headers[k.toLowerCase()] = v;
    });
    const req: Captured = {
      url: String(input),
      method: (init.method || 'GET').toUpperCase(),
      headers,
      body: typeof init.body === 'string' ? JSON.parse(init.body) : undefined,
    };
    requests.push(req);
    const { status, json } = responder(req);
    return new Response(JSON.stringify(json), { status, headers: { 'Content-Type': 'application/json' } });
  }) as typeof fetch;
}

let ctxCounter = 0;
/** A fresh name per test so cached results from one test never leak into another. */
function makeCtx(overrides: Partial<import('../server/providers/types.ts').ScanContext> = {}) {
  ctxCounter += 1;
  return {
    userId: 1,
    email: `rahim${ctxCounter}@example.org`,
    fullName: `Rahim Uddin${ctxCounter}`,
    username: `@rahim_u${ctxCounter}`,
    terms: [],
    domains: [],
    authorizedAt: '2026-12-01T00:00:00Z',
    ...overrides,
  };
}

/** Organic results in a generic shape; each provider test maps them to its own JSON. */
function sampleOrganic(name: string, username: string) {
  return [
    { title: `${name} - LinkedIn`, url: 'https://www.linkedin.com/in/rahim-uddin', snippet: `${name} works at NSU. Handle ${username} on LinkedIn` },
    { title: `About ${name}`, url: 'https://blog.example.com/about', snippet: `A page about ${name}.` },
    { title: 'Unrelated cooking recipe', url: 'https://food.example.com/recipe', snippet: 'Nothing about the person.' },
  ];
}

describe('Web search providers (Bright Data, Decodo, Serper, SerpApi, Zenserp, Exa, Linkup)', () => {
  before(async () => {
    for (const name of ENV_NAMES) savedEnv[name] = process.env[name];
    const { DB_PATH } = await import('../server/db.ts');
    assert.ok(DB_PATH.startsWith(TEST_INSTANCE_DIR), 'Test must never touch the live database');
    serp = await import('../server/providers/serpApis.ts');
    installFakeFetch();
  });

  beforeEach(() => {
    for (const name of ENV_NAMES) delete process.env[name];
    requests = [];
    responder = () => ({ status: 404, json: {} });
  });

  after(() => {
    globalThis.fetch = realFetch;
    for (const name of ENV_NAMES) {
      if (savedEnv[name] === undefined) delete process.env[name];
      else process.env[name] = savedEnv[name];
    }
    cleanupTestInstance();
  });

  it('builds at most three exact-phrase queries, most identifying first', () => {
    const queries = serp.buildSerpQueries(
      makeCtx({ fullName: 'Rahim Uddin', username: '@rahim.u', email: 'r@example.org', terms: ['NSU CSE'] })
    );
    assert.deepEqual(queries, ['"Rahim Uddin"', '"rahim.u"', '"r@example.org"']);
    assert.deepEqual(serp.buildSerpQueries(makeCtx({ fullName: '', username: '', email: '', terms: [] })), []);
    assert.equal(serp.buildSerpQueries(makeCtx({ fullName: 'He said "hi"' }))[0], '"He said hi"', 'quotes are stripped');
  });

  it('is unavailable and makes no request when its key is missing', async () => {
    for (const provider of serp.SERP_PROVIDERS) {
      assert.equal(provider.isConfigured(), false, provider.id);
      const result = await provider.run(makeCtx());
      assert.equal(result.status, 'unavailable', provider.id);
      assert.equal(result.findings.length, 0);
    }
    process.env.BRIGHTDATA_API_KEY = 'only-the-key';
    assert.equal(serp.brightDataSerpProvider.isConfigured(), false, 'Bright Data also needs the zone name');
    assert.equal(requests.length, 0);
  });

  const cases: Array<{
    provider: () => import('../server/providers/types.ts').OsintProvider;
    env: Record<string, string>;
    host: string;
    wrap: (organic: ReturnType<typeof sampleOrganic>) => unknown;
    checkRequest: (req: Captured, query: string) => void;
  }> = [
    {
      provider: () => serp.brightDataSerpProvider,
      env: { BRIGHTDATA_API_KEY: 'bd-SECRET', BRIGHTDATA_SERP_ZONE: 'serp_api1' },
      host: 'api.brightdata.com',
      wrap: (o) => ({ organic: o.map((r) => ({ title: r.title, link: r.url, description: r.snippet })) }),
      checkRequest(req, query) {
        assert.equal(req.method, 'POST');
        assert.equal(req.url, 'https://api.brightdata.com/request');
        assert.equal(req.headers.authorization, 'Bearer bd-SECRET');
        const body = req.body as { zone: string; url: string; format: string };
        assert.equal(body.zone, 'serp_api1');
        assert.equal(body.format, 'raw');
        const google = new URL(body.url);
        assert.equal(google.hostname, 'www.google.com');
        assert.equal(google.searchParams.get('q'), query);
        assert.equal(google.searchParams.get('brd_json'), '1');
      },
    },
    {
      provider: () => serp.decodoSerpProvider,
      env: { DECODO_API_KEY: 'decodo-SECRET' },
      host: 'data.decodo.com',
      wrap: (o) => ({
        results: [{ content: { results: { results: { organic: o.map((r) => ({ title: r.title, url: r.url, desc: r.snippet })) } } } }],
      }),
      checkRequest(req, query) {
        assert.equal(req.method, 'POST');
        assert.equal(req.url, 'https://data.decodo.com/v1/scrape');
        assert.equal(req.headers.authorization, 'Bearer decodo-SECRET');
        const body = req.body as { target: string; query: string; parse: boolean };
        assert.equal(body.target, 'google_search');
        assert.equal(body.query, query);
        assert.equal(body.parse, true);
      },
    },
    {
      provider: () => serp.serperProvider,
      env: { SERPER_API_KEY: 'serper-SECRET' },
      host: 'google.serper.dev',
      wrap: (o) => ({ organic: o.map((r) => ({ title: r.title, link: r.url, snippet: r.snippet })) }),
      checkRequest(req, query) {
        assert.equal(req.method, 'POST');
        assert.equal(req.url, 'https://google.serper.dev/search');
        assert.equal(req.headers['x-api-key'], 'serper-SECRET');
        assert.equal((req.body as { q: string }).q, query);
      },
    },
    {
      provider: () => serp.serpApiProvider,
      env: { SERPAPI_API_KEY: 'serpapi-SECRET' },
      host: 'serpapi.com',
      wrap: (o) => ({ organic_results: o.map((r) => ({ title: r.title, link: r.url, snippet: r.snippet })) }),
      checkRequest(req, query) {
        assert.equal(req.method, 'GET');
        const url = new URL(req.url);
        assert.equal(url.origin + url.pathname, 'https://serpapi.com/search');
        assert.equal(url.searchParams.get('engine'), 'google');
        assert.equal(url.searchParams.get('q'), query);
        assert.equal(url.searchParams.get('api_key'), 'serpapi-SECRET');
      },
    },
    {
      provider: () => serp.zenserpProvider,
      env: { ZENSERP_API_KEY: 'zen-SECRET' },
      host: 'app.zenserp.com',
      wrap: (o) => ({ organic: o.map((r) => ({ title: r.title, url: r.url, description: r.snippet })) }),
      checkRequest(req, query) {
        assert.equal(req.method, 'GET');
        const url = new URL(req.url);
        assert.equal(url.origin + url.pathname, 'https://app.zenserp.com/api/v2/search');
        assert.equal(url.searchParams.get('q'), query);
        assert.equal(req.headers.apikey, 'zen-SECRET');
        assert.equal(url.searchParams.get('apikey'), null, 'key is sent as a header, not in the URL');
      },
    },
    {
      provider: () => serp.exaSearchProvider,
      env: { EXA_API_KEY: 'exa-SECRET' },
      host: 'api.exa.ai',
      wrap: (o) => ({ results: o.map((r) => ({ title: r.title, url: r.url, highlights: [r.snippet] })) }),
      checkRequest(req, query) {
        assert.equal(req.method, 'POST');
        assert.equal(req.url, 'https://api.exa.ai/search');
        assert.equal(req.headers['x-api-key'], 'exa-SECRET');
        assert.equal((req.body as { query: string }).query, query);
      },
    },
    {
      provider: () => serp.linkupSearchProvider,
      env: { LINKUP_API_KEY: 'linkup-SECRET' },
      host: 'api.linkup.so',
      wrap: (o) => ({
        results: [
          ...o.map((r) => ({ type: 'text', name: r.title, url: r.url, content: r.snippet })),
          { type: 'image', name: 'image only', url: 'https://img.example/x.jpg' },
        ],
      }),
      checkRequest(req, query) {
        assert.equal(req.method, 'POST');
        assert.equal(req.url, 'https://api.linkup.so/v1/search');
        assert.equal(req.headers.authorization, 'Bearer linkup-SECRET');
        const body = req.body as { q: string; outputType: string };
        assert.equal(body.q, query);
        assert.equal(body.outputType, 'searchResults');
      },
    },
  ];

  for (const c of cases) {
    it(`${c.host}: sends the documented request and keeps only relevant results`, async () => {
      Object.assign(process.env, c.env);
      const ctx = makeCtx({ email: '', terms: [] });
      const username = ctx.username.replace(/^@/, '');
      responder = (req) =>
        new URL(req.url).hostname === c.host
          ? { status: 200, json: c.wrap(sampleOrganic(ctx.fullName, username)) }
          : { status: 404, json: {} };

      const provider = c.provider();
      assert.equal(provider.isConfigured(), true);
      const result = await provider.run(ctx);

      assert.equal(result.status, 'ok', result.message);
      assert.equal(requests.length, 2, 'one query each for full name and username');
      c.checkRequest(requests[0], `"${ctx.fullName}"`);
      c.checkRequest(requests[1], `"${username}"`);

      const urls = result.findings.map((f) => f.sourceUrl);
      assert.deepEqual(urls, ['https://www.linkedin.com/in/rahim-uddin', 'https://blog.example.com/about']);
      assert.ok(!urls.includes('https://food.example.com/recipe'), 'irrelevant result is discarded');

      const linkedin = result.findings[0];
      assert.equal(linkedin.category, 'Social Profiles and Images');
      assert.equal(linkedin.confidence, 0.7, 'name + username match scores higher');
      assert.equal(result.findings[1].category, 'Public Records');
      assert.equal(result.findings[1].confidence, 0.45, 'single-identifier match scores lower');
      for (const f of result.findings) {
        assert.equal(f.verificationStatus, 'Unverified');
        assert.equal(f.sourceName, provider.name);
        assert.ok(!JSON.stringify(f).includes('SECRET'), 'API key never appears in findings');
      }
      assert.ok(!result.message.includes('SECRET'));
    });
  }

  it('uses the cache instead of spending quota on a repeat scan', async () => {
    process.env.SERPER_API_KEY = 'serper-SECRET';
    const ctx = makeCtx({ username: '', email: '' });
    responder = () => ({
      status: 200,
      json: { organic: [{ title: ctx.fullName, link: 'https://example.com/a', snippet: ctx.fullName }] },
    });
    const first = await serp.serperProvider.run(ctx);
    assert.equal(first.findings.length, 1);
    assert.equal(requests.length, 1);
    const second = await serp.serperProvider.run(ctx);
    assert.equal(requests.length, 1, 'no new request');
    assert.equal(second.cached, true);
    assert.equal(second.findings.length, 1);
  });

  it('reports quota exhaustion as rate_limited and a bad key as an error', async () => {
    process.env.SERPAPI_API_KEY = 'serpapi-SECRET';
    responder = () => ({ status: 429, json: { error: 'Your account has run out of searches.' } });
    const limited = await serp.serpApiProvider.run(makeCtx());
    assert.equal(limited.status, 'rate_limited');
    assert.equal(limited.findings.length, 0);

    process.env.ZENSERP_API_KEY = 'zen-SECRET';
    responder = () => ({ status: 401, json: { error: 'invalid key' } });
    const badKey = await serp.zenserpProvider.run(makeCtx());
    assert.equal(badKey.status, 'error');
    assert.match(badKey.message, /ZENSERP_API_KEY/);
    assert.ok(!badKey.message.includes('zen-SECRET'), 'the key itself is never echoed');
  });

  it('treats a SerpApi "no results" reply as an empty success, not a failure', async () => {
    process.env.SERPAPI_API_KEY = 'serpapi-SECRET';
    responder = () => ({ status: 200, json: { error: "Google hasn't returned any results for this query." } });
    const result = await serp.serpApiProvider.run(makeCtx({ username: '', email: '' }));
    assert.equal(result.status, 'ok');
    assert.equal(result.findings.length, 0);
  });

  it('ignores malformed results instead of crashing', async () => {
    process.env.BRIGHTDATA_API_KEY = 'bd-SECRET';
    process.env.BRIGHTDATA_SERP_ZONE = 'serp_api1';
    const ctx = makeCtx({ username: '', email: '' });
    responder = () => ({
      status: 200,
      json: { organic: [null, 'text', { title: ctx.fullName, link: 'javascript:alert(1)' }, { title: ctx.fullName }] },
    });
    const result = await serp.brightDataSerpProvider.run(ctx);
    assert.equal(result.status, 'ok');
    assert.equal(result.findings.length, 0);
  });

  it('is registered in the scanner, and a page found by several providers is recorded once', async () => {
    const { OSINT_PROVIDERS, runOsintScan } = await import('../server/providers/registry.ts');
    const ids = OSINT_PROVIDERS.map((p) => p.id);
    for (const id of ['brightdata_serp', 'decodo_serp', 'serper', 'serpapi', 'zenserp', 'exa_search', 'linkup_search']) {
      assert.ok(ids.includes(id), `${id} is registered`);
    }

    process.env.SERPER_API_KEY = 'serper-SECRET';
    process.env.ZENSERP_API_KEY = 'zen-SECRET';
    const ctx = makeCtx({ username: '', email: '' });
    const page = { title: ctx.fullName, snippet: `Profile of ${ctx.fullName}` };
    responder = (req) => {
      const host = new URL(req.url).hostname;
      if (host === 'google.serper.dev') return { status: 200, json: { organic: [{ ...page, link: 'https://example.com/profile' }] } };
      if (host === 'app.zenserp.com') {
        return { status: 200, json: { organic: [{ title: page.title, description: page.snippet, url: 'https://example.com/profile#top' }] } };
      }
      return { status: 404, json: {} }; // every other provider: no data
    };

    const outcome = await runOsintScan(ctx);
    const serperResult = outcome.providerResults.find((r) => r.providerId === 'serper');
    const zenResult = outcome.providerResults.find((r) => r.providerId === 'zenserp');
    assert.equal(serperResult?.findings.length, 1);
    assert.equal(zenResult?.findings.length, 1);
    const profileFindings = outcome.findings.filter((f) => f.sourceUrl.startsWith('https://example.com/profile'));
    assert.equal(profileFindings.length, 1, 'the same page from two providers is recorded once');
  });
});
