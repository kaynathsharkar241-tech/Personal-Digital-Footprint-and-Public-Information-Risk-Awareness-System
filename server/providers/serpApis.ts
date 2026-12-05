// Google-results ("SERP") search providers: Bright Data, Decodo, Serper,
// SerpApi and Zenserp. All five return Google organic results as JSON, so they
// share one implementation: exact-phrase queries built from the user-authorized
// monitoring profile, a result cache, telemetry, and a relevance filter that
// keeps only results that actually mention a monitored identifier.
//
// Each provider is optional and runs only when its API key is configured.
// API keys are sent in headers or request bodies, never logged, and never
// returned to the browser.
import { utcNow } from '../db.ts';
import {
  ProviderRateLimitError,
  fetchWithRetry,
  getCachedValue,
  recordProviderTelemetry,
  setCachedValue,
} from './http.ts';
import { evaluateRelevance } from './relevance.ts';
import type { Category, NormalizedFinding, OsintProvider, ProviderResult, ScanContext } from './types.ts';

export interface SerpHit {
  title: string;
  url: string;
  snippet: string;
}

interface SerpRequest {
  url: string;
  init: RequestInit;
}

interface SerpApiConfig {
  id: string;
  name: string;
  description: string;
  freeTierLimit: string;
  keyEnvVar: string;
  /** Environment variables that must all be non-empty for the provider to run. */
  requiredEnv: string[];
  minIntervalMs: number;
  buildRequest(query: string): SerpRequest;
  parse(payload: unknown): SerpHit[];
}

/** Search results are public and change slowly; a long cache saves free quota. */
export const SERP_CACHE_TTL_SECONDS = 6 * 60 * 60;
/** At most this many exact-phrase queries per provider per scan. */
export const SERP_MAX_QUERIES = 3;
const RESULTS_PER_QUERY = 10;

const SOCIAL_HOSTS = /(^|\.)(facebook|instagram|linkedin|twitter|x|tiktok|github|reddit|youtube)\.com$/i;

function env(name: string): string {
  return process.env[name]?.trim() ?? '';
}

function str(value: unknown, max: number): string {
  return typeof value === 'string' ? value.slice(0, max) : '';
}

function asArray(value: unknown): Record<string, unknown>[] {
  return Array.isArray(value) ? (value.filter((v) => v && typeof v === 'object') as Record<string, unknown>[]) : [];
}

function toHits(items: Record<string, unknown>[], urlKeys: string[], snippetKeys: string[]): SerpHit[] {
  const hits: SerpHit[] = [];
  for (const item of items) {
    const url = urlKeys.map((k) => str(item[k], 2048)).find(Boolean) ?? '';
    if (!/^https?:\/\//i.test(url)) continue;
    hits.push({
      url,
      title: str(item.title, 240) || url.slice(0, 240),
      snippet: snippetKeys.map((k) => str(item[k], 700)).find(Boolean) ?? '',
    });
  }
  return hits;
}

/** Exact-phrase queries from the authorized profile, most identifying first. */
export function buildSerpQueries(ctx: ScanContext): string[] {
  const queries = new Set<string>();
  const add = (value: string, min: number) => {
    const clean = value.trim().replace(/^@/, '').replace(/"/g, '');
    if (clean.length >= min) queries.add(`"${clean}"`);
  };
  add(ctx.fullName, 3);
  add(ctx.username, 3);
  if (ctx.email.includes('@')) add(ctx.email, 6);
  for (const term of ctx.terms) add(term, 3);
  for (const domain of ctx.domains) add(domain.replace(/^https?:\/\//i, '').replace(/\/.*$/, ''), 4);
  return Array.from(queries).slice(0, SERP_MAX_QUERIES);
}

/** Which monitored identifiers a result actually mentions (empty = not relevant). */
export function matchedIdentifiers(hit: SerpHit, ctx: ScanContext): string[] {
  const matched = new Set<string>();
  const base = evaluateRelevance(hit.title, hit.snippet, hit.url, {
    fullName: ctx.fullName,
    email: ctx.email,
    username: ctx.username.replace(/^@/, ''),
  });
  for (const type of base.matchedIdentifiers) {
    matched.add(type === 'fullName' ? 'full name' : type);
  }
  for (const term of ctx.terms) {
    const clean = term.trim();
    if (!clean) continue;
    const r = evaluateRelevance(hit.title, hit.snippet, hit.url, clean.includes('@') ? { email: clean } : { fullName: clean });
    if (r.relevance !== 'none') matched.add('additional monitored term');
  }
  for (const domain of ctx.domains) {
    const clean = domain.trim().replace(/^https?:\/\//i, '').replace(/\/.*$/, '');
    if (!clean) continue;
    if (evaluateRelevance(hit.title, hit.snippet, hit.url, { domain: clean }).relevance !== 'none') matched.add('domain');
  }
  return [...matched];
}

function categoryFor(url: string): Category {
  try {
    return SOCIAL_HOSTS.test(new URL(url).hostname) ? 'Social Profiles and Images' : 'Public Records';
  } catch {
    return 'Public Records';
  }
}

export function canonicalUrl(url: string): string {
  try {
    const u = new URL(url);
    u.hash = '';
    return u.toString().replace(/\/$/, '');
  } catch {
    return url;
  }
}

function createSerpProvider(config: SerpApiConfig): OsintProvider {
  return {
    id: config.id,
    name: config.name,
    categoryFocus: 'Public Web and Social Profiles',
    description: config.description,
    freeTierLimit: config.freeTierLimit,
    requiresKey: true,
    keyEnvVar: config.keyEnvVar,
    minIntervalMs: config.minIntervalMs,
    isConfigured: () => config.requiredEnv.every((name) => env(name) !== ''),

    async run(ctx: ScanContext): Promise<ProviderResult> {
      const started = Date.now();
      const base = {
        providerId: config.id,
        providerName: config.name,
        categoryFocus: 'Public Web and Social Profiles',
        requiresKey: true,
        keyEnvVar: config.keyEnvVar,
        freeTierLimit: config.freeTierLimit,
      };
      const finish = (
        status: ProviderResult['status'],
        message: string,
        findings: NormalizedFinding[] = [],
        cached = false
      ): ProviderResult => {
        recordProviderTelemetry({
          providerId: config.id,
          providerName: config.name,
          status,
          error: status === 'ok' ? '' : message,
        });
        return { ...base, status, findings, message, cached, latencyMs: Date.now() - started };
      };

      if (!this.isConfigured()) {
        return finish('unavailable', `${config.keyEnvVar} is not configured. No ${config.name} search was performed.`);
      }
      const queries = buildSerpQueries(ctx);
      if (!queries.length) {
        return finish('skipped', `No eligible monitoring identifiers were supplied. ${config.name} search was skipped.`);
      }

      const findings: NormalizedFinding[] = [];
      const seen = new Set<string>();
      let cached = false;
      try {
        for (const query of queries) {
          const cacheKey = `${config.id}:${query.toLowerCase()}`;
          let hits = getCachedValue<SerpHit[]>(cacheKey)?.value;
          if (hits) {
            cached = true;
            recordProviderTelemetry({ providerId: config.id, providerName: config.name, status: 'ok', cacheHit: true });
          } else {
            const request = config.buildRequest(query);
            const { response, rateLimitRemaining, rateLimitReset } = await fetchWithRetry(request.url, {
              ...request.init,
              providerId: config.id,
              minIntervalMs: config.minIntervalMs,
              timeoutMs: 20_000,
              maxRetries: 1,
            });
            if (response.status === 429 || response.status === 402) {
              throw new ProviderRateLimitError(
                `${config.name} free quota or rate limit reached (HTTP ${response.status}).`
              );
            }
            if (response.status === 401 || response.status === 403) {
              throw new Error(`${config.name} rejected the API key (HTTP ${response.status}). Check ${config.keyEnvVar}.`);
            }
            if (!response.ok) throw new Error(`${config.name} returned HTTP ${response.status}.`);
            hits = config.parse(await response.json()).slice(0, RESULTS_PER_QUERY);
            setCachedValue(cacheKey, config.id, hits, SERP_CACHE_TTL_SECONDS);
            recordProviderTelemetry({
              providerId: config.id,
              providerName: config.name,
              status: 'ok',
              madeRequest: true,
              rateLimitRemaining,
              rateLimitReset,
            });
          }

          const retrievedAt = utcNow();
          for (const hit of hits) {
            const key = canonicalUrl(hit.url);
            if (seen.has(key)) continue;
            const matched = matchedIdentifiers(hit, ctx);
            if (!matched.length) continue; // Not about a monitored identifier: discard.
            seen.add(key);
            const strong = matched.length >= 2;
            findings.push({
              title: `Public web result: ${hit.title}`,
              category: categoryFor(hit.url),
              sourceName: config.name,
              sourceUrl: hit.url,
              foundAt: retrievedAt,
              evidence: hit.snippet || `${config.name} returned this result for the exact-phrase query ${query}.`,
              explanation:
                `Detected identifiers: ${matched.join(', ')}. This result was returned by ${config.name}. ` +
                'Mentioning a monitored identifier does not prove the page refers to you; open the source and verify it before confirming.',
              confidence: strong ? 0.7 : 0.45,
              severity: 0.4,
              recencyScore: 0.5,
              risk: 'Low',
              verificationStatus: 'Unverified',
            });
          }
        }
        return finish(
          'ok',
          `${config.name} returned ${findings.length} relevant result(s) across ${queries.length} query/queries.`,
          findings,
          cached
        );
      } catch (error) {
        const status = error instanceof ProviderRateLimitError ? 'rate_limited' : 'error';
        const message = error instanceof Error ? error.message : `Unknown ${config.name} error.`;
        return finish(status, message, [], cached);
      }
    },
  };
}

// ---------------------------------------------------------------------------
// Bright Data SERP API — POST https://api.brightdata.com/request
// Body: { zone, url: <google search url with brd_json=1>, format: "raw" }
// Response: parsed Google JSON with organic[] { title, link, description }.
// ---------------------------------------------------------------------------
export const brightDataSerpProvider = createSerpProvider({
  id: 'brightdata_serp',
  name: 'Bright Data SERP API',
  description: 'Google search results through the Bright Data SERP API, using exact phrases from the authorized monitoring profile.',
  freeTierLimit: '5,000 free requests per month (shared across Bright Data products), no card required.',
  keyEnvVar: 'BRIGHTDATA_API_KEY + BRIGHTDATA_SERP_ZONE',
  requiredEnv: ['BRIGHTDATA_API_KEY', 'BRIGHTDATA_SERP_ZONE'],
  minIntervalMs: 300,
  buildRequest(query) {
    const google = new URL('https://www.google.com/search');
    google.searchParams.set('q', query);
    google.searchParams.set('num', String(RESULTS_PER_QUERY));
    google.searchParams.set('hl', 'en');
    google.searchParams.set('brd_json', '1');
    return {
      url: 'https://api.brightdata.com/request',
      init: {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${env('BRIGHTDATA_API_KEY')}`,
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({ zone: env('BRIGHTDATA_SERP_ZONE'), url: google.toString(), format: 'raw' }),
      },
    };
  },
  parse(payload) {
    const p = (payload ?? {}) as Record<string, unknown>;
    return toHits(asArray(p.organic), ['link', 'url'], ['description', 'snippet']);
  },
});

// ---------------------------------------------------------------------------
// Decodo Web Scraping API — POST https://data.decodo.com/v1/scrape
// Body: { target: "google_search", query, parse: true }
// Response: results[0].content.results.results.organic[] { url, title, desc }.
// ---------------------------------------------------------------------------
export const decodoSerpProvider = createSerpProvider({
  id: 'decodo_serp',
  name: 'Decodo Google Search',
  description: 'Google search results through the Decodo Web Scraping API, using exact phrases from the authorized monitoring profile.',
  freeTierLimit: 'Free monthly plan (up to about 5,000 requests); check the Decodo dashboard for the current allowance.',
  keyEnvVar: 'DECODO_API_KEY',
  requiredEnv: ['DECODO_API_KEY'],
  minIntervalMs: 500,
  buildRequest(query) {
    return {
      url: 'https://data.decodo.com/v1/scrape',
      init: {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${env('DECODO_API_KEY')}`,
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({ target: 'google_search', query, parse: true, locale: 'en-us' }),
      },
    };
  },
  parse(payload) {
    const p = (payload ?? {}) as Record<string, unknown>;
    const first = asArray(p.results)[0] ?? {};
    const content = (first.content ?? {}) as Record<string, unknown>;
    const outer = (content.results ?? {}) as Record<string, unknown>;
    const inner = (outer.results ?? outer) as Record<string, unknown>;
    return toHits(asArray(inner.organic), ['url', 'link'], ['desc', 'description', 'snippet']);
  },
});

// ---------------------------------------------------------------------------
// Serper — POST https://google.serper.dev/search, header X-API-KEY
// Body: { q, num }  Response: organic[] { title, link, snippet }.
// ---------------------------------------------------------------------------
export const serperProvider = createSerpProvider({
  id: 'serper',
  name: 'Serper Google Search',
  description: 'Google search results through Serper.dev, using exact phrases from the authorized monitoring profile.',
  freeTierLimit: '2,500 free queries once at sign-up, no card required; paid credits after that.',
  keyEnvVar: 'SERPER_API_KEY',
  requiredEnv: ['SERPER_API_KEY'],
  minIntervalMs: 250,
  buildRequest(query) {
    return {
      url: 'https://google.serper.dev/search',
      init: {
        method: 'POST',
        headers: { 'X-API-KEY': env('SERPER_API_KEY'), 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ q: query, num: RESULTS_PER_QUERY }),
      },
    };
  },
  parse(payload) {
    const p = (payload ?? {}) as Record<string, unknown>;
    return toHits(asArray(p.organic), ['link'], ['snippet']);
  },
});

// ---------------------------------------------------------------------------
// SerpApi — GET https://serpapi.com/search?engine=google&q=...&api_key=...
// Response: organic_results[] { title, link, snippet }.
// ---------------------------------------------------------------------------
export const serpApiProvider = createSerpProvider({
  id: 'serpapi',
  name: 'SerpApi Google Search',
  description: 'Google search results through SerpApi, using exact phrases from the authorized monitoring profile.',
  freeTierLimit: '250 free searches per month (50 per hour), no card required.',
  keyEnvVar: 'SERPAPI_API_KEY',
  requiredEnv: ['SERPAPI_API_KEY'],
  minIntervalMs: 500,
  buildRequest(query) {
    const url = new URL('https://serpapi.com/search');
    url.searchParams.set('engine', 'google');
    url.searchParams.set('q', query);
    url.searchParams.set('hl', 'en');
    url.searchParams.set('api_key', env('SERPAPI_API_KEY'));
    return { url: url.toString(), init: { method: 'GET', headers: { Accept: 'application/json' } } };
  },
  parse(payload) {
    const p = (payload ?? {}) as Record<string, unknown>;
    if (typeof p.error === 'string' && !Array.isArray(p.organic_results)) {
      // SerpApi reports "no results" as an error string; anything else is a real failure.
      if (/hasn't returned any results/i.test(p.error)) return [];
      throw new Error(`SerpApi error: ${p.error.slice(0, 200)}`);
    }
    return toHits(asArray(p.organic_results), ['link'], ['snippet']);
  },
});

// ---------------------------------------------------------------------------
// Zenserp — GET https://app.zenserp.com/api/v2/search?q=..., header apikey
// Response: organic[] { title, url, description }.
// ---------------------------------------------------------------------------
export const zenserpProvider = createSerpProvider({
  id: 'zenserp',
  name: 'Zenserp Google Search',
  description: 'Google search results through Zenserp, using exact phrases from the authorized monitoring profile.',
  freeTierLimit: '50 free searches per month, no card required.',
  keyEnvVar: 'ZENSERP_API_KEY',
  requiredEnv: ['ZENSERP_API_KEY'],
  minIntervalMs: 500,
  buildRequest(query) {
    const url = new URL('https://app.zenserp.com/api/v2/search');
    url.searchParams.set('q', query);
    url.searchParams.set('num', String(RESULTS_PER_QUERY));
    url.searchParams.set('hl', 'en');
    return { url: url.toString(), init: { method: 'GET', headers: { apikey: env('ZENSERP_API_KEY'), Accept: 'application/json' } } };
  },
  parse(payload) {
    const p = (payload ?? {}) as Record<string, unknown>;
    return toHits(asArray(p.organic), ['url', 'destination', 'link'], ['description', 'snippet']);
  },
});

// ---------------------------------------------------------------------------
// Exa — POST https://api.exa.ai/search, header x-api-key
// Body: { query, type: "auto", numResults, contents: { highlights } }
// Response: results[] { title, url, publishedDate, author, highlights[], text }.
// Exa's own index, strong at finding people, profiles and personal pages.
// ---------------------------------------------------------------------------
export const exaSearchProvider = createSerpProvider({
  id: 'exa_search',
  name: 'Exa Search',
  description: 'Web search through Exa (its own index), using exact phrases from the authorized monitoring profile.',
  freeTierLimit: 'Free monthly credit (about $10); check the Exa dashboard for the current allowance.',
  keyEnvVar: 'EXA_API_KEY',
  requiredEnv: ['EXA_API_KEY'],
  minIntervalMs: 300,
  buildRequest(query) {
    return {
      url: 'https://api.exa.ai/search',
      init: {
        method: 'POST',
        headers: { 'x-api-key': env('EXA_API_KEY'), 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({
          query,
          type: 'auto',
          numResults: RESULTS_PER_QUERY,
          contents: { highlights: { maxCharacters: 500 } },
        }),
      },
    };
  },
  parse(payload) {
    const p = (payload ?? {}) as Record<string, unknown>;
    const items = asArray(p.results).map((r) => ({
      ...r,
      snippet: Array.isArray(r.highlights)
        ? (r.highlights as unknown[]).filter((h) => typeof h === 'string').join(' … ')
        : r.text,
    }));
    return toHits(items, ['url'], ['snippet', 'text', 'summary']);
  },
});

// ---------------------------------------------------------------------------
// Linkup — POST https://api.linkup.so/v1/search, Authorization: Bearer
// Body: { q, depth: "standard", outputType: "searchResults", maxResults }
// Response: results[] { type: "text" | "image", name, url, content }.
// ---------------------------------------------------------------------------
export const linkupSearchProvider = createSerpProvider({
  id: 'linkup_search',
  name: 'Linkup Search',
  description: 'Web search through Linkup, using exact phrases from the authorized monitoring profile.',
  freeTierLimit: 'Free monthly credit (topped up each month); check the Linkup dashboard for the current allowance.',
  keyEnvVar: 'LINKUP_API_KEY',
  requiredEnv: ['LINKUP_API_KEY'],
  minIntervalMs: 300,
  buildRequest(query) {
    return {
      url: 'https://api.linkup.so/v1/search',
      init: {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${env('LINKUP_API_KEY')}`,
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({ q: query, depth: 'standard', outputType: 'searchResults', maxResults: RESULTS_PER_QUERY }),
      },
    };
  },
  parse(payload) {
    const p = (payload ?? {}) as Record<string, unknown>;
    const items = asArray(p.results)
      .filter((r) => r.type === undefined || r.type === 'text')
      .map((r) => ({ ...r, title: r.name }));
    return toHits(items, ['url'], ['content']);
  },
});

export const SERP_PROVIDERS: OsintProvider[] = [
  brightDataSerpProvider,
  decodoSerpProvider,
  serperProvider,
  serpApiProvider,
  zenserpProvider,
  exaSearchProvider,
  linkupSearchProvider,
];

export const SERP_PROVIDER_IDS = new Set(SERP_PROVIDERS.map((p) => p.id));
