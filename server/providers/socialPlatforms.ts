import { utcNow } from '../db.ts';
import {
  ProviderRateLimitError,
  fetchWithRetry,
  getCachedValue,
  recordProviderTelemetry,
  setCachedValue,
} from './http.ts';
import { evaluateRelevance } from './relevance.ts';
import type { NormalizedFinding, OsintProvider, ProviderResult, ScanContext } from './types.ts';

// Public, search-engine-indexed content only. Facebook, Instagram, TikTok and LinkedIn
// forbid scraping and gate most content behind login, so this provider never fetches
// those sites: it asks a search API (Google Programmable Search, or Tavily) for pages
// on each platform that are already publicly indexed.
export interface SocialPlatform {
  id: 'facebook' | 'instagram' | 'tiktok' | 'linkedin';
  label: string;
  domain: string;
  // First path segments that are never a person's profile or post.
  nonProfilePaths: string[];
}

export const SOCIAL_PLATFORMS: SocialPlatform[] = [
  {
    id: 'facebook',
    label: 'Facebook',
    domain: 'facebook.com',
    nonProfilePaths: ['login', 'help', 'policies', 'policy', 'privacy', 'about', 'directory', 'public', 'watch', 'marketplace', 'groups', 'events', 'gaming', 'ads', 'legal', 'business', 'recover', 'r.php', 'sharer', 'plugins', 'dialog', 'tr'],
  },
  {
    id: 'instagram',
    label: 'Instagram',
    domain: 'instagram.com',
    nonProfilePaths: ['accounts', 'explore', 'about', 'legal', 'privacy', 'directory', 'developer', 'web', 'press', 'p', 'reel', 'reels', 'stories', 'tv'],
  },
  {
    id: 'tiktok',
    label: 'TikTok',
    domain: 'tiktok.com',
    nonProfilePaths: ['login', 'legal', 'about', 'explore', 'discover', 'tag', 'music', 'search', 'foryou', 'following', 'upload', 'creators', 'business', 'community-guidelines', 'safety'],
  },
  {
    id: 'linkedin',
    label: 'LinkedIn',
    domain: 'linkedin.com',
    nonProfilePaths: ['login', 'help', 'legal', 'about', 'jobs', 'learning', 'pulse', 'feed', 'signup', 'uas', 'checkpoint', 'directory', 'business', 'sales', 'top-content', 'topics'],
  },
];

export interface SocialUrlInfo {
  platform: SocialPlatform;
  /** Profile handle when the URL is clearly a profile (instagram.com/name, tiktok.com/@name, linkedin.com/in/name). */
  handle: string | null;
  kind: 'profile' | 'content';
}

/** Returns null for URLs that are not on the platform or are generic pages (login, help, directories...). */
export function classifySocialUrl(rawUrl: string): SocialUrlInfo | null {
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
  const host = url.hostname.toLowerCase();
  const platform = SOCIAL_PLATFORMS.find((p) => host === p.domain || host.endsWith(`.${p.domain}`));
  if (!platform) return null;
  const segments = url.pathname.split('/').filter(Boolean).map((s) => decodeURIComponent(s));
  if (segments.length === 0) return null;
  const first = segments[0].toLowerCase();
  if (platform.nonProfilePaths.includes(first)) return null;

  if (platform.id === 'linkedin') {
    if (first === 'in' && segments[1]) return { platform, handle: segments[1].toLowerCase(), kind: 'profile' };
    if (['company', 'school', 'posts', 'feed', 'pub'].includes(first)) {
      return { platform, handle: null, kind: 'content' };
    }
    return null;
  }
  if (platform.id === 'tiktok') {
    if (first.startsWith('@')) {
      return { platform, handle: first.slice(1), kind: segments.length === 1 ? 'profile' : 'content' };
    }
    return null;
  }
  if (platform.id === 'instagram') {
    return { platform, handle: first, kind: segments.length === 1 ? 'profile' : 'content' };
  }
  // facebook
  if (first === 'profile.php') return { platform, handle: null, kind: 'profile' };
  return { platform, handle: first, kind: segments.length === 1 ? 'profile' : 'content' };
}

export function buildSocialQueries(ctx: ScanContext, platform: SocialPlatform): string[] {
  const queries: string[] = [];
  const name = ctx.fullName.trim();
  const username = ctx.username.trim().replace(/^@/, '');
  if (name.length >= 3) queries.push(`site:${platform.domain} "${name}"`);
  if (username.length >= 3) queries.push(`site:${platform.domain} "${username}"`);
  return queries;
}

interface SearchHit {
  title: string;
  url: string;
  snippet: string;
}

function googleConfigured(): boolean {
  return Boolean(process.env.GOOGLE_API_KEY?.trim() && process.env.GOOGLE_CSE_ID?.trim());
}
function tavilyConfigured(): boolean {
  return Boolean(process.env.TAVILY_API_KEY?.trim());
}

async function searchGoogle(providerId: string, minIntervalMs: number, query: string): Promise<SearchHit[]> {
  const cacheKey = `social_google:${query.toLowerCase()}`;
  let payload = getCachedValue<{ items?: Array<{ title?: string; link?: string; snippet?: string }> }>(cacheKey)?.value;
  if (payload) {
    recordProviderTelemetry({ providerId, providerName: SOCIAL_PROVIDER_NAME, status: 'ok', cacheHit: true });
  } else {
    const url = new URL('https://www.googleapis.com/customsearch/v1');
    url.searchParams.set('key', process.env.GOOGLE_API_KEY!.trim());
    url.searchParams.set('cx', process.env.GOOGLE_CSE_ID!.trim());
    url.searchParams.set('q', query);
    url.searchParams.set('num', '10');
    const { response, rateLimitRemaining, rateLimitReset } = await fetchWithRetry(url.toString(), {
      providerId,
      minIntervalMs,
      headers: { Accept: 'application/json' },
    });
    if (response.status === 429 || response.status === 403) {
      throw new ProviderRateLimitError(`Google Programmable Search quota or rate limit reached (HTTP ${response.status}).`);
    }
    if (!response.ok) throw new Error(`Google Programmable Search returned HTTP ${response.status}.`);
    payload = (await response.json()) as typeof payload;
    setCachedValue(cacheKey, providerId, payload, 3600);
    recordProviderTelemetry({
      providerId, providerName: SOCIAL_PROVIDER_NAME, status: 'ok', madeRequest: true, rateLimitRemaining, rateLimitReset,
    });
  }
  return (payload?.items ?? []).map((i) => ({
    title: String(i.title || ''),
    url: String(i.link || ''),
    snippet: String(i.snippet || ''),
  }));
}

async function searchTavily(providerId: string, minIntervalMs: number, query: string, domain: string): Promise<SearchHit[]> {
  const cacheKey = `social_tavily:${domain}:${query.toLowerCase()}`;
  let payload = getCachedValue<{ results?: Array<{ title?: string; url?: string; content?: string }> }>(cacheKey)?.value;
  if (payload) {
    recordProviderTelemetry({ providerId, providerName: SOCIAL_PROVIDER_NAME, status: 'ok', cacheHit: true });
  } else {
    const { response, rateLimitRemaining, rateLimitReset } = await fetchWithRetry('https://api.tavily.com/search', {
      method: 'POST',
      providerId,
      minIntervalMs,
      headers: {
        Authorization: `Bearer ${process.env.TAVILY_API_KEY!.trim()}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({
        query: query.replace(/^site:\S+\s+/, ''),
        topic: 'general',
        search_depth: 'basic',
        max_results: 10,
        include_domains: [domain],
        include_answer: false,
        include_raw_content: false,
      }),
    });
    if (response.status === 401 || response.status === 403) {
      throw new Error(`Tavily authentication failed (HTTP ${response.status}). Check TAVILY_API_KEY.`);
    }
    if (response.status === 429) throw new ProviderRateLimitError('Tavily rate limit or credit limit reached.');
    if (!response.ok) throw new Error(`Tavily Search API returned HTTP ${response.status}.`);
    payload = (await response.json()) as typeof payload;
    setCachedValue(cacheKey, providerId, payload, 3600);
    recordProviderTelemetry({
      providerId, providerName: SOCIAL_PROVIDER_NAME, status: 'ok', madeRequest: true, rateLimitRemaining, rateLimitReset,
    });
  }
  return (payload?.results ?? []).map((r) => ({
    title: String(r.title || ''),
    url: String(r.url || ''),
    snippet: String(r.content || ''),
  }));
}

const SOCIAL_PROVIDER_NAME = 'Social Platform Search (Facebook, Instagram, TikTok, LinkedIn)';

export const socialPlatformSearchProvider: OsintProvider = {
  id: 'social_platform_search',
  name: SOCIAL_PROVIDER_NAME,
  categoryFocus: 'Social Profiles and Images',
  description:
    'Finds publicly indexed Facebook, Instagram, TikTok and LinkedIn pages that match the monitored name or username, using site-restricted search. It never logs in to or scrapes these platforms.',
  freeTierLimit: 'Uses your Google Programmable Search quota (up to 8 queries per scan) or Tavily credits.',
  requiresKey: true,
  keyEnvVar: 'GOOGLE_API_KEY + GOOGLE_CSE_ID (or TAVILY_API_KEY)',
  minIntervalMs: 1100,
  isConfigured: () => googleConfigured() || tavilyConfigured(),
  async run(ctx: ScanContext): Promise<ProviderResult> {
    const started = Date.now();
    const base = {
      providerId: this.id, providerName: this.name, categoryFocus: this.categoryFocus,
      requiresKey: this.requiresKey, keyEnvVar: this.keyEnvVar, freeTierLimit: this.freeTierLimit,
    };
    if (!googleConfigured() && !tavilyConfigured()) {
      const message =
        'No search engine is configured for social platforms. Set GOOGLE_API_KEY and GOOGLE_CSE_ID (or TAVILY_API_KEY). No search was performed.';
      recordProviderTelemetry({ providerId: this.id, providerName: this.name, status: 'unavailable', error: message });
      return { ...base, status: 'unavailable', findings: [], message, cached: false, latencyMs: Date.now() - started };
    }
    const plan = SOCIAL_PLATFORMS.map((p) => ({ platform: p, queries: buildSocialQueries(ctx, p) }));
    if (plan.every((p) => p.queries.length === 0)) {
      const message = 'No eligible name or username was supplied. Social platform search was skipped.';
      recordProviderTelemetry({ providerId: this.id, providerName: this.name, status: 'skipped', error: message });
      return { ...base, status: 'skipped', findings: [], message, cached: false, latencyMs: Date.now() - started };
    }

    const useGoogle = googleConfigured();
    const engine = useGoogle ? 'Google Programmable Search' : 'Tavily';
    const findings: NormalizedFinding[] = [];
    const seen = new Set<string>();
    const perPlatform: Record<string, number> = {};
    const errors: string[] = [];
    let rateLimited = false;
    let ranAny = false;

    for (const { platform, queries } of plan) {
      perPlatform[platform.label] = 0;
      for (const query of queries) {
        let hits: SearchHit[];
        try {
          hits = useGoogle
            ? await searchGoogle(this.id, this.minIntervalMs, query)
            : await searchTavily(this.id, this.minIntervalMs, query, platform.domain);
          ranAny = true;
        } catch (error) {
          if (error instanceof ProviderRateLimitError) rateLimited = true;
          errors.push(`${platform.label}: ${error instanceof Error ? error.message : 'search failed'}`);
          if (rateLimited) break;
          continue;
        }
        const retrievedAt = utcNow();
        for (const hit of hits) {
          const info = classifySocialUrl(hit.url);
          if (!info || info.platform.id !== platform.id) continue;
          const canonical = (() => {
            const u = new URL(hit.url);
            u.hash = '';
            u.search = '';
            return u.toString().replace(/\/$/, '');
          })();
          if (seen.has(canonical)) continue;

          const match = evaluateRelevance(hit.title, hit.snippet, hit.url, {
            fullName: ctx.fullName,
            username: ctx.username.replace(/^@/, ''),
          });
          const handleMatches =
            !!info.handle &&
            !!ctx.username.trim() &&
            info.handle === ctx.username.trim().replace(/^@/, '').toLowerCase();
          if (match.relevance === 'none' && !handleMatches) continue;

          seen.add(canonical);
          const strong = handleMatches || match.relevance === 'multiple_identifiers';
          const matched = new Set(match.matchedIdentifiers);
          if (handleMatches) matched.add('username (profile handle)');
          findings.push({
            title: `${platform.label} public ${info.kind}: ${hit.title || canonical}`.slice(0, 240),
            category: 'Social Profiles and Images',
            sourceName: `${platform.label} (via ${engine})`,
            sourceUrl: canonical,
            foundAt: retrievedAt,
            evidence: (hit.snippet || `${platform.label} page returned for ${query}`).slice(0, 700),
            explanation:
              `A publicly indexed ${platform.label} page matched your ${Array.from(matched).join(' and ')}. ` +
              'A matching name or handle does not prove the page is yours or about you; open it and confirm, then mark it Verified Match or False Positive.',
            confidence: handleMatches ? 0.7 : strong ? 0.6 : 0.42,
            severity: info.kind === 'profile' ? 0.5 : 0.4,
            recencyScore: 0.5,
            risk: strong ? 'Medium' : 'Low',
            verificationStatus: 'Unverified',
          });
          perPlatform[platform.label] += 1;
        }
      }
      if (rateLimited) break;
    }

    const summary = Object.entries(perPlatform).map(([k, v]) => `${k} ${v}`).join(', ');
    if (!ranAny) {
      const message = `Social platform search failed: ${errors.slice(0, 2).join(' | ') || 'no query completed'}`;
      const status = rateLimited ? 'rate_limited' : 'error';
      recordProviderTelemetry({ providerId: this.id, providerName: this.name, status, error: message });
      return { ...base, status, findings: [], message, cached: false, latencyMs: Date.now() - started };
    }
    recordProviderTelemetry({ providerId: this.id, providerName: this.name, status: 'ok' });
    return {
      ...base,
      status: 'ok',
      findings,
      message:
        `Searched public ${engine} results for Facebook, Instagram, TikTok and LinkedIn: ${summary}.` +
        (errors.length ? ` Partial: ${errors.length} query/queries failed.` : ''),
      cached: false,
      latencyMs: Date.now() - started,
    };
  },
};
