// Cross-provider de-duplication of web-page findings.
//
// Several search providers (Tavily, Google, Serper, Exa, Linkup, ...) often
// return the same page, or the same news story republished on several sites.
// Without this step the user would see one story many times. Each page is kept
// once, and the providers that also found it are named in its explanation.
import type { NormalizedFinding } from './types.ts';

/** Providers whose findings are ordinary web pages (one finding = one page). */
export const WEB_PAGE_PROVIDER_IDS = new Set([
  'tavily_search',
  'google_custom_search',
  'social_platform_search',
  'brave_search',
  'brightdata_serp',
  'decodo_serp',
  'serper',
  'serpapi',
  'zenserp',
  'exa_search',
  'linkup_search',
]);

const TRACKING_PARAMS = /^(utm_[a-z_]+|fbclid|gclid|gclsrc|dclid|msclkid|mc_cid|mc_eid|igshid|ref|ref_src|ref_url|source|s_cid|cmpid|ocid|_ga|_gl|yclid|spm|share|si)$/i;

/**
 * One address per page: lower-case host without www./m./mobile./amp., no
 * tracking parameters, no fragment, no trailing slash or AMP suffix.
 * Returns '' for anything that is not an http(s) URL.
 */
export function canonicalPageUrl(raw: string): string {
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    return '';
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return '';
  const host = u.hostname.toLowerCase().replace(/^(www\d?|m|mobile|amp)\./, '');
  const params = [...u.searchParams.entries()]
    .filter(([key]) => !TRACKING_PARAMS.test(key))
    .sort(([a], [b]) => a.localeCompare(b));
  const query = params.length ? `?${new URLSearchParams(params).toString()}` : '';
  let pathname = u.pathname.replace(/\/amp\/?$/i, '/').replace(/\/index\.html?$/i, '/');
  pathname = pathname.length > 1 ? pathname.replace(/\/+$/, '') : '';
  return `${host}${pathname}${query}`;
}

/**
 * A key for news headlines, so the same story republished under the same
 * headline on different sites counts once. Only long, sentence-like titles
 * are used: short titles such as "Rahim Uddin - LinkedIn" can belong to
 * different people and must never be merged.
 */
export function newsTitleKey(title: string, category: string): string {
  if (category === 'Social Profiles and Images') return '';
  const cleaned = title
    .replace(/^public web result:\s*/i, '')
    // Drop a trailing " - Site Name" / " | Site Name" / " — Site" suffix.
    .replace(/\s+[-|–—:]\s+[^-|–—:]{1,40}$/u, '')
    .normalize('NFKC')
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s]/gu, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  const words = cleaned.split(' ').filter(Boolean);
  if (words.length < 6 || cleaned.length < 35) return '';
  return cleaned;
}

export interface ProviderFindings {
  providerId: string;
  providerName: string;
  findings: NormalizedFinding[];
}

/**
 * Merge findings from all providers. Web-page findings are kept once per page
 * and once per news headline; the first provider (in registry order) wins and
 * the others are listed in "Also found by". Other findings pass through.
 */
export function dedupeFindings(groups: ProviderFindings[]): NormalizedFinding[] {
  const out: NormalizedFinding[] = [];
  const byUrl = new Map<string, { finding: NormalizedFinding; also: Set<string> }>();
  const byTitle = new Map<string, { finding: NormalizedFinding; also: Set<string> }>();
  const kept: Array<{ finding: NormalizedFinding; also: Set<string> }> = [];

  for (const group of groups) {
    const isWeb = WEB_PAGE_PROVIDER_IDS.has(group.providerId);
    for (const finding of group.findings) {
      if (!isWeb) {
        out.push(finding);
        continue;
      }
      const urlKey = canonicalPageUrl(finding.sourceUrl);
      const titleKey = newsTitleKey(finding.title, finding.category);
      const existing = (urlKey && byUrl.get(urlKey)) || (titleKey && byTitle.get(titleKey)) || null;
      if (existing) {
        if (existing.finding.sourceName !== group.providerName) existing.also.add(group.providerName);
        // A copy with a stronger match (e.g. name AND username) raises confidence.
        if (finding.confidence > existing.finding.confidence) existing.finding.confidence = finding.confidence;
        if (urlKey && !byUrl.has(urlKey)) byUrl.set(urlKey, existing);
        continue;
      }
      const entry = { finding: { ...finding, dedupeKey: urlKey || undefined }, also: new Set<string>() };
      if (urlKey) byUrl.set(urlKey, entry);
      if (titleKey) byTitle.set(titleKey, entry);
      kept.push(entry);
      out.push(entry.finding);
    }
  }

  for (const entry of kept) {
    if (entry.also.size) {
      entry.finding.explanation = `${entry.finding.explanation} Also found by: ${[...entry.also].join(', ')}.`;
    }
  }
  return out;
}
