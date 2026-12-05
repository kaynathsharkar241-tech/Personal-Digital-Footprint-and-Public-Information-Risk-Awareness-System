// Tests that a page or news story returned by several search providers is
// shown once, and is not stored again by a later scan.
import { cleanupTestInstance } from './helpers.ts';
import assert from 'node:assert/strict';
import { after, describe, it } from 'node:test';
import { canonicalPageUrl, dedupeFindings, newsTitleKey } from '../server/providers/dedupe.ts';
import type { NormalizedFinding } from '../server/providers/types.ts';

function finding(overrides: Partial<NormalizedFinding>): NormalizedFinding {
  return {
    title: 'Public web result: Example',
    category: 'Public Records',
    sourceName: 'Provider',
    sourceUrl: 'https://example.com/page',
    foundAt: '2026-12-05T00:00:00Z',
    evidence: '',
    explanation: 'Detected identifiers: full name.',
    confidence: 0.45,
    severity: 0.4,
    recencyScore: 0.5,
    risk: 'Low',
    verificationStatus: 'Unverified',
    ...overrides,
  };
}

describe('De-duplication across search providers', () => {
  after(() => cleanupTestInstance());

  it('gives the same page one address regardless of tracking tags, www, mobile or AMP', () => {
    const same = [
      'https://www.example.com/news/story-1',
      'http://example.com/news/story-1/',
      'https://m.example.com/news/story-1?utm_source=x&utm_medium=y',
      'https://example.com/news/story-1?fbclid=abc#comments',
      'https://amp.example.com/news/story-1/amp',
      'https://EXAMPLE.com/news/story-1',
    ].map(canonicalPageUrl);
    assert.equal(new Set(same).size, 1, same.join('\n'));
    assert.notEqual(canonicalPageUrl('https://example.com/news/story-1'), canonicalPageUrl('https://example.com/news/story-2'));
    assert.notEqual(canonicalPageUrl('https://example.com/item?id=1'), canonicalPageUrl('https://example.com/item?id=2'), 'real parameters are kept');
    assert.equal(canonicalPageUrl('javascript:alert(1)'), '');
  });

  it('matches republished news headlines but never short profile titles', () => {
    assert.equal(
      newsTitleKey('Public web result: Student wins national award for privacy research project - Daily Star', 'Public Records'),
      newsTitleKey('Student wins national award for privacy research project | The Business Standard', 'Public Records')
    );
    assert.equal(newsTitleKey('Rahim Uddin - LinkedIn', 'Public Records'), '', 'short titles are never merged');
    assert.equal(
      newsTitleKey('Student wins national award for privacy research project', 'Social Profiles and Images'),
      '',
      'social profiles are never merged by title'
    );
  });

  it('keeps one copy of a page found by several providers and names the others', () => {
    const merged = dedupeFindings([
      { providerId: 'tavily_search', providerName: 'Tavily', findings: [finding({ sourceName: 'Tavily', sourceUrl: 'https://www.news.example/a?utm_source=t' })] },
      { providerId: 'serper', providerName: 'Serper', findings: [finding({ sourceName: 'Serper', sourceUrl: 'https://news.example/a', confidence: 0.7 })] },
      { providerId: 'exa_search', providerName: 'Exa', findings: [finding({ sourceName: 'Exa', sourceUrl: 'https://m.news.example/a/' })] },
    ]);
    assert.equal(merged.length, 1);
    assert.equal(merged[0].sourceName, 'Tavily', 'first provider wins');
    assert.equal(merged[0].confidence, 0.7, 'the strongest match is kept');
    assert.match(merged[0].explanation, /Also found by: Serper, Exa\./);
    assert.equal(merged[0].dedupeKey, 'news.example/a');
  });

  it('keeps one copy of the same news story published on two different sites', () => {
    const headline = 'Local university student builds app that protects personal data online';
    const merged = dedupeFindings([
      { providerId: 'linkup_search', providerName: 'Linkup', findings: [finding({ sourceName: 'Linkup', title: `Public web result: ${headline} - Site A`, sourceUrl: 'https://site-a.example/x' })] },
      { providerId: 'serpapi', providerName: 'SerpApi', findings: [finding({ sourceName: 'SerpApi', title: `Public web result: ${headline} | Site B`, sourceUrl: 'https://site-b.example/y' })] },
    ]);
    assert.equal(merged.length, 1);
    assert.match(merged[0].explanation, /Also found by: SerpApi/);
  });

  it('keeps different pages, different people with the same name, and non-web findings', () => {
    const merged = dedupeFindings([
      {
        providerId: 'social_platform_search',
        providerName: 'Social',
        findings: [
          finding({ title: 'LinkedIn public profile: Rahim Uddin', category: 'Social Profiles and Images', sourceUrl: 'https://linkedin.com/in/rahim-1' }),
          finding({ title: 'LinkedIn public profile: Rahim Uddin', category: 'Social Profiles and Images', sourceUrl: 'https://linkedin.com/in/rahim-2' }),
        ],
      },
      {
        providerId: 'xposedornot',
        providerName: 'XposedOrNot',
        findings: [
          finding({ title: 'Breach A', category: 'Breached Credentials', sourceUrl: 'https://xposedornot.com' }),
          finding({ title: 'Breach B', category: 'Breached Credentials', sourceUrl: 'https://xposedornot.com' }),
        ],
      },
    ]);
    assert.equal(merged.length, 4);
    assert.equal(merged[2].dedupeKey, undefined, 'breach findings are not treated as web pages');
  });
});
