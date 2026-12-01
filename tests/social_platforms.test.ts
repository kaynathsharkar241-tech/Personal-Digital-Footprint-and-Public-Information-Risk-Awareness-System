import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { SOCIAL_PLATFORMS, buildSocialQueries, classifySocialUrl } from '../server/providers/socialPlatforms.ts';

const ctx = {
  userId: 1, email: 'a@b.org', fullName: 'Rahim Uddin', username: '@rahim.u',
  terms: [], domains: [], authorizedAt: '2026-01-01T00:00:00Z',
};

describe('Social platform search (Facebook, Instagram, TikTok, LinkedIn)', () => {
  it('covers exactly the four requested platforms', () => {
    assert.deepEqual(SOCIAL_PLATFORMS.map((p) => p.id), ['facebook', 'instagram', 'tiktok', 'linkedin']);
  });

  it('builds site-restricted exact-phrase queries for name and username', () => {
    const fb = SOCIAL_PLATFORMS[0];
    assert.deepEqual(buildSocialQueries(ctx, fb), ['site:facebook.com "Rahim Uddin"', 'site:facebook.com "rahim.u"']);
    assert.deepEqual(buildSocialQueries({ ...ctx, fullName: '', username: '' }, fb), []);
  });

  it('accepts profile and content URLs and extracts handles', () => {
    assert.equal(classifySocialUrl('https://www.instagram.com/rahim.u/')?.handle, 'rahim.u');
    assert.equal(classifySocialUrl('https://www.instagram.com/rahim.u/')?.kind, 'profile');
    assert.equal(classifySocialUrl('https://www.tiktok.com/@rahim.u')?.handle, 'rahim.u');
    assert.equal(classifySocialUrl('https://www.tiktok.com/@rahim.u/video/123')?.kind, 'content');
    assert.equal(classifySocialUrl('https://bd.linkedin.com/in/Rahim-Uddin-123')?.handle, 'rahim-uddin-123');
    assert.equal(classifySocialUrl('https://www.facebook.com/rahim.u')?.kind, 'profile');
    assert.equal(classifySocialUrl('https://www.facebook.com/profile.php?id=100')?.kind, 'profile');
  });

  it('rejects generic, login and off-platform pages', () => {
    for (const url of [
      'https://www.facebook.com/login/', 'https://www.facebook.com/help/123', 'https://www.facebook.com/',
      'https://www.instagram.com/explore/tags/x/', 'https://www.instagram.com/accounts/login/',
      'https://www.tiktok.com/tag/abc', 'https://www.tiktok.com/discover',
      'https://www.linkedin.com/jobs/view/1', 'https://www.linkedin.com/login',
      'https://example.com/facebook.com/x', 'https://evilfacebook.com/rahim', 'javascript:alert(1)', 'not a url',
    ]) {
      assert.equal(classifySocialUrl(url), null, url);
    }
  });
});
