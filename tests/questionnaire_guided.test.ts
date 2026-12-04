import assert from 'node:assert/strict';
import { after, before, describe, it } from 'node:test';
import {
  TEST_INSTANCE_DIR,
  apiFetch,
  cleanupTestInstance,
  makeValidPngDataUrl,
  startIsolatedServer,
} from './helpers.ts';

let baseUrl = '';
let closeServer: (() => Promise<void>) | null = null;

const IDS = [101, 102, 103, 104, 105, 106, 107];
const allAnswers = (value: number) => Object.fromEntries(IDS.map((id) => [String(id), value]));

async function register(email: string) {
  const { db } = await import('../server/db.ts');
  db.prepare("DELETE FROM auth_rate_limits WHERE bucket LIKE 'auth_register_ip:%'").run();
  const res = await apiFetch(baseUrl, '/api/auth/register', {
    method: 'POST',
    body: {
      fullName: 'Quiz Tester',
      email,
      password: 'correct-horse-battery-1',
      biometricConsent: true,
      selfieDataUrl: makeValidPngDataUrl(),
    },
  });
  assert.equal(res.status, 201, JSON.stringify(res.data));
  return res.data as { token: string; user: { id: number } };
}

function submit(token: string, answers: unknown) {
  return apiFetch(baseUrl, '/api/questionnaire', { method: 'POST', token, body: { answers } });
}

describe('Footprint questionnaire and guided search links', () => {
  before(async () => {
    const { DB_PATH } = await import('../server/db.ts');
    assert.ok(DB_PATH.startsWith(TEST_INSTANCE_DIR), 'Test must never touch live instance DB');
    const srv = await startIsolatedServer(false);
    baseUrl = srv.baseUrl;
    closeServer = srv.close;
  });

  after(async () => {
    if (closeServer) await closeServer();
    cleanupTestInstance();
  });

  it('serves seven weighted questions and no score until all are answered', async () => {
    const { token } = await register('quiz-get@example.test');
    const res = await apiFetch(baseUrl, '/api/questionnaire', { token });
    const data = res.data as { questions: Array<{ id: number; weight: number; options: unknown[] }>; answers: object; score: number | null };
    assert.deepEqual(data.questions.map((q) => q.id), IDS);
    assert.ok(data.questions.every((q) => q.options.length === 3));
    assert.ok(data.questions.every((q) => !('weight' in q)), 'scoring weights are not sent to the browser');
    assert.deepEqual(data.answers, {});
    assert.equal(data.score, null);
  });

  it('scores answers by weight from 0 to 100', async () => {
    const { token } = await register('quiz-score@example.test');
    assert.equal(((await submit(token, allAnswers(0))).data as { score: number }).score, 0);
    assert.equal(((await submit(token, allAnswers(2))).data as { score: number }).score, 100);
    assert.equal(((await submit(token, allAnswers(1))).data as { score: number }).score, 50);
    // Only the three weight-3 questions at the worst answer: 3*3*2 / 30 = 60.
    const heavy = { ...allAnswers(0), 101: 2, 102: 2, 103: 2 };
    assert.equal(((await submit(token, heavy)).data as { score: number }).score, 60);

    const saved = await apiFetch(baseUrl, '/api/questionnaire', { token });
    assert.equal((saved.data as { score: number }).score, 60);
    assert.equal((saved.data as { answers: Record<string, number> }).answers['101'], 2);
  });

  it('rejects incomplete or invalid answers without saving any of them', async () => {
    const { db } = await import('../server/db.ts');
    const { token, user } = await register('quiz-invalid@example.test');
    await submit(token, allAnswers(0));

    for (const bad of [
      null,
      { ...allAnswers(2), 107: undefined },
      { ...allAnswers(2), 107: 3 },
      { ...allAnswers(2), 107: -1 },
      { ...allAnswers(2), 107: 'two' },
    ]) {
      const res = await submit(token, bad);
      assert.equal(res.status, 400, JSON.stringify(bad));
    }
    const rows = db.prepare('SELECT value FROM answers WHERE user_id = ?').all(user.id) as Array<{ value: number }>;
    assert.ok(rows.every((r) => r.value === 0), 'a rejected submission leaves the earlier answers untouched');
  });

  it('builds guided search links from the user\'s own monitoring terms, safely encoded', async () => {
    const a = await register('guided-a@example.test');
    const b = await register('guided-b@example.test');
    await apiFetch(baseUrl, '/api/monitoring', {
      method: 'PUT', token: a.token,
      body: { full_name: 'Quiz Tester', username: 'quiz_t', terms: 'Quiz Tester, a&b "c", x, #hash', frequency: 'weekly', enabled: true },
    });

    const res = await apiFetch(baseUrl, '/api/guided-search', { token: a.token });
    assert.equal(res.status, 200);
    const links = (res.data as { links: Array<{ term: string; googleUrl: string; duckDuckGoUrl: string; platformUrls: Array<{ platform: string; url: string }> }> }).links;
    assert.deepEqual(links.map((l) => l.term), ['Quiz Tester', 'quiz_t', 'a&b "c"', '#hash'], 'de-duplicated; one-letter terms dropped');

    const amp = links.find((l) => l.term === 'a&b "c"')!;
    assert.equal(new URL(amp.googleUrl).searchParams.get('q'), '"a&b "c""');
    assert.equal(new URL(amp.duckDuckGoUrl).searchParams.get('q'), '"a&b "c""');
    assert.equal(new URL(links[3].googleUrl).hash, '', 'a # in a term cannot cut off the query');
    for (const l of links) {
      assert.ok([l.googleUrl, l.duckDuckGoUrl, ...l.platformUrls.map((p) => p.url)].every((u) => u.startsWith('https://')));
      assert.deepEqual(l.platformUrls.map((p) => p.platform).sort(), ['Facebook', 'Instagram', 'LinkedIn', 'TikTok']);
    }

    // Identity Manager identifiers are included too, except domains.
    for (const [type, value] of [['email', 'quiz@example.test'], ['domain', 'quiz.example'], ['username', 'quiz_t']]) {
      await apiFetch(baseUrl, '/api/identity-assets', { method: 'POST', token: a.token, body: { type, value, authorized: true } });
    }
    const withAssets = await apiFetch(baseUrl, '/api/guided-search', { token: a.token });
    const assetTerms = (withAssets.data as { links: Array<{ term: string }> }).links.map((l) => l.term);
    assert.ok(assetTerms.includes('quiz@example.test'));
    assert.ok(!assetTerms.includes('quiz.example'), 'domains are not people-search terms');
    assert.equal(assetTerms.filter((t) => t === 'quiz_t').length, 1, 'no duplicates with the profile');

    const other = await apiFetch(baseUrl, '/api/guided-search', { token: b.token });
    const otherTerms = (other.data as { links: Array<{ term: string }> }).links.map((l) => l.term);
    assert.ok(!otherTerms.includes('quiz_t'), 'links come only from the signed-in user\'s profile');
  });
});
