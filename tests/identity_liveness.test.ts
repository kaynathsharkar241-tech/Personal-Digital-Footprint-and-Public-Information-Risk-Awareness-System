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

async function register(email: string) {
  const { db } = await import('../server/db.ts');
  db.prepare("DELETE FROM auth_rate_limits WHERE bucket LIKE 'auth_register_ip:%'").run();
  const res = await apiFetch(baseUrl, '/api/auth/register', {
    method: 'POST',
    body: {
      fullName: 'Identity Tester',
      email,
      password: 'correct-horse-battery-1',
      biometricConsent: true,
      selfieDataUrl: makeValidPngDataUrl(),
    },
  });
  assert.equal(res.status, 201, JSON.stringify(res.data));
  return res.data as { token: string; user: { id: number } };
}

async function startChallenge(token: string) {
  const res = await apiFetch(baseUrl, '/api/liveness/challenge/start', { method: 'POST', token });
  assert.equal(res.status, 200, JSON.stringify(res.data));
  return (res.data as { challengeId: string }).challengeId;
}

// Pretend the challenge was issued `seconds` ago, so tests need not wait for
// the 2-second minimum completion time.
async function ageChallenge(challengeId: string, seconds: number) {
  const { db } = await import('../server/db.ts');
  const issued = new Date(Date.now() - seconds * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
  db.prepare('UPDATE local_camera_challenges SET issued_at = ? WHERE id = ?').run(issued, challengeId);
}

async function challengeStatus(challengeId: string) {
  const { db } = await import('../server/db.ts');
  return (db.prepare('SELECT status FROM local_camera_challenges WHERE id = ?').get(challengeId) as
    | { status: string }
    | undefined)?.status;
}

const threeDistinctFrames = () => [
  makeValidPngDataUrl(10, 20, 30),
  makeValidPngDataUrl(40, 50, 60),
  makeValidPngDataUrl(70, 80, 90),
];

function finish(token: string, body: unknown) {
  return apiFetch(baseUrl, '/api/liveness/challenge/finish', { method: 'POST', token, body });
}

describe('Identity verification: readiness, status, AI consent and liveness challenges', () => {
  const savedThreshold = process.env.SFACE_COSINE_THRESHOLD;

  before(async () => {
    const { DB_PATH } = await import('../server/db.ts');
    assert.ok(DB_PATH.startsWith(TEST_INSTANCE_DIR), 'Test must never touch live instance DB');
    const srv = await startIsolatedServer(false);
    baseUrl = srv.baseUrl;
    closeServer = srv.close;
  });

  after(async () => {
    if (savedThreshold === undefined) delete process.env.SFACE_COSINE_THRESHOLD;
    else process.env.SFACE_COSINE_THRESHOLD = savedThreshold;
    if (closeServer) await closeServer();
    cleanupTestInstance();
  });

  it('reports verification readiness from the SFace threshold without exposing it', async () => {
    const { token } = await register('readiness@example.test');
    const cases: Array<[string | undefined, boolean]> = [
      [undefined, false],
      ['', false],
      ['abc', false],
      ['0', false],
      ['1.5', false],
      ['0.363', true],
    ];
    for (const [value, expected] of cases) {
      if (value === undefined) delete process.env.SFACE_COSINE_THRESHOLD;
      else process.env.SFACE_COSINE_THRESHOLD = value;
      const res = await apiFetch(baseUrl, '/api/identity/verification-readiness', { token });
      assert.equal(res.status, 200);
      const data = res.data as Record<string, unknown>;
      assert.equal(data.automaticVerificationConfigured, expected, `threshold=${value}`);
      assert.equal(data.biometricVerified, false);
      assert.equal(data.enrollmentStatus, 'pending_biometric');
      assert.ok(!JSON.stringify(data).includes('0.363'), 'threshold value is not disclosed');
    }
    assert.equal((await apiFetch(baseUrl, '/api/identity/verification-readiness')).status, 401);
  });

  it('lists only the signed-in user\'s verification attempts', async () => {
    const { db, utcNow } = await import('../server/db.ts');
    const a = await register('status-a@example.test');
    const b = await register('status-b@example.test');

    const empty = await apiFetch(baseUrl, '/api/verification-status', { token: a.token });
    assert.equal(empty.status, 200);
    assert.deepEqual((empty.data as { assessments: unknown[] }).assessments, []);

    const insert = db.prepare(
      `INSERT INTO liveness_sessions (user_id, session_key, status, verification_method, created_at, completed_at)
       VALUES (?, ?, ?, 'local_sequence_sface', ?, ?)`
    );
    insert.run(a.user.id, 'local_seq_a1', 'not_matched', utcNow(), utcNow());
    insert.run(b.user.id, 'local_seq_b1', 'verified', utcNow(), utcNow());

    const res = await apiFetch(baseUrl, '/api/verification-status', { token: a.token });
    const assessments = (res.data as { assessments: Array<{ status: string }> }).assessments;
    assert.deepEqual(assessments.map((x) => x.status), ['not_matched']);
  });

  it('toggles optional AI screening consent and records a notification', async () => {
    const { db } = await import('../server/db.ts');
    const { token, user } = await register('ai-consent@example.test');

    const on = await apiFetch(baseUrl, '/api/identity/ai-consent', { method: 'PUT', token, body: { consent: true } });
    assert.equal(on.status, 200);
    assert.equal((on.data as { user: { aiBiometricConsent: boolean } }).user.aiBiometricConsent, true);

    // Anything other than literal true counts as no consent.
    const truthy = await apiFetch(baseUrl, '/api/identity/ai-consent', { method: 'PUT', token, body: { consent: 'yes' } });
    assert.equal((truthy.data as { user: { aiBiometricConsent: boolean } }).user.aiBiometricConsent, false);

    const notes = db.prepare('SELECT body FROM notifications WHERE user_id = ? ORDER BY id').all(user.id) as Array<{ body: string }>;
    assert.ok(notes.some((n) => n.body.startsWith('Enabled optional Google Gemini')));
    assert.ok(notes.some((n) => n.body.startsWith('Disabled third-party Google Gemini')));
  });

  it('issues 90-second camera challenges and limits them to 12 per hour', async () => {
    const { token } = await register('challenge-limit@example.test');
    assert.equal((await apiFetch(baseUrl, '/api/liveness/challenge/start', { method: 'POST' })).status, 401);

    const first = await apiFetch(baseUrl, '/api/liveness/challenge/start', { method: 'POST', token });
    const data = first.data as { challengeId: string; expiresInSeconds: number; notice: string };
    assert.match(data.challengeId, /^local_seq_[A-Za-z0-9_-]{22}$/);
    assert.equal(data.expiresInSeconds, 90);
    assert.match(data.notice, /not certified anti-spoofing/);

    for (let i = 1; i < 12; i++) await startChallenge(token);
    const blocked = await apiFetch(baseUrl, '/api/liveness/challenge/start', { method: 'POST', token });
    assert.equal(blocked.status, 429);
  });

  it('rejects malformed, foreign, reused, too-fast and expired challenges', async () => {
    const { db } = await import('../server/db.ts');
    const a = await register('finish-a@example.test');
    const b = await register('finish-b@example.test');

    // Wrong frame count / malformed id
    const idA = await startChallenge(a.token);
    assert.equal((await finish(a.token, { challengeId: idA, frames: threeDistinctFrames().slice(0, 2) })).status, 400);
    assert.equal((await finish(a.token, { challengeId: 'not_a_challenge', frames: threeDistinctFrames() })).status, 400);
    assert.equal((await finish(a.token, { challengeId: 'local_seq_unknown', frames: threeDistinctFrames() })).status, 400);
    assert.equal(await challengeStatus(idA), 'issued', 'bad requests do not consume the challenge');

    // Another user cannot use A's challenge, and trying does not consume it.
    assert.equal((await finish(b.token, { challengeId: idA, frames: threeDistinctFrames() })).status, 400);
    assert.equal(await challengeStatus(idA), 'issued');

    // Completed in under 2 seconds: rejected, and the challenge is spent.
    const tooFast = await finish(a.token, { challengeId: idA, frames: threeDistinctFrames(), localBiometricConsent: true });
    assert.equal(tooFast.status, 400);
    assert.match((tooFast.data as { error: string }).error, /too quickly/);
    assert.equal(await challengeStatus(idA), 'consumed');
    const reuse = await finish(a.token, { challengeId: idA, frames: threeDistinctFrames(), localBiometricConsent: true });
    assert.equal(reuse.status, 400);
    assert.match((reuse.data as { error: string }).error, /already consumed/);

    // Expired
    const idExpired = await startChallenge(a.token);
    await ageChallenge(idExpired, 5);
    db.prepare("UPDATE local_camera_challenges SET expires_at = '2000-01-01T00:00:00Z' WHERE id = ?").run(idExpired);
    const expired = await finish(a.token, { challengeId: idExpired, frames: threeDistinctFrames(), localBiometricConsent: true });
    assert.equal(expired.status, 400);
    assert.match((expired.data as { error: string }).error, /expired/);
  });

  it('rejects duplicate and invalid frames before any face processing', async () => {
    const { token } = await register('frames@example.test');

    const dupId = await startChallenge(token);
    await ageChallenge(dupId, 5);
    const same = makeValidPngDataUrl(1, 2, 3);
    const dup = await finish(token, { challengeId: dupId, frames: [same, same, makeValidPngDataUrl()], localBiometricConsent: true });
    assert.equal(dup.status, 422);
    assert.match((dup.data as { error: string }).error, /Duplicate camera frames/);

    const badId = await startChallenge(token);
    await ageChallenge(badId, 5);
    const bad = await finish(token, {
      challengeId: badId,
      frames: ['data:text/plain;base64,aGVsbG8=', makeValidPngDataUrl(), makeValidPngDataUrl(9, 9, 9)],
      localBiometricConsent: true,
    });
    assert.equal(bad.status, 400);
  });

  it('checks biometric consent before consuming the challenge or processing frames', async () => {
    const { token } = await register('consent-first@example.test');
    const id = await startChallenge(token);
    await ageChallenge(id, 5);

    // Faceless frames would fail face detection with 422; consent must be
    // rejected first with 400, before any processing.
    for (const consent of [undefined, false, 'true']) {
      const res = await finish(token, { challengeId: id, frames: threeDistinctFrames(), localBiometricConsent: consent });
      assert.equal(res.status, 400, `consent=${String(consent)}`);
      assert.match((res.data as { error: string }).error, /consent is required/);
    }
    assert.equal(await challengeStatus(id), 'issued', 'the user can retry the same challenge after consenting');
  });

  it('limits monitoring-photo uploads to 30 per hour even when photos are deleted', async () => {
    const { token } = await register('photo-limit@example.test');
    for (let i = 0; i < 30; i++) {
      const up = await apiFetch(baseUrl, '/api/photos', {
        method: 'POST', token, body: { label: `p${i}`, imageDataUrl: makeValidPngDataUrl(i, i, i) },
      });
      assert.equal(up.status, 201, JSON.stringify(up.data));
      const del = await apiFetch(baseUrl, `/api/photos/${(up.data as { id: number }).id}`, { method: 'DELETE', token });
      assert.equal(del.status, 200);
    }
    const blocked = await apiFetch(baseUrl, '/api/photos', {
      method: 'POST', token, body: { label: 'one too many', imageDataUrl: makeValidPngDataUrl() },
    });
    assert.equal(blocked.status, 429);
    assert.match((blocked.data as { error: string }).error, /30 per hour/);

    const other = await register('photo-limit-other@example.test');
    const otherUp = await apiFetch(baseUrl, '/api/photos', {
      method: 'POST', token: other.token, body: { label: 'x', imageDataUrl: makeValidPngDataUrl() },
    });
    assert.equal(otherUp.status, 201, 'the limit is per user');
  });

  it('does not return raw similarity scores from the verification endpoint', async () => {
    const fs = await import('node:fs');
    const source = fs.readFileSync(new URL('../server/app.ts', import.meta.url), 'utf8');
    const start = source.indexOf("app.post('/api/liveness/challenge/finish'");
    const end = source.indexOf("app.get('/api/identity/verification-readiness'");
    const handler = source.slice(start, end);
    const responses = handler.match(/res\.json\(\{[^}]*\}\)/g) ?? [];
    assert.ok(responses.length > 0);
    for (const r of responses) assert.ok(!r.includes('similarities'), r);
  });

  it('never verifies frames without a detectable face', async () => {
    const { db } = await import('../server/db.ts');
    process.env.SFACE_COSINE_THRESHOLD = '0.363';
    const { token, user } = await register('noface@example.test');
    const id = await startChallenge(token);
    await ageChallenge(id, 5);

    // Tiny solid-colour PNGs: the face engine rejects them, or reports itself
    // unavailable where Python is not installed. Either way: no verification.
    const res = await finish(token, { challengeId: id, frames: threeDistinctFrames(), localBiometricConsent: true });
    assert.equal(res.status, 422, JSON.stringify(res.data));
    const row = db.prepare('SELECT status FROM identity_enrollments WHERE user_id = ?').get(user.id) as { status: string };
    assert.equal(row.status, 'pending_biometric');
  });
});
