import assert from 'node:assert/strict';
import { after, before, beforeEach, describe, it } from 'node:test';
import {
  TEST_INSTANCE_DIR,
  apiFetch,
  cleanupTestInstance,
  makeValidPngDataUrl,
  markBiometricVerified,
  startIsolatedServer,
} from './helpers.ts';

let baseUrl = '';
let closeServer: (() => Promise<void>) | null = null;

// Every outside service is faked with a fast empty 404, so scans run the real
// provider code without network access or API quota. Calls to the local test
// server use the real fetch.
const realFetch = globalThis.fetch;
const externalHosts: string[] = [];
function installExternalFake() {
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
    if (url.hostname === '127.0.0.1') return realFetch(input, init);
    externalHosts.push(url.hostname);
    return new Response('{}', { status: 404, headers: { 'Content-Type': 'application/json' } });
  }) as typeof fetch;
}

async function register(email: string) {
  const { db } = await import('../server/db.ts');
  db.prepare("DELETE FROM auth_rate_limits WHERE bucket LIKE 'auth_register_ip:%'").run();
  const res = await apiFetch(baseUrl, '/api/auth/register', {
    method: 'POST',
    body: {
      fullName: 'Monitor Tester',
      email,
      password: 'correct-horse-battery-1',
      biometricConsent: true,
      selfieDataUrl: makeValidPngDataUrl(),
    },
  });
  assert.equal(res.status, 201, JSON.stringify(res.data));
  return res.data as { token: string; user: { id: number } };
}

async function verify(email: string, userId: number) {
  const { db } = await import('../server/db.ts');
  db.prepare("UPDATE users SET email_verified_at = '2026-01-01T00:00:00Z' WHERE id = ?").run(userId);
  await markBiometricVerified(email);
}

function saveProfile(token: string, body: Record<string, unknown>) {
  return apiFetch(baseUrl, '/api/monitoring', { method: 'PUT', token, body });
}

const profile = (overrides: Record<string, unknown> = {}) => ({
  full_name: 'Monitor Tester', username: 'monitor_tester', terms: 'alpha, beta', domains: 'example.org',
  frequency: 'weekly', enabled: true, authorization_confirmed: true, ...overrides,
});

describe('Monitoring profile, scans, priority weights and scheduler', () => {
  before(async () => {
    const { DB_PATH } = await import('../server/db.ts');
    assert.ok(DB_PATH.startsWith(TEST_INSTANCE_DIR), 'Test must never touch live instance DB');
    installExternalFake();
    const srv = await startIsolatedServer(false);
    baseUrl = srv.baseUrl;
    closeServer = srv.close;
  });

  beforeEach(() => {
    externalHosts.length = 0;
  });

  after(async () => {
    globalThis.fetch = realFetch;
    if (closeServer) await closeServer();
    cleanupTestInstance();
  });

  it('saves the monitoring profile with validation, defaults and authorization tracking', async () => {
    const { db } = await import('../server/db.ts');
    const { token, user } = await register('profile-mon@example.test');

    assert.equal((await saveProfile(token, profile({ full_name: '  ' }))).status, 400);

    assert.equal((await saveProfile(token, profile({ frequency: 'hourly', terms: 'x'.repeat(900) }))).status, 200);
    const got = await apiFetch(baseUrl, '/api/monitoring', { token });
    const monitor = (got.data as { monitor: Record<string, unknown> }).monitor;
    assert.equal(monitor.frequency, 'weekly', 'unknown frequency falls back to weekly');
    assert.equal(String(monitor.terms).length, 500, 'terms are truncated');
    assert.equal(monitor.authorization_confirmed, 1);
    const firstAuthorizedAt = monitor.authorization_at as string;
    assert.ok(firstAuthorizedAt);

    db.prepare('UPDATE monitors SET authorization_at = ? WHERE user_id = ?').run('2026-01-01T00:00:00Z', user.id);
    await saveProfile(token, profile({ frequency: 'daily' }));
    const kept = db.prepare('SELECT authorization_at, frequency FROM monitors WHERE user_id = ?').get(user.id) as {
      authorization_at: string; frequency: string;
    };
    assert.equal(kept.authorization_at, '2026-01-01T00:00:00Z', 're-saving keeps the original authorization time');
    assert.equal(kept.frequency, 'daily');

    await saveProfile(token, profile({ authorization_confirmed: false }));
    const cleared = db.prepare('SELECT authorization_confirmed, authorization_at FROM monitors WHERE user_id = ?').get(user.id) as {
      authorization_confirmed: number; authorization_at: string | null;
    };
    assert.deepEqual({ ...cleared }, { authorization_confirmed: 0, authorization_at: null });
  });

  it('refuses scans that are paused, unverified or unauthorized, without contacting any provider', async () => {
    const email = 'gates-mon@example.test';
    const { token, user } = await register(email);

    await saveProfile(token, profile({ enabled: false }));
    assert.equal((await apiFetch(baseUrl, '/api/scan', { method: 'POST', token, body: {} })).status, 400, 'paused');

    await saveProfile(token, profile({ authorization_confirmed: false }));
    assert.equal((await apiFetch(baseUrl, '/api/scan', { method: 'POST', token, body: { authorized: true } })).status, 403, 'unverified');

    await verify(email, user.id);
    assert.equal((await apiFetch(baseUrl, '/api/scan', { method: 'POST', token, body: {} })).status, 403, 'no authorization');
    assert.equal(externalHosts.length, 0, 'no refused scan reached an outside service');
  });

  it('runs a scan, records it, and returns only a coverage summary', async () => {
    const { db } = await import('../server/db.ts');
    const email = 'scan-mon@example.test';
    const { token, user } = await register(email);
    await verify(email, user.id);
    await saveProfile(token, profile({ authorization_confirmed: false }));

    const res = await apiFetch(baseUrl, '/api/scan', { method: 'POST', token, body: { authorized: true } });
    assert.equal(res.status, 200, JSON.stringify(res.data));
    const data = res.data as Record<string, unknown>;
    assert.deepEqual(Object.keys(data).sort(), ['coverageStatus', 'mode', 'newFindings', 'ok', 'scanId', 'totalReturned']);
    assert.ok(['complete', 'partial', 'some_checks_skipped'].includes(String(data.coverageStatus)));
    assert.ok(externalHosts.length > 0, 'providers were called');

    const monitor = db.prepare('SELECT authorization_confirmed FROM monitors WHERE user_id = ?').get(user.id) as { authorization_confirmed: number };
    assert.equal(monitor.authorization_confirmed, 1, 'authorizing a scan saves the authorization');

    const scan = db.prepare('SELECT mode, authorized_at FROM scans WHERE id = ? AND user_id = ?').get(data.scanId as number, user.id) as { mode: string; authorized_at: string };
    assert.equal(scan.mode, 'live');
    assert.ok(scan.authorized_at);

    const findings = await apiFetch(baseUrl, '/api/findings', { token });
    const scans = (findings.data as { scans: Array<Record<string, unknown>> }).scans;
    assert.equal(scans.length, 1);
    const serialized = JSON.stringify(scans);
    for (const secret of ['provider_summary', 'keyEnvVar', 'API_KEY', 'Tavily', 'Brave']) {
      assert.ok(!serialized.includes(secret), `scan history must not expose ${secret}`);
    }
  });

  it('limits manual scans to one every 5 minutes and 20 per day', async () => {
    const { db } = await import('../server/db.ts');
    const email = 'limit-mon@example.test';
    const { token, user } = await register(email);
    await verify(email, user.id);
    await saveProfile(token, profile({ authorization_confirmed: false }));

    // A refused scan does not use up the allowance.
    assert.equal((await apiFetch(baseUrl, '/api/scan', { method: 'POST', token, body: {} })).status, 403);

    assert.equal((await apiFetch(baseUrl, '/api/scan', { method: 'POST', token, body: { authorized: true } })).status, 200);
    externalHosts.length = 0;
    const tooSoon = await apiFetch(baseUrl, '/api/scan', { method: 'POST', token, body: {} });
    assert.equal(tooSoon.status, 429);
    assert.match((tooSoon.data as { error: string }).error, /one every 5 minutes/);
    assert.ok(Number(tooSoon.headers.get('retry-after')) > 0);
    assert.equal(externalHosts.length, 0, 'a limited scan contacts no outside service');

    // Five minutes later, but with 20 scans already used today.
    db.prepare('DELETE FROM auth_rate_limits WHERE bucket = ?').run(`scan_live_interval:${user.id}`);
    db.prepare('UPDATE auth_rate_limits SET attempts = 20 WHERE bucket = ?').run(`scan_live_daily:${user.id}`);
    assert.equal((await apiFetch(baseUrl, '/api/scan', { method: 'POST', token, body: {} })).status, 429);
  });

  it('a failing scheduled scan waits for its next period instead of retrying every minute', async () => {
    const { db } = await import('../server/db.ts');
    const { runDueScheduledScansOnce } = await import('../server/scheduler.ts');
    const email = 'sched-fail@example.test';
    const { token, user } = await register(email);
    await verify(email, user.id);
    await saveProfile(token, profile({ frequency: 'daily' }));
    // Only this user is due.
    db.prepare("UPDATE monitors SET last_scheduled_scan_at = '2999-01-01T00:00:00Z' WHERE user_id != ?").run(user.id);
    db.prepare('UPDATE monitors SET last_scheduled_scan_at = NULL WHERE user_id = ?').run(user.id);

    // Force executeScanForUser to throw by hiding a table it reads.
    db.exec('ALTER TABLE identity_assets RENAME TO identity_assets_hidden');
    let first;
    try {
      first = await runDueScheduledScansOnce();
    } finally {
      db.exec('ALTER TABLE identity_assets_hidden RENAME TO identity_assets');
    }
    assert.equal(first.errors, 1);
    const after1 = db.prepare('SELECT last_scheduled_scan_at FROM monitors WHERE user_id = ?').get(user.id) as { last_scheduled_scan_at: string | null };
    assert.ok(after1.last_scheduled_scan_at, 'the failed attempt time is recorded');

    const second = await runDueScheduledScansOnce();
    assert.deepEqual(second, { processedUsers: 0, newFindings: 0, errors: 0 }, 'not retried on the next tick');
    const failedRows = db.prepare("SELECT COUNT(*) AS n FROM scans WHERE user_id = ? AND status LIKE 'Scheduled scan failed%'").get(user.id) as { n: number };
    assert.equal(failedRows.n, 1);
  });

  it('validates priority weights and re-prioritizes only verified findings', async () => {
    const { db, utcNow } = await import('../server/db.ts');
    const email = 'weights-mon@example.test';
    const { token, user } = await register(email);
    const scanId = Number(db.prepare(
      `INSERT INTO scans (user_id, created_at, mode, status, findings_count, provider_summary, authorized_at)
       VALUES (?, ?, 'live', 'Completed', 0, '[]', ?)`
    ).run(user.id, utcNow(), utcNow()).lastInsertRowid);
    const insert = db.prepare(
      `INSERT INTO findings (user_id, scan_id, signature, title, category, source, found_at, risk, explanation,
                             confidence, severity, recency_score, priority, verification_status)
       VALUES (?, ?, ?, 't', 'Public Records', 'https://x.example', ?, 'Low', 'e', 1.0, 0.5, 0.0, 0, ?)`
    );
    const verifiedId = Number(insert.run(user.id, scanId, 'sig-v', utcNow(), 'Verified Match').lastInsertRowid);
    const unverifiedId = Number(insert.run(user.id, scanId, 'sig-u', utcNow(), 'Unverified').lastInsertRowid);

    for (const bad of [
      { confidence_weight: 0.5, severity_weight: 0.5, recency_weight: 0.5 },
      { confidence_weight: -0.1, severity_weight: 0.6, recency_weight: 0.5 },
      { confidence_weight: 'x', severity_weight: 0.5, recency_weight: 0.5 },
    ]) {
      assert.equal((await apiFetch(baseUrl, '/api/priority-weights', { method: 'PUT', token, body: bad })).status, 400);
    }

    const ok = await apiFetch(baseUrl, '/api/priority-weights', {
      method: 'PUT', token, body: { confidence_weight: 0.6, severity_weight: 0.3, recency_weight: 0.1 },
    });
    assert.equal(ok.status, 200);
    assert.deepEqual((ok.data as { weights: unknown }).weights, { confidence_weight: 0.6, severity_weight: 0.3, recency_weight: 0.1 });

    const priority = (id: number) => (db.prepare('SELECT priority FROM findings WHERE id = ?').get(id) as { priority: number }).priority;
    assert.equal(priority(verifiedId), 0.75, '0.6*1.0 + 0.3*0.5 + 0.1*0.0');
    assert.equal(priority(unverifiedId), 0, 'unverified findings are never prioritized');
  });

  it('reports the next scheduled scan time from the frequency', async () => {
    const { db } = await import('../server/db.ts');
    const { token, user } = await register('schedule-mon@example.test');
    await saveProfile(token, profile({ frequency: 'daily' }));

    db.prepare('UPDATE monitors SET last_scheduled_scan_at = ? WHERE user_id = ?').run('2026-03-01T10:00:00Z', user.id);
    const status = await apiFetch(baseUrl, '/api/scheduler/status', { token });
    assert.equal((status.data as { nextDueAt: string }).nextDueAt, '2026-03-02T10:00:00Z');

    await saveProfile(token, profile({ enabled: false }));
    const paused = await apiFetch(baseUrl, '/api/scheduler/status', { token });
    assert.equal((paused.data as { nextDueAt: string | null }).nextDueAt, null, 'no next run while paused');
  });
});
