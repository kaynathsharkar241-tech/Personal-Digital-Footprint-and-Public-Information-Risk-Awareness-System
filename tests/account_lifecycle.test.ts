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

const PASSWORD = 'correct-horse-battery-1';

async function register(email: string, fullName = 'Lifecycle Tester') {
  // This file creates more accounts than the 10-per-IP registration limit allows.
  const { db } = await import('../server/db.ts');
  db.prepare("DELETE FROM auth_rate_limits WHERE bucket LIKE 'auth_register_ip:%'").run();
  const res = await apiFetch(baseUrl, '/api/auth/register', {
    method: 'POST',
    body: {
      fullName,
      email,
      password: PASSWORD,
      biometricConsent: true,
      selfieDataUrl: makeValidPngDataUrl(),
    },
  });
  assert.equal(res.status, 201, JSON.stringify(res.data));
  const data = res.data as { token: string; recoveryCodes: string[]; user: { id: number } };
  return data;
}

async function login(email: string, method: string, secret: string) {
  return apiFetch(baseUrl, '/api/auth/login', {
    method: 'POST',
    body: { email, method, secret },
  });
}

describe('Account lifecycle: sessions, passkeys, recovery, PIN, profile and password', () => {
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

  it('logout invalidates the session token', async () => {
    const { token } = await register('logout@example.test');
    assert.equal((await apiFetch(baseUrl, '/api/auth/me', { token })).status, 200);

    const out = await apiFetch(baseUrl, '/api/auth/logout', { method: 'POST', token });
    assert.equal(out.status, 200);

    assert.equal((await apiFetch(baseUrl, '/api/auth/me', { token })).status, 401);
    assert.equal((await apiFetch(baseUrl, '/api/auth/logout', { method: 'POST', token })).status, 401);
  });

  it('lists and deletes only the signed-in user\'s passkeys', async () => {
    const { db, utcNow } = await import('../server/db.ts');
    const a = await register('passkey-a@example.test');
    const b = await register('passkey-b@example.test');
    const insert = db.prepare(
      'INSERT INTO passkeys (user_id, credential_id, label, public_key_b64, created_at) VALUES (?, ?, ?, ?, ?)'
    );
    const aKey = Number(insert.run(a.user.id, 'cred-a', 'A laptop', 'pk', utcNow()).lastInsertRowid);
    const bKey = Number(insert.run(b.user.id, 'cred-b', 'B phone', 'pk', utcNow()).lastInsertRowid);

    const listA = await apiFetch(baseUrl, '/api/auth/passkeys', { token: a.token });
    assert.equal(listA.status, 200);
    const keysA = (listA.data as { passkeys: Array<{ id: number; label: string }> }).passkeys;
    assert.deepEqual(keysA.map((k) => k.id), [aKey]);
    assert.ok(!JSON.stringify(listA.data).includes('public_key'), 'public key material is not returned');

    // A cannot delete B's passkey (IDOR).
    await apiFetch(baseUrl, `/api/auth/passkeys/${bKey}`, { method: 'DELETE', token: a.token, body: { currentPassword: PASSWORD } });
    assert.ok(db.prepare('SELECT id FROM passkeys WHERE id = ?').get(bKey), 'B passkey must survive');

    const del = await apiFetch(baseUrl, `/api/auth/passkeys/${aKey}`, { method: 'DELETE', token: a.token, body: { currentPassword: PASSWORD } });
    assert.equal(del.status, 200);
    assert.equal(db.prepare('SELECT id FROM passkeys WHERE id = ?').get(aKey), undefined);

    assert.equal((await apiFetch(baseUrl, '/api/auth/passkeys')).status, 401);
  });

  it('unlinks a Google account', async () => {
    const { db } = await import('../server/db.ts');
    const { token, user } = await register('google-unlink@example.test');
    db.prepare("UPDATE users SET google_sub = 'google-sub-123' WHERE id = ?").run(user.id);

    const res = await apiFetch(baseUrl, '/api/auth/google/link', { method: 'DELETE', token, body: { currentPassword: PASSWORD } });
    assert.equal(res.status, 200);
    const row = db.prepare('SELECT google_sub FROM users WHERE id = ?').get(user.id) as { google_sub: string };
    assert.equal(row.google_sub, '');
  });

  it('recovery codes are single-use and regeneration revokes the old set', async () => {
    const email = 'recovery@example.test';
    const { token, recoveryCodes } = await register(email);
    assert.equal(recoveryCodes.length, 8);

    const first = await login(email, 'recovery', recoveryCodes[0].toLowerCase());
    assert.equal(first.status, 200, 'codes are case-insensitive');
    assert.equal((await login(email, 'recovery', recoveryCodes[0])).status, 401, 'a code cannot be reused');

    const regen = await apiFetch(baseUrl, '/api/auth/recovery-codes/regenerate', {
      method: 'POST', token, body: { currentPassword: PASSWORD },
    });
    assert.equal(regen.status, 200);
    const fresh = (regen.data as { recoveryCodes: string[] }).recoveryCodes;
    assert.equal(fresh.length, 8);
    assert.ok(fresh.every((c) => /^PM-[0-9A-F]{4}(-[0-9A-F]{4}){4}$/.test(c)));

    assert.equal((await login(email, 'recovery', recoveryCodes[1])).status, 401, 'old codes are revoked');
    assert.equal((await login(email, 'recovery', fresh[0])).status, 200);
  });

  it('sets a fallback PIN and signs in with it', async () => {
    const email = 'pin@example.test';
    const { token } = await register(email);

    assert.equal((await login(email, 'pin', '1234')).status, 401, 'no PIN configured yet: same answer as a wrong PIN');

    for (const bad of ['123', '123456789', 'abcd', '12 34']) {
      const res = await apiFetch(baseUrl, '/api/auth/pin', { method: 'POST', token, body: { pin: bad, currentPassword: PASSWORD } });
      assert.equal(res.status, 400, `PIN "${bad}" must be rejected`);
    }
    const ok = await apiFetch(baseUrl, '/api/auth/pin', { method: 'POST', token, body: { pin: '482913', currentPassword: PASSWORD } });
    assert.equal(ok.status, 200);

    assert.equal((await login(email, 'pin', '000000')).status, 401);
    assert.equal((await login(email, 'pin', '482913')).status, 200);
  });

  it('updates the profile name', async () => {
    const { db } = await import('../server/db.ts');
    const { token, user } = await register('profile@example.test');

    const empty = await apiFetch(baseUrl, '/api/settings/profile', { method: 'PATCH', token, body: { fullName: '   ' } });
    assert.equal(empty.status, 400);

    const longName = 'N'.repeat(300);
    const res = await apiFetch(baseUrl, '/api/settings/profile', { method: 'PATCH', token, body: { fullName: longName } });
    assert.equal(res.status, 200);
    const row = db.prepare('SELECT name FROM users WHERE id = ?').get(user.id) as { name: string };
    assert.equal(row.name.length, 120, 'name is truncated to 120 characters');
  });

  it('changes the password only with the current password and a 12+ character new one', async () => {
    const email = 'password@example.test';
    const { token } = await register(email);
    const newPassword = 'a-brand-new-passphrase';

    const wrongOld = await apiFetch(baseUrl, '/api/settings/password', {
      method: 'POST', token, body: { oldPassword: 'not-the-password', newPassword },
    });
    assert.equal(wrongOld.status, 400);

    const tooShort = await apiFetch(baseUrl, '/api/settings/password', {
      method: 'POST', token, body: { oldPassword: PASSWORD, newPassword: 'short' },
    });
    assert.equal(tooShort.status, 400);

    const ok = await apiFetch(baseUrl, '/api/settings/password', {
      method: 'POST', token, body: { oldPassword: PASSWORD, newPassword },
    });
    assert.equal(ok.status, 200);

    assert.equal((await login(email, 'password', PASSWORD)).status, 401);
    assert.equal((await login(email, 'password', newPassword)).status, 200);
  });

  it('changing the password signs out every other session but keeps the current one', async () => {
    const email = 'revoke@example.test';
    const { token: current } = await register(email);
    const other1 = ((await login(email, 'password', PASSWORD)).data as { token: string }).token;
    const other2 = ((await login(email, 'password', PASSWORD)).data as { token: string }).token;
    const bystander = (await register('revoke-bystander@example.test')).token;

    const res = await apiFetch(baseUrl, '/api/settings/password', {
      method: 'POST', token: current, body: { oldPassword: PASSWORD, newPassword: 'rotated-passphrase-2026' },
    });
    assert.equal(res.status, 200);
    assert.equal((res.data as { otherSessionsRevoked: number }).otherSessionsRevoked, 2);

    assert.equal((await apiFetch(baseUrl, '/api/auth/me', { token: current })).status, 200);
    assert.equal((await apiFetch(baseUrl, '/api/auth/me', { token: other1 })).status, 401);
    assert.equal((await apiFetch(baseUrl, '/api/auth/me', { token: other2 })).status, 401);
    assert.equal((await apiFetch(baseUrl, '/api/auth/me', { token: bystander })).status, 200, 'other users are unaffected');
  });

  it('security changes require the current password and change nothing without it', async () => {
    const { db, utcNow } = await import('../server/db.ts');
    const { token, user, recoveryCodes } = await register('reauth@example.test');
    db.prepare("UPDATE users SET google_sub = 'google-sub-reauth' WHERE id = ?").run(user.id);
    const keyId = Number(
      db.prepare(
        'INSERT INTO passkeys (user_id, credential_id, label, public_key_b64, created_at) VALUES (?, ?, ?, ?, ?)'
      ).run(user.id, 'cred-reauth', 'Laptop', 'pk', utcNow()).lastInsertRowid
    );
    const wrong = { currentPassword: 'definitely-not-it' };

    const missing = await apiFetch(baseUrl, '/api/auth/pin', { method: 'POST', token, body: { pin: '135790' } });
    assert.equal(missing.status, 403);

    const attempts = [
      apiFetch(baseUrl, '/api/auth/pin', { method: 'POST', token, body: { pin: '135790', ...wrong } }),
      apiFetch(baseUrl, '/api/auth/recovery-codes/regenerate', { method: 'POST', token, body: wrong }),
      apiFetch(baseUrl, `/api/auth/passkeys/${keyId}`, { method: 'DELETE', token, body: wrong }),
      apiFetch(baseUrl, '/api/auth/google/link', { method: 'DELETE', token, body: wrong }),
      apiFetch(baseUrl, '/api/auth/passkey/register/options', { method: 'POST', token, body: wrong }),
    ];
    for (const res of await Promise.all(attempts)) {
      assert.equal(res.status, 403, JSON.stringify(res.data));
      assert.match((res.data as { error: string }).error, /current password/i);
    }

    const row = db.prepare('SELECT fallback_pin_hash, google_sub FROM users WHERE id = ?').get(user.id) as {
      fallback_pin_hash: string | null; google_sub: string;
    };
    assert.equal(row.fallback_pin_hash, null, 'PIN was not set');
    assert.equal(row.google_sub, 'google-sub-reauth', 'Google stays linked');
    assert.ok(db.prepare('SELECT id FROM passkeys WHERE id = ?').get(keyId), 'passkey still exists');
    assert.equal(
      (await login('reauth@example.test', 'recovery', recoveryCodes[0])).status, 200,
      'original recovery codes still work'
    );
  });

  it('locks PIN sign-in per account after 10 failures from any network until a password sign-in', async () => {
    const { db } = await import('../server/db.ts');
    const email = 'pin-lock@example.test';
    const { token, user } = await register(email);
    await apiFetch(baseUrl, '/api/auth/pin', { method: 'POST', token, body: { pin: '7391', currentPassword: PASSWORD } });

    // Simulate an attacker rotating IP addresses: clear the per-IP and
    // per-email+IP buckets before every guess so only the per-account
    // PIN counter can stop them.
    const rotateIp = () => db.prepare("DELETE FROM auth_rate_limits WHERE bucket NOT LIKE 'auth_pin_fail:%'").run();

    for (let i = 0; i < 10; i++) {
      rotateIp();
      assert.equal((await login(email, 'pin', String(1000 + i))).status, 401);
    }
    rotateIp();
    const locked = await login(email, 'pin', '7391');
    assert.equal(locked.status, 429, 'even the correct PIN is refused once locked');
    assert.match((locked.data as { error: string }).error, /password or a recovery code/);

    rotateIp();
    assert.equal((await login(email, 'password', PASSWORD)).status, 200, 'password sign-in still works');
    assert.equal((await login(email, 'pin', '7391')).status, 200, 'password sign-in unlocks the PIN');
    assert.equal(
      db.prepare('SELECT bucket FROM auth_rate_limits WHERE bucket = ?').get(`auth_pin_fail:${user.id}`),
      undefined
    );
  });
});
