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

async function clearLoginBuckets() {
  const { db } = await import('../server/db.ts');
  db.prepare("DELETE FROM auth_rate_limits WHERE bucket LIKE 'auth_login%' OR bucket LIKE 'auth_register_ip:%'").run();
}

function login(email: string, method: string, secret: string) {
  return apiFetch(baseUrl, '/api/auth/login', { method: 'POST', body: { email, method, secret } });
}

describe('Sign-in does not reveal whether an account exists', () => {
  before(async () => {
    const { DB_PATH } = await import('../server/db.ts');
    assert.ok(DB_PATH.startsWith(TEST_INSTANCE_DIR), 'Test must never touch live instance DB');
    const srv = await startIsolatedServer(false);
    baseUrl = srv.baseUrl;
    closeServer = srv.close;
    await clearLoginBuckets();
    const reg = await apiFetch(baseUrl, '/api/auth/register', {
      method: 'POST',
      body: {
        fullName: 'Enum Tester', email: 'exists@example.test', password: 'correct-horse-battery-1',
        biometricConsent: true, selfieDataUrl: makeValidPngDataUrl(),
      },
    });
    assert.equal(reg.status, 201);
  });

  after(async () => {
    if (closeServer) await closeServer();
    cleanupTestInstance();
  });

  it('gives the same answer for an unknown email, a wrong password, a wrong recovery code and a missing PIN', async () => {
    const responses = [];
    for (const [email, method, secret] of [
      ['nobody@example.test', 'password', 'whatever-123'],
      ['exists@example.test', 'password', 'wrong-password-123'],
      ['nobody@example.test', 'pin', '123456'],
      ['exists@example.test', 'pin', '123456'],
      ['nobody@example.test', 'recovery', 'ABCD-EFGH'],
      ['exists@example.test', 'recovery', 'ABCD-EFGH'],
    ]) {
      await clearLoginBuckets();
      const res = await login(email, method, secret);
      responses.push({ status: res.status, body: JSON.stringify(res.data) });
    }
    for (const r of responses) assert.deepEqual(r, { status: 401, body: JSON.stringify({ error: 'Invalid credentials.' }) });
  });

  it('takes about as long for an unknown email as for a wrong password', async () => {
    const time = async (email: string) => {
      await clearLoginBuckets();
      const start = performance.now();
      await login(email, 'password', 'wrong-password-123');
      return performance.now() - start;
    };
    await time('warmup@example.test');
    const median = (xs: number[]) => xs.sort((a, b) => a - b)[Math.floor(xs.length / 2)];
    const unknown: number[] = [];
    const known: number[] = [];
    for (let i = 0; i < 5; i++) {
      unknown.push(await time('nobody@example.test'));
      known.push(await time('exists@example.test'));
    }
    // The password check (scrypt) dominates; an unknown email must not skip it.
    assert.ok(median(unknown) > median(known) * 0.5, `unknown ${median(unknown).toFixed(1)}ms vs known ${median(known).toFixed(1)}ms`);
  });

  it('locks out an unknown email and a real one with the same message', async () => {
    const lockMessage = async (email: string) => {
      await clearLoginBuckets();
      let last;
      for (let i = 0; i < 5; i++) last = await login(email, 'password', 'wrong-password-123');
      return { status: last!.status, error: String((last!.data as { error: string }).error).replace(/\d+/g, 'N') };
    };
    assert.deepEqual(await lockMessage('nobody@example.test'), await lockMessage('exists@example.test'));
  });
});
