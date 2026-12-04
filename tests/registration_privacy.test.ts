import assert from 'node:assert/strict';
import { after, before, beforeEach, describe, it } from 'node:test';
import { getDeliveredMessages, getDeliveredOTP, installEmailMock, registerWithEmailCode } from './emailMock.ts';
import {
  TEST_INSTANCE_DIR,
  apiFetch,
  cleanupTestInstance,
  makeValidPngDataUrl,
  startIsolatedServer,
} from './helpers.ts';

let baseUrl = '';
let closeServer: (() => Promise<void>) | null = null;
let restoreEmailMock: (() => void) | null = null;

const form = (email: string, extra: Record<string, unknown> = {}) => ({
  fullName: 'Signup Tester',
  email,
  password: 'correct-horse-battery-1',
  biometricConsent: true,
  selfieDataUrl: makeValidPngDataUrl(),
  ...extra,
});

function startSignup(body: Record<string, unknown>) {
  return apiFetch(baseUrl, '/api/auth/register', { method: 'POST', body });
}
function confirm(email: string, code: string) {
  return apiFetch(baseUrl, '/api/auth/register/confirm', { method: 'POST', body: { email, code } });
}

describe('Sign-up does not reveal whether an email already has an account', () => {
  before(async () => {
    const { DB_PATH } = await import('../server/db.ts');
    assert.ok(DB_PATH.startsWith(TEST_INSTANCE_DIR), 'Test must never touch live instance DB');
    restoreEmailMock = installEmailMock();
    const srv = await startIsolatedServer(false);
    baseUrl = srv.baseUrl;
    closeServer = srv.close;
    const existing = await registerWithEmailCode(apiFetch, baseUrl, form('taken@example.test'));
    assert.equal(existing.status, 201, JSON.stringify(existing.data));
  });

  beforeEach(async () => {
    const { db } = await import('../server/db.ts');
    db.prepare("DELETE FROM auth_rate_limits WHERE bucket LIKE 'auth_register_ip:%' OR bucket LIKE 'register_%'").run();
    getDeliveredMessages().length = 0;
  });

  after(async () => {
    if (closeServer) await closeServer();
    restoreEmailMock?.();
    cleanupTestInstance();
  });

  it('answers a new email and a taken email identically', async () => {
    const fresh = await startSignup(form('fresh@example.test'));
    const taken = await startSignup(form('Taken@Example.test'));
    assert.equal(fresh.status, 202);
    assert.equal(taken.status, 202);
    const strip = (d: { email: string }) => ({ ...d, email: '' });
    assert.deepEqual(strip(taken.data), strip(fresh.data));
    assert.equal(taken.data.token, undefined, 'no session until the code is confirmed');
  });

  it('emails a code to a new address and a notice, without a code, to an existing one', async () => {
    await startSignup(form('newcode@example.test'));
    await startSignup(form('taken@example.test'));
    const messages = getDeliveredMessages();
    const toNew = messages.find((m) => m.to === 'newcode@example.test');
    const toTaken = messages.find((m) => m.to === 'taken@example.test');
    assert.match(toNew!.text, /\b\d{6}\b/);
    assert.match(toTaken!.text, /already exists/);
    assert.doesNotMatch(toTaken!.text, /\b\d{6}\b/, 'the notice carries no usable code');

    // At most one notice per 15 minutes, so the form cannot be used to spam the owner.
    await startSignup(form('taken@example.test'));
    assert.equal(getDeliveredMessages().filter((m) => m.to === 'taken@example.test').length, 1);
  });

  it('creates the account only after the right code, and verifies the email', async () => {
    const { db } = await import('../server/db.ts');
    const email = 'confirm@example.test';
    await startSignup(form(email, { aiBiometricConsent: true }));
    assert.equal(db.prepare('SELECT id FROM users WHERE email = ?').get(email), undefined, 'no account yet');

    const code = getDeliveredOTP(email);
    const wrong = code === '000000' ? '111111' : '000000';
    assert.equal((await confirm(email, wrong)).status, 400);
    assert.equal((await confirm(email, 'abc')).status, 400);

    const ok = await confirm(email, code);
    assert.equal(ok.status, 201, JSON.stringify(ok.data));
    assert.ok(ok.data.token);
    assert.equal(ok.data.recoveryCodes.length, 8);
    assert.equal(ok.data.user.emailVerified, true);
    assert.equal(ok.data.user.aiBiometricConsent, true);

    const me = await apiFetch(baseUrl, '/api/identity/selfie', { token: ok.data.token });
    assert.equal(me.status, 200, 'the enrollment selfie carried over from the pending sign-up');
    assert.equal((await confirm(email, code)).status, 400, 'the code is single-use');
  });

  it('gives a taken email the same "invalid code" answer as a wrong code', async () => {
    await startSignup(form('taken@example.test'));
    const a = await confirm('taken@example.test', '123456');
    await startSignup(form('wrongcode@example.test'));
    const code = getDeliveredOTP('wrongcode@example.test');
    const b = await confirm('wrongcode@example.test', code === '123456' ? '654321' : '123456');
    assert.deepEqual(a, b);
  });

  it('drops a pending sign-up after 5 wrong codes', async () => {
    const email = 'guess@example.test';
    await startSignup(form(email));
    const code = getDeliveredOTP(email);
    const wrong = code === '000000' ? '111111' : '000000';
    for (let i = 0; i < 5; i++) assert.equal((await confirm(email, wrong)).status, 400);
    assert.equal((await confirm(email, code)).status, 400, 'the right code no longer works');
  });

  it('never backs up pending sign-ups', async () => {
    const { createEncryptedBackup, decryptAndValidateBackup } = await import('../server/backup.ts');
    await startSignup(form('pending-backup@example.test'));
    const backup = createEncryptedBackup('backup-passphrase-2026');
    const counts = decryptAndValidateBackup(backup.archiveBuffer, 'backup-passphrase-2026').tableCounts;
    assert.equal(counts.pending_registrations, undefined);
  });
});
