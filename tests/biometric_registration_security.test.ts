import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {
  apiFetch,
  makeValidPngDataUrl,
  cleanupTestInstance
} from './helpers.ts';

test('real biometric registration security', async () => {
  const { createApp } = await import('../server/app.ts');
  const { db } = await import('../server/db.ts');

  // No test-only enrollment inspector is supplied.
  const app = await createApp({
    isProd: false,
    skipVite: true
  });

  const server = http.createServer(app);

  await new Promise<void>(resolve => {
    server.listen(0, '127.0.0.1', resolve);
  });

  try {
    const address = server.address();

    if (!address || typeof address === 'string') {
      throw new Error('Test server address unavailable');
    }

    const baseUrl = `http://127.0.0.1:${address.port}`;

    const registration = await apiFetch(
      baseUrl,
      '/api/auth/register',
      {
        method: 'POST',
        body: {
          fullName: 'Invalid Biometric Test',
          email: 'invalid-biometric@example.org',
          password: 'StrongPassword#2026!',
          biometricConsent: true,
          selfieDataUrl: makeValidPngDataUrl()
        }
      }
    );

    assert.equal(
      registration.status,
      422,
      'An image without a real detectable face must be rejected'
    );

    const row = db.prepare(
      'SELECT id FROM users WHERE email = ?'
    ).get('invalid-biometric@example.org');

    assert.equal(
      row,
      undefined,
      'Rejected biometric registration must not create an account'
    );

    const challenge = await apiFetch(
      baseUrl,
      '/api/liveness/challenge/finish',
      {
        method: 'POST',
        body: {
          challengeId: 'local_seq_invalid',
          frames: []
        }
      }
    );

    assert.equal(
      challenge.status,
      401,
      'Unauthenticated camera verification must be rejected'
    );
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close(err => err ? reject(err) : resolve());
    });
    cleanupTestInstance();
  }
});
