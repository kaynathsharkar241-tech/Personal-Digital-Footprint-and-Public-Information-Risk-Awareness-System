import assert from 'node:assert/strict';
import { test } from 'node:test';
import crypto from 'node:crypto';
import {
  TEST_INSTANCE_DIR,
  startIsolatedServer,
  cleanupTestInstance,
  apiFetch,
  makeValidPngDataUrl
} from './helpers.ts';

test('Stage 4 monitoring-photo API integration', async () => {
  const { DB_PATH, db } = await import('../server/db.ts');

  assert.ok(
    DB_PATH.startsWith(TEST_INSTANCE_DIR),
    'Must use isolated test database'
  );

  // Isolated account tests use non-face PNG fixtures.
  // No biometric verification is simulated.
  const server = await startIsolatedServer();

  try {
    const register = async (email: string) => {
      const result = await apiFetch(
        server.baseUrl,
        '/api/auth/register',
        {
          method: 'POST',
          body: {
            fullName: 'Photo Security Tester',
            email,
            password: 'StrongPassword#2026!',
            biometricConsent: true,
            selfieDataUrl: makeValidPngDataUrl()
          }
        }
      );

      assert.equal(result.status, 201);
      return result.data.token as string;
    };

    const tokenA = await register(
      'photo-a-' + crypto.randomUUID() + '@example.org'
    );

    const tokenB = await register(
      'photo-b-' + crypto.randomUUID() + '@example.org'
    );

    const imageDataUrl = makeValidPngDataUrl(35, 80, 120);
    const originalImage = Buffer.from(
      imageDataUrl.split(',')[1],
      'base64'
    );

    // Upload a photograph through the real API.
    const uploaded = await apiFetch(
      server.baseUrl,
      '/api/photos',
      {
        method: 'POST',
        token: tokenA,
        body: {
          label: 'Isolated Photo Test',
          imageDataUrl
        }
      }
    );

    assert.equal(uploaded.status, 201);

    const id = uploaded.data.id as number;

    // No verified biometric reference exists for this test user.
    assert.notEqual(uploaded.data.matchResult, 'match');

    const row = db.prepare(
      `SELECT encrypted_image, status, match_result
       FROM monitoring_photos WHERE id = ?`
    ).get(id) as {
      encrypted_image: Buffer;
      status: string;
      match_result: string;
    };

    assert.ok(row, 'Photo must be stored');

    assert.notDeepEqual(
      Buffer.from(row.encrypted_image),
      originalImage,
      'Database must not contain plaintext photograph'
    );

    assert.equal(
      row.match_result,
      uploaded.data.matchResult,
      'Stored screening result must match API response'
    );

    assert.equal(
      row.status,
      'inconclusive',
      'An unverified biometric reference must not be auto-approved'
    );

    // Owner can retrieve the encrypted-at-rest photograph.
    const owner = await apiFetch(
      server.baseUrl,
      `/api/photos/${id}/image`,
      { token: tokenA }
    );

    assert.equal(owner.status, 200);
    assert.deepEqual(owner.data, originalImage);

    // A different account must not access this photograph.
    const stranger = await apiFetch(
      server.baseUrl,
      `/api/photos/${id}/image`,
      { token: tokenB }
    );

    assert.equal(stranger.status, 404);

    // Anonymous requests must also fail.
    const anonymous = await apiFetch(
      server.baseUrl,
      `/api/photos/${id}/image`
    );

    assert.equal(anonymous.status, 401);

    console.log(
      'PASS: Upload, encryption, status persistence, ' +
      'ownership isolation and authentication.'
    );
  } finally {
    await server.close();
    cleanupTestInstance();
  }
});
