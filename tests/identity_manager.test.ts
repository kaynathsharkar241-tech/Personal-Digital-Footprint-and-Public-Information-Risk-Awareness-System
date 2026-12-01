import test from 'node:test';
import assert from 'node:assert/strict';
import { buildImageSearchQuery, normalizeIdentityAsset } from '../server/identityManager.ts';

test('normalizes identity asset values without changing the display value', () => {
  const asset = normalizeIdentityAsset('email', ' Person@Example.com ');
  assert.equal(asset.type, 'email');
  assert.equal(asset.value, 'Person@Example.com');
  assert.equal(asset.normalizedValue, 'person@example.com');
});

test('rejects unsupported identifier types and malformed emails', () => {
  assert.throws(() => normalizeIdentityAsset('password', 'secret'), /supported identity/);
  assert.throws(() => normalizeIdentityAsset('email', 'not-an-email'), /valid email/);
});

test('rejects phone values that contain too few digits', () => {
  assert.throws(() => normalizeIdentityAsset('phone', '-------'), /seven digits/);
  assert.equal(normalizeIdentityAsset('phone', '+1 202 555 0100').normalizedValue, '+12025550100');
});

test('validates domains and HTTPS social profile URLs', () => {
  assert.equal(normalizeIdentityAsset('domain', 'example.org').normalizedValue, 'example.org');
  assert.throws(() => normalizeIdentityAsset('domain', 'not a domain'), /valid domain/);
  assert.throws(() => normalizeIdentityAsset('social_profile', 'http://example.org/user'), /HTTPS/);
});

test('requires bounded non-empty values for image search', () => {
  assert.throws(() => buildImageSearchQuery([]), /at least one/);
  assert.throws(() => buildImageSearchQuery(['x'.repeat(201)]), /at least one/);
});

test('builds a bounded quoted query and escapes embedded quotes', () => {
  const query = buildImageSearchQuery(['Alice Example', 'alice@example.org', '"unsafe"']);
  assert.equal(query, '"Alice Example" OR "alice@example.org" OR " unsafe "');
  assert.equal((buildImageSearchQuery(['alpha','beta','gamma','delta']).match(/ OR /g) || []).length, 2);
});
