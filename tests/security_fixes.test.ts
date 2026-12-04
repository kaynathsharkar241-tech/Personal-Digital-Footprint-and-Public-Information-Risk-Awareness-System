import assert from 'node:assert/strict';
import { after, test } from 'node:test';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// Security tests must NEVER write keys or databases into the live instance/.
const previousInstance = process.env.PRIVACY_INSTANCE_DIR;
const testInstance = fs.mkdtempSync(path.join(os.tmpdir(), 'pm-crypto-test-'));
process.env.PRIVACY_INSTANCE_DIR = testInstance;
const { generateRecoveryCodes, sha256Hex, encryptBuffer, decryptBuffer,
  hashSecret, verifySecret, generateToken } = await import('../server/crypto.ts');
after(() => {
  fs.rmSync(testInstance, { recursive: true, force: true });
  if (previousInstance === undefined) delete process.env.PRIVACY_INSTANCE_DIR;
  else process.env.PRIVACY_INSTANCE_DIR = previousInstance;
});
import { evidenceAttachmentHeader } from '../server/evidenceHeaders.ts';
import { isAutomaticAssessmentEnabled } from '../server/autoAssessmentPolicy.ts';

test('recovery code batch contains eight unique 80-bit codes', () => {
  const codes = generateRecoveryCodes();
  assert.equal(codes.length, 8);
  assert.equal(new Set(codes.map((c) => c.plain)).size, 8);
  for (const code of codes) {
    assert.match(code.plain, /^PM-(?:[A-F0-9]{4}-){4}[A-F0-9]{4}$/);
    assert.equal(code.hash, sha256Hex(code.plain));
  }
});

test('recovery code generation honors requested count', () => {
  assert.equal(generateRecoveryCodes(3).length, 3);
});

test('download filename strips path separators and controls', () => {
  const header = evidenceAttachmentHeader('../private\\secret\r\nfilename="attack.txt"');
  assert.ok(!header.includes('\r'));
  assert.ok(!header.includes('\n'));
  assert.match(header, /^attachment; filename="[^"\r\n]+"; filename\*=UTF-8''/);
  assert.ok(header.includes('private_secret'));
});

test('download filename encodes Unicode safely', () => {
  const header = evidenceAttachmentHeader('résumé(1).pdf');
  assert.ok(header.includes('filename*=UTF-8'));
  assert.ok(header.includes('%C3%A9'));
  assert.ok(header.includes('%28'));
  assert.ok(!header.includes('résumé'));
});

test('download filename falls back when empty', () => {
  assert.ok(evidenceAttachmentHeader('').includes('filename="evidence"'));
  assert.ok(evidenceAttachmentHeader('\n\r').includes('filename="__"'));
});

test('download filename prevents quoted-header delimiter injection', () => {
  const h = evidenceAttachmentHeader('a"; filename="b.txt');
  assert.equal((h.match(/; filename=/g) || []).length, 1);
  assert.equal((h.match(/; filename\*=/g) || []).length, 1);
});

test('automatic third-party assessment is disabled by default, even with API key', () => {
  assert.equal(isAutomaticAssessmentEnabled({ GEMINI_API_KEY: 'valid-key' }), false);
  assert.equal(isAutomaticAssessmentEnabled({ AUTO_AI_ASSESS: 'false', GEMINI_API_KEY: 'valid-key' }), false);
});

test('automatic third-party assessment requires explicit flag and API key', () => {
  assert.equal(isAutomaticAssessmentEnabled({ AUTO_AI_ASSESS: 'true', GEMINI_API_KEY: '' }), false);
  assert.equal(isAutomaticAssessmentEnabled({ AUTO_AI_ASSESS: 'true', GEMINI_API_KEY: 'MY_GEMINI_API_KEY' }), false);
  assert.equal(isAutomaticAssessmentEnabled({ AUTO_AI_ASSESS: 'true', GEMINI_API_KEY: 'valid-key' }), true);
});

test('scheduler uses the explicit automatic-assessment opt-in policy', () => {
  const scheduler = fs.readFileSync(new URL('../server/scheduler.ts', import.meta.url), 'utf8');
  assert.match(scheduler, /isAutomaticAssessmentEnabled/);
  assert.match(scheduler, /if \(!isAutomaticAssessmentEnabled\(process\.env\)\) return/);
});

test('sample environment keeps automatic AI assessment disabled by default', () => {
  const sampleEnv = fs.readFileSync(new URL('../.env.example', import.meta.url), 'utf8');
  assert.match(sampleEnv, /^AUTO_AI_ASSESS="false"$/m);
});

test('AES-256-GCM evidence encrypts and decrypts exact bytes', () => {
  const plaintext = Buffer.from('isolated encryption test fixture', 'utf8');
  const first = encryptBuffer(plaintext);
  const second = encryptBuffer(plaintext);
  assert.notDeepEqual(first.iv, second.iv);
  assert.notDeepEqual(first.encrypted, plaintext);
  assert.deepEqual(decryptBuffer(first.encrypted, first.iv, first.authTag), plaintext);
});

test('AES-256-GCM rejects tampered encrypted evidence', () => {
  const fixture = encryptBuffer(Buffer.from('tamper test', 'utf8'));
  const tampered = Buffer.from(fixture.encrypted);
  tampered[0] ^= 1;
  assert.throws(() => decryptBuffer(tampered, fixture.iv, fixture.authTag));
  const wrongTag = Buffer.from(fixture.authTag);
  wrongTag[0] ^= 1;
  assert.throws(() => decryptBuffer(fixture.encrypted, fixture.iv, wrongTag));
});

test('scrypt hashed secret accepts correct secret, rejects wrong one', () => {
  const hash = hashSecret('isolated-test-secret');
  assert.equal(verifySecret('isolated-test-secret', hash), true);
  assert.equal(verifySecret('wrong-secret', hash), false);
});

test('session tokens are random and hashes match raw tokens', () => {
  const a = generateToken();
  const b = generateToken();
  assert.notEqual(a.raw, b.raw);
  assert.equal(a.hash, sha256Hex(a.raw));
  assert.equal(b.hash, sha256Hex(b.raw));
});

test('download filename tolerates invalid Unicode without throwing', () => {
  const header = evidenceAttachmentHeader('file-\ud800.txt');
  assert.ok(header.startsWith('attachment; filename='));
  assert.ok(header.includes('%EF%BF%BD'));
});
