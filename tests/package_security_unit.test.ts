import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { createDeterministicZip, isForbiddenArchivePath, listZipEntryNames } from '../scripts/package-prod.ts';

const fixtureRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'pm-package-test-'));
const root = path.join(fixtureRoot, 'project');
fs.mkdirSync(path.join(root, 'src'), { recursive: true });
fs.mkdirSync(path.join(root, 'instance'), { recursive: true });
fs.writeFileSync(path.join(root, 'package.json'), '{"name":"isolated-pm-package"}\n');
fs.writeFileSync(path.join(root, 'src', 'main.ts'), 'export const ok = true;\n');
fs.writeFileSync(path.join(root, 'instance', 'evidence.key'), 'TEST FIXTURE SECRET');

const outside = path.join(fixtureRoot, 'outside.key');
fs.writeFileSync(outside, 'TEST FIXTURE SECRET');
fs.symlinkSync(outside, path.join(root, 'src', 'linked-file.txt'));

after(() => fs.rmSync(fixtureRoot, { recursive: true, force: true }));

test('packaging rejects known sensitive paths', () => {
  for (const name of ['instance/privacy.sqlite3', '.env', 'src/access.key', 'server/a.secret', 'data.sqlite3-wal']) {
    assert.equal(isForbiddenArchivePath(name), true, name);
  }
  assert.equal(isForbiddenArchivePath('server/app.ts'), false);
});

test('production ZIP includes project source and excludes instance secrets', () => {
  const archive = path.join(fixtureRoot, 'one.zip');
  const result = createDeterministicZip(root, archive);
  const names = listZipEntryNames(archive);
  assert.deepEqual(names, ['package.json', 'src/main.ts']);
  assert.deepEqual(names, result.files);
  assert.ok(result.bytes > 0);
});

test('production ZIP never follows symlinks to files outside project', () => {
  const archive = path.join(fixtureRoot, 'link-test.zip');
  createDeterministicZip(root, archive);
  assert.ok(!listZipEntryNames(archive).some((name) => name.includes('linked-file')));
});

test('production ZIP is byte-for-byte deterministic', () => {
  const first = path.join(fixtureRoot, 'repeat1.zip');
  const second = path.join(fixtureRoot, 'repeat2.zip');
  createDeterministicZip(root, first);
  createDeterministicZip(root, second);
  assert.deepEqual(fs.readFileSync(first), fs.readFileSync(second));
});

test('production ZIP refuses an unexpected key inside a public source folder', () => {
  const key = path.join(root, 'src', 'unexpected.key');
  fs.writeFileSync(key, 'ISOLATED TEST KEY');
  try {
    assert.throws(() => createDeterministicZip(root, path.join(fixtureRoot, 'reject.zip')), /sensitive|excluded/i);
  } finally {
    fs.unlinkSync(key);
  }
});
