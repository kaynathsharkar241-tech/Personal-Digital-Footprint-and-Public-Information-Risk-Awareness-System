import assert from 'node:assert/strict';
import { test } from 'node:test';
import fs from 'node:fs';

const dockerfile = fs.readFileSync(new URL('../Dockerfile', import.meta.url), 'utf8');
const envExample = fs.readFileSync(new URL('../.env.example', import.meta.url), 'utf8');

test('Docker installs the local native plugin before npm ci and runs as non-root', () => {
  assert.match(dockerfile, /^FROM node:26\.13\.1-bookworm-slim AS node-runtime/m);
  assert.ok(dockerfile.indexOf('COPY mobile/native-biometric ./mobile/native-biometric') < dockerfile.indexOf('RUN npm ci'));
  assert.match(dockerfile, /USER app:app/);
  assert.match(dockerfile, /useradd --uid 10001/);
  assert.match(dockerfile, /VOLUME \[\"\/app\/instance\"\]/);
  assert.doesNotMatch(dockerfile, /^USER root$/m);
});

test('sample environment documents the runtime switches and keeps auto assessment off', () => {
  for (const variable of ['DISABLE_HMR', 'DISABLE_PHOTO_REVERIFY', 'NODE_ENV', 'PRIVACY_MONITOR_URL']) {
    assert.ok(envExample.includes(variable), `${variable} missing from .env.example`);
  }
  assert.match(envExample, /^AUTO_AI_ASSESS="false"$/m);
});
