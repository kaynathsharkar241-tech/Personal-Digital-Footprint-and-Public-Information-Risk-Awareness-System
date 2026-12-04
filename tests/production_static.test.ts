import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { cleanupTestInstance } from './helpers.ts';

// Exercises the production static-file setup (isProd, no Vite).
// Assertions about built files run only when `npm run build` has produced dist/.
const distDir = path.resolve(process.cwd(), 'dist');
const hasBuild = fs.existsSync(path.join(distDir, 'index.html'));

let baseUrl = '';
let server: http.Server;

describe('Production static file serving', () => {
  before(async () => {
    const { createApp } = await import('../server/app.ts');
    const app = await createApp({ isProd: true, enrollmentInspector: async () => ({ status: 'accepted' as const }) });
    server = http.createServer(app);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address() as { port: number };
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    cleanupTestInstance();
  });

  it('never serves the native face models over HTTP', async () => {
    for (const file of ['face_recognition_sface_2021dec.onnx', 'face_detection_yunet_2023mar.onnx', '']) {
      const res = await fetch(`${baseUrl}/biometric/${file}`);
      assert.equal(res.status, 404, file);
      assert.match(res.headers.get('content-type') || '', /application\/json/);
      await res.arrayBuffer();
    }
  });

  it('caches hashed build assets for a year, but not the app page or service worker', { skip: !hasBuild && 'no dist/ build' }, async () => {
    const asset = fs.readdirSync(path.join(distDir, 'assets')).find((f) => f.endsWith('.js'))!;
    const assetRes = await fetch(`${baseUrl}/assets/${asset}`);
    assert.equal(assetRes.status, 200);
    assert.match(assetRes.headers.get('cache-control') || '', /max-age=31536000, immutable/);
    await assetRes.arrayBuffer();

    for (const p of ['/', '/sw.js', '/manifest.webmanifest', '/dashboard']) {
      const res = await fetch(`${baseUrl}${p}`);
      assert.equal(res.status, 200, p);
      assert.match(res.headers.get('cache-control') || '', /max-age=0/, p);
      await res.arrayBuffer();
    }
    const missing = await fetch(`${baseUrl}/assets/does-not-exist.js`);
    assert.equal(missing.status, 404, 'a missing build asset is a 404, not the HTML app page');
    await missing.arrayBuffer();
  });
});
