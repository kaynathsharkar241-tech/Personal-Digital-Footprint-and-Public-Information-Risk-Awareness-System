# Deployment review — 30 November 2026

## Changes applied

1. **Environment documentation:** `.env.example` now documents `NODE_ENV`, `DISABLE_HMR`, `DISABLE_PHOTO_REVERIFY`, and `PRIVACY_MONITOR_URL`. `AUTO_AI_ASSESS` is set to `false` by default.
2. **Automatic AI assessment:** the real scheduler now calls `isAutomaticAssessmentEnabled(process.env)`. It requires explicit `AUTO_AI_ASSESS=true` and a non-empty, non-placeholder `GEMINI_API_KEY` before making Gemini assessment calls.
3. **Docker runtime:** the Dockerfile now uses the verified official `node:26.13.1-bookworm-slim` image, copies the local native biometric package before `npm ci`, runs the application as UID/GID 10001 (`app`), and declares `/app/instance` as persistent volume storage.
4. **Lockfile diagnostics:** added `npm run lockfile:check` and `LOCKFILE_REFRESH_REQUIRED.md` so the missing dependency entries are reported precisely and can be checked after regeneration.

## One required action remains

`package-lock.json` is **still stale**. This workspace could not resolve `registry.npmjs.org` (`EAI_AGAIN`), so `npm install` could not be completed here. The lockfile was intentionally not hand-edited: inventing package versions or integrity hashes would make reproducible installation unsafe.

On a machine with npm registry access and Node.js 22.18+ (Node 26 LTS is recommended), run:

```bash
npm install --no-audit --no-fund
npm run lockfile:check
npm ci
npm run lint
npm test
npm run build
```

Commit `package.json` and the regenerated `package-lock.json` together. Until that is done, Docker's `npm ci` step is expected to fail.

## Validation limits in this workspace

- Static source/configuration checks passed.
- `npm run lockfile:check` correctly reports the five missing Capacitor/local-plugin root entries.
- Full npm tests and Vite build were not run because dependencies are not installed and the npm registry was unreachable.
- Docker image build was not run because the Docker CLI is unavailable in this workspace.
- The extracted project has no `.git` metadata, so no commit could be created here.
