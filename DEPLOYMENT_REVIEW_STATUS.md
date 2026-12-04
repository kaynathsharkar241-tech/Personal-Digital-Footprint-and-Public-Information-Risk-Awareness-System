# Deployment review — 30 November 2026 (status updated 4 December 2026)

## Changes applied

1. **Environment documentation:** `.env.example` now documents `NODE_ENV`, `DISABLE_HMR`, `DISABLE_PHOTO_REVERIFY`, and `PRIVACY_MONITOR_URL`. `AUTO_AI_ASSESS` is set to `false` by default.
2. **Automatic AI assessment:** the real scheduler now calls `isAutomaticAssessmentEnabled(process.env)`. It requires explicit `AUTO_AI_ASSESS=true` and a non-empty, non-placeholder `GEMINI_API_KEY` before making Gemini assessment calls.
3. **Docker runtime:** the Dockerfile now uses the verified official `node:26.13.1-bookworm-slim` image, copies the local native biometric package before `npm ci`, runs the application as UID/GID 10001 (`app`), and declares `/app/instance` as persistent volume storage.
4. **Lockfile diagnostics:** `npm run lockfile:check` reports any mismatch between `package.json` and `package-lock.json`.

## Lockfile — resolved

`package-lock.json` has been regenerated and is synchronized with `package.json`, including the Capacitor packages and the local native biometric plugin. `npm run lockfile:check` passes.

## Local validation — 4 December 2026 (macOS, Node.js 26.13.1)

| Check | Result |
|---|---|
| `npm run lockfile:check` | Passed |
| `npm run lint` (`tsc --noEmit`) | Passed, no errors |
| `npm test` | 84 tests, 10 suites, all passed (includes live free OSINT API calls) |
| `python -m unittest test_face_engine test_face_matcher` | 11 tests passed |
| `npm run build` | Passed; PWA service worker generated |

## Not yet verified

- Docker image build and container startup.
- Render deployment with production `APP_URL`, `PUBLIC_BASE_URL`, `SFACE_COSINE_THRESHOLD` and a canonical HTTPS origin for WebAuthn.
- Manual end-to-end use of the running application, including the three-frame camera sequence on physical devices.
- SFace threshold calibration and anti-spoofing assessment with consented data.
