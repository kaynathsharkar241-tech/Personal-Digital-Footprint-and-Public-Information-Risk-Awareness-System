# PrivacyMonitor V2 — Biometric and UI Hardening Notes

## Changes in this revision

- Reused the same YuNet detector instance and confidence threshold (`0.85`) for image inspection, liveness processing, and SFace feature extraction. This removes the previous mismatch between `0.85` and `0.90` detection thresholds and avoids loading a duplicate YuNet model during SFace comparison.
- Changed three-frame cloud verification to send all three frames through one Python SFace process. YuNet and SFace are initialized once for the sequence instead of launching a separate comparison process for every frame.
- Added bounded internal diagnostic logging to Python stderr and the Node server logs. Image bytes and facial embeddings are never logged. User-facing errors remain generic and actionable.
- Handled tiny floating-point overshoot in OpenCV cosine similarity (for example, `1.00000009`) by accepting only a narrow numerical tolerance and clamping to the mathematical `[-1, 1]` range.
- Removed the OSINT provider/quota panel and provider-level status details from user-facing dashboard and monitoring views.
- Removed provider catalog/key/quota data from `/api/health`, `/api/monitoring`, `/api/scan`, and scan-history API responses. The former `/api/providers/status` endpoint now returns 404.
- Kept detailed provider telemetry in the server-side database for internal operations.
- Replaced provider configuration errors in public image discovery with generic availability messages. The consent text still identifies Google Programmable Search because users must be told which third party receives their selected identifiers.
- Confirmed that no Reviewer Audit Console component, reviewer token, or reviewer API implementation is present in this archive.

## Validation performed

- `python-ai/test_face_engine.py`: 5 tests passed.
- `python-ai/test_face_matcher.py`: 6 tests passed.
- `scripts/biometric-smoke.py --nasa-sample`: passed on a public sample. The test covered image variations, one different public sample, no-face rejection, and three-frame batch comparison. This is a software smoke test, not a biometric accuracy, demographic fairness, false-acceptance, or false-rejection study.
- TypeScript/TSX syntax transpilation: 75 files parsed with zero syntax errors.
- `node scripts/check-lockfile.mjs`: passed.
- Full `npm ci`, TypeScript type-check, and production build could not be completed in the validation environment because npm registry access timed out. The available Node version there was `22.16.0`, below this project's declared minimum `22.18.0`.

## Render configuration reminder

Render does not automatically load `.env.example`. In the Render service's Environment settings, configure:

- `SFACE_COSINE_THRESHOLD=0.363` — the provisional OpenCV SFace LFW reference value already documented in `.env.example`; it is not locally calibrated for this application's population.
- `APP_URL=https://<your-render-service>.onrender.com`
- `PUBLIC_BASE_URL=https://<your-render-service>.onrender.com`
- `TRUST_PROXY_HOPS=1` — Render serves the app through one proxy. Without this, every visitor shares the proxy's IP address and therefore one set of sign-in and registration rate limits. See the Reverse Proxy Security section of `DEPLOYMENT.md`.

The Dockerfile already sets `FACE_PYTHON_PATH=/usr/local/bin/python`.

After pushing this revision, redeploy the `privacy-monitor-v2-full-replacement` branch on Render. Test with consented development images and actual supported devices before enabling real-user biometric verification.
