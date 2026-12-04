# Privacy Monitor V2 — Final development handoff

## Source reviewed

This integration was prepared from the user-supplied `PrivacyMonitor-V2-Final-Development-Review.zip` (97 files).
It is a **source-level development update**, not a tested or production-certified build.

## Applied, additive fixes

- Identity screen now displays the actual authenticated `/api/identity/verification-readiness` result, including unavailable configuration.
- Monitoring-photo selection checks browser MIME and 10 MB storage limit before converting to base64, and explains the stricter 3 MB local SFace inspection limit. Existing 10 MB storage and photo encryption are unchanged.
- The Reviewer Console and all human-review approval workflow are removed. Identity and photo verification use the automatic local biometric workflow.
- Added an account-scoped Identity Manager for authorized names, emails, usernames, phone numbers, domains, social-profile URLs and other identifiers.
- Authorized Identity Manager identifiers are included in existing OSINT scan terms while the existing scan authorization gates remain active.
- Added Google Programmable Search Images integration with verified-email and biometric-enrollment gates, explicit per-search authorization and account rate limiting. This is text-based public image search, not reverse-image search or facial recognition.
- Backend photo-upload messaging no longer promises manual review when no such review has been queued.
- Backend refers to a *configured* rather than *calibrated* SFace threshold.

## Existing features explicitly preserved

Authentication, email OTP, passkeys, identity enrollment, automatic YuNet/SFace verification and three-frame sequence, encrypted photos and evidence, OSINT providers and authorization gates, findings and Safe Library, cases and reports, dashboard/PWA, Dockerfile, and packaging script. No reviewer console, reviewer account, or human approval queue is included.

## Configuration and deployment notes

- The `SFACE_COSINE_THRESHOLD=0.363` setting documented in `.env.example` is a **provisional OpenCV LFW benchmark threshold**, not project-specific calibration or measured error rates. The archive excludes the user's private `.env`; configure it in the local environment as appropriate.
- Retain local databases, session secrets, and evidence encryption keys. Do not replace them with files from this ZIP.
- Production WebAuthn/OAuth requires a known canonical HTTPS public origin and the correct reverse-proxy configuration.
- Real OSINT results must always come from real configured providers, and unavailable providers must not be replaced by invented findings.

## Testing status

None of the testing below was executed during the original integration. Since then (4 December 2026), TypeScript compilation, the automated Node test suite (84 tests, including live free-provider checks), the Python face-engine unit tests and the production build have been run and pass; see `DEPLOYMENT_REVIEW_STATUS.md`.

Still outstanding: three-frame physical-camera validation, threshold calibration, anti-spoofing assessment, Docker build and runtime startup, and security/deployment verification on the production host.

## Applying the updated source

Back up the current project first. Merge the changed files rather than replacing any private `.env`, `instance/` directory, or database. This archive deliberately contains neither private credentials nor live findings.
