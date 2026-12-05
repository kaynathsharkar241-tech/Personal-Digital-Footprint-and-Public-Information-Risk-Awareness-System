# Privacy Monitor — Deployment, Security & Backup Recovery Guide

Privacy Monitor is a self-service progressive web application (React + Vite + TypeScript + Express + Node `node:sqlite`) designed to run in **zero-additional-cost mode** without mandatory paid APIs or external billing accounts (email verification uses Resend, which has a free tier).

---

## 1. Runtime Prerequisites

- **Node.js 22.18+** (built-in `node:sqlite`, native Web Crypto, and unflagged TypeScript type stripping, which `npm start` relies on; tested on Node 22).
- **npm** (or Bun lockfile compatible dependencies).
- Persistent writable storage directory for runtime state (`instance/` by default, or `PRIVACY_INSTANCE_DIR`).
- **HTTPS termination** in production (via reverse proxy such as Cloud Run, Nginx, Caddy, or Cloudflare) so WebAuthn Passkeys, Service Workers (PWA), and `navigator.mediaDevices.getUserMedia` camera access operate in a secure context.

---

## 2. Build & Start Commands

```bash
# Install dependencies
npm install

# Run automated TypeScript verification & integration test suite
npm run lint
npm test

# Build frontend assets & PWA manifest/service worker into dist/
npm run build

# Start production Express server on port 3000 (serves API + dist/)
NODE_ENV=production npm start
```

### Lockfile and Docker build prerequisites

When dependencies change, run `npm install` with access to the npm registry and commit both `package.json` and the generated `package-lock.json`. Then run `npm run lockfile:check`, `npm ci`, `npm run lint`, `npm test`, and `npm run build`. Do not hand-edit transitive lockfile entries. Docker intentionally uses `npm ci` for reproducible builds and copies `mobile/native-biometric/` before installing because it is a local `file:` dependency.

The Docker image uses the exact official `node:26.13.1-bookworm-slim` image for the Node runtime and runs the application as UID/GID `10001` (`app`), not root. `/app/instance` is a Docker volume for persistent database and secret storage. If you bind-mount a host directory there, make it writable by UID `10001`.

For production distribution (the packaging configuration is intended to include the Python biometric engine and required ONNX models, while excluding databases, keys, secrets, virtual environments, caches, and test fixtures):

```bash
npm run package:prod
# Outputs: release/privacy-monitor-prod.zip
```

---

## 3. Environment Variables

### Core Host Configuration

| Variable | Required? | Purpose | Zero-Cost Default |
| --- | --- | --- | --- |
| `PORT` | Optional | Listening port | `3000` |
| `NODE_ENV` | Recommended (`production`) | Enables HSTS, strict production guards, static `dist/` serving | Unset in local development; set to `production` on a direct production deployment |
| `APP_URL` / `PUBLIC_BASE_URL` | Required in prod for WebAuthn / OAuth | Canonical HTTPS origin (e.g. `https://privacy.example.com`) | Auto-detected from request host locally |
| `SESSION_SECRET` | Recommended in prod | HMAC signing key for sessions | Securely auto-generated to `instance/session.secret` |
| `EVIDENCE_KEY` | Recommended for portable vaults | 32-byte encryption key (`hex`, `base64`, or passphrase) for AES-256-GCM blobs | Auto-generated to `instance/encryption.key` |

### Free OSINT & AI Enhancers (Zero Paid Subscriptions)

| Variable | Cost | Effect When Set / Unset |
| --- | --- | --- |
| `GEMINI_API_KEY` | Free tier / AI Studio key | Enables advisory plain-language explanations, takedown drafting, Image Studio, and opt-in 1:1 visual screening. All core scanning, vault encryption, and reporting continue if unset. |
| `URLHAUS_AUTH_KEY` | Free (`auth.abuse.ch`) | Enables URLhaus malicious URL & domain lookup. Marked unavailable honestly if unset. |
| `GITHUB_TOKEN` | Free GitHub PAT | Raises GitHub REST search quota from 10 req/min to 30 req/min. Works unauthenticated when unset. |
| `NVD_API_KEY` | Free NIST NVD key | Raises NVD CVE v2.0 rate limit from 5 req/30s to 50 req/30s. Works unauthenticated when unset. |

The following free OSINT providers require **no API key**:
- **HIBP Pwned Passwords Range API** (k-anonymity SHA-1 5-char prefix)
- **crt.sh Certificate Transparency**
- **IANA RDAP & Cloudflare DNS-over-HTTPS** (SPF / DMARC / DNS)
- **CISA Known Exploited Vulnerabilities (KEV)**
- **Gravatar Profile Hash**, **StopForumSpam**, **Hacker News (Algolia)**, **Wikipedia REST**

### Optional External / Paid Integrations (Disabled by Default)

| Variable | Type | Behavior When Unset |
| --- | --- | --- |
| `BRAVE_API_KEY` | Paid-tier Web Search | Provider explicitly reported as unavailable/skipped — never treated as clean. |
| `HIBP_API_KEY` | Paid HIBP v3 Email API | Provider explicitly reported as unavailable/skipped — never treated as clean. |
| `GOOGLE_API_KEY` + `GOOGLE_CSE_ID` (or `TAVILY_API_KEY`) | Needed for social search | Powers the Facebook / Instagram / TikTok / LinkedIn search. It only finds publicly indexed pages (the app never logs in to or scrapes those sites). Create the Google Programmable Search Engine with **Search the entire web** on. Uses up to 8 queries per scan. |
| `BRIGHTDATA_API_KEY` + `BRIGHTDATA_SERP_ZONE`, `DECODO_API_KEY`, `SERPER_API_KEY`, `SERPAPI_API_KEY`, `ZENSERP_API_KEY`, `EXA_API_KEY`, `LINKUP_API_KEY` | Optional | Google-results search providers that replace Google Programmable Search (closed to new customers, ends 1 January 2027). Each runs only when its key is set, sends at most 3 searches per scan, caches results for 6 hours, and keeps only results that mention a monitored identifier. Free allowances: Bright Data 5,000/month, Decodo free monthly plan, Serper 2,500 once, SerpApi 250/month, Zenserp 50/month, Exa and Linkup free monthly credit. A page or news headline found by several search providers is recorded once. |
| `SERPAPI_API_KEY` (selfie search) | Optional selfie search | Lets a verified user search the web for copies of their enrollment selfie (Identity Manager → *Search the web for your selfie*) with SerpApi's Google Lens API (exact matches). The selfie is shrunk below 500 KB, uploaded to SerpApi only after a per-search consent tick, and SerpApi keeps uploads for up to 30 days. 3 searches per user per day; each search uses 1 SerpApi credit (250 free a month). |
| `RESEND_API_KEY`, `MAIL_FROM` | Resend email delivery | **Needed for email verification.** When set, sign-up is two-step: the account is created only after the six-digit code emailed to the address is confirmed, and an address that already has an account receives a notice instead, so the sign-up form never reveals which emails are registered. If unset, accounts are created immediately (local/demo use), sign-up reports already-registered emails, `/api/auth/verify-email/resend` returns 503, and live scans stay blocked until the email is verified (a verified Google sign-in also satisfies this). |
| `AUTO_AI_ASSESS` | Optional; disabled by default | Automatic assessment is enabled only when this is explicitly `true` AND `GEMINI_API_KEY` is a non-empty, non-placeholder key. At most 5 new findings per scan are assessed. |
| `TURSO_DATABASE_URL` + `TURSO_AUTH_TOKEN` | Needed on hosts that wipe the disk (Render free plan) | Stores an encrypted copy of the database in Turso (free, no card). The copy is restored before the database opens on start-up and updated about once a minute when data changed, and again on shutdown (SIGTERM). Requires `EVIDENCE_KEY`, which encrypts the copy. A crash without shutdown can lose up to about a minute of changes. Do not set these on a development machine that has its own database. |
| `DISABLE_SCHEDULER`, `PRIVACY_DB_PATH`, `PRIVACY_INSTANCE_DIR` | Optional | Disable background scans / relocate the database and instance folder. |
| `DISABLE_HMR` | Optional; development only | Set `true` to disable Vite HMR and file watching in the development server. |
| `DISABLE_PHOTO_REVERIFY` | Optional | Set `true` to disable startup background re-verification of inconclusive monitoring photos. Default is enabled. |
| `PRIVACY_MONITOR_URL` | Desktop wrapper only | Optional URL opened by the desktop shell. Defaults to `http://127.0.0.1:3000`; remote URLs must use HTTPS. |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | Optional Google OIDC | `/api/auth/google/status` reports `{ configured: false }`; password, PIN, recovery code, and WebAuthn passkeys remain fully functional. |

---

### Local YuNet / SFace Configuration

| Variable | Purpose |
| --- | --- |
| `SFACE_COSINE_THRESHOLD` | Cosine-similarity decision threshold for automatic biometric comparison |
| `FACE_PYTHON_PATH` | Optional Python executable path for the local biometric engine |

The provisional development threshold is `0.363`, based on OpenCV's
published SFace LFW benchmark. This is **not** a threshold calibrated
or validated on Privacy Monitor's deployment population.

For Render deployments, `.env.example` is documentation only and is not
loaded automatically. Add `SFACE_COSINE_THRESHOLD=0.363` in the service's
Environment settings if this provisional reference is the selected test
configuration. The Dockerfile sets `FACE_PYTHON_PATH=/usr/local/bin/python`.

Official reference:
https://docs.opencv.org/4.x/d0/dd4/tutorial_dnn_face.html

The application must not treat missing, invalid, or inconclusive
biometric comparisons as successful verification.

Production deployment requires separate security, biometric,
and end-to-end validation. A Docker image must also contain the
Python runtime, required Python dependencies, YuNet model,
and SFace model. Packaging source files alone is not sufficient.

## 4. Google OAuth Callback Setup (Optional)

If enabling optional Google OpenID Connect sign-in:
1. Create an OAuth 2.0 Web Application client in Google Cloud Console.
2. Add Authorized Redirect URI: `<PUBLIC_BASE_URL>/api/auth/google/callback`.
3. Set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `APP_URL` / `PUBLIC_BASE_URL`.
4. Note that Privacy Monitor preserves biometric enrollment consent: Google Sign-In links to or authenticates existing enrolled accounts.

---

## 5. Key Management, Encrypted Backup & Disaster Recovery

Privacy Monitor encrypts all uploaded selfies, monitoring photos, Image Studio files, and case evidence at rest using **AES-256-GCM** with `EVIDENCE_KEY` (or `instance/encryption.key`).

**Critical Rule:** Encrypted database backups (`.pmbackup`) deliberately exclude host secrets and encryption keys (`encryption.key`, `session.secret`, `.env`) so compromised archives cannot decrypt stored blobs alone.

### Backup Procedure
There is deliberately **no web endpoint** for backup or restore; these are operator commands run on the server.
1. Preserve **`EVIDENCE_KEY`** (or back up `instance/encryption.key`) in a separate password manager or KMS secret store.
2. Run `BACKUP_PASSPHRASE='<12+ chars>' npm run backup -- export backups/privacy-monitor.pmbackup`.
   - Creates a `VACUUM INTO` atomic SQLite snapshot encrypted with **AES-256-GCM** + **scrypt** key derivation and verifies SQLite integrity. The file is written with mode 0600 and an existing file is never overwritten.

### Verification & Restoration Procedure
1. Restore `EVIDENCE_KEY` / `instance/encryption.key` on the target server first so stored encrypted photos and case evidence decrypt cleanly.
2. Verify: `BACKUP_PASSPHRASE='…' npm run backup -- verify backups/privacy-monitor.pmbackup` (AEAD decryption + SHA-256 check + SQLite `PRAGMA integrity_check`).
3. **Stop the server**, then restore: `BACKUP_PASSPHRASE='…' npm run backup -- restore backups/privacy-monitor.pmbackup`, and start the server again.

---

## 6. Known Operational & Architectural Boundaries

- **Automatic Biometric Verification:** Registration uses local YuNet face detection and image-quality screening. Following the existing three-frame camera/liveness workflow, OpenCV SFace compares the enrolled reference with captured frames. The automatic decision requires successful liveness processing and three valid comparisons meeting the configured similarity threshold. Successful decisions record `biometric_verified`. There is no manual reviewer: identity and every monitoring photo are verified automatically. Once an account is `biometric_verified`, each uploaded photo is compared locally (YuNet quality check plus SFace) with the enrolled selfie and marked `verified` (match), `rejected` (no match) or `inconclusive` (no usable face, or comparison unavailable). Photos uploaded earlier, or left inconclusive, are re-verified automatically after the account passes biometric verification and on server start. Opt-in Gemini screening is advisory only and never verifies a photo.
- **Biometric Limitations:** The current liveness implementation is not certified anti-spoofing. SFace scores are not probabilities of identity. A face match does not establish legal identity, photograph ownership, or misuse. Webcam-based validation and deployment-specific threshold evaluation remain outstanding.
- **Passkeys (WebAuthn):** Bound to the Relying Party ID (`RP ID`) matching the active hostname (`localhost` or your deployed domain). Moving domains requires registering a new passkey for the new hostname.
- **SQLite Concurrency:** Uses WAL mode and single-process Node `node:sqlite`. Designed for single-node deployments rather than multi-container horizontal replicas sharing one disk file.


### Reverse Proxy Security

Set `TRUST_PROXY_HOPS=0` for direct or local connections.

For deployment behind exactly one trusted reverse proxy,
set `TRUST_PROXY_HOPS=1`, provided the application cannot
be accessed directly and the proxy correctly manages
forwarded headers.

**Render:** set `TRUST_PROXY_HOPS=1`. Render terminates HTTPS at one
proxy in front of the service and the container port is not reachable
directly. With the default `0`, every visitor appears to come from the
proxy's address, so all users share one set of per-IP rate limits
(for example, 30 sign-in requests per 15 minutes for everyone combined)
and one person's failed attempts can lock others out.

Set `PUBLIC_BASE_URL` to the application's canonical HTTPS
URL for OAuth and WebAuthn integrations.

Do not expose the application's internal HTTP port directly
when relying on trusted proxy headers.
