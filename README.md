# Privacy Monitor — React + Express

Privacy Monitor is a single React/TypeScript frontend with an Express/TypeScript backend and SQLite database.

## Run locally on macOS

1. Install Node.js 22.18 or newer.
2. Copy `.env.example` to `.env` and add the API keys you actually have.
3. Install dependencies and start the application:

```bash
cp .env.example .env
npm ci
npm test
npm run lint
npm run build
npm run dev
```

Open `http://localhost:3000`.

## Identity verification — automatic, no reviewer workflow

Privacy Monitor has no Reviewer Audit Console, reviewer account, human approval queue, or manual selfie/photo approval step. Identity enrollment and eligible photo checks use the configured local YuNet/SFace biometric pipeline and the three-frame camera sequence. A result that is unavailable or inconclusive must remain unverified; the application must not bypass biometric checks or treat an AI advisory score as proof of identity.

The current liveness implementation is not certified anti-spoofing. SFace similarity is not a probability of identity and does not establish legal identity or ownership of an image. Validate thresholds and liveness behavior with an appropriate consented evaluation before relying on them in production.

## Real-data-only monitoring

Live findings are accepted only from external providers. No demo provider, synthetic finding generator, sample cases, or sample user is used in live application code. If a provider is not configured, fails, is rate-limited, or returns no matches, the provider status is shown honestly. See [REAL_DATA_ONLY.md](REAL_DATA_ONLY.md).

## Integrated modules

- Existing authenticated React/Express Privacy Monitor application.
- Identity Manager for user-authorized names, email addresses, usernames, phone numbers, domains, and social-profile URLs; authorized identifiers are included in existing OSINT scan terms.
- Public Image Discovery through Google Programmable Search Images, gated by verified email, local biometric enrollment, saved identifier authorization, explicit per-search consent, and per-account rate limits. This is text-based image search, not reverse-image facial recognition.
- Tavily public-web search.
- Google Programmable Search (optional API key + Search Engine ID).
- Existing GitHub, Gravatar, StopForumSpam, crt.sh, RDAP/DNS, NVD, CISA KEV, Hacker News, Wikipedia, URLhaus, Brave and HIBP integrations.
- XposedOrNot public breach lookup (no API key; subject to service availability).
- Seven-question weighted digital-footprint assessment.
- Six practical digital-safety response guides.
- Existing manual guided-search links, case management, encrypted evidence, reporting, account security and scheduled monitoring.

## API configuration

The optional search providers are independent. Add only the credentials you have:

```dotenv
TAVILY_API_KEY=""
GOOGLE_API_KEY=""
GOOGLE_CSE_ID=""
BRAVE_API_KEY=""
HIBP_API_KEY=""
```

XposedOrNot is a public endpoint and does not require an API key. Missing optional credentials do not generate substitute data; those providers report `unavailable`.

## Important

- Findings are potential matches, not proof of identity. Users must review and verify them.
- Scanning should be used only for identifiers and accounts the signed-in user owns or is explicitly authorized to monitor.
- Do not replace an existing production `.env`, SQLite database, or encryption keys when updating the app.


## Identity Manager and Public Image Discovery

The Identity Manager stores only identifiers the signed-in user confirms they own or are explicitly authorized to monitor. Saved authorized identifiers are added to the existing OSINT scan terms; the existing monitoring-profile authorization and biometric/email gates still apply.

Public Image Discovery uses Google Programmable Search with `searchType=image`. It searches text identifiers, not uploaded face images, and is not reverse-image search or facial recognition. The user must separately authorize each search. It requires `GOOGLE_API_KEY` and `GOOGLE_CSE_ID`, a verified email address, and successful local biometric enrollment. The endpoint is rate-limited to three searches per hour per account. Results are possible public matches and are not proof of identity, ownership, or misuse. If Google is not configured or unavailable, the app reports that status and does not fabricate results.

Identity identifiers and discovery results are account-scoped. Deleting an identifier removes that identifier; previously stored discovery results remain as historical evidence but are no longer linked to the deleted identifier. No Reviewer Audit Console, reviewer account, or human approval workflow is included.

## Installable apps and cross-platform development

The existing Vite PWA configuration provides the first installable experience on supported desktop and mobile browsers. See [APP_DISTRIBUTION_ROADMAP.md](APP_DISTRIBUTION_ROADMAP.md) for the cross-platform release plan.

- PWA: build with `npm run build`, deploy behind HTTPS, then install from a supported browser.
- Desktop: `desktop/` contains a hardened Electron shell scaffold. It currently opens an existing localhost or HTTPS deployment; it is not yet a self-contained installer.
- Mobile: `capacitor.config.ts` and `mobile/native-biometric/` include a Capacitor native YuNet/SFace plugin for Android and iOS. It stores only a derived local template in Android Keystore-protected storage or iOS Keychain. Native projects still need to be generated, compiled and tested on real devices; a local result does not authorize cloud monitoring.
- Native mobile builds should set `VITE_API_BASE_URL` to the HTTPS backend origin. An empty value preserves current same-origin web behavior.

Do not distribute desktop/mobile scaffolds as finished native applications until the platform release gates in the roadmap pass.
