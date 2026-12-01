# PrivacyMonitor V2 — Cross-platform application roadmap

## Product objective

Evolve the existing React + Express + SQLite + Python YuNet/SFace application into one cross-platform product for macOS, Windows, Android, and iOS. Preserve existing product modules and authorization gates. No Reviewer Audit Console, reviewer account, reviewer API, or human-review approval workflow is part of the product.

## Existing capabilities confirmed in this source archive

- React/TypeScript frontend and Express/TypeScript backend.
- SQLite persistence, session authentication, passkeys, and encrypted evidence utilities.
- Local Python face engine with YuNet and SFace model assets.
- Existing Vite PWA plugin, install prompt component, web manifest configuration, and app icons.
- Existing OSINT provider registry, identity manager, photo discovery, cases, reporting, and scheduler.

## Work added in this integration pass

1. Added a configurable API base URL to the existing API client. Empty configuration preserves same-origin behavior; native builds can set `VITE_API_BASE_URL` to the HTTPS API host. Both JSON API requests and protected blob retrieval use the same resolver.
2. Added configurable backend bind host (`HOST`). Existing default remains `0.0.0.0` for deployment compatibility; local desktop development should set `HOST=127.0.0.1`.
3. Added a hardened Electron window shell with context isolation, sandboxing, disabled Node integration, constrained navigation, and no secret exposure in preload.
4. Added a Capacitor configuration and mobile integration guide for reusing the existing built React UI.
5. Added release roadmap and explicit platform readiness boundaries.

## Release gates — not yet complete

### PWA

- Run production build and verify manifest, service worker, icons, installability, HTTPS, and update behavior on current Chrome/Edge/Android/iOS Safari.
- Ensure API responses, authentication material, private photos, evidence, and biometric data are never precached or placed in service-worker runtime caches. The current PWA runtime caching is limited to public Google font assets; preserve that restriction.

### Desktop (Electron)

- Bundle a supported Node runtime and the existing server in a writable, signed application layout.
- Bundle Python separately per OS/architecture with tested OpenCV dependencies and both ONNX models.
- Move SQLite, session secret, and evidence encryption key to an OS-specific user-data directory with restrictive permissions and migration/backup support.
- Add safe startup/shutdown, port selection, health checks, update channel, code signing/notarization, and installer/uninstaller tests.
- Build and test macOS `.dmg` and Windows `.exe` on their respective runners.

### Mobile (Capacitor/native)

- Build Android/iOS shells and configure production HTTPS API origin, CORS, deep links, push notifications, and app signing.
- Implement native biometric processing on device if local-only mobile verification is required. The current Python desktop engine cannot be assumed to run on iOS/Android.
- Implement Keychain/Keystore protection, encrypted synchronization, device revocation, consent controls, camera lifecycle handling, and offline conflict resolution.
- Complete platform privacy disclosures and store review.

## Hybrid data policy

- Keep raw face images and biometric templates local by default.
- Synchronize only user-authorized records and only after explicit opt-in.
- Use TLS in transit and authenticated encryption at rest.
- Never put provider API keys in client-side bundles or native app resources. Provider calls requiring secrets must go through the backend.
- Revocation must stop future sync and remove server-side copies according to a documented retention policy.
- An unavailable or inconclusive biometric engine must never produce a verified result.

## Reviewer removal requirement

The application has no reviewer console, reviewer account, reviewer API, or human-review approval queue. User-owned finding classification and case management are separate product functions and must not be confused with a reviewer role.

## Validation status

This pass adds source scaffolding and configuration only. A full dependency install, TypeScript check, automated test suite, production build, native platform build, biometric runtime test, and installer signing have not been run in this environment. Do not distribute native installers until those release gates pass.


## Native mobile biometric implementation update

A Capacitor plugin now provides native OpenCV YuNet/SFace processing on Android and iOS. The native plugin is source-complete but not yet device-build-verified. It stores only an encrypted/Keychain-protected derived SFace feature locally. Three-frame movement is a heuristic, not certified liveness. Local success does not modify server-side enrollment or authorize cloud features. See `mobile/native-biometric/README.md` and `mobile/README.md`.
