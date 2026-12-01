# PrivacyMonitor desktop shell (integration scaffold)

This Electron shell reuses the existing PrivacyMonitor web application. It does not create a second frontend.

## Development prerequisites

- Node.js 22.18 or newer, as required by the existing backend.
- Root project dependencies installed with `npm ci`.
- The existing local Python biometric environment configured and tested.
- Electron installed in this `desktop/` folder.

From the project root:

```bash
cd desktop
npm init -y
npm install --save-dev electron electron-builder
```

Set the desktop package `main` field to `main.cjs`, then start the existing backend in another terminal from the project root with `HOST=127.0.0.1 npm run dev`. In the desktop folder run `npx electron .`. The shell defaults to `http://127.0.0.1:3000`; set `PRIVACY_MONITOR_URL` to an HTTPS deployment to connect to a hosted instance.

## Security

- `contextIsolation`, sandboxing, and `nodeIntegration: false` are enabled.
- The preload exposes platform metadata only.
- No API keys, session tokens, database keys, or biometric templates are embedded in the desktop package.
- Only localhost HTTP or HTTPS app origins are accepted. External HTTPS links open in the system browser.

## Release limitation — not yet a standalone installer

This is the desktop window shell, not yet a self-contained `.dmg`/`.exe`. A production installer still needs per-OS packaging and signing, a bundled supported Node runtime/backend, a bundled Python runtime plus OpenCV dependencies and YuNet/SFace models, migration of SQLite/key storage into the OS user-data directory, and installer/uninstaller lifecycle tests. Do not distribute this scaffold as a finished offline desktop app. Build and sign macOS artifacts on macOS and Windows artifacts on Windows (or their supported CI runners).
