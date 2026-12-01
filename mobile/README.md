# PrivacyMonitor mobile application (Capacitor integration scaffold)

The existing Vite PWA remains the first installable mobile experience. This Capacitor configuration is the starting point for Android and iOS native shells and reuses the same React application.

## Build the web assets

Configure the HTTPS API origin for the deployed PrivacyMonitor backend (never use a private LAN address in a public release):

```bash
VITE_API_BASE_URL=https://YOUR-PRIVACYMONITOR-API-HOST npm run build
```

The API client uses this origin for API and protected-blob requests. If the variable is empty, current same-origin behavior is preserved. The backend must allow the exact mobile app origins through a reviewed CORS policy and must enforce HTTPS.

## Add native platforms (after installing Capacitor)

From the project root:

```bash
npm install @capacitor/core @capacitor/cli
npm install @capacitor/android @capacitor/ios
npx cap add android
npx cap add ios
npx cap sync
npx cap open android
npx cap open ios
```

Android builds require Android Studio and a supported JDK. iOS builds require macOS and Xcode; App Store distribution requires Apple Developer enrollment and signing.

## Hybrid privacy boundary

This scaffold packages the shared web UI and points it at an HTTPS backend. It does not yet implement native on-device YuNet/SFace on Android/iOS. Until that native biometric adapter is built and independently tested, mobile photo enrollment/verification must be unavailable or explicitly delegated to the already-secured backend under a separate, informed consent flow. Do not silently upload face images, biometric templates, or evidence. Do not claim that mobile biometrics run locally until the native implementation exists.

Before release, implement secure device key storage (iOS Keychain / Android Keystore), camera permission handling, device revocation, encrypted sync, offline conflict handling, and CORS/CSRF/session review.


## Native on-device YuNet/SFace plugin (Android + iOS)

The project now includes `mobile/native-biometric`, a local Capacitor plugin that runs OpenCV YuNet face detection and SFace feature extraction inside the native app process.

### What the plugin does

- Loads the same YuNet and SFace ONNX model files from the packaged Capacitor app assets under `public/biometric/` (Vite copies the existing `python-ai/models/` files into `dist/biometric/` during build).
- Performs face count, brightness and sharpness checks on-device.
- Creates a 128-dimensional SFace feature from the enrollment image.
- Stores only that derived feature locally: Android uses an AES-GCM encrypted app-private file with an Android Keystore AES key; iOS uses a Keychain item marked `WhenUnlockedThisDeviceOnly`.
- Compares exactly three live frames against the local template.
- Requires an explicitly calibrated SFace threshold. If the build does not supply a validated threshold, verification returns `inconclusive`.
- Does not return the stored template to JavaScript and does not send camera frames to the server in the native local-verification path.

### Important security boundary

A local `verified_local` result is device-local and is NOT a server authorization, a cryptographic attestation, proof of legal identity, or proof of physical presence. It does not set the backend account to `biometric_verified` and must not unlock cloud OSINT or image discovery by itself. Existing backend authorization continues to require its own server-side enrollment and verification. Do not change server gates to trust a client-supplied local result.

The three-frame head-turn signal is only a movement consistency heuristic. YuNet and SFace are recognition/detection models, not certified presentation-attack detection models. This implementation must not be described as certified liveness or anti-spoofing.

### Install native dependencies

The root `package.json` now declares Capacitor and the local plugin. Because this change adds new npm dependencies, run `npm install` once (not `npm ci`) to regenerate `package-lock.json` on your development machine:

```bash
npm install
npm run build
npx cap add android
npx cap add ios
npx cap sync
```

If `android/` or `ios/` already exists, do not run `cap add` again; run `npx cap sync`.

Android:
- Open with `npx cap open android`.
- Build with Android Studio / Gradle.
- OpenCV Android Maven dependency is `org.opencv:opencv:4.10.0`.
- Camera permission is declared by the plugin manifest.

iOS:
- Open with `npx cap open ios`.
- Build on macOS with Xcode.
- The plugin podspec depends on CocoaPods `OpenCV` 4.10.x.
- Add `NSCameraUsageDescription` to `ios/App/App/Info.plist` with a clear user-facing explanation before requesting camera access.
- Run `npx cap sync ios` after modifying the Info.plist or native dependencies.

### Calibrated threshold release gate

Set these build-time values only after a documented, consented calibration using the exact packaged SFace model and representative target-device images:

```dotenv
VITE_SFACE_COSINE_THRESHOLD=<validated threshold>
VITE_SFACE_COSINE_THRESHOLD_CALIBRATED=true
```

The threshold is bundled into the client and is not a secret. It is a local UX decision threshold, not a trusted server-side security control. Without a valid calibrated value, the native plugin deliberately returns `inconclusive`.

### Data deletion

Call `deleteNativeBiometricEnrollment({ accountId })` when a user deletes their local biometric enrollment or signs out and chooses to remove device-local biometric data. A future account/device management screen should expose this operation and explain that deleting the local template does not delete any separately stored server-side encrypted enrollment record.

### Current implementation status

Native plugin source and frontend integration are included for Android and iOS. This archive has not been compiled with Android Studio/Xcode on target devices. The Android/iOS native build, OpenCV CocoaPods resolution, camera permission behavior, performance, model loading, secure template storage and device tests remain mandatory release gates. Do not distribute an APK/IPA until those tests pass.

### Existing accounts on a new phone

Accounts created in the web/desktop version do not automatically have a template on a phone. In the Identity screen, use **Create device template** and give separate consent. The app fetches the account's encrypted enrollment selfie over the authenticated API into temporary device memory, runs YuNet/SFace locally, then stores only the derived template in the OS-protected local store. The plugin refuses to overwrite an existing template; use **Delete device template** first if you need to replace it.


### iOS plugin source metadata

The podspec contains a clearly marked Git URL placeholder for future remote publication. The app consumes this plugin as a local npm package during development; replace the placeholder with the real repository URL before publishing the native plugin independently.


The native plugin does not replace the existing server-side Python biometric engine. The existing registration API still performs its current server-side validation; cloud enrollment and cloud-only features remain governed by that backend. Deploy the backend with its Python/OpenCV requirements before expecting registration and cloud verification to work from the mobile app.
