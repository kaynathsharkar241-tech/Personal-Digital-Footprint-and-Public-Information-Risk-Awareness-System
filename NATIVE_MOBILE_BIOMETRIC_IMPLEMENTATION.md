# Native mobile YuNet/SFace implementation

## What was added

- A local Capacitor plugin at `mobile/native-biometric`.
- Android Java implementation using the official OpenCV Android AAR (`org.opencv:opencv:4.10.0`).
- iOS Swift/Objective-C++ implementation using OpenCV's iOS framework pod (`OpenCV-Dynamic-Framework` 4.10.x).
- The existing YuNet and SFace ONNX models remain in `python-ai/models/`; the Vite production build copies them into `dist/biometric/` so Capacitor packages them without duplicating large binaries in the source tree.
- SHA-256 validation for both model assets before native engine initialization.
- React bridge in `src/lib/nativeBiometric.ts`.
- Native registration preflight and device-local template enrollment.
- Native three-frame local comparison path in `IdentityView`.
- Existing-account device-template creation and deletion controls.

## Native data handling

The native plugin extracts an SFace feature vector and stores only that derived vector:
- Android: AES-GCM encrypted file in `noBackupFilesDir`; encryption key generated in Android Keystore.
- iOS: Keychain generic-password item with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.

The native plugin does not persist source images and does not send local camera frames, templates or similarity values to the backend. Existing account registration still uses the pre-existing server API and server-side encrypted selfie storage/validation. Existing cloud authorization gates remain server-side.

## Decision and liveness constraints

- Local comparison requires a build-time `VITE_SFACE_COSINE_THRESHOLD` and `VITE_SFACE_COSINE_THRESHOLD_CALIBRATED=true`.
- No default threshold has been selected. Do not set the calibrated flag until a consented validation study supports the threshold for the exact model and intended devices.
- The three-frame head-turn/return test is a movement-consistency heuristic only. It is not certified liveness or presentation-attack detection.
- A `verified_local` result is device-local. It does not update server enrollment state and cannot authorize cloud OSINT, image discovery or other server features.

## Build sequence

From the project root:

```bash
npm install
npm run build
npx cap add android
npx cap add ios
npx cap sync
```

If the native project folders already exist, skip `cap add` and run `npx cap sync`.

Android builds require Android Studio and a supported JDK. iOS builds require macOS, Xcode and CocoaPods. Add `NSCameraUsageDescription` to the generated iOS app Info.plist before camera access.

## Verification performed in this workspace

- Source ZIP integrity checked before extraction.
- Output ZIP CRC/integrity check.
- Package JSON parsed.
- Podspec Ruby syntax parsed.
- Swift source syntax parsed.
- Existing model binaries copied and SHA-256 matched.
- Native plugin and React bridge source presence checked.
- Reviewer console component/API source absence checked.
- Global TypeScript parse reached only missing dependency type-definition errors (`vite/client` and `vite-plugin-pwa/client`), because npm dependencies were not installed in this workspace.

## Still required before release

- Run `npm install` to regenerate `package-lock.json` for the new Capacitor dependencies.
- Run `npm test`, `npm run lint` and `npm run build`.
- Generate Android and iOS projects using Capacitor.
- Compile the Android plugin and install on physical Android devices.
- Resolve CocoaPods dependencies and compile on Xcode for physical iPhone devices.
- Verify camera permissions, ONNX loading, memory use, processing latency, Keychain/Keystore behavior, template deletion, and account-switching.
- Calibrate SFace threshold using a documented, consented dataset and report false-accept/false-reject rates.
- Conduct presentation-attack testing with a dedicated anti-spoofing model before making any anti-spoofing claims.
- Review the redistribution terms for each ONNX model and OpenCV dependency before public app-store distribution.
