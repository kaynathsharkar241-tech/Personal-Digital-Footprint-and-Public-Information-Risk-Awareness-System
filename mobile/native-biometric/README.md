# PrivacyMonitor native YuNet/SFace biometric plugin

Local Capacitor plugin for native Android and iOS. It uses OpenCV's YuNet (`FaceDetectorYN`) and SFace (`FaceRecognizerSF`) APIs.

## Data flow

1. React passes the selected enrollment image to the native plugin over the Capacitor bridge.
2. OpenCV decodes and analyzes the image inside the native app.
3. SFace produces a 128-value feature vector.
4. The plugin stores only that derived vector using platform-protected storage:
   - Android: AES-256/GCM with an Android Keystore-generated key; encrypted bytes in `noBackupFilesDir`.
   - iOS: Keychain generic-password item with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.
5. During local verification, exactly three camera frames are analyzed and compared on-device. The template never returns to JavaScript.

The plugin does not upload frames, templates, or similarity vectors to the backend. The existing server-side verification flow remains separate and continues to govern server-authorized features.

## API

- `isAvailable()`
- `inspect({ imageBase64 })`
- `enroll({ accountId, imageBase64 })`
- `verifySequence({ accountId, framesBase64, threshold, thresholdCalibrated })`
- `deleteEnrollment({ accountId })`

`accountId` is hashed before use as a local storage identifier. No raw image is persisted by this plugin.

## Limitations

- The three-frame head-turn/return check is a movement consistency heuristic, not certified liveness or presentation-attack detection.
- A local match is not a legal identity assertion and is not server authorization.
- Thresholds must be calibrated on the exact packaged model and intended device population. No default threshold is supplied.
- Native compilation and hardware testing are still required.


The pre-existing server registration endpoint still receives the enrollment selfie and applies the server's existing encrypted-storage/verification contract. The plugin's local verification sequence is separate: it processes three live frames locally and does not upload those frames or local similarity scores. Do not treat `verified_local` as a cloud authorization.


The native loaders verify SHA-256 before opening the model files:
- YuNet: `8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4`
- SFace: `0ba9fbfa01b5270c96627c4ef784da859931e02f04419c829e83484087c34e79`

A missing or modified model causes the native engine to report unavailable/inconclusive; it does not bypass verification.
