PRIVACYMONITOR V2 — TWO-PART ARCHIVE
=====================================

Download BOTH files:
1. PrivacyMonitor-V2-Native-Mobile-Biometrics-PART1.zip
2. PrivacyMonitor-V2-Native-Mobile-Biometrics-PART2.zip

Extract BOTH ZIPs into the SAME folder. When macOS asks to merge folders,
choose Merge. Do not rename or move the .part1 / .part2 model pieces.

The SFace ONNX model is split across the two ZIPs to keep each download
below approximately 20 MB.

After extracting both parts, open Terminal in the project folder and run:

    python3 scripts/rebuild-sface-model.py

Expected:
    SFace model reconstructed successfully.
    Model integrity: PASS

Then install dependencies:
    npm install

IMPORTANT:
- `npm install` is required once because Capacitor dependencies were added
  and package-lock.json must be regenerated on your Mac.
- After the lockfile is regenerated, `npm ci` can be used for reproducible installs.
- Do not overwrite your existing `.env`, SQLite database, or encryption keys.
- Native Android/iOS builds still require Android Studio / Xcode and device testing.
