import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const read = (relative: string) => fs.readFileSync(path.resolve(relative), 'utf8');

test('native biometric plugin keeps local result separate from server authorization', () => {
  const wrapper = read('src/lib/nativeBiometric.ts');
  const identity = read('src/components/IdentityView.tsx');
  assert.match(wrapper, /thresholdCalibrated/);
  assert.match(wrapper, /status: 'inconclusive'/);
  assert.match(identity, /does not change cloud enrollment status or authorize cloud monitoring/);
  assert.match(identity, /challengeId === 'native-local'/);
});

test('Android stores derived features using Android Keystore AES-GCM', () => {
  const android = read('mobile/native-biometric/android/src/main/java/org/privacymonitor/nativebiometric/NativeBiometricPlugin.java');
  assert.match(android, /AndroidKeyStore/);
  assert.match(android, /AES\/GCM\/NoPadding/);
  assert.match(android, /getNoBackupFilesDir\s*\(/);
  assert.match(android, /FaceDetectorYN/);
  assert.match(android, /FaceRecognizerSF/);
  assert.doesNotMatch(android, /put\("template"/);
});

test('iOS stores derived features in device-only Keychain', () => {
  const ios = read('mobile/native-biometric/ios/Sources/NativeBiometricPlugin/OpenCVBiometricEngine.mm');
  assert.match(ios, /kSecAttrAccessibleWhenUnlockedThisDeviceOnly/);
  assert.match(ios, /SecItemAdd/);
  assert.match(ios, /FaceDetectorYN/);
  assert.match(ios, /FaceRecognizerSF/);
});

test('native sequence does not claim certified anti-spoofing', () => {
  const android = read('mobile/native-biometric/android/src/main/java/org/privacymonitor/nativebiometric/NativeBiometricPlugin.java');
  const ios = read('mobile/native-biometric/ios/Sources/NativeBiometricPlugin/OpenCVBiometricEngine.mm');
  assert.match(android, /not certified anti-spoofing/);
  assert.match(ios, /not certified anti-spoofing/);
});

test('native enrollment preflight is scoped to registration, not login', () => {
  const auth = read('src/components/AuthView.tsx');
  const loginStart = auth.indexOf('const handleLogin');
  const loginEnd = auth.indexOf('const handlePasskeySignIn');
  const registerStart = auth.indexOf('const handleRegister');
  const registerEnd = auth.indexOf('return (', registerStart);
  const login = auth.slice(loginStart, loginEnd);
  const register = auth.slice(registerStart, registerEnd);
  assert.doesNotMatch(login, /inspectNativeEnrollmentImage|nativePlatform/);
  assert.match(register, /inspectNativeEnrollmentImage/);
  assert.match(register, /enrollNativeBiometric/);
});

test('Vite production build packages the existing ONNX models for Capacitor', () => {
  const vite = read('vite.config.ts');
  assert.match(vite, /python-ai\/models/);
  assert.match(vite, /modelDestination/);
  assert.match(vite, /face_recognition_sface_2021dec\.onnx/);
});
