import { Capacitor } from '@capacitor/core';
import { NativeBiometric, type NativeBiometricResult } from '@privacymonitor/native-biometric';

const FACE_THRESHOLD = Number(import.meta.env.VITE_SFACE_COSINE_THRESHOLD || 0);
const THRESHOLD_CALIBRATED =
  String(import.meta.env.VITE_SFACE_COSINE_THRESHOLD_CALIBRATED || '').toLowerCase() === 'true';

function toBase64(dataUrlOrBase64: string): string {
  const comma = dataUrlOrBase64.indexOf(',');
  return comma >= 0 ? dataUrlOrBase64.slice(comma + 1) : dataUrlOrBase64;
}

export function isNativeBiometricPlatform(): boolean {
  return Capacitor.isNativePlatform();
}

export async function getNativeBiometricAvailability(): Promise<NativeBiometricResult> {
  if (!isNativeBiometricPlatform()) {
    return { status: 'unavailable', available: false, reason: 'Native biometric processing is available only in the installed Android/iOS application.' };
  }
  return NativeBiometric.isAvailable();
}

export async function inspectNativeEnrollmentImage(image: string): Promise<NativeBiometricResult> {
  if (!isNativeBiometricPlatform()) throw new Error('Native biometric processing is not available in this browser.');
  return NativeBiometric.inspect({ imageBase64: toBase64(image) });
}

export async function enrollNativeBiometric(accountId: string, image: string): Promise<NativeBiometricResult> {
  if (!isNativeBiometricPlatform()) throw new Error('Native biometric processing is not available in this browser.');
  return NativeBiometric.enroll({ accountId: accountId.trim().toLowerCase(), imageBase64: toBase64(image) });
}

export async function verifyNativeBiometricSequence(
  accountId: string,
  frames: string[]
): Promise<NativeBiometricResult> {
  if (!isNativeBiometricPlatform()) throw new Error('Native biometric processing is not available in this browser.');
  if (frames.length !== 3) {
    return { status: 'inconclusive', reason: 'Exactly three camera frames are required.' };
  }
  if (!THRESHOLD_CALIBRATED || !Number.isFinite(FACE_THRESHOLD) || FACE_THRESHOLD <= 0 || FACE_THRESHOLD >= 1) {
    return {
      status: 'inconclusive',
      reason: 'Native SFace comparison is disabled until a validated calibration threshold is configured in the mobile build.'
    };
  }
  return NativeBiometric.verifySequence({
    accountId: accountId.trim().toLowerCase(),
    framesBase64: frames.map(toBase64),
    threshold: FACE_THRESHOLD,
    thresholdCalibrated: THRESHOLD_CALIBRATED,
  });
}

export async function deleteNativeBiometricEnrollment(accountId: string): Promise<NativeBiometricResult> {
  if (!isNativeBiometricPlatform()) throw new Error('Native biometric processing is not available in this browser.');
  return NativeBiometric.deleteEnrollment({ accountId: accountId.trim().toLowerCase() });
}
