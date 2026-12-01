import { registerPlugin } from '@capacitor/core';

export type NativeFaceStatus =
  | 'available'
  | 'unavailable'
  | 'passed'
  | 'failed'
  | 'inconclusive'
  | 'enrolled'
  | 'already_enrolled'
  | 'verified_local'
  | 'not_matched'
  | 'not_enrolled';

export interface NativeBiometricResult {
  status: NativeFaceStatus;
  available?: boolean;
  faceCount?: number;
  brightness?: number;
  sharpness?: number;
  similarities?: number[];
  movementObserved?: boolean;
  reason?: string;
  message?: string;
  method?: string;
  livenessNotice?: string;
}

export interface NativeBiometricPlugin {
  isAvailable(): Promise<NativeBiometricResult>;
  inspect(options: { imageBase64: string }): Promise<NativeBiometricResult>;
  enroll(options: {
    accountId: string;
    imageBase64: string;
  }): Promise<NativeBiometricResult>;
  verifySequence(options: {
    accountId: string;
    framesBase64: string[];
    threshold: number;
    thresholdCalibrated: boolean;
  }): Promise<NativeBiometricResult>;
  deleteEnrollment(options: { accountId: string }): Promise<NativeBiometricResult>;
}

export const NativeBiometric = registerPlugin<NativeBiometricPlugin>('NativeBiometric');
