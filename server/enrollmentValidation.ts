import { inspectFace } from './faceEngine.ts';

export type EnrollmentValidation =
  | { status: 'accepted' }
  | { status: 'rejected'; reason: string }
  | { status: 'inconclusive'; reason: string };

export async function validateEnrollmentSelfie(
  image: Buffer
): Promise<EnrollmentValidation> {
  if (!Buffer.isBuffer(image) || image.length === 0) {
    return {
      status: 'rejected',
      reason: 'A valid enrollment photograph is required.'
    };
  }

  try {
    const result = await inspectFace(image);

    if (result.status === 'passed' && result.faceCount === 1) {
      return { status: 'accepted' };
    }

    if (result.status === 'failed') {
      return {
        status: 'rejected',
        reason: result.reason
      };
    }

    return {
      status: 'inconclusive',
      reason: result.reason || 'Face inspection could not be completed.'
    };
  } catch {
    return {
      status: 'inconclusive',
      reason: 'Face inspection service unavailable.'
    };
  }
}
