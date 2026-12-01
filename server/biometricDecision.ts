export type BiometricDecision =
  | { status: 'verified'; minimumSimilarity: number }
  | { status: 'not_matched'; minimumSimilarity: number }
  | { status: 'inconclusive'; reason: string };

export function evaluateBiometricVerification(
  livenessPassed: boolean,
  similarities: number[],
  threshold: number
): BiometricDecision {
  if (!livenessPassed) {
    return {
      status: 'inconclusive',
      reason: 'Liveness verification has not passed.'
    };
  }

  if (!Number.isFinite(threshold) || threshold <= 0 || threshold >= 1) {
    return {
      status: 'inconclusive',
      reason: 'A valid, calibrated SFace threshold is required.'
    };
  }

  if (
    similarities.length !== 3 ||
    similarities.some(
      value => !Number.isFinite(value) || value < -1 || value > 1
    )
  ) {
    return {
      status: 'inconclusive',
      reason: 'Three valid SFace comparisons are required.'
    };
  }

  const minimumSimilarity = Math.min(...similarities);

  return minimumSimilarity >= threshold
    ? { status: 'verified', minimumSimilarity }
    : { status: 'not_matched', minimumSimilarity };
}
