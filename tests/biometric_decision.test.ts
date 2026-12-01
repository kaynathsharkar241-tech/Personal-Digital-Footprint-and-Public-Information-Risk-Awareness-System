import { test } from 'node:test';
import assert from 'node:assert/strict';
import { evaluateBiometricVerification } from '../server/biometricDecision.ts';

test('rejects verification without liveness', () => {
  const result = evaluateBiometricVerification(
    false, [0.9, 0.9, 0.9], 0.5
  );
  assert.equal(result.status, 'inconclusive');
});

test('requires three valid comparisons', () => {
  const result = evaluateBiometricVerification(
    true, [0.9, 0.9], 0.5
  );
  assert.equal(result.status, 'inconclusive');
});

test('rejects invalid matching thresholds', () => {
  const result = evaluateBiometricVerification(
    true, [0.9, 0.9, 0.9], NaN
  );
  assert.equal(result.status, 'inconclusive');
});

test('requires every frame to meet threshold', () => {
  const result = evaluateBiometricVerification(
    true, [0.9, 0.8, 0.3], 0.5
  );
  assert.equal(result.status, 'not_matched');
});

test('accepts all three matching comparisons', () => {
  const result = evaluateBiometricVerification(
    true, [0.9, 0.8, 0.7], 0.5
  );
  assert.equal(result.status, 'verified');
});
