import { test } from 'node:test';
import assert from 'node:assert/strict';
import { clipL2, gaussianMechanism, gaussianSigma, meanSensitivityReplaceOne, secureGaussian, secureUniformOpen0Closed1 } from '../src/dp.ts';

test('Gaussian mechanism sigma (Dwork & Roth Thm A.1) and its validity range', () => {
  const s = gaussianSigma(1, 0.5, 1e-5);
  const expected = Math.sqrt(2 * Math.log(1.25 / 1e-5)) / 0.5;
  assert.ok(s > expected && s < expected * (1 + 1e-8), `${s} vs ${expected}`);
  assert.throws(() => gaussianSigma(1, 1, 1e-5), /0 < epsilon < 1/);
  assert.throws(() => gaussianSigma(0, 0.5, 1e-5), /sensitivity/);
});

test('clipping never scales up; mean sensitivity under replace-one is 2C/n', () => {
  assert.deepEqual([...clipL2(Float64Array.from([3, 4]), 1)].map((x) => +x.toFixed(12)), [0.6, 0.8]);
  assert.deepEqual([...clipL2(Float64Array.from([0.3, 0.4]), 1)], [0.3, 0.4]);
  assert.equal(meanSensitivityReplaceOne(1, 10), 0.2);
});

test('secure uniform lies in (0, 1] and secure Gaussian is finite even at the extremes', () => {
  for (let i = 0; i < 20000; i++) {
    const u = secureUniformOpen0Closed1();
    assert.ok(u > 0 && u <= 1);
  }
  const extremes = [2 ** -53, 1];
  for (const a of extremes) for (const b of extremes) {
    const seq = [a, b];
    const z = secureGaussian(() => seq.shift() as number);
    assert.ok(Number.isFinite(z), `u1=${a} u2=${b} gave ${z}`);
  }
  assert.throws(() => secureGaussian(() => 0), /\(0, 1\]/);
});

test('secure Gaussian has mean ~0 and variance ~1 (20k draws, 6-sigma bounds)', () => {
  const N = 20000;
  let s = 0, s2 = 0;
  for (let i = 0; i < N; i++) {
    const z = secureGaussian();
    s += z;
    s2 += z * z;
  }
  const mean = s / N, v = s2 / N - mean * mean;
  assert.ok(Math.abs(mean) < 6 / Math.sqrt(N), `mean ${mean}`);
  assert.ok(Math.abs(v - 1) < 6 * Math.sqrt(2 / N), `variance ${v}`);
  const noisy = gaussianMechanism(new Float64Array(4), 0);
  assert.deepEqual([...noisy], [0, 0, 0, 0]);
});
