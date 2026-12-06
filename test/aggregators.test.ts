import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bulyan, coordinateMedian, fltrust, krum, krumScores, multiKrum, trimmedMean } from '../src/aggregators.ts';

const V = (...xs: number[]) => Float64Array.from(xs);
const close = (a: ArrayLike<number>, b: ArrayLike<number>, tol = 1e-9) => {
  assert.equal(a.length, b.length);
  for (let i = 0; i < a.length; i++) assert.ok(Math.abs((a[i] as number) - (b[i] as number)) <= tol, `index ${i}: ${a[i]} vs ${b[i]}`);
};

test('coordinate-wise median: odd and even counts', () => {
  close(coordinateMedian([V(1, 10), V(2, 20), V(3, 30)]), [2, 20]);
  close(coordinateMedian([V(1, 10), V(2, 20), V(3, 30), V(100, -5)]), [2.5, 15]);
});

test('trimmed mean drops beta from each end, and enforces n > 2*beta', () => {
  close(trimmedMean([V(1), V(2), V(3), V(100)], 1), [2.5]);
  close(trimmedMean([V(1), V(2), V(3)], 0), [2]);
  assert.throws(() => trimmedMean([V(1), V(2)], 1), /n > 2\*beta/);
});

test('Krum scores sum the n-f-2 nearest squared distances (Blanchard et al. 2017)', () => {
  // points 0,1,2,10,11 with f=1 -> k = 2 neighbours:
  // 0:{1,4}=5  1:{1,1}=2  2:{1,4}=5  10:{1,64}=65  11:{1,81}=82
  const pts = [V(0), V(1), V(2), V(10), V(11)];
  assert.deepEqual(krumScores(pts, 1), [5, 2, 5, 65, 82]);
  assert.equal(krum(pts, 1).index, 1);
  // multi-Krum m=3 picks scores 2,5,5 (tie broken by index) -> indices 1,0,2 -> mean 1
  const mk = multiKrum(pts, 1, 3);
  assert.deepEqual(mk.indices, [1, 0, 2]);
  close(mk.vector, [1]);
  assert.throws(() => krumScores([V(0), V(1), V(2), V(3)], 1), /n >= 2f\+3/);
});

test('Bulyan follows the recursive Krum selection then the beta-closest-to-median average', () => {
  // n=7, f=1: theta=5, beta=3. Hand-computed selection order: 2, 1, 3, 0, 4 (see README derivation).
  const pts = [V(0), V(1), V(2), V(3), V(4), V(100), V(200)];
  const b = bulyan(pts, 1);
  assert.deepEqual(b.selected, [2, 1, 3, 0, 4]);
  // median of {0,1,2,3,4} = 2; the 3 closest are 2,1,3 -> mean 2
  close(b.vector, [2]);
  assert.throws(() => bulyan(pts.slice(0, 6), 1), /n >= 4f\+3/);
});

test('FLTrust: ReLU-cosine trust, rescale to ||g0||, trust-weighted average (Cao et al. NDSS 2021)', () => {
  const g0 = V(1, 0);
  const r = fltrust([V(2, 0), V(0, 3), V(-1, 0), V(1, 1)], g0);
  close(r.trust, [1, 0, 0, Math.SQRT1_2], 1e-12);
  // (1*[1,0] + (1/sqrt2)*[1/sqrt2, 1/sqrt2]) / (1 + 1/sqrt2) = [1.5, 0.5] / 1.70710678...
  close(r.vector, [1.5 / (1 + Math.SQRT1_2), 0.5 / (1 + Math.SQRT1_2)], 1e-12);
  close(fltrust([V(-1, 0), V(0, 1)], g0).vector, [0, 0]);
  assert.throws(() => fltrust([V(1, 0)], V(0, 0)), /non-zero/);
});

test('every rule rejects mixed dimensions and empty input', () => {
  assert.throws(() => coordinateMedian([V(1), V(1, 2)]), /dimensions/);
  assert.throws(() => coordinateMedian([]), /no updates/);
  assert.throws(() => krumScores([V(1), V(1, 2), V(3), V(4), V(5)], 1), /dimensions/);
});
