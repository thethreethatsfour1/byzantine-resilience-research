/**
 * Omniscient gradient-level Byzantine attacks used by the benchmark. Each attack sees the honest
 * updates of the round (the strongest standard threat model) and returns f malicious updates.
 *
 *  - signFlip ... send -k times the honest mean
 *  - scaling .... send lambda times a random honest update (a "boosting" attacker)
 *  - noise ...... send N(0, sigma^2 I) vectors
 *  - alie ....... "A Little Is Enough", Baruch, Baruch, Goldberg, NeurIPS 2019:
 *                 mu - z_max * sigma coordinate-wise, z_max = PhiInv((n - s) / n), s = floor(n/2 + 1) - f
 *  - ipm ........ Inner Product Manipulation, Xie, Koyejo, Gupta, UAI 2019 ("Fall of Empires"):
 *                 send -eps times the honest mean, so the aggregate's inner product with the true
 *                 gradient can turn negative
 */
import type { Rng } from './rng.ts';
import { type Vec, coordStd, filled, mean, scale } from './vec.ts';

export interface AttackContext {
  n: number; // total participants, honest + Byzantine
  rng: Rng;
}
export type Attack = (honest: readonly Vec[], f: number, ctx: AttackContext) => Vec[];

const repeat = (v: Vec, f: number): Vec[] => Array.from({ length: f }, () => Float64Array.from(v));

export const signFlip = (k = 1): Attack => (honest, f) => repeat(scale(mean(honest), -k), f);

export const scaling = (lambda = 10): Attack => (honest, f, { rng }) =>
  Array.from({ length: f }, () => scale(honest[rng.int(honest.length)] as Vec, lambda));

export const noise = (sigma = 10): Attack => (honest, f, { rng }) => {
  const d = (honest[0] as Vec).length;
  return Array.from({ length: f }, () => {
    const v = filled(d, 0);
    for (let i = 0; i < d; i++) v[i] = sigma * rng.normal();
    return v;
  });
};

export function alieZ(n: number, f: number): number {
  const s = Math.floor(n / 2 + 1) - f;
  return inverseNormalCdf((n - s) / n);
}

export const alie = (): Attack => (honest, f, { n }) => {
  const mu = mean(honest);
  const sd = coordStd(honest);
  const z = alieZ(n, f);
  const v = new Float64Array(mu.length);
  for (let i = 0; i < mu.length; i++) v[i] = (mu[i] as number) - z * (sd[i] as number);
  return repeat(v, f);
};

export const ipm = (eps = 0.5): Attack => (honest, f) => repeat(scale(mean(honest), -eps), f);

/**
 * Inverse standard normal CDF, P. J. Acklam's rational approximation (relative error < 1.15e-9).
 */
export function inverseNormalCdf(p: number): number {
  if (!(p > 0 && p < 1)) throw new RangeError(`p must be in (0, 1), got ${p}`);
  const a = [-3.969683028665376e1, 2.209460984245205e2, -2.759285104469687e2, 1.38357751867269e2, -3.066479806614716e1, 2.506628277459239];
  const b = [-5.447609879822406e1, 1.615858368580409e2, -1.556989798598866e2, 6.680131188771972e1, -1.328068155288572e1];
  const c = [-7.784894002430293e-3, -3.223964580411365e-1, -2.400758277161838, -2.549732539343734, 4.374664141464968, 2.938163982698783];
  const d = [7.784695709041462e-3, 3.224671290700398e-1, 2.445134137142996, 3.754408661907416];
  const A = (i: number) => a[i] as number, B = (i: number) => b[i] as number, C = (i: number) => c[i] as number, D = (i: number) => d[i] as number;
  const plow = 0.02425;
  if (p < plow) {
    const q = Math.sqrt(-2 * Math.log(p));
    return (((((C(0) * q + C(1)) * q + C(2)) * q + C(3)) * q + C(4)) * q + C(5)) / ((((D(0) * q + D(1)) * q + D(2)) * q + D(3)) * q + 1);
  }
  if (p > 1 - plow) {
    const q = Math.sqrt(-2 * Math.log(1 - p));
    return -(((((C(0) * q + C(1)) * q + C(2)) * q + C(3)) * q + C(4)) * q + C(5)) / ((((D(0) * q + D(1)) * q + D(2)) * q + D(3)) * q + 1);
  }
  const q = p - 0.5;
  const r = q * q;
  return ((((((A(0) * r + A(1)) * r + A(2)) * r + A(3)) * r + A(4)) * r + A(5)) * q) / (((((B(0) * r + B(1)) * r + B(2)) * r + B(3)) * r + B(4)) * r + 1);
}
