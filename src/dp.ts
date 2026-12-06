/**
 * Clipping and the Gaussian mechanism, with the sensitivity stated explicitly.
 *
 * What this module does NOT claim: that any Byzantine-robust aggregator in this repository is
 * differentially private. A DP guarantee needs a proven L2 sensitivity for the exact function you
 * release; robust rules (Krum, Bulyan, trimmed mean, FLTrust) re-select and rescale inputs, so a
 * clipping bound applied BEFORE them does not bound their output (see the legacy witness tests:
 * the original pipeline clipped to 10 and FLTrust then rescaled every update to the server norm).
 * The implementation is also not hardened against floating-point side channels (Mironov, CCS 2012).
 * Treat it as a research reference, not a privacy product.
 */
import { randomFillSync } from 'node:crypto';
import { type Vec, norm, scale } from './vec.ts';

/** Scale v down (never up) so that ||v||_2 <= c. */
export function clipL2(v: Vec, c: number): Vec {
  if (!(c > 0)) throw new RangeError('clip bound must be positive');
  const n = norm(v);
  return n <= c ? Float64Array.from(v) : scale(v, c / n);
}

/** Replace-one neighbouring datasets: the mean of n vectors each clipped to c has L2 sensitivity 2c/n. */
export function meanSensitivityReplaceOne(c: number, n: number): number {
  if (!(c > 0) || !Number.isInteger(n) || n < 1) throw new RangeError('need c > 0 and integer n >= 1');
  return (2 * c) / n;
}

/**
 * Classical Gaussian mechanism (Dwork & Roth 2014, Theorem A.1): for 0 < epsilon < 1, noise with
 * sigma > sqrt(2 ln(1.25/delta)) * sensitivity / epsilon gives (epsilon, delta)-DP. The returned
 * sigma sits a relative 1e-9 above that boundary so the strict inequality holds.
 * For epsilon >= 1 this theorem does not apply; use the analytic Gaussian mechanism
 * (Balle & Wang, ICML 2018) instead, which this module does not implement.
 */
export function gaussianSigma(sensitivityL2: number, epsilon: number, delta: number): number {
  if (!(sensitivityL2 > 0)) throw new RangeError('sensitivity must be positive');
  if (!(epsilon > 0 && epsilon < 1)) throw new RangeError('classical Gaussian mechanism needs 0 < epsilon < 1');
  if (!(delta > 0 && delta < 1)) throw new RangeError('need 0 < delta < 1');
  return (Math.sqrt(2 * Math.log(1.25 / delta)) * sensitivityL2 / epsilon) * (1 + 1e-9);
}

/** Uniform double in (0, 1] from the OS CSPRNG, 53 bits of precision. */
export function secureUniformOpen0Closed1(): number {
  const w = new Uint32Array(2);
  randomFillSync(w);
  const hi = (w[0] as number) >>> 5; // 27 bits
  const lo = (w[1] as number) >>> 6; // 26 bits
  return (hi * 67108864 + lo + 1) / 9007199254740992;
}

/** Standard normal from the CSPRNG (Box–Muller; u1 is never 0, so the result is always finite). */
export function secureGaussian(uniform: () => number = secureUniformOpen0Closed1): number {
  const u1 = uniform();
  const u2 = uniform();
  if (!(u1 > 0 && u1 <= 1)) throw new RangeError('uniform source must return values in (0, 1]');
  return Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
}

/** Add independent N(0, sigma^2) noise to every coordinate. */
export function gaussianMechanism(v: Vec, sigma: number, gaussian: () => number = secureGaussian): Vec {
  if (!(sigma >= 0)) throw new RangeError('sigma must be >= 0');
  const out = new Float64Array(v.length);
  for (let i = 0; i < v.length; i++) out[i] = (v[i] as number) + sigma * gaussian();
  return out;
}
