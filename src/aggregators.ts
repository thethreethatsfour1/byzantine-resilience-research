/**
 * Byzantine-robust aggregation rules, implemented to the letter of their papers.
 * Each function enforces its paper's precondition and throws a RangeError naming it.
 *
 *  - coordinateMedian, trimmedMean ... Yin, Chen, Ramchandran, Bartlett, ICML 2018
 *    "Byzantine-Robust Distributed Learning: Towards Optimal Statistical Rates"
 *  - krum, multiKrum ................. Blanchard, El Mhamdi, Guerraoui, Stainer, NeurIPS 2017
 *    "Machine Learning with Adversaries: Byzantine Tolerant Gradient Descent"
 *  - bulyan .......................... El Mhamdi, Guerraoui, Rouault, ICML 2018
 *    "The Hidden Vulnerability of Distributed Learning in Byzantium"
 *  - fltrust ......................... Cao, Fang, Liu, Gong, NDSS 2021
 *    "FLTrust: Byzantine-robust Federated Learning via Trust Bootstrapping"
 *
 * Ties are always broken by the lower input index, so every rule is deterministic.
 */
import { type Vec, dot, mean, norm, scale, sqDist } from './vec.ts';

function requireNonEmptySameDim(vs: readonly Vec[]): number {
  const first = vs[0];
  if (!first) throw new RangeError('no updates to aggregate');
  for (const v of vs) if (v.length !== first.length) throw new RangeError('updates have different dimensions');
  return first.length;
}

function requireF(f: number): void {
  if (!Number.isInteger(f) || f < 0) throw new RangeError(`f must be a non-negative integer, got ${f}`);
}

function median(sorted: readonly number[]): number {
  const n = sorted.length;
  const mid = n >> 1;
  return n % 2 === 1 ? (sorted[mid] as number) : ((sorted[mid - 1] as number) + (sorted[mid] as number)) / 2;
}

/** Coordinate-wise median (Yin et al. 2018). Even counts take the mean of the two middle values. */
export function coordinateMedian(vs: readonly Vec[]): Vec {
  const d = requireNonEmptySameDim(vs);
  const out = new Float64Array(d);
  const col = new Array<number>(vs.length);
  for (let j = 0; j < d; j++) {
    for (let i = 0; i < vs.length; i++) col[i] = (vs[i] as Vec)[j] as number;
    col.sort((a, b) => a - b);
    out[j] = median(col);
  }
  return out;
}

/**
 * Coordinate-wise beta-trimmed mean (Yin et al. 2018): per coordinate, drop the beta largest
 * and beta smallest values and average the rest. Requires n > 2*beta. With beta = f it
 * tolerates f Byzantine updates per coordinate.
 */
export function trimmedMean(vs: readonly Vec[], beta: number): Vec {
  const d = requireNonEmptySameDim(vs);
  requireF(beta);
  const n = vs.length;
  if (n <= 2 * beta) throw new RangeError(`trimmed mean needs n > 2*beta (n=${n}, beta=${beta})`);
  const out = new Float64Array(d);
  const col = new Array<number>(n);
  for (let j = 0; j < d; j++) {
    for (let i = 0; i < n; i++) col[i] = (vs[i] as Vec)[j] as number;
    col.sort((a, b) => a - b);
    let s = 0;
    for (let i = beta; i < n - beta; i++) s += col[i] as number;
    out[j] = s / (n - 2 * beta);
  }
  return out;
}

/**
 * Krum scores (Blanchard et al. 2017): score(i) = sum of squared distances from update i to
 * its n - f - 2 nearest OTHER updates. Requires n >= 2f + 3 (the paper's n > 2f + 2).
 */
export function krumScores(vs: readonly Vec[], f: number): number[] {
  requireNonEmptySameDim(vs);
  requireF(f);
  const n = vs.length;
  if (n < 2 * f + 3) throw new RangeError(`Krum needs n >= 2f+3 (n=${n}, f=${f})`);
  return krumScoresUnchecked(vs, f);
}

/** Krum scores with the neighbour count clamped at 0; used inside Bulyan's shrinking selection. */
function krumScoresUnchecked(vs: readonly Vec[], f: number): number[] {
  const n = vs.length;
  const k = Math.max(0, n - f - 2);
  const dist: number[][] = vs.map(() => new Array<number>(n).fill(0));
  for (let i = 0; i < n; i++) {
    for (let j = i + 1; j < n; j++) {
      const dd = sqDist(vs[i] as Vec, vs[j] as Vec);
      (dist[i] as number[])[j] = dd;
      (dist[j] as number[])[i] = dd;
    }
  }
  return vs.map((_, i) => {
    const others = (dist[i] as number[]).filter((_, j) => j !== i).sort((a, b) => a - b);
    let s = 0;
    for (let t = 0; t < k; t++) s += others[t] as number;
    return s;
  });
}

function argminStable(xs: readonly number[]): number {
  let best = 0;
  for (let i = 1; i < xs.length; i++) if ((xs[i] as number) < (xs[best] as number)) best = i;
  return best;
}

/** Krum (Blanchard et al. 2017): the single update with the lowest Krum score. */
export function krum(vs: readonly Vec[], f: number): { index: number; vector: Vec } {
  const scores = krumScores(vs, f);
  const index = argminStable(scores);
  return { index, vector: vs[index] as Vec };
}

/**
 * Multi-Krum (Blanchard et al. 2017; as used by El Mhamdi et al. 2018): average of the m
 * updates with the lowest Krum scores. m = 1 is Krum; m = n is the plain mean.
 */
export function multiKrum(vs: readonly Vec[], f: number, m: number): { indices: number[]; vector: Vec } {
  const scores = krumScores(vs, f);
  if (!Number.isInteger(m) || m < 1 || m > vs.length) throw new RangeError(`multiKrum needs 1 <= m <= n (m=${m})`);
  const order = scores.map((s, i) => ({ s, i })).sort((a, b) => a.s - b.s || a.i - b.i);
  const indices = order.slice(0, m).map((o) => o.i);
  return { indices, vector: mean(indices.map((i) => vs[i] as Vec)) };
}

/**
 * Bulyan (El Mhamdi et al. 2018), with Krum as the selection rule A. Requires n >= 4f + 3.
 *  1. Selection: theta = n - 2f times, apply Krum to the REMAINING set and move the winner out.
 *  2. Aggregation: beta = theta - 2f; per coordinate, average the beta selected values that are
 *     closest to that coordinate's median over the selection.
 * Inside step 1 the remaining set shrinks, so Krum's neighbour count n' - f - 2 shrinks with it
 * (it reaches f - 1 on the last pick); this follows the paper's recursion exactly.
 */
export function bulyan(vs: readonly Vec[], f: number): { selected: number[]; vector: Vec } {
  const d = requireNonEmptySameDim(vs);
  requireF(f);
  const n = vs.length;
  if (n < 4 * f + 3) throw new RangeError(`Bulyan needs n >= 4f+3 (n=${n}, f=${f})`);
  const theta = n - 2 * f;
  const beta = theta - 2 * f;
  const remaining = vs.map((_, i) => i);
  const selected: number[] = [];
  while (selected.length < theta) {
    const scores = krumScoresUnchecked(remaining.map((i) => vs[i] as Vec), f);
    const winner = argminStable(scores);
    selected.push(remaining[winner] as number);
    remaining.splice(winner, 1);
  }
  const out = new Float64Array(d);
  const col = new Array<number>(theta);
  for (let j = 0; j < d; j++) {
    for (let t = 0; t < theta; t++) col[t] = (vs[selected[t] as number] as Vec)[j] as number;
    const sorted = [...col].sort((a, b) => a - b);
    const med = median(sorted);
    const closest = col
      .map((v, t) => ({ v, t, dist: Math.abs(v - med) }))
      .sort((a, b) => a.dist - b.dist || a.t - b.t)
      .slice(0, beta);
    out[j] = closest.reduce((s, c) => s + c.v, 0) / beta;
  }
  return { selected, vector: out };
}

/**
 * FLTrust (Cao et al., NDSS 2021). g0 is the server's update computed on its small clean root
 * dataset. Trust score TS_i = ReLU(cos(g_i, g0)); each update is rescaled to ||g0||; the result is
 * the trust-weighted average sum_i TS_i * (||g0|| / ||g_i||) g_i / sum_i TS_i.
 * If every trust score is 0 the aggregate is the zero vector (no update is trusted).
 */
export function fltrust(vs: readonly Vec[], g0: Vec): { trust: number[]; vector: Vec } {
  const d = requireNonEmptySameDim(vs);
  if (g0.length !== d) throw new RangeError('root update has a different dimension');
  const n0 = norm(g0);
  if (!(n0 > 0)) throw new RangeError('root update g0 must be non-zero');
  const trust = vs.map((g) => {
    const ng = norm(g);
    if (!(ng > 0)) return 0;
    return Math.max(0, dot(g, g0) / (ng * n0));
  });
  const total = trust.reduce((s, t) => s + t, 0);
  const out = new Float64Array(d);
  if (total === 0) return { trust, vector: out };
  vs.forEach((g, i) => {
    const t = trust[i] as number;
    if (t === 0) return;
    const rescaled = scale(g, (t * n0) / norm(g));
    for (let j = 0; j < d; j++) out[j] = (out[j] as number) + (rescaled[j] as number);
  });
  for (let j = 0; j < d; j++) out[j] = (out[j] as number) / total;
  return { trust, vector: out };
}
