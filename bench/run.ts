/**
 * Adversarial benchmark (SIMULATION tier): synthetic Gaussian "gradients", not real training.
 *
 * Per trial: n = 25 participants, d = 50, honest updates ~ N(mu, I) with mu = 1 (||mu|| = 7.07),
 * f Byzantine updates from an omniscient attack, inputs shuffled, FLTrust root update g0 = one
 * extra honest draw. Every aggregator sees the SAME draws in a trial (paired design).
 * Metrics: relative error ||agg - mu|| / ||mu||, cosine(agg, mu), fraction of trials where the
 * aggregate stops being a descent direction (<agg, mu> <= 0), and aggregator failures (throws).
 *
 * Pre-registered hypothesis H1 (stated before the first run):
 *   the legacy v1 composition (FLTrust-style trust scaling -> Multi-Krum -> trimmed mean), with
 *   its DP stage disabled to isolate the composition, is NOT more accurate than canonical FLTrust
 *   under ALIE and under IPM(eps=0.1) at f = 5. H1 is FALSE if legacy has lower error on a
 *   majority of paired seeds in either cell.
 *
 * usage: node bench/run.ts [--seeds 50] [--write]
 */
import { execSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { bulyan, coordinateMedian, fltrust, krum, multiKrum, trimmedMean } from '../src/aggregators.ts';
import { type Attack, alie, ipm, noise, scaling, signFlip } from '../src/attacks.ts';
import { type Rng, seededRng } from '../src/rng.ts';
import { type Vec, dot, filled, mean, norm, sub } from '../src/vec.ts';

const args = process.argv.slice(2);
const SEEDS = Number(args[args.indexOf('--seeds') + 1] ?? 50) || 50;
const WRITE = args.includes('--write');
const N = 25, D = 50;
const MU = filled(D, 1);
const FS = [3, 5, 8];

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const LegacyAgg: any = (await import(new URL('../legacy/ByzantineRobustAggregator.ts', import.meta.url).href)).ByzantineRobustAggregator;

type Agg = { name: string; run: (all: Vec[], g0: Vec, f: number, rng: Rng) => Vec | null };
const legacy = (dp: boolean) => (all: Vec[], g0: Vec, f: number, rng: Rng): Vec => {
  const agg = new LegacyAgg(N, (f + 0.5) / N); // floor(N * fraction) = f exactly
  if (!dp) agg._addGaussianDP = (g: Float64Array) => g; // isolate the composition from the noise
  const saved = Math.random;
  Math.random = () => rng.next(); // seeded, so the legacy arm is reproducible too
  try {
    return agg.robustAggregate(all.map((g, i) => ({ deviceId: `d${i}`, gradient: g, sampleCount: 1 })), g0);
  } finally {
    Math.random = saved;
  }
};
const AGGS: Agg[] = [
  { name: 'mean', run: (all) => mean(all) },
  { name: 'coordinate median', run: (all) => coordinateMedian(all) },
  { name: 'trimmed mean (beta=f)', run: (all, _g, f) => trimmedMean(all, f) },
  { name: 'Krum', run: (all, _g, f) => krum(all, f).vector },
  { name: 'Multi-Krum (m=n-f)', run: (all, _g, f) => multiKrum(all, f, N - f).vector },
  { name: 'Bulyan', run: (all, _g, f) => (N >= 4 * f + 3 ? bulyan(all, f).vector : null) },
  { name: 'FLTrust', run: (all, g0) => fltrust(all, g0).vector },
  { name: 'legacy v1 pipeline, DP off', run: legacy(false) },
  { name: 'legacy v1 pipeline, as shipped (DP on)', run: legacy(true) },
];
const ATTACKS: { name: string; attack: Attack }[] = [
  { name: 'Gaussian noise (sigma=100)', attack: noise(100) },
  { name: 'sign flip (-1 x mean)', attack: signFlip(1) },
  { name: 'scaling (100 x honest)', attack: scaling(100) },
  { name: 'ALIE (Baruch et al. 2019)', attack: alie() },
  { name: 'IPM eps=0.1 (Xie et al. 2019)', attack: ipm(0.1) },
  { name: 'IPM eps=100 (Xie et al. 2019)', attack: ipm(100) },
];

interface Cell { err: number[]; cos: number[]; lost: number; fails: number; na: boolean }
const newCell = (): Cell => ({ err: [], cos: [], lost: 0, fails: 0, na: false });

function trial(seed: number, f: number, attack: Attack | null): Map<string, Vec | null | 'fail'> {
  const rng = seededRng(seed * 1000 + f);
  const draw = () => Float64Array.from(MU, (m) => m + rng.normal());
  const honest = Array.from({ length: N - f }, draw);
  const g0 = draw();
  const byz = attack && f > 0 ? attack(honest, f, { n: N, rng }) : [];
  const all = rng.shuffle([...honest, ...byz]);
  const out = new Map<string, Vec | null | 'fail'>();
  for (const a of AGGS) {
    try {
      out.set(a.name, a.run(all, g0, f, seededRng(seed * 7 + f)));
    } catch {
      out.set(a.name, 'fail');
    }
  }
  return out;
}

const results: Record<string, Record<string, Record<number, Cell>>> = {};
const paired: Record<string, { legacyBetter: number; fltrustBetter: number; ties: number; meanDiff: number }> = {};
const scenarios: { name: string; attack: Attack | null; fs: number[] }[] = [{ name: 'no attack', attack: null, fs: [0] }, ...ATTACKS.map((a) => ({ ...a, fs: FS }))];
for (const sc of scenarios) {
  results[sc.name] = {};
  for (const a of AGGS) results[sc.name]![a.name] = Object.fromEntries(sc.fs.map((f) => [f, newCell()]));
  for (const f of sc.fs) {
    const diffs: number[] = [];
    for (let s = 1; s <= SEEDS; s++) {
      const out = trial(s, f, sc.attack);
      for (const a of AGGS) {
        const cell = results[sc.name]![a.name]![f]!;
        const v = out.get(a.name);
        if (v === null) { cell.na = true; continue; }
        if (v === 'fail' || v === undefined) { cell.fails++; continue; }
        const e = norm(sub(v, MU)) / norm(MU);
        const nv = norm(v);
        cell.err.push(e);
        cell.cos.push(nv > 0 ? dot(v, MU) / (nv * norm(MU)) : 0);
        if (dot(v, MU) <= 0) cell.lost++;
      }
      const L = out.get('legacy v1 pipeline, DP off'), F = out.get('FLTrust');
      if (L instanceof Float64Array && F instanceof Float64Array) diffs.push(norm(sub(L, MU)) - norm(sub(F, MU)));
    }
    if (f === 5 && (sc.name.startsWith('ALIE') || sc.name.startsWith('IPM eps=0.1'))) {
      paired[sc.name] = {
        legacyBetter: diffs.filter((d) => d < 0).length,
        fltrustBetter: diffs.filter((d) => d > 0).length,
        ties: diffs.filter((d) => d === 0).length,
        meanDiff: diffs.reduce((s, d) => s + d, 0) / Math.max(1, diffs.length) / norm(MU),
      };
    }
  }
}

const avg = (xs: number[]) => xs.reduce((s, x) => s + x, 0) / xs.length;
const fmt = (c: Cell) => {
  if (c.na) return 'n/a';
  if (c.err.length === 0) return `fails ${c.fails}/${SEEDS}`;
  let s = `${avg(c.err).toFixed(3)} (cos ${avg(c.cos).toFixed(2)})`;
  if (c.lost) s += ` · dir lost ${c.lost}/${c.err.length}`;
  if (c.fails) s += ` · fails ${c.fails}`;
  return s;
};
let commit = 'uncommitted';
try { commit = execSync('git rev-parse --short HEAD', { stdio: ['ignore', 'pipe', 'ignore'] }).toString().trim(); } catch { /* not a git checkout */ }
const lines: string[] = [];
lines.push('# Benchmark results (SIMULATION tier)', '');
lines.push(`Generated by \`node bench/run.ts --seeds ${SEEDS}\` at commit \`${commit}\`, Node ${process.version}. n = ${N}, d = ${D}, honest ~ N(1, I), ${SEEDS} paired seeds per cell.`);
lines.push('Cell = mean relative error ||agg - mu|| / ||mu|| (lower is better), with mean cosine to mu; "dir lost" = trials where <agg, mu> <= 0; "fails" = the aggregator threw.', '');
for (const sc of scenarios) {
  lines.push(`## ${sc.name}`, '', `| aggregator | ${sc.fs.map((f) => `f = ${f}`).join(' | ')} |`, `|---|${sc.fs.map(() => '---').join('|')}|`);
  for (const a of AGGS) lines.push(`| ${a.name} | ${sc.fs.map((f) => fmt(results[sc.name]![a.name]![f]!)).join(' | ')} |`);
  lines.push('');
}
lines.push('## Pre-registered H1: legacy composition (DP off) vs canonical FLTrust at f = 5', '');
let h1False = false;
for (const [k, v] of Object.entries(paired)) {
  const total = v.legacyBetter + v.fltrustBetter + v.ties;
  if (v.legacyBetter > total / 2) h1False = true;
  lines.push(`- ${k}: legacy lower error on ${v.legacyBetter}/${total} paired seeds, FLTrust lower on ${v.fltrustBetter}/${total}; mean paired difference (legacy - FLTrust) = ${v.meanDiff.toFixed(3)} x ||mu||`);
}
lines.push('', `**H1 ${h1False ? 'REFUTED: the legacy composition beat canonical FLTrust on a majority of paired seeds in at least one cell' : 'SURVIVES: the legacy composition did not beat canonical FLTrust on a majority of paired seeds in either cell'}.**`, '');
const md = lines.join('\n');
console.log(md);
if (WRITE) {
  writeFileSync(new URL('./RESULTS.md', import.meta.url), md + '\n');
  const json = { commit, node: process.version, n: N, d: D, seeds: SEEDS, paired, results: Object.fromEntries(Object.entries(results).map(([s, r]) => [s, Object.fromEntries(Object.entries(r).map(([a, byF]) => [a, Object.fromEntries(Object.entries(byF).map(([f, c]) => [f, { meanRelErr: c.err.length ? avg(c.err) : null, meanCos: c.cos.length ? avg(c.cos) : null, dirLost: c.lost, fails: c.fails, na: c.na, n: c.err.length }]))]))])) };
  writeFileSync(new URL('./results.json', import.meta.url), JSON.stringify(json, null, 2) + '\n');
}
