/**
 * Executable witnesses for every defect the 2026-12-06 audit found in the original v1 code
 * (legacy/). Each test PASSES when the defect is still present in the frozen original — i.e. it
 * proves the finding is real. The matching v2 refutations live in bft.test.ts / aggregators.test.ts.
 * Legacy modules are loaded through computed URLs so they stay outside `npm run typecheck`.
 */
import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { copyFileSync, unlinkSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { bulyan, multiKrum } from '../src/aggregators.ts';
import { seededRng } from '../src/rng.ts';
import { mean, norm, sqDist } from '../src/vec.ts';
import { legacyUrl } from './helpers.ts';

/* eslint-disable @typescript-eslint/no-explicit-any */
const aggMod: any = await import(legacyUrl('ByzantineRobustAggregator.ts'));
const bftMod: any = await import(legacyUrl('GossipBFT.ts'));
const busMod: any = await import(legacyUrl('eventbus-shim.ts'));
const LegacyAgg = aggMod.ByzantineRobustAggregator;
const LegacyBFT = bftMod.GossipBFT;
const Bus = busMod.EventBus;

const realRandom = Math.random;
afterEach(() => {
  Math.random = realRandom;
  Bus.removeAllListeners();
});
const withSeededRandom = (seed: number) => {
  const r = seededRng(seed);
  Math.random = () => r.next();
};
const upd = (id: string, g: Float64Array) => ({ deviceId: id, gradient: g, sampleCount: 1 });

// ---------------------------------------------------------------- aggregation defects

test('A1 legacy Multi-Krum scores n-f-1 neighbours, not the paper\'s n-f-2', () => {
  const rng = seededRng(11);
  const n = 7, f = 1;
  let differs = 0, matchesOffByOne = 0;
  const trials = 300;
  for (let t = 0; t < trials; t++) {
    const pts = Array.from({ length: n }, () => Float64Array.from([rng.normal(), rng.normal()]));
    const agg = new LegacyAgg(n, 0.2); // f = floor(7 * 0.2) = 1
    const legacySel = new Set<string>(agg._multiKrum(pts.map((g, i) => upd(`d${i}`, g))).map((u: any) => u.deviceId));
    const paperSel = new Set(multiKrum(pts, f, n - f - 2).indices.map((i) => `d${i}`));
    // the same selection rule with k = n - f - 1 neighbours reproduces legacy exactly
    const k = n - f - 1;
    const scores = pts.map((p, i) => pts.map((q, j) => (i === j ? Infinity : sqDist(p, q))).sort((a, b) => a - b).slice(0, k).reduce((s, x) => s + x, 0));
    const offByOneSel = new Set(scores.map((s, i) => ({ s, i })).sort((a, b) => a.s - b.s).slice(0, n - f - 2).map((o) => `d${o.i}`));
    if ([...legacySel].some((x) => !paperSel.has(x))) differs++;
    if ([...legacySel].every((x) => offByOneSel.has(x))) matchesOffByOne++;
  }
  assert.equal(matchesOffByOne, trials, 'legacy selection is fully explained by the off-by-one');
  assert.ok(differs > 0, 'the deviation changes which updates are selected');
  console.log(`  A1: legacy selection differs from the paper's in ${differs}/${trials} random trials`);
});

test('A2 legacy "Bulyan" is a trimmed mean that trims nothing at f=1, and accepts n the paper forbids', () => {
  const rng = seededRng(5);
  const agg = new LegacyAgg(7, 0.2); // f = 1 -> trim = floor(1/2) = 0
  const pts = Array.from({ length: 5 }, (_, i) => upd(`d${i}`, Float64Array.from([rng.normal(), rng.normal(), rng.normal()])));
  const out: Float64Array = agg._bulyan(pts);
  const m = mean(pts.map((p) => p.gradient));
  for (let j = 0; j < 3; j++) assert.ok(Math.abs((out[j] as number) - (m[j] as number)) < 1e-12);
  assert.doesNotThrow(() => new LegacyAgg(5, 0.2)); // f = 1 but Bulyan needs n >= 4f+3 = 7
  assert.throws(() => bulyan(pts.map((p) => p.gradient), 1), /n >= 4f\+3/);
});

test('A3 legacy DP noise has sigma ~ 48.45 per coordinate (MAX_NORM=10, eps=1, delta=1e-5)', () => {
  withSeededRandom(3);
  const agg = new LegacyAgg(7, 0.2);
  const d = 20000;
  const noisy: Float64Array = agg._addGaussianDP(new Float64Array(d));
  let s2 = 0;
  for (const x of noisy) s2 += x * x;
  const sigma = Math.sqrt(s2 / d);
  const expected = 10 * Math.sqrt(2 * Math.log(1.25 / 1e-5));
  assert.ok(Math.abs(sigma / expected - 1) < 0.02, `measured ${sigma}, formula ${expected}`);
  console.log(`  A3: legacy noise sigma measured ${sigma.toFixed(2)} (formula ${expected.toFixed(2)})`);
});

test('A4 legacy FLTrust stage rescales clipped updates back above the clip bound the DP stage assumes', () => {
  const agg = new LegacyAgg(7, 0.2);
  const clipped = upd('a', Float64Array.from([10, 0])); // exactly at MAX_NORM = 10
  const [out] = agg._applyFLTrust([clipped], Float64Array.from([50, 0]));
  const n = norm(out.gradient);
  assert.ok(Math.abs(n - 50) < 1e-6 && n > 10, `post-FLTrust norm ${n} exceeds the clip bound 10`);
});

test('A5 legacy Box–Muller takes log(0) when Math.random() returns 0', () => {
  const seq = [0, 0.5];
  Math.random = () => seq.shift() ?? 0.5;
  const agg = new LegacyAgg(7, 0.2);
  assert.equal(Number.isFinite(agg._boxMullerTransform(0, 1)), false);
});

test('A6 the shipped demo fails ~77% of runs by construction (P(success) = 29/128)', () => {
  withSeededRandom(2026);
  const DIM = 8, DEVICES = 7, trials = 2000;
  const rg = (scale: number) => Float64Array.from({ length: DIM }, () => (Math.random() - 0.5) * scale);
  let ok = 0;
  for (let t = 0; t < trials; t++) {
    const server = rg(0.1);
    const updates = Array.from({ length: DEVICES }, (_, i) => upd(`device-${i}`, rg(0.2)));
    try {
      new LegacyAgg(DEVICES, 0.2).robustAggregate(updates, server);
      ok++;
    } catch (e: any) {
      assert.match(String(e.message), /Insufficient trusted gradients/);
    }
  }
  const p = ok / trials, expected = 29 / 128, sd = Math.sqrt((expected * (1 - expected)) / trials);
  assert.ok(Math.abs(p - expected) < 5 * sd, `success rate ${p} vs ${expected}`);
  console.log(`  A6: demo succeeded in ${ok}/${trials} runs (${(100 * p).toFixed(1)}%; predicted ${(100 * expected).toFixed(1)}%)`);
});

// ---------------------------------------------------------------- consensus defects

test('B1 the original GossipBFT cannot load: bad import paths, and an API its pinned dependency lacks', async () => {
  const src = fileURLToPath(legacyUrl('GossipBFT.original.txt'));
  const tmp = fileURLToPath(legacyUrl('.witness-original.tmp.ts'));
  copyFileSync(src, tmp);
  try {
    await assert.rejects(import(legacyUrl('.witness-original.tmp.ts')), (e: any) => ['ERR_PACKAGE_PATH_NOT_EXPORTED', 'ERR_MODULE_NOT_FOUND'].includes(e.code));
  } finally {
    unlinkSync(tmp);
  }
  // the argument order it uses -- sign(secretKey, msg) / verify(publicKey, msg, sig) -- is not the API of @noble/post-quantum >= 0.5
  const k = ml_dsa65.keygen();
  const msg = new Uint8Array(32).fill(7);
  assert.throws(() => ml_dsa65.sign(k.secretKey, msg));
  const sig = ml_dsa65.sign(msg, k.secretKey);
  let reversedOk: boolean;
  try {
    reversedOk = ml_dsa65.verify(k.publicKey, msg, sig);
  } catch {
    reversedOk = false;
  }
  assert.equal(reversedOk, false);
});

function legacyCluster(n: number) {
  const peerKeys = new Map<string, Uint8Array>();
  const nodes = Array.from({ length: n }, (_, i) => new LegacyBFT(`n${i}`, n, peerKeys));
  for (const node of nodes) peerKeys.set(node.nodeId, node.publicKey);
  const votes: any[] = [], commits: any[] = [], rollbacks: any[] = [];
  Bus.on('bft:vote', (v: any) => votes.push(v));
  Bus.on('bft:committed', (c: any) => commits.push(c));
  Bus.on('bft:rollback_detected', (r: any) => rollbacks.push(r));
  const voteOf = (voter: string, hash: string) => votes.find((v) => v.voterId === voter && v.proposalHash === hash);
  return { nodes, votes, commits, rollbacks, voteOf };
}

test('B2 a signed REJECT can be relabelled ACCEPT and counted (the vote value is not signed)', () => {
  const { nodes: [A, B, C], commits, voteOf } = legacyCluster(4);
  const commitsAt = () => commits.length;
  const p = A.propose('dev', { v: 1 });
  A.receiveProposal(p);
  C.receiveProposal(p);
  B.receiveProposal({ ...p, state: { v: 666 } }); // tampered in transit -> B rejects p.hash
  const reject = voteOf('n1', p.hash);
  assert.equal(reject.vote, 'reject');
  A.receiveVote(voteOf('n0', p.hash));
  A.receiveVote(voteOf('n2', p.hash));
  assert.equal(commitsAt(), 0, 'two accepts are below the quorum of 3');
  A.receiveVote({ ...reject, vote: 'accept' }); // relabelled by the network
  assert.equal(commitsAt(), 1, 'a replica that REJECTED was counted toward the commit quorum');
});

test('B3 a PROPOSAL signature is accepted as a VOTE from the proposer (no domain separation)', () => {
  const { nodes: [A, , C] } = legacyCluster(4);
  const p = A.propose('dev', { v: 1 });
  C.receiveProposal(p); // C stores p and casts its own vote (not delivered to itself)
  const before = (C.votes.get(p.hash) ?? []).length;
  C.receiveVote({ proposalHash: p.hash, voterId: 'n0', vote: 'accept', epoch: 0, signature: p.signature });
  assert.equal((C.votes.get(p.hash) ?? []).length, before + 1, 'a vote A never cast was counted');
});

test('B4 an equivocating proposer makes ONE honest replica commit two states for the same epoch', () => {
  const { nodes: [A, B, C, D], commits, voteOf } = legacyCluster(4);
  const p1 = A.propose('dev', { v: 1 });
  const p2 = A.propose('dev', { v: 2 }); // same epoch 1: nothing committed yet
  for (const r of [B, C, D]) {
    r.receiveProposal(p1);
    r.receiveProposal(p2); // accepted too: there is no per-slot vote lock
  }
  for (const voter of ['n1', 'n2', 'n3']) B.receiveVote(voteOf(voter, p1.hash));
  for (const voter of ['n1', 'n2', 'n3']) B.receiveVote(voteOf(voter, p2.hash));
  const atEpoch1 = commits.filter((c) => c.deviceId === 'dev' && c.epoch === 1);
  assert.equal(atEpoch1.length, 2);
  assert.notDeepEqual(atEpoch1[0].state, atEpoch1[1].state);
});

test('B5 a late quorum for an old proposal rolls the committed epoch back (2 -> 1) and re-opens epoch 2', () => {
  const { nodes: [A, B, C, D], commits, rollbacks, voteOf } = legacyCluster(4);
  const p1 = A.propose('dev', { v: 1 });
  const p1x = A.propose('dev', { v: 'stale' });
  for (const r of [B, C, D]) {
    r.receiveProposal(p1);
    r.receiveProposal(p1x);
  }
  for (const voter of ['n1', 'n2', 'n3']) {
    B.receiveVote(voteOf(voter, p1.hash));
    A.receiveVote(voteOf(voter, p1.hash));
  }
  const p2 = A.propose('dev', { v: 2 }); // epoch 2
  for (const r of [B, C, D]) r.receiveProposal(p2);
  for (const voter of ['n1', 'n2', 'n3']) B.receiveVote(voteOf(voter, p2.hash));
  for (const voter of ['n1', 'n2', 'n3']) B.receiveVote(voteOf(voter, p1x.hash)); // late quorum
  const bEpochs = commits.filter((c) => c.deviceId === 'dev').map((c) => c.epoch);
  assert.deepEqual(bEpochs.slice(-3), [1, 2, 1], 'committed epoch went 1 -> 2 -> 1');
  const before = rollbacks.length;
  B.receiveProposal(p2); // replay of an already-committed epoch-2 proposal
  assert.equal(rollbacks.length, before, 'the replay is accepted, not flagged as a rollback');
});

test('B6 quorum 2f+1 is unsafe when n != 3f+1: n=6 splits even though every honest replica voted once', () => {
  const { nodes, commits, votes, voteOf } = legacyCluster(6);
  const [A, B, C, D, E] = nodes;
  assert.equal(B.quorum, 3); // f = floor(5/3) = 1, quorum = 2f+1 = 3, and 3 + 3 - 6 = 0 < f+1
  const p1 = A.propose('dev', { v: 1 });
  const p2 = A.propose('dev', { v: 2 });
  A.receiveProposal(p1);
  A.receiveProposal(p2); // the Byzantine proposer votes for both
  B.receiveProposal(p1); C.receiveProposal(p1); // B, C only ever see p1
  D.receiveProposal(p2); E.receiveProposal(p2); // D, E only ever see p2
  for (const honest of ['n1', 'n2', 'n3', 'n4']) assert.equal(votes.filter((v) => v.voterId === honest).length, 1);
  for (const voter of ['n0', 'n1', 'n2']) B.receiveVote(voteOf(voter, p1.hash));
  for (const voter of ['n0', 'n3', 'n4']) D.receiveVote(voteOf(voter, p2.hash));
  const states = commits.filter((c) => c.epoch === 1).map((c) => c.state.v).sort();
  assert.deepEqual(states, [1, 2], 'two honest replicas committed different states for epoch 1');
});
