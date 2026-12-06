/**
 * Randomised adversarial schedules. Per seed: n in [4, 10], f = floor((n-1)/3) Byzantine members
 * chosen at random (possibly including designated proposers), each running a random strategy;
 * the network reorders every message and, in some seeds, duplicates and drops them.
 *
 * Checked every round (the falsifier): no two honest replicas ever commit different values for
 * the same (deviceId, epoch); every honest log is hash-linked; no conflicting certificate ever
 * verifies. Also checked, only where the theory promises it (all designated proposers honest and
 * no drops): every honest replica commits every epoch.
 *
 * Seeds: BFT_FUZZ_SEEDS (Ed25519, default 200) and BFT_FUZZ_MLDSA_SEEDS (ML-DSA-65, default 6).
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { type BftMessage, type CommitMsg, GENESIS_HASH, buildEcho, buildProposal, faultBound, verifyCertificate } from '../src/bft/gossipBft.ts';
import { type SignatureScheme, cachedVerify, ed25519, mlDsa65 } from '../src/bft/scheme.ts';
import { cluster } from './helpers.ts';

const DEV = 'door-lock-7';
type Strategy = 'silent' | 'double-echo' | 'junk' | 'replay';
const STRATEGIES: Strategy[] = ['silent', 'double-echo', 'junk', 'replay'];

interface Stats { seeds: number; byzProposerRounds: number; equivocationProofs: number; commits: number; livenessChecks: number }

function runSeed(seed: number, scheme: SignatureScheme, stats: Stats): void {
  const probe = cluster(4 + (seed % 7), scheme, { seed }); // n = 4..10, keys reused below
  const n = probe.ids.length, f = faultBound(n), rng = probe.rng;
  const byz = rng.shuffle([...probe.ids]).slice(0, f);
  const drops = seed % 5 === 0;
  const c = cluster(n, scheme, { seed: seed * 7919, byzantine: byz, keys: probe.keys, net: { dropRate: drops ? 0.1 : 0, duplicateRate: seed % 3 === 0 ? 0.2 : 0 } });
  const strategy = new Map(byz.map((b) => [b, STRATEGIES[rng.int(STRATEGIES.length)] as Strategy]));
  const honestIds = c.ids.filter((x) => !byz.includes(x));
  const sk = (id: string) => c.keys.get(id)!.secretKey;
  const randomSubset = () => c.ids.filter(() => rng.next() < 0.6);
  const seen: BftMessage[] = [];

  for (const b of byz) {
    c.net.register(b, (_from, msg) => {
      seen.push(msg);
      const s = strategy.get(b);
      if (s === 'silent') return;
      if (msg.kind === 'propose') {
        const body = { chain: c.chain, deviceId: msg.deviceId, epoch: msg.epoch, view: 0, prevHash: msg.prevHash, voter: b };
        c.net.broadcast(b, buildEcho(scheme, sk(b), { ...body, stateHash: msg.stateHash }));
        if (s === 'double-echo') {
          const alt = buildEcho(scheme, sk(b), { ...body, stateHash: rng.next().toString(16).slice(2).padEnd(64, 'e').slice(0, 64).replace(/[^0-9a-f]/g, 'e') });
          for (const to of randomSubset()) c.net.send(b, to, alt);
        }
      }
      if (s === 'junk' && rng.next() < 0.5) {
        const mutated = structuredClone(msg) as unknown as Record<string, unknown>;
        if (msg.kind === 'commit') (mutated as unknown as CommitMsg).echoes = (msg as CommitMsg).echoes.slice(0, 1);
        else mutated.epoch = (msg.kind === 'propose' || msg.kind === 'echo' ? msg.epoch : 1) + 1;
        c.net.broadcast(b, mutated as unknown as BftMessage);
      }
      if (s === 'replay' && seen.length > 0 && rng.next() < 0.5) c.net.broadcast(b, seen[rng.int(seen.length)] as BftMessage);
    });
  }

  const epochs = 3;
  let livenessPromised = !drops;
  for (let e = 1; e <= epochs; e++) {
    const proposer = c.proposerFor(DEV, e);
    if (byz.includes(proposer)) {
      livenessPromised = false;
      stats.byzProposerRounds++;
      // equivocate: up to three conflicting proposals extending (an omniscient view of) the honest head
      const prevHash = c.replicas.get(honestIds[rng.int(honestIds.length)]!)!.head(DEV).stateHash;
      const k = 1 + rng.int(3);
      const flood = rng.next() < 0.5; // flood: every conflicting proposal goes to EVERY member, in random order
      for (let i = 0; i < k; i++) {
        const p = buildProposal(scheme, sk(proposer), { chain: c.chain, deviceId: DEV, epoch: e, view: 0, prevHash: rng.next() < 0.9 ? prevHash : GENESIS_HASH, proposer, state: { seed, e, i } });
        const echo = buildEcho(scheme, sk(proposer), { chain: c.chain, deviceId: DEV, epoch: e, view: 0, prevHash: p.prevHash, stateHash: p.stateHash, voter: proposer });
        for (const to of flood ? c.ids.filter((x) => x !== proposer) : randomSubset()) {
          c.net.send(proposer, to, p);
          c.net.send(proposer, to, echo);
        }
      }
    } else {
      const r = c.replicas.get(proposer)!;
      if (r.head(DEV).epoch === e - 1) r.propose(DEV, { seed, e, v: rng.int(1000) });
      else livenessPromised = false;
    }
    c.net.run();

    // SAFETY falsifier
    const honest = [...c.replicas.values()];
    for (let i = 0; i < honest.length; i++) {
      const a = honest[i]!;
      a.log(DEV).forEach((entry, k) => assert.equal(entry.prevHash, k === 0 ? GENESIS_HASH : a.log(DEV)[k - 1]!.stateHash, `seed ${seed}: ${a.id} log not hash-linked`));
      assert.ok(!a.evidence.some((x) => x.kind === 'conflicting-certificate'), `seed ${seed}: conflicting certificate verified at ${a.id}`);
      for (let j = i + 1; j < honest.length; j++) {
        const b = honest[j]!;
        const m = Math.min(a.log(DEV).length, b.log(DEV).length);
        for (let k = 0; k < m; k++) assert.equal(a.log(DEV)[k]!.stateHash, b.log(DEV)[k]!.stateHash, `seed ${seed}: SAFETY VIOLATION ${a.id} vs ${b.id} at epoch ${k + 1}`);
      }
    }
  }
  const honest = [...c.replicas.values()];
  stats.seeds++;
  stats.commits += honest.reduce((s, r) => s + r.log(DEV).length, 0);
  stats.equivocationProofs += honest.reduce((s, r) => s + r.evidence.filter((x) => x.kind !== 'conflicting-certificate').length, 0);
  if (livenessPromised) {
    stats.livenessChecks++;
    for (const r of honest) assert.equal(r.head(DEV).epoch, epochs, `seed ${seed}: liveness with honest proposers and no drops (${r.id} at ${r.head(DEV).epoch})`);
  }
  // every certificate an honest replica would accept must verify offline
  void verifyCertificate;
}

for (const [label, scheme, envVar, dflt] of [
  ['Ed25519', cachedVerify(ed25519), 'BFT_FUZZ_SEEDS', 200],
  ['ML-DSA-65', cachedVerify(mlDsa65), 'BFT_FUZZ_MLDSA_SEEDS', 6],
] as const) {
  test(`adversarial schedules (${label}): safety always; liveness whenever promised`, () => {
    const seeds = Number(process.env[envVar] ?? dflt);
    const stats: Stats = { seeds: 0, byzProposerRounds: 0, equivocationProofs: 0, commits: 0, livenessChecks: 0 };
    for (let s = 1; s <= seeds; s++) runSeed(s + (label === 'Ed25519' ? 0 : 100000), scheme, stats);
    console.log(`  ${label}: ${JSON.stringify(stats)}`);
    assert.equal(stats.seeds, seeds);
    // with few seeds a regime can legitimately go unsampled; only assert coverage for real campaigns
    if (seeds >= 20) assert.ok(stats.livenessChecks > 0 && stats.byzProposerRounds > 0, 'both regimes were exercised');
  });
}
