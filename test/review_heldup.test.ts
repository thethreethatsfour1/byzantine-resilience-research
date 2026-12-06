/**
 * Independent adversarial review of src/bft (2026-12-06): CONTROLS and attacks that HELD UP. Expected to PASS.
 *
 * Part A runs every scenario of review_attacks.test.ts with its single attack variable switched OFF (same seed,
 * keys and schedule), so each red there is attributable to the attack and not to the schedule.
 * Part B records what was tried and did NOT break the code, so the author knows what was covered.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { canonicalJson, utf8 } from '../src/bft/canonical.ts';
import {
  type BftMessage,
  type CommitMsg,
  type EchoMsg,
  GENESIS_HASH,
  buildEcho,
  buildProposal,
  designatedProposer,
  faultBound,
  quorumSize,
  stateHashOf,
  verifyCertificate,
} from '../src/bft/gossipBft.ts';
import { cachedVerify, ed25519 } from '../src/bft/scheme.ts';
import { type Cluster, cluster } from './helpers.ts';
import {
  DEV,
  byzProposerDeepState,
  doubleFetchOracle,
  doublePropose,
  fast,
  forgedConflictingCertificate,
  getterCommit,
  jsonWireNegZero,
  jsonWirePad,
  membership,
  mutateAfterDelivery,
  outboundAliasing,
  prevHashOnlyEquivocation,
  relayPaddedCertificate,
  relayPaddedProposal,
  restoreFromCertificates,
  restoreFromMessageLog,
  setup,
  stallAfterThrow,
  throwingGetter,
  twistedRelay,
} from './review_helpers.ts';

// =============================================================================================== Part A: controls

test('CONTROL-1a: the same relay schedule without the extra field: no throw', () => assert.deepEqual(relayPaddedProposal(false).thrown, []));
test('CONTROL-1b: the same certificate relay without the extra field: no throw', () => assert.deepEqual(relayPaddedCertificate(false).thrown, []));
test('CONTROL-1c: the same Byzantine proposer with a depth-8 state: commits everywhere, no throw', () => {
  const r = byzProposerDeepState(false);
  assert.deepEqual({ thrown: r.thrown, committedBy: r.committedBy.length }, { thrown: [], committedBy: 3 });
});
test('CONTROL-1d: the same JSON relay with "pad":[] (depth 1): no throw', () => assert.deepEqual(jsonWirePad(1).thrown, []));
test('CONTROL-1e: the same delayed schedule without the extra field: v echoes epoch 2 and epoch 2 commits', () =>
  assert.deepEqual(stallAfterThrow(false), { thrownOutOfReceive: [], vEchoedTheValidEpoch2Proposal: true, epoch2Committed: true }));
test('CONTROL-2: the relay forwards an untouched copy: identical committed states', () => {
  const r = twistedRelay(false);
  assert.deepStrictEqual(r.atVictim, r.atProposer);
});
test('CONTROL-2b: the JSON relay forwards the honest bytes: identical committed states', () => {
  const r = jsonWireNegZero(false);
  assert.deepStrictEqual(r.atVictim, r.atProposer);
});
test('CONTROL-3: a conflicting-certificate whose committed side is the real commit is rejected', () => assert.equal(forgedConflictingCertificate().withTheRealCommit, false));
test('CONTROL-4: propose() twice with the SAME state yields no verifiable evidence', () => assert.equal(doublePropose(false), 0));
test('CONTROL-5: the same by-reference delivery without the edit: agreement', () => assert.equal(mutateAfterDelivery(false).distinctCommittedHashes, 1));
test('CONTROL-5c: the same by-reference listener that does not edit: agreement', () => {
  const r = outboundAliasing(false);
  assert.deepStrictEqual(r.atVictim, r.atProposer);
});
test('CONTROL-5b: a by-reference message with a plain unknown kind: rejected, no throw', () => assert.equal(throwingGetter(false), undefined));
test('CONTROL-6: the same four Proxy deliveries with the double-fetch disabled: each honest replica signs exactly one echo for the slot', () => {
  for (const [voter, n] of Object.entries(doubleFetchOracle(false).signedPerHonest)) assert.equal(n, 1, `${voter} signed ${n} values`);
});
test('CONTROL-6b: the same getter COMMIT returning the valid proposal every time: it commits the certified device only', () => {
  const r = getterCommit(false);
  assert.deepEqual({ committedOnDev: r.committedOnDev, committedOnOtherDevice: r.committedOnOtherDevice, thrown: r.thrown }, { committedOnDev: 0, committedOnOtherDevice: 1, thrown: undefined });
});
test('CONTROL-7: the same 10,000 certificates oldest-first: no throw, head reaches 10,000', () => assert.deepEqual(restoreFromCertificates('oldest-first', 10_000), { thrown: undefined, head: 10_000 }));
test('CONTROL-7b: the same 6,000-epoch message log oldest-first: no throw, head reaches 6,000', () => assert.deepEqual(restoreFromMessageLog('oldest-first', 6_000), { thrown: undefined, head: 6_000 }));
test('CONTROL-8a: two proposals that differ in stateHash ARE recorded (the gap is the stateHash-keyed has() gate)', () => assert.ok(prevHashOnlyEquivocation(true)));

// =============================================================================================== Part B: held up

const sk = (c: Cluster, id: string) => c.keys.get(id)!.secretKey;
const slotOf = (c: Cluster, deviceId = DEV, epoch = 1) => ({ chain: c.chain, deviceId, epoch, view: 0, prevHash: GENESIS_HASH });

test('HELD P4: 100+ malformed messages are rejected without a throw, a state change or evidence, delivered directly and through SimNet', () => {
  const c = cluster(4, fast, { seed: 201 });
  const pid = c.proposerFor(DEV, 1);
  const voter = c.ids.find((x) => x !== pid)!;
  const target = c.replicas.get(c.ids.find((x) => x !== pid && x !== voter)!)!;
  const good = buildProposal(fast, sk(c, pid), { ...slotOf(c), proposer: pid, state: { a: 1 } });
  const goodEcho = buildEcho(fast, sk(c, voter), { ...slotOf(c), stateHash: good.stateHash, voter });
  const cyc: Record<string, unknown> = {};
  cyc.self = cyc;
  const throwingState = {
    get x(): number {
      throw new Error('state getter');
    },
  };
  const P = (o: Record<string, unknown>) => ({ ...good, ...o });
  const E = (o: Record<string, unknown>) => ({ ...goodEcho, ...o });
  const C = (o: Record<string, unknown>) => ({ kind: 'commit', proposal: good, echoes: [{ voter, sig: goodEcho.sig }], ...o });
  const bad: unknown[] = [
    null, undefined, 0, 1, -1, Number.NaN, '', 'propose', true, [], [good], {}, { kind: '__proto__' }, { kind: 'constructor' }, { kind: 'toString' },
    { kind: 'propose' }, { kind: 'echo' }, { kind: 'commit' },
    ...[Number.NaN, Infinity, -Infinity, -1, 0, -0, 0.5, 1.5, 2 ** 53, '1', null, [1], {}].map((epoch) => P({ epoch })),
    ...[1, -1, 0.1, '0', null, Number.NaN].map((view) => P({ view })),
    ...['A'.repeat(64), 'a'.repeat(63), 'a'.repeat(65), 'g'.repeat(64), `${'a'.repeat(64)}\n`, 5, null].map((prevHash) => P({ prevHash })),
    ...['b'.repeat(64), good.stateHash.toUpperCase(), null].map((stateHash) => P({ stateHash })),
    ...[undefined, cyc, throwingState, { d: new Date(0) }, new Map([[1, 2]]), [1, , 2], { n: Number.NaN }, { n: 1n }, { f: () => 1 }, { s: Symbol('s') }, Object.create({ inherited: 1 })].map((state) => P({ state })),
    ...['', 'zz', good.sig.toUpperCase(), good.sig.slice(1), `${good.sig}00`, 'ab'.repeat(5000), 5, null].map((sig) => P({ sig })),
    ...['nobody', '__proto__', 'constructor', '', 'x'.repeat(300), 5, null, voter].map((proposer) => P({ proposer })),
    ...['other-chain', '', null].map((chain) => P({ chain })),
    ...['', 'x'.repeat(257), 5, null, ['door']].map((deviceId) => P({ deviceId })),
    ...[Number.NaN, -1, 0, 1.5, '1'].map((epoch) => E({ epoch })),
    E({ voter: 'nobody' }), E({ voter: '__proto__' }), E({ voter: 5 }), E({ sig: 'zz' }), E({ sig: goodEcho.sig.toUpperCase() }), E({ stateHash: 'x' }), E({ view: 2 }), E({ chain: 'other' }), E({ deviceId: 'other' }),
    C({ proposal: null }), C({ proposal: 'x' }), C({ proposal: { ...good, sig: 'zz' } }), C({ echoes: 'x' }), C({ echoes: null }), C({ echoes: {} }),
    C({ echoes: [null, 1, 'a', [], { voter: 5, sig: 7 }, { voter: {}, sig: [] }, { voter: '__proto__', sig: 'zz' }, { voter, sig: 'zz' }] }),
    C({ echoes: Array.from({ length: 50 }, () => ({ voter, sig: goodEcho.sig })) }),
  ];
  for (const m of bad) assert.doesNotThrow(() => target.receive('x', m as BftMessage), `direct delivery threw for ${String(canonicalJsonSafe(m))}`);
  let carried = 0;
  for (const m of bad) {
    try {
      structuredClone(m);
    } catch {
      continue; // SimNet cannot carry functions, symbols, getters that throw
    }
    c.net.send('x', target.id, m as BftMessage);
    carried++;
  }
  assert.doesNotThrow(() => c.net.run());
  assert.ok(bad.length >= 100 && carried >= 95, `covered ${bad.length} messages, ${carried} through SimNet`);
  assert.equal(target.head(DEV).epoch, 0);
  assert.equal(target.evidence.length, 0);
});
function canonicalJsonSafe(m: unknown): string {
  try {
    return canonicalJson(m).slice(0, 80);
  } catch {
    return typeof m;
  }
}

test('HELD P2: a PROPOSE signature cannot be relabelled to another proposer, epoch, device, predecessor, value or view; ECHO and PROPOSE signatures are not interchangeable', () => {
  const c = cluster(4, fast, { seed: 202 });
  const pid = c.proposerFor(DEV, 1);
  const good = buildProposal(fast, sk(c, pid), { ...slotOf(c), proposer: pid, state: { a: 1 } });
  let sameProposerDevice = '';
  for (let i = 0; !sameProposerDevice; i++) if (designatedProposer(c.ids, c.chain, `dev-${i}`, 1, 0) === pid && `dev-${i}` !== DEV) sameProposerDevice = `dev-${i}`;
  const other = { a: 2 };
  const echoSigOverSameFields = buildEcho(fast, sk(c, pid), { ...slotOf(c), stateHash: good.stateHash, voter: pid }).sig;
  const relabels = [
    { ...good, epoch: 2, proposer: c.proposerFor(DEV, 2) },
    { ...good, epoch: 1 + c.ids.length }, // same designated proposer by rotation
    { ...good, deviceId: sameProposerDevice }, // same designated proposer on another device
    { ...good, prevHash: 'c'.repeat(64) },
    { ...good, state: other, stateHash: stateHashOf(other) },
    { ...good, view: 1 },
    { ...good, sig: echoSigOverSameFields },
  ];
  const r = c.replicas.get(c.ids.find((x) => x !== pid)!)!;
  for (const m of relabels) r.receive('x', m);
  const refused = (r.rejected['invalid-proposal'] ?? 0) + (r.rejected['malformed-proposal'] ?? 0); // either reason is a refusal
  assert.equal(refused, relabels.length);
  assert.equal(r.head(DEV).epoch, 0);
  // an echo signature over a proposal's exact fields is not a proposal; a proposal signature is not an echo
  const forgedEcho: EchoMsg = { kind: 'echo', ...slotOf(c), stateHash: good.stateHash, voter: pid, sig: good.sig };
  r.receive('x', forgedEcho);
  assert.equal(r.rejected['invalid-echo'], 1);
  // certificates: echoes cannot move to another predecessor, epoch, device or chain
  const voters = [...c.ids].sort().slice(0, quorumSize(4));
  const echoesFor = (b: { deviceId: string; epoch: number; prevHash: string; stateHash: string }) => voters.map((v) => ({ voter: v, sig: buildEcho(fast, sk(c, v), { chain: c.chain, view: 0, ...b, voter: v }).sig }));
  const valid: CommitMsg = { kind: 'commit', proposal: good, echoes: echoesFor({ deviceId: DEV, epoch: 1, prevHash: GENESIS_HASH, stateHash: good.stateHash }) };
  assert.ok(verifyCertificate(membership(c), valid), 'setup: a valid certificate');
  const p2 = buildProposal(fast, sk(c, pid), { ...slotOf(c), prevHash: 'd'.repeat(64), proposer: pid, state: { a: 1 } });
  assert.equal(verifyCertificate(membership(c), { ...valid, proposal: p2 }), null, 'echoes for genesis do not certify another predecessor');
  const p5 = buildProposal(fast, sk(c, pid), { ...slotOf(c), epoch: 1 + c.ids.length, proposer: pid, state: { a: 1 } });
  assert.equal(verifyCertificate(membership(c), { ...valid, proposal: p5 }), null, 'echoes for epoch 1 do not certify epoch 5');
  assert.equal(verifyCertificate({ ...membership(c), chain: 'another-chain' }, valid), null, 'a certificate does not verify under another chain id');
});

test('HELD P2: verifyCertificate counts each valid member exactly once: forged entries placed first, holes, 500 duplicates and extra fields neither block nor inflate the count', () => {
  const c = cluster(7, fast, { seed: 203 });
  const pid = c.proposerFor(DEV, 1);
  const p = buildProposal(fast, sk(c, pid), { ...slotOf(c), proposer: pid, state: { a: 1 } });
  const q = quorumSize(7);
  const signers = c.ids.slice(0, q);
  const sig = (v: string) => buildEcho(fast, sk(c, v), { ...slotOf(c), stateHash: p.stateHash, voter: v }).sig;
  const echoes: unknown[] = [
    ...signers.map((v) => ({ voter: v, sig: 'ab'.repeat(32) })), // a forged entry for every real signer, first
    ...signers.map((v) => ({ voter: v, sig: sig(v), extra: { nested: [1, 2, 3] } })),
    ...Array.from({ length: 20 }, () => ({ voter: signers[0], sig: sig(signers[0]!) })),
  ];
  echoes.length += 5; // holes (40 entries in all, within a 4n+16 cap if the code has one)
  assert.deepEqual(verifyCertificate(membership(c), { kind: 'commit', proposal: p, echoes }), [...signers].sort());
  // 500 duplicates: either counted once or refused outright; never more voters
  const flood = verifyCertificate(membership(c), { kind: 'commit', proposal: p, echoes: [...echoes, ...Array.from({ length: 500 }, () => ({ voter: signers[1], sig: sig(signers[1]!) }))] });
  assert.ok(flood === null || JSON.stringify(flood) === JSON.stringify([...signers].sort()), `500 duplicates gave ${JSON.stringify(flood)}`);
  const short = [...signers.slice(0, q - 1).map((v) => ({ voter: v, sig: sig(v) })), ...Array.from({ length: 100 }, () => ({ voter: signers[0], sig: sig(signers[0]!) }))];
  assert.equal(verifyCertificate(membership(c), { kind: 'commit', proposal: p, echoes: short }), null);
});

test('HELD canonical/P1: own "__proto__" keys, lone surrogates, 1e21 / 5e-324, and device ids such as "__proto__", "a|1", \'["a",1,0]\' commit identically everywhere and independently of each other', () => {
  const c = cluster(4, fast, { seed: 204, net: { duplicateRate: 0.2 } });
  const devices = ['__proto__', 'constructor', 'a|1', 'a', '["a",1,0]', '\uD800', '�', 'café', 'café'];
  const state = JSON.parse('{"__proto__":{"admin":true},"z":1e21,"y":5e-324,"x":"\\ud800"}');
  assert.deepEqual(Object.keys(state), ['__proto__', 'z', 'y', 'x'], 'setup: an OWN __proto__ key');
  for (const d of devices) c.replicas.get(c.proposerFor(d, 1))!.propose(d, state);
  c.net.run();
  const hashes = new Set<string>();
  for (const d of devices) {
    const entries = [...c.replicas.values()].map((r) => r.committedAt(d, 1));
    assert.ok(entries.every((e) => e && e.stateHash === entries[0]!.stateHash), `${JSON.stringify(d)}: every replica committed the same value`);
    const s = entries[0]!.state as Record<string, unknown>;
    assert.ok(Object.hasOwn(s, '__proto__') && Object.getPrototypeOf(s) === Object.prototype, 'no prototype was set by the own __proto__ key');
    hashes.add(entries[0]!.stateHash);
  }
  assert.equal(hashes.size, 1, 'same state everywhere');
  for (const r of c.replicas.values()) for (const d of devices) assert.equal(r.log(d).length, 1, `${r.id}: ${JSON.stringify(d)} has its own log of length 1`);
});

test('HELD: designatedProposer is independent of member-map insertion order, visits every member once in any n consecutive epochs, and stays a member at epoch 2^53-1', () => {
  const ids = ['r0', 'r1', 'r2', 'r3', 'r4', 'r5', 'r6'];
  for (const d of ['x', DEV, '__proto__', '\uD800']) {
    for (let e = 1; e <= 60; e++) assert.equal(designatedProposer(ids, 'c', d, e, 0), designatedProposer([...ids].reverse(), 'c', d, e, 0));
    for (let start = 1; start <= 30; start++) {
      const seen = new Set<string>();
      for (let e = start; e < start + ids.length; e++) seen.add(designatedProposer(ids, 'c', d, e, 0));
      assert.equal(seen.size, ids.length);
    }
    assert.ok(ids.includes(designatedProposer(ids, 'c', d, Number.MAX_SAFE_INTEGER, 0)));
  }
});

test('HELD P1: replaying every message ever sent, three times, in random order, to every replica after 4 committed epochs changes no log and produces no evidence', () => {
  const c = cluster(5, fast, { seed: 206, net: { duplicateRate: 0.2 } });
  const seen: BftMessage[] = [];
  c.net.tamper = (env) => {
    seen.push(env.msg);
    return env;
  };
  for (let e = 1; e <= 4; e++) {
    c.replicas.get(c.proposerFor(DEV, e))!.propose(DEV, { e });
    c.net.run();
  }
  const before = [...c.replicas.values()].map((r) => r.log(DEV).map((x) => x.stateHash).join());
  assert.ok([...c.replicas.values()].every((r) => r.head(DEV).epoch === 4), 'setup: 4 epochs committed');
  c.net.tamper = null;
  for (let k = 0; k < 3; k++) for (const m of c.rng.shuffle([...seen])) for (const id of c.replicas.keys()) c.net.send('replayer', id, m);
  c.net.run();
  assert.deepEqual([...c.replicas.values()].map((r) => r.log(DEV).map((x) => x.stateHash).join()), before);
  assert.equal([...c.replicas.values()].reduce((s, r) => s + r.evidence.length, 0), 0);
});

test('HELD P1: view -0 is the same slot and the same signed bytes as view 0, so it cannot buy a second honest echo', () => {
  const { c, byz, honest } = setup(207, 'proposer');
  const pA = buildProposal(fast, sk(c, byz), { ...slotOf(c), proposer: byz, state: { v: 'A' } });
  const pB = buildProposal(fast, sk(c, byz), { ...slotOf(c), proposer: byz, state: { v: 'B' } });
  const r = c.replicas.get(honest[0]!)!;
  const mine: EchoMsg[] = [];
  c.net.tamper = (env) => {
    if (env.from === r.id && env.msg.kind === 'echo') mine.push(env.msg);
    return env;
  };
  r.receive(byz, pA);
  r.receive(byz, { ...pB, view: -0 });
  c.net.run();
  assert.equal(new Set(mine.map((e) => e.stateHash)).size, 1, 'one echo value for the slot');
  assert.ok(r.evidence.some((e) => e.kind === 'proposer-equivocation'), 'and the -0 copy is recognised as the same slot (equivocation recorded)');
});

test('HELD: cachedVerify never returns a cached verdict for a different (key, message, signature) triple', () => {
  const s = cachedVerify(ed25519);
  const a = s.keygen(), b = s.keygen();
  const m = utf8('x');
  const sig = s.sign(m, a.secretKey);
  assert.ok(s.verify(sig, m, a.publicKey));
  assert.ok(!s.verify(sig, m, b.publicKey));
  assert.ok(!s.verify(sig, utf8('y'), a.publicKey));
  assert.ok(s.verify(sig, m, a.publicKey));
  assert.equal(s.hits(), 1);
});

test('HELD liveness: a Byzantine proposer that fills a replica\'s 2-proposal store first cannot stop it committing the quorum value (certificates carry the proposal)', () => {
  const { c, byz, honest } = setup(209, 'proposer');
  const mk = (prevHash: string, v: number) => buildProposal(fast, sk(c, byz), { ...slotOf(c), prevHash, proposer: byz, state: { v } });
  const x = mk('a'.repeat(64), 1), y = mk('b'.repeat(64), 2), z = mk(GENESIS_HASH, 3);
  const r1 = c.replicas.get(honest[0]!)!;
  r1.receive(byz, x);
  r1.receive(byz, y); // store full, neither extends genesis
  const ez = buildEcho(fast, sk(c, byz), { ...slotOf(c), stateHash: z.stateHash, voter: byz });
  for (const h of honest) {
    c.net.send(byz, h, z);
    c.net.send(byz, h, ez);
  }
  c.net.run();
  for (const h of honest) assert.equal(c.replicas.get(h)!.committedAt(DEV, 1)?.stateHash, z.stateHash, `${h} committed z`);
});

test('HELD P1 (stateHash level) and the echo lock: a colluding Byzantine minority (targeted equivocation splits, both-value echoes, certificate relays, replays) never splits honest commits; no honest replica signs two values for a slot', () => {
  const SEEDS = Number(process.env.REVIEW_FUZZ_SEEDS ?? 120);
  let commits = 0, byzRounds = 0, honestEchoes = 0;
  for (let seed = 1; seed <= SEEDS; seed++) {
    const n = 4 + (seed % 7), f = faultBound(n);
    const probe = cluster(n, fast, { seed: 5000 + seed });
    const rng = probe.rng;
    const byz = rng.shuffle([...probe.ids]).slice(0, f);
    const c = cluster(n, fast, { seed: 7000 + seed, byzantine: byz, keys: probe.keys, net: { duplicateRate: seed % 2 ? 0.25 : 0 } });
    const honestIds = c.ids.filter((x) => !byz.includes(x));
    const certs: CommitMsg[] = [];
    const signedBy = new Map<string, Set<string>>();
    c.net.tamper = (env) => {
      if (env.msg.kind === 'echo' && honestIds.includes(env.from)) {
        const k = `${env.msg.voter}|${env.msg.deviceId}|${env.msg.epoch}`;
        if (!signedBy.has(k)) signedBy.set(k, new Set());
        signedBy.get(k)!.add(`${env.msg.stateHash}|${env.msg.prevHash}`);
        honestEchoes++;
      }
      return env;
    };
    for (const b of byz) {
      c.net.register(b, (_from, msg) => {
        if (msg.kind === 'commit') {
          certs.push(msg);
          for (const to of honestIds) if (rng.next() < 0.5) c.net.send(b, to, msg);
        }
        if (msg.kind === 'propose') {
          for (const v of byz) {
            const e = buildEcho(fast, sk(c, v), { chain: c.chain, deviceId: msg.deviceId, epoch: msg.epoch, view: 0, prevHash: msg.prevHash, stateHash: msg.stateHash, voter: v });
            for (const to of honestIds) if (rng.next() < 0.7) c.net.send(v, to, e);
          }
        }
        if (certs.length > 0 && rng.next() < 0.2) c.net.send(b, honestIds[rng.int(honestIds.length)]!, certs[rng.int(certs.length)]!);
      });
    }
    for (let e = 1; e <= 4; e++) {
      const proposer = c.proposerFor(DEV, e);
      if (byz.includes(proposer)) {
        byzRounds++;
        const heads = honestIds.map((h) => c.replicas.get(h)!.head(DEV));
        const prevHash = heads[rng.int(heads.length)]!.stateHash;
        const shuffled = rng.shuffle([...honestIds]);
        const cut = 1 + rng.int(shuffled.length - 1);
        [shuffled.slice(0, cut), shuffled.slice(cut)].forEach((half, i) => {
          const p = buildProposal(fast, sk(c, proposer), { chain: c.chain, deviceId: DEV, epoch: e, view: 0, prevHash, proposer, state: { seed, e, i } });
          for (const to of half) c.net.send(proposer, to, p);
          if (rng.next() < 0.3) c.net.send(proposer, shuffled[rng.int(shuffled.length)]!, p); // leak across the cut
          for (const v of byz) {
            const echo = buildEcho(fast, sk(c, v), { chain: c.chain, deviceId: DEV, epoch: e, view: 0, prevHash, stateHash: p.stateHash, voter: v });
            for (const to of half) c.net.send(v, to, echo);
          }
        });
      } else {
        const r = c.replicas.get(proposer)!;
        if (r.head(DEV).epoch === e - 1) r.propose(DEV, { seed, e });
      }
      c.net.run();
      const hs = [...c.replicas.values()];
      for (const a of hs) {
        a.log(DEV).forEach((x, k) => assert.equal(x.prevHash, k === 0 ? GENESIS_HASH : a.log(DEV)[k - 1]!.stateHash, `seed ${seed}: hash link`));
        // maintainer: evidence kinds were renamed by the fix; the check now covers both safety-violation kinds
        assert.ok(!a.evidence.some((x) => x.kind === 'conflicting-certificates' || x.kind === 'fork'), `seed ${seed}: conflicting certificate or fork at ${a.id}`);
        for (const b of hs) {
          const m = Math.min(a.log(DEV).length, b.log(DEV).length);
          for (let k = 0; k < m; k++) assert.equal(a.log(DEV)[k]!.stateHash, b.log(DEV)[k]!.stateHash, `seed ${seed}: SPLIT ${a.id}/${b.id} at epoch ${k + 1}`);
        }
      }
    }
    for (const [k, vals] of signedBy) assert.equal(vals.size, 1, `seed ${seed}: honest double echo ${k}`);
    commits += [...c.replicas.values()].reduce((s, r) => s + r.log(DEV).length, 0);
  }
  console.log(`  colluding fuzz: ${SEEDS} seeds, ${byzRounds} Byzantine-proposer rounds, ${commits} honest commits, ${honestEchoes} honest echoes observed`);
  assert.ok(byzRounds > 0 && commits > 0);
});
