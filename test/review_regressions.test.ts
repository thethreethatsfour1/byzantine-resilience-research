/**
 * Regression tests for the findings of the independent adversarial review (2026-12-06), written
 * against the hardened v2 API. The reviewer's original attack suite is kept verbatim in
 * test/review_attacks.test.ts; these tests cover the cases whose shape changed with the fix
 * (the evidence redesign) or that need an attacker who bypasses this library's own builders.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { canonicalJson, sha256Hex, toHex, utf8 } from '../src/bft/canonical.ts';
import {
  type CommitMsg,
  type ProposeMsg,
  GENESIS_HASH,
  MAX_STATE_CHARS,
  Replica,
  buildEcho,
  buildProposal,
  verifyCertificate,
  verifyEvidence,
} from '../src/bft/gossipBft.ts';
import { cachedVerify, ed25519 } from '../src/bft/scheme.ts';
import { cluster } from './helpers.ts';

const DEV = 'gate-3';
const fast = cachedVerify(ed25519);

function byzProposer(seed: number, n = 4) {
  const probe = cluster(n, fast, { seed: 1 });
  const byz = probe.proposerFor(DEV, 1);
  const c = cluster(n, fast, { seed, byzantine: [byz], keys: probe.keys });
  return { c, byz, honest: c.ids.filter((x) => x !== byz) };
}

/** An attacker that does NOT use buildProposal: hashes its own (arbitrarily deep) encoding and signs it. */
function rawSignedProposal(c: ReturnType<typeof cluster>, byz: string, state: unknown, maxDepth: number): ProposeMsg {
  const stateHash = sha256Hex(canonicalJson(state, maxDepth));
  const body = { t: 'bft/propose/v2', chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, stateHash, proposer: byz };
  const sig = toHex(fast.sign(utf8(canonicalJson(body)), c.keys.get(byz)!.secretKey));
  return { kind: 'propose', chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, stateHash, proposer: byz, state, sig };
}

const nested = (d: number): unknown => {
  let v: unknown = 0;
  for (let i = 0; i < d; i++) v = [v];
  return v;
};

test('review BREAK-1c: a validly signed proposal with a 1,000-deep state is refused at the boundary; nothing throws, nothing commits', () => {
  const { c, byz, honest } = byzProposer(31);
  const p = rawSignedProposal(c, byz, nested(1000), 2000); // attacker hashes its own encoding, bypassing the depth cap
  for (const h of honest) {
    const r = c.replicas.get(h)!;
    assert.doesNotThrow(() => r.receive('net', p));
    assert.equal(r.rejected['malformed-proposal'], 1);
    assert.equal(r.rejected['internal-error'] ?? 0, 0);
    assert.equal(r.head(DEV).epoch, 0);
  }
});

test('oversized state is refused at the boundary (MAX_STATE_CHARS)', () => {
  const { c, byz, honest } = byzProposer(32);
  const big = { blob: 'x'.repeat(MAX_STATE_CHARS + 10) };
  const p = rawSignedProposal(c, byz, big, 64);
  const r = c.replicas.get(honest[0]!)!;
  r.receive('net', p);
  assert.equal(r.rejected['malformed-proposal'], 1);
});

test('review BREAK-3 (redesigned evidence): a "conflicting-certificates" proof with one fabricated certificate never verifies', () => {
  const c = cluster(4, fast, { seed: 33 });
  const certs: CommitMsg[] = [];
  c.net.tamper = (env) => {
    if (env.msg.kind === 'commit') certs.push(env.msg);
    return env;
  };
  const p = c.replicas.get(c.proposerFor(DEV, 1))!;
  p.propose(DEV, { open: false });
  c.net.run();
  const real = certs[0]!;
  const m = { chain: c.chain, members: c.members, scheme: fast };
  assert.ok(verifyCertificate(m, real));
  // fabricate the other side: same slot, different state, echo signatures copied from the real one
  const fakeProposal = { ...real.proposal, state: { open: true }, stateHash: sha256Hex(canonicalJson({ open: true })) };
  const fake: CommitMsg = { kind: 'commit', proposal: fakeProposal, echoes: real.echoes };
  assert.equal(verifyCertificate(m, fake), null);
  assert.equal(verifyEvidence(m, { kind: 'conflicting-certificates', a: real, b: fake }), false);
  assert.equal(verifyEvidence(m, { kind: 'fork', a: real, b: fake }), false);
  // and a "conflict" between a certificate and itself is not a conflict
  assert.equal(verifyEvidence(m, { kind: 'conflicting-certificates', a: real, b: real }), false);
});

test('beyond-f accountability: two genuinely conflicting certificates (f+1 colluding signers) verify as evidence, and replicas record it', () => {
  // n = 4, f = 1, q = 3. Make TWO members Byzantine (beyond the bound) so a conflict can exist at all.
  const probe = cluster(4, fast, { seed: 1 });
  const proposer = probe.proposerFor(DEV, 1);
  const accomplice = probe.ids.find((x) => x !== proposer)!;
  const c = cluster(4, fast, { seed: 34, byzantine: [proposer, accomplice], keys: probe.keys });
  const [h1, h2] = c.ids.filter((x) => x !== proposer && x !== accomplice) as [string, string];
  const sk = (id: string) => c.keys.get(id)!.secretKey;
  const mk = (v: number) => buildProposal(fast, sk(proposer), { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, proposer, state: { v } });
  const p1 = mk(1), p2 = mk(2);
  const echo = (who: string, p: ProposeMsg) => buildEcho(fast, sk(who), { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, stateHash: p.stateHash, voter: who });
  const rA = c.replicas.get(h1)!, rB = c.replicas.get(h2)!;
  rA.receive('net', p1); rB.receive('net', p2); // each honest replica echoes the value it saw
  for (const who of [proposer, accomplice]) {
    rA.receive('net', echo(who, p1));
    rB.receive('net', echo(who, p2));
  }
  assert.equal(rA.head(DEV).epoch, 1);
  assert.equal(rB.head(DEV).epoch, 1);
  assert.notEqual(rA.head(DEV).stateHash, rB.head(DEV).stateHash, 'beyond f, a fork is possible: that is what the bound means');
  const certA = rA.certificateAt(DEV, 1)!, certB = rB.certificateAt(DEV, 1)!;
  rA.receive('net', certB);
  const ev = rA.evidence.find((e) => e.kind === 'conflicting-certificates');
  assert.ok(ev, 'the replica that sees both certificates records the conflict');
  const m = { chain: c.chain, members: c.members, scheme: fast };
  assert.ok(verifyEvidence(m, ev!), 'and the proof verifies offline');
  assert.ok(verifyEvidence(m, { kind: 'conflicting-certificates', a: certA, b: certB }));
});

test('review BREAK-8b (redesigned): a fork proof (cert for e, cert for e+1 on another predecessor) verifies only when both certificates do', () => {
  const c = cluster(4, fast, { seed: 35 });
  const certs: CommitMsg[] = [];
  c.net.tamper = (env) => {
    if (env.msg.kind === 'commit') certs.push(env.msg);
    return env;
  };
  for (let e = 1; e <= 2; e++) {
    c.replicas.get(c.proposerFor(DEV, e))!.propose(DEV, { e });
    c.net.run();
  }
  const c1 = certs.find((x) => x.proposal.epoch === 1)!, c2 = certs.find((x) => x.proposal.epoch === 2)!;
  const m = { chain: c.chain, members: c.members, scheme: fast };
  assert.equal(verifyEvidence(m, { kind: 'fork', a: c1, b: c2 }), false, 'an honest chain is not a fork');
});

test('review BREAK-4: an honest proposer cannot be made to sign two different proposals for one slot', () => {
  const c = cluster(4, fast, { seed: 36 });
  const p = c.replicas.get(c.proposerFor(DEV, 1))!;
  const first = p.propose(DEV, { mode: 'eco' });
  assert.equal(p.propose(DEV, { mode: 'eco' }).sig, first.sig, 'same state again returns the original');
  assert.throws(() => p.propose(DEV, { mode: 'boost' }), /equivocation/);
  c.net.run();
  for (const r of c.replicas.values()) assert.ok(!r.evidence.some((e) => e.kind === 'proposer-equivocation'));
});

test('review BREAK-2: -0 and array side-properties cannot fork the stored state (state is re-built from canonical JSON)', () => {
  const c = cluster(4, fast, { seed: 37 });
  const proposer = c.proposerFor(DEV, 1);
  const arr: number[] & { extra?: string } = [1, 2];
  arr.extra = 'side-channel';
  const state = { t: -0, list: arr };
  c.replicas.get(proposer)!.propose(DEV, state);
  c.net.run();
  const states = [...c.replicas.values()].map((r) => r.committedAt(DEV, 1)!.state as { t: number; list: unknown });
  for (const s of states) {
    assert.ok(Object.is(s.t, 0), 'stored -0 became 0');
    assert.equal((s.list as { extra?: string }).extra, undefined, 'array side-property dropped');
    assert.deepEqual(s, states[0]);
  }
});

test('review BREAK-2 via a Byzantine RELAY: -0 and array side-properties injected in transit never reach stored state', () => {
  const c = cluster(4, fast, { seed: 38 });
  const proposer = c.proposerFor(DEV, 1);
  const victim = c.ids.find((x) => x !== proposer)!;
  c.net.tamper = (env) => {
    if (env.to === victim && (env.msg.kind === 'propose' || env.msg.kind === 'commit')) {
      const p = (env.msg.kind === 'propose' ? env.msg : env.msg.proposal) as ProposeMsg & { state: { t: number; list: unknown } };
      const list: number[] & { extra?: string } = [1, 2];
      list.extra = 'side-channel';
      p.state = { t: -0, list }; // same canonical JSON, same stateHash, different JS value
    }
    return env;
  };
  c.replicas.get(proposer)!.propose(DEV, { t: 0, list: [1, 2] });
  c.net.run();
  const s = c.replicas.get(victim)!.committedAt(DEV, 1)!.state as { t: number; list: { extra?: string } };
  assert.ok(Object.is(s.t, 0), 'the relay\'s -0 was normalised away');
  assert.equal(s.list.extra, undefined, 'the relay\'s side-property was dropped');
});

test('receive() never throws, even when this replica\'s own signer fails mid-handling (exception barrier)', () => {
  const c = cluster(4, fast, { seed: 39 });
  const proposer = c.proposerFor(DEV, 1);
  const victimId = c.ids.find((x) => x !== proposer)!;
  const p = buildProposal(fast, c.keys.get(proposer)!.secretKey, { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, proposer, state: { x: 1 } });
  const failing = { ...fast, name: 'failing-signer', sign: () => { throw new Error('HSM unavailable'); } };
  // the victim is identical except that its signer throws
  const victim = new Replica({ id: victimId, chain: c.chain, members: c.members, scheme: failing, secretKey: c.keys.get(victimId)!.secretKey, send: () => {} });
  assert.doesNotThrow(() => victim.receive('net', p));
  assert.equal(victim.rejected['internal-error'], 1);
});

test('review BREAK-3, other side: a conflicting-certificates proof whose FIRST certificate is fabricated never verifies', () => {
  const c = cluster(4, fast, { seed: 40 });
  const certs: CommitMsg[] = [];
  c.net.tamper = (env) => {
    if (env.msg.kind === 'commit') certs.push(env.msg);
    return env;
  };
  c.replicas.get(c.proposerFor(DEV, 1))!.propose(DEV, { open: false });
  c.net.run();
  const real = certs[0]!;
  const fake: CommitMsg = { kind: 'commit', proposal: { ...real.proposal, state: { open: true }, stateHash: sha256Hex(canonicalJson({ open: true })) }, echoes: real.echoes };
  const m = { chain: c.chain, members: c.members, scheme: fast };
  assert.equal(verifyEvidence(m, { kind: 'conflicting-certificates', a: fake, b: real }), false);
  assert.equal(verifyEvidence(m, { kind: 'fork', a: fake, b: real }), false);
});

test('external validity (upgrade): with validateState, a Byzantine proposer\'s invalid state gets no honest echo and never commits; a valid one does', () => {
  const probe = cluster(4, fast, { seed: 1 });
  const byz = probe.proposerFor(DEV, 1);
  const c = cluster(4, fast, { seed: 41, byzantine: [byz], keys: probe.keys });
  const valid = (s: unknown) => typeof s === 'object' && s !== null && (s as { bolt?: unknown }).bolt === 'locked';
  // rebuild the honest replicas with the predicate (same keys, same network)
  for (const id of c.ids.filter((x) => x !== byz)) {
    const r = new Replica({ id, chain: c.chain, members: c.members, scheme: fast, secretKey: c.keys.get(id)!.secretKey, validateState: valid,
      send: (to, msg) => (to === '*' ? c.net.broadcast(id, msg) : c.net.send(id, to, msg)) });
    c.replicas.set(id, r);
    c.net.register(id, (from, msg) => r.receive(from, msg));
  }
  const sk = c.keys.get(byz)!.secretKey;
  const bad = buildProposal(fast, sk, { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, proposer: byz, state: { bolt: 'UNLOCKED' } });
  const echo = buildEcho(fast, sk, { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, stateHash: bad.stateHash, voter: byz });
  for (const to of c.ids.filter((x) => x !== byz)) { c.net.send(byz, to, bad); c.net.send(byz, to, echo); }
  c.net.run();
  for (const r of c.replicas.values()) {
    assert.equal(r.head(DEV).epoch, 0, `${r.id} must not commit an invalid state`);
    assert.equal(r.rejected['state-invalid'], 1);
  }
  // control: the same Byzantine proposer with a VALID state is certified as usual
  const good = buildProposal(fast, sk, { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, proposer: byz, state: { bolt: 'locked' } });
  const echo2 = buildEcho(fast, sk, { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, stateHash: good.stateHash, voter: byz });
  const c2 = cluster(4, fast, { seed: 42, byzantine: [byz], keys: probe.keys });
  for (const id of c2.ids.filter((x) => x !== byz)) {
    const r = new Replica({ id, chain: c2.chain, members: c2.members, scheme: fast, secretKey: c2.keys.get(id)!.secretKey, validateState: valid,
      send: (to, msg) => (to === '*' ? c2.net.broadcast(id, msg) : c2.net.send(id, to, msg)) });
    c2.replicas.set(id, r);
    c2.net.register(id, (from, msg) => r.receive(from, msg));
  }
  for (const to of c2.ids.filter((x) => x !== byz)) { c2.net.send(byz, to, good); c2.net.send(byz, to, echo2); }
  c2.net.run();
  for (const r of c2.replicas.values()) assert.equal(r.head(DEV).epoch, 1, `${r.id} commits the valid state`);
});
