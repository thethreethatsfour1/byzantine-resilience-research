import { test } from 'node:test';
import assert from 'node:assert/strict';
import { canonicalJson } from '../src/bft/canonical.ts';
import {
  type CommitMsg,
  type EchoMsg,
  type ProposeMsg,
  GENESIS_HASH,
  buildEcho,
  buildProposal,
  faultBound,
  isSafetyViolation,
  quorumSize,
  verifyCertificate,
  verifyEvidence,
} from '../src/bft/gossipBft.ts';
import { cachedVerify, ed25519, mlDsa65 } from '../src/bft/scheme.ts';
import { type Cluster, cluster } from './helpers.ts';

const DEV = 'thermostat-1';
const fast = cachedVerify(ed25519);

/** Drive honest designated proposers for `epochs` slots, running the network after each. */
function runEpochs(c: Cluster, epochs: number): void {
  for (let e = 1; e <= epochs; e++) {
    const p = c.replicas.get(c.proposerFor(DEV, e));
    if (p && p.head(DEV).epoch === e - 1) p.propose(DEV, { setpoint: 18 + e, epoch: e });
    c.net.run();
  }
}

function assertAgreement(c: Cluster): void {
  const rs = [...c.replicas.values()];
  for (const a of rs) {
    const log = a.log(DEV);
    log.forEach((entry, i) => {
      assert.equal(entry.epoch, i + 1);
      assert.equal(entry.prevHash, i === 0 ? GENESIS_HASH : (log[i - 1] as { stateHash: string }).stateHash, 'log is hash-linked');
    });
    for (const b of rs) {
      const m = Math.min(a.log(DEV).length, b.log(DEV).length);
      for (let i = 0; i < m; i++) assert.equal(a.log(DEV)[i]?.stateHash, b.log(DEV)[i]?.stateHash, `${a.id}/${b.id} disagree at epoch ${i + 1}`);
    }
    assert.ok(!a.evidence.some(isSafetyViolation), 'no conflicting certificate or fork may ever verify');
  }
}

test('quorum q = floor((n+f)/2)+1: pairwise intersections exceed f, and honest replicas alone reach it', () => {
  assert.deepEqual([4, 5, 6, 7, 10].map((n) => [faultBound(n), quorumSize(n)]), [[1, 3], [1, 4], [1, 4], [2, 5], [3, 7]]);
  for (let n = 1; n <= 200; n++) {
    const f = faultBound(n), q = quorumSize(n);
    assert.ok(2 * q - n >= f + 1, `intersection at n=${n}`);
    assert.ok(q <= n - f, `liveness at n=${n}`);
  }
});

test('honest run, n=4, ML-DSA-65: every replica commits; the certificate verifies offline', () => {
  const c = cluster(4, cachedVerify(mlDsa65), { seed: 7 });
  let cert: CommitMsg | undefined;
  c.net.tamper = (env) => {
    if (env.msg.kind === 'commit') cert ??= env.msg;
    return env;
  };
  runEpochs(c, 1);
  for (const r of c.replicas.values()) assert.equal(r.head(DEV).epoch, 1);
  assertAgreement(c);
  assert.ok(cert, 'a commit certificate was gossiped');
  const voters = verifyCertificate({ chain: c.chain, members: c.members, scheme: mlDsa65 }, cert);
  assert.ok(voters && voters.length >= quorumSize(4));
});

test('honest run, n=7, five epochs under reordering and duplication: all commit, logs identical', () => {
  const c = cluster(7, fast, { seed: 3, net: { duplicateRate: 0.3 } });
  runEpochs(c, 5);
  for (const r of c.replicas.values()) assert.equal(r.head(DEV).epoch, 5);
  assertAgreement(c);
});

test('refutes B2: an echo cannot be relabelled to another value, voter, slot or chain', () => {
  const c = cluster(4, fast, { seed: 1, byzantine: ['r3'] });
  const victim = [...c.replicas.values()][0]!;
  const sk = c.keys.get('r1')!.secretKey;
  const good = buildEcho(fast, sk, { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, stateHash: 'a'.repeat(64), voter: 'r1' });
  const mutations: Partial<EchoMsg>[] = [
    { stateHash: 'b'.repeat(64) }, { voter: 'r2' }, { epoch: 2 }, { view: 1 }, { chain: 'other-chain' }, { prevHash: 'c'.repeat(64) }, { deviceId: 'lock-9' },
  ];
  for (const m of mutations) victim.receive('net', { ...good, ...m } as EchoMsg);
  // refused either at the boundary (malformed) or at signature check (invalid); never counted
  assert.equal((victim.rejected['invalid-echo'] ?? 0) + (victim.rejected['malformed-echo'] ?? 0), mutations.length);
});

test('refutes B3: a proposal signature never verifies as an echo (domain separation)', () => {
  const c = cluster(4, fast, { seed: 2 });
  const proposer = c.proposerFor(DEV, 1);
  const p = buildProposal(fast, c.keys.get(proposer)!.secretKey, { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, proposer, state: { x: 1 } });
  const forged: EchoMsg = { kind: 'echo', chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, stateHash: p.stateHash, voter: proposer, sig: p.sig };
  const r = [...c.replicas.values()].find((x) => x.id !== proposer)!;
  r.receive('net', forged);
  assert.equal(r.rejected['invalid-echo'], 1);
});

/** A Byzantine designated proposer sends conflicting proposals to different replicas and echoes both. */
function equivocate(c: Cluster & { inbox: Map<string, unknown[]> }, byz: string, groups: string[][]): ProposeMsg[] {
  const sk = c.keys.get(byz)!.secretKey;
  return groups.map((group, i) => {
    const p = buildProposal(c.scheme, sk, { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, proposer: byz, state: { setpoint: 30 + i } });
    const e = buildEcho(c.scheme, sk, { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, stateHash: p.stateHash, voter: byz });
    for (const to of group) {
      c.net.send(byz, to, p);
      c.net.send(byz, to, e);
    }
    return p;
  });
}

test('refutes B4: an equivocating proposer cannot get two values committed, and is caught with a transferable proof', () => {
  // find a seed-independent setup where r0 is the designated proposer for epoch 1
  const probe = cluster(4, fast, { seed: 1 });
  const byz = probe.proposerFor(DEV, 1);
  const c = cluster(4, fast, { seed: 9, byzantine: [byz], keys: probe.keys });
  const honest = c.ids.filter((x) => x !== byz);
  const [p1] = equivocate(c, byz, [[honest[0]!, honest[1]!], [honest[2]!, honest[0]!]]);
  c.net.run();
  assertAgreement(c);
  const committed = [...c.replicas.values()].map((r) => r.head(DEV)).filter((h) => h.epoch === 1).map((h) => h.stateHash);
  assert.ok(committed.every((h) => h === committed[0]), 'at most one value committed');
  const proofs = [...c.replicas.values()].flatMap((r) => r.evidence).filter((e) => e.kind === 'proposer-equivocation');
  assert.ok(proofs.length >= 1, 'the replica that saw both proposals recorded evidence');
  assert.ok(verifyEvidence({ chain: c.chain, members: c.members, scheme: fast }, proofs[0]!), 'the evidence verifies offline');
  assert.ok(p1);
});

test('refutes B6: the n=6 split that broke the legacy quorum commits nothing (q=4)', () => {
  const probe = cluster(6, fast, { seed: 1 });
  const byz = probe.proposerFor(DEV, 1);
  const c = cluster(6, fast, { seed: 4, byzantine: [byz], keys: probe.keys });
  const h = c.ids.filter((x) => x !== byz);
  // same shape as legacy B6: two honest replicas see value 1, two see value 2, one sees nothing
  equivocate(c, byz, [[h[0]!, h[1]!], [h[2]!, h[3]!]]);
  c.net.run();
  assertAgreement(c);
  for (const r of c.replicas.values()) assert.equal(r.head(DEV).epoch, 0, `${r.id} must not commit either value`);
});

test('refutes B5: a stale but valid certificate for an earlier epoch never moves the head back', () => {
  const c = cluster(4, fast, { seed: 5 });
  const certs: CommitMsg[] = [];
  c.net.tamper = (env) => {
    if (env.msg.kind === 'commit') certs.push(env.msg);
    return env;
  };
  runEpochs(c, 2);
  const epoch1 = certs.find((x) => x.proposal.epoch === 1)!;
  for (const r of c.replicas.values()) {
    r.receive('net', epoch1);
    assert.equal(r.head(DEV).epoch, 2);
  }
  assertAgreement(c);
});

test('forged certificates are rejected: f Byzantine signatures, duplicates, non-members and bad sigs do not add up', () => {
  const probe = cluster(4, fast, { seed: 1 });
  const byz = probe.proposerFor(DEV, 1);
  const c = cluster(4, fast, { seed: 6, byzantine: [byz], keys: probe.keys });
  const sk = c.keys.get(byz)!.secretKey;
  const p = buildProposal(fast, sk, { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, proposer: byz, state: { evil: true } });
  const e = buildEcho(fast, sk, { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, stateHash: p.stateHash, voter: byz });
  const honest = c.ids.filter((x) => x !== byz);
  const cert: CommitMsg = {
    kind: 'commit',
    proposal: p,
    echoes: [{ voter: byz, sig: e.sig }, { voter: byz, sig: e.sig }, { voter: honest[0]!, sig: e.sig }, { voter: 'outsider', sig: e.sig }],
  };
  assert.equal(verifyCertificate({ chain: c.chain, members: c.members, scheme: fast }, cert), null);
  for (const r of c.replicas.values()) {
    r.receive('net', cert);
    assert.equal(r.rejected['invalid-certificate'], 1);
    assert.equal(r.head(DEV).epoch, 0);
  }
});

test('only the designated proposer is heard; transport sender ids are never trusted', () => {
  const c = cluster(4, fast, { seed: 8 });
  const designated = c.proposerFor(DEV, 1);
  const other = c.ids.find((x) => x !== designated)!;
  const rogue = buildProposal(fast, c.keys.get(other)!.secretKey, { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, proposer: other, state: { x: 1 } });
  const r = c.replicas.get(designated)!;
  r.receive(other, rogue);
  assert.equal(r.rejected['invalid-proposal'], 1);
  // an echo signed by A but claiming to be from B is rejected whatever the transport says
  const lie = buildEcho(fast, c.keys.get(other)!.secretKey, { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, stateHash: rogue.stateHash, voter: designated });
  r.receive(designated, lie);
  assert.equal(r.rejected['invalid-echo'], 1);
});

/** n=4 with the designated proposer for epoch 1 Byzantine; returns the cluster, proposer id, two conflicting proposals. */
function byzProposerSetup(seed: number) {
  const probe = cluster(4, fast, { seed: 1 });
  const byz = probe.proposerFor(DEV, 1);
  const c = cluster(4, fast, { seed, byzantine: [byz], keys: probe.keys });
  const sk = c.keys.get(byz)!.secretKey;
  const mk = (v: number) => buildProposal(fast, sk, { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, proposer: byz, state: { v } });
  const echoBy = (voter: string, p: ProposeMsg) =>
    buildEcho(fast, c.keys.get(voter)!.secretKey, { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, stateHash: p.stateHash, voter });
  return { c, byz, honest: c.ids.filter((x) => x !== byz), p1: mk(1), p2: mk(2), echoBy };
}

test('echo lock: an honest replica signs at most one echo per slot, even after seeing a conflicting proposal', () => {
  const { c, honest, p1, p2 } = byzProposerSetup(21);
  const sent: EchoMsg[] = [];
  c.net.tamper = (env) => {
    if (env.msg.kind === 'echo' && env.from === honest[0]) sent.push(env.msg);
    return env;
  };
  const r = c.replicas.get(honest[0]!)!;
  r.receive('net', p1);
  r.receive('net', p2);
  r.receive('net', p1); // and a duplicate
  c.net.run();
  assert.equal(new Set(sent.map((e) => e.stateHash)).size, 1, 'echoes for exactly one value');
  assert.equal(sent[0]!.stateHash, p1.stateHash, 'the first proposal seen wins');
  assert.ok(r.evidence.some((e) => e.kind === 'proposer-equivocation'));
});

test('a second echo from the same voter for another value is evidence, never a vote', () => {
  const { c, byz, honest, p1, p2, echoBy } = byzProposerSetup(22);
  const [h1, h2, h3] = honest as [string, string, string];
  const x = c.replicas.get(h1)!;
  x.receive('net', p1); // x echoes p1 (its own echo is counted for p1)
  x.receive('net', p2); // stored as conflicting, not echoed
  x.receive('net', echoBy(byz, p1)); // byz's FIRST echo: p1
  x.receive('net', echoBy(byz, p2)); // byz's SECOND echo: must not count
  x.receive('net', echoBy(h2, p2));
  x.receive('net', echoBy(h3, p2));
  // p2 has 2 countable echoes (h2, h3) < q = 3; p1 has 2 (h1, byz) < 3: nothing may commit here
  assert.equal(x.head(DEV).epoch, 0);
  assert.ok(x.evidence.some((e) => e.kind === 'voter-equivocation' && e.a.voter === byz));
});

test('a certificate with q-1 distinct valid voters plus a repeated voter is rejected', () => {
  const { c, byz, honest, p1, echoBy } = byzProposerSetup(23);
  const e0 = echoBy(byz, p1), e1 = echoBy(honest[0]!, p1);
  const cert: CommitMsg = { kind: 'commit', proposal: p1, echoes: [{ voter: byz, sig: e0.sig }, { voter: honest[0]!, sig: e1.sig }, { voter: honest[0]!, sig: e1.sig }] };
  assert.equal(verifyCertificate({ chain: c.chain, members: c.members, scheme: fast }, cert), null);
  const withThird: CommitMsg = { ...cert, echoes: [...cert.echoes.slice(0, 2), { voter: honest[1]!, sig: echoBy(honest[1]!, p1).sig }] };
  assert.deepEqual(verifyCertificate({ chain: c.chain, members: c.members, scheme: fast }, withThird), [byz, honest[0]!, honest[1]!].sort());
});

test('canonical JSON: key order does not matter; ambiguous values are refused', () => {
  assert.equal(canonicalJson({ b: 1, a: [true, null, 'x'] }), canonicalJson({ a: [true, null, 'x'], b: 1 }));
  assert.equal(canonicalJson({ b: 1, a: { d: 2, c: 3 } }), '{"a":{"c":3,"d":2},"b":1}');
  for (const bad of [{ a: undefined }, { a: Number.NaN }, { a: Infinity }, new Date(0), new Map(), { a: 1n }, [1, , 3]]) {
    assert.throws(() => canonicalJson(bad), TypeError);
  }
  const cyc: Record<string, unknown> = {};
  cyc.self = cyc;
  assert.throws(() => canonicalJson(cyc), /cyclic/);
});
