/**
 * Second-round adversarial attacks aimed at the OWNERSHIP-BOUNDARY fix (fresh copies on egress, deep-frozen
 * storage, accessors returning copies, read-once normalisation on ingress) that closed the review's BREAK-5c.
 * Written 2026-12-06 after the fix landed, by an agent that did not write the fix, against the fix specifically.
 *
 * Every attack is one scenario with ONE switch: `attack = true` runs the adversary, `attack = false` runs the
 * identical schedule (same seed, keys, messages) without it, as the isolating control. Each test asserts the
 * property for BOTH arms, so a red can only mean the attack variable broke the property.
 *
 * Threat model these tests use (stated, not implied):
 *  - In model: a Byzantine minority (<= f), a network that drops, delays, duplicates, reorders and tampers, and
 *    IN-PROCESS delivery by reference (a listener or peer that holds, inspects and later mutates the very
 *    objects a replica sends or receives, including Proxies and accessors).
 *  - Severity of availability findings under by-reference delivery: a co-resident party can already burn the
 *    event loop itself, so an unbounded-work input is rated MEDIUM (the review's rating for a throw escaping
 *    receive()), never HIGH. Safety (P1-P3) breaks under by-reference delivery would be HIGH/CRITICAL.
 *  - Out of model: a party that rewrites realm intrinsics (Object.prototype, structuredClone, Map.prototype) or
 *    the application's own code.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as G from '../src/bft/gossipBft.ts';
import {
  type BftMessage,
  type CommitMsg,
  type EchoMsg,
  type Evidence,
  type ProposeMsg,
  GENESIS_HASH,
  Replica,
  buildEcho,
  buildProposal,
  isSafetyViolation,
  quorumSize,
  stateHashOf,
  verifyCertificate,
  verifyEvidence,
} from '../src/bft/gossipBft.ts';
import { canonicalJson } from '../src/bft/canonical.ts';
import { SimNet } from '../src/bft/net.ts';
import { seededRng } from '../src/rng.ts';
import { type Cluster, cluster } from './helpers.ts';
import { DEV, JsonWire, fast, honestCertificateChain, membership, runCollectingThrows, setup } from './review_helpers.ts';

const sk = (c: Cluster, id: string) => c.keys.get(id)!.secretKey;
const MAX_STATE_CHARS = 65_536;

// ---------------------------------------------------------------------------------------------- shared helpers

/** A Proxy over an array whose `length` answers `first` on the first read and then grows by one per read up to `limit`. */
function lyingLengthArray<T>(target: T[], first: number, limit: number, filler: () => unknown, reads: { idx: number; len: number }) {
  let lenReads = 0;
  return new Proxy(target, {
    get(t, p, r) {
      if (p === 'length') {
        reads.len++;
        lenReads++;
        return Math.min(limit, first + lenReads - 1);
      }
      if (typeof p === 'string' && /^\d+$/.test(p)) {
        reads.idx++;
        const i = Number(p);
        return i < t.length ? t[i] : filler();
      }
      return Reflect.get(t, p, r);
    },
    has(t, p) {
      if (typeof p === 'string' && /^\d+$/.test(p)) return true;
      return Reflect.has(t, p);
    },
  });
}

/** A tiny object whose ownKeys trap returns an array-LIKE of `n` keys that are generated on demand (O(1) attacker memory). */
function lyingKeysObject(n: number, reads: { keys: number }) {
  const keys = new Proxy({}, {
    get(_t, p) {
      if (p === 'length') return n;
      reads.keys++;
      return `k${String(p)}`;
    },
  });
  return new Proxy({}, {
    ownKeys: () => keys as unknown as string[],
    getOwnPropertyDescriptor: () => ({ value: 0, enumerable: true, configurable: true, writable: true }),
    get: () => 0,
    getPrototypeOf: () => Object.prototype,
  });
}

/** Wrap an object in a Proxy that counts every string-property read under `tag` (recursing into listed children). */
function counted<T extends object>(obj: T, tag: string, counts: Map<string, number>, wrapChildren: string[] = []): T {
  return new Proxy(obj, {
    get(t, p, r) {
      if (typeof p === 'string') counts.set(`${tag}.${p}`, (counts.get(`${tag}.${p}`) ?? 0) + 1);
      const v = Reflect.get(t, p, r);
      if (typeof p === 'string' && wrapChildren.includes(p) && typeof v === 'object' && v !== null) return counted(v as object, `${tag}.${p}`, counts, ['*']);
      if (wrapChildren.includes('*') && typeof p === 'string' && /^\d+$/.test(p) && typeof v === 'object' && v !== null) return counted(v as object, `${tag}[${p}]`, counts);
      return v;
    },
  });
}

const over = (counts: Map<string, number>) => [...counts].filter(([, n]) => n > 1).map(([k, n]) => `${k} x${n}`);

/** Deep scramble of a plain JSON-ish object in place: every string/number changes, arrays grow, objects gain keys. */
function scramble(v: unknown, depth = 0): void {
  if (typeof v !== 'object' || v === null || depth > 70) return;
  if (Array.isArray(v)) {
    for (let i = 0; i < v.length; i++) {
      const x = v[i];
      if (typeof x === 'string') v[i] = `X${x}`;
      else if (typeof x === 'number') v[i] = x + 1;
      else scramble(x, depth + 1);
    }
    v.push({ junk: true });
    return;
  }
  const o = v as Record<string, unknown>;
  for (const k of Object.keys(o)) {
    const x = o[k];
    if (typeof x === 'string') o[k] = x === 'commit' || x === 'echo' || x === 'propose' ? x : `X${x}`;
    else if (typeof x === 'number') o[k] = x + 1;
    else scramble(x, depth + 1);
  }
  o.injected = 'UNLOCKED';
}

/** Run an all-honest n=4 cluster over a by-reference transport that hands every outgoing message to `listener`. */
function listenedCluster(seed: number, listener: (from: string, m: BftMessage) => void) {
  const base = cluster(4, fast, { seed });
  const net = new SimNet<BftMessage>(seededRng(seed + 1000));
  const replicas = new Map<string, Replica>();
  for (const id of base.ids) {
    const send = (to: string, m: BftMessage) => {
      if (to === '*') net.broadcast(id, m);
      else net.send(id, to, m);
      listener(id, m); // the listener gets THE object the replica handed to send, after the network copied it
    };
    const r = new Replica({ id, chain: base.chain, members: base.members, scheme: fast, secretKey: sk(base, id), send });
    replicas.set(id, r);
    net.register(id, (from, m) => r.receive(from, m));
  }
  return { base, net, replicas };
}

function proposeNext(replicas: Map<string, Replica>, deviceId: string, state: unknown) {
  const r = [...replicas.values()].find((x) => x.isDesignatedProposer(deviceId));
  assert.ok(r, 'setup: some honest replica is the designated proposer');
  return r.propose(deviceId, state);
}

// ======================================================================================== A1-A3: bounded work

/**
 * A1 (MEDIUM if by reference; keyless): a COMMIT whose `echoes` is a Proxy that reports q entries when its length is
 * checked against the cap, then keeps growing. Property: an input that passed the 4n+16 cap never makes the replica
 * examine more than 4n+16 entries.
 */
function lyingEchoesLength(attack: boolean, limit = 20_000) {
  const c = cluster(4, fast, { seed: 501 });
  const [cert] = honestCertificateChain(c, DEV, 1);
  const reads = { idx: 0, len: 0 };
  const echoes = attack
    ? lyingLengthArray([...cert!.echoes], cert!.echoes.length, limit, () => ({ voter: 'x', sig: 'zz' }), reads)
    : [...cert!.echoes];
  const r = c.replicas.get('r0')!;
  let thrown: string | undefined;
  const t0 = performance.now();
  try {
    r.receive('peer', { kind: 'commit', proposal: cert!.proposal, echoes });
  } catch (e) {
    thrown = String(e);
  }
  return { reads: attack ? reads.idx : cert!.echoes.length, cap: 4 * c.ids.length + 16, head: r.head(DEV).epoch, thrown, ms: performance.now() - t0 };
}

test('A1 [MEDIUM by-ref, keyless]: a COMMIT whose echoes Proxy lies about its length cannot make the replica read past the 4n+16 cap', () => {
  const ctl = lyingEchoesLength(false);
  assert.ok(ctl.reads <= ctl.cap && ctl.head === 1 && ctl.thrown === undefined, `control: ${JSON.stringify(ctl)}`);
  const atk = lyingEchoesLength(true);
  console.log(`  A1: lying-length echoes -> ${atk.reads.toLocaleString()} entry reads (cap ${atk.cap}), ${atk.ms.toFixed(0)} ms, head ${atk.head}`);
  assert.equal(atk.thrown, undefined, 'receive() must not throw');
  assert.ok(atk.reads <= atk.cap, `read ${atk.reads} entries of a list that claimed ${atk.cap} or fewer`);
});

/**
 * A2 (MEDIUM if by reference; keyless): a PROPOSE whose `state` is a Proxy array whose length grows on every read.
 * Normalisation runs BEFORE the signature check, so no key is needed. Property: work is bounded by the state size
 * budget, not by the attacker's choice.
 */
function lyingStateLength(attack: boolean, limit = 200_000) {
  const c = cluster(4, fast, { seed: 502 });
  const pid = c.proposerFor(DEV, 1);
  const reads = { idx: 0, len: 0 };
  const state = attack ? lyingLengthArray([0], 1, limit, () => 0, reads) : [0];
  const msg = { kind: 'propose', chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, stateHash: stateHashOf([0]), proposer: pid, state, sig: 'ab'.repeat(32) };
  const r = c.replicas.get(c.ids.find((x) => x !== pid)!)!;
  let thrown: string | undefined;
  const t0 = performance.now();
  try {
    r.receive('peer', msg);
  } catch (e) {
    thrown = String(e);
  }
  return { reads: reads.idx, ms: performance.now() - t0, thrown, echoed: r.head(DEV).epoch };
}

test('A2 [MEDIUM by-ref, keyless]: a PROPOSE whose state Proxy lies about its length is refused with bounded work (no key needed)', () => {
  const ctl = lyingStateLength(false);
  assert.equal(ctl.thrown, undefined);
  const atk = lyingStateLength(true);
  console.log(`  A2: lying-length state -> ${atk.reads.toLocaleString()} element reads, ${atk.ms.toFixed(0)} ms`);
  assert.equal(atk.thrown, undefined, 'receive() must not throw');
  assert.ok(atk.reads <= MAX_STATE_CHARS / 2 + 1, `read ${atk.reads} elements; the 64 KB state budget allows at most ${MAX_STATE_CHARS / 2 + 1}`);
});

/**
 * A3 (MEDIUM if by reference; keyless): a PROPOSE whose `state` is a tiny Proxy whose ownKeys trap returns an
 * array-LIKE claiming `n` keys generated on demand. Object.keys() materialises all of them. Measured on Node 24:
 * 5,000,000 claimed keys = 14.4 s inside one call, for O(1) attacker memory.
 */
function lyingStateKeys(attack: boolean, n = 300_000) {
  const c = cluster(4, fast, { seed: 503 });
  const pid = c.proposerFor(DEV, 1);
  const reads = { keys: 0 };
  const state = attack ? lyingKeysObject(n, reads) : { k0: 0 };
  const msg = { kind: 'propose', chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, stateHash: stateHashOf({ k0: 0 }), proposer: pid, state, sig: 'ab'.repeat(32) };
  const r = c.replicas.get(c.ids.find((x) => x !== pid)!)!;
  let thrown: string | undefined;
  const t0 = performance.now();
  try {
    r.receive('peer', msg);
  } catch (e) {
    thrown = String(e);
  }
  return { reads: reads.keys, ms: performance.now() - t0, thrown };
}

test('A3 [MEDIUM by-ref, keyless]: a PROPOSE whose state Proxy claims 300,000 keys through ownKeys is refused with bounded work', () => {
  const ctl = lyingStateKeys(false);
  assert.equal(ctl.thrown, undefined);
  const atk = lyingStateKeys(true);
  console.log(`  A3: lying-ownKeys state -> ${atk.reads.toLocaleString()} key reads, ${atk.ms.toFixed(0)} ms`);
  assert.equal(atk.thrown, undefined, 'receive() must not throw');
  assert.ok(atk.reads <= MAX_STATE_CHARS / 4, `materialised ${atk.reads} keys; the 64 KB budget allows at most ${MAX_STATE_CHARS / 4}`);
});

// ================================================================================== A4: the read-once claim

/** A4: every property of a by-reference message is read AT MOST ONCE by receive(), verifyCertificate and verifyEvidence. */
function readCounts(attack: boolean) {
  const c = cluster(4, fast, { seed: 504 });
  const [cert] = honestCertificateChain(c, DEV, 1);
  const pid = c.proposerFor(DEV, 1);
  const voter = c.ids.find((x) => x !== pid)!;
  const p = cert!.proposal;
  const e = buildEcho(fast, sk(c, voter), { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, stateHash: p.stateHash, voter });
  const p2 = buildProposal(fast, sk(c, pid), { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, proposer: pid, state: { other: 1 } });
  const out: Record<string, string[]> = {};
  const wrap = <T extends object>(o: T, tag: string, counts: Map<string, number>, kids: string[] = []) => (attack ? counted(o, tag, counts, kids) : o);
  const run = (name: string, fn: (counts: Map<string, number>) => void) => {
    const counts = new Map<string, number>();
    fn(counts);
    out[name] = over(counts);
  };
  run('receive(propose)', (k) => c.replicas.get('r1')!.receive('x', wrap({ ...p }, 'propose', k)));
  run('receive(echo)', (k) => c.replicas.get('r2')!.receive('x', wrap({ ...e }, 'echo', k)));
  run('receive(commit)', (k) => c.replicas.get('r3')!.receive('x', wrap({ ...cert!, proposal: { ...p }, echoes: cert!.echoes.map((x) => ({ ...x })) }, 'commit', k, ['proposal', 'echoes'])));
  run('verifyCertificate', (k) => verifyCertificate(membership(c), wrap({ ...cert!, proposal: { ...p }, echoes: cert!.echoes.map((x) => ({ ...x })) }, 'cert', k, ['proposal', 'echoes'])));
  const [x1, x2] = honestCertificateChain(c, DEV, 2);
  run('verifyEvidence(proposer-equivocation)', (k) => verifyEvidence(membership(c), wrap({ kind: 'proposer-equivocation', a: { ...p }, b: { ...p2 } }, 'ev', k, ['a', 'b']) as Evidence));
  run('isSafetyViolation', (k) => isSafetyViolation(wrap({ kind: 'fork', a: {}, b: {} }, 'sv', k) as unknown as Evidence));
  run('verifyEvidence(conflicting-certificates)', (k) => verifyEvidence(membership(c), wrap({ kind: 'conflicting-certificates', a: structuredClone(x1!), b: structuredClone(x2!) }, 'ev', k, ['a', 'b']) as Evidence));
  return out;
}

test('A4 [claim]: a by-reference message is read at most once per property by receive(), verifyCertificate and verifyEvidence', () => {
  const ctl = readCounts(false);
  for (const v of Object.values(ctl)) assert.deepEqual(v, []);
  const atk = readCounts(true);
  console.log(`  A4: properties read more than once: ${JSON.stringify(atk)}`);
  for (const [where, multi] of Object.entries(atk)) assert.deepEqual(multi, [], `${where} re-read: ${multi.join(', ')}`);
});

// ================================================================ A5-A7, A16: accessors, evidence, configuration

/** A5: propose() must hand the caller a detached copy every time, never an object the replica keeps. */
function proposeReturn(attack: boolean) {
  const c = cluster(4, fast, { seed: 505 });
  const pid = c.proposerFor(DEV, 1);
  const r = c.replicas.get(pid)!;
  const first = r.propose(DEV, { bolt: 'locked' });
  const second = attack ? r.propose(DEV, { bolt: 'locked' }) : first; // the honest app re-submits the same request
  let editError: string | undefined;
  try {
    (second as unknown as { note: string }).note = 'app annotation';
    (second.state as { bolt: string }).bolt = 'edited-by-app';
  } catch (e) {
    editError = String(e);
  }
  c.net.run();
  return { editError, frozen: Object.isFrozen(second), committed: r.committedAt(DEV, 1)?.state, sameHash: second.stateHash === first.stateHash };
}

test('A5 [LOW API]: propose() returns a detached, editable copy on EVERY call; editing it changes nothing in the replica', () => {
  const ctl = proposeReturn(false);
  assert.deepEqual(ctl, { editError: undefined, frozen: false, committed: { bolt: 'locked' }, sameHash: true });
  const atk = proposeReturn(true);
  assert.deepEqual(atk, { editError: undefined, frozen: false, committed: { bolt: 'locked' }, sameHash: true }, `second propose() returned ${JSON.stringify(atk)}`);
});

/** A6: the evidence a replica reports cannot be altered or erased through the object the accessor hands out. */
function evidenceTamper(attack: boolean) {
  const { c, byz, honest } = setup(506, 'proposer');
  const a = buildProposal(fast, sk(c, byz), { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, proposer: byz, state: { v: 'A' } });
  const b = buildProposal(fast, sk(c, byz), { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, proposer: byz, state: { v: 'B' } });
  const r = c.replicas.get(honest[0]!)!;
  r.receive(byz, a);
  r.receive(byz, b);
  const before = canonicalJson(r.evidence);
  let errors = 0;
  if (attack) {
    const list = r.evidence as Evidence[];
    for (const op of [
      () => ((list[0] as { a: ProposeMsg }).a.state = { v: 'FORGED' }),
      () => ((list[0] as { a: ProposeMsg }).a.sig = '00'),
      () => list.push({ kind: 'proposer-equivocation', a, b: a }),
      () => (list.length = 0),
    ]) {
      try {
        op();
      } catch {
        errors++;
      }
    }
  }
  return { before, after: canonicalJson(r.evidence), count: r.evidence.length, verifies: r.evidence.every((e) => verifyEvidence(membership(c), e)), errors };
}

test('A6 [LOW API]: editing, extending or clearing the evidence array a replica exposes does not change its record', () => {
  const ctl = evidenceTamper(false);
  assert.equal(ctl.count, 1);
  const atk = evidenceTamper(true);
  assert.equal(atk.after, atk.before, 'the recorded proof changed through the accessor');
  assert.equal(atk.count, 1);
  assert.ok(atk.verifies);
});

/**
 * A7 (LOW, configuration aliasing): the application shares its membership Map (and the key buffers inside it) with
 * the replica. Later mutation of that Map or of a key buffer must not change who counts: membership is static.
 * Two variants: three attacker members added to the shared Map, and r1's key bytes overwritten in place.
 */
function sharedMembership(attack: boolean, variant: 'add-members' | 'swap-key-bytes') {
  const base = cluster(4, fast, { seed: 507 });
  const victim = base.replicas.get('r0')!;
  const evil = Array.from({ length: 3 }, (_, i) => ({ id: `z${i}`, kp: fast.keygen() }));
  if (variant === 'add-members') {
    if (attack) for (const x of evil) base.members.set(x.id, x.kp.publicKey);
    const ids = attack ? [...base.ids, ...evil.map((x) => x.id)] : base.ids;
    // a device whose epoch-1 designated proposer (over the possibly mutated member list) is an attacker id (control: r1)
    let dev = '';
    for (let i = 0; i < 500 && !dev; i++) if (G.designatedProposer(ids, base.chain, `dev-${i}`, 1, 0).startsWith(attack ? 'z' : 'r1')) dev = `dev-${i}`;
    assert.ok(dev, 'setup: found a device for the chosen proposer');
    const prop = attack ? evil.find((x) => G.designatedProposer(ids, base.chain, dev, 1, 0) === x.id)! : { id: 'r1', kp: base.keys.get('r1')! };
    const p = buildProposal(fast, prop.kp.secretKey, { chain: base.chain, deviceId: dev, epoch: 1, view: 0, prevHash: GENESIS_HASH, proposer: prop.id, state: { bolt: 'UNLOCKED' } });
    victim.receive('x', p);
    for (const v of attack ? evil : []) victim.receive('x', buildEcho(fast, v.kp.secretKey, { chain: base.chain, deviceId: dev, epoch: 1, view: 0, prevHash: GENESIS_HASH, stateHash: p.stateHash, voter: v.id }));
    return { acceptedForeign: victim.head(dev).epoch }; // 1 = the victim committed a state voted only by non-members-at-construction
  }
  // swap-key-bytes: overwrite r1's public-key buffer IN PLACE with an attacker key of the same length, then sign "as r1"
  const attackerKp = fast.keygen();
  const r1pub = base.members.get('r1')!;
  assert.equal(attackerKp.publicKey.length, r1pub.length, 'setup: same key length');
  if (attack) r1pub.set(attackerKp.publicKey);
  const echo = buildEcho(fast, attackerKp.secretKey, { chain: base.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, stateHash: 'c'.repeat(64), voter: 'r1' });
  const before = victim.rejected['invalid-echo'] ?? 0;
  victim.receive('x', echo);
  return { acceptedForeign: (victim.rejected['invalid-echo'] ?? 0) === before ? 1 : 0 }; // 1 = an echo signed with the swapped-in key was accepted as r1's
}

test('A7 [LOW config aliasing]: adding members to, or swapping key bytes inside, the Map the replica was built from changes nothing', () => {
  assert.equal(sharedMembership(false, 'add-members').acceptedForeign, 0, 'control: nothing foreign commits');
  assert.equal(sharedMembership(false, 'swap-key-bytes').acceptedForeign, 0, 'control: an r1 echo under a foreign key is invalid');
  assert.equal(sharedMembership(true, 'add-members').acceptedForeign, 0, 'three members added to the shared Map after construction got a state committed');
  assert.equal(sharedMembership(true, 'swap-key-bytes').acceptedForeign, 0, 'an echo signed with a key swapped into r1\'s buffer was accepted as r1\'s');
});

/**
 * A16 (LOW API): an app must be able to act on EXACTLY the evidence that verified. A kind-flipping accessor makes
 * verifyEvidence() verify one kind and isSafetyViolation() then read another. The safe path is acceptEvidence(),
 * which returns the frozen snapshot it verified.
 */
function verifiedSnapshot(attack: boolean) {
  const { c, byz } = setup(516, 'proposer');
  const m = membership(c);
  const a = buildProposal(fast, sk(c, byz), { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, proposer: byz, state: { v: 'A' } });
  const b = buildProposal(fast, sk(c, byz), { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, proposer: byz, state: { v: 'B' } });
  let reads = 0;
  const raw = attack
    ? ({ get kind() { return reads++ === 0 ? 'proposer-equivocation' : 'conflicting-certificates'; }, a, b } as unknown as Evidence)
    : ({ kind: 'proposer-equivocation', a, b } as Evidence);
  const accept = (G as unknown as { acceptEvidence?: (m: unknown, ev: unknown) => Evidence | null }).acceptEvidence;
  if (typeof accept !== 'function') return { api: false } as const;
  const ev = accept(m, raw);
  return { api: true, accepted: ev !== null, kind: ev?.kind, frozen: ev ? Object.isFrozen(ev) && Object.isFrozen((ev as { a: object }).a) : false, safetyViolation: ev ? isSafetyViolation(ev) : null } as const;
}

test('A16 [LOW API]: acceptEvidence() returns the frozen snapshot it verified, so a kind-flipping accessor cannot relabel a within-f fault as a safety violation', () => {
  const ctl = verifiedSnapshot(false);
  assert.deepEqual(ctl, { api: true, accepted: true, kind: 'proposer-equivocation', frozen: true, safetyViolation: false });
  const atk = verifiedSnapshot(true);
  assert.deepEqual(atk, { api: true, accepted: true, kind: 'proposer-equivocation', frozen: true, safetyViolation: false });
});

// ===================================================================== A8-A15: transports, listeners, values

/** A8: the same honest run over SimNet (structuredClone), a JSON byte wire and a raw by-reference queue commits identical logs. */
const A8_KEYS = new Map(['r0', 'r1', 'r2', 'r3'].map((id) => [id, fast.keygen()] as const)); // one key set for all three transports (Ed25519 signing is deterministic)
function transportRun(kind: 'simnet' | 'json' | 'byref', states: unknown[]) {
  const base = cluster(4, fast, { seed: 508, keys: A8_KEYS });
  const replicas = new Map<string, Replica>();
  const queue: { to: string; from: string; m: BftMessage }[] = [];
  const wire = new JsonWire();
  const net = new SimNet<BftMessage>(seededRng(9));
  for (const id of base.ids) {
    const send = (to: string, m: BftMessage) => {
      const targets = to === '*' ? base.ids.filter((x) => x !== id) : [to];
      for (const t of targets) {
        if (kind === 'byref') queue.push({ from: id, to: t, m }); // the SAME object to every recipient
        else if (kind === 'json') wire.send(id, t, m);
        else net.send(id, t, m);
      }
    };
    const r = new Replica({ id, chain: base.chain, members: base.members, scheme: fast, secretKey: sk(base, id), send });
    replicas.set(id, r);
    wire.handlers.set(id, (from, m) => r.receive(from, m));
    net.register(id, (from, m) => r.receive(from, m));
  }
  const drain = () => {
    if (kind === 'json') return void wire.run();
    if (kind === 'simnet') return void net.run();
    while (queue.length) {
      const x = queue.shift()!;
      replicas.get(x.to)!.receive(x.from, x.m);
    }
  };
  for (const s of states) {
    proposeNext(replicas, DEV, s);
    drain();
  }
  const m = { chain: base.chain, members: base.members, scheme: fast };
  return [...replicas.values()].map((r) => {
    const certs = r.log(DEV).map((e) => r.certificateAt(DEV, e.epoch)!);
    // which q of the n voters a certificate carries depends on arrival order, so certificates are compared by the proposal they bind
    if (!certs.every((ct) => verifyCertificate(m, ct) !== null)) return 'CERTIFICATE-DOES-NOT-VERIFY';
    return canonicalJson({ log: r.log(DEV), boundProposals: certs.map((ct) => ct.proposal) });
  });
}

test('A8 [transport parity]: SimNet copies, a JSON byte wire and raw shared references commit byte-identical logs, and every certificate verifies and binds the same proposal', () => {
  const weird = (() => {
    const arr: unknown[] = ['a', 'b'];
    (arr as unknown as { side: number }).side = 1;
    return arr;
  })();
  const states = [{ bolt: 'locked', t: -0 }, { modes: weird, s: '\uD800x', big: 2 ** 53 - 1 }, { nested: [[[{ k: 'v' }]]], e: 1e21 }];
  const runs = { simnet: transportRun('simnet', states), json: transportRun('json', states), byref: transportRun('byref', states) };
  for (const [k, v] of Object.entries(runs)) assert.equal(new Set(v).size, 1, `${k}: honest replicas disagree`);
  assert.equal(new Set(Object.values(runs).map((v) => v[0])).size, 1, 'the three transports produced different committed logs/certificates');
});

/** A9: a listener stores EVERY object every honest replica hands to send, waits three epochs, then deep-scrambles all of them. */
function delayedScramble(attack: boolean) {
  const held: BftMessage[] = [];
  const { base, net, replicas } = listenedCluster(509, (_from, m) => held.push(m));
  for (let e = 1; e <= 3; e++) {
    proposeNext(replicas, DEV, { bolt: 'locked', e });
    net.run();
  }
  if (attack) for (const m of held) scramble(m);
  for (let e = 4; e <= 5; e++) {
    proposeNext(replicas, DEV, { bolt: 'locked', e });
    net.run();
  }
  const m = membership(base);
  const logs = [...replicas.values()].map((r) => canonicalJson(r.log(DEV)));
  const certsVerify = [...replicas.values()].every((r) => [1, 2, 3, 4, 5].every((e) => verifyCertificate(m, r.certificateAt(DEV, e)) !== null));
  return { heads: [...replicas.values()].map((r) => r.head(DEV).epoch), agree: new Set(logs).size === 1, certsVerify, evidence: [...replicas.values()].reduce((s, r) => s + r.evidence.length, 0), held: held.length };
}

test('A9 [by-ref listener]: scrambling every object any replica ever sent, three epochs later, changes no log, no certificate, no later epoch', () => {
  const ctl = delayedScramble(false);
  const atk = delayedScramble(true);
  for (const r of [ctl, atk]) assert.deepEqual({ heads: r.heads, agree: r.agree, certsVerify: r.certsVerify, evidence: r.evidence }, { heads: [5, 5, 5, 5], agree: true, certsVerify: true, evidence: 0 });
  assert.ok(atk.held > 20, 'setup: the listener held the outbound objects');
});

/** A10: a Byzantine proposer hands honest replicas, by reference, ONE state object whose nested accessor flips after its first read. */
function nestedGetterFlip(attack: boolean) {
  const { c, byz, honest } = setup(510, 'proposer');
  const signed = { door: { bolt: 'locked' }, n: 1 };
  let reads = 0;
  const live = attack ? { door: { get bolt() { return reads++ === 0 ? 'locked' : 'UNLOCKED'; } }, n: 1 } : { door: { bolt: 'locked' }, n: 1 };
  const p = buildProposal(fast, sk(c, byz), { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, proposer: byz, state: signed });
  const shared = { ...p, state: live };
  for (const h of honest) c.replicas.get(h)!.receive(byz, shared); // the same object, by reference, to all honest replicas
  const thrown = runCollectingThrows(c);
  const committed = honest.map((h) => c.replicas.get(h)!.committedAt(DEV, 1)).filter(Boolean);
  return { thrown, committedStates: new Set(committed.map((x) => canonicalJson(x!.state))).size, allHashMatch: committed.every((x) => stateHashOf(x!.state) === x!.stateHash) };
}

test('A10 [by-ref double-fetch inside state]: a nested accessor that flips after its first read never yields two committed states or a state/hash mismatch', () => {
  for (const attack of [false, true]) {
    const r = nestedGetterFlip(attack);
    assert.deepEqual(r.thrown, []);
    assert.ok(r.committedStates <= 1, `attack=${attack}: honest replicas committed ${r.committedStates} different states`);
    assert.ok(r.allHashMatch, `attack=${attack}: a stored state does not hash to its signed stateHash`);
  }
});

/** A11: non-plain values in state (Uint8Array, Map, Set, Date, class instance, toJSON, bigint, function) by reference and through SimNet. */
function nonPlainStates(attack: boolean) {
  const { c, byz, honest } = setup(511, 'proposer');
  class Lock {
    bolt = 'locked';
  }
  const candidates: unknown[] = attack
    ? [new Uint8Array([1, 2]), new Map([['bolt', 'locked']]), new Set(['x']), new Date(0), new Lock(), { toJSON: () => ({ bolt: 'locked' }) }, { b: 1n }, { f: () => 1 }]
    : [{ bolt: 'locked' }];
  const victim = c.replicas.get(honest[0]!)!;
  let thrown = 0;
  let uncarriable = 0;
  let epochTried = 0;
  for (const st of candidates) {
    epochTried++;
    const p = buildProposal(fast, sk(c, byz), { chain: c.chain, deviceId: `${DEV}-${epochTried}`, epoch: 1, view: 0, prevHash: GENESIS_HASH, proposer: byz, state: { bolt: 'locked' } });
    for (const via of ['byref', 'simnet'] as const) {
      const msg = { ...p, state: st };
      if (via === 'simnet') {
        try {
          structuredClone(msg);
        } catch {
          uncarriable++; // the simulator itself cannot carry it (functions): not a receive() outcome
          continue;
        }
      }
      try {
        if (via === 'byref') victim.receive(byz, msg);
        else {
          c.net.send(byz, honest[0]!, msg as BftMessage);
          c.net.run();
        }
      } catch {
        thrown++;
      }
    }
  }
  const echoedForeign = candidates.filter((_, i) => victim.head(`${DEV}-${i + 1}`).epoch > 0).length;
  return { thrown, uncarriable, storedNonPlain: echoedForeign, refused: (victim.rejected['malformed-proposal'] ?? 0) + (victim.rejected['invalid-proposal'] ?? 0) };
}

test('A11 [values the freeze cannot cover]: Uint8Array, Map, Set, Date, class instances, toJSON, bigint and functions never reach stored state', () => {
  const ctl = nonPlainStates(false);
  assert.equal(ctl.thrown, 0);
  const atk = nonPlainStates(true);
  assert.equal(atk.thrown, 0, 'receive() threw');
  assert.equal(atk.storedNonPlain, 0, 'a non-plain state committed');
  assert.equal(atk.uncarriable, 2, 'setup: SimNet cannot carry the two function-valued states');
  assert.equal(atk.refused, 8 + 6, 'every non-plain state is refused: 8 by reference, 6 through SimNet');
});

/** A12: a SYNCHRONOUS re-entrant transport (EventEmitter semantics): send() delivers, by reference, inside the sender's own call stack. */
function reentrant(attack: boolean) {
  const base = cluster(4, fast, { seed: 512 });
  const replicas = new Map<string, Replica>();
  const queue: { to: string; from: string; m: BftMessage }[] = [];
  let depth = 0;
  let maxDepth = 0;
  for (const id of base.ids) {
    const send = (to: string, m: BftMessage) => {
      const targets = to === '*' ? base.ids.filter((x) => x !== id) : [to];
      for (const t of targets) {
        if (attack) {
          depth++;
          maxDepth = Math.max(maxDepth, depth);
          replicas.get(t)?.receive(id, m); // re-enters the RECEIVER (and transitively the sender) mid-handling
          depth--;
        } else queue.push({ from: id, to: t, m });
      }
    };
    const r = new Replica({ id, chain: base.chain, members: base.members, scheme: fast, secretKey: sk(base, id), send });
    replicas.set(id, r);
  }
  for (let e = 1; e <= 5; e++) {
    proposeNext(replicas, DEV, { bolt: e % 2 ? 'locked' : 'open', e });
    while (queue.length) {
      const x = queue.shift()!;
      replicas.get(x.to)!.receive(x.from, x.m);
    }
  }
  const logs = [...replicas.values()].map((r) => canonicalJson(r.log(DEV)));
  return {
    heads: [...replicas.values()].map((r) => r.head(DEV).epoch),
    agree: new Set(logs).size === 1,
    evidence: [...replicas.values()].reduce((s, r) => s + r.evidence.length, 0),
    internalErrors: [...replicas.values()].reduce((s, r) => s + (r.rejected['internal-error'] ?? 0), 0),
    maxDepth,
  };
}

test('A12 [re-entrant synchronous transport]: delivery inside the sender\'s own call stack still commits one agreed log, with no internal error', () => {
  const ctl = reentrant(false);
  const atk = reentrant(true);
  console.log(`  A12: re-entrant delivery reached nesting depth ${atk.maxDepth}`);
  for (const r of [ctl, atk]) assert.deepEqual({ heads: r.heads, agree: r.agree, evidence: r.evidence, internalErrors: r.internalErrors }, { heads: [5, 5, 5, 5], agree: true, evidence: 0, internalErrors: 0 });
  assert.ok(atk.maxDepth > 1, 'setup: delivery really was re-entrant');
});

/** A13: a relay pads a valid certificate with duplicate signer ids, invalid entries, foreign voters and shuffled order. */
function paddedDuplicateRelay(attack: boolean) {
  const { c, proposer, byz } = setup(513, 'relay');
  const victims = c.ids.filter((x) => x !== proposer && x !== byz);
  let relayed = false;
  const regossiped: string[] = [];
  c.net.register(byz, (_from, msg) => {
    if (msg.kind !== 'commit' || relayed) return;
    relayed = true;
    const valid = msg.echoes;
    const pad = attack
      ? [...valid, ...valid, { voter: valid[0]!.voter, sig: 'ab'.repeat(32) }, { voter: 'not-a-member', sig: valid[1]!.sig }, ...Array.from({ length: 12 }, (_, i) => ({ voter: `r${i % 4}`, sig: 'cd'.repeat(64) }))].reverse()
      : valid;
    for (const v of victims) c.net.send(byz, v, { ...msg, echoes: pad } as BftMessage);
  });
  c.net.tamper = (env) => {
    if (victims.includes(env.from) && env.msg.kind === 'commit') regossiped.push(canonicalJson(env.msg));
    if (victims.includes(env.to) && env.from !== byz && (env.msg.kind === 'echo' || env.msg.kind === 'commit')) return null;
    return env;
  };
  c.replicas.get(proposer)!.propose(DEV, { bolt: 'locked' });
  const thrown = runCollectingThrows(c);
  const q = quorumSize(c.ids.length);
  const certs = victims.map((v) => c.replicas.get(v)!.certificateAt(DEV, 1));
  const shapeOk = certs.every((ct) => {
    if (!ct) return false;
    const voters = ct.echoes.map((e) => e.voter);
    return ct.echoes.length === q && new Set(voters).size === q && voters.every((v, i) => i === 0 || voters[i - 1]! < v) && verifyCertificate(membership(c), ct) !== null;
  });
  const regossipEqualsStored = victims.every((v) => regossiped.includes(canonicalJson(c.replicas.get(v)!.certificateAt(DEV, 1))));
  return { thrown, heads: victims.map((v) => c.replicas.get(v)!.head(DEV).epoch), shapeOk, regossipEqualsStored, maxRegossip: Math.max(...regossiped.map((s) => s.length)) };
}

test('A13 [padding + duplicate signer ids]: a victim stores and re-gossips exactly q distinct valid echoes, sorted, whatever the relay sent', () => {
  for (const attack of [false, true]) {
    const r = paddedDuplicateRelay(attack);
    assert.deepEqual({ thrown: r.thrown, heads: r.heads, shapeOk: r.shapeOk, regossipEqualsStored: r.regossipEqualsStored }, { thrown: [], heads: [1, 1], shapeOk: true, regossipEqualsStored: true }, `attack=${attack}`);
    assert.ok(r.maxRegossip < 2_000, `attack=${attack}: re-gossiped ${r.maxRegossip} chars`);
  }
});

/** A14: the transport deep-scrambles every object it is handed IMMEDIATELY after forwarding a copy. Plus egress identity checks. */
function immediateScramble(attack: boolean) {
  const handed: BftMessage[] = [];
  const { base, net, replicas } = listenedCluster(514, (_from, m) => {
    handed.push(m);
    if (attack) scramble(m);
  });
  for (let e = 1; e <= 3; e++) {
    proposeNext(replicas, DEV, { door: { bolt: 'locked' }, e });
    net.run();
  }
  const frozenHandedOut = handed.filter((m) => Object.isFrozen(m)).length;
  const logs = [...replicas.values()].map((r) => canonicalJson(r.log(DEV)));
  const m = membership(base);
  return {
    heads: [...replicas.values()].map((r) => r.head(DEV).epoch),
    agree: new Set(logs).size === 1,
    certsVerify: [...replicas.values()].every((r) => [1, 2, 3].every((e) => verifyCertificate(m, r.certificateAt(DEV, e)) !== null)),
    frozenHandedOut,
  };
}

test('A14 [egress identity]: every object a replica hands to send is a fresh, unfrozen copy; scrambling each one at once changes nothing', () => {
  for (const attack of [false, true]) {
    const r = immediateScramble(attack);
    assert.deepEqual(r, { heads: [3, 3, 3, 3], agree: true, certsVerify: true, frozenHandedOut: 0 }, `attack=${attack}`);
  }
});

/** A15: everything an accessor returns either refuses mutation (deep-frozen) or is a detached copy. */
function accessorEscape(attack: boolean) {
  const c = cluster(4, fast, { seed: 515 });
  proposeNext(c.replicas, DEV, { door: { bolt: 'locked', codes: [1, 2, 3] } });
  c.net.run();
  const r = c.replicas.get('r2')!;
  const before = canonicalJson({ log: r.log(DEV), cert: r.certificateAt(DEV, 1), head: r.head(DEV) });
  let refused = 0;
  if (attack) {
    const entry = r.log(DEV)[0] as unknown as { state: { door: { bolt: string; codes: number[] } } };
    const attempts: (() => unknown)[] = [
      () => Reflect.set(entry.state.door, 'bolt', 'UNLOCKED'),
      () => Object.defineProperty(entry.state.door, 'bolt', { value: 'UNLOCKED' }),
      () => Reflect.deleteProperty(entry.state, 'door'),
      () => Object.setPrototypeOf(entry.state.door, { evil: true }),
      () => entry.state.door.codes.push(4),
      () => entry.state.door.codes.sort((x, y) => y - x),
      () => Reflect.set(r.committedAt(DEV, 1)!, 'stateHash', 'f'.repeat(64)),
      () => (r.log(DEV) as unknown as unknown[]).splice(0, 1),
    ];
    for (const a of attempts) {
      try {
        if (a() === false) refused++;
      } catch {
        refused++;
      }
    }
    const cert = r.certificateAt(DEV, 1)!;
    scramble(cert);
    const h = r.head(DEV);
    (h as { epoch: number }).epoch = 99;
  }
  const after = canonicalJson({ log: r.log(DEV), cert: r.certificateAt(DEV, 1), head: r.head(DEV) });
  return { unchanged: before === after, refused, certIsDetachedCopy: !Object.isFrozen(r.certificateAt(DEV, 1)) && r.certificateAt(DEV, 1) !== r.certificateAt(DEV, 1) };
}

test('A15 [frozen-object escape]: Reflect.set, defineProperty, delete, setPrototypeOf and array mutators on accessor results change nothing', () => {
  assert.deepEqual(accessorEscape(false), { unchanged: true, refused: 0, certIsDetachedCopy: true });
  const atk = accessorEscape(true);
  assert.equal(atk.certIsDetachedCopy, true, 'certificateAt() must return a fresh detached copy, never the stored certificate');
  assert.equal(atk.unchanged, true, 'replica state changed through an accessor result');
  assert.ok(atk.refused >= 7, `only ${atk.refused} of 8 mutation attempts were refused (the log copy's splice is allowed and harmless)`);
});

// =========================================================== ROUND 3: attacks on the round-2 fix itself

/** R3-1: the size budget must never refuse a state that fits, and must refuse exactly the ones that do not. */
test('R3-1 [budget exactness]: 600 random JSON states plus the 65,536/65,537 boundary: budgeted encoding equals the unbudgeted one iff it fits', () => {
  const rng = seededRng(3001);
  const gen = (d: number): unknown => {
    const t = rng.int(d > 4 ? 4 : 7);
    if (t === 0) return rng.int(3) === 0 ? -0 : Math.floor((rng.next() - 0.5) * 1e6) / (rng.int(2) ? 1 : 7);
    if (t === 1) return 'sx\u00e9"\\\n\uD800'.slice(0, rng.int(9)) + 'k'.repeat(rng.int(40));
    if (t === 2) return rng.int(2) === 0;
    if (t === 3) return null;
    if (t === 4 || t === 5) return Array.from({ length: rng.int(6) }, () => gen(d + 1));
    const o: Record<string, unknown> = {};
    for (let i = rng.int(6); i > 0; i--) o[`${'k'.repeat(rng.int(3))}${rng.int(50)}`] = gen(d + 1);
    return o;
  };
  let fits = 0, refused = 0;
  for (let i = 0; i < 600; i++) {
    const v = gen(0);
    const full = canonicalJson(v);
    const budget = rng.int(2) ? full.length : Math.max(0, full.length - 1 - rng.int(5));
    let got: string | null;
    try {
      got = canonicalJson(v, 64, budget);
    } catch {
      got = null;
    }
    if (full.length <= budget) {
      assert.equal(got, full, `state ${i}: refused or changed although it fits (${full.length} <= ${budget})`);
      fits++;
    } else {
      assert.equal(got, null, `state ${i}: accepted although ${full.length} > ${budget}`);
      refused++;
    }
  }
  // the exact 64 KB boundary, through a real proposal: 65,536 chars commits, 65,537 is refused
  const c = cluster(4, fast, { seed: 3002 });
  const exact = { s: 'x'.repeat(MAX_STATE_CHARS - 8) }; // {"s":"…"} = 8 + n chars
  const over = { s: 'x'.repeat(MAX_STATE_CHARS - 7) };
  assert.equal(canonicalJson(exact).length, MAX_STATE_CHARS);
  assert.equal(canonicalJson(over).length, MAX_STATE_CHARS + 1);
  const pid = c.proposerFor(DEV, 1);
  c.replicas.get(pid)!.propose(DEV, exact);
  c.net.run();
  assert.equal(c.replicas.get('r0')!.head(DEV).epoch, 1, 'a 65,536-char state must commit');
  assert.throws(() => c.replicas.get(c.proposerFor(DEV, 2))!.propose(DEV, over), RangeError, 'a 65,537-char state must be refused at propose()');
  assert.ok(fits > 100 && refused > 100, `setup: both branches exercised (fits ${fits}, refused ${refused})`);
});

/** R3-2: a Proxy anywhere inside state (here 10 levels down) is refused; the same state without it commits. */
function nestedProxyState(attack: boolean) {
  const c = cluster(4, fast, { seed: 3003 });
  const pid = c.proposerFor(DEV, 1);
  let leaf: unknown = attack ? new Proxy({ bolt: 'locked' }, {}) : { bolt: 'locked' };
  for (let i = 0; i < 10; i++) leaf = { [`l${i}`]: leaf };
  let thrown: string | undefined;
  try {
    c.replicas.get(pid)!.propose(DEV, leaf);
  } catch (e) {
    thrown = (e as Error).constructor.name;
  }
  // and the same thing handed by reference to another replica inside a signed-looking proposal
  const plain = { l9: {} };
  const op = c.proposerFor('other', 1);
  const p = buildProposal(fast, sk(c, op), { chain: c.chain, deviceId: 'other', epoch: 1, view: 0, prevHash: GENESIS_HASH, proposer: op, state: plain });
  const victim = c.replicas.get(c.ids.find((x) => x !== pid)!)!;
  victim.receive('x', { ...p, state: attack ? { l9: new Proxy({}, {}) } : plain });
  c.net.run();
  return { thrown, committed: c.replicas.get('r0')!.head(DEV).epoch, malformed: victim.rejected['malformed-proposal'] ?? 0 };
}

test('R3-2 [Proxy deep inside state]: refused at propose() and at receive(); the same plain state commits', () => {
  assert.deepEqual(nestedProxyState(false), { thrown: undefined, committed: 1, malformed: 0 });
  assert.deepEqual(nestedProxyState(true), { thrown: 'RangeError', committed: 0, malformed: 1 });
});

/** R3-3: hostile `length` answers on an echoes Proxy: NaN, -1, 2.5, 2**53, '3', a throw, a revoked proxy. */
test('R3-3 [hostile echoes.length]: every non-integer, negative, huge, string, throwing or revoked length is refused without a throw', () => {
  const c = cluster(4, fast, { seed: 3004 });
  const [cert] = honestCertificateChain(c, DEV, 1);
  const r = c.replicas.get('r1')!;
  const lengths: (() => unknown)[] = [() => Number.NaN, () => -1, () => 2.5, () => 2 ** 53, () => '3', () => { throw new Error('length'); }, () => Number.POSITIVE_INFINITY];
  let reads = 0;
  for (const L of lengths) {
    const echoes = new Proxy([...cert!.echoes], { get: (t, p, rr) => (p === 'length' ? L() : (reads++, Reflect.get(t, p, rr))) });
    assert.doesNotThrow(() => r.receive('x', { kind: 'commit', proposal: cert!.proposal, echoes }));
  }
  const { proxy, revoke } = Proxy.revocable([...cert!.echoes], {});
  revoke();
  assert.doesNotThrow(() => r.receive('x', { kind: 'commit', proposal: cert!.proposal, echoes: proxy }));
  assert.equal(r.head(DEV).epoch, 0, 'nothing committed from a certificate with a hostile length');
  assert.equal(r.rejected['malformed-certificate'], lengths.length + 1);
  assert.equal(reads, 0, 'no entry was read behind a refused length');
  // control: the honest certificate itself commits
  r.receive('x', structuredClone(cert!));
  assert.equal(r.head(DEV).epoch, 1);
});

/** R3-4: string budget: a 100,000-char string is refused before it is serialised; a string that just fits is accepted. */
test('R3-4 [string budget]: one 100,000-char string state is refused fast; a 65,528-char string (65,536 encoded) is accepted', () => {
  const t0 = performance.now();
  assert.throws(() => canonicalJson({ s: 'y'.repeat(100_000) }, 64, MAX_STATE_CHARS), RangeError);
  assert.equal(canonicalJson({ s: 'y'.repeat(MAX_STATE_CHARS - 8) }, 64, MAX_STATE_CHARS).length, MAX_STATE_CHARS);
  assert.ok(performance.now() - t0 < 1_000);
});

/** R3-5: acceptEvidence on hostile input never throws and never accepts; on a replica's own record it returns an equal frozen snapshot. */
test('R3-5 [acceptEvidence under attack]: Proxies, throwing and kind-flipping accessors, revoked proxies and cross-kind shapes are refused without a throw', () => {
  const { c, byz, honest } = setup(3005, 'proposer');
  const m = membership(c);
  const a = buildProposal(fast, sk(c, byz), { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, proposer: byz, state: { v: 'A' } });
  const b = buildProposal(fast, sk(c, byz), { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, proposer: byz, state: { v: 'B' } });
  const accept = G.acceptEvidence;
  const { proxy: revoked, revoke } = Proxy.revocable({ kind: 'proposer-equivocation', a, b }, {});
  revoke();
  const hostile: unknown[] = [
    null, 7, 'proposer-equivocation', [], revoked,
    { get kind() { throw new Error('k'); }, a, b },
    { kind: 'proposer-equivocation', get a() { throw new Error('a'); }, b },
    { kind: 'voter-equivocation', a, b }, // proposals shaped as echoes
    { kind: 'conflicting-certificates', a, b }, // proposals shaped as certificates
    { kind: 'proposer-equivocation', a, b: a }, // same artefact twice
    { kind: 'no-such-kind', a, b },
  ];
  hostile.forEach((h, i) => {
    let got: unknown = 'threw';
    try {
      got = accept(m, h);
    } catch {
      /* recorded as 'threw' */
    }
    assert.equal(got, null, `hostile input #${i} was accepted or made acceptEvidence throw`); // label by index: reading the input could itself throw
  });
  // a Proxy over GENUINE evidence is read once and accepted (benign proxies are not refused at the envelope)
  assert.ok(accept(m, new Proxy({ kind: 'proposer-equivocation', a, b }, {})));
  const r = c.replicas.get(honest[0]!)!;
  r.receive(byz, a);
  r.receive(byz, b);
  const rec = r.evidence[0]!;
  const snap = accept(m, rec);
  assert.ok(snap && Object.isFrozen(snap) && canonicalJson(snap) === canonicalJson(rec));
});

/** R3-6: Array.prototype pollution cannot fill a hole in a sparse state array (the hole is refused, not read through the prototype). */
test('R3-6 [prototype-filled hole]: with Array.prototype[1] polluted, a sparse [0, <hole>] state is still refused as sparse', () => {
  const proto = Array.prototype as unknown as Record<number, unknown>;
  proto[1] = 'from-the-prototype';
  try {
    const sparse: unknown[] = [0];
    sparse.length = 2;
    assert.throws(() => canonicalJson(sparse), /sparse/);
  } finally {
    delete proto[1];
  }
});

/** R3-7: an element accessor appends to the very array being encoded (no Proxy needed). */
test('R3-7 [array grows while encoded]: an element accessor that appends to its own array cannot extend the encoding: length is read once', () => {
  for (const attack of [false, true]) {
    let fired = 0;
    const arr: unknown[] = [];
    const el = attack ? { get x() { fired++; if (arr.length < 1_000) arr.push(el); return 1; } } : { x: 1 };
    arr.push(el);
    assert.equal(canonicalJson(arr), '[{"x":1}]', `attack=${attack}: the encoding followed elements appended during encoding`);
    if (attack) assert.equal(fired, 1);
  }
});

// keep type-only imports referenced for erasableSyntaxOnly builds
export type { CommitMsg, EchoMsg };
