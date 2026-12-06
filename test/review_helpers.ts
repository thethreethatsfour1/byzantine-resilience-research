/**
 * Attack scenarios for the 2026-12-06 independent review. Each scenario takes ONE switch that turns the attack
 * variable on or off while holding the schedule, seed and keys constant. review_attacks.test.ts runs every
 * scenario with the switch ON and asserts the claimed property (expected to FAIL on the reviewed code);
 * review_heldup.test.ts runs the same scenario with the switch OFF as an isolating control (expected to PASS).
 * Assertions labelled "setup:" check that the scenario ran as described, so a red can only mean what it says.
 */
import assert from 'node:assert/strict';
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
  quorumSize,
  stateHashOf,
  verifyCertificate,
  verifyEvidence,
} from '../src/bft/gossipBft.ts';
import { canonicalJson, sha256Hex, toHex, utf8 } from '../src/bft/canonical.ts';
import { type Envelope, SimNet } from '../src/bft/net.ts';
import { seededRng } from '../src/rng.ts';
import { cachedVerify, ed25519 } from '../src/bft/scheme.ts';
import { type Cluster, cluster } from './helpers.ts';

export const DEV = 'door-lock-1';
export const fast = cachedVerify(ed25519);
export const membership = (c: Cluster) => ({ chain: c.chain, members: c.members, scheme: fast });

/** Nested single-element arrays [[[...0...]]]: plain JSON data that canonicalJson accepts up to ~8,000 levels. */
export const nestedArrays = (depth: number): unknown => {
  let v: unknown = 0;
  for (let i = 0; i < depth; i++) v = [v];
  return v;
};

/**
 * The deepest padding a sender can still push through SimNet.send (structuredClone) FROM ITS OWN CALL SITE.
 * The attacker never sends anything the simulator refuses to carry; it measures what its own send accepts.
 */
export function deepestSendable(mk: (depth: number) => unknown): number {
  const ok = (d: number) => {
    try {
      structuredClone(mk(d));
      return true;
    } catch {
      return false;
    }
  };
  let lo = 1, hi = 2;
  while (ok(hi)) [lo, hi] = [hi, hi * 2];
  while (hi - lo > 1) {
    const mid = (lo + hi) >> 1;
    if (ok(mid)) lo = mid;
    else hi = mid;
  }
  return lo;
}

/** Step the simulator to quiescence, recording (instead of propagating) anything thrown out of a handler. */
export function runCollectingThrows(c: Cluster): string[] {
  const thrown: string[] = [];
  for (;;) {
    try {
      if (!c.net.step()) break;
    } catch (e) {
      thrown.push(`${(e as Error).constructor.name}: ${(e as Error).message}`);
    }
  }
  return thrown;
}

/** n=4 cluster; `role` says whether the Byzantine member is the designated proposer of (DEV, 1) or another member. */
export function setup(seed: number, role: 'proposer' | 'relay') {
  const probe = cluster(4, fast, { seed: 1 });
  const proposer = probe.proposerFor(DEV, 1);
  const byz = role === 'proposer' ? proposer : probe.ids.find((x) => x !== proposer)!;
  const c = cluster(4, fast, { seed, byzantine: [byz], keys: probe.keys });
  return { c, proposer, byz, honest: c.ids.filter((x) => x !== byz) };
}

/** Minimal byte transport, as any real deployment has: serialize on send, parse on receive. */
export class JsonWire {
  readonly queue: { from: string; to: string; bytes: string }[] = [];
  readonly handlers = new Map<string, (from: string, msg: BftMessage) => void>();
  /** Network DELAY: matching envelopes are held back and delivered after everything else (nothing is lost). */
  hold: ((env: { from: string; to: string; msg: BftMessage }) => boolean) | null = null;
  send(from: string, to: string, msg: BftMessage): void {
    this.queue.push({ from, to, bytes: JSON.stringify(msg) }); // the honest replica's own serialization
  }
  broadcast(from: string, msg: BftMessage): void {
    for (const id of this.handlers.keys()) if (id !== from) this.send(from, id, msg);
  }
  run(): string[] {
    const thrown: string[] = [];
    const held: { from: string; to: string; bytes: string }[] = [];
    for (;;) {
      if (this.queue.length === 0) {
        if (held.length === 0) break;
        this.queue.push(...held.splice(0)); // release the delayed envelopes, once
        this.hold = null;
      }
      const env = this.queue.shift()!;
      const msg = JSON.parse(env.bytes) as BftMessage;
      if (this.hold?.({ from: env.from, to: env.to, msg })) {
        held.push(env);
        continue;
      }
      try {
        this.handlers.get(env.to)?.(env.from, msg);
      } catch (e) {
        thrown.push(`${env.to}: ${(e as Error).constructor.name}: ${(e as Error).message}`);
      }
    }
    return thrown;
  }
}

/** n=4 honest replicas wired through a JsonWire; the Byzantine member (not the epoch-1 proposer) is a silent sink. */
function jsonCluster() {
  const base = cluster(4, fast, { seed: 1 });
  const proposer = base.proposerFor(DEV, 1);
  const byz = base.ids.find((x) => x !== proposer)!;
  const wire = new JsonWire();
  const replicas = new Map<string, Replica>();
  for (const id of base.ids) {
    if (id === byz) {
      wire.handlers.set(id, () => {});
      continue;
    }
    const r = new Replica({ id, chain: base.chain, members: base.members, scheme: fast, secretKey: base.keys.get(id)!.secretKey, send: (to, m) => (to === '*' ? wire.broadcast(id, m) : wire.send(id, to, m)) });
    replicas.set(id, r);
    wire.handlers.set(id, (from, m) => r.receive(from, m));
  }
  return { base, proposer, byz, wire, replicas, victims: base.ids.filter((x) => x !== proposer && x !== byz) };
}

// ------------------------------------------------------------------------------------------------- BREAK 1

/** 1a: an honest proposal relayed verbatim plus one extra field (`pad`) that validation never looks at. */
export function relayPaddedProposal(pad: boolean) {
  const { c, proposer, byz } = setup(41, 'relay');
  const victims = c.ids.filter((x) => x !== proposer && x !== byz);
  let relayed = false;
  c.net.register(byz, (_from, msg) => {
    if (msg.kind !== 'propose' || relayed) return;
    relayed = true;
    const out = pad ? { ...msg, pad: nestedArrays(deepestSendable((d) => ({ ...msg, pad: nestedArrays(d) }))) } : { ...msg };
    for (const v of victims) c.net.send(byz, v, out as unknown as BftMessage);
  });
  // adversarial schedule (drops are inside the threat model): the victims hear the proposal only via the relay
  c.net.tamper = (env) => (victims.includes(env.to) && env.from === proposer && env.msg.kind === 'propose' ? null : env);
  c.replicas.get(proposer)!.propose(DEV, { bolt: 'locked' });
  const thrown = runCollectingThrows(c);
  assert.ok(relayed, 'setup: the Byzantine relay forwarded the honest proposal');
  for (const v of victims) assert.equal(c.replicas.get(v)!.head(DEV).epoch, 1, `setup: ${v} accepted, echoed and committed the relayed proposal`);
  return { thrown };
}

/** 1b: a valid commit certificate relayed with one extra field. */
export function relayPaddedCertificate(pad: boolean) {
  const { c, proposer, byz } = setup(42, 'relay');
  const victims = c.ids.filter((x) => x !== proposer && x !== byz);
  let relayed = false;
  c.net.register(byz, (_from, msg) => {
    if (msg.kind !== 'commit' || relayed) return;
    relayed = true;
    const out = pad ? { ...msg, pad: nestedArrays(deepestSendable((d) => ({ ...msg, pad: nestedArrays(d) }))) } : { ...msg };
    for (const v of victims) c.net.send(byz, v, out as unknown as BftMessage);
  });
  // the victims miss the echoes and the honest certificates (dropped), so they commit from the relayed certificate
  c.net.tamper = (env) => (victims.includes(env.to) && env.from !== byz && (env.msg.kind === 'echo' || env.msg.kind === 'commit') ? null : env);
  c.replicas.get(proposer)!.propose(DEV, { bolt: 'locked' });
  const thrown = runCollectingThrows(c);
  assert.ok(relayed, 'setup: the Byzantine relay forwarded a valid certificate');
  for (const v of victims) assert.equal(c.replicas.get(v)!.head(DEV).epoch, 1, `setup: ${v} verified and applied the relayed certificate`);
  return { thrown };
}

/**
 * A Byzantine signer does not run the library's own guards: it hashes the state and signs the PROPOSE body itself
 * (the same bytes proposeBody() produces). Lifting canonicalJson's optional depth limit is a no-op on code that has none.
 */
export function signProposalRaw(c: Cluster, secretKey: Uint8Array, b: { deviceId: string; epoch: number; prevHash: string; proposer: string; state: unknown }): ProposeMsg {
  const canon = canonicalJson as (v: unknown, maxDepth?: number) => string;
  const stateHash = sha256Hex(canon(b.state, Number.POSITIVE_INFINITY));
  const body = { t: 'bft/propose/v2', chain: c.chain, deviceId: b.deviceId, epoch: b.epoch, view: 0, prevHash: b.prevHash, stateHash, proposer: b.proposer };
  const sig = toHex(fast.sign(utf8(canonicalJson(body)), secretKey));
  return { kind: 'propose', chain: c.chain, deviceId: b.deviceId, epoch: b.epoch, view: 0, prevHash: b.prevHash, stateHash, proposer: b.proposer, state: b.state, sig };
}

/** 1c: a Byzantine designated proposer signs a deep (but canonicalJson-valid) state. */
export function byzProposerDeepState(deep: boolean) {
  const { c, byz, honest } = setup(31, 'proposer');
  const sk = c.keys.get(byz)!.secretKey;
  const base = { kind: 'propose', chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, stateHash: '0'.repeat(64), proposer: byz, sig: '00' };
  const depth = deep ? deepestSendable((d) => ({ ...base, state: nestedArrays(d) })) : 8;
  const p = signProposalRaw(c, sk, { deviceId: DEV, epoch: 1, prevHash: GENESIS_HASH, proposer: byz, state: nestedArrays(depth) });
  const e = buildEcho(fast, sk, { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, stateHash: p.stateHash, voter: byz });
  for (const to of honest) {
    c.net.send(byz, to, p);
    c.net.send(byz, to, e);
  }
  const thrown = runCollectingThrows(c);
  return { thrown, depth, committedBy: honest.filter((h) => c.replicas.get(h)!.head(DEV).epoch === 1) };
}

/** 1d: over a JSON byte transport the relay appends `D` levels of brackets as TEXT; JSON.parse is iterative and accepts them. */
export function jsonWirePad(D: number) {
  const { proposer, byz, wire, replicas, victims } = jsonCluster();
  replicas.get(proposer)!.propose(DEV, { bolt: 'locked' });
  const honestBytes = wire.queue[0]!.bytes;
  const evilBytes = `${honestBytes.slice(0, -1)},"pad":${'['.repeat(D)}${']'.repeat(D)}}`;
  for (const v of victims) wire.queue.unshift({ from: byz, to: v, bytes: evilBytes }); // reordering: the relay's copy arrives first
  const thrown = wire.run();
  for (const v of victims) assert.equal(replicas.get(v)!.head(DEV).epoch, 1, `setup: ${v} committed (the padding is invisible to validation)`);
  return { thrown };
}

/**
 * 1e: the state the BREAK-1 throw leaves behind. Honest p1 (epoch 1) and p2 (epoch 2), honest victim v, Byzantine
 * relay that is silent for everything except relaying p1's proposal to v. Honest epoch-1 traffic to v is DELAYED
 * (held, then re-sent), never lost. Honest p1, p2, v alone reach q = 3, so epoch 2 must commit.
 */
export function stallAfterThrow(pad: boolean) {
  const probe = cluster(4, fast, { seed: 1 });
  const p1 = probe.proposerFor(DEV, 1), p2 = probe.proposerFor(DEV, 2);
  const byz = probe.ids.find((x) => x !== p1 && x !== p2)!;
  const c = cluster(4, fast, { seed: 43, byzantine: [byz], keys: probe.keys });
  const v = c.ids.find((x) => x !== p1 && x !== p2 && x !== byz)!;
  const skB = c.keys.get(byz)!.secretKey;
  let relayed = false;
  c.net.register(byz, (_from, msg) => {
    if (msg.kind !== 'propose' || msg.epoch !== 1 || relayed) return; // silent for every other message, including all of epoch 2
    relayed = true;
    const out = pad ? { ...msg, pad: nestedArrays(deepestSendable((d) => ({ ...msg, pad: nestedArrays(d) }))) } : { ...msg };
    c.net.send(byz, v, out as unknown as BftMessage);
    const e = buildEcho(fast, skB, { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, stateHash: msg.stateHash, voter: byz });
    for (const to of [p1, p2]) c.net.send(byz, to, e);
  });
  const delayed: Envelope<BftMessage>[] = [];
  let delaying = true;
  let vEchoedEpoch2 = false;
  c.net.tamper = (env) => {
    if (env.from === v && env.msg.kind === 'echo' && env.msg.epoch === 2) vEchoedEpoch2 = true;
    const m = env.msg;
    const epoch = m.kind === 'commit' ? m.proposal.epoch : m.epoch;
    if (delaying && env.to === v && env.from !== byz && epoch === 1) {
      delayed.push(env);
      return null;
    }
    return env;
  };
  const release = (pred: (e: Envelope<BftMessage>) => boolean) => {
    delaying = false; // re-sent envelopes are delivered, not delayed again
    for (const e of delayed.filter(pred)) {
      delayed.splice(delayed.indexOf(e), 1);
      c.net.send(e.from, e.to, e.msg);
    }
  };
  c.replicas.get(p1)!.propose(DEV, { bolt: 'locked' });
  const thrown = runCollectingThrows(c);
  assert.ok(c.replicas.get(p1)!.head(DEV).epoch === 1 && c.replicas.get(p2)!.head(DEV).epoch === 1, 'setup: epoch 1 committed at the two other honest replicas');
  c.replicas.get(p2)!.propose(DEV, { bolt: 'locked', chime: true }); // honest proposer of epoch 2; v stores it (its head is still 0)
  thrown.push(...runCollectingThrows(c));
  release((e) => e.msg.kind === 'echo'); // the delayed epoch-1 echoes reach v: it commits epoch 1 from its stored (relayed) proposal
  thrown.push(...runCollectingThrows(c));
  release(() => true); // and finally everything else that was delayed
  thrown.push(...runCollectingThrows(c));
  assert.equal(c.replicas.get(v)!.head(DEV).epoch >= 1, true, 'setup: v committed epoch 1');
  const epoch2Committed = [...c.replicas.values()].some((r) => r.head(DEV).epoch >= 2);
  return { thrownOutOfReceive: thrown, vEchoedTheValidEpoch2Proposal: vEchoedEpoch2, epoch2Committed };
}

// ------------------------------------------------------------------------------------------------- BREAK 2

/** 2: a relay forwards the honest proposal with a hash-equivalent `state` (-0 and a non-index array key). */
export function twistedRelay(twist: boolean) {
  const { c, proposer, byz } = setup(61, 'relay');
  const victim = c.ids.find((x) => x !== proposer && x !== byz)!;
  c.net.register(byz, (_from, msg) => {
    if (msg.kind !== 'propose') return;
    const out = structuredClone(msg);
    if (twist) {
      const s = out.state as { tempOffset: number; modes: string[] };
      s.tempOffset = -0; // canonicalJson(-0) === canonicalJson(0); structuredClone (and JSON.parse("-0")) keep -0
      Object.assign(s.modes, { unlockOverride: true }); // canonicalJson ignores non-index array keys; structuredClone keeps them
    }
    assert.equal(stateHashOf(out.state), msg.stateHash, 'setup: the relayed state has the same stateHash, so the proposer signature still verifies');
    c.net.send(byz, victim, out);
  });
  // schedule: the network drops the proposer's own copy and the certificates to the victim, so it commits from its stored proposal
  c.net.tamper = (env) => (env.to === victim && env.from !== byz && (env.msg.kind === 'propose' || env.msg.kind === 'commit') ? null : env);
  c.replicas.get(proposer)!.propose(DEV, { tempOffset: 0, modes: ['eco'] });
  c.net.run();
  const honest = [...c.replicas.values()];
  for (const r of honest) assert.equal(r.head(DEV).epoch, 1, `setup: ${r.id} committed epoch 1`);
  assert.equal(new Set(honest.map((r) => r.log(DEV)[0]!.stateHash)).size, 1, 'setup: every honest replica committed the same stateHash (the hash-level check the existing tests use)');
  type S = { tempOffset: number; modes: string[] & { unlockOverride?: boolean } };
  return { atProposer: c.replicas.get(proposer)!.log(DEV)[0]!.state as S, atVictim: c.replicas.get(victim)!.log(DEV)[0]!.state as S, proposer, victim };
}

/** 2b: the same over a JSON byte transport: the relay rewrites one character, "0" -> "-0". */
export function jsonWireNegZero(twist: boolean) {
  const { proposer, byz, wire, replicas, victims } = jsonCluster();
  const victim = victims[0]!;
  replicas.get(proposer)!.propose(DEV, { tempOffset: 0 });
  const honestBytes = wire.queue[0]!.bytes;
  const evilBytes = twist ? honestBytes.replace('"tempOffset":0', '"tempOffset":-0') : honestBytes;
  if (twist) assert.notEqual(evilBytes, honestBytes, 'setup: the relay rewrote one character');
  wire.queue.unshift({ from: byz, to: victim, bytes: evilBytes }); // reordering: the relay's copy arrives first
  wire.hold = (env) => env.to === victim && env.msg.kind === 'commit'; // DELAY (not drop) certificates to the victim
  const thrown = wire.run();
  assert.deepEqual(thrown, [], 'setup: nothing crashed');
  const a = replicas.get(proposer)!.committedAt(DEV, 1)!, b = replicas.get(victim)!.committedAt(DEV, 1)!;
  assert.equal(a.stateHash, b.stateHash, 'setup: same stateHash at both replicas');
  return { atProposer: a.state, atVictim: b.state };
}

// ------------------------------------------------------------------------------------------------- BREAK 3

/** 3: one honest certificate plus a fabricated `committed` record. */
export function forgedConflictingCertificate() {
  const c = cluster(4, fast, { seed: 81 });
  let cert: CommitMsg | undefined;
  c.net.tamper = (env) => {
    if (env.msg.kind === 'commit') cert ??= env.msg;
    return env;
  };
  c.replicas.get(c.proposerFor(DEV, 1))!.propose(DEV, { bolt: 'locked' });
  c.net.run();
  assert.ok(cert && verifyCertificate(membership(c), cert), 'setup: an honest certificate exists');
  const fabricated = { deviceId: 'a-device-nobody-mentioned', epoch: 1, prevHash: GENESIS_HASH, stateHash: 'f'.repeat(64), state: 'never committed by anyone' };
  const real = c.replicas.get('r0')!.committedAt(DEV, 1)!;
  return {
    forged: verifyEvidence(membership(c), { kind: 'conflicting-certificate', committed: fabricated, certificate: cert } as unknown as Evidence),
    unknownKindFallsThrough: verifyEvidence(membership(c), { kind: 'no-such-kind', committed: fabricated, certificate: cert } as unknown as Evidence),
    withTheRealCommit: verifyEvidence(membership(c), { kind: 'conflicting-certificate', committed: real, certificate: cert } as unknown as Evidence),
  };
}

// ------------------------------------------------------------------------------------------------- BREAK 4

/** 4: the honest designated proposer calls propose() twice for one slot. */
export function doublePropose(secondStateDiffers: boolean) {
  const c = cluster(4, fast, { seed: 71 });
  const proposer = c.replicas.get(c.proposerFor(DEV, 1))!;
  proposer.propose(DEV, { bolt: 'locked' });
  try {
    proposer.propose(DEV, secondStateDiffers ? { bolt: 'locked', chime: true } : { bolt: 'locked' });
  } catch {
    // an API that refuses a second, different proposal for the slot is a correct outcome
  }
  c.net.run();
  return [...c.replicas.values()].flatMap((r) => r.evidence).filter((e) => e.kind === 'proposer-equivocation' && verifyEvidence(membership(c), e)).length;
}

// ------------------------------------------------------------------------------------------------- BREAK 5

/** 5: an in-process peer hands the victim a valid proposal object, keeps the reference, and (optionally) edits it. */
export function mutateAfterDelivery(mutate: boolean) {
  const { c, proposer, byz } = setup(51, 'relay');
  const victim = c.replicas.get(c.ids.find((x) => x !== proposer && x !== byz)!)!;
  const p = c.replicas.get(proposer)!.propose(DEV, { bolt: 'locked' });
  const held = structuredClone(p);
  victim.receive(byz, held);
  if (mutate) {
    held.state = { bolt: 'UNLOCKED' };
    held.stateHash = stateHashOf(held.state); // edits the object the victim stored; its Map key is still the old hash
  }
  c.net.run();
  const honest = [...c.replicas.values()];
  for (const r of honest) assert.equal(r.head(DEV).epoch, 1, `setup: ${r.id} committed epoch 1`);
  return { distinctCommittedHashes: new Set(honest.map((r) => r.log(DEV)[0]!.stateHash)).size, victimState: victim.log(DEV)[0]!.state, proposerState: c.replicas.get(proposer)!.log(DEV)[0]!.state };
}

/** 5b: a message whose `kind` getter throws, handed to receive() by reference. */
export function throwingGetter(throws: boolean) {
  const c = cluster(4, fast, { seed: 52 });
  const msg = throws
    ? ({
        get kind(): string {
          throw new Error('getter fired inside receive()');
        },
      } as unknown as BftMessage)
    : ({ kind: 'nonsense' } as unknown as BftMessage);
  try {
    c.replicas.get('r0')!.receive('peer', msg);
    return undefined;
  } catch (e) {
    return `${(e as Error).constructor.name}: ${(e as Error).message}`;
  }
}

/**
 * 5c: OUTBOUND aliasing. The transport hands each outgoing message to an in-process listener by reference (an
 * EventEmitter does exactly this). The listener edits the certificate object the victim gossiped AFTER the victim
 * committed with it. No input message is involved: the victim's own committed state is reachable from its output.
 */
export function outboundAliasing(mutate: boolean) {
  const base = cluster(4, fast, { seed: 1 });
  const proposer = base.proposerFor(DEV, 1);
  const byz = base.ids.find((x) => x !== proposer)!;
  const victim = base.ids.find((x) => x !== proposer && x !== byz)!;
  const net = new SimNet<BftMessage>(seededRng(53));
  const held: CommitMsg[] = [];
  const replicas = new Map<string, Replica>();
  for (const id of base.ids) {
    if (id === byz) {
      net.register(id, () => {});
      continue;
    }
    const send = (to: string, m: BftMessage) => {
      if (id === victim && m.kind === 'commit') held.push(m); // the in-process listener receives the very object
      if (to === '*') net.broadcast(id, m);
      else net.send(id, to, m);
    };
    const r = new Replica({ id, chain: base.chain, members: base.members, scheme: fast, secretKey: base.keys.get(id)!.secretKey, send });
    replicas.set(id, r);
    net.register(id, (from, m) => r.receive(from, m));
  }
  replicas.get(proposer)!.propose(DEV, { bolt: 'locked' });
  net.run();
  for (const r of replicas.values()) assert.equal(r.head(DEV).epoch, 1, `setup: ${r.id} committed epoch 1`);
  assert.ok(held.length > 0, 'setup: the listener holds the certificate object the victim gossiped');
  if (mutate) for (const c of held) (c.proposal.state as { bolt: string }).bolt = 'UNLOCKED';
  return { atVictim: replicas.get(victim)!.committedAt(DEV, 1)!.state, atProposer: replicas.get(proposer)!.committedAt(DEV, 1)!.state };
}

// ------------------------------------------------------------------------------------------------- BREAK 6

/**
 * A proposal-shaped object whose property reads return `valid`'s fields while checkProposal runs and then (if
 * `flip`) attacker-chosen values. Phase boundary: the first read of `proposer` after `state` has been read, i.e.
 * the last field checkProposal reads (inside proposeBody, just before the signature check). onPropose and
 * echoFor then RE-READ the fields: the echo lock is steered to a fresh junk slot while the echo SIGNATURE is
 * produced over `target`. No key is needed: `valid` can be any public proposal.
 */
export function doubleFetchProposal(valid: ProposeMsg, target: { deviceId: string; epoch: number; prevHash: string; stateHash: string }, junkDevice: string, flip = true): ProposeMsg {
  let stateRead = false;
  let phase2 = false;
  const reads: Record<string, number> = {};
  const fields = valid as unknown as Record<string, unknown>;
  return new Proxy({ ...valid }, {
    get(t, prop, recv) {
      if (typeof prop !== 'string') return Reflect.get(t, prop, recv);
      if (!phase2 || !flip) {
        if (prop === 'state') stateRead = true;
        if (prop === 'proposer' && stateRead) phase2 = true;
        return fields[prop];
      }
      const k = (reads[prop] = (reads[prop] ?? 0) + 1);
      if (prop === 'deviceId') return k <= 2 ? junkDevice : target.deviceId; // slotKey() and head() see the junk device; buildEcho sees the target
      if (prop === 'epoch') return k <= 2 ? 1 : target.epoch; // the junk device's head is 0, so epoch 1 passes the head check
      if (prop === 'prevHash') return k <= 1 ? GENESIS_HASH : target.prevHash;
      if (prop === 'stateHash') return target.stateHash;
      return fields[prop];
    },
  });
}

/** 6: the Byzantine proposer of (DEV, 1) harvests honest echoes for TWO values via double-fetch proposals, then splits honest replicas with two certificates. */
export function doubleFetchOracle(flip: boolean) {
  const { c, byz, honest } = setup(91, 'proposer');
  const [h1, h2, h3] = honest as [string, string, string];
  const sk = c.keys.get(byz)!.secretKey;
  const slot = { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH };
  const pA = buildProposal(fast, sk, { ...slot, proposer: byz, state: { bolt: 'locked' } });
  const pB = buildProposal(fast, sk, { ...slot, proposer: byz, state: { bolt: 'UNLOCKED' } });
  const harvested = new Map<string, EchoMsg>();
  c.net.tamper = (env) => {
    if (env.msg.kind === 'echo') harvested.set(`${env.msg.voter}|${env.msg.stateHash}`, env.msg);
    return null; // the network adversary captures and drops everything; nothing else needs delivering
  };
  let j = 0;
  for (const h of [h1, h2]) for (const p of [pA, pB]) c.replicas.get(h)!.receive(byz, doubleFetchProposal(pA, { deviceId: DEV, epoch: 1, prevHash: GENESIS_HASH, stateHash: p.stateHash }, `junk-${j++}`, flip));
  c.net.run();
  const valuesSignedBy = (h: string) => [pA, pB].filter((p) => harvested.has(`${h}|${p.stateHash}`)).length;
  const signedPerHonest = { [h1]: valuesSignedBy(h1), [h2]: valuesSignedBy(h2) };
  const harvestedBoth = valuesSignedBy(h1) === 2 && valuesSignedBy(h2) === 2;
  if (!flip || !harvestedBoth) return { signedPerHonest, harvestedBoth, split: false, proofAgainstHonest: false };
  const certFor = (p: ProposeMsg): CommitMsg => ({
    kind: 'commit',
    proposal: p,
    echoes: [buildEcho(fast, sk, { ...slot, stateHash: p.stateHash, voter: byz }), harvested.get(`${h1}|${p.stateHash}`)!, harvested.get(`${h2}|${p.stateHash}`)!].map((e) => ({ voter: e.voter, sig: e.sig })),
  });
  const certA = certFor(pA), certB = certFor(pB);
  assert.ok(verifyCertificate(membership(c), certA) && verifyCertificate(membership(c), certB), 'setup: both conflicting certificates verify offline (q = 3 distinct signers each)');
  const proofAgainstHonest = verifyEvidence(membership(c), { kind: 'voter-equivocation', a: harvested.get(`${h1}|${pA.stateHash}`)!, b: harvested.get(`${h1}|${pB.stateHash}`)! });
  c.replicas.get(h3)!.receive(byz, certA);
  c.replicas.get(h1)!.receive(byz, certB);
  const a = c.replicas.get(h3)!.committedAt(DEV, 1), b = c.replicas.get(h1)!.committedAt(DEV, 1);
  assert.ok(a && b, 'setup: both honest replicas committed epoch 1');
  return { signedPerHonest, harvestedBoth, split: a.stateHash !== b.stateHash, proofAgainstHonest, committed: { [h3]: a.state, [h1]: b.state } };
}

/**
 * 6b: no key at all. A COMMIT whose `proposal` getter returns a replayed valid certificate's proposal for the two
 * reads verifyCertificate makes, and an attacker-written proposal for the read apply() makes afterwards. The valid
 * certificate can be for any device and any epoch (here: another device). With `flip` off the getter is honest.
 */
export function getterCommit(flip: boolean) {
  const c = cluster(4, fast, { seed: 92 });
  const [valid] = honestCertificateChain(c, 'some-other-device', 1);
  const r = c.replicas.get('r1')!;
  const head = r.head(DEV);
  const forged = { bolt: 'UNLOCKED' };
  const evil: ProposeMsg = { kind: 'propose', chain: c.chain, deviceId: DEV, epoch: head.epoch + 1, view: 0, prevHash: head.stateHash, stateHash: stateHashOf(forged), proposer: 'nobody', state: forged, sig: '' };
  let reads = 0;
  const msg = {
    kind: 'commit',
    echoes: valid!.echoes,
    get proposal() {
      reads++;
      return flip && reads > 2 ? evil : valid!.proposal;
    },
  } as unknown as CommitMsg;
  let thrown: string | undefined;
  try {
    r.receive('peer', msg);
  } catch (e) {
    thrown = String(e);
  }
  return { committedOnDev: r.log(DEV).length, stateOnDev: r.committedAt(DEV, 1)?.state, committedOnOtherDevice: r.log('some-other-device').length, thrown };
}

// ------------------------------------------------------------------------------------------------- BREAK 7

/** Certificates exactly as an honest quorum produces them (same build functions; first q voters sorted, as tryCommit does). */
export function honestCertificateChain(c: Cluster, deviceId: string, epochs: number, fork?: { atEpoch: number; prevHash: string }): CommitMsg[] {
  const out: CommitMsg[] = [];
  const voters = [...c.ids].sort().slice(0, quorumSize(c.ids.length));
  let prev = GENESIS_HASH;
  for (let e = 1; e <= epochs; e++) {
    if (fork && fork.atEpoch === e) prev = fork.prevHash;
    const proposer = c.proposerFor(deviceId, e);
    const p = buildProposal(fast, c.keys.get(proposer)!.secretKey, { chain: c.chain, deviceId, epoch: e, view: 0, prevHash: prev, proposer, state: { e, fork: fork?.atEpoch === e } });
    const echoes = voters.map((v) => ({ voter: v, sig: buildEcho(fast, c.keys.get(v)!.secretKey, { chain: c.chain, deviceId, epoch: e, view: 0, prevHash: prev, stateHash: p.stateHash, voter: v }).sig }));
    out.push({ kind: 'commit', proposal: p, echoes });
    prev = p.stateHash;
  }
  return out;
}

/** 7: an empty replica (no persistence, e.g. after a restart) is fed its cluster's own valid certificates. */
export function restoreFromCertificates(order: 'newest-first' | 'oldest-first', N: number) {
  const c = cluster(4, fast, { seed: 7 });
  const certs = honestCertificateChain(c, DEV, N);
  const r = c.replicas.get('r3')!;
  let thrown: string | undefined;
  try {
    if (order === 'newest-first') for (let i = N - 1; i >= 0; i--) r.receive('archive', certs[i]!);
    else for (const cert of certs) r.receive('archive', cert);
  } catch (e) {
    thrown = `${(e as Error).constructor.name}: ${(e as Error).message}`;
  }
  return { thrown, head: r.head(DEV).epoch };
}

/**
 * 7b: the second recursion path (apply -> echoStoredNext -> echoFor -> onEcho -> tryCommit -> apply). An empty replica
 * is fed a recorded message log (proposals plus the echoes of two other members per epoch, as in a live n=4 run where
 * its own echo completes each quorum). Its own historical proposals are in the log, signed before the restart.
 */
export function restoreFromMessageLog(order: 'newest-first' | 'oldest-first', N: number) {
  const c = cluster(4, fast, { seed: 8 });
  const r = c.replicas.get('r3')!;
  const voters = c.ids.filter((x) => x !== 'r3').sort().slice(0, quorumSize(4) - 1);
  const perEpoch: BftMessage[][] = [];
  let prev = GENESIS_HASH;
  for (let e = 1; e <= N; e++) {
    const proposer = c.proposerFor(DEV, e);
    const p = buildProposal(fast, c.keys.get(proposer)!.secretKey, { chain: c.chain, deviceId: DEV, epoch: e, view: 0, prevHash: prev, proposer, state: { e } });
    perEpoch.push([p, ...voters.map((v) => buildEcho(fast, c.keys.get(v)!.secretKey, { chain: c.chain, deviceId: DEV, epoch: e, view: 0, prevHash: prev, stateHash: p.stateHash, voter: v }))]);
    prev = p.stateHash;
  }
  let thrown: string | undefined;
  try {
    const epochs = order === 'newest-first' ? [...perEpoch].reverse() : perEpoch;
    for (const msgs of epochs) for (const m of msgs) r.receive('log', m);
  } catch (e) {
    thrown = `${(e as Error).constructor.name}: ${(e as Error).message}`;
  }
  return { thrown, head: r.head(DEV).epoch };
}

// ------------------------------------------------------------------------------------------------- BREAK 8

/** 8a: two signed proposals for one slot; they differ only in prevHash (or, as the control, in stateHash). */
export function prevHashOnlyEquivocation(differInStateHashToo: boolean) {
  const { c, byz, honest } = setup(101, 'proposer');
  const sk = c.keys.get(byz)!.secretKey;
  const p1 = buildProposal(fast, sk, { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: 'a'.repeat(64), proposer: byz, state: { bolt: 'locked' } });
  const p2 = buildProposal(fast, sk, { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, proposer: byz, state: differInStateHashToo ? { bolt: 'UNLOCKED' } : { bolt: 'locked' } });
  const r = c.replicas.get(honest[0]!)!;
  r.receive(byz, p1);
  r.receive(byz, p2);
  assert.ok(verifyEvidence(membership(c), { kind: 'proposer-equivocation', a: p1, b: p2 }), 'setup: the pair is a valid transferable proof');
  return r.evidence.some((e) => e.kind === 'proposer-equivocation');
}

/** 8b (outside the fault bound by construction: every key signs): a certificate for epoch 2 that extends a different epoch-1 value. */
export function forkEvidence() {
  const c = cluster(4, fast, { seed: 111 });
  const [ours] = honestCertificateChain(c, DEV, 1);
  const fork = honestCertificateChain(c, DEV, 2, { atEpoch: 2, prevHash: 'b'.repeat(64) })[1]!;
  const r = c.replicas.get('r0')!;
  r.receive('net', ours!);
  r.receive('net', fork);
  // kind-agnostic: every evidence item the replica records must verify offline (recording none is also acceptable)
  return { recorded: r.evidence.length, verifying: r.evidence.filter((e) => verifyEvidence(membership(c), e)).length, kinds: r.evidence.map((e) => e.kind) };
}
