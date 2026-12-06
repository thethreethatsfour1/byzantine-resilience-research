/**
 * Signed-echo agreement with transferable commit certificates, for a replicated
 * per-device state registry with static membership.
 *
 * Per slot (deviceId, epoch, view) a deterministic DESIGNATED proposer signs a PROPOSE binding
 * (chain, deviceId, epoch, view, prevHash, stateHash). Every replica signs at most ONE ECHO per
 * slot (the echo lock), and only for the designated proposer's proposal that extends the
 * replica's own committed head (epoch = head + 1, prevHash = head hash). A value commits when a
 * replica holds q matching echoes, q = floor((n + f) / 2) + 1 with f = floor((n - 1) / 3).
 * The committing replica gossips a COMMIT certificate (the proposal + q echo signatures) that any
 * holder of the member keys can verify offline (`verifyCertificate`).
 *
 * SAFETY (proved in the README, checked by the property tests): any two q-quorums intersect in
 * at least 2q - n > f replicas, so at least one honest replica would have had to echo two values
 * for one slot. Hence at most one value commits per (deviceId, epoch), and every honest replica's
 * per-device log is a prefix of one hash-linked chain. This holds for ANY n with at most f
 * Byzantine replicas and an asynchronous network that may reorder, duplicate or drop messages.
 *
 * NOT PROVIDED (honest limits): liveness under a faulty proposer (there is no view change, so an
 * equivocating or silent proposer can stall a slot; view is fixed at 0), real networking, dynamic
 * membership, persistence/WAL, and resource bounds against message flooding.
 *
 * Signatures are domain-separated by a type tag and the chain id, so a PROPOSE signature can never
 * be replayed as an ECHO, an echo cannot be relabelled to another value, voter, slot or chain, and
 * misbehaviour (two conflicting signed proposals or echoes for one slot) yields a transferable
 * proof (`verifyEvidence`).
 */
import { canonicalJson, fromHex, sha256Hex, toHex, utf8 } from './canonical.ts';
import type { SignatureScheme } from './scheme.ts';

export const GENESIS_HASH = '0'.repeat(64);

export interface ProposeMsg {
  kind: 'propose';
  chain: string;
  deviceId: string;
  epoch: number;
  view: number;
  prevHash: string;
  stateHash: string;
  proposer: string;
  state: unknown;
  sig: string;
}
export interface EchoMsg {
  kind: 'echo';
  chain: string;
  deviceId: string;
  epoch: number;
  view: number;
  prevHash: string;
  stateHash: string;
  voter: string;
  sig: string;
}
export interface CommitMsg {
  kind: 'commit';
  proposal: ProposeMsg;
  echoes: { voter: string; sig: string }[];
}
export type BftMessage = ProposeMsg | EchoMsg | CommitMsg;

export interface Committed {
  deviceId: string;
  epoch: number;
  prevHash: string;
  stateHash: string;
  state: unknown;
}

export type Evidence =
  | { kind: 'proposer-equivocation'; a: ProposeMsg; b: ProposeMsg }
  | { kind: 'voter-equivocation'; a: EchoMsg; b: EchoMsg }
  | { kind: 'conflicting-certificate'; committed: Committed; certificate: CommitMsg };

export function faultBound(n: number): number {
  if (!Number.isInteger(n) || n < 1) throw new RangeError('n must be a positive integer');
  return Math.floor((n - 1) / 3);
}

/** Smallest quorum whose pairwise intersections exceed f: q = floor((n + f) / 2) + 1. */
export function quorumSize(n: number): number {
  return Math.floor((n + faultBound(n)) / 2) + 1;
}

const proposeBody = (p: Omit<ProposeMsg, 'kind' | 'state' | 'sig'>): Uint8Array =>
  utf8(canonicalJson({ t: 'bft/propose/v2', chain: p.chain, deviceId: p.deviceId, epoch: p.epoch, view: p.view, prevHash: p.prevHash, stateHash: p.stateHash, proposer: p.proposer }));

const echoBody = (e: Omit<EchoMsg, 'kind' | 'sig'>): Uint8Array =>
  utf8(canonicalJson({ t: 'bft/echo/v2', chain: e.chain, deviceId: e.deviceId, epoch: e.epoch, view: e.view, prevHash: e.prevHash, stateHash: e.stateHash, voter: e.voter }));

export const stateHashOf = (state: unknown): string => sha256Hex(canonicalJson(state));

/** Build and sign a PROPOSE (used by honest replicas, and by tests/adversaries to craft messages). */
export function buildProposal(
  scheme: SignatureScheme,
  secretKey: Uint8Array,
  b: { chain: string; deviceId: string; epoch: number; view: number; prevHash: string; proposer: string; state: unknown },
): ProposeMsg {
  const body = { chain: b.chain, deviceId: b.deviceId, epoch: b.epoch, view: b.view, prevHash: b.prevHash, stateHash: stateHashOf(b.state), proposer: b.proposer };
  return { kind: 'propose', ...body, state: b.state, sig: toHex(scheme.sign(proposeBody(body), secretKey)) };
}

/** Build and sign an ECHO. */
export function buildEcho(
  scheme: SignatureScheme,
  secretKey: Uint8Array,
  b: { chain: string; deviceId: string; epoch: number; view: number; prevHash: string; stateHash: string; voter: string },
): EchoMsg {
  const body = { chain: b.chain, deviceId: b.deviceId, epoch: b.epoch, view: b.view, prevHash: b.prevHash, stateHash: b.stateHash, voter: b.voter };
  return { kind: 'echo', ...body, sig: toHex(scheme.sign(echoBody(body), secretKey)) };
}

const slotKey = (deviceId: string, epoch: number, view: number): string => canonicalJson([deviceId, epoch, view]);

const isHash = (h: unknown): h is string => typeof h === 'string' && /^[0-9a-f]{64}$/.test(h);
const isNat = (x: unknown): x is number => typeof x === 'number' && Number.isSafeInteger(x) && x >= 0;
const isStr = (x: unknown): x is string => typeof x === 'string' && x.length > 0 && x.length <= 256;

/** Deterministic proposer for a slot: members sorted by id, rotated by a hash of the device id. */
export function designatedProposer(memberIds: readonly string[], chain: string, deviceId: string, epoch: number, view: number): string {
  const sorted = [...memberIds].sort();
  const offset = parseInt(sha256Hex(canonicalJson([chain, deviceId])).slice(0, 8), 16);
  return sorted[(offset + epoch + view) % sorted.length] as string;
}

export interface Membership {
  chain: string;
  members: ReadonlyMap<string, Uint8Array>; // id -> public key
  scheme: SignatureScheme;
}

function checkProposal(m: Membership, p: unknown): p is ProposeMsg {
  if (typeof p !== 'object' || p === null) return false;
  const q = p as Partial<ProposeMsg>;
  if (q.kind !== 'propose' || q.chain !== m.chain || !isStr(q.deviceId) || !isNat(q.epoch) || q.epoch < 1 || q.view !== 0) return false;
  if (!isHash(q.prevHash) || !isHash(q.stateHash) || !isStr(q.proposer) || typeof q.sig !== 'string') return false;
  const pub = m.members.get(q.proposer);
  if (!pub) return false;
  if (q.proposer !== designatedProposer([...m.members.keys()], m.chain, q.deviceId, q.epoch, q.view)) return false;
  let h: string;
  try {
    h = stateHashOf(q.state);
  } catch {
    return false;
  }
  if (h !== q.stateHash) return false;
  try {
    return m.scheme.verify(fromHex(q.sig), proposeBody(q as ProposeMsg), pub);
  } catch {
    return false;
  }
}

function checkEcho(m: Membership, e: unknown): e is EchoMsg {
  if (typeof e !== 'object' || e === null) return false;
  const q = e as Partial<EchoMsg>;
  if (q.kind !== 'echo' || q.chain !== m.chain || !isStr(q.deviceId) || !isNat(q.epoch) || q.epoch < 1 || q.view !== 0) return false;
  if (!isHash(q.prevHash) || !isHash(q.stateHash) || !isStr(q.voter) || typeof q.sig !== 'string') return false;
  const pub = m.members.get(q.voter);
  if (!pub) return false;
  try {
    return m.scheme.verify(fromHex(q.sig), echoBody(q as EchoMsg), pub);
  } catch {
    return false;
  }
}

/**
 * Offline certificate check: a valid designated-proposer PROPOSE plus at least q echo signatures
 * from DISTINCT members over exactly that proposal's slot, prevHash and stateHash. Invalid or
 * duplicate echo entries are ignored, never counted. Returns the distinct valid voters, or null.
 */
export function verifyCertificate(m: Membership, cert: unknown): string[] | null {
  if (typeof cert !== 'object' || cert === null) return null;
  const c = cert as Partial<CommitMsg>;
  if (c.kind !== 'commit' || !checkProposal(m, c.proposal) || !Array.isArray(c.echoes)) return null;
  const p = c.proposal;
  const voters = new Set<string>();
  for (const e of c.echoes) {
    if (typeof e !== 'object' || e === null || voters.has(e.voter)) continue;
    const echo: EchoMsg = { kind: 'echo', chain: p.chain, deviceId: p.deviceId, epoch: p.epoch, view: p.view, prevHash: p.prevHash, stateHash: p.stateHash, voter: e.voter, sig: e.sig };
    if (checkEcho(m, echo)) voters.add(e.voter);
  }
  return voters.size >= quorumSize(m.members.size) ? [...voters].sort() : null;
}

/** Offline misbehaviour-proof check: two valid signatures by one member for one slot, different values. */
export function verifyEvidence(m: Membership, ev: Evidence): boolean {
  if (ev.kind === 'proposer-equivocation') {
    const { a, b } = ev;
    return checkProposal(m, a) && checkProposal(m, b) && a.proposer === b.proposer && a.deviceId === b.deviceId && a.epoch === b.epoch && a.view === b.view && (a.stateHash !== b.stateHash || a.prevHash !== b.prevHash);
  }
  if (ev.kind === 'voter-equivocation') {
    const { a, b } = ev;
    return checkEcho(m, a) && checkEcho(m, b) && a.voter === b.voter && a.deviceId === b.deviceId && a.epoch === b.epoch && a.view === b.view && (a.stateHash !== b.stateHash || a.prevHash !== b.prevHash);
  }
  return verifyCertificate(m, ev.certificate) !== null && ev.committed.epoch === ev.certificate.proposal.epoch && ev.committed.stateHash !== ev.certificate.proposal.stateHash;
}

export interface ReplicaConfig extends Membership {
  id: string;
  secretKey: Uint8Array;
  /** Transport: '*' broadcasts to every other member. */
  send: (to: string, msg: BftMessage) => void;
}

export class Replica {
  readonly id: string;
  private readonly cfg: ReplicaConfig;
  private readonly n: number;
  readonly q: number;
  private readonly heads = new Map<string, { epoch: number; stateHash: string }>();
  private readonly logs = new Map<string, Committed[]>();
  private readonly echoLock = new Map<string, string>(); // slot -> stateHash this replica echoed
  private readonly proposals = new Map<string, Map<string, ProposeMsg>>(); // slot -> stateHash -> proposal
  private readonly tallies = new Map<string, Map<string, EchoMsg>>(); // slot|stateHash -> voter -> echo
  private readonly firstEchoBy = new Map<string, EchoMsg>(); // slot|voter -> first valid echo
  private readonly buffered = new Map<string, CommitMsg>(); // deviceId|epoch -> certificate ahead of head
  private readonly gossiped = new Set<string>();
  private readonly evidenceKeys = new Set<string>();
  readonly evidence: Evidence[] = [];
  readonly rejected: Record<string, number> = {};

  constructor(cfg: ReplicaConfig) {
    if (!cfg.members.has(cfg.id)) throw new RangeError('replica id must be a member');
    this.cfg = cfg;
    this.id = cfg.id;
    this.n = cfg.members.size;
    this.q = quorumSize(this.n);
  }

  head(deviceId: string): { epoch: number; stateHash: string } {
    return this.heads.get(deviceId) ?? { epoch: 0, stateHash: GENESIS_HASH };
  }

  log(deviceId: string): readonly Committed[] {
    return this.logs.get(deviceId) ?? [];
  }

  committedAt(deviceId: string, epoch: number): Committed | undefined {
    return this.log(deviceId)[epoch - 1];
  }

  isDesignatedProposer(deviceId: string): boolean {
    const e = this.head(deviceId).epoch + 1;
    return designatedProposer([...this.cfg.members.keys()], this.cfg.chain, deviceId, e, 0) === this.id;
  }

  /** Propose the next state for a device. Only the designated proposer for that slot may. */
  propose(deviceId: string, state: unknown): ProposeMsg {
    if (!this.isDesignatedProposer(deviceId)) throw new Error(`${this.id} is not the designated proposer for ${deviceId}`);
    const h = this.head(deviceId);
    const msg = buildProposal(this.cfg.scheme, this.cfg.secretKey, { chain: this.cfg.chain, deviceId, epoch: h.epoch + 1, view: 0, prevHash: h.stateHash, proposer: this.id, state });
    this.cfg.send('*', msg);
    this.onPropose(msg);
    return msg;
  }

  receive(_from: string, msg: BftMessage): void {
    // `_from` is the transport sender and is deliberately NOT trusted: identity comes only from signatures.
    switch (msg?.kind) {
      case 'propose':
        return this.onPropose(msg);
      case 'echo':
        return this.onEcho(msg);
      case 'commit':
        return this.onCommit(msg);
      default:
        this.reject('unknown-kind');
    }
  }

  private reject(reason: string): void {
    this.rejected[reason] = (this.rejected[reason] ?? 0) + 1;
  }

  private addEvidence(key: string, ev: Evidence): void {
    if (this.evidenceKeys.has(key)) return;
    this.evidenceKeys.add(key);
    this.evidence.push(ev);
  }

  private onPropose(p: ProposeMsg): void {
    if (!checkProposal(this.cfg, p)) return this.reject('invalid-proposal');
    const slot = slotKey(p.deviceId, p.epoch, p.view);
    let bySlot = this.proposals.get(slot);
    if (!bySlot) this.proposals.set(slot, (bySlot = new Map()));
    if (!bySlot.has(p.stateHash)) {
      const other = [...bySlot.values()].find((x) => x.stateHash !== p.stateHash || x.prevHash !== p.prevHash);
      if (other) this.addEvidence(`P${slot}`, { kind: 'proposer-equivocation', a: other, b: p });
      if (bySlot.size < 2) bySlot.set(p.stateHash, p); // keep the first and one conflicting copy
    }
    const h = this.head(p.deviceId);
    if (p.epoch === h.epoch + 1 && p.prevHash === h.stateHash) this.echoFor(p, slot);
    this.tryCommit(slot, p.stateHash);
  }

  /** Sign this replica's single echo for a slot (the echo lock makes a second call a no-op). */
  private echoFor(p: ProposeMsg, slot: string): void {
    if (this.echoLock.has(slot)) return;
    this.echoLock.set(slot, p.stateHash);
    const echo = buildEcho(this.cfg.scheme, this.cfg.secretKey, { chain: p.chain, deviceId: p.deviceId, epoch: p.epoch, view: p.view, prevHash: p.prevHash, stateHash: p.stateHash, voter: this.id });
    this.cfg.send('*', echo);
    this.onEcho(echo);
  }

  /** After the head advances, echo a stored proposal for the next slot that extends the new head. */
  private echoStoredNext(deviceId: string): void {
    const h = this.head(deviceId);
    const slot = slotKey(deviceId, h.epoch + 1, 0);
    if (this.echoLock.has(slot)) return;
    const p = [...(this.proposals.get(slot)?.values() ?? [])].find((x) => x.prevHash === h.stateHash);
    if (!p) return;
    this.echoFor(p, slot);
    this.tryCommit(slot, p.stateHash);
  }

  private onEcho(e: EchoMsg): void {
    if (!checkEcho(this.cfg, e)) return this.reject('invalid-echo');
    const slot = slotKey(e.deviceId, e.epoch, e.view);
    const voterKey = `${slot}|${e.voter}`;
    const first = this.firstEchoBy.get(voterKey);
    if (first) {
      if (first.stateHash !== e.stateHash || first.prevHash !== e.prevHash) this.addEvidence(`V${voterKey}`, { kind: 'voter-equivocation', a: first, b: e });
      return; // duplicates and second votes are never counted
    }
    this.firstEchoBy.set(voterKey, e);
    const tk = `${slot}|${e.stateHash}|${e.prevHash}`;
    let tally = this.tallies.get(tk);
    if (!tally) this.tallies.set(tk, (tally = new Map()));
    tally.set(e.voter, e);
    this.tryCommit(slot, e.stateHash);
  }

  private tryCommit(slot: string, stateHash: string): void {
    const p = this.proposals.get(slot)?.get(stateHash);
    if (!p) return;
    const tally = this.tallies.get(`${slot}|${stateHash}|${p.prevHash}`);
    if (!tally || tally.size < this.q) return;
    const echoes = [...tally.values()].sort((a, b) => (a.voter < b.voter ? -1 : 1)).slice(0, this.q).map((e) => ({ voter: e.voter, sig: e.sig }));
    this.apply({ kind: 'commit', proposal: p, echoes });
  }

  private onCommit(c: CommitMsg): void {
    if (verifyCertificate(this.cfg, c) === null) return this.reject('invalid-certificate');
    this.apply(c);
  }

  /** Apply a VERIFIED certificate: commit, ignore as duplicate, buffer, or record a conflict. */
  private apply(c: CommitMsg): void {
    const p = c.proposal;
    const h = this.head(p.deviceId);
    if (p.epoch <= h.epoch) {
      const mine = this.committedAt(p.deviceId, p.epoch);
      if (mine && (mine.stateHash !== p.stateHash || mine.prevHash !== p.prevHash)) {
        this.addEvidence(`C${p.deviceId}|${p.epoch}|${p.stateHash}`, { kind: 'conflicting-certificate', committed: mine, certificate: c });
      }
      return;
    }
    if (p.epoch > h.epoch + 1) {
      this.buffered.set(`${p.deviceId}|${p.epoch}`, c);
      return;
    }
    if (p.prevHash !== h.stateHash) {
      // A quorum certificate that extends a different predecessor: impossible with <= f faults.
      const mine = this.committedAt(p.deviceId, h.epoch);
      if (mine) this.addEvidence(`F${p.deviceId}|${p.epoch}`, { kind: 'conflicting-certificate', committed: mine, certificate: c });
      return;
    }
    const entry: Committed = { deviceId: p.deviceId, epoch: p.epoch, prevHash: p.prevHash, stateHash: p.stateHash, state: p.state };
    this.heads.set(p.deviceId, { epoch: p.epoch, stateHash: p.stateHash });
    let log = this.logs.get(p.deviceId);
    if (!log) this.logs.set(p.deviceId, (log = []));
    log.push(entry);
    const gk = `${p.deviceId}|${p.epoch}`;
    if (!this.gossiped.has(gk)) {
      this.gossiped.add(gk);
      this.cfg.send('*', c);
    }
    const next = this.buffered.get(`${p.deviceId}|${p.epoch + 1}`);
    if (next) {
      this.buffered.delete(`${p.deviceId}|${p.epoch + 1}`);
      this.apply(next);
    } else {
      this.echoStoredNext(p.deviceId);
    }
  }
}
