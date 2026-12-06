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
 * SAFETY (sketched in the README, checked by the property tests): any two q-quorums intersect in
 * at least 2q - n > f replicas, so at least one honest replica would have had to echo two values
 * for one slot. Hence at most one value commits per (deviceId, epoch), and every honest replica's
 * per-device log is a prefix of one hash-linked chain. This holds for ANY n with at most f
 * Byzantine replicas and an asynchronous network that may reorder, duplicate, drop or tamper with
 * messages, and whether the transport delivers copies or shared references.
 *
 * INPUT AND OUTPUT HARDENING (added after an independent adversarial review, 2026-12-06, and tightened
 * after a second adversarial round the same day): every inbound message is NORMALISED at the boundary
 * before any logic sees it. Each property of the message is read AT MOST ONCE (a read-counting Proxy
 * test enforces this, including `kind` and array lengths), only the known fields survive, and `state`
 * is re-built from its canonical JSON with depth <= 64 and the 64 KB budget enforced WHILE encoding,
 * so -0, array side-properties, getters, later mutation of the sender's object and Proxies (refused
 * inside `state`; their traps could claim millions of keys for O(1) attacker memory) cannot reach
 * stored state or buy unbounded work. Every outbound message is a fresh copy; stored objects,
 * including recorded evidence, are deep-frozen; accessors return frozen objects or copies; and the
 * membership and secret key are copied at construction, so neither a listener holding a gossiped
 * object nor a later edit of the caller's config reaches this replica's state. Certificates are stored
 * and re-gossiped with exactly q valid echoes (attacker padding is dropped). `receive()` never throws.
 * Catch-up is iterative. Under by-reference delivery the sender runs code inside our call (getters,
 * Proxy traps), so availability against a co-resident party is NOT claimed; safety and no-throw are.
 *
 * EXTERNAL VALIDITY (optional): agreement is not validity. Without a predicate, a Byzantine
 * designated proposer can get ANY well-formed state certified on its slots. With
 * `validateState`, an honest replica echoes only states the predicate accepts, so with q - f >= 1
 * honest echoers in every certificate, every committed state passed at least one honest replica's
 * predicate (validated Byzantine agreement, Cachin, Kursawe, Petzold & Shoup 2001).
 *
 * NOT PROVIDED (honest limits): liveness under a faulty proposer (no view change; view is fixed
 * at 0), real networking, dynamic membership, persistence (so the echo lock and the proposal lock
 * do not survive a restart, exactly as in PBFT without its log), and resource bounds against
 * message flooding.
 *
 * Signatures are domain-separated by a type tag and the chain id. Misbehaviour yields transferable
 * proofs that `verifyEvidence` checks offline, and every proof carries two independently
 * verifiable signed artefacts, so no proof can be fabricated against an honest member.
 */
import { MAX_CANONICAL_DEPTH, canonicalJson, fromHex, sha256Hex, toHex, utf8 } from './canonical.ts';
import type { SignatureScheme } from './scheme.ts';

export const GENESIS_HASH = '0'.repeat(64);
/** Largest accepted canonical encoding of a proposed state, in characters. */
export const MAX_STATE_CHARS = 65_536;
const MAX_SIG_HEX = 16_384; // ML-DSA-87 signatures are 4,627 bytes = 9,254 hex chars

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

/**
 * Transferable misbehaviour proofs. Each one carries two signed artefacts that verify on their
 * own, so a proof cannot be manufactured against a member who followed the protocol.
 *  - proposer-equivocation: two valid PROPOSEs by the designated proposer for one slot that differ
 *  - voter-equivocation: two valid ECHOs by one member for one slot that differ
 *  - conflicting-certificates: two valid certificates for one slot that differ (only possible if
 *    more than f members equivocated; the intersection of the two voter sets names them)
 *  - fork: a valid certificate for epoch e, and a valid certificate for epoch e+1 whose prevHash is
 *    not the first one's stateHash (also only possible beyond f faults)
 */
export type Evidence =
  | { kind: 'proposer-equivocation'; a: ProposeMsg; b: ProposeMsg }
  | { kind: 'voter-equivocation'; a: EchoMsg; b: EchoMsg }
  | { kind: 'conflicting-certificates'; a: CommitMsg; b: CommitMsg }
  | { kind: 'fork'; a: CommitMsg; b: CommitMsg };

/** True for the evidence kinds that can only exist if the fault bound f was exceeded. */
export const isSafetyViolation = (e: Evidence): boolean => {
  try {
    const k = e.kind; // read once
    return k === 'conflicting-certificates' || k === 'fork';
  } catch {
    return false;
  }
};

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

const slotKey = (deviceId: string, epoch: number, view: number): string => canonicalJson([deviceId, epoch, view]);
const devEpoch = (deviceId: string, epoch: number): string => canonicalJson([deviceId, epoch]);

const isHash = (h: unknown): h is string => typeof h === 'string' && /^[0-9a-f]{64}$/.test(h);
const isNat = (x: unknown): x is number => typeof x === 'number' && Number.isSafeInteger(x) && x >= 0;
const isStr = (x: unknown): x is string => typeof x === 'string' && x.length > 0 && x.length <= 256;
const isSig = (x: unknown): x is string => typeof x === 'string' && x.length > 0 && x.length <= MAX_SIG_HEX && x.length % 2 === 0 && /^[0-9a-f]*$/.test(x);

/** Canonical, bounded, detached copy of a state value, or null if it is not acceptable. */
function normaliseState(state: unknown): { canon: string; value: unknown } | null {
  let canon: string;
  try {
    canon = canonicalJson(state, MAX_CANONICAL_DEPTH, MAX_STATE_CHARS); // stops as soon as the budget is exceeded
  } catch {
    return null;
  }
  return { canon, value: JSON.parse(canon) };
}

function deepFreeze<T>(v: T, seen: Set<object> = new Set()): T {
  // recurse even into already-frozen objects: a shallow-frozen parent must not hide a mutable child
  if (typeof v === 'object' && v !== null && !seen.has(v)) {
    seen.add(v);
    Object.freeze(v);
    for (const k of Object.keys(v as object)) deepFreeze((v as Record<string, unknown>)[k], seen);
  }
  return v;
}

/** Proposal fields of an object whose `kind` the caller has ALREADY read: every other field read exactly once. */
function proposalFields(r: Record<string, unknown>): ProposeMsg | null {
  try {
    const [chain, deviceId, epoch, view, prevHash, stateHash, proposer, sig, state] =
      [r.chain, r.deviceId, r.epoch, r.view, r.prevHash, r.stateHash, r.proposer, r.sig, r.state];
    if (!isStr(chain) || !isStr(deviceId) || !isNat(epoch) || epoch < 1 || view !== 0) return null;
    if (!isHash(prevHash) || !isHash(stateHash) || !isStr(proposer) || !isSig(sig)) return null;
    const st = normaliseState(state);
    if (!st) return null;
    return { kind: 'propose', chain, deviceId, epoch, view, prevHash, stateHash, proposer, state: st.value, sig };
  } catch {
    return null;
  }
}

function echoFields(r: Record<string, unknown>): EchoMsg | null {
  try {
    const [chain, deviceId, epoch, view, prevHash, stateHash, voter, sig] =
      [r.chain, r.deviceId, r.epoch, r.view, r.prevHash, r.stateHash, r.voter, r.sig];
    if (!isStr(chain) || !isStr(deviceId) || !isNat(epoch) || epoch < 1 || view !== 0) return null;
    if (!isHash(prevHash) || !isHash(stateHash) || !isStr(voter) || !isSig(sig)) return null;
    return { kind: 'echo', chain, deviceId, epoch, view, prevHash, stateHash, voter, sig };
  } catch {
    return null;
  }
}

function commitFields(r: Record<string, unknown>, maxEchoes: number): CommitMsg | null {
  try {
    const [proposal, echoes] = [r.proposal, r.echoes];
    if (!Array.isArray(echoes)) return null;
    const len: unknown = echoes.length; // read ONCE: a Proxy must not report a small length to the cap and a huge one to the loop
    if (typeof len !== 'number' || !Number.isSafeInteger(len) || len < 0 || len > maxEchoes) return null;
    const p = normaliseProposal(proposal);
    if (!p) return null;
    const list: { voter: string; sig: string }[] = [];
    for (let i = 0; i < len; i++) {
      const e = echoes[i] as Record<string, unknown> | null;
      if (typeof e !== 'object' || e === null) continue;
      const [voter, sig] = [e.voter, e.sig];
      if (isStr(voter) && isSig(sig)) list.push({ voter, sig });
    }
    return { kind: 'commit', proposal: p, echoes: list };
  } catch {
    return null;
  }
}

/** Read `kind` once; null unless it equals `want`. */
function kindIs(raw: unknown, want: string): Record<string, unknown> | null {
  try {
    if (typeof raw !== 'object' || raw === null) return null;
    const r = raw as Record<string, unknown>;
    return r.kind === want ? r : null;
  } catch {
    return null;
  }
}

/** Read every field once, keep only known fields, re-build `state`. Null if the shape is wrong. */
export function normaliseProposal(raw: unknown): ProposeMsg | null {
  const r = kindIs(raw, 'propose');
  return r ? proposalFields(r) : null;
}

export function normaliseEcho(raw: unknown): EchoMsg | null {
  const r = kindIs(raw, 'echo');
  return r ? echoFields(r) : null;
}

export function normaliseCommit(raw: unknown, maxEchoes = 1024): CommitMsg | null {
  const r = kindIs(raw, 'commit');
  return r ? commitFields(r, maxEchoes) : null;
}

/** Deterministic proposer for a slot: members sorted by id, rotated by a hash of the device id. */
export function designatedProposer(memberIds: readonly string[], chain: string, deviceId: string, epoch: number, view: number): string {
  const sorted = [...memberIds].sort();
  const offset = parseInt(sha256Hex(canonicalJson([chain, deviceId])).slice(0, 8), 16);
  return sorted[(offset + epoch + view) % sorted.length] as string;
}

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

export interface Membership {
  chain: string;
  members: ReadonlyMap<string, Uint8Array>; // id -> public key
  scheme: SignatureScheme;
}

/** Semantic + signature check of an ALREADY NORMALISED proposal. */
function proposalValid(m: Membership, p: ProposeMsg): boolean {
  if (p.chain !== m.chain) return false;
  const pub = m.members.get(p.proposer);
  if (!pub) return false;
  if (p.proposer !== designatedProposer([...m.members.keys()], m.chain, p.deviceId, p.epoch, p.view)) return false;
  if (stateHashOf(p.state) !== p.stateHash) return false;
  try {
    return m.scheme.verify(fromHex(p.sig), proposeBody(p), pub);
  } catch {
    return false;
  }
}

/** Semantic + signature check of an ALREADY NORMALISED echo. */
function echoValid(m: Membership, e: EchoMsg): boolean {
  if (e.chain !== m.chain) return false;
  const pub = m.members.get(e.voter);
  if (!pub) return false;
  try {
    return m.scheme.verify(fromHex(e.sig), echoBody(e), pub);
  } catch {
    return false;
  }
}

/** The distinct valid echo entries of an already normalised certificate, sorted by voter (>= q), or null. */
function validEchoes(m: Membership, c: CommitMsg): { voter: string; sig: string }[] | null {
  const p = c.proposal;
  if (!proposalValid(m, p)) return null;
  const seen = new Set<string>();
  const out: { voter: string; sig: string }[] = [];
  for (const e of c.echoes) {
    if (seen.has(e.voter)) continue;
    const echo: EchoMsg = { kind: 'echo', chain: p.chain, deviceId: p.deviceId, epoch: p.epoch, view: p.view, prevHash: p.prevHash, stateHash: p.stateHash, voter: e.voter, sig: e.sig };
    if (echoValid(m, echo)) {
      seen.add(e.voter);
      out.push({ voter: e.voter, sig: e.sig });
    }
  }
  out.sort((a, b) => (a.voter < b.voter ? -1 : a.voter > b.voter ? 1 : 0));
  return out.length >= quorumSize(m.members.size) ? out : null;
}

/** Distinct valid voters of an already normalised certificate (>= q of them), or null. */
function certificateVoters(m: Membership, c: CommitMsg): string[] | null {
  const v = validEchoes(m, c);
  return v ? v.map((e) => e.voter) : null;
}

/**
 * Offline certificate check: a valid designated-proposer PROPOSE plus at least q echo signatures
 * from DISTINCT members over exactly that proposal's slot, prevHash and stateHash. Invalid or
 * duplicate echo entries are ignored, never counted. Returns the distinct valid voters, or null.
 */
export function verifyCertificate(m: Membership, cert: unknown): string[] | null {
  const c = normaliseCommit(cert, 4 * m.members.size + 16);
  return c ? certificateVoters(m, c) : null;
}

const sameSlot = (a: { deviceId: string; epoch: number; view: number }, b: { deviceId: string; epoch: number; view: number }) =>
  a.deviceId === b.deviceId && a.epoch === b.epoch && a.view === b.view;
const differ = (a: { stateHash: string; prevHash: string }, b: { stateHash: string; prevHash: string }) =>
  a.stateHash !== b.stateHash || a.prevHash !== b.prevHash;

/**
 * Read a misbehaviour proof ONCE into a detached, deep-frozen snapshot: `kind`, `a` and `b` are each read
 * exactly once and each artefact is normalised. Null if the shape is wrong. Callers that ACT on evidence
 * should act on this snapshot (or on `acceptEvidence`'s result), never on the object they were handed:
 * a live object can answer one `kind` to the verifier and another to the caller afterwards.
 */
export function normaliseEvidence(raw: unknown, maxEchoes = 1024): Evidence | null {
  try {
    if (typeof raw !== 'object' || raw === null) return null;
    const r = raw as Record<string, unknown>;
    const [kind, a, b] = [r.kind, r.a, r.b];
    if (kind === 'proposer-equivocation') {
      const x = normaliseProposal(a), y = normaliseProposal(b);
      return x && y ? deepFreeze({ kind, a: x, b: y }) : null;
    }
    if (kind === 'voter-equivocation') {
      const x = normaliseEcho(a), y = normaliseEcho(b);
      return x && y ? deepFreeze({ kind, a: x, b: y }) : null;
    }
    if (kind === 'conflicting-certificates' || kind === 'fork') {
      const x = normaliseCommit(a, maxEchoes), y = normaliseCommit(b, maxEchoes);
      return x && y ? deepFreeze({ kind, a: x, b: y }) : null;
    }
    return null;
  } catch {
    return null;
  }
}

/** Both artefacts of an ALREADY NORMALISED proof must verify on their own. */
function evidenceValid(m: Membership, ev: Evidence): boolean {
  try {
    if (ev.kind === 'proposer-equivocation') {
      const { a, b } = ev;
      return proposalValid(m, a) && proposalValid(m, b) && a.proposer === b.proposer && sameSlot(a, b) && differ(a, b);
    }
    if (ev.kind === 'voter-equivocation') {
      const { a, b } = ev;
      return echoValid(m, a) && echoValid(m, b) && a.voter === b.voter && sameSlot(a, b) && differ(a, b);
    }
    const { a, b } = ev;
    if (!certificateVoters(m, a) || !certificateVoters(m, b)) return false;
    const pa = a.proposal, pb = b.proposal;
    if (ev.kind === 'conflicting-certificates') return sameSlot(pa, pb) && differ(pa, pb);
    if (ev.kind === 'fork') return pa.deviceId === pb.deviceId && pb.epoch === pa.epoch + 1 && pb.prevHash !== pa.stateHash;
    return false;
  } catch {
    return false;
  }
}

/** Offline misbehaviour-proof check. Both artefacts must verify on their own. */
export function verifyEvidence(m: Membership, ev: unknown): boolean {
  const e = normaliseEvidence(ev, 4 * m.members.size + 16);
  return e !== null && evidenceValid(m, e);
}

/**
 * Verify a proof and return the frozen snapshot that verified, or null. This is the call to use when
 * the proof will be acted on (logged, forwarded, punished): the returned object is exactly what was
 * checked, whatever the input object does afterwards.
 */
export function acceptEvidence(m: Membership, ev: unknown): Evidence | null {
  const e = normaliseEvidence(ev, 4 * m.members.size + 16);
  return e !== null && evidenceValid(m, e) ? e : null;
}

export interface ReplicaConfig extends Membership {
  id: string;
  secretKey: Uint8Array;
  /** Transport: '*' broadcasts to every other member. Receives a fresh copy of every message. */
  send: (to: string, msg: BftMessage) => void;
  /**
   * Optional external-validity predicate. An honest replica echoes a proposal only if this returns
   * true for its state (a throw counts as false). Should be deterministic and identical on all
   * honest replicas. `prevState` is null at epoch 1.
   */
  validateState?: (state: unknown, ctx: { deviceId: string; epoch: number; prevState: unknown }) => boolean;
}

export class Replica {
  readonly id: string;
  private readonly cfg: ReplicaConfig;
  readonly q: number;
  private readonly heads = new Map<string, { epoch: number; stateHash: string }>();
  private readonly logs = new Map<string, Committed[]>();
  private readonly certs = new Map<string, CommitMsg>(); // devEpoch -> certificate this replica committed with
  private readonly echoLock = new Map<string, string>(); // slot -> stateHash|prevHash this replica echoed
  private readonly proposeLock = new Map<string, ProposeMsg>(); // slot -> this replica's own proposal
  private readonly proposals = new Map<string, Map<string, ProposeMsg>>(); // slot -> stateHash|prevHash -> proposal
  private readonly tallies = new Map<string, Map<string, EchoMsg>>(); // slot|stateHash|prevHash -> voter -> echo
  private readonly firstEchoBy = new Map<string, EchoMsg>(); // slot|voter -> first valid echo
  private readonly buffered = new Map<string, CommitMsg>(); // devEpoch -> verified certificate ahead of head
  private readonly gossiped = new Set<string>();
  private readonly evidenceKeys = new Set<string>();
  private readonly work: (() => void)[] = [];
  private draining = false;
  private readonly evidenceLog: Evidence[] = [];
  private readonly rejectCounts: Record<string, number> = {};
  lastInternalError: string | null = null;

  constructor(cfg: ReplicaConfig) {
    if (!cfg.members.has(cfg.id)) throw new RangeError('replica id must be a member');
    // Static membership means static: copy the member map AND every key buffer, and the secret key, so a later
    // edit of the caller's Map or an in-place overwrite of a key buffer cannot change who counts (q is fixed here).
    const members = new Map<string, Uint8Array>();
    for (const [id, pk] of cfg.members) members.set(id, Uint8Array.from(pk));
    this.cfg = { ...cfg, members, secretKey: Uint8Array.from(cfg.secretKey) };
    this.id = cfg.id;
    this.q = quorumSize(members.size);
  }

  /** Recorded misbehaviour proofs: a frozen array of deep-frozen entries. Editing it changes nothing here. */
  get evidence(): readonly Evidence[] {
    return Object.freeze([...this.evidenceLog]);
  }

  /** Rejection counters by reason (a frozen copy). */
  get rejected(): Readonly<Record<string, number>> {
    return Object.freeze({ ...this.rejectCounts });
  }

  head(deviceId: string): { epoch: number; stateHash: string } {
    const h = this.heads.get(deviceId);
    return h ? { epoch: h.epoch, stateHash: h.stateHash } : { epoch: 0, stateHash: GENESIS_HASH };
  }

  /** Committed entries (deep-frozen; the array itself is a copy). */
  log(deviceId: string): readonly Committed[] {
    return [...(this.logs.get(deviceId) ?? [])];
  }

  committedAt(deviceId: string, epoch: number): Committed | undefined {
    return this.log(deviceId)[epoch - 1];
  }

  /** The certificate this replica committed epoch `epoch` with (transferable proof of the commit). */
  certificateAt(deviceId: string, epoch: number): CommitMsg | undefined {
    const c = this.certs.get(devEpoch(deviceId, epoch));
    return c ? structuredClone(c) : undefined;
  }

  isDesignatedProposer(deviceId: string): boolean {
    const e = this.head(deviceId).epoch + 1;
    return designatedProposer([...this.cfg.members.keys()], this.cfg.chain, deviceId, e, 0) === this.id;
  }

  /**
   * Propose the next state for a device. Only the designated proposer for that slot may, and an
   * honest proposer signs at most one proposal per slot: proposing the same state again returns
   * the original; proposing a different state for a slot already proposed throws.
   */
  propose(deviceId: string, state: unknown): ProposeMsg {
    if (!this.isDesignatedProposer(deviceId)) throw new Error(`${this.id} is not the designated proposer for ${deviceId}`);
    const st = normaliseState(state);
    if (!st) throw new RangeError('state is not canonical-JSON representable within the depth/size bounds');
    const h = this.head(deviceId);
    const slot = slotKey(deviceId, h.epoch + 1, 0);
    const prior = this.proposeLock.get(slot);
    if (prior) {
      if (prior.stateHash === sha256Hex(st.canon)) return structuredClone(prior); // a copy: never the object this replica keeps
      throw new Error(`${this.id} already proposed a different state for ${deviceId} epoch ${h.epoch + 1}; signing a second would be equivocation`);
    }
    const msg = buildProposal(this.cfg.scheme, this.cfg.secretKey, { chain: this.cfg.chain, deviceId, epoch: h.epoch + 1, view: 0, prevHash: h.stateHash, proposer: this.id, state: st.value });
    const stored = deepFreeze(normaliseProposal(msg) as ProposeMsg); // detached, frozen copy
    this.proposeLock.set(slot, stored);
    this.safeSend('*', msg);
    this.guarded(() => this.onPropose(stored));
    return structuredClone(stored);
  }

  /**
   * Entry point for every network message. Never throws. `_from` is the transport sender and is
   * deliberately NOT trusted: identity comes only from signatures.
   */
  receive(_from: string, msg: unknown): void {
    this.guarded(() => {
      let kind: unknown;
      const r = msg as Record<string, unknown>;
      try {
        kind = typeof msg === 'object' && msg !== null ? r.kind : undefined; // the ONLY read of `kind`
      } catch {
        kind = undefined;
      }
      if (kind === 'propose') {
        const p = proposalFields(r);
        return p ? this.onPropose(deepFreeze(p)) : this.reject('malformed-proposal');
      }
      if (kind === 'echo') {
        const e = echoFields(r);
        return e ? this.onEcho(deepFreeze(e)) : this.reject('malformed-echo');
      }
      if (kind === 'commit') {
        const c = commitFields(r, 4 * this.cfg.members.size + 16);
        return c ? this.onCommit(deepFreeze(c)) : this.reject('malformed-certificate');
      }
      this.reject('unknown-kind');
    });
  }

  /** Run fn, then drain deferred work iteratively; nothing escapes. */
  private guarded(fn: () => void): void {
    try {
      fn();
    } catch (e) {
      this.reject('internal-error');
      this.lastInternalError = String(e);
    }
    if (this.draining) return;
    this.draining = true;
    try {
      while (this.work.length > 0) {
        const job = this.work.shift() as () => void;
        try {
          job();
        } catch (e) {
          this.reject('internal-error');
          this.lastInternalError = String(e);
        }
      }
    } finally {
      this.draining = false;
    }
  }

  private safeSend(to: string, msg: BftMessage): void {
    try {
      this.cfg.send(to, structuredClone(msg)); // a fresh copy: no listener can hold a reference into this replica
    } catch {
      this.reject('send-failed');
    }
  }

  private reject(reason: string): void {
    this.rejectCounts[reason] = (this.rejectCounts[reason] ?? 0) + 1;
  }

  private addEvidence(key: string, ev: Evidence): void {
    if (this.evidenceKeys.has(key)) return;
    this.evidenceKeys.add(key);
    this.evidenceLog.push(deepFreeze(structuredClone(ev))); // detached AND frozen: the accessor hands out these objects
  }

  private onPropose(p: ProposeMsg): void {
    if (!proposalValid(this.cfg, p)) return this.reject('invalid-proposal');
    const slot = slotKey(p.deviceId, p.epoch, p.view);
    const vkey = `${p.stateHash}|${p.prevHash}`;
    let bySlot = this.proposals.get(slot);
    if (!bySlot) this.proposals.set(slot, (bySlot = new Map()));
    if (!bySlot.has(vkey)) {
      const other = [...bySlot.values()].find((x) => differ(x, p));
      if (other) this.addEvidence(`P${slot}`, { kind: 'proposer-equivocation', a: other, b: p });
      if (bySlot.size < 2) bySlot.set(vkey, p); // keep the first and one conflicting copy
    }
    const h = this.head(p.deviceId);
    if (p.epoch === h.epoch + 1 && p.prevHash === h.stateHash) this.echoFor(p, slot);
    this.tryCommit(slot, p.stateHash, p.prevHash);
  }

  /** Sign this replica's single echo for a slot (the echo lock makes a second call a no-op). */
  private echoFor(p: ProposeMsg, slot: string): void {
    if (this.echoLock.has(slot)) return;
    if (!this.stateAcceptable(p)) return this.reject('state-invalid');
    this.echoLock.set(slot, `${p.stateHash}|${p.prevHash}`);
    const echo = buildEcho(this.cfg.scheme, this.cfg.secretKey, { chain: p.chain, deviceId: p.deviceId, epoch: p.epoch, view: p.view, prevHash: p.prevHash, stateHash: p.stateHash, voter: this.id });
    this.safeSend('*', echo);
    this.onEcho(deepFreeze(echo));
  }

  private stateAcceptable(p: ProposeMsg): boolean {
    const v = this.cfg.validateState;
    if (!v) return true;
    try {
      const prev = this.committedAt(p.deviceId, p.epoch - 1);
      return v(structuredClone(p.state), { deviceId: p.deviceId, epoch: p.epoch, prevState: prev ? structuredClone(prev.state) : null }) === true;
    } catch {
      return false;
    }
  }

  /** After the head advances, echo a stored proposal for the next slot that extends the new head. */
  private echoStoredNext(deviceId: string): void {
    const h = this.head(deviceId);
    const slot = slotKey(deviceId, h.epoch + 1, 0);
    if (this.echoLock.has(slot)) return;
    const p = [...(this.proposals.get(slot)?.values() ?? [])].find((x) => x.prevHash === h.stateHash);
    if (!p) return;
    this.echoFor(p, slot);
    this.tryCommit(slot, p.stateHash, p.prevHash);
  }

  private onEcho(e: EchoMsg): void {
    if (!echoValid(this.cfg, e)) return this.reject('invalid-echo');
    const slot = slotKey(e.deviceId, e.epoch, e.view);
    const voterKey = `${slot}|${e.voter}`;
    const first = this.firstEchoBy.get(voterKey);
    if (first) {
      if (differ(first, e)) this.addEvidence(`V${voterKey}`, { kind: 'voter-equivocation', a: first, b: e });
      return; // duplicates and second votes are never counted
    }
    this.firstEchoBy.set(voterKey, e);
    const tk = `${slot}|${e.stateHash}|${e.prevHash}`;
    let tally = this.tallies.get(tk);
    if (!tally) this.tallies.set(tk, (tally = new Map()));
    tally.set(e.voter, e);
    this.tryCommit(slot, e.stateHash, e.prevHash);
  }

  private tryCommit(slot: string, stateHash: string, prevHash: string): void {
    const p = this.proposals.get(slot)?.get(`${stateHash}|${prevHash}`);
    if (!p) return;
    const tally = this.tallies.get(`${slot}|${stateHash}|${prevHash}`);
    if (!tally || tally.size < this.q) return;
    const echoes = [...tally.values()].sort((a, b) => (a.voter < b.voter ? -1 : 1)).slice(0, this.q).map((e) => ({ voter: e.voter, sig: e.sig }));
    this.apply(deepFreeze({ kind: 'commit', proposal: p, echoes }));
  }

  private onCommit(c: CommitMsg): void {
    const echoes = validEchoes(this.cfg, c);
    if (echoes === null) return this.reject('invalid-certificate');
    // store and re-gossip exactly q valid echoes: attacker padding is never amplified
    this.apply(deepFreeze({ kind: 'commit', proposal: c.proposal, echoes: echoes.slice(0, this.q) }));
  }

  /** Apply VERIFIED certificates iteratively: commit, ignore as duplicate, buffer, or record a conflict. */
  private apply(first: CommitMsg): void {
    let c: CommitMsg | undefined = first;
    while (c) {
      const p: ProposeMsg = c.proposal;
      const h = this.head(p.deviceId);
      if (p.epoch <= h.epoch) {
        const mine = this.certs.get(devEpoch(p.deviceId, p.epoch));
        if (mine && differ(mine.proposal, p)) {
          this.addEvidence(`C${devEpoch(p.deviceId, p.epoch)}|${p.stateHash}|${p.prevHash}`, { kind: 'conflicting-certificates', a: mine, b: c });
        }
        return;
      }
      if (p.epoch > h.epoch + 1) {
        if (!this.buffered.has(devEpoch(p.deviceId, p.epoch))) this.buffered.set(devEpoch(p.deviceId, p.epoch), c);
        return;
      }
      if (p.prevHash !== h.stateHash) {
        // A quorum certificate extending a different predecessor: impossible with <= f faults.
        const mine = this.certs.get(devEpoch(p.deviceId, h.epoch));
        if (mine) this.addEvidence(`F${devEpoch(p.deviceId, p.epoch)}|${p.prevHash}`, { kind: 'fork', a: mine, b: c });
        return;
      }
      const entry: Committed = deepFreeze({ deviceId: p.deviceId, epoch: p.epoch, prevHash: p.prevHash, stateHash: p.stateHash, state: structuredClone(p.state) });
      this.heads.set(p.deviceId, { epoch: p.epoch, stateHash: p.stateHash });
      let log = this.logs.get(p.deviceId);
      if (!log) this.logs.set(p.deviceId, (log = []));
      log.push(entry);
      const key = devEpoch(p.deviceId, p.epoch);
      this.certs.set(key, c);
      if (!this.gossiped.has(key)) {
        this.gossiped.add(key);
        this.safeSend('*', c);
      }
      const nextKey = devEpoch(p.deviceId, p.epoch + 1);
      const next = this.buffered.get(nextKey);
      if (next) {
        this.buffered.delete(nextKey);
        c = next;
        continue;
      }
      const deviceId = p.deviceId;
      this.work.push(() => this.echoStoredNext(deviceId)); // deferred: keeps the call stack flat
      c = undefined;
    }
  }
}
