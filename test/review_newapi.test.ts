/* Independent reviewer's adaptive tests for the new evidence API (verbatim except the padding test, inverted after its fix). */
/**
 * Adaptive attacks on the author's IN-PROGRESS hardening (working tree copied at review/against_worktree/COPIED_AT,
 * hashes in SRC_SHA256). These use the new API (evidence kinds 'conflicting-certificates' and 'fork', certificateAt,
 * normalise*), so they live only here. HELD tests are expected to pass; OBSERVATION tests document behaviour.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { type BftMessage, type CommitMsg, type Evidence, GENESIS_HASH, buildProposal, verifyEvidence } from '../src/bft/gossipBft.ts';
import { cluster } from './helpers.ts';
import { DEV, fast, honestCertificateChain, membership, runCollectingThrows, setup } from './review_helpers.ts';

test('HELD (new API): fork / conflicting-certificates evidence cannot be built from honest certificates: same cert twice, hash-equal variants, cross-device, honest successor, kind-flipping getters, proxies', () => {
  const c = cluster(4, fast, { seed: 301 });
  const m = membership(c);
  const [x1, x2] = honestCertificateChain(c, DEV, 2);
  const [y1, y2] = honestCertificateChain(c, 'another-device', 2);
  const negZeroTwin: CommitMsg = structuredClone(x1!);
  (negZeroTwin.proposal as { state: unknown }).state = { e: 1, fork: false }; // same canonical JSON (no -0 here, but a detached equal copy)
  const flips = (kinds: string[], a: unknown, b: unknown) => {
    let i = 0;
    return { get kind() { return kinds[Math.min(i++, kinds.length - 1)]; }, a, b } as unknown as Evidence;
  };
  const proxyOf = (first: CommitMsg, later: CommitMsg) => {
    let n = 0;
    return new Proxy(first, { get: (t, k, r) => (n++ < 3 ? Reflect.get(t, k, r) : Reflect.get(later, k, r)) });
  };
  const attempts: Record<string, Evidence> = {
    sameCertTwice: { kind: 'conflicting-certificates', a: x1!, b: x1! },
    detachedEqualCopy: { kind: 'conflicting-certificates', a: x1!, b: negZeroTwin },
    crossDeviceConflict: { kind: 'conflicting-certificates', a: x1!, b: y1! },
    honestSuccessorAsFork: { kind: 'fork', a: x1!, b: x2! },
    crossDeviceFork: { kind: 'fork', a: x1!, b: y2! },
    reversedFork: { kind: 'fork', a: x2!, b: x1! },
    kindFlipping: flips(['x', 'y', 'conflicting-certificates', 'fork'], x1!, y2!),
    kindFlipping2: flips(['x', 'y', 'fork', 'conflicting-certificates'], x1!, y1!),
    proxyCertificates: { kind: 'conflicting-certificates', a: proxyOf(x1!, y1!), b: proxyOf(x1!, x2!) } as Evidence,
    throwingGetter: { kind: 'fork', get a(): CommitMsg { throw new Error('boom'); }, b: x2! } as unknown as Evidence,
    nullEvidence: null as unknown as Evidence,
  };
  const accepted = Object.entries(attempts).filter(([, ev]) => verifyEvidence(m, ev)).map(([k]) => k);
  assert.deepEqual(accepted, [], 'no evidence against honest members may verify');
});

test('HELD (new API): a real >f breach IS provable with the new kinds (both artefacts verify on their own)', () => {
  const c = cluster(4, fast, { seed: 302 });
  const m = membership(c);
  const [a] = honestCertificateChain(c, DEV, 1);
  const forkPrev = 'b'.repeat(64);
  const fork = honestCertificateChain(c, DEV, 2, { atEpoch: 2, prevHash: forkPrev })[1]!;
  const pid = c.proposerFor(DEV, 1);
  const other = buildProposal(fast, c.keys.get(pid)!.secretKey, { chain: c.chain, deviceId: DEV, epoch: 1, view: 0, prevHash: GENESIS_HASH, proposer: pid, state: { conflicting: true } });
  const twin: CommitMsg = { kind: 'commit', proposal: other, echoes: honestCertificateChain(c, DEV, 1)[0]!.echoes };
  // echoes above are for a's value, so `twin` must NOT verify; a correct conflicting pair needs echoes for `other`
  assert.equal(verifyEvidence(m, { kind: 'conflicting-certificates', a: a!, b: twin }), false);
  assert.equal(verifyEvidence(m, { kind: 'fork', a: a!, b: fork }), true, 'fork proof of a >f breach verifies');
});

test('FIXED (was OBSERVATION, LOW): a relayed certificate padded with up to 4n+16 unverified echo entries is re-gossiped with exactly q valid echoes', () => {
  const { c, proposer, byz } = setup(303, 'relay');
  const victims = c.ids.filter((x) => x !== proposer && x !== byz);
  let relayed = false;
  let biggest = 0;
  c.net.register(byz, (_from, msg) => {
    if (msg.kind !== 'commit' || relayed) return;
    relayed = true;
    const pad = Array.from({ length: 4 * c.ids.length + 16 - msg.echoes.length }, (_, i) => ({ voter: `${'v'.repeat(250)}${i}`, sig: 'ab'.repeat(8192) }));
    for (const v of victims) c.net.send(byz, v, { ...msg, echoes: [...msg.echoes, ...pad] } as BftMessage);
  });
  c.net.tamper = (env) => {
    if (victims.includes(env.from) && env.msg.kind === 'commit') biggest = Math.max(biggest, JSON.stringify(env.msg).length);
    if (victims.includes(env.to) && env.from !== byz && (env.msg.kind === 'echo' || env.msg.kind === 'commit')) return null;
    return env;
  };
  c.replicas.get(proposer)!.propose(DEV, { bolt: 'locked' });
  const thrown = runCollectingThrows(c);
  assert.deepEqual(thrown, []);
  for (const v of victims) assert.equal(c.replicas.get(v)!.head(DEV).epoch, 1, `${v} committed from the padded certificate`);
  console.log(`  FIXED: a victim re-gossiped a ${biggest.toLocaleString()}-character certificate (an honest one is ~1,000) to each of its n-1 peers`);
  // maintainer: inverted after the fix (measured 483,987 chars before, 915 after); honest certificates are ~1,000
  assert.ok(biggest > 0 && biggest < 20_000, `re-gossiped certificate must be trimmed, got ${biggest} chars`);
});
