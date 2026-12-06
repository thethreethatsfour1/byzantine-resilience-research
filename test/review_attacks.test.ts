/**
 * NOTE (repository maintainer, 2026-12-06): this file is the independent reviewer's break suite, kept verbatim
 * below this note. Against the reviewed snapshot every test FAILED (each failure was the witness of a break);
 * all 18 breaks have since been fixed, so in this repository every test here PASSES and serves as a regression
 * test. Reviewed-snapshot hashes and the full report: evidence of the review (see README, "Independent review").
 */
/**
 * Independent adversarial review of src/bft (2026-12-06).
 *
 * EVERY TEST IN THIS FILE ASSERTS ONE OF THE CLAIMED PROPERTIES (P1-P4, or a stated header claim) AND IS
 * EXPECTED TO FAIL ON THE REVIEWED CODE. A red test is the executable witness of a break; the final assertion
 * names the property. Scenario code is in test/review_helpers.ts; its "setup:" assertions check that the attack
 * ran as described, so a test can only fail for the reason it states. test/review_heldup.test.ts runs each
 * scenario with the attack switched OFF (isolating controls, expected green) plus the attacks that held up.
 * Report: artifacts/provider_reviews/github_estate_cleanup_20261206/evidence/byzantine/INDEPENDENT_REVIEW.md
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  byzProposerDeepState,
  doubleFetchOracle,
  doublePropose,
  forgedConflictingCertificate,
  forkEvidence,
  getterCommit,
  jsonWireNegZero,
  jsonWirePad,
  mutateAfterDelivery,
  outboundAliasing,
  prevHashOnlyEquivocation,
  relayPaddedCertificate,
  relayPaddedProposal,
  restoreFromCertificates,
  restoreFromMessageLog,
  stallAfterThrow,
  throwingGetter,
  twistedRelay,
} from './review_helpers.ts';

const P4_NO_THROW = 'P4: no input message may make receive() throw';
const P1_SAME_STATE = 'P1: no two honest replicas may commit different states for the same (deviceId, epoch)';

// ---- BREAK 1 (HIGH, P4): replicas accept messages they cannot re-emit; the commit gossip throws out of receive()

test('BREAK-1a P4 [HIGH]: one Byzantine RELAY (honest proposer, SimNet only) crashes every other honest replica at commit, via an unvalidated extra field', () => {
  assert.deepEqual(relayPaddedProposal(true).thrown, [], `${P4_NO_THROW} (here: the commit-gossip send inside apply())`);
});

test('BREAK-1b P4 [HIGH]: same crash via a relayed COMMIT certificate with an extra field (honest proposer, SimNet only)', () => {
  assert.deepEqual(relayPaddedCertificate(true).thrown, [], P4_NO_THROW);
});

test('BREAK-1c P4 [HIGH]: a Byzantine designated proposer with a deep but canonicalJson-valid state crashes every honest replica at commit (SimNet only)', () => {
  assert.deepEqual(byzProposerDeepState(true).thrown, [], P4_NO_THROW);
});

test('BREAK-1d P4 [HIGH]: over a plain JSON byte transport the window is unbounded: a relay appends 10,000 brackets of padding as text and every honest replica that stores it throws when it gossips its commit', () => {
  assert.deepEqual(jsonWirePad(10_000).thrown, [], P4_NO_THROW);
});

test('BREAK-1e P4 [HIGH]: the BREAK-1 throw also damages state: the replica never echoes the next slot\'s valid proposal, so an HONEST-proposer slot stalls forever although every message is delivered', () => {
  assert.deepEqual(
    stallAfterThrow(true),
    { thrownOutOfReceive: [], vEchoedTheValidEpoch2Proposal: true, epoch2Committed: true },
    'P4: no input may make receive() throw or leave state that mishandles later valid messages (honest p1, p2, v alone reach q = 3)',
  );
});

// ---- BREAK 2 (MEDIUM, P1 at the level of `state`): hash-equivalent variants survive transport

test('BREAK-2 P1 [MEDIUM]: with an HONEST proposer, one Byzantine relay makes honest replicas commit different `state` values for the same (deviceId, epoch) (-0 and array side-properties; SimNet only)', () => {
  const { atProposer: a, atVictim: b, proposer, victim } = twistedRelay(true);
  console.log(`  BREAK-2: 1/tempOffset is ${1 / a.tempOffset} at ${proposer} and ${1 / b.tempOffset} at ${victim}; modes.unlockOverride is ${a.modes.unlockOverride} vs ${b.modes.unlockOverride}`);
  assert.deepStrictEqual(b, a, P1_SAME_STATE);
});

test('BREAK-2b P1 [MEDIUM]: the -0 variant also survives a plain JSON byte transport (JSON.parse("-0") is -0), so a relay can fork `state` in a real deployment', () => {
  const { atProposer, atVictim } = jsonWireNegZero(true);
  assert.deepStrictEqual(atVictim, atProposer, P1_SAME_STATE);
});

// ---- BREAK 3 (MEDIUM, P3): verifyEvidence accepts a forged "conflicting-certificate" built from ONE honest certificate

test('BREAK-3 P3 [MEDIUM]: verifyEvidence accepts a conflicting-certificate "proof" whose `committed` side is fabricated, in an all-honest run', () => {
  const r = forgedConflictingCertificate();
  // every member is honest, so no proof of misbehaviour may verify; the certificate's q signers are the accused
  assert.deepEqual(
    { forged: r.forged, unknownKindFallsThrough: r.unknownKindFallsThrough },
    { forged: false, unknownKindFallsThrough: false },
    'P3: verifyEvidence must never accept a proof against honest members',
  );
});

// ---- BREAK 4 (LOW-MEDIUM, P3): the public API lets an honest proposer sign two proposals for one slot

test('BREAK-4 P3 [LOW-MEDIUM]: an honest designated proposer that calls propose() twice before the slot commits is convicted of equivocation', () => {
  const proofs = doublePropose(true);
  assert.equal(proofs, 0, `P3: no verifiable proof may exist against an honest member (found ${proofs})`);
});

// ---- BREAK 5 (HIGH if messages are delivered by reference): the replica keeps and re-reads objects it does not own

test('BREAK-5 P1/P4 [HIGH if messages are delivered by reference]: mutating a stored proposal after delivery makes an honest replica commit a stateHash no quorum signed (honest proposer)', () => {
  const r = mutateAfterDelivery(true);
  console.log(`  BREAK-5: the victim committed ${JSON.stringify(r.victimState)}; the proposer committed ${JSON.stringify(r.proposerState)}`);
  assert.equal(r.distinctCommittedHashes, 1, P1_SAME_STATE);
});

test('BREAK-5b P4 [MEDIUM if messages are delivered by reference]: a message whose property getter throws escapes receive() (no boundary copy, no try/catch)', () => {
  assert.equal(throwingGetter(true), undefined, P4_NO_THROW);
});

test('BREAK-5c P1 [HIGH if messages are delivered by reference]: OUTBOUND aliasing: an in-process receiver of an honest replica\'s gossip rewrites that replica\'s committed state after the commit', () => {
  const r = outboundAliasing(true);
  console.log(`  BREAK-5c: victim's committed state is now ${JSON.stringify(r.atVictim)}; the proposer's is ${JSON.stringify(r.atProposer)}`);
  assert.deepStrictEqual(r.atVictim, r.atProposer, P1_SAME_STATE);
});

// ---- BREAK 6 (CRITICAL if messages are delivered by reference): double-fetch turns honest replicas into echo-signing oracles

test('BREAK-6 P1/P2/P3 [CRITICAL if messages are delivered by reference]: honest replicas sign echoes for both values of one slot; two VALID conflicting certificates; two honest replicas commit different states', () => {
  const r = doubleFetchOracle(true);
  console.log(`  BREAK-6: honest echoes harvested for both values: ${r.harvestedBoth}; committed ${JSON.stringify(r.committed)}; voter-equivocation proof against an honest member verifies: ${r.proofAgainstHonest}`);
  assert.deepEqual({ split: r.split, proofAgainstHonest: r.proofAgainstHonest }, { split: false, proofAgainstHonest: false }, `${P1_SAME_STATE}; P3: no proof against an honest member`);
});

test('BREAK-6b P1/P2 [CRITICAL if messages are delivered by reference]: with NO key, a COMMIT whose `proposal` getter shows a replayed valid certificate to verifyCertificate and another proposal to apply() makes an honest replica commit an arbitrary state', () => {
  const r = getterCommit(true);
  console.log(`  BREAK-6b: the replica committed ${JSON.stringify(r.stateOnDev)} on ${'door-lock-1'} from a certificate for another device`);
  assert.equal(r.committedOnDev, 0, 'P1/P2: a replica may only commit a value that a quorum certificate certifies');
});

// ---- BREAK 7 (LOW, P4): unbounded recursion while draining buffered certificates

test('BREAK-7 P4 [LOW]: feeding an empty replica its cluster\'s own valid certificates newest-first (restore / state-sync) throws RangeError out of receive() and wedges it', () => {
  const N = 10_000;
  const r = restoreFromCertificates('newest-first', N);
  console.log(`  BREAK-7: threw ${r.thrown ?? 'nothing'}; head stopped at ${r.head} of ${N}`);
  assert.equal(r.thrown, undefined, P4_NO_THROW);
});

test('BREAK-7b P4 [LOW]: the second recursion path: replaying a recorded proposal/echo log newest-first into an empty replica throws RangeError out of receive()', () => {
  const N = 6_000;
  const r = restoreFromMessageLog('newest-first', N);
  console.log(`  BREAK-7b: threw ${r.thrown ?? 'nothing'}; head stopped at ${r.head} of ${N}`);
  assert.equal(r.thrown, undefined, P4_NO_THROW);
});

// ---- BREAK 8 (LOW): accountability gaps

test('BREAK-8a header claim [LOW]: two signed proposals for one slot that differ only in prevHash yield no recorded evidence (though verifyEvidence accepts the pair)', () => {
  assert.ok(prevHashOnlyEquivocation(false), 'header: "misbehaviour (two conflicting signed proposals or echoes for one slot) yields a transferable proof"');
});

test('BREAK-8b accountability beyond f [LOW]: the "conflicting-certificate" a replica records when a certificate extends a different predecessor never verifies', () => {
  const r = forkEvidence();
  assert.equal(r.verifying, r.recorded, `every evidence item a replica records must verify for third parties (recorded ${JSON.stringify(r.kinds)}, verifying ${r.verifying})`);
});
