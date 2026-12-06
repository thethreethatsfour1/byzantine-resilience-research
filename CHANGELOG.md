# Changelog

## 2.1.0 — 2026-12-06

Second adversarial round against the 2.0.0 ownership boundary (16 fresh attacks, each with an isolating
control; 8 failed on 2.0.0, none HIGH or CRITICAL), then 7 more attacks against the fixes, one of which
(an array that grows while being encoded, no Proxy needed) also failed on 2.0.0.

- **Bounded work under by-reference delivery (MEDIUM, keyless):** `echoes.length` is read once and checked
  against the 4n+16 cap before any entry is read; `canonicalJson` reads each array length once, refuses
  Proxies, and takes an optional character budget that it enforces while encoding (`normaliseState` passes
  the 64 KB limit). Previously one message could make a replica read 20,000 certificate entries, 200,000
  state elements, 300,000 Proxy-generated keys, or 200,000 calls of a plain getter that appends to its own
  array, before any signature check.
- **Read once, really:** `receive()` reads `kind` exactly once; `verifyEvidence` and `isSafetyViolation`
  read `kind` once. A read-counting Proxy test covers every message type and both verifiers.
- **Evidence:** new `normaliseEvidence(raw)` (a frozen, read-once snapshot) and `acceptEvidence(m, raw)`
  (returns the snapshot that verified, or null). Recorded evidence is deep-frozen; `replica.evidence` and
  `replica.rejected` are now getters returning frozen copies. `verifyEvidence` uses the 4n+16 certificate
  entry cap, like `verifyCertificate` and `receive()`.
- **Copies in, copies out:** the member map, every member key buffer and the secret key are copied at
  construction; `propose()` returns a detached copy on every call; `deepFreeze` no longer skips the children
  of an already-frozen object.
- **Behaviour changes to note:** a Proxy anywhere inside a `state` is refused (at `propose()` and at
  `receive()`); a sparse array hole is refused even when `Array.prototype` supplies a value for it; the
  replica takes a shallow copy of its config at construction (plus deep copies of the member keys and the
  secret key), so replacing `send` or `validateState` on the original config object afterwards has no
  effect; `replica.evidence` and `replica.rejected` are read-only getters.
- **Tests:** `test/boundary_attacks.test.ts` (23 tests). Mutation sweep: 31 planted bugs, control arm first.

## 2.0.0 — 2026-12-06

Rewrite after an audit of 1.0.0. The 1.0.0 files are kept, frozen, in `legacy/`, and each defect the
audit found is reproduced by `test/legacy_witness.test.ts`.

- **Aggregation:** coordinate median, trimmed mean, Krum, Multi-Krum, Bulyan and FLTrust implemented to
  their papers, with each paper's precondition enforced. Clipping and the Gaussian mechanism come with
  an explicit sensitivity; differential privacy is not claimed for any robust aggregator.
- **Consensus:** a signed-echo agreement replacing the 1.0.0 skeleton (which could not load):
  - domain-separated signatures and a per-slot echo lock;
  - quorum ⌊(n+f)/2⌋+1, safe for every n;
  - hash-linked per-device logs;
  - transferable commit certificates and transferable misbehaviour proofs;
  - ML-DSA-65 by default, Ed25519 for large simulations.
- **Input hardening,** after an independent adversarial review of the first 2.0.0 draft:
  - every message is normalised at the boundary;
  - `receive()` never throws;
  - catch-up is iterative;
  - an honest proposer cannot be made to sign two proposals for one slot;
  - every misbehaviour proof carries two independently verifiable signed artefacts;
  - outbound messages are fresh copies, stored state is deep-frozen, and accessors return copies;
  - certificates are re-gossiped with exactly q valid echoes (a padded one measured 483,987 chars
    before this fix, 915 after).

  All 18 breaks the review demonstrated are fixed, and its attack suite now runs as a regression suite.
- **External validity (new, optional):** honest replicas echo only states a `validateState` predicate
  accepts.
- **Evidence:** a seeded adversarial benchmark with a pre-registered hypothesis; adversarial property
  tests; and a mutation sweep that runs its control arm first.
- **Licence:** Apache-2.0 (1.0.0 said "TBD").

## 1.0.0 — 2026-02-24

Initial research prototype: an aggregation pipeline, a demo, and a gossip-BFT sketch in a file named `code`.
