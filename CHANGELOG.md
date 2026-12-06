# Changelog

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
