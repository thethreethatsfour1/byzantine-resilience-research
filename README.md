> **PROPRIETARY — ALL RIGHTS RESERVED.** Current Sybil / ASE development in this repository is not offered as open source. Public visibility does not grant permission to reproduce, implement, redistribute or commercially exploit proprietary material. Commercial or technical licensing requires a separate written agreement with Mathew Cesare Haines. Historical material previously released under an explicit licence remains subject to rights already validly granted under that licence.

# byzantine-resilience-research

Paper-faithful **Byzantine-robust aggregation** (Krum, Multi-Krum, Bulyan, coordinate median, trimmed
mean, FLTrust) with a seeded **adversarial benchmark**, and a small **signed-echo BFT agreement** for
replicated device registries with ML-DSA (FIPS 204) signatures, transferable commit certificates and
transferable equivocation proofs. TypeScript, one runtime dependency, Node ≥ 22.18.

**Status: research reference, v2.1.0 (2026-12-06). Not production software.** It is also a worked case
study: v1 of this repository looked plausible and was wrong in twelve specific ways. Every one of them is
kept, frozen, in [`legacy/`](legacy/) and reproduced by an executable test, next to the v2 test that
refutes it. The first v2 draft then went through an independent adversarial review, which found 18
further ways to break it; all 18 are fixed and their attack tests now run as regression tests. A second
adversarial round then attacked the fixes themselves and found 9 more defects (none HIGH or CRITICAL),
fixed in v2.1.0 (see [Independent adversarial review](#independent-adversarial-review)).

## Evidence ladder: what each claim rests on

| claim | evidence tier | check it |
|---|---|---|
| Each aggregator matches its paper's definition and precondition | **CODE-PROVEN**: hand-computed cases | `npm test` (`test/aggregators.test.ts`) |
| BFT safety: never two committed values for one (device, epoch) with ≤ f Byzantine members and an asynchronous network | **PROOF SKETCH** (below) + **CODE-PROVEN** on seeded adversarial schedules, checked every round | `npm test`, `npm run fuzz` |
| No message can make a replica throw, store a non-canonical state, or sign or store anything an attacker steers through a shared reference, whether messages arrive as bytes, as structured clones or as live objects (getters, Proxies) | **CODE-PROVEN**: the first review's 18 attack tests (all refuted), 27 isolating controls and 3 API tests, 11 regressions, and the second round's 23 attacks, each with an isolating control | `test/review_*.test.ts`, `test/boundary_attacks.test.ts` |
| Bounded work per message: whatever a Proxy or accessor claims, a replica reads each message property at most once, examines at most 4n+16 certificate entries, and stops encoding a state at the 64 KB budget | **CODE-PROVEN** for the vectors tested (lying `length`, lying `ownKeys`, arrays that grow while encoded, a read-counting Proxy over every message type) | `test/boundary_attacks.test.ts` A1–A4, R3-1–R3-7 |
| Availability against a party in the SAME JavaScript realm (in-process delivery by reference) | **NOT CLAIMED**: such a party runs code inside our call (its getters and traps) and can stall the event loop directly | — |
| Optional external validity: with a `validateState` predicate, no state an honest predicate rejects can commit | **CODE-PROVEN** (positive and negative arm) | `test/review_regressions.test.ts` |
| The tests can detect the bugs they guard against | **CODE-PROVEN**: mutation sweep, control arm first, **31/31** planted bugs killed (the original 14, plus 17 that each remove one layer of the boundary hardening), each by the test written for it | `npm run mutation` |
| Liveness when the designated proposer is honest and messages are delivered | **CODE-PROVEN** in simulation | `test/bft_property.test.ts` |
| Robustness of each aggregator under six standard attacks | **SIMULATION**: synthetic Gaussian gradients, not real training | `npm run bench` → [`bench/RESULTS.md`](bench/RESULTS.md) |
| Differential privacy of any robust aggregator | **NOT CLAIMED**. `src/dp.ts` gives clipping and the Gaussian mechanism with the sensitivity stated explicitly; nothing more | — |
| Networking, view change / leader rotation, persistence, dynamic membership, flood resistance, formal verification | **NOT IMPLEMENTED**. Without persistence a restarted replica forgets its echo and proposal locks, so one restart of an honest replica while f members are Byzantine can break safety | — |

## What the audit found in v1, and where each finding is checked

v1 was two commits (2026-02-24): `ByzantineRobustAggregator.ts`, a demo, and the consensus code in a file
named `code`. The audit on 2026-12-06 measured:

| # | v1 defect | witness against v1 | refuted in v2 by |
|---|---|---|---|
| A1 | Multi-Krum scored the **n−f−1** nearest neighbours, not the paper's n−f−2 (the comment said n−f−2). Selection differed from the paper's in **65 / 300** random trials, and the off-by-one explains all 300. | `legacy_witness` A1 | `aggregators` Krum test |
| A2 | "Bulyan" was a coordinate-wise trimmed mean with trim ⌊f/2⌋, so at f = 1 it trimmed **nothing**; parameters the paper forbids (n < 4f+3) were accepted | A2 | Bulyan test |
| A3 | Gaussian noise was calibrated to the clip bound, not to the released function: σ = **48.45** per coordinate on gradients of norm ≈ 0.1–10, so the shipped output was noise (relative error ≈ 47 in the benchmark) | A3 | `dp` tests; no DP claim |
| A4 | The FLTrust stage rescaled clipped updates back above the clip bound the DP calibration assumed | A4 | `src/dp.ts` header |
| A5 | Box–Muller with `Math.random()` could take `log(0)` and emit an infinite value | A5 | `dp` extreme-input test |
| A6 | The shipped demo failed by construction ~77% of the time (zero-mean client and server gradients pass FLTrust's ReLU with probability ½, and 5 of 7 were required): **450 / 2000** runs succeeded vs **29/128 = 22.7%** predicted | A6 | — |
| A7 | The pipeline throws exactly when its trust filter succeeds: at f = 8 under sign-flip or IPM attacks the attackers are filtered, 17 updates remain, fewer than its own 2f+3 = 19, and it fails **50 / 50** times | benchmark | — |
| A8 | The aggregator failed the repository's own strict `tsconfig` (17 errors) | `legacy/README.md` | `npm run typecheck` |
| B1 | The consensus file could not load: a stray first line, an import of a module absent from the repo, an export name (`mlDsa65`) its pinned dependency does not have, a subpath outside the package's exports map, and `sign`/`verify` called with arguments reversed for that version | B1 | — |
| B2 | Votes signed only the proposal hash, not accept/reject, so a signed **reject** could be relabelled **accept** and counted | B2 | echo-relabelling test |
| B3 | Proposals and votes signed the same bytes, so a proposal signature verified as a vote from the proposer | B3 | domain-separation test |
| B4 | No per-slot vote lock: an equivocating proposer made **one honest replica commit two states** for the same epoch | B4 | equivocation test + property test |
| B5 | A late quorum for an old proposal moved the committed epoch back (2 → 1) and re-opened epoch 2 to replay | B5 | stale-certificate test |
| B6 | Quorum 2f+1 with f = ⌊(n−1)/3⌋ is unsafe whenever n ≠ 3f+1: at n = 6 two quorums of 3 can be disjoint, and a single equivocating proposer split the replicas even though every honest replica voted once | B6 | quorum test + n = 6 split test |

The README of v1 also cited FLTrust as NDSS 2022; it appeared at NDSS **2021**.

## The BFT agreement (`src/bft/`)

Static membership of n replicas with known public keys; f = ⌊(n−1)/3⌋; quorum **q = ⌊(n+f)/2⌋ + 1**
(which equals 2f+1 exactly when n = 3f+1). For each slot (deviceId, epoch, view = 0) a deterministic
**designated proposer** signs

`PROPOSE = sign(canonical{t:"bft/propose/v2", chain, deviceId, epoch, view, prevHash, stateHash, proposer})`

where stateHash = SHA-256 of the canonical JSON of the new state ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)
subset; anything ambiguous is refused). A replica signs **at most one** `ECHO` per slot (same fields,
`t:"bft/echo/v2"`, `voter` instead of `proposer`), and only for the designated proposer's proposal that
extends its own committed head (epoch = head + 1, prevHash = head hash). With q matching echoes it
commits and gossips a `COMMIT` certificate (the proposal plus q echo signatures), which any holder of the
member keys can check offline with `verifyCertificate`. Two conflicting signed proposals, or two
conflicting echoes from one member for one slot, form an equivocation proof that anyone can check
with `verifyEvidence`.

**Safety sketch.** (1) Any two q-quorums share at least 2q − n ≥ f + 1 members, so at least one honest
member. (2) An honest member signs at most one echo per slot, and signatures are unforgeable (EUF-CMA),
and domain-separated so no other signed message can stand in for an echo. Hence no two different values
can both gather q valid echoes for one slot. (3) An honest replica commits epoch e only on a certificate
whose prevHash equals its own committed epoch e−1 hash, so by induction every honest per-device log is a
prefix of one hash-linked chain. This uses no timing assumption: reordering, duplication, delay and loss
cannot break it. **Liveness is not guaranteed** if the designated proposer is faulty (there is no view
change); a faulty proposer can stall its slot, never fork it.

**Hardening.** Every inbound message is normalised at the boundary before any logic sees it:
- each property is read **at most once**, `kind` and array lengths included (a read-counting Proxy over
  every message type enforces this), and only known fields survive;
- `state` is rebuilt from its canonical JSON with depth ≤ 64, and the 64 KB budget is enforced *while*
  encoding, so an oversized or hostile state costs at most the budget;
- a Proxy inside `state` is refused: its `ownKeys` or `length` trap can claim millions of entries for
  O(1) attacker memory (5,000,000 claimed keys cost 14.4 s inside one `Object.keys` call on Node 24,
  and normalisation runs before any signature check, so this needed no key);
- `-0`, array side-properties, getters and later mutation of the sender's object therefore cannot reach
  stored state.

Every outbound message is a fresh copy; stored objects, recorded evidence included, are deep-frozen;
accessors (`log`, `committedAt`, `certificateAt`, `evidence`, `rejected`, and the value `propose`
returns) give frozen objects or detached copies; and the member keys and secret key are copied at
construction, so neither a listener holding a gossiped object nor a later edit of the caller's
membership `Map` reaches a replica. Certificates are stored and re-gossiped with exactly q valid echoes;
a padded certificate measured 483,987 characters on re-gossip before this and 915 after. `receive()`
never throws, and catch-up is iterative. To act on a misbehaviour proof, use `acceptEvidence(m, ev)`:
it returns the frozen snapshot it verified, so a live object cannot answer one `kind` to the verifier
and another to the caller.

Misbehaviour proofs come in four kinds: proposer equivocation, voter equivocation, conflicting
certificates, and fork. Each carries two signed artefacts that verify on their own, so no proof can
be fabricated against a member who followed the protocol.

**External validity (optional).** Agreement is not validity: without a predicate, a Byzantine
designated proposer can get any well-formed state certified on its slots (one slot in n), for example
"door unlocked". With `validateState`, an honest replica echoes only states the predicate accepts.
Every certificate contains at least q − f ≥ 1 honest echo, so every committed state passed an honest
replica's predicate (validated Byzantine agreement, Cachin, Kursawe, Petzold & Shoup 2001).

**Prior art, named.** The protocol is a careful composition of known constructions, not a new algorithm:
signed echo / Byzantine consistent broadcast (Reiter 1994; Cachin, Guerraoui & Rodrigues 2011; Bracha's
reliable broadcast, 1987, is the unsigned ancestor),
Byzantine quorum sizing for arbitrary n (Malkhi & Reiter 1998), quorum certificates (Castro & Liskov 1999;
Yin et al. 2019), and accountable equivocation evidence (Buterin & Griffith 2017; Civit, Gilbert & Gramoli
2021). The boundary hardening is also standard practice, not research: read-once normalisation is the
fix for double-fetch bugs (Jurczyk & Coldwind 2013; Wang et al., USENIX Security 2017), and copy-in /
copy-out of mutable state is defensive copying. What is distinctive here is the method, not the
mechanism: each defect is kept executable against the frozen original and refuted against v2, and the
safety tests are themselves mutation-tested.

## Benchmark (simulation)

n = 25, d = 50, honest updates ~ N(1, I), 50 paired seeds per cell, all aggregators on identical draws.
Mean relative error ‖agg − μ‖/‖μ‖ at f = 5 (full tables, cosines and failure counts in
[`bench/RESULTS.md`](bench/RESULTS.md)):

| aggregator | noise σ=100 | sign flip | scaling ×100 | ALIE | IPM ε=0.1 | IPM ε=100 |
|---|---|---|---|---|---|---|
| mean | 8.891 | 0.423 | 21.817 | 0.245 | 0.283 | 20.630 (direction lost 50/50) |
| coordinate median | 0.308 | 0.423 | 0.381 | 0.400 | 0.422 | 0.423 |
| trimmed mean (β = f) | 0.290 | 0.445 | 0.404 | 0.278 | 0.366 | 0.471 |
| Krum | 0.823 | 0.823 | 0.823 | 0.511 | 0.949 (direction lost 24/50) | 0.823 |
| Multi-Krum (m = n−f) | 0.227 | 0.227 | 0.227 | 0.279 | 0.345 | 0.227 |
| Bulyan | 0.348 | 0.421 | 0.348 | 0.486 | 0.620 | 0.370 |
| FLTrust | 0.241 | 0.242 | 0.257 | 0.321 | 0.242 | 0.242 |
| v1 pipeline, DP off | 0.629 | 0.566 | 0.561 | 0.464 | 0.566 | 0.566 |
| v1 pipeline as shipped | 47.812 | 47.813 | 47.814 | 47.808 | 47.813 | 47.813 |

Read with care: FLTrust's advantage comes from a **clean root update** drawn from the honest
distribution, a strong assumption (trusted server data); Krum returns a single update, so its error has
a variance floor; IPM ε = 0.1 at f = 8 turns Krum's output against the true gradient in 50 / 50 trials,
reproducing the effect reported by Xie, Koyejo & Gupta (2019).

**Pre-registered hypothesis H1** (written before the first run): the v1 composition (trust scaling →
Multi-Krum → trimmed mean, DP disabled) is not more accurate than canonical FLTrust under ALIE and
IPM ε = 0.1 at f = 5. **It survived**: v1 had lower error on 5 / 50 and 0 / 50 paired seeds respectively.

## Use

```sh
npm install
npm test            # 120 tests: aggregators, DP, 12 legacy witnesses, BFT unit + adversarial property tests,
                    #   the independent review's 18 attacks + 27 controls + 3 API tests, 11 regressions,
                    #   and the second round's 23 boundary attacks
npm run typecheck   # strict tsc over src/, test/, bench/
npm run bench       # regenerates bench/RESULTS.md and bench/results.json (about 5 s)
npm run fuzz        # 3,000 Ed25519 + 60 ML-DSA-65 adversarial schedules
npm run mutation    # control first, then plants 31 bugs one at a time; each must be caught (needs python3;
                    #   BFT_TEST_CONCURRENCY=2 bounds the per-mutant test fan-out on a shared machine)
```

```ts
import { bulyan, fltrust, krum } from './src/aggregators.ts';
import { Replica, verifyCertificate } from './src/bft/gossipBft.ts';
import { mlDsa65 } from './src/bft/scheme.ts';
```

`src/rng.ts` is a seeded generator for reproducible simulations only. Never use it for keys or noise.

## Independent adversarial review

The first v2 draft was handed to a separate reviewer: one AI agent, not a human expert, and no other
external peer. It got the code and the claimed properties, but not the safety argument, and was told to
treat the code as wrong until it failed to break it. It reported **18 demonstrated breaks**, each with a
failing test and an isolating control (report summary):

| severity | finding | precondition |
|---|---|---|
| HIGH | a Byzantine relay's extra field or deep state crashed every honest replica at commit, and the crash stalled an honest-proposer slot | none |
| CRITICAL / HIGH | double-fetch, stored-object mutation and outbound aliasing let a caller or listener steer what honest replicas sign or store | messages delivered by reference |
| MEDIUM | `-0` and array side-properties made honest replicas store different states under one hash; a fabricated "conflicting certificate" proof verified; a throwing getter escaped `receive()` | none / by reference |
| LOW | an honest proposer could incriminate itself through the API; certificate restore recursed without bound; two evidence gaps; padded certificates were re-gossiped | — |

**What held,** per the reviewer: the core quorum and echo-lock argument at the `stateHash` level,
against colluding Byzantine minorities (120 seeds, 2,430 commits, no split), signature relabelling,
certificate counting, 104 malformed messages, replay storms and the ML-DSA wiring.

**Status.** All 18 are fixed. The reviewer's attack suite is kept in
[`test/review_attacks.test.ts`](test/review_attacks.test.ts), verbatim apart from a header note; its 18
tests failed on the reviewed snapshot and now pass. The reviewer also quantified the limits this README
states (no view change, no persistence, validity only with a predicate). The repository author fixed
the breaks. Midway through, the reviewer re-ran its suite against a copy of the in-progress fixes and
found 17 of 18 already refuted. The last two fixes, outbound copies and trimmed re-gossip, came after
the review ended and were not re-reviewed by it.

### Second adversarial round (v2.1.0, 2026-12-06)

A different AI agent instance, which had written neither v2 nor its fixes, then attacked the v2.0.0
commit (`7345958`) specifically at its ownership boundary, with the same one-switch method: every
attack has an isolating control on the identical schedule. The review's own BREAK-5c witness (outbound
aliasing) was already refuted at `7345958` (it still fails on the reviewed snapshot, which is the
positive control for the witness). Of 16 fresh attacks, **8 failed on v2.0.0**:

| severity | finding | precondition |
|---|---|---|
| MEDIUM (×3) | unbounded work from one tiny message, **without any key** (normalisation runs before signature checks): a certificate whose `echoes` Proxy reports a small `length` to the 4n+16 cap and a growing one to the loop (20,000 entries read); a `state` Proxy whose `length` grows on every read (200,000 reads); a `state` Proxy whose `ownKeys` trap claims 300,000 keys | delivery by reference |
| LOW (claim) | "each field is read once" was false: `kind` was read twice and `echoes.length` five times; `verifyEvidence` read `kind` three times | delivery by reference |
| LOW (×4) | the second identical `propose()` returned the replica's internal frozen proposal; recorded evidence was a mutable public array; a later edit of the caller's membership `Map` (or of a key buffer inside it) changed who counts while q stayed fixed; no way to act on exactly the evidence that verified | API / configuration |

A ninth defect of the same MEDIUM class surfaced while attacking the fix: **with no Proxy at all**, a
plain getter on an array element that appends to its own array made one message cost 200,000 getter
calls (bounded only by the attacker's own cap), because the array length was re-read on every
iteration. Refusing Proxies alone would not have closed it; reading the length once does.

All 9 are fixed in v2.1.0. The fixes were then attacked again with 7 further tests (budget exactness
at the 65,536 / 65,537-character boundary over 600 random states, a Proxy ten levels deep, hostile
`length` values, prototype-filled array holes, hostile `acceptEvidence` input, an array that grows while
being encoded); **those 7 were written by the same agent that wrote the fixes, so they are not
independent.** In the second round no HIGH or CRITICAL defect was found against the stated threat
model, and none is known to remain. Both rounds' reviewers were AI agents of the same model family as
the author; no external human or cross-vendor peer reviewed any of this (the cross-vendor peer was
quota-blocked until 2026-12-10 at the time).

## References

- P. Blanchard, E. M. El Mhamdi, R. Guerraoui, J. Stainer. *Machine Learning with Adversaries: Byzantine Tolerant Gradient Descent.* NeurIPS 2017.
- E. M. El Mhamdi, R. Guerraoui, S. Rouault. *The Hidden Vulnerability of Distributed Learning in Byzantium.* ICML 2018.
- D. Yin, Y. Chen, K. Ramchandran, P. Bartlett. *Byzantine-Robust Distributed Learning: Towards Optimal Statistical Rates.* ICML 2018.
- X. Cao, M. Fang, J. Liu, N. Z. Gong. *FLTrust: Byzantine-robust Federated Learning via Trust Bootstrapping.* NDSS 2021.
- M. Baruch, G. Baruch, Y. Goldberg. *A Little Is Enough: Circumventing Defenses For Distributed Learning.* NeurIPS 2019.
- C. Xie, O. Koyejo, I. Gupta. *Fall of Empires: Breaking Byzantine-tolerant SGD by Inner Product Manipulation.* UAI 2019.
- C. Dwork, A. Roth. *The Algorithmic Foundations of Differential Privacy.* 2014. B. Balle, Y.-X. Wang. *Improving the Gaussian Mechanism for Differential Privacy.* ICML 2018. I. Mironov. *On Significance of the Least Significant Bits for Differential Privacy.* CCS 2012.
- M. K. Reiter. *Secure Agreement Protocols: Reliable and Atomic Group Multicast in Rampart.* CCS 1994. C. Cachin, R. Guerraoui, L. Rodrigues. *Introduction to Reliable and Secure Distributed Programming.* Springer 2011.
- D. Malkhi, M. Reiter. *Byzantine Quorum Systems.* Distributed Computing 11(4), 1998.
- M. Castro, B. Liskov. *Practical Byzantine Fault Tolerance.* OSDI 1999. M. Yin, D. Malkhi, M. K. Reiter, G. Golan Gueta, I. Abraham. *HotStuff: BFT Consensus with Linearity and Responsiveness.* PODC 2019.
- C. Cachin, K. Kursawe, F. Petzold, V. Shoup. *Secure and Efficient Asynchronous Broadcast Protocols.* CRYPTO 2001 (external validity).
- V. Buterin, V. Griffith. *Casper the Friendly Finality Gadget.* arXiv:1710.09437, 2017. P. Civit, S. Gilbert, V. Gramoli. *Polygraph: Accountable Byzantine Agreement.* ICDCS 2021.
- NIST FIPS 204, *Module-Lattice-Based Digital Signature Standard*, 2024. RFC 8785, *JSON Canonicalization Scheme*, 2020.

## Provenance and license

v1 (February 2026) and v2 (December 2026) by Mat Haines; v2 was written with an AI coding assistant and
checked against the papers above, and every number in this README comes from a test or from
`npm run bench`. Review provenance: the first adversarial review covered the v2.0.0 draft whose
`src/bft/` files had these SHA-256 digests (`net.ts` and `scheme.ts` are unchanged since):

```
ea80b319022e60f0f12dcd25c81cdcdd3214a5b34968fbb7babcdf42374b177d  src/bft/canonical.ts
f6ab0999b4b5e461887b407530838b3d41f12f66f0977d51a8331a192694a6d9  src/bft/gossipBft.ts
08b3905e5396d016783bbd30f1d9c64865744f599f4ba8f64fc3b63c0faf9d21  src/bft/net.ts
788c698c638b6e1cd6772ce759ff028c3dada5485b6025a5fae316db3f5c6de4  src/bft/scheme.ts
```

The second round covered commit `7345958` (v2.0.0) and the v2.1.0 fixes. Both reviewers were AI agents.

No third-party code is copied; algorithms are implemented from their papers. Runtime dependency:
[`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) (MIT). Note for readers of the
history: the v1 commit `74dfa1e` (February 2026) accidentally committed `node_modules/` (757 files of
public npm packages under their own licences); v2 removed them and ignores the directory.

Licensed under the [Apache License 2.0](LICENSE).
