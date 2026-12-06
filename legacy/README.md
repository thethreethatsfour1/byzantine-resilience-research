# legacy/ — the original v1 code, frozen as evidence

These files are the repository's original contents (commits `e9312a3` and `74dfa1e`, 2026-02-24),
kept so that every defect found in the 2026-12-06 audit stays **executable**: each one is
demonstrated against this code by `test/legacy_witness.test.ts`, and refuted against `src/` by
the v2 tests. Do not fix anything here; fixing it would delete the evidence.

| file | status |
|---|---|
| `ByzantineRobustAggregator.ts` | byte-identical to the original (sha256 `d1aadb82…1d75`) |
| `demo.ts` | byte-identical to the original (sha256 `ca556387…4d88`) |
| `GossipBFT.original.txt` | byte-identical to the original file named `code` (sha256 `da9a5343…3440`) |
| `GossipBFT.ts` | the original with exactly three mechanical edits so it can run: the stray first line `TypeScript` removed, and the two imports pointed at the shims below. Protocol logic unchanged (`diff` it against `GossipBFT.original.txt`). |
| `noble-legacy-api.ts`, `eventbus-shim.ts` | adapters for an API the original assumed but its pinned dependency does not provide, and for a module missing from this repository |

`legacy/` is excluded from `npm run typecheck` on purpose: the original aggregator fails the
repository's own strict tsconfig (17 errors under `noUncheckedIndexedAccess`), and that failure is
itself one of the recorded findings.
