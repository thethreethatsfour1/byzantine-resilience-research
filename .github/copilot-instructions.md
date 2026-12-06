# Notes for AI coding assistants

This is a research reference. Correctness and honest evidence levels matter more than features.

- `src/aggregators.ts` implements each rule exactly as its paper defines it and enforces the paper's
  precondition (Krum n >= 2f+3, Bulyan n >= 4f+3, trimmed mean n > 2*beta). Keep it that way;
  cite the paper in the doc comment of anything new.
- `src/bft/gossipBft.ts`: never sign the same bytes for two message types (domain separation via the
  `t` tag); an honest replica signs at most one echo per slot; the quorum is
  `floor((n + f) / 2) + 1` (NOT `2f + 1`, which is unsafe whenever n != 3f + 1); commits apply only at
  head + 1 with a matching prevHash. Each of these is guarded by a test and by the mutation sweep.
- `legacy/` is frozen evidence of the original v1 defects. Do not fix, format or type-check it.
- Simulation RNG (`src/rng.ts`) is for reproducibility only; never use it for keys or DP noise.
- Run `npm test` and `npm run typecheck` before proposing a change; `npm run fuzz` for protocol changes.
