# Copilot Instructions for byzantine-resilience-research

## Project Overview
This repository explores adversarial resilience for distributed AI/agent systems, focusing on:
- Byzantine-robust federated aggregation (FLTrust, Multi-Krum, Bulyan, DP noise)
- Lightweight Gossip BFT consensus with post-quantum signatures (ML-DSA/FIPS 204)

**This is a research prototype, not production-ready.**

## Architecture & Key Patterns
- **GossipBFT** (see `code/GossipBFT.ts`): Implements a minimal BFT state consensus skeleton using:
  - Canonical hashing of proposals
  - Epoch/view binding for monotonicity
  - ML-DSA post-quantum signatures for all proposals and votes
  - Quorum commit logic (2f+1)
  - Event-driven (via `EventBus`) for network simulation
- **Federated Aggregation**: Implements robust aggregation algorithms for federated learning, including FLTrust, Multi-Krum, and Bulyan. (See relevant files in `code/`)

## Developer Workflows
- **No networking layer**: All communication is simulated via event bus or direct method calls.
- **No formal build/test scripts**: Run TypeScript files directly or use your preferred Node.js/TS workflow.
- **Dependencies**: Uses `@noble/post-quantum/ml-dsa` for post-quantum signatures and Node.js `crypto`.
- **No persistent storage**: All state is in-memory.

## Project-Specific Conventions
- **Epochs**: Always strictly monotonic per device (rollback protection enforced).
- **Proposal/State Hashing**: Canonical stringification (`deviceId:epoch:JSON.stringify(state)`) before hashing/signing.
- **Signature Validation**: All proposals and votes must be ML-DSA signed and verified using peer public keys.
- **Quorum**: Quorum is `2f+1` where `f = floor((n-1)/3)`.
- **EventBus**: All cross-node communication is via `EventBus.emit()` (see `OmegaEventBus`).

## Integration Points
- **ML-DSA**: All cryptographic operations use the FIPS 204 ML-DSA implementation from `@noble/post-quantum/ml-dsa`.
- **EventBus**: Simulates network communication; replace with real networking for production.

## Examples
- See `code/GossipBFT.ts` for BFT logic and signature usage.
- See `README.md` for design references and intended use cases.

## Limitations
- No networking, view change, timeout, or persistence logic is implemented.
- Not suitable for production or adversarial benchmarking without further work.

---
**For AI agents:**
- Follow the canonical hashing and signature patterns in `GossipBFT.ts`.
- Use the event-driven model for simulating distributed protocols.
- Reference the README for research context and limitations.
