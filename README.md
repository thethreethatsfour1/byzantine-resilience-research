# byzantine-resilience-research

# Byzantine-Robust Aggregation & Gossip BFT (Research Prototype)

## Status

⚠️ Research prototype — not production hardened.

This repository contains reference implementations exploring adversarial resilience primitives for distributed AI/agent systems.

**What is implemented**

- Byzantine-robust federated aggregation:
  - FLTrust weighting
  - Multi-Krum selection
  - Bulyan aggregation
  - Differential privacy noise (Gaussian)

- Lightweight gossip BFT skeleton:
  - Canonical hashing
  - Epoch/view binding
  - Post-quantum ML-DSA signatures
  - Quorum commit logic

---

## What this is NOT

This is intentionally **not** a full production consensus system.

Missing pieces include:

- networking layer
- view change / leader rotation
- timeout & liveness handling
- persistence / WAL
- adversarial benchmarking
- formal verification

---

## Intended use cases

This code is primarily useful for:

- research into adversarial federated learning
- experimentation with lightweight BFT state agreement
- future multi-agent or edge-node ASE deployments

It is **not recommended** for production deployment without substantial additional engineering and testing.

---

## Design references

- Blanchard et al., NeurIPS 2017 — Byzantine Gradient Descent  
- El Mhamdi et al., ICML 2018 — Bulyan  
- Cao et al., NDSS 2022 — FLTrust  
- Castro & Liskov 1999 — PBFT  
- Yin et al. 2019 — HotStuff  
- NIST FIPS 204 — ML-DSA

---

## License

TBD
