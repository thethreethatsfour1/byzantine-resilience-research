// LEGACY-SHIM. The original GossipBFT imported `mlDsa65` from '@noble/post-quantum/ml-dsa' and
// called `sign(secretKey, msg)` and `verify(publicKey, msg, sig)`. Against its own pinned
// dependency (@noble/post-quantum ^0.5.4) all three are wrong: the export is `ml_dsa65`, the
// subpath must be 'ml-dsa.js' (package exports map), and the argument order is
// `sign(msg, secretKey)` / `verify(sig, msg, publicKey)`. This adapter exists only so the original
// protocol LOGIC can execute in test/legacy_witness.test.ts. It adds no checks of its own.
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

export const mlDsa65 = {
  keygen: () => ml_dsa65.keygen(),
  sign: (secretKey: Uint8Array, msg: Uint8Array): Uint8Array => ml_dsa65.sign(new Uint8Array(msg), new Uint8Array(secretKey)),
  verify: (publicKey: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean => {
    try {
      return ml_dsa65.verify(new Uint8Array(sig), new Uint8Array(msg), new Uint8Array(publicKey));
    } catch {
      return false;
    }
  },
};
