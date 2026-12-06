/**
 * Signature schemes behind one interface. ML-DSA-65 (NIST FIPS 204, via @noble/post-quantum) is the
 * default; Ed25519 (node:crypto) is offered for large simulation campaigns because it is ~80x
 * faster to sign here. The protocol's safety argument only needs an EUF-CMA secure scheme, so the
 * choice changes cost, not correctness. `verify` never throws: malformed input is simply invalid.
 */
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign as edSign, verify as edVerify } from 'node:crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { sha256Hex } from './canonical.ts';

export interface KeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}
export interface SignatureScheme {
  readonly name: string;
  keygen(): KeyPair;
  sign(msg: Uint8Array, secretKey: Uint8Array): Uint8Array;
  verify(sig: Uint8Array, msg: Uint8Array, publicKey: Uint8Array): boolean;
}

export const mlDsa65: SignatureScheme = {
  name: 'ML-DSA-65 (FIPS 204)',
  keygen: () => {
    const k = ml_dsa65.keygen();
    return { publicKey: k.publicKey, secretKey: k.secretKey };
  },
  sign: (msg, secretKey) => ml_dsa65.sign(msg, secretKey),
  verify: (sig, msg, publicKey) => {
    try {
      return ml_dsa65.verify(sig, msg, publicKey);
    } catch {
      return false;
    }
  },
};

export const ed25519: SignatureScheme = {
  name: 'Ed25519',
  keygen: () => {
    const k = generateKeyPairSync('ed25519');
    return {
      publicKey: new Uint8Array(k.publicKey.export({ format: 'der', type: 'spki' })),
      secretKey: new Uint8Array(k.privateKey.export({ format: 'der', type: 'pkcs8' })),
    };
  },
  sign: (msg, secretKey) =>
    new Uint8Array(edSign(null, msg, createPrivateKey({ key: Buffer.from(secretKey), format: 'der', type: 'pkcs8' }))),
  verify: (sig, msg, publicKey) => {
    try {
      return edVerify(null, msg, createPublicKey({ key: Buffer.from(publicKey), format: 'der', type: 'spki' }), sig);
    } catch {
      return false;
    }
  },
};

/**
 * Memoise verification results (a signature check is a pure function of key, message and
 * signature). Simulations share one cache across replicas to avoid re-checking the same ML-DSA
 * signature dozens of times; results are identical to uncached verification.
 */
export function cachedVerify(scheme: SignatureScheme): SignatureScheme & { readonly hits: () => number } {
  const memo = new Map<string, boolean>();
  let hits = 0;
  return {
    name: `${scheme.name} (verify-cached)`,
    keygen: () => scheme.keygen(),
    sign: (m, k) => scheme.sign(m, k),
    verify: (sig, msg, pub) => {
      const key = sha256Hex(Buffer.concat([Buffer.from(sha256Hex(pub)), Buffer.from(sha256Hex(msg)), Buffer.from(sha256Hex(sig))]));
      const prior = memo.get(key);
      if (prior !== undefined) {
        hits++;
        return prior;
      }
      const ok = scheme.verify(sig, msg, pub);
      memo.set(key, ok);
      return ok;
    },
    hits: () => hits,
  };
}
