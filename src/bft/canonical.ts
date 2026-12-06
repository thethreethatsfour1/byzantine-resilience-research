/**
 * Canonical JSON for hashing and signing: object keys sorted by UTF-16 code units, no
 * whitespace, ECMAScript number and string serialisation. For the value subset it accepts this
 * matches RFC 8785 (JSON Canonicalization Scheme). Anything with more than one possible encoding
 * or no JSON meaning is REJECTED rather than silently dropped: undefined, NaN, +/-Infinity,
 * bigint, functions, symbols, sparse arrays, cycles and non-plain objects (Date, Map, Uint8Array...).
 * (The original GossipBFT hashed `JSON.stringify(state)`, which depends on key insertion order
 * and silently drops undefined fields.)
 */
import { createHash } from 'node:crypto';

export function canonicalJson(value: unknown): string {
  return enc(value, new Set<object>());
}

function enc(v: unknown, stack: Set<object>): string {
  if (v === null) return 'null';
  switch (typeof v) {
    case 'boolean':
      return v ? 'true' : 'false';
    case 'number':
      if (!Number.isFinite(v)) throw new TypeError(`canonicalJson: non-finite number ${v}`);
      return JSON.stringify(v);
    case 'string':
      return JSON.stringify(v);
    case 'object':
      break;
    default:
      throw new TypeError(`canonicalJson: unsupported type ${typeof v}`);
  }
  const o = v as object;
  if (stack.has(o)) throw new TypeError('canonicalJson: cyclic structure');
  stack.add(o);
  try {
    if (Array.isArray(o)) {
      const parts: string[] = [];
      for (let i = 0; i < o.length; i++) {
        if (!(i in o)) throw new TypeError('canonicalJson: sparse array');
        parts.push(enc(o[i], stack));
      }
      return `[${parts.join(',')}]`;
    }
    const proto = Object.getPrototypeOf(o);
    if (proto !== Object.prototype && proto !== null) throw new TypeError('canonicalJson: only plain objects are allowed');
    const rec = o as Record<string, unknown>;
    const keys = Object.keys(rec).sort();
    const parts = keys.map((k) => {
      const val = rec[k];
      if (val === undefined) throw new TypeError(`canonicalJson: undefined value at key ${JSON.stringify(k)}`);
      return `${JSON.stringify(k)}:${enc(val, stack)}`;
    });
    return `{${parts.join(',')}}`;
  } finally {
    stack.delete(o);
  }
}

export function sha256Hex(data: string | Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

export const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);
export const toHex = (b: Uint8Array): string => Buffer.from(b).toString('hex');
export const fromHex = (h: string): Uint8Array => {
  if (typeof h !== 'string' || h.length % 2 !== 0 || !/^[0-9a-f]*$/.test(h)) throw new TypeError('bad hex');
  return new Uint8Array(Buffer.from(h, 'hex'));
};
