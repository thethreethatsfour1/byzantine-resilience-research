/**
 * Canonical JSON for hashing and signing: object keys sorted by UTF-16 code units, no
 * whitespace, ECMAScript number and string serialisation, the same rules RFC 8785 (JSON
 * Canonicalization Scheme) uses for these value types. REJECTED (throws): undefined, NaN,
 * +/-Infinity, bigint, functions, symbols, sparse arrays, cycles, nesting deeper than
 * MAX_CANONICAL_DEPTH and non-plain objects (Date, Map, Uint8Array...). NOT rejected, so several JS
 * values share one encoding: -0 encodes as 0 (as in RFC 8785), non-index properties of arrays are
 * ignored, and lone surrogates are escaped as \uXXXX (valid JSON, not I-JSON). The replica never
 * stores the value it was handed; it stores JSON.parse of this encoding, so values that hash alike
 * are also stored alike.
 * (The original GossipBFT hashed `JSON.stringify(state)`, which depends on key insertion order
 * and silently drops undefined fields.)
 */
import { createHash } from 'node:crypto';

/** Nesting deeper than this is refused (a Byzantine payload must not exhaust the call stack). */
export const MAX_CANONICAL_DEPTH = 64;

export function canonicalJson(value: unknown, maxDepth = MAX_CANONICAL_DEPTH): string {
  return enc(value, new Set<object>(), 0, maxDepth);
}

function enc(v: unknown, stack: Set<object>, depth: number, maxDepth: number): string {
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
  if (depth >= maxDepth) throw new TypeError(`canonicalJson: nesting deeper than ${maxDepth}`);
  if (stack.has(o)) throw new TypeError('canonicalJson: cyclic structure');
  stack.add(o);
  try {
    if (Array.isArray(o)) {
      const parts: string[] = [];
      for (let i = 0; i < o.length; i++) {
        if (!(i in o)) throw new TypeError('canonicalJson: sparse array');
        parts.push(enc(o[i], stack, depth + 1, maxDepth));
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
      return `${JSON.stringify(k)}:${enc(val, stack, depth + 1, maxDepth)}`;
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
