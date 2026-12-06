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
 * READ ONCE, BOUNDED (second review round, 2026-12-06): a Proxy is refused outright (it can answer
 * differently on every read, and its ownKeys/length traps can claim millions of entries for O(1)
 * attacker memory: 5,000,000 claimed keys cost 14.4 s inside one Object.keys call on Node 24); an
 * array's length is read exactly once; and with `maxChars` the encoder stops as soon as the output
 * would exceed the budget, so the work done on a hostile value is bounded by the budget, not by the
 * value. Without `maxChars` the output is byte-identical to before.
 * (The original GossipBFT hashed `JSON.stringify(state)`, which depends on key insertion order
 * and silently drops undefined fields.)
 */
import { createHash } from 'node:crypto';
import { types } from 'node:util';

/** Nesting deeper than this is refused (a Byzantine payload must not exhaust the call stack). */
export const MAX_CANONICAL_DEPTH = 64;

export function canonicalJson(value: unknown, maxDepth = MAX_CANONICAL_DEPTH, maxChars = Number.POSITIVE_INFINITY): string {
  return enc(value, new Set<object>(), 0, maxDepth, { left: maxChars });
}

const OVER_BUDGET = 'canonicalJson: encoding exceeds the size budget';

/** Charge `n` output characters against the budget; throws once it is exceeded. */
function spend(budget: { left: number }, n: number): void {
  budget.left -= n;
  if (budget.left < 0) throw new RangeError(OVER_BUDGET);
}

function enc(v: unknown, stack: Set<object>, depth: number, maxDepth: number, budget: { left: number }): string {
  if (v === null) {
    spend(budget, 4);
    return 'null';
  }
  switch (typeof v) {
    case 'boolean':
      spend(budget, v ? 4 : 5);
      return v ? 'true' : 'false';
    case 'number': {
      if (!Number.isFinite(v)) throw new TypeError(`canonicalJson: non-finite number ${v}`);
      const s = JSON.stringify(v);
      spend(budget, s.length);
      return s;
    }
    case 'string': {
      if (v.length + 2 > budget.left) throw new RangeError(OVER_BUDGET); // the encoding is at least length + 2
      const s = JSON.stringify(v);
      spend(budget, s.length);
      return s;
    }
    case 'object':
      break;
    default:
      throw new TypeError(`canonicalJson: unsupported type ${typeof v}`);
  }
  const o = v as object;
  if (types.isProxy(o)) throw new TypeError('canonicalJson: a Proxy is not data (it can answer differently on every read)');
  if (depth >= maxDepth) throw new TypeError(`canonicalJson: nesting deeper than ${maxDepth}`);
  if (stack.has(o)) throw new TypeError('canonicalJson: cyclic structure');
  stack.add(o);
  try {
    if (Array.isArray(o)) {
      const len = o.length; // read ONCE
      if (len > 0 && 2 * len + 1 > budget.left) throw new RangeError(OVER_BUDGET); // >= 1 char per element + commas + brackets
      spend(budget, 2 + Math.max(0, len - 1));
      const parts: string[] = [];
      for (let i = 0; i < len; i++) {
        if (!Object.prototype.hasOwnProperty.call(o, i)) throw new TypeError('canonicalJson: sparse array');
        parts.push(enc(o[i], stack, depth + 1, maxDepth, budget));
      }
      return `[${parts.join(',')}]`;
    }
    const proto = Object.getPrototypeOf(o);
    if (proto !== Object.prototype && proto !== null) throw new TypeError('canonicalJson: only plain objects are allowed');
    const rec = o as Record<string, unknown>;
    const keys = Object.keys(rec).sort();
    if (keys.length > 0 && 5 * keys.length + 1 > budget.left) throw new RangeError(OVER_BUDGET); // >= `"":0` per entry + commas + braces
    spend(budget, 2 + Math.max(0, keys.length - 1));
    const parts = keys.map((k) => {
      const val = rec[k];
      if (val === undefined) throw new TypeError(`canonicalJson: undefined value at key ${JSON.stringify(k)}`);
      const key = JSON.stringify(k);
      spend(budget, key.length + 1);
      return `${key}:${enc(val, stack, depth + 1, maxDepth, budget)}`;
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
