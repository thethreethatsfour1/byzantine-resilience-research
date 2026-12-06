/** Small dense-vector helpers. Every binary op checks dimensions and throws on mismatch. */
export type Vec = Float64Array;

function sameDim(a: Vec, b: Vec): void {
  if (a.length !== b.length) throw new RangeError(`dimension mismatch: ${a.length} vs ${b.length}`);
}

export function dot(a: Vec, b: Vec): number {
  sameDim(a, b);
  let s = 0;
  for (let i = 0; i < a.length; i++) s += (a[i] as number) * (b[i] as number);
  return s;
}

export function norm(a: Vec): number {
  return Math.sqrt(dot(a, a));
}

export function sqDist(a: Vec, b: Vec): number {
  sameDim(a, b);
  let s = 0;
  for (let i = 0; i < a.length; i++) {
    const d = (a[i] as number) - (b[i] as number);
    s += d * d;
  }
  return s;
}

export function scale(a: Vec, k: number): Vec {
  const out = new Float64Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = (a[i] as number) * k;
  return out;
}

export function sub(a: Vec, b: Vec): Vec {
  sameDim(a, b);
  const out = new Float64Array(a.length);
  for (let i = 0; i < a.length; i++) out[i] = (a[i] as number) - (b[i] as number);
  return out;
}

/** Arithmetic mean of a non-empty list of equal-dimension vectors. */
export function mean(vs: readonly Vec[]): Vec {
  const first = vs[0];
  if (!first) throw new RangeError('mean of an empty list');
  const out = new Float64Array(first.length);
  for (const v of vs) {
    sameDim(first, v);
    for (let i = 0; i < v.length; i++) out[i] = (out[i] as number) + (v[i] as number);
  }
  for (let i = 0; i < out.length; i++) out[i] = (out[i] as number) / vs.length;
  return out;
}

/** Coordinate-wise standard deviation (population form) of a non-empty list. */
export function coordStd(vs: readonly Vec[]): Vec {
  const mu = mean(vs);
  const out = new Float64Array(mu.length);
  for (const v of vs) for (let i = 0; i < v.length; i++) out[i] = (out[i] as number) + ((v[i] as number) - (mu[i] as number)) ** 2;
  for (let i = 0; i < out.length; i++) out[i] = Math.sqrt((out[i] as number) / vs.length);
  return out;
}

export function filled(d: number, value: number): Vec {
  return new Float64Array(d).fill(value);
}
