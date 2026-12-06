/**
 * In-memory asynchronous network for simulation. Messages are deep-copied on send (no shared
 * references between replicas), delivered in a seeded random order (reordering), and can be
 * duplicated or dropped at configurable rates. A `tamper` hook lets tests play a network adversary
 * that rewrites or drops envelopes in transit. There is no real networking here, by design.
 */
import type { Rng } from '../rng.ts';

export interface Envelope<M> {
  from: string;
  to: string;
  msg: M;
}
export interface NetOptions {
  dropRate?: number;
  duplicateRate?: number;
}

export class SimNet<M> {
  private readonly rng: Rng;
  private readonly dropRate: number;
  private readonly duplicateRate: number;
  private readonly handlers = new Map<string, (from: string, msg: M) => void>();
  private queue: Envelope<M>[] = [];
  delivered = 0;
  dropped = 0;
  /** Network adversary hook: return a (possibly modified) envelope, or null to drop it. */
  tamper: ((env: Envelope<M>) => Envelope<M> | null) | null = null;

  constructor(rng: Rng, opts: NetOptions = {}) {
    this.rng = rng;
    this.dropRate = opts.dropRate ?? 0;
    this.duplicateRate = opts.duplicateRate ?? 0;
  }

  register(id: string, handler: (from: string, msg: M) => void): void {
    this.handlers.set(id, handler);
  }

  ids(): string[] {
    return [...this.handlers.keys()];
  }

  send(from: string, to: string, msg: M): void {
    const env = { from, to, msg: structuredClone(msg) };
    this.queue.push(env);
    if (this.duplicateRate > 0 && this.rng.next() < this.duplicateRate) this.queue.push({ from, to, msg: structuredClone(msg) });
  }

  broadcast(from: string, msg: M): void {
    for (const id of this.handlers.keys()) if (id !== from) this.send(from, id, msg);
  }

  pending(): number {
    return this.queue.length;
  }

  /** Deliver one uniformly chosen queued message. Returns false when the queue is empty. */
  step(): boolean {
    if (this.queue.length === 0) return false;
    const i = this.rng.int(this.queue.length);
    const last = this.queue.length - 1;
    const env = this.queue[i] as Envelope<M>;
    this.queue[i] = this.queue[last] as Envelope<M>;
    this.queue.pop();
    if (this.dropRate > 0 && this.rng.next() < this.dropRate) {
      this.dropped++;
      return true;
    }
    const final = this.tamper ? this.tamper(env) : env;
    if (!final) {
      this.dropped++;
      return true;
    }
    const h = this.handlers.get(final.to);
    if (h) {
      this.delivered++;
      h(final.from, final.msg);
    }
    return true;
  }

  run(maxSteps = 1_000_000): number {
    let n = 0;
    while (n < maxSteps && this.step()) n++;
    return n;
  }
}
