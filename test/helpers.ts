import { SimNet, type NetOptions } from '../src/bft/net.ts';
import { type BftMessage, Replica, designatedProposer } from '../src/bft/gossipBft.ts';
import type { KeyPair, SignatureScheme } from '../src/bft/scheme.ts';
import { type Rng, seededRng } from '../src/rng.ts';

export interface Cluster {
  rng: Rng;
  net: SimNet<BftMessage>;
  ids: string[];
  keys: Map<string, KeyPair>;
  members: Map<string, Uint8Array>;
  chain: string;
  replicas: Map<string, Replica>; // honest replicas only
  scheme: SignatureScheme;
  proposerFor: (deviceId: string, epoch: number) => string;
}

/**
 * n members r0..r(n-1). Members listed in `byzantine` get keys and a network inbox (recorded in
 * `inbox`) but no honest Replica: the test drives them.
 */
export function cluster(
  n: number,
  scheme: SignatureScheme,
  opts: { seed?: number; net?: NetOptions; byzantine?: string[]; keys?: Map<string, KeyPair> } = {},
): Cluster & { inbox: Map<string, BftMessage[]> } {
  const rng = seededRng(opts.seed ?? 1);
  const net = new SimNet<BftMessage>(rng, opts.net ?? {});
  const ids = Array.from({ length: n }, (_, i) => `r${i}`);
  const keys = opts.keys ?? new Map(ids.map((id) => [id, scheme.keygen()] as const));
  const members = new Map(ids.map((id) => [id, (keys.get(id) as KeyPair).publicKey] as const));
  const chain = 'test-chain';
  const replicas = new Map<string, Replica>();
  const inbox = new Map<string, BftMessage[]>();
  const byz = new Set(opts.byzantine ?? []);
  for (const id of ids) {
    if (byz.has(id)) {
      inbox.set(id, []);
      net.register(id, (_from, msg) => (inbox.get(id) as BftMessage[]).push(msg));
      continue;
    }
    const r = new Replica({
      id,
      chain,
      members,
      scheme,
      secretKey: (keys.get(id) as KeyPair).secretKey,
      send: (to, msg) => (to === '*' ? net.broadcast(id, msg) : net.send(id, to, msg)),
    });
    replicas.set(id, r);
    net.register(id, (from, msg) => r.receive(from, msg));
  }
  return { rng, net, ids, keys, members, chain, replicas, scheme, inbox, proposerFor: (d, e) => designatedProposer(ids, chain, d, e, 0) };
}

export const legacyUrl = (file: string): string => new URL(`../legacy/${file}`, import.meta.url).href;
