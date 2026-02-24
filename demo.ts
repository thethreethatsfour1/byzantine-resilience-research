import { ByzantineRobustAggregator } from './ByzantineRobustAggregator.js';
import type { GradientUpdate } from './ByzantineRobustAggregator.js';

// --- simple demo config ---
const DIM = 8;
const DEVICES = 7;

// helper to make random gradients
function randomGradient(dim: number, scale = 1): Float64Array {
  const g = new Float64Array(dim);
  for (let i = 0; i < dim; i++) {
    g[i] = (Math.random() - 0.5) * scale;
  }
  return g;
}

// simulate honest + slightly noisy updates
function makeUpdates(): GradientUpdate[] {
  const updates: GradientUpdate[] = [];

  for (let i = 0; i < DEVICES; i++) {
    updates.push({
      deviceId: `device-${i}`,
      gradient: randomGradient(DIM, 0.2),
      sampleCount: 100,
    });
  }

  return updates;
}

async function main() {
  console.log('[DEMO] Byzantine Robust Aggregation demo starting…');

  const serverGradient = randomGradient(DIM, 0.1);
  const updates = makeUpdates();

  const agg = new ByzantineRobustAggregator(DEVICES, 0.2);

  const result = agg.robustAggregate(updates, serverGradient);

  console.log('[DEMO] Aggregated gradient:');
  console.log(Array.from(result).map(v => (typeof v === 'number' ? v.toFixed(6) : String(v))));
}

main().catch(err => {
  console.error('[DEMO] FAILED:', err);
  if (typeof process !== 'undefined' && process.exit) process.exit(1);
});