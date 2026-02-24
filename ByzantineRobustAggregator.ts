/**
 * @file ByzantineRobustAggregator.ts
 * @purpose Production-grade, Byzantine-robust federated learning aggregation.
 * * * RESEARCH FOUNDATIONS:
 * [6] Blanchard et al. — "Machine Learning with Adversaries: Byzantine Tolerant Gradient Descent", NeurIPS 2017
 * [7] El Mhamdi et al. — "The Hidden Vulnerability of Distributed Learning in Byzantium", ICML 2018
 * [8] Cao et al. — "FLTrust: Byzantine-robust Federated Learning via Trust Bootstrapping", NDSS 2022
 * [11] Dwork et al. — "Calibrating Noise to Sensitivity in Private Data Analysis", TCC 2006
 */

import * as crypto from 'crypto';

export interface GradientUpdate {
  deviceId: string;
  gradient: Float64Array;
  sampleCount: number;
}

export class ByzantineRobustAggregator {
  private readonly MAX_NORM = 10.0;               // Gradient clipping threshold
  private readonly PRIVACY_EPSILON = 1.0;         // Differential privacy budget (ε)
  private readonly PRIVACY_DELTA = 1e-5;          // Differential privacy bounds (δ)
  private readonly f: number;                     // Max Byzantine nodes tolerated

  constructor(totalDevices: number, byzantineFraction = 0.3) {
    this.f = Math.floor(totalDevices * byzantineFraction);
    if (totalDevices < 3 * this.f + 1) {
      throw new Error(`[BFT-AGG] Insufficient honest nodes to guarantee safety. Need n >= 3f+1.`);
    }
  }

  /**
   * Main pipeline: Clip -> FLTrust -> Multi-Krum -> Bulyan -> Differential Privacy
   */
  public robustAggregate(updates: GradientUpdate[], serverCleanGradient: Float64Array): Float64Array {
    if (updates.length === 0) throw new Error('[BFT-AGG] Empty gradient update list.');

    // 1. Defend against scaling attacks: Clip gradients to MAX_NORM
    const clippedUpdates = updates.map(u => ({
      deviceId: u.deviceId,
      gradient: this._clipGradient(u.gradient),
      sampleCount: u.sampleCount
    }));

    // 2. [8] FLTrust Pre-filtering: Weight by cosine similarity to server's clean gradient
    const trustedUpdates = this._applyFLTrust(clippedUpdates, serverCleanGradient);

    if (trustedUpdates.length < 2 * this.f + 3) {
      throw new Error('[BFT-AGG] Insufficient trusted gradients post-FLTrust filtering.');
    }

    // 3. [6] Multi-Krum Selection: Find the geometric median cluster
    const krumSelected = this._multiKrum(trustedUpdates);

    // 4. [7] Bulyan Aggregation: Coordinate-wise trimmed mean on Krum survivors
    const bulyanAggregate = this._bulyan(krumSelected);

    // 5. [11] Differential Privacy: Add calibrated Gaussian noise
    return this._addGaussianDP(bulyanAggregate);
  }

  /**
   * FLTrust [8]: Bootstraps trust using a small server-side root dataset.
   * Filters out gradients moving in the opposite direction of the true gradient.
   */
  private _applyFLTrust(updates: GradientUpdate[], serverGradient: Float64Array): GradientUpdate[] {
    const trusted: GradientUpdate[] = [];
    const serverNorm = this._l2Norm(serverGradient);

    for (const update of updates) {
      const sim = this._cosineSimilarity(update.gradient, serverGradient);
      const reluSim = Math.max(0, sim);

      if (reluSim > 0) {
        const updateNorm = this._l2Norm(update.gradient);
        const normalizedGradient = new Float64Array(update.gradient.length);
        
        // Scale to server norm and weight by similarity
        for (let i = 0; i < normalizedGradient.length; i++) {
          normalizedGradient[i] = reluSim * (update.gradient[i] / updateNorm) * serverNorm;
        }

        trusted.push({
          deviceId: update.deviceId,
          gradient: normalizedGradient,
          sampleCount: update.sampleCount
        });
      }
    }
    return trusted;
  }

  /**
   * Multi-Krum [6]: Selects n - f - 2 gradients that are closest to their neighbors.
   */
  private _multiKrum(updates: GradientUpdate[]): GradientUpdate[] {
    const n = updates.length;
    const selectCount = n - this.f - 2;
    if (selectCount <= 0) throw new Error('[BFT-AGG] Krum parameters invalid for current participant count.');

    const scores = updates.map((_, i) => {
      const distances = updates
        .map((_, j) => (i === j ? Infinity : this._squaredL2(updates[i].gradient, updates[j].gradient)))
        .sort((a, b) => a - b);

      // Sum of (n - f - 2) closest neighbors
      const score = distances.slice(0, n - this.f - 1).reduce((sum, d) => sum + d, 0);
      return { idx: i, score };
    });

    scores.sort((a, b) => a.score - b.score);
    return scores.slice(0, selectCount).map(s => updates[s.idx]);
  }

  /**
   * Bulyan [7]: Coordinate-wise trimmed mean to remove statistical outliers 
   * from the Krum-selected cluster.
   */
  private _bulyan(updates: GradientUpdate[]): Float64Array {
    const n = updates.length;
    const trim = Math.floor(this.f / 2);
    const dim = updates[0].gradient.length;
    const aggregate = new Float64Array(dim);

    if (n - 2 * trim <= 0) {
      throw new Error('[BFT-AGG] Bulyan trimming removes all gradients. Check parameters.');
    }

    for (let d = 0; d < dim; d++) {
      const values = updates.map(u => u.gradient[d]).sort((a, b) => a - b);
      const trimmed = values.slice(trim, n - trim);
      aggregate[d] = trimmed.reduce((sum, v) => sum + v, 0) / trimmed.length;
    }

    return aggregate;
  }

  /**
   * Differential Privacy [11]: Adds calibrated Gaussian noise.
   * Scale is determined by the clipping sensitivity (MAX_NORM) and privacy budget.
   */
  private _addGaussianDP(gradient: Float64Array): Float64Array {
    const scale = (this.MAX_NORM / this.PRIVACY_EPSILON) * Math.sqrt(2 * Math.log(1.25 / this.PRIVACY_DELTA));
    const noisyGradient = new Float64Array(gradient.length);

    for (let i = 0; i < gradient.length; i++) {
      noisyGradient[i] = gradient[i] + this._boxMullerTransform(0, scale);
    }

    return noisyGradient;
  }

  private _clipGradient(gradient: Float64Array): Float64Array {
    const norm = this._l2Norm(gradient);
    if (norm <= this.MAX_NORM) return gradient;
    
    const scale = this.MAX_NORM / norm;
    const clipped = new Float64Array(gradient.length);
    for (let i = 0; i < gradient.length; i++) clipped[i] = gradient[i] * scale;
    return clipped;
  }

  private _squaredL2(a: Float64Array, b: Float64Array): number {
    let sum = 0;
    for (let i = 0; i < a.length; i++) sum += (a[i] - b[i]) ** 2;
    return sum;
  }

  private _l2Norm(a: Float64Array): number {
    let sum = 0;
    for (let i = 0; i < a.length; i++) sum += a[i] ** 2;
    return Math.sqrt(sum);
  }

  private _cosineSimilarity(a: Float64Array, b: Float64Array): number {
    let dot = 0;
    for (let i = 0; i < a.length; i++) dot += a[i] * b[i];
    return dot / (this._l2Norm(a) * this._l2Norm(b) + 1e-10);
  }

  private _boxMullerTransform(mean: number, stdDev: number): number {
    const u1 = Math.random();
    const u2 = Math.random();
    const z0 = Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
    return mean + stdDev * z0;
  }
}