/**
 * @file GossipBFT.ts
 * @purpose Lightweight, Byzantine-resilient state consensus for device registries, 
 * utilizing ML-DSA (FIPS 204) post-quantum signatures and quorum certificates.
 * * * RESEARCH FOUNDATIONS:
 * [3] Lamport, Shostak, Pease — "The Byzantine Generals Problem", ACM TOPLAS 1982
 * [4] Castro & Liskov — "Practical Byzantine Fault Tolerance", OSDI 1999
 * [5] Yin et al. — "HotStuff: BFT Consensus with Linearity and Responsiveness", PODC 2019
 * [2] NIST FIPS 204 (ML-DSA) — Module-Lattice-Based Digital Signature Standard, 2024
 */

import * as crypto from 'crypto';
import { mlDsa65 } from './noble-legacy-api.ts'; // LEGACY-SHIM: was '@noble/post-quantum/ml-dsa'
import { EventBus } from './eventbus-shim.ts'; // LEGACY-SHIM: was '../../omega/OmegaEventBus'

export interface BFTStateProposal {
  deviceId: string;
  proposerId: string;
  state: Record<string, unknown>;
  epoch: number;           // Monotonically increasing sequence
  hash: string;            // SHA-256 of proposal contents
  signature: string;       // ML-DSA-65 signature (hex)
}

export interface BFTVote {
  proposalHash: string;
  voterId: string;
  vote: 'accept' | 'reject';
  epoch: number;
  signature: string;
}

export class GossipBFT {
  private readonly nodeId: string;
  private readonly f: number;
  private readonly quorum: number;
  
  private readonly proposals: Map<string, BFTStateProposal> = new Map();
  private readonly votes: Map<string, BFTVote[]> = new Map();
  private readonly committedEpochs: Map<string, number> = new Map();

  // ML-DSA Keypair for this specific edge node
  private readonly privateKey: Uint8Array;
  public readonly publicKey: Uint8Array;

  // Registry of peer public keys for signature validation
  private readonly peerPublicKeys: Map<string, Uint8Array> = new Map();

  constructor(nodeId: string, totalNodes: number, peerKeys: Map<string, Uint8Array>) {
    this.nodeId = nodeId;
    // [5] HotStuff / PBFT requires 3f + 1 nodes.
    this.f = Math.floor((totalNodes - 1) / 3);
    this.quorum = 2 * this.f + 1;
    this.peerPublicKeys = peerKeys;

    // [2] Generate Post-Quantum signing keys
    const keys = mlDsa65.keygen();
    this.privateKey = keys.secretKey;
    this.publicKey = keys.publicKey;
  }

  /**
   * [5] Leader proposes a state transition.
   */
  public propose(deviceId: string, state: Record<string, unknown>): BFTStateProposal {
    const epoch = (this.committedEpochs.get(deviceId) ?? 0) + 1;
    const content = `${deviceId}:${epoch}:${JSON.stringify(state)}`;
    const hash = crypto.createHash('sha256').update(content).digest('hex');

    // Sign the hash using ML-DSA (Post-Quantum)
    const signatureBytes = mlDsa65.sign(this.privateKey, Buffer.from(hash, 'hex'));
    
    const proposal: BFTStateProposal = {
      deviceId,
      proposerId: this.nodeId,
      state,
      epoch,
      hash,
      signature: Buffer.from(signatureBytes).toString('hex')
    };

    this.proposals.set(hash, proposal);
    EventBus.emit('bft:proposal', proposal); // Gossip to network
    return proposal;
  }

  /**
   * Replica validates the proposal and emits a vote.
   */
  public receiveProposal(proposal: BFTStateProposal): void {
    const currentEpoch = this.committedEpochs.get(proposal.deviceId) ?? 0;
    
    // 1. Rollback Protection (Strict Monotonicity)
    if (proposal.epoch <= currentEpoch) {
      EventBus.emit('bft:rollback_detected', { proposal, currentEpoch });
      return;
    }

    // 2. Hash Validation
    const expectedContent = `${proposal.deviceId}:${proposal.epoch}:${JSON.stringify(proposal.state)}`;
    const expectedHash = crypto.createHash('sha256').update(expectedContent).digest('hex');
    if (proposal.hash !== expectedHash) {
      this._castVote(proposal.hash, 'reject');
      return;
    }

    // 3. Post-Quantum Signature Validation
    const peerPub = this.peerPublicKeys.get(proposal.proposerId);
    if (!peerPub) return;

    const isValidSig = mlDsa65.verify(peerPub, Buffer.from(proposal.hash, 'hex'), Buffer.from(proposal.signature, 'hex'));
    if (!isValidSig) {
      EventBus.emit('bft:signature_invalid', { proposal });
      this._castVote(proposal.hash, 'reject');
      return;
    }

    this.proposals.set(proposal.hash, proposal);
    this._castVote(proposal.hash, 'accept');
  }

  /**
   * Collects votes. Reaching a Quorum (2f+1) commits the state.
   */
  public receiveVote(vote: BFTVote): void {
    const peerPub = this.peerPublicKeys.get(vote.voterId);
    if (!peerPub) return;

    // Validate vote signature
    const isValid = mlDsa65.verify(peerPub, Buffer.from(vote.proposalHash, 'hex'), Buffer.from(vote.signature, 'hex'));
    if (!isValid) return;

    const currentVotes = this.votes.get(vote.proposalHash) ?? [];
    
    // Prevent double voting
    if (currentVotes.some(v => v.voterId === vote.voterId)) return;
    
    currentVotes.push(vote);
    this.votes.set(vote.proposalHash, currentVotes);

    const acceptCount = currentVotes.filter(v => v.vote === 'accept').length;

    // [4] Check for Quorum Certificate
    if (acceptCount >= this.quorum) {
      this._commit(vote.proposalHash);
    }
  }

  private _castVote(proposalHash: string, vote: 'accept' | 'reject'): void {
    const signatureBytes = mlDsa65.sign(this.privateKey, Buffer.from(proposalHash, 'hex'));
    
    const bftVote: BFTVote = {
      proposalHash,
      voterId: this.nodeId,
      vote,
      epoch: Date.now(),
      signature: Buffer.from(signatureBytes).toString('hex')
    };

    EventBus.emit('bft:vote', bftVote);
  }

  private _commit(proposalHash: string): void {
    const proposal = this.proposals.get(proposalHash);
    if (!proposal) return;

    // Advance the state machine
    this.committedEpochs.set(proposal.deviceId, proposal.epoch);

    EventBus.emit('bft:committed', {
      deviceId: proposal.deviceId,
      epoch: proposal.epoch,
      state: proposal.state,
      quorumAchieved: true
    });
  }
}