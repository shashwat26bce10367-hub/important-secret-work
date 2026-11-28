/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

export type WorkerTaskType =
  | 'AGGREGATE_EVENTS'
  | 'CORRELATION_GRAPH'
  | 'RISK_ANALYSIS'
  | 'EVIDENCE_INTEGRITY_CHECK';

export type WorkerTaskState =
  | 'QUEUED'
  | 'RUNNING'
  | 'COMPLETED'
  | 'CANCELLED'
  | 'TIMED_OUT'
  | 'FAILED';

export type WorkerHealthStatus =
  | 'IDLE'
  | 'BUSY'
  | 'UNAVAILABLE'
  | 'TERMINATED';

export interface BaseWorkerRequest<T = unknown> {
  id: string;
  type: WorkerTaskType;
  payload: T;
  timeoutMs?: number;
}

export interface BaseWorkerResponse<R = unknown> {
  id: string;
  type: WorkerTaskType;
  success: boolean;
  result?: R;
  error?: string;
  durationMs: number;
}

// 1. AGGREGATE_EVENTS Types
export interface AggregateEventsPayload {
  events: Array<{
    id: string;
    timestamp: string | number;
    severity?: string;
    agent_id?: string;
    resource_id?: string;
    category?: string;
  }>;
}

export interface AggregateEventsResult {
  totalCount: number;
  bySeverity: Record<string, number>;
  byAgent: Record<string, number>;
  byResource: Record<string, number>;
  timeBuckets: Array<{ bucket: string; count: number }>;
}

// 2. CORRELATION_GRAPH Types
export interface CorrelationGraphPayload {
  nodes: Array<{ id: string; label: string; kind: 'agent' | 'resource' | 'incident' }>;
  links: Array<{ source: string; target: string; weight?: number }>;
}

export interface CorrelationGraphResult {
  nodeClusters: Record<string, string[]>;
  densityScore: number;
  isolatedNodeIds: string[];
}

// 3. RISK_ANALYSIS Types
export interface RiskAnalysisPayload {
  actors: Array<{
    id: string;
    priorTrustScore: number;
    violationCount: number;
    confidentialAccessCount: number;
  }>;
}

export interface RiskAnalysisResult {
  actorRiskScores: Record<string, { riskScore: number; riskTier: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' }>;
  averageRisk: number;
}

// 4. EVIDENCE_INTEGRITY_CHECK Types
export type EvidenceVerificationStatus =
  | 'VERIFIED'
  | 'VERIFIED_WITH_TRUSTED_CHECKPOINT'
  | 'UNANCHORED_HASH_CHAIN'
  | 'PAYLOAD_NOT_AVAILABLE_FOR_RECOMPUTATION'
  | 'INVALID_PAYLOAD_HASH'
  | 'INVALID_LINK_HASH'
  | 'BROKEN_CHAIN'
  | 'MISSING_RECORD'
  | 'DUPLICATE_RECORD'
  | 'INVALID_SEQUENCE'
  | 'INVALID_GENESIS'
  | 'INVALID_MERKLE_PROOF'
  | 'VERIFICATION_ERROR';

export interface EvidenceRecordInput {
  index: number;
  recordId: string;
  payload?: Record<string, unknown>;
  payloadHash: string;
  previousHash: string;
  currentHash: string;
}

export interface TrustedCheckpoint {
  checkpointId: string;
  expectedChainHead: string;
  timestamp: string;
  provenance: string;
  isIndependentlyTrusted: boolean;
  expectedMerkleRoot?: string;
  authenticatedPayloadDigests?: string[];
}

export interface MerkleInclusionProof {
  leafHash: string;
  leafIndex: number;
  siblings: Array<{ position: 'left' | 'right'; hash: string }>;
  expectedRoot: string;
}

export interface EvidenceIntegrityPayload {
  chain: EvidenceRecordInput[];
  trustedCheckpoint?: TrustedCheckpoint;
  merkleProof?: MerkleInclusionProof;
  genesisHash?: string;
}

export interface EvidenceIntegrityResult {
  verified: boolean;
  status: EvidenceVerificationStatus;
  brokenLinkIndex: number | null;
  recordsVerified: number;
  details?: string;
  chainHead?: string;
  authoritative?: false;
  verificationScope?:
    | 'COMPLETE_CANONICAL_PAYLOAD_AND_CHAIN'
    | 'INCOMPLETE_MISSING_PAYLOAD'
    | 'FAILED';
  checksPassed?: string[];
  checksFailed?: string[];
  checksIncomplete?: string[];
  missingPayloadIndices?: number[];
  checkpointStatus?: {
    verified: boolean;
    checkpointId?: string;
    provenance?: string;
    isIndependentlyTrusted?: boolean;
    authenticatesPayloadDigests?: boolean;
  };
  merkleStatus?: {
    verified: boolean;
    computedRoot?: string;
    expectedRoot?: string;
  };
}
