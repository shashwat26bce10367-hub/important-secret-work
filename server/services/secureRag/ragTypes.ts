import type {
  DataProtectionClassification,
  RagSourceOriginType,
} from '../../types.ts';
import type { AgentCitationRecord } from '../agentRuntime/agentRuntimeTypes.ts';

export type RagDocumentFormat = 'TEXT' | 'MARKDOWN' | 'JSON';

export type EmbeddingProviderMode =
  | 'GEMINI_EMBEDDING_2'
  | 'HYBRID_LEXICAL_HASH_LOCAL';

export interface RagActorScope {
  actor: string;
  actorKey: string;
  actorRole: string;
  tenantId: string;
}

export interface RagIngestionInput {
  docId?: string;
  logicalDocKey?: string;
  title: string;
  format?: RagDocumentFormat;
  content: string;
  sourceOrigin?: RagSourceOriginType;
  ownerAgentId?: string;
  classification?: DataProtectionClassification;
  permittedRoles?: string[];
  permittedAgentIds?: string[];
  metadata?: Record<string, string>;
  chunkSize?: number;
  chunkOverlap?: number;
  isSyntheticDemo?: boolean;
}

export interface RagSearchInput {
  agentId: string;
  query: string;
  topK?: number;
  docFilterIds?: string[];
  delegationId?: string | null;
  includeClassifications?: DataProtectionClassification[];
  isSyntheticDemo?: boolean;
}

export interface RagDocumentView {
  docId: string;
  logicalDocKey: string;
  title: string;
  sourceOrigin: RagSourceOriginType;
  ownerAgentId: string;
  tenantId: string;
  ownerActorKey: string | null;
  classification: DataProtectionClassification;
  permittedRoles: string[];
  permittedAgentIds: string[];
  version: number;
  supersedesDocId: string | null;
  outdated: boolean;
  deleted: boolean;
  revoked: boolean;
  trustStatus: 'TRUSTED' | 'UNTRUSTED' | 'QUARANTINED';
  embeddingProvider: EmbeddingProviderMode;
  chunkCount: number;
  contentDigest: string;
  metadata: Record<string, string>;
  createdAt: string;
  updatedAt: string;
}

export interface RagIngestionResult {
  ok: boolean;
  decision: 'ALLOW' | 'QUARANTINE' | 'BLOCK';
  statusCode: number;
  reason: string;
  duplicateOfDocId: string | null;
  document: RagDocumentView | null;
  embeddingProvider: EmbeddingProviderMode;
  auditRecordId: string | null;
  oracleEvidenceId: string | null;
  phantomIncidentId: string | null;
  proofLoopDigest: string;
}

export interface RagSearchHit {
  docId: string;
  chunkId: string;
  embeddingId: string;
  title: string;
  version: number;
  sourceOrigin: RagSourceOriginType;
  classification: DataProtectionClassification;
  similarityScore: number;
  chunkDigest: string;
  contentDigest: string;
  safeContent: string;
  redacted: boolean;
  metadataSanitized: Record<string, string>;
}

export interface RagSearchResult {
  ok: boolean;
  retrievalId: string;
  decision: 'ALLOW' | 'ALLOW_PARTIAL' | 'BLOCK' | 'QUARANTINE';
  reason: string;
  embeddingProvider: EmbeddingProviderMode;
  cacheHit: boolean;
  hits: RagSearchHit[];
  citations: AgentCitationRecord[];
  blockedItems: Array<{
    docId: string;
    chunkId: string;
    reasonCode: string;
    detail: string;
  }>;
  auditRecordId: string | null;
  oracleEvidenceId: string | null;
  proofLoopDigest: string;
}

export interface RagRetrievalPromptContext {
  allowed: boolean;
  decision: RagSearchResult['decision'];
  hits: RagSearchHit[];
  citations: AgentCitationRecord[];
  blockedCount: number;
  blockedReasons: string[];
  embeddingProvider: EmbeddingProviderMode;
  promptEnvelopeText: string;
  auditRecordId: string | null;
  oracleEvidenceId: string | null;
}

export interface RagStatusSnapshot {
  embeddingProvider: EmbeddingProviderMode;
  embeddingDisclaimer: string;
  corpusMutationVersion: number;
  totalDocuments: number;
  activeDocuments: number;
  outdatedDocuments: number;
  quarantinedDocuments: number;
  revokedOrDeletedDocuments: number;
  totalEmbeddings: number;
  activeEmbeddings: number;
  cacheEntries: number;
}
