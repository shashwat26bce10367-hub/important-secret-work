import type {
  AiMemoryPoisoningAssessment,
  DataProtectionClassification,
  MemoryRecordStatus,
  MemoryScopeType,
  MemorySourceType,
} from '../../types.ts';

export type AgentMemoryCategory =
  | 'WORKING'
  | 'EPISODIC'
  | 'SEMANTIC'
  | 'PROCEDURAL';

export type AgentMemorySensitivity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type AgentMemoryPersistenceScope =
  | 'PROCESS_LOCAL_RAM'
  | 'FIRESTORE_OPERATOR_REST';

export interface AgentMemoryActorScope {
  actor: string;
  actorKey: string;
  actorRole: string;
  tenantId: string;
  firebaseIdToken?: string | null;
}

export interface AgentMemoryCreateInput {
  agentId: string;
  category?: AgentMemoryCategory;
  scope?: MemoryScopeType;
  sourceType?: MemorySourceType;
  sourceRef?: string;
  sourceProvenance?: string;
  classification?: DataProtectionClassification;
  sensitivity?: AgentMemorySensitivity;
  namespace?: string;
  title: string;
  content: string;
  summary?: string;
  taskId?: string | null;
  correlationId?: string | null;
  ttlMinutes?: number | null;
  retentionDays?: number | null;
  writeNonce?: string;
  delegationIdRequired?: boolean;
  isSyntheticDemo?: boolean;
  persistToFirestore?: boolean;
}

export interface AgentMemoryUpdateInput {
  content: string;
  reason: string;
  title?: string;
  summary?: string;
  sensitivity?: AgentMemorySensitivity;
  ttlMinutes?: number | null;
  persistToFirestore?: boolean;
}

export interface AgentMemorySearchInput {
  agentId?: string;
  query?: string;
  category?: AgentMemoryCategory;
  tenantId?: string;
  includeExpired?: boolean;
  includeRevoked?: boolean;
  limit?: number;
  maxSummaryChars?: number;
}

export interface AgentMemoryView {
  memoryId: string;
  ownerAgentId: string;
  category: AgentMemoryCategory;
  scope: MemoryScopeType;
  sourceType: MemorySourceType;
  sourceRef: string;
  sourceProvenance: string;
  classification: DataProtectionClassification;
  sensitivity: AgentMemorySensitivity;
  namespace: string;
  title: string;
  summary: string;
  sanitizedPreview: string;
  content?: string;
  status: MemoryRecordStatus;
  currentVersion: number;
  contentDigest: string;
  versionChainHeadDigest: string;
  trustScore: number;
  poisoningDetected: boolean;
  tamperDetected: boolean;
  tenantId: string;
  ownerActorKey: string | null;
  taskId: string | null;
  correlationId: string | null;
  memoryTrustMode: 'NON_AUTHORITATIVE_CONTEXT_ONLY';
  createdAt: string;
  createdBy: string;
  updatedAt: string;
  expiresAt: string | null;
  persistenceScope: AgentMemoryPersistenceScope;
  auditRecordId: string | null;
  oracleEvidenceId: string | null;
  proofLoopDigest: string;
}

export interface AgentMemoryOperationResult {
  ok: boolean;
  decision: 'ALLOW' | 'ALLOW_WITH_REDACTION' | 'DENY' | 'BLOCK' | 'QUARANTINE';
  statusCode: number;
  reason: string;
  violationCode: string | null;
  memory: AgentMemoryView | null;
  poisoningAssessment: AiMemoryPoisoningAssessment | null;
  dlpEventId: string | null;
  auditRecordId: string | null;
  oracleEvidenceId: string | null;
  persistedToFirestore: boolean;
  persistenceScope: AgentMemoryPersistenceScope;
}

export interface AgentMemoryRetrievedContext {
  allowed: boolean;
  memories: AgentMemoryView[];
  blockedCount: number;
  blockedReasons: string[];
  totalCharsInjected: number;
  summarizedPromptBlock: string;
  auditRecordId: string | null;
  oracleEvidenceId: string | null;
  persistenceScope: AgentMemoryPersistenceScope;
}

export interface AgentMemoryPersistenceDiagnostics {
  persistenceScope: AgentMemoryPersistenceScope;
  firestoreRestConfigured: boolean;
  lastSyncAt: string | null;
  lastError: string | null;
  disclaimer: string;
  totalMemories: number;
  activeMemories: number;
  expiredMemories: number;
  quarantinedMemories: number;
  categoryCounts: Record<AgentMemoryCategory, number>;
}
