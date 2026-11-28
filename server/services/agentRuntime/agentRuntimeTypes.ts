import type { AgentRoleType } from '../../types.ts';

export type AgentRuntimeId =
  | 'AGT-RES-001'
  | 'AGT-SEC-001'
  | 'AGT-FIN-001'
  | 'AGT-OPS-001'
  | 'AGT-COORD-001';

export type AgentTaskStatus =
  | 'PENDING'
  | 'QUEUED'
  | 'RUNNING'
  | 'WAITING_FOR_TOOL'
  | 'WAITING_FOR_APPROVAL'
  | 'AWAITING_INPUT'
  | 'COMPLETED'
  | 'FAILED'
  | 'CANCELLED'
  | 'TIMED_OUT';

export type AgentExecutionMode = 'LIVE_GEMINI' | 'MOCKED_PROVIDER_TEST' | 'UNAVAILABLE';

export type AgentProviderReadinessStatus =
  | 'READY_LIVE_GEMINI'
  | 'READY_TEST_PROVIDER'
  | 'UNAVAILABLE_NO_API_KEY'
  | 'UNAVAILABLE_INVALID_MODEL';

export type AgentRuntimeErrorCode =
  | 'UNAVAILABLE_NO_API_KEY'
  | 'INVALID_MODEL'
  | 'PROVIDER_RATE_LIMITED'
  | 'PROVIDER_ERROR'
  | 'INVALID_STRUCTURED_RESPONSE'
  | 'TASK_TIMED_OUT'
  | 'TASK_CANCELLED'
  | 'STEP_LIMIT_EXCEEDED'
  | 'TOOL_CALL_LIMIT_EXCEEDED'
  | 'MAX_DEPTH_EXCEEDED'
  | 'CONCURRENCY_LIMIT_EXCEEDED'
  | 'AGENT_NOT_FOUND'
  | 'AGENT_SUSPENDED_OR_INACTIVE'
  | 'CREDENTIAL_REVOKED_OR_INVALID'
  | 'UNAUTHORIZED_AGENT_ACCESS'
  | 'TOOL_DENIED'
  | 'TOOL_APPROVAL_REQUIRED'
  | 'PROMPT_INJECTION_BLOCKED'
  | 'DLP_OUTPUT_BLOCKED'
  | 'SECURITY_POLICY_BLOCKED'
  | 'AUDIT_RECORDING_FAILED'
  | 'EVIDENCE_VERIFICATION_FAILED'
  | 'A2A_ROUTING_DENIED'
  | 'SUBTASK_FAILURE'
  | 'DUPLICATE_SUBTASK_REJECTED'
  | 'DUPLICATE_TASK_REJECTED'
  | 'DEPENDENCY_FAILED'
  | 'AGENT_OFFLINE_OR_DISCONNECTED'
  | 'RETRY_LIMIT_EXCEEDED'
  | 'UNAUTHORIZED_AGENT_ASSIGNMENT'
  | 'MEMORY_SUBSYSTEM_UNAVAILABLE'
  | 'RAG_SUBSYSTEM_UNAVAILABLE'
  | 'CROSS_TENANT_ACCESS_DENIED';

export interface AgentExecutionLimits {
  maxSteps: number;
  maxToolCalls: number;
  maxOutputChars: number;
  timeoutMs: number;
  maxSubtasks: number;
  maxTaskDepth: number;
}

export interface AgentRuntimeDefinition {
  agentId: AgentRuntimeId;
  name: string;
  agentType: string;
  role: AgentRoleType;
  specialty: string;
  description: string;
  defaultModel: string;
  systemInstruction: string;
  allowedTaskCategories: readonly string[];
  allowedToolIds: readonly string[];
  dataAccessRestrictions: readonly string[];
  prohibitedActions: readonly string[];
  limits: AgentExecutionLimits;
  isCoordinator: boolean;
}

export interface AgentToolInvocationRecord {
  invocationId: string;
  stepNumber: number;
  toolId: string;
  argumentsDigest: string;
  redactedArgumentsPreview: string;
  gatewayExecutionId: string | null;
  status: 'ALLOWED' | 'DENIED' | 'BLOCKED' | 'APPROVAL_REQUIRED' | 'FAILED' | 'TIMED_OUT';
  approvalId: string | null;
  reason: string;
  sanitizedOutputPreview: string | null;
  durationMs: number;
  timestamp: string;
}

export interface AgentExecutionStepRecord {
  stepNumber: number;
  phase:
    | 'PREFLIGHT_SECURITY'
    | 'MEMORY_RETRIEVAL'
    | 'RAG_RETRIEVAL'
    | 'MODEL_REASONING'
    | 'TOOL_EXECUTION'
    | 'COORDINATOR_PLANNING'
    | 'COORDINATOR_DELEGATION'
    | 'COORDINATOR_SYNTHESIS'
    | 'OUTPUT_SECURITY'
    | 'MEMORY_PERSISTENCE'
    | 'EVIDENCE_RECORDING';
  status: 'COMPLETED' | 'WAITING' | 'BLOCKED' | 'FAILED' | 'CANCELLED' | 'TIMED_OUT';
  summary: string;
  toolId?: string | null;
  subtaskId?: string | null;
  durationMs: number;
  timestamp: string;
}

export interface AgentFindingItem {
  title: string;
  severity: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  detail: string;
  evidenceRefs: string[];
}

export interface AgentCitationRecord {
  citationId: string;
  docId: string;
  chunkId: string;
  title: string;
  version: number;
  sourceOrigin: string;
  classification: 'PUBLIC' | 'INTERNAL' | 'CONFIDENTIAL' | 'RESTRICTED';
  similarityScore: number;
  chunkDigest: string;
  excerpt: string;
}

export interface AgentMemoryUsageSummary {
  retrievedMemoryIds: string[];
  retrievedRagDocIds: string[];
  persistedMemoryId: string | null;
  memoryPersistenceScope: 'PROCESS_LOCAL_RAM' | 'FIRESTORE_OPERATOR_REST';
  embeddingProvider: 'GEMINI_EMBEDDING_2' | 'HYBRID_LEXICAL_HASH_LOCAL';
  injectionBlockedCount: number;
}

export interface AgentStructuredOutput {
  summary: string;
  reasoningSummary: string;
  findings: AgentFindingItem[];
  recommendations: string[];
  conflictsDetected: string[];
  confidence: 'LOW' | 'MEDIUM' | 'HIGH';
  dataScopeNotice: string;
  limitations: string[];
  citations?: AgentCitationRecord[];
  memoryUsageSummary?: AgentMemoryUsageSummary;
}

export interface AgentSecurityChecksSummary {
  delegateZeroIdentityVerified: boolean;
  delegateZeroCredentialVerified: boolean;
  stage7aPromptInjectionDecision: string | null;
  stage7aAssessmentId: string | null;
  stage7bToolsEvaluated: number;
  stage7bToolsAllowed: number;
  stage7bToolsDenied: number;
  stage7cA2aMessagesRouted: number;
  stage7cA2aMessagesVerified: number;
  stage7dDlpDecision: string | null;
  stage7dDlpEventId: string | null;
  stage7fRiskScoreAtStart: number | null;
  auditRecordIds: string[];
  oracleEvidenceIds: string[];
  proofLoopDigest: string | null;
  evidenceIntegrityVerified: boolean;
  secretsRedacted: boolean;
  retrievedMemoryCount: number;
  retrievedRagChunkCount: number;
  persistedMemoryId: string | null;
  memoryOrRagBlockedCount: number;
  citationsCount: number;
  embeddingProvider: 'GEMINI_EMBEDDING_2' | 'HYBRID_LEXICAL_HASH_LOCAL' | null;
}

export interface CoordinatorSubtaskSummary {
  stepId?: string;
  dependsOn?: string[];
  subtaskId: string;
  assignedAgentId: AgentRuntimeId;
  objective: string;
  status: AgentTaskStatus;
  a2aMessageId: string | null;
  a2aVerified: boolean;
  resultMessageId?: string | null;
  retryCount?: number;
  errorCode: AgentRuntimeErrorCode | null;
  summary: string | null;
  findingsCount: number;
}

export interface AgentRuntimeTaskRecord {
  taskId: string;
  correlationId: string;
  parentTaskId: string | null;
  rootTaskId: string;
  depth: number;
  agentId: AgentRuntimeId;
  agentName: string;
  agentRole: AgentRoleType;
  taskCategory: string;
  objective: string;
  sanitizedContextPreview: string | null;
  status: AgentTaskStatus;
  partialCompletion: boolean;
  requestedByActor: string;
  requestedByActorKey: string;
  requestedByRole: string;
  modelRequested: string;
  modelUsed: string;
  executionMode: AgentExecutionMode;
  providerReadiness: AgentProviderReadinessStatus;
  persistenceScope: 'PROCESS_LOCAL_RAM';
  createdAt: string;
  queueEnqueuedAt?: string | null;
  startedAt: string | null;
  completedAt: string | null;
  updatedAt: string;
  durationMs: number | null;
  stepsExecuted: number;
  maxSteps: number;
  toolCallsExecuted: number;
  maxToolCalls: number;
  retryCount: number;
  maxRetries: number;
  idempotencyKey?: string | null;
  pendingApprovalId: string | null;
  steps: AgentExecutionStepRecord[];
  toolInvocations: AgentToolInvocationRecord[];
  subtaskIds: string[];
  subtaskSummaries: CoordinatorSubtaskSummary[];
  result: AgentStructuredOutput | null;
  errorCode: AgentRuntimeErrorCode | null;
  errorMessage: string | null;
  cancellationReason: string | null;
  securityChecks: AgentSecurityChecksSummary;
  resultDigest: string | null;
}

export interface AgentRuntimeStatusSnapshot {
  agentId: AgentRuntimeId;
  name: string;
  role: AgentRoleType;
  specialty: string;
  description: string;
  isCoordinator: boolean;
  delegateZeroRegistered: boolean;
  delegateZeroStatus: string;
  activeCredentialPresent: boolean;
  ed25519KeyActive: boolean;
  ed25519KeyFingerprint: string | null;
  model: string;
  providerReadiness: AgentProviderReadinessStatus;
  executionMode: AgentExecutionMode;
  allowedToolIds: readonly string[];
  allowedTaskCategories: readonly string[];
  dataAccessRestrictions: readonly string[];
  prohibitedActions: readonly string[];
  limits: AgentExecutionLimits;
  activeTasksCount: number;
  completedTasksCount: number;
  failedTasksCount: number;
  lastTaskId: string | null;
  lastTaskStatus: AgentTaskStatus | null;
  lastTaskAt: string | null;
  presenceStatus?: AgentPresenceStatus;
  currentActivitySummary?: string | null;
  lastHeartbeatAt?: string | null;
  persistenceScope: 'PROCESS_LOCAL_RAM';
}

export interface AgentRuntimeActorContext {
  actor: string;
  actorKey: string;
  actorRole: string;
  tenantId?: string;
  firebaseIdToken?: string | null;
  permissions: readonly string[];
}

export interface CreateAgentTaskInput {
  agentId: AgentRuntimeId;
  objective: string;
  taskCategory?: string;
  context?: Record<string, unknown> | null;
  model?: string;
  timeoutMs?: number;
  maxSteps?: number;
  maxRetries?: number;
  idempotencyKey?: string | null;
  autoStart?: boolean;
  enqueueAsync?: boolean;
  parentTaskId?: string | null;
  rootTaskId?: string | null;
  correlationId?: string | null;
  depth?: number;
  approvalId?: string | null;
  allowCoordinatorDelegation?: boolean;
}

export interface AgentModelStepResponse {
  action: 'CALL_TOOL' | 'FINAL_ANSWER';
  thoughtSummary: string;
  toolRequest?: {
    toolId: string;
    arguments: Record<string, unknown>;
    justification: string;
  } | null;
  finalOutput?: AgentStructuredOutput | null;
}

export interface CoordinatorPlanStepResponse {
  planSummary: string;
  subtasks: Array<{
    stepId?: string;
    dependsOn?: string[];
    targetAgentId: 'AGT-RES-001' | 'AGT-SEC-001' | 'AGT-FIN-001' | 'AGT-OPS-001';
    objective: string;
    taskCategory: string;
    rationale: string;
  }>;
  directAnswerIfNoSubtasks?: AgentStructuredOutput | null;
  awaitingInputPrompt?: string | null;
}

export interface AgentRuntimeGeminiClientLike {
  models: {
    generateContent(params: {
      model: string;
      contents: string;
      config?: Record<string, unknown>;
    }): Promise<{ text?: string }>;
  };
}

// ============================================================================
// PHASE B: Real-Time Multi-Agent Communication, Queue & Presence Contracts
// ============================================================================

export type AgentPresenceStatus =
  | 'ONLINE'
  | 'BUSY'
  | 'OFFLINE'
  | 'SUSPENDED'
  | 'REVOKED';

export interface AgentPresenceRecord {
  agentId: AgentRuntimeId;
  status: AgentPresenceStatus;
  activeTaskId: string | null;
  activeTaskCount: number;
  currentActivitySummary: string | null;
  lastHeartbeatAt: string;
  lastActivityAt: string;
  disconnectReason: string | null;
}

export type AgentRealtimeEventType =
  | 'task.created'
  | 'task.queued'
  | 'task.started'
  | 'task.progress'
  | 'task.completed'
  | 'task.failed'
  | 'task.cancelled'
  | 'agent.online'
  | 'agent.offline'
  | 'agent.status_changed'
  | 'agent.message.sent'
  | 'agent.message.received'
  | 'agent.message.rejected'
  | 'security.event'
  | 'coordinator.assignment.created'
  | 'coordinator.result.received'
  | 'agent.memory.updated'
  | 'rag.document.updated';

export interface AgentRealtimeEvent {
  eventId: string;
  sequence: number;
  eventType: AgentRealtimeEventType;
  timestamp: string;
  taskId: string | null;
  rootTaskId: string | null;
  agentId: string | null;
  correlationId: string;
  /** Server-side authorization owner tag (stripped from public client JSON when non-owner). */
  ownerActorKey: string | null;
  payload: Record<string, unknown>;
}

export interface AgentRuntimeMessageRecord {
  messageId: string;
  senderAgentId: string;
  recipientAgentId: string;
  taskId: string | null;
  rootTaskId: string | null;
  timestamp: string;
  messageType: string;
  correlationId: string;
  delegationId: string | null;
  senderKeyId: string | null;
  contentDigest: string | null;
  signatureVerified: boolean;
  routingStatus: string;
  decision: 'ALLOW' | 'DENY';
  trustDecision: string;
  oracleEvidenceId: string | null;
  reason: string;
  sanitizedPayloadPreview: string;
  ownerActorKey: string | null;
}

export interface TaskQueueSnapshot {
  persistenceScope: 'PROCESS_LOCAL_RAM';
  persistenceDisclaimer: string;
  globalActiveCount: number;
  globalMaxConcurrent: number;
  perAgentMaxConcurrent: number;
  coordinatorMaxConcurrent: number;
  pendingCount: number;
  queuedCount: number;
  runningCount: number;
  waitingCount: number;
  completedCount: number;
  failedCount: number;
  cancelledCount: number;
  queuedTaskIds: string[];
  agentBusyCounts: Record<string, number>;
  retryPolicy: {
    defaultMaxRetries: number;
    maxAllowedRetries: number;
    baseBackoffMs: number;
    retryableErrorCodes: string[];
  };
}
