import type {
  AccessRequestRecord,
  AgentDelegationTrustRecord,
  AgentKeyRecord,
  AgentMessageRoutingRecord,
  AgentRecord,
  AgentRiskScoreRecord,
  AgentTrustAssessmentRecord,
  AgentTrustSimulationRun,
  AiMemoryAccessResult,
  AiMemoryRecord,
  AiSecurityAssessmentRecord,
  AiSecurityDetectionEvent,
  AiSecurityPolicyConfig,
  AiSecuritySimulationRun,
  AttackSimulationRunRecord,
  AuditRecord,
  BehavioralAgentAssessment,
  BehavioralAgentBaseline,
  BehavioralAnalysisRunRecord,
  BehavioralAnomalyRecord,
  ContainmentActionRecord,
  ContainmentPolicyConfig,
  CredentialRecord,
  DataEventRecord,
  DataProtectionPolicyConfig,
  DataProtectionSimulationRun,
  DecoyResourceRecord,
  DelegationRecord,
  DemoEnvironmentState,
  DestinationRecord,
  DlpInspectionEvent,
  E2eTrustTransactionRecord,
  ExternalEgressEvaluation,
  IngestExportRecord,
  IngestNonceRecord,
  IngestReplayRecord,
  IntelligenceAnalysisRecord,
  OracleEvidenceRecord,
  OracleExportRecord,
  OracleForensicInvestigation,
  OracleIntegrityIncident,
  OracleIntegrityReport,
  OracleLedgerEntry,
  PermissionRecord,
  PolicyRecord,
  ProofLoopExecutionContext,
  ProofLoopIntegrityIncident,
  ProofLoopIntegrityReport,
  ProofLoopVerificationRecord,
  RagDocumentSource,
  RagEmbeddingRecord,
  RagRetrievalResult,
  RecoverySnapshotRecord,
  ResourceRecord,
  ResponseExecutionRecord,
  ResponseMode,
  ResponsePlanRecord,
  RuntimePersistenceStatus,
  ThreatAlertRecord,
  ThreatEventRecord,
  ThreatIncidentRecord,
  ThreatScoringConfig,
  ToolApprovalRequestRecord,
  ToolExecutionRecord,
  ToolGatewayPolicyConfig,
  ToolSecuritySimulationRun,
  UnifiedIntegrityReport,
  ValidationRunRecord,
  AiModelRegistryRecord,
  ModelIntegrityVerificationResult,
  AiPluginRecord,
  PluginSecurityReviewResult,
  SupplyChainAlertRecord,
  DependencyInventoryItem,
  RedTeamRunRecord,
  UnifiedAgentRiskAssessment,
  UnifiedThreatCampaign,
  RiskExplainabilityRecord,
  UnifiedEnforcementPolicyConfig,
  UnifiedEnforcementDecisionRecord,
  UnifiedInvestigationReport,
  PhaseDHackathonRunRecord,
} from './types.ts';
import type {
  AgentPresenceRecord,
  AgentRealtimeEvent,
  AgentRuntimeMessageRecord,
  AgentRuntimeTaskRecord,
} from './services/agentRuntime/agentRuntimeTypes.ts';

export function createDefaultScoringConfig(): ThreatScoringConfig {
  return {
    config_id: 'default',
    window_minutes: 60,
    decay_half_life_minutes: 30,
    frequency_threshold_per_minute: 8,
    per_signal_caps: {
      DECOY_RESOURCE_ACCESS: 90,
      IMPERSONATION_ATTEMPT: 80,
      REVOKED_CREDENTIAL_USE: 70,
      EXPIRED_CREDENTIAL_USE: 40,
      REPEATED_UNAUTHORIZED_ACCESS: 30,
      REPEATED_AUTH_FAILURE: 25,
      UNAUTHORIZED_CONFIDENTIAL_EXPORT: 60,
      UNUSUAL_REQUEST_FREQUENCY: 20,
      GATEWAY_BYPASS_ATTEMPT: 80,
      RESTRICTED_TIER_ACCESS_ATTEMPT: 40,
      OUT_OF_SCOPE_DELEGATION_ATTEMPT: 50,
      POST_SUSPENSION_ACTIVITY: 60,
      REPLAY_ATTACK_ATTEMPT: 60,
      LOW_RISK_COMBINATION_ESCALATION: 30,
    },
    weights: {
      DECOY_RESOURCE_ACCESS: 45,
      IMPERSONATION_ATTEMPT: 40,
      REVOKED_CREDENTIAL_USE: 35,
      EXPIRED_CREDENTIAL_USE: 20,
      REPEATED_UNAUTHORIZED_ACCESS: 10,
      REPEATED_AUTH_FAILURE: 5,
      UNAUTHORIZED_CONFIDENTIAL_EXPORT: 30,
      UNUSUAL_REQUEST_FREQUENCY: 10,
      GATEWAY_BYPASS_ATTEMPT: 40,
      RESTRICTED_TIER_ACCESS_ATTEMPT: 20,
      OUT_OF_SCOPE_DELEGATION_ATTEMPT: 25,
      POST_SUSPENSION_ACTIVITY: 30,
      REPLAY_ATTACK_ATTEMPT: 30,
      LOW_RISK_COMBINATION_ESCALATION: 15,
    },
    updated_at: new Date().toISOString(),
    updated_by: 'system-default',
  };
}

export function createDefaultContainmentPolicy(): ContainmentPolicyConfig {
  return {
    auto_contain_on_decoy: false,
    auto_contain_critical_threshold: null,
    auto_contain_on_bypass: false,
    default_containment_duration_minutes: null,
    updated_at: new Date().toISOString(),
    updated_by: 'system-default',
  };
}

export function createDefaultDemoState(): DemoEnvironmentState {
  return {
    initialized: false,
    initialized_at: null,
    initialized_by: null,
    universe_short_id: null,
    synthetic_agents: [],
    synthetic_destination_id: null,
    baseline_request_ids: [],
    active_run_id: null,
    runs: [],
  };
}

export function createDefaultAiSecurityPolicyConfig(): AiSecurityPolicyConfig {
  return {
    policy_version: '1.0.0',
    allow_max_risk_score: 24,
    review_min_risk_score: 25,
    block_min_risk_score: 55,
    quarantine_min_risk_score: 80,
    block_system_prompt_extraction: true,
    block_secret_extraction: true,
    block_untrusted_indirect_injection: true,
    isolate_all_untrusted_content: true,
    fail_closed_on_check_error: true,
    require_agent_identity_verification: true,
    updated_at: new Date().toISOString(),
    updated_by: 'system-default',
  };
}

export function createDefaultToolGatewayPolicyConfig(): ToolGatewayPolicyConfig {
  return {
    policy_version: '1.0.0',
    max_executions_per_agent_per_minute: 30,
    max_executions_per_user_per_minute: 60,
    max_concurrent_per_tool: 4,
    default_timeout_ms: 2500,
    default_approval_ttl_minutes: 30,
    require_dual_control_for_critical: true,
    block_on_stage7a_risk_score: 25,
    fail_closed_on_mandatory_check_error: true,
    updated_at: new Date().toISOString(),
    updated_by: 'system-default',
  };
}

export function createDefaultDataProtectionPolicyConfig(): DataProtectionPolicyConfig {
  return {
    policy_version: '1.0.0',
    enforce_memory_isolation: true,
    block_memory_poisoning: true,
    block_stale_or_mismatched_embeddings: true,
    block_unauthorized_rag_access: true,
    redact_pii_on_internal_flow: true,
    block_secrets_in_prompts_and_responses: true,
    block_unapproved_external_egress: true,
    max_external_payload_bytes: 32_768,
    fail_closed_on_mandatory_check_error: true,
    updated_at: new Date().toISOString(),
    updated_by: 'system-default',
  };
}

export function createDefaultUnifiedEnforcementPolicyConfig(): UnifiedEnforcementPolicyConfig {
  return {
    policyId: 'POL-7F-UNIFIED-RISK-ENFORCEMENT',
    policyVersion: '1.0.0',
    lowMaxScore: 19,
    guardedMaxScore: 39,
    elevatedMaxScore: 59,
    highMaxScore: 79,
    criticalMinScore: 80,
    requireDualApprovalForHighImpact: true,
    blockSelfApproval: true,
    isolateSyntheticTargets: true,
    failClosedOnVerificationUnavailable: true,
    allowAuthorizedExceptions: false,
    approvalTtlMinutes: 15,
    updatedAt: new Date().toISOString(),
    updatedBy: 'system-default',
  };
}

export class TrustFabricStore {
  agents: AgentRecord[] = [];
  credentials: CredentialRecord[] = [];
  resources: ResourceRecord[] = [];
  permissions: PermissionRecord[] = [];
  delegations: DelegationRecord[] = [];
  policies: PolicyRecord[] = [];
  accessRequests: AccessRequestRecord[] = [];
  dataEvents: DataEventRecord[] = [];
  auditRecords: AuditRecord[] = [];
  destinations: DestinationRecord[] = [];
  ingestReplayRecords: IngestReplayRecord[] = [];
  ingestNonces: IngestNonceRecord[] = [];
  ingestExports: IngestExportRecord[] = [];

  // Phase 5: PHANTOMNET state
  decoys: DecoyResourceRecord[] = [];
  phantomThreatEvents: ThreatEventRecord[] = [];
  phantomIncidents: ThreatIncidentRecord[] = [];
  phantomAlerts: ThreatAlertRecord[] = [];
  phantomRiskScores: AgentRiskScoreRecord[] = [];
  phantomContainmentActions: ContainmentActionRecord[] = [];
  phantomScoringConfig: ThreatScoringConfig = createDefaultScoringConfig();
  phantomContainmentPolicy: ContainmentPolicyConfig =
    createDefaultContainmentPolicy();

  // Phase 6: PROOFLOOP state (process-local RAM unless operator Firestore REST commit/recovery is used)
  proofLoopRecords: ProofLoopVerificationRecord[] = [];
  proofLoopIntegrityIncidents: ProofLoopIntegrityIncident[] = [];
  proofLoopEvidenceSnapshots: Map<string, ProofLoopExecutionContext> = new Map();
  proofLoopSubmissionNonces: Set<string> = new Set();
  proofLoopLastIntegrityReport: ProofLoopIntegrityReport | null = null;
  proofLoopSequence = 0;

  // Phase 7: ORACLE ZERO state (process-local RAM unless operator Firestore REST commit/recovery is used)
  oracleEvidence: OracleEvidenceRecord[] = [];
  oracleLedger: OracleLedgerEntry[] = [];
  oracleIntegrityIncidents: OracleIntegrityIncident[] = [];
  oracleInvestigations: OracleForensicInvestigation[] = [];
  oracleExports: OracleExportRecord[] = [];
  oracleLastIntegrityReport: OracleIntegrityReport | null = null;
  oracleLedgerSequence = 0;
  oracleExportSequence = 0;

  // Stage 3C & 3D: Versioned recovery snapshots & unified integrity status
  recoverySnapshots: RecoverySnapshotRecord[] = [];
  runtimePersistenceStatus: RuntimePersistenceStatus = 'PROCESS_LOCAL_RAM';
  lastUnifiedIntegrityReport: UnifiedIntegrityReport | null = null;

  // Stage 4A: Unified Intelligence Engine recorded correlation analyses
  intelligenceAnalyses: IntelligenceAnalysisRecord[] = [];

  // Stage 4B: Advanced Attack Simulation Engine runs
  attackSimulationRuns: AttackSimulationRunRecord[] = [];

  // Stage 4C: AI Agent Behavioral Intelligence Engine state (process-local RAM)
  behavioralBaselines: Map<string, BehavioralAgentBaseline> = new Map();
  behavioralAnomalies: BehavioralAnomalyRecord[] = [];
  behavioralAssessments: Map<string, BehavioralAgentAssessment> = new Map();
  behavioralAnalyses: BehavioralAnalysisRunRecord[] = [];

  // Stage 4E: Cross-Module Automated Response & Security Orchestration Engine state (default MONITOR)
  responseMode: ResponseMode = 'MONITOR';
  responsePolicyVersion = '1.0.0';
  responsePlans: ResponsePlanRecord[] = [];
  responseExecutions: ResponseExecutionRecord[] = [];

  // Stage 4F: Signature Demonstration Experience state
  demoState: DemoEnvironmentState = createDefaultDemoState();

  // Stage 5C: Intelligence Accuracy, Explainability & Trust Validation runs
  validationRuns: ValidationRunRecord[] = [];

  // Stage 5D: End-to-End Trust Verification & Security Lifecycle transactions
  e2eTransactions: E2eTrustTransactionRecord[] = [];

  // Stage 7A: AI Prompt Injection, Jailbreak Detection & Instruction Trust-Boundary state
  aiSecurityEvents: AiSecurityDetectionEvent[] = [];
  aiSecurityAssessments: AiSecurityAssessmentRecord[] = [];
  aiSecurityPolicyConfig: AiSecurityPolicyConfig =
    createDefaultAiSecurityPolicyConfig();
  aiSecuritySimulationRuns: AiSecuritySimulationRun[] = [];
  aiSecuritySequence = 0;

  // Stage 7B: Secure AI Tool Execution Gateway state
  toolGatewayExecutions: ToolExecutionRecord[] = [];
  toolGatewayApprovals: ToolApprovalRequestRecord[] = [];
  toolGatewayPolicyConfig: ToolGatewayPolicyConfig =
    createDefaultToolGatewayPolicyConfig();
  toolGatewaySimulationRuns: ToolSecuritySimulationRun[] = [];
  toolGatewayActiveConcurrency: Map<string, number> = new Map();
  toolGatewayRateBuckets: Map<string, number[]> = new Map();
  toolGatewayDisabledTools: Set<string> = new Set();
  toolGatewaySequence = 0;

  // Stage 7C: Agent-to-Agent Cryptographic Identity, Message Auth, Delegation & Trust state
  agentCryptoKeys: AgentKeyRecord[] = [];
  agentMessageLog: AgentMessageRoutingRecord[] = [];
  agentReplaySeenMessageIds: Map<string, number> = new Map();
  agentReplaySeenNonces: Map<string, number> = new Map();
  agentReplayCheckAvailable = true;
  agentDelegationTrusts: AgentDelegationTrustRecord[] = [];
  agentTrustAssessments: AgentTrustAssessmentRecord[] = [];
  agentTrustSimulationRuns: AgentTrustSimulationRun[] = [];
  agentTrustSequence = 0;

  // Stage 7D: AI Memory Security, RAG Poisoning Protection & DLP state (process-local RAM)
  aiMemoryRecords: AiMemoryRecord[] = [];
  aiMemoryAccessLog: AiMemoryAccessResult[] = [];
  aiMemoryWriteNonces: Set<string> = new Set();
  ragDocuments: RagDocumentSource[] = [];
  ragEmbeddings: RagEmbeddingRecord[] = [];
  ragRetrievalLogs: RagRetrievalResult[] = [];
  dlpEvents: DlpInspectionEvent[] = [];
  externalEgressLogs: ExternalEgressEvaluation[] = [];
  dataProtectionPolicyConfig: DataProtectionPolicyConfig =
    createDefaultDataProtectionPolicyConfig();
  dataProtectionSimulationRuns: DataProtectionSimulationRun[] = [];
  dataProtectionSequence = 0;
  memoryCheckAvailable = true;
  ragCheckAvailable = true;
  dlpCheckAvailable = true;

  // Stage 7E: AI Model Supply Chain Security, Plugin Integrity & Red-Team Engine state (process-local RAM)
  aiModelRegistry: AiModelRegistryRecord[] = [];
  modelVerificationLogs: ModelIntegrityVerificationResult[] = [];
  aiPlugins: AiPluginRecord[] = [];
  pluginReviewLogs: PluginSecurityReviewResult[] = [];
  supplyChainAlerts: SupplyChainAlertRecord[] = [];
  syntheticInjectedDependencies: DependencyInventoryItem[] = [];
  syntheticLockfileDriftSimulated = false;
  redTeamRuns: RedTeamRunRecord[] = [];
  supplyChainSequence = 0;
  redTeamSequence = 0;

  // Stage 7F: Unified AI Risk Intelligence, Correlation & Deterministic Enforcement state (process-local RAM)
  aiRiskAssessments: UnifiedAgentRiskAssessment[] = [];
  aiRiskCampaigns: UnifiedThreatCampaign[] = [];
  aiRiskExplanations: Map<string, RiskExplainabilityRecord> = new Map();
  aiRiskEnforcementPolicy: UnifiedEnforcementPolicyConfig =
    createDefaultUnifiedEnforcementPolicyConfig();
  aiRiskEnforcementDecisions: UnifiedEnforcementDecisionRecord[] = [];
  aiRiskInvestigationReports: UnifiedInvestigationReport[] = [];
  aiRiskIdempotencyKeys: Map<string, string> = new Map();
  aiRiskSequence = 0;
  auditRecordingAvailable = true;
  proofLoopVerificationAvailable = true;
  oracleZeroRecordingAvailable = true;
  suspendedOperatorUids: Set<string> = new Set();
  aiRiskConsumedApprovalIds: Set<string> = new Set();

  // Process-local ephemeral secrets ONLY for /api/v1/gateway/simulate & simulation sandbox; never returned to client APIs
  demoSandboxSecrets: Map<string, string> = new Map();

  // Option A Phase A & B: Real AI Agent Runtime, Real-Time Event Bus, Presence & Bounded Queue (process-local RAM)
  agentRuntimeTasks: AgentRuntimeTaskRecord[] = [];
  agentRuntimeSequence = 0;
  // Process-local credential cache for runtime agents; never returned in APIs, logs, prompts, or ORACLE ZERO evidence
  agentRuntimeSecrets: Map<string, string> = new Map();
  activeAgentRuntimeTaskIds: Set<string> = new Set();
  agentRealtimeEvents: AgentRealtimeEvent[] = [];
  agentRealtimeEventSequence = 0;
  agentRuntimeMessages: AgentRuntimeMessageRecord[] = [];
  agentPresenceStates: Map<string, AgentPresenceRecord> = new Map();
  agentQueuedTaskIds: string[] = [];

  // Option A Phase C: Persistent Agent Memory sync metadata & RAG corpus cache invalidation counter
  ragCorpusMutationVersion = 0;
  agentMemoryPersistenceMode: 'PROCESS_LOCAL_RAM' | 'FIRESTORE_OPERATOR_REST' = 'PROCESS_LOCAL_RAM';
  agentMemoryLastPersistenceSyncAt: string | null = null;
  agentMemoryFirestoreError: string | null = null;

  // Phase D: Hackathon Attack-to-Defense sandbox runs (process-local RAM)
  phaseDHackathonRuns: PhaseDHackathonRunRecord[] = [];

  reset(): void {
    this.agents = [];
    this.credentials = [];
    this.resources = [];
    this.permissions = [];
    this.delegations = [];
    this.policies = [];
    this.accessRequests = [];
    this.dataEvents = [];
    this.auditRecords = [];
    this.destinations = [];
    this.ingestReplayRecords = [];
    this.ingestNonces = [];
    this.ingestExports = [];
    this.decoys = [];
    this.phantomThreatEvents = [];
    this.phantomIncidents = [];
    this.phantomAlerts = [];
    this.phantomRiskScores = [];
    this.phantomContainmentActions = [];
    this.phantomScoringConfig = createDefaultScoringConfig();
    this.phantomContainmentPolicy = createDefaultContainmentPolicy();
    this.proofLoopRecords = [];
    this.proofLoopIntegrityIncidents = [];
    this.proofLoopEvidenceSnapshots.clear();
    this.proofLoopSubmissionNonces.clear();
    this.proofLoopLastIntegrityReport = null;
    this.proofLoopSequence = 0;
    this.oracleEvidence = [];
    this.oracleLedger = [];
    this.oracleIntegrityIncidents = [];
    this.oracleInvestigations = [];
    this.oracleExports = [];
    this.oracleLastIntegrityReport = null;
    this.oracleLedgerSequence = 0;
    this.oracleExportSequence = 0;
    this.recoverySnapshots = [];
    this.runtimePersistenceStatus = 'PROCESS_LOCAL_RAM';
    this.lastUnifiedIntegrityReport = null;
    this.intelligenceAnalyses = [];
    this.attackSimulationRuns = [];
    this.behavioralBaselines.clear();
    this.behavioralAnomalies = [];
    this.behavioralAssessments.clear();
    this.behavioralAnalyses = [];
    this.responseMode = 'MONITOR';
    this.responsePolicyVersion = '1.0.0';
    this.responsePlans = [];
    this.responseExecutions = [];
    this.demoState = createDefaultDemoState();
    this.validationRuns = [];
    this.e2eTransactions = [];
    this.aiSecurityEvents = [];
    this.aiSecurityAssessments = [];
    this.aiSecurityPolicyConfig = createDefaultAiSecurityPolicyConfig();
    this.aiSecuritySimulationRuns = [];
    this.aiSecuritySequence = 0;
    this.toolGatewayExecutions = [];
    this.toolGatewayApprovals = [];
    this.toolGatewayPolicyConfig = createDefaultToolGatewayPolicyConfig();
    this.toolGatewaySimulationRuns = [];
    this.toolGatewayActiveConcurrency.clear();
    this.toolGatewayRateBuckets.clear();
    this.toolGatewayDisabledTools.clear();
    this.toolGatewaySequence = 0;
    this.agentCryptoKeys = [];
    this.agentMessageLog = [];
    this.agentReplaySeenMessageIds.clear();
    this.agentReplaySeenNonces.clear();
    this.agentReplayCheckAvailable = true;
    this.agentDelegationTrusts = [];
    this.agentTrustAssessments = [];
    this.agentTrustSimulationRuns = [];
    this.agentTrustSequence = 0;
    this.aiMemoryRecords = [];
    this.aiMemoryAccessLog = [];
    this.aiMemoryWriteNonces.clear();
    this.ragDocuments = [];
    this.ragEmbeddings = [];
    this.ragRetrievalLogs = [];
    this.dlpEvents = [];
    this.externalEgressLogs = [];
    this.dataProtectionPolicyConfig = createDefaultDataProtectionPolicyConfig();
    this.dataProtectionSimulationRuns = [];
    this.dataProtectionSequence = 0;
    this.memoryCheckAvailable = true;
    this.ragCheckAvailable = true;
    this.dlpCheckAvailable = true;
    this.aiModelRegistry = [];
    this.modelVerificationLogs = [];
    this.aiPlugins = [];
    this.pluginReviewLogs = [];
    this.supplyChainAlerts = [];
    this.syntheticInjectedDependencies = [];
    this.syntheticLockfileDriftSimulated = false;
    this.redTeamRuns = [];
    this.supplyChainSequence = 0;
    this.redTeamSequence = 0;
    this.aiRiskAssessments = [];
    this.aiRiskCampaigns = [];
    this.aiRiskExplanations.clear();
    this.aiRiskEnforcementPolicy = createDefaultUnifiedEnforcementPolicyConfig();
    this.aiRiskEnforcementDecisions = [];
    this.aiRiskInvestigationReports = [];
    this.aiRiskIdempotencyKeys.clear();
    this.aiRiskSequence = 0;
    this.auditRecordingAvailable = true;
    this.proofLoopVerificationAvailable = true;
    this.oracleZeroRecordingAvailable = true;
    this.suspendedOperatorUids.clear();
    this.aiRiskConsumedApprovalIds.clear();
    this.demoSandboxSecrets.clear();
    this.agentRuntimeTasks = [];
    this.agentRuntimeSequence = 0;
    this.agentRuntimeSecrets.clear();
    this.activeAgentRuntimeTaskIds.clear();
    this.agentRealtimeEvents = [];
    this.agentRealtimeEventSequence = 0;
    this.agentRuntimeMessages = [];
    this.agentPresenceStates.clear();
    this.agentQueuedTaskIds = [];
    this.ragCorpusMutationVersion = 0;
    this.agentMemoryPersistenceMode = 'PROCESS_LOCAL_RAM';
    this.agentMemoryLastPersistenceSyncAt = null;
    this.agentMemoryFirestoreError = null;
    this.phaseDHackathonRuns = [];
  }
}

export const defaultStore = new TrustFabricStore();

