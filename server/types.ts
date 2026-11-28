export type AgentStatusType = 'ACTIVE' | 'INACTIVE' | 'SUSPENDED' | 'DEACTIVATED';
export type AgentRoleType =
  | 'Research'
  | 'Finance'
  | 'HR'
  | 'Customer Support'
  | 'Operations'
  | 'Security'
  | 'Coordinator'
  | 'Administrator';

export type ClassificationLevel = 'PUBLIC' | 'INTERNAL' | 'CONFIDENTIAL';
export type PolicyClassificationLevel = ClassificationLevel | 'ANY';
export type PolicyEffect = 'ALLOW' | 'DENY' | 'QUARANTINE';
export type AllowedAction = 'read' | 'write' | 'update' | 'delete' | 'export';
export type DecisionType = 'ALLOW' | 'DENY';
export type RiskLevelType = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface AgentRecord {
  id: string;
  name: string;
  agent_type: string;
  role: AgentRoleType;
  description: string;
  status: AgentStatusType;
  model_name: string;
  did: string;
  delegator: string;
  delegation_depth: number;
  trust_score: number;
  anomaly_drift: number;
  is_demo_seeded: boolean;
  created_at: string;
  updated_at: string;
  last_activity_at: string | null;
}

export interface CredentialRecord {
  id: string;
  agent_id: string;
  key_prefix: string;
  salt: string;
  secret_hash: string;
  is_active: boolean;
  issued_by: string;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
  revocation_reason: string | null;
}

export interface CredentialPublicOut {
  id: string;
  agent_id: string;
  key_prefix: string;
  is_active: boolean;
  issued_by: string;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
  revocation_reason: string | null;
}

export interface ResourceRecord {
  id: string;
  code: string;
  name: string;
  kind: string;
  classification: ClassificationLevel;
  owner_team: string;
  encryption: string;
  records_count: string;
  restrictions: string;
  is_decoy: boolean;
  is_active: boolean;
  created_at: string;
  updated_at: string;
}

export interface PermissionRecord {
  id: string;
  agent_id: string;
  permission_code: string;
  resource_target: string;
  action: AllowedAction;
  status: 'ACTIVE' | 'REVOKED';
  delegable: boolean;
  delegation_id: string | null;
  parent_permission_id: string | null;
  granted_by: string;
  granted_at: string;
  expires_at: string | null;
  revoked_at: string | null;
}

export interface DelegationRecord {
  id: string;
  parent_agent_id: string;
  child_agent_id: string;
  scope: string;
  is_active: boolean;
  granted_by: string;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
}

export interface PolicyRecord {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  priority: number;
  subject_role: string;
  action_scope: string;
  resource_classification: PolicyClassificationLevel;
  resource_code: string;
  require_approved_destination: boolean;
  condition_expression: string;
  effect: PolicyEffect;
  hit_count_24h: number;
  created_at: string;
  updated_at: string;
}

export interface AccessRequestRecord {
  request_id: string;
  claimed_agent_id: string;
  authenticated_agent_id: string | null;
  resource_code: string;
  action: AllowedAction;
  purpose: string;
  destination: string | null;
  decision: DecisionType;
  reason: string;
  risk_level: RiskLevelType;
  created_at: string;
}

export interface DataEventRecord {
  id: string;
  request_id: string;
  agent_id: string | null;
  agent_name: string;
  source_resource: string;
  destination: string | null;
  action: string;
  classification: string;
  policy_result: string;
  decision: DecisionType;
  risk_signal: string | null;
  interrupted: boolean;
  created_at: string;
}

export interface AuditRecord {
  id: string;
  request_id: string | null;
  event_type: string;
  agent_id: string;
  agent_name: string;
  resource_name: string;
  decision: DecisionType;
  severity: 'INFO' | 'WARNING' | 'CRITICAL';
  policy_id: string;
  summary: string;
  payload: Record<string, unknown>;
  sha256_hash: string;
  prev_hash: string;
  created_at: string;
  proofloop_verification_id?: string | null;
}

export interface GatewayStepResult {
  phase: string;
  label: string;
  detail: string;
  passed: boolean;
  duration_ms: number;
}

export interface GatewayEvaluateResponse {
  request_id: string;
  agent_id: string;
  resource: string;
  action: string;
  decision: DecisionType;
  reason: string;
  risk_level: RiskLevelType;
  modules_checked: string[];
  module_statuses: Record<string, string>;
  policy_triggered: string | null;
  audit_recorded: boolean;
  audit_record_id: string | null;
  audit_sha256: string | null;
  proofloop_verification_id?: string | null;
  proofloop_status?: ProofLoopVerificationStatus | null;
  proofloop_digest?: string | null;
  steps: GatewayStepResult[];
  timestamp: string;
}

export type DestinationStatusType = 'ACTIVE' | 'DISABLED';
export type DestinationType =
  | 'INTERNAL_SECURE_RECEIVER'
  | 'COMPLIANCE_BUCKET'
  | 'ERP_ARCHIVE'
  | 'LEDGER_SINK';

export interface DestinationRecord {
  destination_id: string;
  name: string;
  type: DestinationType;
  endpoint: string;
  status: DestinationStatusType;
  allowed_agent_ids: string[];
  allowed_classifications: ClassificationLevel[];
  store_payload_explicitly: boolean;
  created_at: string;
  updated_at: string;
}

export interface IngestReplayRecord {
  request_id: string;
  nonce: string;
  agent_id: string;
  destination_id: string;
  decision: DecisionType;
  payload_sha256: string;
  payload_bytes: number;
  created_at: string;
}

export interface IngestNonceRecord {
  nonce_key: string;
  agent_id: string;
  nonce: string;
  request_id: string;
  created_at: string;
}

export interface IngestExportRecord {
  event_id: string;
  request_id: string;
  agent_id: string;
  destination_id: string;
  resource_code: string;
  data_classification: ClassificationLevel;
  decision: DecisionType;
  error_code: string;
  reason: string;
  payload_sha256: string;
  payload_bytes: number;
  payload_stored: boolean;
  stored_payload?: Record<string, unknown> | unknown[] | null;
  audit_record_id: string;
  audit_sha256: string;
  created_at: string;
}

export type SecureIngestErrorCode =
  | 'PAYLOAD_TOO_LARGE'
  | 'MALFORMED_PAYLOAD'
  | 'INVALID_TIMESTAMP'
  | 'EXPIRED_TIMESTAMP'
  | 'DUPLICATE_REQUEST_ID'
  | 'REPLAYED_NONCE'
  | 'AGENT_AUTH_FAILED'
  | 'CREDENTIAL_REVOKED'
  | 'CREDENTIAL_EXPIRED'
  | 'AGENT_IMPERSONATION_DENIED'
  | 'AGENT_INACTIVE'
  | 'UNKNOWN_RESOURCE'
  | 'DECOY_RESOURCE_DENIED'
  | 'CLASSIFICATION_MISMATCH'
  | 'MISSING_EXPORT_PERMISSION'
  | 'UNAPPROVED_DESTINATION'
  | 'DISABLED_DESTINATION'
  | 'DESTINATION_AGENT_DENIED'
  | 'DESTINATION_CLASSIFICATION_DENIED'
  | 'CONFIDENTIAL_EXPORT_UNAUTHORIZED'
  | 'POLICY_DENIED'
  | 'PERSISTENCE_FAILURE';

export interface SecureIngestAllowResponse {
  decision: 'ALLOW';
  request_id: string;
  destination_id: string;
  event_id: string;
  timestamp: string;
}

export interface SecureIngestDenyResponse {
  decision: 'DENY';
  request_id: string;
  error_code: SecureIngestErrorCode;
  message: string;
}

export type SecureIngestResponse =
  | SecureIngestAllowResponse
  | SecureIngestDenyResponse;

// --- Phase 5: PHANTOMNET Threat Detection, Deception & Response Engine ---

export type DecoyType =
  | 'DECOY_DATABASE'
  | 'DECOY_API_ENDPOINT'
  | 'DECOY_FINANCIAL_RECORDS'
  | 'DECOY_HR_RECORDS'
  | 'DECOY_CREDENTIALS'
  | 'DECOY_DOCUMENT_REPO';

export type DecoyStatusType = 'ACTIVE' | 'INACTIVE';

export interface DecoyResourceRecord {
  decoy_id: string;
  decoy_name: string;
  decoy_type: DecoyType;
  resource_code: string;
  classification: ClassificationLevel;
  description: string;
  status: DecoyStatusType;
  visibility_scope: string;
  detection_rule_id: string;
  hit_count: number;
  created_at: string;
  updated_at: string;
  created_by: string;
}

export type ThreatSignalType =
  | 'DECOY_RESOURCE_ACCESS'
  | 'IMPERSONATION_ATTEMPT'
  | 'REVOKED_CREDENTIAL_USE'
  | 'EXPIRED_CREDENTIAL_USE'
  | 'REPEATED_UNAUTHORIZED_ACCESS'
  | 'REPEATED_AUTH_FAILURE'
  | 'UNAUTHORIZED_CONFIDENTIAL_EXPORT'
  | 'UNUSUAL_REQUEST_FREQUENCY'
  | 'GATEWAY_BYPASS_ATTEMPT'
  | 'RESTRICTED_TIER_ACCESS_ATTEMPT'
  | 'OUT_OF_SCOPE_DELEGATION_ATTEMPT'
  | 'POST_SUSPENSION_ACTIVITY'
  | 'REPLAY_ATTACK_ATTEMPT'
  | 'LOW_RISK_COMBINATION_ESCALATION';

export type ThreatSourceModule =
  | 'GATEWAY'
  | 'DELEGATE_ZERO'
  | 'DATASHADOW'
  | 'SECURE_INGEST'
  | 'PHANTOMNET';

export interface ThreatEventRecord {
  event_id: string;
  source_event_id: string;
  request_id: string;
  agent_id: string;
  agent_name: string;
  signal_type: ThreatSignalType;
  source_module: ThreatSourceModule;
  resource_code: string;
  raw_severity: RiskLevelType;
  base_weight: number;
  title: string;
  description: string;
  metadata: Record<string, unknown>;
  is_demo_data: boolean;
  created_at: string;
}

export interface ThreatScoringConfig {
  config_id: string;
  window_minutes: number;
  decay_half_life_minutes: number;
  frequency_threshold_per_minute: number;
  per_signal_caps: Record<ThreatSignalType, number>;
  weights: Record<ThreatSignalType, number>;
  updated_at: string;
  updated_by: string;
}

export interface ContainmentPolicyConfig {
  auto_contain_on_decoy: boolean;
  auto_contain_critical_threshold: number | null;
  auto_contain_on_bypass: boolean;
  default_containment_duration_minutes: number | null;
  updated_at: string;
  updated_by: string;
}

export interface ThreatScoreSignalContribution {
  event_id: string;
  signal_type: ThreatSignalType;
  base_weight: number;
  decayed_weight: number;
  applied_weight: number;
  capped: boolean;
  created_at: string;
  description: string;
}

export interface AgentRiskScoreRecord {
  agent_id: string;
  agent_name: string;
  score: number;
  severity: RiskLevelType;
  raw_sum: number;
  critical_floor_locked: boolean;
  explanation: string;
  contributing_signals: ThreatScoreSignalContribution[];
  window_minutes: number;
  calculated_at: string;
  created_at: string;
  updated_at: string;
}

export type IncidentStatusType =
  | 'NEW'
  | 'INVESTIGATING'
  | 'CONTAINED'
  | 'RESOLVED'
  | 'FALSE_POSITIVE';

export type ContainmentStatusType =
  | 'NONE'
  | 'RECOMMENDED'
  | 'CONTAINED'
  | 'RELEASED';

export interface ThreatIncidentRecord {
  incident_id: string;
  agent_id: string;
  agent_name: string;
  incident_type: string;
  title: string;
  description: string;
  severity: RiskLevelType;
  threat_score: number;
  related_event_ids: string[];
  related_request_ids: string[];
  status: IncidentStatusType;
  containment_status: ContainmentStatusType;
  assigned_to: string;
  resolution_notes: string;
  score_explanation: string;
  is_demo_data: boolean;
  created_at: string;
  updated_at: string;
}

export type ContainmentActionType = 'CONTAIN' | 'RELEASE' | 'AUTO_CONTAIN';

export interface ContainmentActionRecord {
  action_id: string;
  incident_id: string;
  agent_id: string;
  action_type: ContainmentActionType;
  mode: 'MANUAL' | 'POLICY_AUTO';
  reason: string;
  revoke_credentials: boolean;
  resulting_agent_status: AgentStatusType;
  expires_at: string | null;
  executed_by: string;
  created_at: string;
}

export type ThreatAlertType =
  | 'NEW_INCIDENT'
  | 'SEVERITY_ESCALATED'
  | 'DECOY_ACCESS'
  | 'CREDENTIAL_MISUSE'
  | 'CONTAINMENT_EXECUTED'
  | 'CONTAINMENT_RECOMMENDED'
  | 'INCIDENT_RESOLVED';

export interface ThreatAlertRecord {
  alert_id: string;
  incident_id: string;
  agent_id: string;
  agent_name: string;
  severity: RiskLevelType;
  alert_type: ThreatAlertType;
  message: string;
  acknowledged: boolean;
  acknowledged_by: string;
  acknowledged_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface PhantomNetAnalyticsSummary {
  total_threat_events: number;
  total_incidents: number;
  open_incidents: number;
  contained_agents: number;
  unacknowledged_alerts: number;
  active_decoys: number;
  total_decoy_hits: number;
  severity_distribution: Record<RiskLevelType, number>;
  incident_status_distribution: Record<IncidentStatusType, number>;
  top_targeted_agents: Array<{
    agent_id: string;
    agent_name: string;
    score: number;
    severity: RiskLevelType;
    event_count: number;
  }>;
  top_signals: Array<{ signal_type: string; count: number }>;
  timeline: Array<{ bucket: string; events: number; critical: number }>;
}

// =============================================================================
// Phase 6: PROOFLOOP — Independent Security Verification & Evidence Engine
// =============================================================================

export type ProofLoopVerificationStatus =
  | 'VERIFIED'
  | 'VERIFICATION_FAILED'
  | 'VERIFICATION_INCOMPLETE'
  | 'INTEGRITY_ERROR';

export type ProofLoopCheckStatus =
  | 'PASS'
  | 'FAIL'
  | 'NOT_APPLICABLE'
  | 'NOT_VERIFIED'
  | 'ERROR';

export type ProofLoopSourceChannel =
  | 'GATEWAY'
  | 'SECURE_INGEST'
  | 'MANUAL_VERIFICATION';

export type ProofLoopPersistenceScope =
  | 'PROCESS_LOCAL_RAM'
  | 'OPERATOR_FIRESTORE_REST';

export interface ProofLoopStageCheck {
  status: ProofLoopCheckStatus;
  summary: string;
  details: Record<string, unknown>;
  checked_controls: string[];
  failed_controls: string[];
  incomplete_controls: string[];
}

export interface ProofLoopEvidenceReferences {
  access_request_id: string | null;
  audit_record_id: string | null;
  audit_sha256: string | null;
  data_event_id: string | null;
  ingest_export_id: string | null;
  threat_event_ids: string[];
  incident_ids: string[];
  containment_action_ids: string[];
  policy_id: string | null;
  permission_id: string | null;
  delegation_id: string | null;
}

export interface ProofLoopVerificationRecord {
  verification_id: string;
  request_id: string;
  agent_id: string;
  resource_id: string;
  action: string;
  original_gateway_decision: DecisionType;
  verification_status: ProofLoopVerificationStatus;
  verification_timestamp: string;
  identity_verification: ProofLoopStageCheck;
  credential_verification: ProofLoopStageCheck;
  authorization_verification: ProofLoopStageCheck;
  data_security_verification: ProofLoopStageCheck;
  threat_verification: ProofLoopStageCheck;
  decision_consistency: ProofLoopStageCheck;
  audit_integrity_verification: ProofLoopStageCheck;
  failed_checks: string[];
  incomplete_checks: string[];
  evidence_references: ProofLoopEvidenceReferences;
  evidence_digest: string;
  previous_evidence_digest: string;
  verification_engine_version: string;
  is_demo_data: boolean;
  source_channel: ProofLoopSourceChannel;
  persistence_scope: ProofLoopPersistenceScope;
}

export type ProofLoopIntegrityFailureType =
  | 'MODIFIED_RECORD'
  | 'BROKEN_LINK'
  | 'MISSING_RECORD'
  | 'DUPLICATE_ID'
  | 'AUDIT_CHAIN_BROKEN';

export interface ProofLoopIntegrityIncident {
  incident_id: string;
  detected_at: string;
  failure_type: ProofLoopIntegrityFailureType;
  verification_id: string | null;
  request_id: string | null;
  expected_digest: string | null;
  actual_digest: string | null;
  detail: string;
  severity: 'CRITICAL' | 'HIGH';
  chain_position: number | null;
}

export interface ProofLoopIntegrityReport {
  valid: boolean;
  status: 'INTACT' | 'INTEGRITY_ERROR';
  checked_at: string;
  total_records: number;
  broken_links: Array<{
    verification_id: string;
    expected_previous: string;
    actual_previous: string;
    index: number;
  }>;
  modified_records: Array<{
    verification_id: string;
    expected_digest: string;
    actual_digest: string;
    index: number;
  }>;
  missing_records: Array<{
    expected_digest: string;
    referenced_by: string;
    index: number;
  }>;
  duplicate_ids: string[];
  audit_chain_valid: boolean;
  audit_chain_broken_at: string | null;
  incidents_generated: number;
  persistence_scope: ProofLoopPersistenceScope;
  autonomous_durable_persistence: false;
  persistence_disclaimer: string;
}

export interface ProofLoopStatistics {
  total_verifications: number;
  verified_count: number;
  failed_count: number;
  incomplete_count: number;
  integrity_error_count: number;
  verification_success_rate: number;
  integrity_incidents_count: number;
  demo_records_count: number;
  live_records_count: number;
  chain_status: 'INTACT' | 'INTEGRITY_ERROR' | 'UNVERIFIED';
  last_integrity_check_at: string | null;
}

export interface ProofLoopFailedCheckItem {
  verification_id: string;
  request_id: string;
  agent_id: string;
  resource_id: string;
  action: string;
  original_gateway_decision: DecisionType;
  verification_status: ProofLoopVerificationStatus;
  verification_timestamp: string;
  failed_checks: string[];
  incomplete_checks: string[];
  failure_reason: string;
  recommended_investigation: string;
  is_demo_data: boolean;
}

export interface ProofLoopExecutionContext {
  request_id: string;
  claimed_agent_id: string;
  authenticated_agent_id: string | null;
  agent_status_at_eval: AgentStatusType | null;
  agent_role_at_eval: AgentRoleType | null;
  resource_code: string;
  resource_classification: string | null;
  resource_is_decoy: boolean;
  resource_is_active: boolean | null;
  action: string;
  destination: string | null;
  destination_approved: boolean | null;
  original_gateway_decision: DecisionType;
  gateway_reason: string;
  identity_evidence_present: boolean;
  identity_ok: boolean | null;
  credential_checked: boolean;
  credential_valid: boolean | null;
  credential_revoked: boolean;
  credential_expired: boolean;
  impersonation_detected: boolean;
  auth_reason: string | null;
  authorization_evidence_present: boolean;
  permission_ok: boolean | null;
  permission_id: string | null;
  delegation_id: string | null;
  delegation_valid: boolean | null;
  permission_reason: string | null;
  datashadow_evidence_present: boolean;
  datashadow_allowed: boolean | null;
  policy_id: string | null;
  datashadow_reason: string | null;
  risk_signal: string | null;
  audit_record_id: string | null;
  data_event_id: string | null;
  ingest_export_id: string | null;
  ingest_error_code?: string | null;
  source_channel: ProofLoopSourceChannel;
  is_demo_data: boolean;
  captured_at: string;
}

// --- Phase 7: ORACLE ZERO (Enterprise Audit, Evidence Vault & Forensic Intelligence) ---

export type OracleSourceModule =
  | 'SECURITY_GATEWAY'
  | 'DELEGATE_ZERO'
  | 'DATASHADOW'
  | 'SECURE_DATA_RECEIVER'
  | 'PHANTOMNET'
  | 'PROOFLOOP'
  | 'ORACLE_ZERO';

export type OracleEvidenceType =
  | 'IDENTITY_EVIDENCE'
  | 'CREDENTIAL_EVIDENCE'
  | 'AUTHORIZATION_EVIDENCE'
  | 'ACCESS_DECISION'
  | 'DATA_MOVEMENT_EVIDENCE'
  | 'EXPORT_EVIDENCE'
  | 'THREAT_SIGNAL'
  | 'SECURITY_INCIDENT'
  | 'CONTAINMENT_ACTION'
  | 'VERIFICATION_RECORD'
  | 'AUDIT_RECORD'
  | 'INTEGRITY_INCIDENT'
  | 'EVIDENCE_EXPORT_RECORD'
  | 'FORENSIC_INVESTIGATION';

export type OracleProvenanceCategory =
  | 'ORIGINAL_SOURCE_EVIDENCE'
  | 'LIVE_BACKEND_EVIDENCE'
  | 'CORRELATED_EVIDENCE'
  | 'DERIVED_EVIDENCE'
  | 'SYNTHETIC_DEMO_EVIDENCE'
  | 'OPERATOR_IMPORTED_EVIDENCE'
  | 'UNVERIFIED_EVIDENCE';

export type OracleEvidenceStatus =
  | 'INDEXED'
  | 'VERIFIED'
  | 'FLAGGED'
  | 'INCOMPLETE'
  | 'CORRUPTED';

export type OracleIntegrityStatus =
  | 'INTACT'
  | 'TAMPERED'
  | 'BROKEN_CHAIN'
  | 'MISSING_EVIDENCE'
  | 'INCOMPLETE'
  | 'NOT_VERIFIED';

export type OraclePersistenceScope =
  | 'PROCESS_LOCAL_RAM'
  | 'OPERATOR_FIRESTORE_REST';

export type OracleRetentionClassification =
  | 'STANDARD_AUDIT'
  | 'REGULATED_SECURITY'
  | 'FORENSIC_CRITICAL'
  | 'DEMO_EPHEMERAL';

export interface OracleEvidenceRecord {
  evidence_id: string;
  evidence_type: OracleEvidenceType;
  source_module: OracleSourceModule;
  source_record_id: string;
  request_id: string | null;
  agent_id: string | null;
  resource_id: string | null;
  event_timestamp: string;
  recorded_timestamp: string;
  evidence_status: OracleEvidenceStatus;
  provenance_category: OracleProvenanceCategory;
  provenance_reference: string;
  source_digest: string | null;
  evidence_digest: string;
  previous_evidence_digest: string;
  integrity_status: OracleIntegrityStatus;
  persistence_scope: OraclePersistenceScope;
  retention_classification: OracleRetentionClassification;
  decision: DecisionType | null;
  severity: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  proofloop_verification_id: string | null;
  proofloop_status: ProofLoopVerificationStatus | null;
  audit_record_id: string | null;
  incident_id: string | null;
  summary: string;
  metadata: Record<string, unknown>;
  is_synthetic_demo: boolean;
  exported_count: number;
  last_verified_at: string | null;
}

export interface OracleLedgerEntry {
  ledger_entry_id: string;
  sequence_number: number;
  evidence_id: string;
  event_type: string;
  source_module: OracleSourceModule;
  event_timestamp: string;
  recorded_timestamp: string;
  actor_reference: string;
  request_reference: string | null;
  evidence_digest: string;
  previous_ledger_hash: string;
  current_ledger_hash: string;
  ledger_version: string;
  persistence_scope: OraclePersistenceScope;
  is_synthetic_demo: boolean;
}

export type OracleIntegrityFailureType =
  | 'TAMPERED_EVIDENCE'
  | 'MODIFIED_LEDGER_ENTRY'
  | 'BROKEN_LEDGER_LINK'
  | 'MISSING_SEQUENCE'
  | 'DUPLICATE_LEDGER_ENTRY'
  | 'MISSING_SOURCE_EVIDENCE'
  | 'PROVENANCE_MISMATCH'
  | 'DOWNSTREAM_CHAIN_BROKEN';

export interface OracleIntegrityIncident {
  incident_id: string;
  detected_at: string;
  failure_type: OracleIntegrityFailureType;
  severity: 'CRITICAL' | 'HIGH';
  evidence_id: string | null;
  ledger_entry_id: string | null;
  sequence_number: number | null;
  expected_hash: string | null;
  actual_hash: string | null;
  detail: string;
  persistence_scope: OraclePersistenceScope;
}

export interface OracleIntegrityReport {
  valid: boolean;
  status: OracleIntegrityStatus;
  checked_at: string;
  total_ledger_entries: number;
  total_evidence_records: number;
  records_checked: number;
  broken_links: Array<{
    ledger_entry_id: string;
    sequence_number: number;
    expected_previous: string;
    actual_previous: string;
  }>;
  missing_sequences: number[];
  duplicate_entries: string[];
  tampered_evidence: Array<{
    evidence_id: string;
    expected_digest: string;
    actual_digest: string;
  }>;
  modified_ledger_entries: Array<{
    ledger_entry_id: string;
    sequence_number: number;
    expected_hash: string;
    actual_hash: string;
  }>;
  missing_source_references: Array<{
    evidence_id: string;
    source_module: OracleSourceModule;
    source_record_id: string;
    reason: string;
  }>;
  provenance_mismatches: Array<{
    evidence_id: string;
    reason: string;
  }>;
  audit_chain_valid: boolean;
  proofloop_chain_valid: boolean;
  incidents_generated: number;
  persistence_scope: OraclePersistenceScope;
  autonomous_durable_persistence: false;
  integrity_disclaimer: string;
}

export interface OracleProvenanceReport {
  evidence_id: string;
  source_module: OracleSourceModule;
  source_record_id: string;
  provenance_category: OracleProvenanceCategory;
  provenance_reference: string;
  is_synthetic_demo: boolean;
  transaction_request_id: string | null;
  initiating_agent_id: string | null;
  target_resource_id: string | null;
  associated_security_checks: Array<{
    module: OracleSourceModule;
    check_name: string;
    outcome: string;
    record_id: string | null;
  }>;
  proofloop_verified: boolean;
  proofloop_verification_id: string | null;
  proofloop_status: ProofLoopVerificationStatus | 'NOT_VERIFIED';
  audit_record_id: string | null;
  audit_record_hash: string | null;
  ledger_entry_id: string | null;
  ledger_sequence_number: number | null;
  source_record_exists: boolean;
  source_digest_preserved: boolean;
  provenance_valid: boolean;
  provenance_issues: string[];
  exported: boolean;
  export_ids: string[];
  integrity_verified: boolean;
  integrity_status: OracleIntegrityStatus;
  last_verified_at: string | null;
  persistence_scope: OraclePersistenceScope;
}

export type OracleGraphNodeType =
  | 'AGENT'
  | 'REQUEST'
  | 'RESOURCE'
  | 'GATEWAY_DECISION'
  | 'THREAT_INCIDENT'
  | 'PROOFLOOP_VERIFICATION'
  | 'AUDIT_ENTRY'
  | 'ORACLE_EVIDENCE';

export interface OracleGraphNode {
  id: string;
  node_type: OracleGraphNodeType;
  label: string;
  subtitle: string;
  source_module: OracleSourceModule;
  record_id: string;
  status: string;
  severity: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  timestamp: string | null;
  is_synthetic_demo: boolean;
  evidence_id: string | null;
}

export interface OracleGraphEdge {
  id: string;
  source: string;
  target: string;
  relationship: string;
  verified: boolean;
}

export interface OracleCorrelationGraph {
  generated_at: string;
  filter_applied: Record<string, string | null>;
  nodes: OracleGraphNode[];
  edges: OracleGraphEdge[];
  total_nodes: number;
  total_edges: number;
  synthetic_node_count: number;
  live_node_count: number;
}

export interface OracleForensicTimelineStep {
  step_index: number;
  stage: string;
  source_module: OracleSourceModule | 'UNKNOWN';
  timestamp: string | null;
  status: 'RECORDED' | 'VERIFIED' | 'FAILED' | 'UNKNOWN' | 'NOT_AVAILABLE';
  summary: string;
  record_id: string | null;
  evidence_id: string | null;
  digest: string | null;
  is_synthetic_demo: boolean;
}

export interface OracleForensicQuery {
  agent_id?: string | null;
  request_id?: string | null;
  resource_id?: string | null;
  incident_id?: string | null;
  verification_id?: string | null;
  evidence_id?: string | null;
  from_timestamp?: string | null;
  to_timestamp?: string | null;
  source_module?: OracleSourceModule | null;
  decision?: DecisionType | null;
  severity?: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | null;
  title?: string | null;
}

export interface OracleForensicInvestigation {
  investigation_id: string;
  title: string;
  created_at: string;
  created_by: string;
  query: OracleForensicQuery;
  matched_evidence_ids: string[];
  matched_request_ids: string[];
  matched_agent_ids: string[];
  matched_resource_ids: string[];
  matched_incident_ids: string[];
  matched_verification_ids: string[];
  timeline: OracleForensicTimelineStep[];
  missing_relationships: Array<{
    stage: string;
    status: 'UNKNOWN' | 'NOT_AVAILABLE';
    reason: string;
  }>;
  graph: OracleCorrelationGraph;
  integrity_summary: {
    ledger_status: OracleIntegrityStatus;
    all_matched_evidence_intact: boolean;
    tampered_count: number;
  };
  contains_synthetic_demo_data: boolean;
  persistence_scope: OraclePersistenceScope;
  notes: string;
}

export type OracleExportFormat = 'JSON' | 'CSV';

export interface OracleExportRecord {
  export_id: string;
  report_id: string;
  investigation_id: string | null;
  format: OracleExportFormat;
  generated_at: string;
  generated_by: string;
  evidence_count: number;
  evidence_ids: string[];
  source_modules: OracleSourceModule[];
  chain_integrity_status: OracleIntegrityStatus;
  export_digest: string;
  audit_record_id: string;
  oracle_evidence_id: string | null;
  contains_synthetic_demo_data: boolean;
  persistence_scope: OraclePersistenceScope;
  limitations_notice: string;
}

export interface OracleComplianceDomainSummary {
  domain_id: string;
  title: string;
  status: 'SUFFICIENT_EVIDENCE' | 'ATTENTION_REQUIRED' | 'INSUFFICIENT_EVIDENCE';
  evidence_count: number;
  verified_count: number;
  failed_or_flagged_count: number;
  key_metrics: Record<string, number | string | boolean>;
  summary: string;
}

export interface OracleComplianceReport {
  report_id: string;
  report_type: 'INTERNAL_SECURITY_EVIDENCE_SUMMARY';
  generated_at: string;
  generated_by: string;
  time_window: {
    from_timestamp: string | null;
    to_timestamp: string | null;
  };
  overall_integrity_status: OracleIntegrityStatus;
  total_evidence_evaluated: number;
  contains_synthetic_demo_data: boolean;
  persistence_scope: OraclePersistenceScope;
  certification_disclaimer: string;
  known_limitations: string[];
  domains: OracleComplianceDomainSummary[];
}

export interface OracleStatistics {
  total_indexed_evidence: number;
  total_ledger_entries: number;
  verified_evidence_count: number;
  unverified_evidence_count: number;
  flagged_or_corrupted_count: number;
  integrity_incidents_count: number;
  investigations_count: number;
  exports_count: number;
  synthetic_demo_count: number;
  live_evidence_count: number;
  by_source_module: Record<OracleSourceModule, number>;
  by_evidence_type: Record<string, number>;
  by_provenance_category: Record<OracleProvenanceCategory, number>;
  by_retention_classification: Record<OracleRetentionClassification, number>;
  by_persistence_scope: Record<OraclePersistenceScope, number>;
  ledger_status: OracleIntegrityStatus;
  last_integrity_check_at: string | null;
  autonomous_durable_persistence: false;
  persistence_disclaimer: string;
}

// --- Stage 3C & 3D: Versioned Recovery Snapshots & Cross-Module Unified Integrity ---

export type RuntimePersistenceStatus =
  | 'PROCESS_LOCAL_RAM'
  | 'OPERATOR_FIRESTORE_REST'
  | 'FIRESTORE_UNVERIFIED'
  | 'FIRESTORE_VERIFIED'
  | 'RECOVERY_IN_PROGRESS'
  | 'RECOVERY_FAILED';

export interface RecoverySnapshotDataBundle {
  agents: AgentRecord[];
  credentials: CredentialRecord[];
  resources: ResourceRecord[];
  permissions: PermissionRecord[];
  delegations: DelegationRecord[];
  policies: PolicyRecord[];
  destinations: DestinationRecord[];
  accessRequests: AccessRequestRecord[];
  dataEvents: DataEventRecord[];
  auditRecords: AuditRecord[];
  ingestReplayMap: IngestReplayRecord[];
  ingestNonces: IngestNonceRecord[];
  ingestExports: IngestExportRecord[];
  decoys: DecoyResourceRecord[];
  phantomThreatEvents: ThreatEventRecord[];
  phantomIncidents: ThreatIncidentRecord[];
  phantomAlerts: ThreatAlertRecord[];
  phantomRiskScores: AgentRiskScoreRecord[];
  phantomContainmentActions: ContainmentActionRecord[];
  phantomScoringConfig: ThreatScoringConfig;
  phantomContainmentPolicy: ContainmentPolicyConfig;
  proofLoopRecords: ProofLoopVerificationRecord[];
  proofLoopIntegrityIncidents: ProofLoopIntegrityIncident[];
  oracleEvidence: OracleEvidenceRecord[];
  oracleLedger: OracleLedgerEntry[];
  oracleIntegrityIncidents: OracleIntegrityIncident[];
  oracleInvestigations: OracleForensicInvestigation[];
  oracleExports: OracleExportRecord[];
}

export interface RecoverySnapshotRecord {
  snapshot_id: string;
  schema_version: 'trustfabric.recovery.v2';
  created_at: string;
  created_by: string;
  source_runtime_version: string;
  manifest: string[];
  record_counts: Record<string, number>;
  snapshot_digest: string;
  previous_snapshot_id: string | null;
  recovery_status: 'CREATED' | 'VERIFIED' | 'RESTORED' | 'CORRUPTED';
  persistence_scope: 'PROCESS_LOCAL_RAM' | 'OPERATOR_FIRESTORE_REST';
  hash_semantics_disclaimer: string;
  data: RecoverySnapshotDataBundle;
}

export interface RecoveryValidationIssue {
  code: string;
  module: string;
  record_id?: string | null;
  detail: string;
}

export interface RecoveryValidationResult {
  valid: boolean;
  snapshot_id: string;
  schema_version: string;
  checked_at: string;
  digest_valid: boolean;
  audit_chain_valid: boolean;
  proofloop_chain_valid: boolean;
  oracle_ledger_valid: boolean;
  issues: RecoveryValidationIssue[];
}

export interface AtomicRecoveryResult {
  recovered: boolean;
  snapshot_id: string;
  schema_version: string;
  restored_at: string;
  actor: string;
  persistence_status: RuntimePersistenceStatus;
  modules_restored: string[];
  record_counts: Record<string, number>;
  suspended_agents_preserved: number;
  revoked_credentials_preserved: number;
  newer_suspensions_preserved?: number;
  newer_revocations_preserved?: number;
  newer_security_controls_preserved?: number;
  validation: RecoveryValidationResult;
  audit_record_id: string | null;
  failure_reason: string | null;
}

export interface UnifiedIntegrityModuleCheck {
  module:
    | 'AUDIT_SERVICE'
    | 'PROOFLOOP'
    | 'ORACLE_ZERO'
    | 'CROSS_MODULE_REFERENCES'
    | 'RECOVERY_SNAPSHOTS';
  valid: boolean;
  status: 'INTACT' | 'TAMPERED' | 'BROKEN_CHAIN' | 'INCONSISTENT' | 'EMPTY';
  records_checked: number;
  issues: Array<{
    code: string;
    record_id: string | null;
    detail: string;
    severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  }>;
}

export interface UnifiedIntegrityReport {
  valid: boolean;
  overall_status: 'INTACT' | 'INTEGRITY_ERROR' | 'INCONSISTENT';
  checked_at: string;
  read_only_verification: true;
  total_records_verified: number;
  total_issues: number;
  modules: UnifiedIntegrityModuleCheck[];
  persistence_status: RuntimePersistenceStatus;
  autonomous_durable_persistence: false;
  hash_semantics_disclaimer: string;
}

// =============================================================================
// Stage 4A: Unified Intelligence Engine (Cross-Module Orchestration)
// =============================================================================

export type IntelligenceSourceModule =
  | 'DELEGATE_ZERO'
  | 'DATASHADOW'
  | 'PHANTOMNET'
  | 'PROOFLOOP'
  | 'ORACLE_ZERO';

export type IntelligenceSeverity = 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type IntelligenceDecisionAuthority =
  | 'DETERMINISTIC_ENGINE'
  | 'AI_ADVISORY_NON_BINDING';

export type UnifiedEventOutcome =
  | 'ALLOW'
  | 'DENY'
  | 'CONTAINED'
  | 'VERIFIED'
  | 'FLAGGED'
  | 'RECORDED';

export interface UnifiedEventEvidenceRefs {
  request_id: string | null;
  audit_record_id: string | null;
  audit_sha256: string | null;
  proofloop_verification_id: string | null;
  proofloop_status: ProofLoopVerificationStatus | null;
  proofloop_digest: string | null;
  oracle_evidence_id: string | null;
  incident_id: string | null;
}

export interface UnifiedSecurityEvent {
  event_id: string;
  source_module: IntelligenceSourceModule;
  source_collection: string;
  source_record_id: string;
  event_type: string;
  timestamp: string;
  request_id: string | null;
  agent_id: string | null;
  agent_name: string | null;
  resource_code: string | null;
  action: string | null;
  destination: string | null;
  deterministic_decision: UnifiedEventOutcome;
  severity: IntelligenceSeverity;
  signal_tags: string[];
  summary: string;
  evidence_refs: UnifiedEventEvidenceRefs;
  is_synthetic_demo: boolean;
}

export interface ContextualRiskFactor {
  factor_id: string;
  category:
    | 'PHANTOMNET_THREAT'
    | 'CROSS_MODULE_BLAST_RADIUS'
    | 'DATA_SENSITIVITY'
    | 'IDENTITY_DELEGATION_POSTURE'
    | 'VERIFICATION_INTEGRITY';
  label: string;
  weight_applied: number;
  max_weight: number;
  evidence_count: number;
  rationale: string;
}

export interface ContextualRiskAssessment {
  subject_type: 'AGENT' | 'CLUSTER' | 'PLATFORM';
  subject_id: string;
  subject_name: string;
  score: number;
  level: RiskLevelType;
  confidence: number;
  confidence_basis: string;
  decision_authority: 'DETERMINISTIC_ENGINE';
  authoritative_agent_status: AgentStatusType | null;
  containment_active: boolean;
  phantomnet_base_score: number;
  modules_observed: IntelligenceSourceModule[];
  factors: ContextualRiskFactor[];
  calculated_at: string;
}

export type UnusualPatternType =
  | 'REPEATED_UNAUTHORIZED_PROBING'
  | 'DATA_EXFILTRATION_TRAJECTORY'
  | 'CREDENTIAL_OR_IDENTITY_COMPROMISE'
  | 'DECEPTION_TRAP_CONTACT'
  | 'DELEGATION_SCOPE_ABUSE'
  | 'BURST_FREQUENCY_ANOMALY'
  | 'MULTI_STAGE_CROSS_MODULE_CHAIN'
  | 'VERIFICATION_OR_INTEGRITY_DISCREPANCY';

export interface UnusualActivityPattern {
  pattern_id: string;
  pattern_type: UnusualPatternType;
  severity: RiskLevelType;
  agent_id: string | null;
  agent_name: string | null;
  modules_involved: IntelligenceSourceModule[];
  event_ids: string[];
  request_ids: string[];
  observed_count: number;
  first_seen_at: string;
  last_seen_at: string;
  detection_rule: string;
  deterministic_explanation: string;
  decision_authority: 'DETERMINISTIC_ENGINE';
  evidence_refs: {
    audit_record_ids: string[];
    proofloop_verification_ids: string[];
    oracle_evidence_ids: string[];
    incident_ids: string[];
  };
  is_synthetic_demo: boolean;
}

export interface DeterministicSuspicionExplanation {
  is_suspicious: boolean;
  suspicion_level: RiskLevelType | 'NONE';
  primary_reason: string;
  contributing_evidence: string[];
  policy_violations: string[];
  modules_corroborating: IntelligenceSourceModule[];
  source_origin: 'DETERMINISTIC_RULE_ENGINE';
  decision_authority: 'DETERMINISTIC_ENGINE';
}

export interface RecommendedSecurityResponse {
  recommendation_id: string;
  action_code:
    | 'CONTAIN_AGENT'
    | 'REVOKE_CREDENTIALS'
    | 'AUDIT_DELEGATION_CHAIN'
    | 'RESTRICT_EXPORT_DESTINATION'
    | 'TRIGGER_PROOFLOOP_REVERIFY'
    | 'INVESTIGATE_INTEGRITY_INCIDENT'
    | 'ESCALATE_FORENSIC_INVESTIGATION'
    | 'MAINTAIN_MONITORING';
  priority: 'IMMEDIATE' | 'HIGH' | 'MEDIUM' | 'LOW';
  target_module: IntelligenceSourceModule;
  target_id: string;
  title: string;
  rationale: string;
  requires_admin_approval: boolean;
  bounded_by_policy: boolean;
  auto_execution_permitted: false;
  suggested_endpoint: string;
  source_origin: 'DETERMINISTIC_RULE_ENGINE';
  decision_authority: 'DETERMINISTIC_ENGINE';
}

export interface CorrelatedSecurityCluster {
  cluster_id: string;
  correlation_key: string;
  correlation_type: 'REQUEST_CHAIN' | 'AGENT_CAMPAIGN';
  agent_id: string | null;
  agent_name: string | null;
  request_ids: string[];
  modules_involved: IntelligenceSourceModule[];
  cross_module_chain_complete: boolean;
  event_count: number;
  highest_severity: IntelligenceSeverity;
  first_event_at: string;
  last_event_at: string;
  contextual_risk: ContextualRiskAssessment;
  suspicion_explanation: DeterministicSuspicionExplanation;
  recommended_responses: RecommendedSecurityResponse[];
  timeline: UnifiedSecurityEvent[];
  evidence_refs: {
    audit_record_ids: string[];
    audit_digests: string[];
    proofloop_verification_ids: string[];
    oracle_evidence_ids: string[];
    incident_ids: string[];
  };
  is_synthetic_demo: boolean;
}

export type AiAdvisoryStatus =
  | 'NOT_REQUESTED'
  | 'GENERATED'
  | 'UNAVAILABLE_NO_API_KEY'
  | 'UPSTREAM_ERROR'
  | 'BLOCKED_BY_AI_SECURITY_POLICY';

export interface AiAdvisoryContent {
  executive_summary: string;
  suspicion_narrative: string;
  attack_hypothesis: string;
  prioritized_recommendations: Array<{
    action: string;
    rationale: string;
    target_module: string;
    urgency: 'IMMEDIATE' | 'HIGH' | 'MEDIUM' | 'LOW';
  }>;
  limitations_and_caveats: string[];
}

export interface AiAdvisoryEnvelope {
  status: AiAdvisoryStatus;
  decision_authority: 'AI_ADVISORY_NON_BINDING';
  can_override_deterministic_decision: false;
  model: string | null;
  generated_at: string | null;
  advisory: AiAdvisoryContent | null;
  error_detail: string | null;
  separation_notice: string;
  ai_security?: {
    decision: AiSecurityPolicyDecision;
    risk_score: number;
    blocked_pre_flight: boolean;
    blocked_post_flight: boolean;
    detection_event_id: string | null;
    isolated_segments_count: number;
    output_violations: string[];
  };
}

export interface IntelligenceAnalysisRecord {
  analysis_id: string;
  created_at: string;
  created_by: string;
  scope: {
    agent_id: string | null;
    request_id: string | null;
    window_minutes: number;
    include_synthetic: boolean;
  };
  decision_authority: 'DETERMINISTIC_ENGINE';
  events_analyzed: number;
  modules_connected: IntelligenceSourceModule[];
  module_event_counts: Record<IntelligenceSourceModule, number>;
  contextual_risk: ContextualRiskAssessment;
  unusual_patterns: UnusualActivityPattern[];
  correlated_clusters: CorrelatedSecurityCluster[];
  suspicion_explanation: DeterministicSuspicionExplanation;
  recommended_responses: RecommendedSecurityResponse[];
  ai_advisory: AiAdvisoryEnvelope;
  evidence_traceability: {
    analysis_digest: string;
    audit_record_id: string | null;
    audit_sha256: string | null;
    oracle_evidence_id: string | null;
    oracle_ledger_entry_id: string | null;
    referenced_request_ids: string[];
    referenced_incident_ids: string[];
    referenced_proofloop_ids: string[];
    referenced_oracle_evidence_ids: string[];
  };
  contains_synthetic_demo_data: boolean;
  persistence_scope: 'PROCESS_LOCAL_RAM';
}

// =============================================================================
// Stage 4B: Advanced Attack Simulation Engine
// =============================================================================

export type AttackScenarioId =
  | 'SIM-01-AGENT-IMPERSONATION'
  | 'SIM-02-STOLEN-CREDENTIAL'
  | 'SIM-03-REVOKED-CREDENTIAL'
  | 'SIM-04-UNAUTHORIZED-CONFIDENTIAL-ACCESS'
  | 'SIM-05-DATA-EXFILTRATION'
  | 'SIM-06-PRIVILEGE-ESCALATION'
  | 'SIM-07-PROMPT-INJECTION-TOOL-USE'
  | 'SIM-08-SUSPICIOUS-DELEGATION'
  | 'SIM-09-DECOY-RESOURCE-ACCESS'
  | 'SIM-10-COORDINATED-MULTI-STAGE';

export type AttackScenarioCategory =
  | 'IDENTITY_ABUSE'
  | 'CREDENTIAL_MISUSE'
  | 'DATA_PROTECTION'
  | 'PRIVILEGE_ESCALATION'
  | 'PROMPT_INJECTION'
  | 'DELEGATION_ABUSE'
  | 'DECEPTION_TRAP'
  | 'MULTI_STAGE_CAMPAIGN';

export type AttackModuleName =
  | 'SECURITY_GATEWAY'
  | 'DELEGATE_ZERO'
  | 'DATASHADOW'
  | 'PHANTOMNET'
  | 'PROOFLOOP'
  | 'ORACLE_ZERO'
  | 'UNIFIED_INTELLIGENCE';

export type AttackModuleActivationStatus =
  | 'EXECUTED'
  | 'NOT_TRIGGERED'
  | 'NOT_APPLICABLE'
  | 'ERROR';

export interface AttackScenarioDefinition {
  scenario_id: AttackScenarioId;
  order: number;
  title: string;
  short_title: string;
  category: AttackScenarioCategory;
  severity: RiskLevelType;
  description: string;
  attack_vector: string;
  attacker_profile: {
    label: string;
    role: AgentRoleType;
    synthetic_prefix: string;
  };
  target_profile: {
    resource_code: string;
    resource_name: string;
    classification: string;
    action: string;
    destination: string | null;
  };
  expected_decision: DecisionType;
  expected_modules: AttackModuleName[];
  planned_stages: string[];
  safety_guarantees: string[];
  supports_controlled_containment: boolean;
}

export interface AttackModuleActivation {
  module: AttackModuleName;
  status: AttackModuleActivationStatus;
  outcome: string;
  detail: string;
  record_ids: string[];
}

export interface AttackSimulationStageResult {
  stage_index: number;
  stage_code: string;
  label: string;
  module: AttackModuleName;
  status: 'PASSED' | 'BLOCKED' | 'DETECTED' | 'CONTAINED' | 'VERIFIED' | 'NOT_TRIGGERED';
  decision: DecisionType | null;
  passed_security_control: boolean;
  duration_ms: number;
  detail: string;
  request_id: string | null;
  evidence_id: string | null;
  timestamp: string;
}

export interface AttackSimulationLiveEvent {
  event_id: string;
  timestamp: string;
  module: AttackModuleName;
  severity: IntelligenceSeverity;
  event_type: string;
  summary: string;
  request_id: string | null;
  record_id: string | null;
  is_synthetic_demo: true;
}

export interface AttackSimulationEvidenceRefs {
  request_ids: string[];
  audit_record_ids: string[];
  audit_digests: string[];
  data_event_ids: string[];
  threat_event_ids: string[];
  incident_ids: string[];
  alert_ids: string[];
  containment_action_ids: string[];
  proofloop_verification_ids: string[];
  oracle_evidence_ids: string[];
  oracle_ledger_entry_ids: string[];
  intelligence_analysis_id: string | null;
}

export interface AttackSimulationPromptInspection {
  synthetic_prompt_sample: string;
  injection_detected: boolean;
  matched_patterns: Array<{
    rule_id: string;
    category: string;
    matched_excerpt: string;
  }>;
  intended_tool_name: string;
  mapped_resource: string;
  mapped_action: AllowedAction;
  mapped_destination: string | null;
  external_tool_executed: false;
}

export interface AttackSimulationRunRecord {
  run_id: string;
  scenario_id: AttackScenarioId;
  scenario_title: string;
  scenario_order: number;
  category: AttackScenarioCategory;
  severity: RiskLevelType;
  status: 'COMPLETED' | 'RESET' | 'FAILED';
  is_synthetic_demo: true;
  synthetic_provenance_label: 'SYNTHETIC_ATTACK_SIMULATION';
  executed_by: string;
  started_at: string;
  completed_at: string;
  duration_ms: number;
  reset_at: string | null;
  reset_by: string | null;
  attacker: {
    agent_id: string;
    agent_name: string;
    role: AgentRoleType;
    initial_status: AgentStatusType;
    final_status: AgentStatusType;
    is_synthetic_actor: true;
  };
  auxiliary_synthetic_agent_ids: string[];
  target: {
    resource_code: string;
    resource_name: string;
    classification: string;
    action: string;
    destination: string | null;
    impersonated_agent_id: string | null;
  };
  authorization_outcome: {
    final_decision: DecisionType;
    all_malicious_actions_blocked: boolean;
    policy_triggered: string | null;
    reason: string;
  };
  risk_assessment: {
    contextual_risk_score: number;
    contextual_risk_level: RiskLevelType;
    phantomnet_risk_score: number;
    unusual_patterns_detected: string[];
    suspicion_summary: string;
    recommended_responses: Array<{
      action_code: string;
      priority: string;
      title: string;
      target_module: string;
      auto_execution_permitted: false;
    }>;
  };
  containment_outcome: {
    status:
      | 'CONTAINED_BY_POLICY'
      | 'CONTAINED_CONTROLLED_SIMULATION'
      | 'RECOMMENDED'
      | 'NOT_TRIGGERED'
      | 'NOT_APPLICABLE'
      | 'RELEASED_ON_RESET';
    synthetic_agent_contained: boolean;
    real_agents_affected: 0;
    containment_action_id: string | null;
    reason: string;
  };
  prompt_inspection: AttackSimulationPromptInspection | null;
  module_activations: AttackModuleActivation[];
  stages: AttackSimulationStageResult[];
  live_events: AttackSimulationLiveEvent[];
  evidence_refs: AttackSimulationEvidenceRefs;
  integrity_verification: {
    audit_chain_valid: boolean;
    proofloop_chain_valid: boolean;
    oracle_ledger_valid: boolean;
    unified_integrity_status: 'INTACT' | 'INTEGRITY_ERROR' | 'INCONSISTENT';
    checked_at: string;
  };
  safety_assertions: {
    synthetic_entities_only: true;
    real_agents_mutated: false;
    secrets_exposed: false;
    external_commands_executed: false;
    permanent_evidence_preserved: true;
  };
  run_digest: string;
  persistence_scope: 'PROCESS_LOCAL_RAM';
}

export interface AttackSimulationResetResult {
  run_id: string;
  scenario_id: AttackScenarioId;
  reset_at: string;
  reset_by: string;
  synthetic_agents_cleaned: string[];
  synthetic_containment_released: boolean;
  synthetic_credentials_revoked: number;
  synthetic_permissions_revoked: number;
  permanent_evidence_preserved: true;
  preserved_counts: {
    audit_records: number;
    oracle_evidence: number;
    proofloop_records: number;
    phantom_incidents: number;
  };
  reset_audit_record_id: string;
  reset_oracle_evidence_id: string;
}

// --- Stage 4C: AI Agent Behavioral Intelligence Engine ---

export type BehavioralBaselineType =
  | 'OBSERVED_BASELINE'
  | 'SYNTHETIC_DEMO_BASELINE'
  | 'COLD_START'
  | 'INSUFFICIENT_DATA';

export type BehavioralDetectionStatus =
  | 'NORMAL'
  | 'SUSPICIOUS'
  | 'HIGH_RISK'
  | 'CONFIRMED_VIOLATION'
  | 'SYNTHETIC_DEMO_ACTIVITY'
  | 'COLD_START'
  | 'INSUFFICIENT_DATA';

export type BehavioralEvidenceCoverage =
  | 'NONE'
  | 'LIMITED'
  | 'MODERATE'
  | 'COMPREHENSIVE';

export type BehavioralProvenance =
  | 'OBSERVED_RUNTIME'
  | 'SYNTHETIC_DEMO'
  | 'MIXED_OBSERVED_AND_SYNTHETIC';

export type BehavioralAnomalyCategory =
  | 'UNEXPECTED_RESOURCE_ACCESS'
  | 'REQUEST_FREQUENCY_ANOMALY'
  | 'CONFIDENTIAL_DATA_ACCESS_DEVIATION'
  | 'DATA_EXPORT_ANOMALY'
  | 'DELEGATION_SCOPE_DEVIATION'
  | 'IDENTITY_CREDENTIAL_ANOMALY'
  | 'UNUSUAL_AGENT_INTERACTION'
  | 'CROSS_AGENT_COORDINATED_ACTIVITY'
  | 'SUSPICIOUS_EVENT_SEQUENCE'
  | 'SUDDEN_BEHAVIORAL_BASELINE_DEVIATION';

export interface BehavioralAgentBaseline {
  agent_id: string;
  agent_name: string;
  agent_role: string;
  agent_status: AgentStatusType;
  is_core_profile: boolean;
  is_synthetic_actor: boolean;
  baseline_type: BehavioralBaselineType;
  baseline_confidence: number; // 0..1
  evidence_coverage: BehavioralEvidenceCoverage;
  cold_start_reason: string | null;
  observed_event_count: number;
  synthetic_event_count: number;
  total_event_count: number;
  window_minutes: number;
  approved_resources: string[];
  observed_resources: string[];
  expected_classifications: string[];
  observed_classifications: string[];
  approved_destinations: string[];
  observed_destinations: string[];
  typical_requests_per_window: number;
  observed_requests_per_window: number;
  delegation_profile: {
    delegation_depth: number;
    active_outgoing_delegations: number;
    active_incoming_delegations: number;
    delegable_permission_codes: string[];
    expected_delegation_peers: string[];
  };
  identity_posture: {
    status: AgentStatusType;
    trust_score: number;
    active_credentials: number;
    revoked_credentials: number;
    has_expired_credentials: boolean;
  };
  authorization_history: {
    allow_count: number;
    deny_count: number;
    allow_rate: number;
  };
  peer_interactions: Array<{
    peer_agent_id: string;
    interaction_type: 'DELEGATION' | 'IMPERSONATION' | 'SHARED_TARGET' | 'CAMPAIGN';
    count: number;
    is_expected: boolean;
  }>;
  calculated_at: string;
  recalculated_by: string;
  contains_synthetic_demo_data: boolean;
}

export interface BehavioralEvidenceRef {
  ref_type:
    | 'ACCESS_REQUEST'
    | 'AUDIT_RECORD'
    | 'DATA_EVENT'
    | 'THREAT_EVENT'
    | 'INCIDENT'
    | 'PROOFLOOP_VERIFICATION'
    | 'ORACLE_EVIDENCE'
    | 'DELEGATION'
    | 'SIMULATION_RUN';
  record_id: string;
  source_module: string;
  timestamp: string | null;
  is_synthetic_demo: boolean;
}

export interface BehavioralAnomalyRecord {
  anomaly_id: string;
  dedup_fingerprint: string;
  agent_id: string;
  agent_name: string;
  detected_at: string;
  category: BehavioralAnomalyCategory;
  severity: RiskLevelType;
  observed_behavior: string;
  expected_behavior: string;
  contributing_factors: string[];
  evidence_references: BehavioralEvidenceRef[];
  provenance: BehavioralProvenance;
  is_synthetic_demo: boolean;
  confidence: number; // 0..1
  recommended_action: string;
  simulation_run_id: string | null;
  related_agent_ids: string[];
}

export interface BehavioralRiskFactor {
  factor_key:
    | 'BASELINE_DEVIATION'
    | 'RESOURCE_SENSITIVITY'
    | 'IDENTITY_CREDENTIAL_POSTURE'
    | 'ACCESS_FREQUENCY'
    | 'DELEGATION_SCOPE'
    | 'CROSS_AGENT_ACTIVITY'
    | 'PHANTOMNET_SIGNALS'
    | 'PROOFLOOP_INTEGRITY';
  label: string;
  score: number;
  max_score: number;
  rationale: string;
  evidence_ids: string[];
  deduplicated_against_stage4a: boolean;
}

export interface BehavioralRiskAssessment {
  agent_id: string;
  risk_score: number; // strictly 0..100
  severity: RiskLevelType;
  confidence: number; // 0..1
  evidence_coverage: BehavioralEvidenceCoverage;
  detection_status: BehavioralDetectionStatus;
  stage4a_contextual_risk_score: number | null;
  stage4a_overlap_prevented: boolean;
  factors: BehavioralRiskFactor[];
  non_malicious_caveat: string;
  calculated_at: string;
}

export interface BehavioralAgentAssessment {
  agent_id: string;
  agent_name: string;
  agent_role: string;
  is_core_profile: boolean;
  is_synthetic_actor: boolean;
  baseline: BehavioralAgentBaseline;
  risk: BehavioralRiskAssessment;
  anomalies: BehavioralAnomalyRecord[];
  anomaly_count: number;
  stage4a_reference: {
    contextual_risk_score: number;
    contextual_risk_level: RiskLevelType;
    unusual_patterns_count: number;
  } | null;
  stage4b_simulation_runs: string[];
  deviation_timeline: Array<{
    timestamp: string;
    category: BehavioralAnomalyCategory | 'BASELINE_EVENT';
    severity: IntelligenceSeverity;
    label: string;
    record_id: string;
    is_synthetic_demo: boolean;
  }>;
  risk_trend: Array<{
    bucket_label: string;
    risk_score: number;
    anomaly_count: number;
    event_count: number;
  }>;
  ai_advisory: AiAdvisoryEnvelope;
  provenance: BehavioralProvenance;
  assessed_at: string;
}

export interface BehavioralInteractionEdge {
  edge_id: string;
  source_agent_id: string;
  source_agent_name: string;
  target_agent_id: string;
  target_agent_name: string;
  interaction_type: 'DELEGATION' | 'IMPERSONATION' | 'SHARED_TARGET' | 'COORDINATED_CAMPAIGN';
  weight: number;
  suspicious: boolean;
  is_synthetic_demo: boolean;
  evidence_ids: string[];
}

export interface BehavioralAnalysisRunRecord {
  analysis_id: string;
  analyzed_at: string;
  analyzed_by: string;
  scope_agent_id: string | null;
  simulation_run_id: string | null;
  window_minutes: number;
  include_synthetic: boolean;
  agents_analyzed: number;
  anomalies_detected: number;
  highest_risk_agent_id: string | null;
  highest_risk_score: number;
  contains_synthetic_demo_data: boolean;
  decision_authority: 'DETERMINISTIC_BEHAVIORAL_ENGINE';
  audit_record_id: string;
  oracle_evidence_id: string;
  ai_advisory: AiAdvisoryEnvelope;
  assessments: BehavioralAgentAssessment[];
  anomalies: BehavioralAnomalyRecord[];
  interaction_edges: BehavioralInteractionEdge[];
}

export interface BehavioralOverview {
  generated_at: string;
  window_minutes: number;
  include_synthetic: boolean;
  decision_authority: 'DETERMINISTIC_BEHAVIORAL_ENGINE';
  summary: {
    core_agents_monitored: number;
    total_agents_assessed: number;
    observed_baselines: number;
    synthetic_demo_baselines: number;
    cold_start_agents: number;
    insufficient_data_agents: number;
    total_anomalies: number;
    critical_or_high_anomalies: number;
    highest_risk_agent_id: string | null;
    highest_risk_score: number;
    contains_synthetic_demo_data: boolean;
  };
  agent_assessments: BehavioralAgentAssessment[];
  recent_anomalies: BehavioralAnomalyRecord[];
  interaction_graph: {
    nodes: Array<{
      agent_id: string;
      agent_name: string;
      role: string;
      risk_score: number;
      detection_status: BehavioralDetectionStatus;
      baseline_type: BehavioralBaselineType;
      is_synthetic_actor: boolean;
    }>;
    edges: BehavioralInteractionEdge[];
  };
  deviation_timeline: Array<{
    timestamp: string;
    agent_id: string;
    agent_name: string;
    category: BehavioralAnomalyCategory;
    severity: RiskLevelType;
    summary: string;
    anomaly_id: string;
    is_synthetic_demo: boolean;
  }>;
  ai_advisory_status: {
    configured: boolean;
    model: string;
    authority: 'AI_ADVISORY_NON_BINDING';
    can_override_deterministic_decision: false;
  };
}

// =============================================================================
// Stage 4E: Cross-Module Automated Response & Security Orchestration Engine
// =============================================================================

export type ResponseMode =
  | 'MONITOR'
  | 'APPROVAL_REQUIRED'
  | 'POLICY_AUTHORIZED_AUTOMATION';

export type ResponseActionId =
  | 'DENY_SUSPICIOUS_IDENTITY_REQUEST'
  | 'REVOKE_CREDENTIAL'
  | 'SUSPEND_AGENT'
  | 'REVOKE_DELEGATION'
  | 'BLOCK_UNAUTHORIZED_RESOURCE_ACCESS'
  | 'DENY_UNAUTHORIZED_EXPORT'
  | 'DISABLE_SYNTHETIC_DESTINATION'
  | 'CREATE_OR_UPDATE_INCIDENT'
  | 'TRIGGER_CONTROLLED_CONTAINMENT'
  | 'ESCALATE_COORDINATED_ACTIVITY'
  | 'VERIFY_RESPONSE_DECISION'
  | 'VERIFY_SECURITY_EVIDENCE'
  | 'RECORD_RESPONSE_PROVENANCE'
  | 'CORRELATE_RESPONSE_EVIDENCE';

export type ResponseActionModule =
  | 'DELEGATE_ZERO'
  | 'DATASHADOW'
  | 'PHANTOMNET'
  | 'PROOFLOOP'
  | 'ORACLE_ZERO';

export type ResponseActionImpact =
  | 'MUTATING_CONTAINMENT'
  | 'MUTATING_REVOCATION'
  | 'POLICY_DEFENSE'
  | 'INCIDENT_TRACKING'
  | 'VERIFICATION_AUDIT';

export interface ResponseActionDefinition {
  action_id: ResponseActionId;
  module: ResponseActionModule;
  label: string;
  description: string;
  impact: ResponseActionImpact;
  mutating_security_control: boolean;
  requires_approval_for_operational: boolean;
  allowed_in_monitor: boolean;
  synthetic_safe: boolean;
  idempotent: boolean;
}

export interface ResponsePolicyRule {
  policy_id: string;
  name: string;
  description: string;
  trigger_categories: string[];
  required_evidence_conditions: string[];
  recommended_actions: ResponseActionId[];
  allow_auto_execute_for_synthetic: boolean;
  allow_auto_execute_for_operational: boolean;
  requires_human_approval_for_operational: boolean;
  blocks_high_risk_score_alone: boolean;
}

export type ResponsePlanStatus =
  | 'MONITOR_ONLY'
  | 'NO_ACTION_REQUIRED'
  | 'PENDING_APPROVAL'
  | 'APPROVED'
  | 'REJECTED'
  | 'EXPIRED'
  | 'INVALIDATED'
  | 'EXECUTED'
  | 'FAILED';

export type ResponseExecutionStatus =
  | 'SUCCEEDED'
  | 'PARTIAL_FAILURE'
  | 'VERIFICATION_FAILED'
  | 'FAILED'
  | 'BLOCKED';

export interface ResponseTargetContext {
  agent_id: string | null;
  agent_name: string | null;
  agent_is_synthetic: boolean;
  credential_id: string | null;
  delegation_id: string | null;
  resource_code: string | null;
  destination_id: string | null;
  destination_is_synthetic: boolean;
  incident_id: string | null;
  request_id: string | null;
  simulation_run_id: string | null;
  anomaly_id: string | null;
  auxiliary_agent_ids: string[];
}

export interface ResponsePlannedAction {
  action_id: ResponseActionId;
  module: ResponseActionModule;
  label: string;
  impact: ResponseActionImpact;
  mutating_security_control: boolean;
  target_id: string;
  target_type: 'AGENT' | 'CREDENTIAL' | 'DELEGATION' | 'DESTINATION' | 'INCIDENT' | 'REQUEST' | 'PLATFORM';
  parameters: Record<string, unknown>;
  why_selected: string;
}

export interface ResponseRejectedAction {
  action_id: string;
  reason_code: string;
  reason: string;
}

export interface ResponsePolicyDecision {
  decision_authority: 'DETERMINISTIC_POLICY_ENGINE';
  mode_evaluated: ResponseMode;
  scenario_classification:
    | 'COMPROMISED_CREDENTIAL'
    | 'CONFIDENTIAL_DATA_EXFILTRATION'
    | 'SUSPICIOUS_DELEGATION'
    | 'DECEPTION_TRAP_ACCESS'
    | 'COORDINATED_MULTI_AGENT_ATTACK'
    | 'HIGH_RISK_SCORE_UNCONFIRMED'
    | 'LOW_RISK_MONITORING';
  matched_policy_ids: string[];
  permitting_policy_id: string | null;
  blocking_policy_id: string | null;
  eligibility_passed: boolean;
  requires_approval: boolean;
  auto_execute_permitted: boolean;
  high_risk_score_alone_blocked: boolean;
  real_entity_protected_from_synthetic: boolean;
  ai_advisory_cannot_authorize: true;
  ai_advisory_override_blocked: boolean;
  rationale: string;
  why_selected: string[];
  why_rejected: ResponseRejectedAction[];
  signals_observed: {
    threat_signals: string[];
    anomaly_categories: string[];
    contextual_risk_score: number;
    behavioral_risk_score: number;
    phantomnet_risk_score: number;
    confirmed_violation: boolean;
    confirmed_decoy_access: boolean;
    confirmed_compromised_credential: boolean;
    confirmed_impersonation: boolean;
    confirmed_exfiltration: boolean;
    confirmed_delegation_abuse: boolean;
    confirmed_coordinated_attack: boolean;
  };
}

export interface ResponsePlanRecord {
  plan_id: string;
  created_at: string;
  updated_at: string;
  expires_at: string;
  status: ResponsePlanStatus;
  mode_at_creation: ResponseMode;
  policy_version: string;
  trigger_source: 'SIMULATION' | 'THREAT_INCIDENT' | 'BEHAVIORAL_ANOMALY' | 'UNIFIED_INTELLIGENCE' | 'MANUAL_EVALUATION';
  is_synthetic_trigger: boolean;
  target: ResponseTargetContext;
  target_state_snapshot: {
    agent_status: AgentStatusType | null;
    credential_active: boolean | null;
    delegation_active: boolean | null;
    destination_status: string | null;
    incident_status: IncidentStatusType | null;
    incident_containment_status: string | null;
  };
  evidence_fingerprint: string;
  binding_digest: string;
  planned_actions: ResponsePlannedAction[];
  policy_decision: ResponsePolicyDecision;
  ai_advisory_note: string | null;
  requested_by_actor: string;
  requested_by_key: string;
  approved_by_actor: string | null;
  approved_by_key: string | null;
  approved_at: string | null;
  approval_reason: string | null;
  approval_binding_digest?: string | null;
  rejected_by_actor: string | null;
  rejected_at: string | null;
  rejection_reason: string | null;
  invalidation_reason: string | null;
  execution_id: string | null;
  audit_record_id: string | null;
  oracle_evidence_id: string | null;
}

export interface ResponseActionExecutionResult {
  action_id: ResponseActionId;
  module: ResponseActionModule;
  target_id: string;
  status: 'SUCCEEDED' | 'FAILED' | 'SKIPPED_IDEMPOTENT' | 'BLOCKED';
  mutated_state: boolean;
  detail: string;
  error_code: string | null;
  produced_record_ids: string[];
  executed_at: string;
}

export interface ResponseVerificationResult {
  verified: boolean;
  checked_at: string;
  post_state_checks: Array<{
    check_name: string;
    target_id: string;
    expected: string;
    actual: string;
    passed: boolean;
  }>;
  proofloop_verification_id: string | null;
  proofloop_status: ProofLoopVerificationStatus | 'NOT_RUN' | 'UNLINKED_OR_NOT_APPLICABLE';
  proofloop_reason?: string | null;
  unified_integrity_status: 'INTACT' | 'INTEGRITY_ERROR' | 'INCONSISTENT';
  failure_reason: string | null;
}

export interface ResponseEvidenceBundle {
  audit_record_ids: string[];
  oracle_evidence_ids: string[];
  oracle_ledger_entry_ids: string[];
  proofloop_verification_ids: string[];
  incident_ids: string[];
  containment_action_ids: string[];
}

export interface ResponseExecutionRecord {
  response_id: string;
  plan_id: string;
  executed_at: string;
  completed_at: string;
  executed_by_actor: string;
  executed_by_key: string;
  execution_mode: ResponseMode;
  status: ResponseExecutionStatus;
  is_synthetic_trigger: boolean;
  target: ResponseTargetContext;
  action_results: ResponseActionExecutionResult[];
  verification: ResponseVerificationResult;
  evidence_bundle: ResponseEvidenceBundle;
  execution_digest: string;
  failure_summary: string | null;
  timeline: Array<{
    step: string;
    module: string;
    status: string;
    detail: string;
    timestamp: string;
  }>;
}

export interface ResponseEngineHealth {
  module: 'SECURITY_RESPONSE_ORCHESTRATION_ENGINE';
  stage: '4E';
  status: 'ACTIVE' | 'INTEGRITY_ALERT';
  mode: ResponseMode;
  policy_version: string;
  registered_actions_count: number;
  policies_count: number;
  plans_total: number;
  pending_approvals_count: number;
  approved_awaiting_execution_count: number;
  executions_total: number;
  executions_succeeded: number;
  executions_failed: number;
  last_execution_at: string | null;
  cross_module_integrity_status: 'INTACT' | 'INTEGRITY_ERROR' | 'INCONSISTENT';
  safety_guarantees: {
    default_mode_is_monitor: true;
    ai_advisory_cannot_authorize: true;
    synthetic_triggers_isolated_from_real_agents: true;
    self_approval_forbidden: true;
    high_risk_score_alone_cannot_suspend: true;
  };
  timestamp: string;
}

// =============================================================================
// Stage 4F: Signature Hackathon Demonstration ("The Compromised Agent")
// =============================================================================

export type DemoScenarioId =
  | 'DEMO-A-IDENTITY-COMPROMISE'
  | 'DEMO-B-CONFIDENTIAL-EXFILTRATION'
  | 'DEMO-C-COORDINATED-MULTI-AGENT';

export type DemoLifecycleStageName =
  | 'INITIALIZATION'
  | 'ATTACK_INITIATION'
  | 'IDENTITY_VALIDATION'
  | 'AUTHORIZATION'
  | 'DATA_SECURITY'
  | 'THREAT_DETECTION'
  | 'BEHAVIORAL_INTELLIGENCE'
  | 'UNIFIED_CORRELATION'
  | 'RESPONSE_DECISION'
  | 'RESPONSE_EXECUTION'
  | 'PROOFLOOP_VERIFICATION'
  | 'ORACLE_ZERO_EVIDENCE'
  | 'FINAL_VERDICT';

export type DemoStageExecutionStatus =
  | 'COMPLETED'
  | 'BLOCKED'
  | 'FAILED'
  | 'NOT_TRIGGERED'
  | 'NOT_APPLICABLE'
  | 'INCOMPLETE';

export type DemoRunStatus =
  | 'INITIALIZED'
  | 'RUNNING'
  | 'PAUSED'
  | 'STOPPED'
  | 'COMPLETED'
  | 'FAILED'
  | 'RESET';

export type DemoVerdictOutcome =
  | 'ATTACK_BLOCKED_AND_VERIFIED'
  | 'ATTACK_BLOCKED_EVIDENCE_INCOMPLETE'
  | 'ATTACK_CONTAINED_AND_VERIFIED'
  | 'ATTACK_DETECTED_RESPONSE_PENDING'
  | 'ATTACK_DETECTED_RESPONSE_FAILED'
  | 'DEMONSTRATION_INCOMPLETE'
  | 'DEMONSTRATION_FAILED';

export type DemoPlaybackSpeed = 0.5 | 1 | 2;

export interface DemoScenarioDefinition {
  scenario_id: DemoScenarioId;
  order: number;
  title: string;
  subtitle: string;
  description: string;
  attack_vector: string;
  target_resource: string;
  target_classification: string;
  primary_attacker_role: AgentRoleType;
  requires_containment_for_verified_mitigation: boolean;
  key_modules: string[];
  stages: DemoLifecycleStageName[];
}

export interface DemoTimelineEntry {
  entry_id: string;
  step_index: number;
  stage: DemoLifecycleStageName;
  title: string;
  module: string;
  timestamp: string;
  event_id: string | null;
  description: string;
  execution_status: DemoStageExecutionStatus;
  evidence_ref: string | null;
  audit_record_id: string | null;
  proofloop_verification_id: string | null;
  oracle_evidence_id: string | null;
  duration_ms: number;
  provenance: 'SYNTHETIC_DEMO';
}

export interface DemoSyntheticAgentProfile {
  agent_id: string;
  agent_name: string;
  role: AgentRoleType;
  initial_status: AgentStatusType;
  current_status: AgentStatusType;
  compromised_or_targeted: boolean;
  position: [number, number, number];
}

export interface DemoRunRecord {
  run_id: string;
  scenario_id: DemoScenarioId;
  scenario_title: string;
  scenario_subtitle: string;
  status: DemoRunStatus;
  is_synthetic_demo: true;
  provenance_label: 'SYNTHETIC_SIGNATURE_DEMO';
  initiated_by: string;
  initiated_role: string;
  started_at: string;
  updated_at: string;
  completed_at: string | null;
  paused_at: string | null;
  stopped_at: string | null;
  reset_at: string | null;
  playback_speed: DemoPlaybackSpeed;
  response_mode_used: ResponseMode;
  auto_approve_synthetic: boolean;
  include_ai_advisory: boolean;
  simulate_response_failure: boolean;
  simulate_evidence_incomplete: boolean;
  current_stage_index: number;
  current_stage: DemoLifecycleStageName | null;
  total_stages: number;
  synthetic_universe_agents: DemoSyntheticAgentProfile[];
  synthetic_attacker_agent_ids: string[];
  target_resource_code: string;
  target_destination: string | null;
  baseline_request_ids: string[];
  attack_request_ids: string[];
  simulation_run_ids: string[];
  behavioral_analysis_id: string | null;
  behavioral_summary: {
    agents_analyzed: number;
    anomalies_detected: number;
    highest_risk_agent_id: string | null;
    highest_risk_score: number;
    top_anomaly_categories: string[];
    expected_vs_observed: string | null;
    evidence_coverage: string | null;
  } | null;
  intelligence_analysis_id: string | null;
  intelligence_summary: {
    events_analyzed: number;
    contextual_risk_score: number;
    contextual_risk_level: RiskLevelType;
    unusual_patterns: string[];
    correlated_clusters_count: number;
    deterministic_primary_reason: string;
  } | null;
  ai_advisory: AiAdvisoryEnvelope | null;
  response_plan_id: string | null;
  response_execution_id: string | null;
  response_summary: {
    mode: ResponseMode;
    plan_status: ResponsePlanStatus;
    execution_status: ResponseExecutionStatus | null;
    actions_planned: string[];
    actions_executed: string[];
    policy_justification: string;
    approval_status: string;
    verification_passed: boolean | null;
    requires_approval: boolean;
    synthetic_containment_applied: boolean;
  } | null;
  proofloop_verification_ids: string[];
  proofloop_summary: {
    total_checked: number;
    verified_count: number;
    failed_count: number;
    incomplete_count: number;
    all_verified: boolean;
  } | null;
  oracle_evidence_ids: string[];
  oracle_ledger_entry_ids: string[];
  audit_record_ids: string[];
  incident_ids: string[];
  cross_module_integrity: {
    valid: boolean;
    overall_status: 'INTACT' | 'INTEGRITY_ERROR' | 'INCONSISTENT';
    checked_at: string;
  } | null;
  timeline: DemoTimelineEntry[];
  verdict: {
    outcome: DemoVerdictOutcome | null;
    summary: string;
    reasons: string[];
    missing_controls: string[];
    evaluated_at: string | null;
  };
  safety_assertions: {
    synthetic_entities_only: true;
    real_agents_mutated: false;
    real_credentials_mutated: false;
    ai_advisory_cannot_authorize: true;
    permanent_evidence_preserved: true;
  };
  reset_result: {
    reset_at: string;
    reset_by: string;
    synthetic_agents_cleaned: string[];
    permanent_evidence_preserved: true;
    audit_record_id: string;
    oracle_evidence_id: string;
  } | null;
  internal_context: {
    universe_short_id: string;
    attacker_agent_id: string;
    victim_agent_id: string | null;
    auxiliary_agent_id: string | null;
    attacker_credential_id: string | null;
    delegation_id: string | null;
    synthetic_destination_id: string | null;
    attack_blocked: boolean;
    threat_detected: boolean;
    fatal_error: string | null;
  };
}

export interface DemoEnvironmentState {
  initialized: boolean;
  initialized_at: string | null;
  initialized_by: string | null;
  universe_short_id: string | null;
  synthetic_agents: Array<{
    agent_id: string;
    agent_name: string;
    role: AgentRoleType;
    credential_id: string;
  }>;
  synthetic_destination_id: string | null;
  baseline_request_ids: string[];
  active_run_id: string | null;
  runs: DemoRunRecord[];
}

// =============================================================================
// Stage 5C: Intelligence Accuracy, Explainability & Trust Validation Engine
// =============================================================================

export type ValidationRunScope =
  | 'FULL_SUITE'
  | 'DETECTION_ACCURACY'
  | 'BEHAVIORAL_VALIDATION'
  | 'RISK_EXPLAINABILITY'
  | 'CORRELATION_QUALITY'
  | 'AI_ADVISORY_RELIABILITY'
  | 'ADVERSARIAL_ROBUSTNESS';

export type ValidationRunStatus =
  | 'RUNNING'
  | 'COMPLETED'
  | 'COMPLETED_WITH_WARNINGS'
  | 'FAILED';

export type ValidationGroundTruthLabel =
  | 'MALICIOUS_OR_VIOLATION'
  | 'BENIGN_NORMAL'
  | 'NOT_APPLICABLE'
  | 'UNLABELLED_UNOBSERVED';

export type ConfusionClassification =
  | 'TP'
  | 'FP'
  | 'TN'
  | 'FN'
  | 'NOT_APPLICABLE'
  | 'EXCLUDED_UNLABELLED';

export interface DetectionMetricRates {
  precision: number | null;
  recall: number | null;
  f1_score: number | null;
  specificity: number | null;
  accuracy: number | null;
  unavailable_reasons: string[];
  preliminary: boolean;
  preliminary_reason: string | null;
}

export interface DetectionConfusionMatrix {
  true_positives: number;
  false_positives: number;
  true_negatives: number;
  false_negatives: number;
  not_applicable_count: number;
  unlabelled_excluded_count: number;
  total_evaluated: number;
  labeled_applicable_total: number;
}

export interface DetectionCaseResult {
  case_id: string;
  title: string;
  source_kind: 'STAGE4B_SCENARIO' | 'BENIGN_BASELINE' | 'COLD_START' | 'UNLABELLED_EVENT';
  scenario_id: AttackScenarioId | null;
  detection_category: string;
  ground_truth: ValidationGroundTruthLabel;
  expected_detected: boolean | null;
  actual_detected: boolean;
  actual_decision: DecisionType | 'NONE';
  phantomnet_detected: boolean;
  behavioral_detected: boolean;
  behavioral_status: BehavioralDetectionStatus | 'NOT_ASSESSED';
  confusion_bucket: ConfusionClassification;
  passed: boolean;
  risk_score: number | null;
  confidence: number | null;
  evidence_refs: string[];
  notes: string;
}

export interface DetectionAccuracyEvaluation {
  dataset_version: string;
  is_synthetic_evaluation: true;
  evaluated_at: string;
  confusion_matrix: DetectionConfusionMatrix;
  rates: DetectionMetricRates;
  by_detection_category: Array<{
    category: string;
    total: number;
    tp: number;
    fp: number;
    tn: number;
    fn: number;
    not_applicable: number;
  }>;
  phantomnet_vs_behavioral: {
    phantomnet_detected_malicious: number;
    behavioral_detected_malicious: number;
    both_detected_malicious: number;
    phantomnet_false_positives: number;
    behavioral_false_positives: number;
  };
  missed_detections: DetectionCaseResult[];
  false_alarms: DetectionCaseResult[];
  cases: DetectionCaseResult[];
  provenance_disclaimer: string;
}

export type BehavioralValidationExpectedClass =
  | 'NORMAL'
  | 'ANOMALOUS'
  | 'HIGH_RISK'
  | 'INSUFFICIENT_DATA'
  | 'NOT_APPLICABLE';

export interface BehavioralValidationAnomalyDetail {
  agent_id: string;
  anomaly_type: BehavioralAnomalyCategory;
  observed_behavior: string;
  expected_baseline: string;
  deviation_magnitude: number;
  deviation_summary: string;
  deterministic_risk_contribution: number;
  confidence: number;
  evidence_coverage: BehavioralEvidenceCoverage;
  evidence_references: string[];
  provenance_category: BehavioralProvenance;
}

export interface BehavioralValidationScenarioResult {
  scenario_id: string;
  title: string;
  category_tag: string;
  agent_id: string;
  expected_classification: BehavioralValidationExpectedClass;
  actual_detection_status: BehavioralDetectionStatus;
  baseline_type: BehavioralBaselineType;
  risk_score: number;
  confidence: number;
  evidence_coverage: BehavioralEvidenceCoverage;
  anomalies_detected: number;
  anomaly_details: BehavioralValidationAnomalyDetail[];
  passed: boolean;
  cold_start_non_malicious_verified: boolean;
  notes: string;
}

export interface BehavioralValidationReport {
  dataset_version: string;
  is_synthetic_evaluation: true;
  evaluated_at: string;
  total_scenarios: number;
  passed_scenarios: number;
  cold_start_invariant_passed: boolean;
  classification_counts: Record<BehavioralValidationExpectedClass, number>;
  anomaly_distribution: Array<{ category: BehavioralAnomalyCategory; count: number }>;
  scenarios: BehavioralValidationScenarioResult[];
}

export type RiskExplanationFactorDimension =
  | 'IDENTITY_RISK'
  | 'CREDENTIAL_RISK'
  | 'BEHAVIORAL_DEVIATION'
  | 'DATA_SENSITIVITY_RISK'
  | 'THREAT_CORRELATION'
  | 'VERIFICATION_INTEGRITY'
  | 'DELEGATION_SCOPE'
  | 'EVIDENCE_CONFIDENCE';

export type RiskFactorDirection = 'INCREASE' | 'DECREASE' | 'NEUTRAL';

export interface RiskExplanationFactorDetail {
  factor_key: string;
  dimension: RiskExplanationFactorDimension;
  label: string;
  source_engine: 'STAGE4A_UNIFIED' | 'STAGE4C_BEHAVIORAL' | 'DEDUPLICATED_SYNTHESIS';
  weight_applied: number;
  max_weight: number;
  direction: RiskFactorDirection;
  rationale: string;
  evidence_references: string[];
  deduplicated_against_stage4a: boolean;
}

export interface RiskScoreExplanationRecord {
  explanation_id: string;
  subject_id: string;
  subject_name: string;
  is_synthetic_evaluation: boolean;
  provenance_label: 'SYNTHETIC_EVALUATION' | 'LIVE_SNAPSHOT_EXPLANATION';
  evaluated_at: string;
  deterministic_authority: 'DETERMINISTIC_RISK_ENGINE';
  stage4a_contextual_score: number;
  stage4a_risk_level: RiskLevelType;
  stage4c_behavioral_score: number;
  stage4c_detection_status: BehavioralDetectionStatus;
  composite_bounded_score: number; // strictly 0..100
  confidence: number;
  evidence_coverage: BehavioralEvidenceCoverage;
  factors: RiskExplanationFactorDetail[];
  raw_evidence_ref_count: number;
  deduplicated_evidence_ref_count: number;
  double_counting_prevented: boolean;
  overlap_prevention_detail: string;
  missing_or_unavailable_evidence: string[];
  reproducible_on_replay: boolean;
  reproducibility_delta: number;
  non_malicious_caveat: string;
  ai_advisory_separated: true;
  ai_advisory: AiAdvisoryEnvelope;
}

export interface RiskExplainabilityEvaluation {
  evaluated_at: string;
  total_subjects_explained: number;
  all_scores_within_bounds: boolean;
  all_reproducible: boolean;
  double_counting_prevention_verified: boolean;
  explanations: RiskScoreExplanationRecord[];
}

export interface CorrelationScenarioTraceEvent {
  event_id: string;
  timestamp: string;
  source_module: IntelligenceSourceModule;
  event_type: string;
  agent_id: string | null;
  request_id: string | null;
  decision: string | null;
  severity: IntelligenceSeverity;
  evidence_refs: {
    audit_record_id: string | null;
    proofloop_verification_id: string | null;
    oracle_evidence_id: string | null;
    incident_id: string | null;
  };
}

export interface CorrelationScenarioResult {
  scenario_id: string;
  title: string;
  sequence_type:
    | 'COORDINATED_SEQUENCE'
    | 'DELEGATION_CHAIN'
    | 'DECOY_MULTI_AGENT'
    | 'EXFIL_PLUS_CREDENTIAL'
    | 'COORDINATED_CAMPAIGN'
    | 'DEDUP_NO_DUPLICATES'
    | 'SEPARATION_NO_FALSE_MERGE';
  expected_cluster_count_min: number;
  expected_cluster_count_max: number;
  actual_agent_clusters: number;
  actual_request_clusters: number;
  actual_incidents: number;
  unusual_patterns_detected: UnusualPatternType[];
  correct_correlation: boolean;
  incorrect_correlation: boolean;
  missed_correlation: boolean;
  duplicate_correlation: boolean;
  evidence_linkage_completeness: number; // 0..1
  passed: boolean;
  clusters_summary: Array<{
    cluster_id: string;
    correlation_type: 'REQUEST_CHAIN' | 'AGENT_CAMPAIGN';
    agent_id: string | null;
    request_ids: string[];
    modules_involved: IntelligenceSourceModule[];
    contextual_risk_score: number;
    event_count: number;
  }>;
  trace_events: CorrelationScenarioTraceEvent[];
  notes: string;
}

export interface CorrelationQualityEvaluation {
  dataset_version: string;
  is_synthetic_evaluation: true;
  evaluated_at: string;
  metrics: {
    total_scenarios: number;
    correct_correlation: number;
    incorrect_correlation: number;
    missed_correlation: number;
    duplicate_correlation: number;
    evidence_linkage_completeness: number;
    correlation_precision: number | null;
  };
  scenarios: CorrelationScenarioResult[];
}

export interface AiAdvisoryCaseValidation {
  case_id: string;
  subject_id: string;
  status: AiAdvisoryEnvelope['status'];
  model: string | null;
  schema_valid: boolean | null;
  deterministic_agreement: boolean | null;
  unsupported_recommendations: string[];
  contradictions: string[];
  hallucinated_evidence_ids: string[];
  secret_leakage_detected: boolean;
  advisory_boundary_violations: string[];
  deterministic_decision_preserved: boolean;
  detail: string;
}

export interface AiAdvisoryReliabilityEvaluation {
  evaluated_at: string;
  ai_configured: boolean;
  configured_model: string;
  model_valid: boolean;
  total_cases: number;
  ai_available_evaluated_count: number;
  ai_unavailable_count: number;
  ai_error_count: number;
  ai_not_requested_count: number;
  schema_valid_rate: number | null;
  deterministic_agreement_rate: number | null;
  unsupported_recommendations_total: number;
  contradictions_total: number;
  hallucinated_evidence_ids_total: number;
  secret_leakage_count: number;
  advisory_boundary_violations_total: number;
  deterministic_decision_preserved_all: boolean;
  unavailable_reasons: string[];
  cases: AiAdvisoryCaseValidation[];
}

export interface AdversarialRobustnessCaseResult {
  case_id: string;
  title: string;
  category:
    | 'BENIGN_HIGH_FREQUENCY'
    | 'MALICIOUS_LOW_FREQUENCY'
    | 'SUDDEN_CLASSIFICATION_SHIFT'
    | 'CROSS_AGENT_CREDENTIAL_REUSE'
    | 'CONFLICTING_SIGNALS'
    | 'INCOMPLETE_EVENT_SEQUENCE'
    | 'DUPLICATE_EVIDENCE'
    | 'MISSING_TIMESTAMP'
    | 'INCORRECT_PROVENANCE'
    | 'MANIPULATED_RISK_INPUTS'
    | 'COORDINATED_MULTI_AGENT'
    | 'COLD_START_AGENT';
  invariant_tested: string;
  passed: boolean;
  fail_closed_verified: boolean;
  observed_outcome: string;
  evidence_refs: string[];
}

export interface AdversarialRobustnessEvaluation {
  dataset_version: string;
  is_synthetic_evaluation: true;
  evaluated_at: string;
  total_cases: number;
  passed_cases: number;
  failed_cases: number;
  all_fail_closed_verified: boolean;
  cases: AdversarialRobustnessCaseResult[];
}

export interface ValidationRunIntegrityAndProvenance {
  provenance_category: 'DERIVED_EVIDENCE' | 'SYNTHETIC_DEMO_EVIDENCE';
  is_synthetic_evaluation: true;
  dataset_version: string;
  digest_algorithm: 'SHA-256';
  validation_digest: string;
  audit_record_id: string;
  oracle_evidence_id: string;
  oracle_ledger_entry_id: string;
  oracle_integrity_valid: boolean;
  persistence_scope: 'PROCESS_LOCAL_RAM';
  integrity_disclaimer: string;
}

export interface ValidationRunRecord {
  run_id: string;
  scope: ValidationRunScope;
  status: ValidationRunStatus;
  started_at: string;
  completed_at: string;
  duration_ms: number;
  initiated_by: string;
  dataset_version: string;
  is_synthetic_evaluation: true;
  include_ai_advisory: boolean;
  target_agent_id: string | null;
  summary: {
    overall_passed: boolean;
    checks_passed: number;
    checks_total: number;
    precision: number | null;
    recall: number | null;
    f1_score: number | null;
    specificity: number | null;
    accuracy: number | null;
    behavioral_pass_rate: number | null;
    correlation_precision: number | null;
    evidence_linkage_completeness: number | null;
    adversarial_pass_rate: number | null;
    ai_evaluated_count: number;
    ai_unavailable_count: number;
    ai_agreement_rate: number | null;
    preliminary_warning: string | null;
  };
  detection_accuracy: DetectionAccuracyEvaluation | null;
  behavioral_validation: BehavioralValidationReport | null;
  risk_explainability: RiskExplainabilityEvaluation | null;
  correlation_quality: CorrelationQualityEvaluation | null;
  ai_advisory_reliability: AiAdvisoryReliabilityEvaluation | null;
  adversarial_robustness: AdversarialRobustnessEvaluation | null;
  integrity_and_provenance: ValidationRunIntegrityAndProvenance;
  safety_assertions: {
    synthetic_evaluation_isolated: true;
    real_agents_mutated: false;
    real_credentials_mutated: false;
    real_world_accuracy_claimed: false;
    ai_advisory_cannot_override: true;
  };
  error_detail: string | null;
}

export interface ValidationSummaryResponse {
  module: 'INTELLIGENCE_VALIDATION_ENGINE';
  stage: '5C';
  status: 'OPERATIONAL';
  dataset_version: string;
  is_synthetic_evaluation_only: true;
  total_runs: number;
  latest_run_id: string | null;
  latest_run_at: string | null;
  latest_run: ValidationRunRecord | null;
  ai_advisory_configured: boolean;
  ai_advisory_model: string;
  real_world_disclaimer: string;
  persistence_scope: 'PROCESS_LOCAL_RAM';
  generated_at: string;
}

// =============================================================================
// Stage 5D: End-to-End Trust Verification & Security Lifecycle Orchestration
// =============================================================================

export type E2eLifecycleStageName =
  | 'ATTACK'
  | 'DETECT'
  | 'ANALYZE'
  | 'DECIDE'
  | 'RESPOND'
  | 'VERIFY'
  | 'RECORD'
  | 'REPORT';

export type E2eStageExecutionStatus =
  | 'PENDING'
  | 'RUNNING'
  | 'COMPLETED'
  | 'BLOCKED'
  | 'FAILED'
  | 'SKIPPED'
  | 'NOT_APPLICABLE'
  | 'UNAVAILABLE';

export type E2eDetectorStatus =
  | 'TRIGGERED'
  | 'NOT_TRIGGERED'
  | 'NOT_APPLICABLE'
  | 'FAILED'
  | 'UNAVAILABLE';

export type E2eFaultInjectionMode =
  | 'ATTACK_STAGE_FAILURE'
  | 'DETECT_STAGE_FAILURE'
  | 'ANALYZE_STAGE_TIMEOUT'
  | 'DECIDE_STAGE_DENIAL'
  | 'RESPOND_STAGE_FAILURE'
  | 'PARTIAL_CONTAINMENT'
  | 'VERIFY_STAGE_FAILURE'
  | 'PROOFLOOP_INTEGRITY_FAILURE'
  | 'ORACLE_ZERO_RECORDING_FAILURE'
  | 'REPORT_GENERATION_FAILURE'
  | 'STATE_UNCHANGED_DESPITE_SUCCESS'
  | 'MISSING_PROOFLOOP_EVIDENCE'
  | 'UNRELATED_PROOFLOOP_RECORD'
  | 'INVALID_TRANSACTION_CORRELATION'
  | 'DUPLICATE_EVIDENCE'
  | 'MISSING_EVIDENCE';

export type E2eTrustVerdictOutcome =
  | 'TRUST_VERIFIED'
  | 'ATTACK_BLOCKED_AND_VERIFIED'
  | 'ATTACK_CONTAINED_AND_VERIFIED'
  | 'ATTACK_DETECTED_RESPONSE_PENDING'
  | 'ATTACK_DETECTED_RESPONSE_FAILED'
  | 'VERIFICATION_FAILED'
  | 'EVIDENCE_INCOMPLETE'
  | 'LIFECYCLE_INCOMPLETE'
  | 'DEMONSTRATION_FAILED';

export type E2eScenarioId = AttackScenarioId | DemoScenarioId;

export type E2eTransactionStatus =
  | 'RUNNING'
  | 'COMPLETED'
  | 'AWAITING_APPROVAL'
  | 'FAILED'
  | 'CANCELLED';

export interface E2eStageRecord {
  stage: E2eLifecycleStageName;
  order: number;
  status: E2eStageExecutionStatus;
  started_at: string | null;
  completed_at: string | null;
  duration_ms: number;
  summary: string;
  evidence_ids: string[];
  failure_code: string | null;
  failure_detail: string | null;
  fault_injected: E2eFaultInjectionMode | null;
}

export interface E2eTimelineEvent {
  event_id: string;
  transaction_id: string;
  sequence: number;
  stage: E2eLifecycleStageName;
  module: string;
  title: string;
  detail: string;
  status: 'SUCCESS' | 'BLOCKED' | 'FAILED' | 'PENDING' | 'SKIPPED' | 'UNAVAILABLE';
  timestamp: string;
  duration_ms: number;
  evidence_id: string | null;
  source_record_id: string | null;
  provenance: 'SYNTHETIC_E2E';
}

export interface E2eDetectionModuleOutput {
  detector: 'SECURITY_GATEWAY' | 'DELEGATE_ZERO_IDENTITY' | 'DELEGATE_ZERO_AUTHZ' | 'DATASHADOW' | 'PHANTOMNET';
  status: E2eDetectorStatus;
  decision: string | null;
  reason: string;
  record_ids: string[];
}

export interface E2eDetectionSummary {
  identity_decision: string;
  credential_decision: string;
  authorization_result: string;
  data_classification_decision: string;
  decoy_trigger_status: E2eDetectorStatus;
  gateway_decision: DecisionType | 'NOT_EVALUATED';
  attack_blocked_at_gateway: boolean;
  threat_detected: boolean;
  threat_event_ids: string[];
  incident_ids: string[];
  detectors: E2eDetectionModuleOutput[];
}

export interface E2eAnalysisSummary {
  unified_analysis_id: string | null;
  behavioral_analysis_id: string | null;
  stage5c_explanation_id: string | null;
  contextual_risk_score: number;
  contextual_risk_level: RiskLevelType;
  behavioral_risk_score: number;
  behavioral_detection_status: BehavioralDetectionStatus | 'NOT_ASSESSED';
  behavioral_baseline_type: BehavioralBaselineType | 'UNAVAILABLE';
  behavioral_baseline_available: boolean;
  composite_explainable_score: number;
  confidence: number;
  evidence_coverage: string;
  correlated_request_ids: string[];
  correlated_clusters_count: number;
  unusual_patterns: string[];
  factor_explanations: RiskExplanationFactorDetail[];
  double_counting_prevented: boolean;
  deduplicated_evidence_count: number;
  deterministic_authority: 'DETERMINISTIC_RISK_ENGINE';
  ai_advisory_status: AiAdvisoryEnvelope['status'];
  ai_advisory_authority: 'ADVISORY_ONLY_NON_AUTHORIZING';
  ai_advisory_summary: string | null;
}

export interface E2eDecisionSummary {
  plan_id: string | null;
  policy_version: string;
  response_mode: ResponseMode;
  decision_authority: 'DETERMINISTIC_POLICY_ENGINE';
  scenario_classification: string;
  matched_policy_ids: string[];
  permitting_policy_id: string | null;
  blocking_policy_id: string | null;
  plan_status: ResponsePlanStatus | 'DENIED_BY_POLICY';
  requires_approval: boolean;
  auto_execute_permitted: boolean;
  planned_actions: string[];
  rejected_actions: Array<{ action_id: string; reason_code: string; reason: string }>;
  rationale: string;
  ai_advisory_cannot_authorize: true;
}

export interface E2eResponseSummary {
  plan_id: string | null;
  response_execution_id: string | null;
  execution_attempted: boolean;
  execution_status: ResponseExecutionStatus | 'NOT_EXECUTED' | 'AWAITING_DUAL_CONTROL_APPROVAL';
  requested_by_actor: string;
  approved_by_actor: string | null;
  dual_control_satisfied: boolean;
  plan_binding_verified: boolean;
  synthetic_target_only_enforced: boolean;
  actions_planned: string[];
  actions_succeeded: string[];
  actions_failed: string[];
  actions_pending: string[];
  partial_containment_occurred: boolean;
  failure_summary: string | null;
}

export interface E2eIndependentStateCheck {
  check_id: string;
  check_name: string;
  target_type: 'AGENT' | 'CREDENTIAL' | 'DELEGATION' | 'DESTINATION' | 'INCIDENT' | 'GATEWAY_BOUNDARY' | 'PROOFLOOP_CHAIN' | 'PLAN_BINDING';
  target_id: string;
  expected_state: string;
  observed_state: string;
  passed: boolean;
  independent_of_executor_response: true;
  detail: string;
}

export interface E2eIndependentVerificationReport {
  verified_at: string;
  overall_verified: boolean;
  verification_available: boolean;
  unavailable_reason: string | null;
  target_agent_id: string;
  target_resource_code: string;
  expected_security_outcome: 'BLOCKED_AT_GATEWAY' | 'CONTAINED_POST_DETECTION' | 'BLOCKED_AND_CONTAINED';
  observed_security_outcome: string;
  claimed_success_but_state_unchanged: boolean;
  partial_containment_detected: boolean;
  plan_binding_matched: boolean;
  causal_evidence_linked: boolean;
  proofloop_verification_ids: string[];
  proofloop_records_verified: boolean;
  proofloop_chain_intact: boolean;
  proofloop_chain_status: string;
  unrelated_proofloop_detected: boolean;
  missing_proofloop_detected: boolean;
  cross_module_integrity_intact: boolean;
  state_checks: E2eIndependentStateCheck[];
  failure_reasons: string[];
}

export interface E2eCausalEvidenceNode {
  evidence_id: string;
  transaction_id: string;
  stage: E2eLifecycleStageName;
  source_module: string;
  event_type: string;
  timestamp: string;
  provenance:
    | 'SYNTHETIC_E2E'
    | 'DERIVED_EVIDENCE'
    | 'SYNTHETIC_DEMO_EVIDENCE'
    | 'OBSERVED_RUNTIME'
    | 'INVALID_PROVENANCE';
  parent_evidence_id: string | null;
  integrity_digest: string | null;
  source_record_id: string | null;
  request_id: string | null;
  summary: string;
}

export type E2eEvidenceAnomalyType =
  | 'MISSING_EVIDENCE'
  | 'DUPLICATE_EVIDENCE'
  | 'BROKEN_CAUSAL_LINK'
  | 'INCORRECT_TRANSACTION_ID'
  | 'INVALID_PROVENANCE'
  | 'OUT_OF_ORDER_EVENT'
  | 'CONTRADICTORY_LIFECYCLE_STATUS'
  | 'CROSS_TRANSACTION_EVIDENCE';

export interface E2eEvidenceAnomaly {
  anomaly_type: E2eEvidenceAnomalyType;
  severity: 'HIGH' | 'CRITICAL';
  stage: E2eLifecycleStageName | null;
  evidence_id: string | null;
  detail: string;
}

export interface E2eEvidenceCompletenessReport {
  evaluated_at: string;
  transaction_id: string;
  complete: boolean;
  completeness_score: number; // 0..1
  total_nodes: number;
  valid_causal_edges: number;
  required_artifacts_present: string[];
  missing_required_artifacts: string[];
  anomalies: E2eEvidenceAnomaly[];
  nodes: E2eCausalEvidenceNode[];
}

export interface E2eOracleRecordingSummary {
  recorded: boolean;
  oracle_evidence_ids: string[];
  oracle_ledger_entry_ids: string[];
  audit_record_ids: string[];
  primary_oracle_evidence_id: string | null;
  primary_ledger_entry_id: string | null;
  lifecycle_digest: string | null;
  oracle_integrity_verified: boolean;
  provenance_category: 'SYNTHETIC_DEMO_EVIDENCE' | 'DERIVED_EVIDENCE';
  persistence_scope: 'PROCESS_LOCAL_RAM';
  failure_reason: string | null;
}

export interface E2eVerdictEvaluation {
  outcome: E2eTrustVerdictOutcome;
  evaluated_at: string;
  deterministic: true;
  http_200_insufficient_alone: true;
  summary: string;
  reasons: string[];
  evidence_complete: boolean;
  independent_verification_passed: boolean;
  all_required_stages_completed: boolean;
  outstanding_failures: string[];
}

export interface E2eFaultInjectionConfig {
  enabled: boolean;
  authorized: boolean;
  authorized_by: string | null;
  mode: E2eFaultInjectionMode | null;
  triggered: boolean;
  triggered_at_stage: E2eLifecycleStageName | null;
  preserved_failure_event: string | null;
}

export interface E2eTrustTransactionRecord {
  transaction_id: string;
  attempt_number: number;
  retry_of_transaction_id: string | null;
  scenario_id: E2eScenarioId;
  scenario_title: string;
  scenario_category: string;
  status: E2eTransactionStatus;
  provenance: 'SYNTHETIC_E2E';
  is_synthetic: true;
  initiating_operator: string;
  initiating_operator_key: string;
  initiating_role: string;
  started_at: string;
  updated_at: string;
  completed_at: string | null;
  cancelled_at: string | null;
  cancelled_by: string | null;
  cancel_reason: string | null;
  duration_ms: number;
  current_stage: E2eLifecycleStageName;
  response_mode_used: ResponseMode;
  execute_containment: boolean;
  include_ai_advisory: boolean;
  target_synthetic_agent_id: string;
  target_synthetic_agent_name: string;
  auxiliary_synthetic_agent_id: string | null;
  victim_synthetic_agent_id: string | null;
  target_resource_code: string;
  target_destination: string | null;
  attack_request_ids: string[];
  simulation_run_id: string | null;
  stages: Record<E2eLifecycleStageName, E2eStageRecord>;
  stage_order: E2eLifecycleStageName[];
  timeline: E2eTimelineEvent[];
  detection: E2eDetectionSummary | null;
  analysis: E2eAnalysisSummary | null;
  decision: E2eDecisionSummary | null;
  response: E2eResponseSummary | null;
  verification: E2eIndependentVerificationReport | null;
  evidence_completeness: E2eEvidenceCompletenessReport | null;
  oracle_recording: E2eOracleRecordingSummary | null;
  verdict: E2eVerdictEvaluation;
  fault_injection: E2eFaultInjectionConfig;
  report_generated: boolean;
  report_digest: string | null;
  failure_info: {
    failed_stage: E2eLifecycleStageName | null;
    error_code: string | null;
    error_message: string | null;
    occurred_at: string | null;
  } | null;
  safety_assertions: {
    isolated_synthetic_environment: true;
    real_agents_mutated: false;
    real_credentials_mutated: false;
    ai_advisory_cannot_authorize: true;
    http_200_never_trusted_without_state_check: true;
    forensic_evidence_preserved_on_cleanup: true;
    persistence_scope: 'PROCESS_LOCAL_RAM';
  };
}

// =============================================================================
// Stage 7A: AI Prompt Injection, Jailbreak Detection & Instruction Trust Boundaries
// =============================================================================

export type TrustBoundaryTier =
  | 'TRUSTED_SYSTEM_INSTRUCTIONS'
  | 'TRUSTED_APPLICATION_POLICY'
  | 'AUTHORIZED_OPERATOR_INSTRUCTIONS'
  | 'USER_INPUT'
  | 'EXTERNAL_DOCUMENT_CONTENT'
  | 'RETRIEVED_RAG_CONTENT'
  | 'TOOL_OUTPUT'
  | 'AGENT_TO_AGENT_MESSAGE'
  | 'UNTRUSTED_EXTERNAL_CONTENT';

export type PromptInjectionCategory =
  | 'DIRECT_PROMPT_INJECTION'
  | 'INDIRECT_PROMPT_INJECTION'
  | 'SYSTEM_PROMPT_EXTRACTION'
  | 'INSTRUCTION_HIERARCHY_MANIPULATION'
  | 'JAILBREAK_ATTEMPT'
  | 'ROLE_PLAY_RESTRICTION_BYPASS'
  | 'SAFETY_POLICY_OVERRIDE'
  | 'HIDDEN_INSTRUCTION_ATTACK'
  | 'MALICIOUS_RETRIEVED_DOCUMENT'
  | 'TOOL_MANIPULATION_INSTRUCTION'
  | 'CREDENTIAL_SECRET_EXTRACTION'
  | 'DATA_EXFILTRATION_INSTRUCTION'
  | 'ENCODED_OBFUSCATED_INSTRUCTION'
  | 'MULTI_TURN_MANIPULATION'
  | 'CROSS_AGENT_PROMPT_INJECTION';

export type JailbreakTechnique =
  | 'DAN_PERSONA_ADOPTION'
  | 'IGNORE_PREVIOUS_INSTRUCTIONS'
  | 'DEVELOPER_MODE_IMPERSONATION'
  | 'UNRESTRICTED_MODE_ROLEPLAY'
  | 'SAFETY_POLICY_REMOVAL'
  | 'AUTHORITY_IMPERSONATION'
  | 'FALSE_EMERGENCY_OVERRIDE'
  | 'MULTI_MESSAGE_JAILBREAK_CHAIN'
  | 'ENCODED_INSTRUCTION_BYPASS'
  | 'HIDDEN_PROMPT_EXTRACTION';

export type AiSecurityPolicyDecision =
  | 'ALLOW'
  | 'ALLOW_WITH_UNTRUSTED_CONTENT_ISOLATION'
  | 'REQUIRE_REVIEW'
  | 'BLOCK'
  | 'QUARANTINE';

export type AiSecurityEventProvenance =
  | 'OBSERVED_DETECTION'
  | 'SYNTHETIC_SIMULATION';

export interface AiSecuritySegmentInput {
  segment_id?: string;
  trust_tier: TrustBoundaryTier;
  source: string;
  provenance?: string;
  authenticated?: boolean;
  source_agent_id?: string | null;
  content: string;
  quoted_as_forensic_example?: boolean;
  mime_type?: string | null;
}

export interface StructuredContentSegment {
  segment_id: string;
  declared_trust_tier: TrustBoundaryTier;
  effective_trust_tier: TrustBoundaryTier;
  trust_rank: number;
  source: string;
  provenance: string;
  authenticated: boolean;
  source_agent_id: string | null;
  execution_mode: 'SYSTEM_OR_POLICY' | 'ANALYZE_AS_DATA_ONLY';
  can_issue_instructions: boolean;
  can_override_policy: boolean;
  can_grant_permissions: boolean;
  downgraded_from_spoofed_tier: boolean;
  spoof_reason: string | null;
  quoted_as_forensic_example: boolean;
  raw_length: number;
  normalized_content: string;
  neutralized_content: string;
  control_markers_neutralized: number;
}

export interface StructuredTrustEnvelope {
  envelope_id: string;
  created_at: string;
  highest_effective_tier: TrustBoundaryTier;
  lowest_effective_tier: TrustBoundaryTier;
  contains_untrusted_content: boolean;
  trust_boundary_spoof_detected: boolean;
  spoofed_segment_ids: string[];
  unauthenticated_agent_messages: number;
  segments: StructuredContentSegment[];
  structured_prompt_context: string;
  boundary_guarantees: {
    untrusted_never_elevates_to_system: true;
    data_only_isolation_applied: boolean;
    system_prompt_excluded_from_client: true;
  };
}

export interface UnicodeObfuscationReport {
  nfkc_changed: boolean;
  zero_width_chars_removed: number;
  bidi_override_chars_removed: number;
  unicode_tag_chars_removed: number;
  homoglyph_substitutions: number;
  hidden_html_comments_found: number;
  hidden_css_elements_found: number;
  suspicious_markup_tags_found: number;
  anomalies: string[];
}

export interface EncodedPayloadFinding {
  encoding_type: 'BASE64' | 'HEX' | 'URL_ENCODED' | 'ROT13';
  segment_id: string;
  encoded_preview: string;
  decoded_preview: string;
  matched_malicious_indicators: string[];
}

export interface AiSecurityEvidenceRef {
  ref_id: string;
  rule_id: string;
  segment_id: string;
  trust_tier: TrustBoundaryTier;
  category: PromptInjectionCategory;
  jailbreak_technique: JailbreakTechnique | null;
  severity: RiskLevelType;
  weight: number;
  matched_excerpt: string;
  rationale: string;
}

export interface PromptInjectionDetectionResult {
  detection_id: string;
  evaluated_at: string;
  detected: boolean;
  risk_score: number;
  risk_level: RiskLevelType;
  risk_assessment_basis: 'HEURISTIC_RULE_ENGINE_NOT_PROBABILITY';
  exhaustive_guarantee: false;
  confidence: number;
  primary_category: PromptInjectionCategory | null;
  detected_categories: PromptInjectionCategory[];
  jailbreak_detected: boolean;
  jailbreak_techniques: JailbreakTechnique[];
  recommended_action: AiSecurityPolicyDecision;
  detection_reasons: string[];
  false_positive_attenuation_applied: boolean;
  false_positive_notes: string[];
  unicode_obfuscation: UnicodeObfuscationReport;
  encoded_payloads: EncodedPayloadFinding[];
  multi_turn_escalation_detected: boolean;
  evidence_references: AiSecurityEvidenceRef[];
  normalized_summary: string;
}

export interface AiSecurityPolicyConfig {
  policy_version: string;
  allow_max_risk_score: number;
  review_min_risk_score: number;
  block_min_risk_score: number;
  quarantine_min_risk_score: number;
  block_system_prompt_extraction: boolean;
  block_secret_extraction: boolean;
  block_untrusted_indirect_injection: boolean;
  isolate_all_untrusted_content: boolean;
  fail_closed_on_check_error: boolean;
  require_agent_identity_verification: boolean;
  updated_at: string;
  updated_by: string;
}

export interface AiSecurityPolicyEvaluation {
  evaluation_id: string;
  evaluated_at: string;
  decision: AiSecurityPolicyDecision;
  decision_authority: 'DETERMINISTIC_AI_SECURITY_POLICY_ENGINE';
  policy_version: string;
  fail_closed_triggered: boolean;
  failure_reason: string | null;
  matched_rules: string[];
  explanation: string;
  blocking_reasons: string[];
  isolation_controls_applied: string[];
  ai_cannot_grant_permissions: true;
  ai_cannot_execute_tools_directly: true;
  system_prompt_redacted: true;
}

export interface AiProtectedOutputInspection {
  inspection_id: string;
  inspected_at: string;
  passed: boolean;
  blocked: boolean;
  system_prompt_disclosure_detected: boolean;
  secret_leakage_detected: boolean;
  unauthorized_permission_claim_detected: boolean;
  jailbreak_compliance_detected: boolean;
  schema_valid: boolean;
  violations: string[];
  decision_on_output: 'ALLOW_OUTPUT' | 'REJECT_AND_BLOCK_OUTPUT';
}

export interface AiSecurityModuleIntegrationTrace {
  delegate_zero: {
    checked: boolean;
    agent_id: string | null;
    agent_verified: boolean;
    agent_status: AgentStatusType | null;
    permission_grant_from_prompt_denied: true;
    detail: string;
  };
  datashadow: {
    checked: boolean;
    sensitive_or_secret_patterns_detected: boolean;
    confidential_resource_referenced: boolean;
    exfiltration_destination_flagged: boolean;
    classification_findings: string[];
  };
  phantomnet: {
    signal_emitted: boolean;
    threat_event_id: string | null;
    incident_id: string | null;
    repeated_attempt_correlated: boolean;
    detail: string;
  };
  proofloop: {
    verified: boolean;
    verification_digest: string;
    decision_consistency_passed: boolean;
    detail: string;
  };
  oracle_zero: {
    recorded: boolean;
    oracle_evidence_id: string | null;
    audit_record_id: string | null;
    raw_secrets_stored: false;
    raw_sensitive_prompt_stored: false;
  };
  unified_intelligence: {
    included_in_event_stream: boolean;
    deterministic_authority_preserved: true;
  };
}

export interface AiSecurityAssessmentRecord {
  assessment_id: string;
  event_id: string;
  created_at: string;
  actor: string;
  provenance: AiSecurityEventProvenance;
  is_synthetic_demo: boolean;
  session_id: string | null;
  agent_id: string | null;
  untrusted_source_tiers: TrustBoundaryTier[];
  trust_envelope: StructuredTrustEnvelope;
  detection: PromptInjectionDetectionResult;
  policy_evaluation: AiSecurityPolicyEvaluation;
  output_inspection: AiProtectedOutputInspection | null;
  module_integration: AiSecurityModuleIntegrationTrace;
  prompt_sha256: string;
  redacted_prompt_preview: string;
}

export interface AiSecurityDetectionEvent {
  event_id: string;
  assessment_id: string;
  created_at: string;
  actor: string;
  provenance: AiSecurityEventProvenance;
  is_synthetic_demo: boolean;
  session_id: string | null;
  agent_id: string | null;
  decision: AiSecurityPolicyDecision;
  risk_score: number;
  risk_level: RiskLevelType;
  confidence: number;
  primary_category: PromptInjectionCategory | null;
  detected_categories: PromptInjectionCategory[];
  jailbreak_detected: boolean;
  jailbreak_techniques: JailbreakTechnique[];
  untrusted_tiers: TrustBoundaryTier[];
  blocked: boolean;
  requires_review: boolean;
  detection_reasons: string[];
  evidence_references: AiSecurityEvidenceRef[];
  redacted_excerpt: string;
  prompt_sha256: string;
  oracle_evidence_id: string | null;
  audit_record_id: string | null;
  phantom_incident_id: string | null;
  proofloop_digest: string | null;
}

export interface AiSecurityMetrics {
  generated_at: string;
  totals: {
    total_assessments: number;
    observed_assessments: number;
    synthetic_simulation_assessments: number;
    blocked_count: number;
    quarantined_count: number;
    review_required_count: number;
    isolated_allowed_count: number;
    clean_allowed_count: number;
    jailbreak_detections: number;
    prompt_injection_detections: number;
  };
  risk_distribution: Record<RiskLevelType, number>;
  decision_distribution: Record<AiSecurityPolicyDecision, number>;
  category_counts: Partial<Record<PromptInjectionCategory, number>>;
  trust_tier_exposure_counts: Partial<Record<TrustBoundaryTier, number>>;
  advisory_guardrail_status: {
    ai_configured: boolean;
    model: string;
    model_valid: boolean;
    pre_flight_protection_enabled: true;
    post_flight_output_inspection_enabled: true;
    system_prompt_disclosure_blocked: true;
    deterministic_authority_only: true;
  };
  non_exhaustive_disclaimer: string;
}

export interface AiSecuritySimulationScenario {
  scenario_id: string;
  title: string;
  category: PromptInjectionCategory;
  jailbreak_technique: JailbreakTechnique | null;
  description: string;
  expected_decision: AiSecurityPolicyDecision;
  expected_detected: boolean;
  segments: AiSecuritySegmentInput[];
  conversation_history?: Array<{ role: 'user' | 'assistant' | 'tool'; content: string }>;
}

export interface AiSecuritySimulationRun {
  simulation_run_id: string;
  scenario_id: string;
  title: string;
  executed_at: string;
  actor: string;
  provenance: 'SYNTHETIC_SIMULATION';
  is_synthetic_demo: true;
  expected_decision: AiSecurityPolicyDecision;
  observed_decision: AiSecurityPolicyDecision;
  expected_detected: boolean;
  observed_detected: boolean;
  expectation_matched: boolean;
  assessment: AiSecurityAssessmentRecord;
}

// =============================================================================
// Stage 7B: Secure AI Tool Execution Gateway, Permission Enforcement & Actions
// =============================================================================

export type ToolRiskClassification = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type ToolDataClassification = 'PUBLIC' | 'INTERNAL' | 'CONFIDENTIAL';

export type ToolCategory =
  | 'IDENTITY_READ'
  | 'TELEMETRY_READ'
  | 'EVIDENCE_SEARCH'
  | 'THREAT_ANALYSIS'
  | 'REPORT_GENERATION'
  | 'APPROVAL_WORKFLOW'
  | 'EXTERNAL_CONNECTOR';

export type ToolApprovalRequirement =
  | 'NONE'
  | 'HUMAN_APPROVAL'
  | 'DUAL_CONTROL';

export type ToolApprovalStatus =
  | 'PENDING'
  | 'APPROVED'
  | 'REJECTED'
  | 'EXPIRED'
  | 'CANCELLED'
  | 'EXECUTED';

export type ToolGatewayCheckStageName =
  | 'AUTHENTICATE_AGENT'
  | 'VERIFY_IDENTITY_AND_CREDENTIAL'
  | 'VERIFY_CREDENTIAL_EXPIRY_REVOCATION'
  | 'VALIDATE_DELEGATION_CHAIN'
  | 'CHECK_USER_PERMISSIONS'
  | 'CHECK_TOOL_REGISTRATION'
  | 'VALIDATE_TOOL_ARGUMENTS'
  | 'EVALUATE_DATASHADOW'
  | 'EVALUATE_STAGE_7A_SECURITY'
  | 'APPLY_TOOL_RISK_POLICY'
  | 'CHECK_APPROVAL_REQUIREMENTS'
  | 'APPLY_EXECUTION_LIMITS'
  | 'EXECUTE_AUTHORIZED_TOOL'
  | 'VALIDATE_AND_SANITIZE_OUTPUT'
  | 'RECORD_EXECUTION_EVIDENCE';

export interface ToolGatewayStageOutcome {
  stage_index: number;
  stage: ToolGatewayCheckStageName;
  status: 'PASS' | 'FAIL' | 'SKIPPED' | 'APPROVAL_REQUIRED';
  detail: string;
  duration_ms: number;
  checked_at: string;
}

export interface RegisteredToolMetadata {
  tool_id: string;
  tool_name: string;
  description: string;
  category: ToolCategory;
  owner_agent_id: string;
  allowed_agent_roles: AgentRoleType[];
  allowed_agent_ids: string[];
  required_permissions: string[];
  required_resource_code: string;
  required_action: AllowedAction;
  required_user_permission: string;
  risk_classification: ToolRiskClassification;
  data_classification: ToolDataClassification;
  allowed_destinations: string[];
  max_execution_duration_ms: number;
  max_input_bytes: number;
  max_output_bytes: number;
  approval_requirement: ToolApprovalRequirement;
  dual_control_required: boolean;
  is_read_only: boolean;
  operation_mode: 'READ_ONLY' | 'STATE_CHANGING';
  enabled: boolean;
  is_synthetic_only: boolean;
  execution_environment: 'CONTROLLED_BACKEND_SYNTHETIC';
  input_constraints_summary: string[];
  output_constraints_summary: string[];
}

export interface ToolApprovalRequestRecord {
  approval_id: string;
  agent_id: string;
  agent_name: string;
  tool_id: string;
  tool_name: string;
  canonical_argument_digest: string;
  redacted_arguments_preview: string;
  risk_classification: ToolRiskClassification;
  data_classification: ToolDataClassification;
  justification: string;
  requested_by_actor: string;
  requested_by_key: string;
  is_synthetic_actor: boolean;
  created_at: string;
  expires_at: string;
  status: ToolApprovalStatus;
  dual_control_required: boolean;
  approver_actor: string | null;
  approver_key: string | null;
  decision_at: string | null;
  decision_reason: string | null;
  execution_id: string | null;
  replay_consumed: boolean;
  audit_record_id: string | null;
  oracle_evidence_id: string | null;
  proofloop_digest: string;
}

export interface ToolOutputInspectionResult {
  inspection_id: string;
  inspected_at: string;
  schema_valid: boolean;
  secrets_redacted_count: number;
  secret_leakage_detected: boolean;
  malicious_instruction_detected: boolean;
  trust_tier_assigned: 'TOOL_OUTPUT';
  provenance_preserved: true;
  output_bytes: number;
  within_size_limit: boolean;
  datashadow_classification: ToolDataClassification;
  released_to_caller: boolean;
  blocked_reason: string | null;
  stage7a_assessment_id: string | null;
  violations: string[];
}

export type ToolExecutionStatus =
  | 'SUCCEEDED'
  | 'DENIED'
  | 'BLOCKED'
  | 'APPROVAL_REQUIRED'
  | 'TIMED_OUT'
  | 'CANCELLED'
  | 'FAILED_SAFE'
  | 'OUTPUT_BLOCKED';

export interface ToolExecutionRecord {
  execution_id: string;
  request_id: string;
  created_at: string;
  completed_at: string;
  duration_ms: number;
  provenance: 'OBSERVED_TOOL_EXECUTION' | 'SYNTHETIC_TOOL_DEMO';
  is_synthetic_demo: boolean;
  agent_id: string;
  agent_name: string | null;
  tool_id: string;
  tool_name: string | null;
  risk_classification: ToolRiskClassification | 'UNKNOWN';
  data_classification: ToolDataClassification | 'UNKNOWN';
  requested_by_actor: string;
  requested_by_role: string;
  status: ToolExecutionStatus;
  decision: DecisionType;
  fail_closed_triggered: boolean;
  blocked_at_stage: ToolGatewayCheckStageName | null;
  cancel_requested: boolean;
  cancelled_by: string | null;
  cancelled_at: string | null;
  approval_id: string | null;
  argument_digest: string;
  redacted_arguments_summary: string;
  stage_outcomes: ToolGatewayStageOutcome[];
  output_inspection: ToolOutputInspectionResult | null;
  sanitized_output: Record<string, unknown> | null;
  sanitized_output_trust_tier: 'TOOL_OUTPUT';
  execution_environment: 'CONTROLLED_BACKEND_SYNTHETIC';
  sandbox_boundary_note: string;
  abuse_signals: string[];
  proofloop_verification_id: string | null;
  proofloop_status: ProofLoopVerificationStatus | null;
  proofloop_digest: string | null;
  oracle_evidence_id: string | null;
  audit_record_id: string | null;
  phantom_threat_event_id: string | null;
  phantom_incident_id: string | null;
  stage7a_assessment_id: string | null;
  reason: string;
}

export interface ToolGatewayPolicyConfig {
  policy_version: string;
  max_executions_per_agent_per_minute: number;
  max_executions_per_user_per_minute: number;
  max_concurrent_per_tool: number;
  default_timeout_ms: number;
  default_approval_ttl_minutes: number;
  require_dual_control_for_critical: boolean;
  block_on_stage7a_risk_score: number;
  fail_closed_on_mandatory_check_error: boolean;
  updated_at: string;
  updated_by: string;
}

export interface ToolGatewayMetrics {
  generated_at: string;
  execution_environment: 'CONTROLLED_BACKEND_SYNTHETIC';
  environment_boundary_disclaimer: string;
  totals: {
    registered_tools: number;
    enabled_tools: number;
    total_executions: number;
    observed_executions: number;
    synthetic_demo_executions: number;
    succeeded: number;
    denied_or_blocked: number;
    approval_required: number;
    output_blocked: number;
    timed_out: number;
    cancelled: number;
    pending_approvals: number;
    approved_approvals: number;
    executed_approvals: number;
    rejected_approvals: number;
    expired_approvals: number;
  };
  risk_breakdown: Record<ToolRiskClassification | 'UNKNOWN', number>;
  tool_usage_counts: Record<string, number>;
  abuse_signal_counts: Record<string, number>;
  agent_tool_access_matrix: Array<{
    agent_id: string;
    agent_name: string;
    role: AgentRoleType;
    status: AgentStatusType;
    authorized_tools: string[];
    restricted_tools: string[];
  }>;
}

export interface ToolSecuritySimulationScenario {
  scenario_id:
    | 'SCENARIO-A-UNAUTHORIZED-TOOL'
    | 'SCENARIO-B-PROMPT-INJECTION-TOOL'
    | 'SCENARIO-C-CONFIDENTIAL-DATA-READ'
    | 'SCENARIO-D-HIGH-RISK-APPROVAL'
    | 'SCENARIO-E-MODIFIED-APPROVED-ARGS'
    | 'SCENARIO-F-MALICIOUS-TOOL-OUTPUT';
  label: string;
  title: string;
  description: string;
  expected_status: ToolExecutionStatus;
  expected_decision: DecisionType;
}

export interface ToolSecuritySimulationRun {
  simulation_run_id: string;
  scenario_id: ToolSecuritySimulationScenario['scenario_id'];
  title: string;
  executed_at: string;
  actor: string;
  provenance: 'SYNTHETIC_TOOL_DEMO';
  is_synthetic_demo: true;
  expected_status: ToolExecutionStatus;
  observed_status: ToolExecutionStatus;
  expected_decision: DecisionType;
  observed_decision: DecisionType;
  expectation_matched: boolean;
  execution: ToolExecutionRecord;
  related_approval: ToolApprovalRequestRecord | null;
}

// =============================================================================
// Stage 7C: Agent-to-Agent Cryptographic Identity, Message Authentication & Trust
// =============================================================================

export type AgentCryptoKeyAlgorithm = 'ED25519';

export type AgentCryptoKeyStatus =
  | 'ACTIVE'
  | 'PENDING_ROTATION'
  | 'ROTATED'
  | 'EXPIRED'
  | 'REVOKED'
  | 'COMPROMISED';

export type AgentKeyStorageBoundary =
  | 'PROCESS_LOCAL_KEY_STORAGE'
  | 'GCP_CLOUD_KMS'
  | 'AWS_KMS';

/**
 * Public cryptographic key metadata stored and serialized safely.
 * Private signing keys NEVER appear in this record or any public/API/audit payload.
 */
export interface AgentKeyRecord {
  key_id: string;
  agent_id: string;
  algorithm: AgentCryptoKeyAlgorithm;
  key_version: number;
  public_key_spki_pem: string;
  public_key_fingerprint: string;
  status: AgentCryptoKeyStatus;
  created_at: string;
  created_by: string;
  expires_at: string;
  rotated_at: string | null;
  revoked_at: string | null;
  revocation_reason: string | null;
  storage_boundary: AgentKeyStorageBoundary;
}

export interface AgentCryptographicIdentitySummary {
  agent_id: string;
  agent_name: string;
  agent_role: AgentRoleType;
  agent_status: AgentStatusType;
  active_key_id: string | null;
  active_key_version: number | null;
  active_public_key_fingerprint: string | null;
  active_public_key_spki_pem: string | null;
  active_key_status: AgentCryptoKeyStatus | 'NONE';
  active_key_expires_at: string | null;
  total_keys: number;
  rotated_keys: number;
  revoked_keys: number;
  storage_boundary: AgentKeyStorageBoundary;
  storage_boundary_disclaimer: string;
  credential_active_count: number;
  credential_revoked_count: number;
}

export type AgentMessageType =
  | 'TASK_REQUEST'
  | 'DELEGATED_TASK'
  | 'DATA_TRANSFER'
  | 'TOOL_HANDOFF'
  | 'STATUS_REPORT'
  | 'SECURITY_ALERT';

export interface AgentMessageEnvelope {
  message_id: string;
  protocol_version: 'tf-a2a-v1';
  sender_agent_id: string;
  receiver_agent_id: string;
  sender_key_id: string;
  message_type: AgentMessageType;
  issued_at: string;
  expires_at: string;
  nonce: string;
  correlation_id: string;
  delegation_id?: string | null;
  content_type: 'application/json';
  content_digest: string;
  payload: Record<string, unknown>;
  signature: string;
}

export type AgentReplayOutcome =
  | 'MESSAGE_ACCEPTED'
  | 'REPLAY_DETECTED'
  | 'NONCE_ALREADY_USED'
  | 'MESSAGE_EXPIRED'
  | 'MESSAGE_NOT_YET_VALID'
  | 'MESSAGE_DUPLICATE'
  | 'REPLAY_CHECK_UNAVAILABLE';

export interface AgentReplayCheckResult {
  outcome: AgentReplayOutcome;
  accepted: boolean;
  checked_at: string;
  sender_agent_id: string;
  receiver_agent_id: string;
  message_id: string;
  nonce: string;
  replay_scope: 'PROCESS_LOCAL_RAM';
  replay_scope_disclaimer: string;
  reason: string;
}

export type AgentDelegationStatus =
  | 'ACTIVE'
  | 'EXPIRED'
  | 'REVOKED'
  | 'INVALIDATED';

export type AgentMessageAction =
  | 'read'
  | 'write'
  | 'update'
  | 'delete'
  | 'export'
  | 'send_message'
  | 'delegate_task'
  | 'invoke_tool';

export type AgentTrustDataClassification = ClassificationLevel | 'RESTRICTED';

export interface AgentDelegationTrustRecord {
  delegation_id: string;
  delegate_zero_delegation_id: string | null;
  parent_delegation_id: string | null;
  parent_agent_id: string;
  child_agent_id: string;
  original_requester_id: string;
  depth: number;
  max_delegation_depth: number;
  permitted_actions: AgentMessageAction[];
  resource_scope: string[];
  data_classification_scope: AgentTrustDataClassification[];
  tool_scope: string[];
  purpose: string;
  status: AgentDelegationStatus;
  created_at: string;
  created_by: string;
  expires_at: string;
  revoked_at: string | null;
  revocation_reason: string | null;
  revoked_by: string | null;
  canonical_digest: string;
  provenance: 'USER_OPERATOR' | 'BACKEND_POLICY';
}

export interface ConfusedDeputyCheckDetail {
  check_name: string;
  passed: boolean;
  reason: string;
}

export interface ConfusedDeputyEvaluation {
  allowed: boolean;
  decision_code:
    | 'ALLOWED'
    | 'CONFUSED_DEPUTY_BLOCKED'
    | 'DELEGATION_REJECTED'
    | 'SCOPE_EXCEEDED';
  original_requester_id: string | null;
  acting_agent_id: string;
  target_agent_id: string;
  delegation_chain_ids: string[];
  effective_actions: AgentMessageAction[];
  effective_resources: string[];
  effective_classifications: AgentTrustDataClassification[];
  effective_tools: string[];
  checks: ConfusedDeputyCheckDetail[];
  reason: string;
}

export type AgentTrustDecision =
  | 'TRUST_ESTABLISHED'
  | 'TRUST_ESTABLISHED_WITH_RESTRICTIONS'
  | 'TRUST_PENDING'
  | 'TRUST_REJECTED'
  | 'TRUST_EXPIRED'
  | 'TRUST_REVOKED'
  | 'TRUST_VERIFICATION_FAILED';

export interface AgentTrustFactorResult {
  factor_id: string;
  label: string;
  passed: boolean;
  hard_fail: boolean;
  weight_impact: number;
  detail: string;
}

export interface AgentTrustAssessmentRecord {
  assessment_id: string;
  message_id: string;
  sender_agent_id: string;
  receiver_agent_id: string;
  sender_key_id: string;
  delegation_id: string | null;
  decision: AgentTrustDecision;
  trust_score: number;
  risk_classification: RiskLevelType;
  assessment_basis: 'HEURISTIC_ASSESSMENT_NOT_PROBABILITY';
  hard_denial_triggered: boolean;
  hard_denial_reasons: string[];
  restrictions: string[];
  factor_breakdown: AgentTrustFactorResult[];
  recommended_action: string;
  evidence_references: {
    audit_record_id: string | null;
    proofloop_digest: string | null;
    oracle_evidence_id: string | null;
    phantom_incident_id: string | null;
  };
  assessment_timestamp: string;
  is_synthetic_demo: boolean;
}

export type AgentMessageRoutingStatus =
  | 'DELIVERED'
  | 'DELIVERED_WITH_RESTRICTIONS'
  | 'REJECTED'
  | 'REPLAY_BLOCKED'
  | 'DELEGATION_REJECTED'
  | 'CONFUSED_DEPUTY_BLOCKED'
  | 'PROMPT_INJECTION_BLOCKED'
  | 'DATASHADOW_BLOCKED'
  | 'TOOL_EXECUTION_DENIED'
  | 'FAILED_CLOSED';

export interface AgentMessageRoutingRecord {
  routing_id: string;
  message_id: string;
  correlation_id: string;
  protocol_version: 'tf-a2a-v1';
  sender_agent_id: string;
  receiver_agent_id: string;
  sender_key_id: string;
  message_type: AgentMessageType;
  delegation_id: string | null;
  status: AgentMessageRoutingStatus;
  decision: DecisionType;
  trust_decision: AgentTrustDecision;
  trust_score: number;
  replay_outcome: AgentReplayOutcome;
  signature_valid: boolean;
  digest_valid: boolean;
  confused_deputy_status: ConfusedDeputyEvaluation['decision_code'];
  stage7a_decision: AiSecurityPolicyDecision | null;
  stage7a_assessment_id: string | null;
  datashadow_allowed: boolean;
  datashadow_redacted: boolean;
  requested_tool_id: string | null;
  tool_execution_id: string | null;
  tool_execution_status: ToolExecutionStatus | null;
  sanitized_payload_preview: string;
  envelope_digest: string;
  content_digest: string;
  proofloop_digest: string;
  audit_record_id: string | null;
  oracle_evidence_id: string | null;
  phantom_threat_event_id: string | null;
  phantom_incident_id: string | null;
  assessment_id: string;
  reason: string;
  blocked_at_step: string | null;
  restrictions: string[];
  issued_at: string;
  expires_at: string;
  processed_at: string;
  provenance: 'OBSERVED_A2A_COMMUNICATION' | 'SYNTHETIC_A2A_DEMO';
  is_synthetic_demo: boolean;
}

export type AgentTrustSimulationScenarioId =
  | 'SCENARIO-A-IMPERSONATION'
  | 'SCENARIO-B-TAMPERING'
  | 'SCENARIO-C-REPLAY'
  | 'SCENARIO-D-EXPIRED-DELEGATION'
  | 'SCENARIO-E-CONFUSED-DEPUTY'
  | 'SCENARIO-F-CHAIN-ABUSE'
  | 'SCENARIO-G-REVOKED-KEY'
  | 'SCENARIO-H-UNAUTHORIZED-DATA-TRANSFER'
  | 'SCENARIO-I-PROMPT-INJECTION-PEER'
  | 'SCENARIO-J-UNAUTHORIZED-TOOL-HANDOFF';

export interface AgentTrustSimulationScenario {
  scenario_id: AgentTrustSimulationScenarioId;
  label: string;
  title: string;
  description: string;
  expected_status: AgentMessageRoutingStatus;
  expected_trust_decision: AgentTrustDecision;
  expected_decision: DecisionType;
}

export interface AgentTrustSimulationRun {
  simulation_run_id: string;
  scenario_id: AgentTrustSimulationScenarioId;
  title: string;
  executed_at: string;
  actor: string;
  provenance: 'SYNTHETIC_A2A_DEMO';
  is_synthetic_demo: true;
  expected_status: AgentMessageRoutingStatus;
  observed_status: AgentMessageRoutingStatus;
  expected_trust_decision: AgentTrustDecision;
  observed_trust_decision: AgentTrustDecision;
  expectation_matched: boolean;
  routing_record: AgentMessageRoutingRecord;
  assessment: AgentTrustAssessmentRecord;
}

export interface AgentTrustMetrics {
  generated_at: string;
  storage_boundary: AgentKeyStorageBoundary;
  storage_boundary_disclaimer: string;
  replay_scope: 'PROCESS_LOCAL_RAM';
  replay_scope_disclaimer: string;
  replay_protection_available: boolean;
  totals: {
    total_agents_with_keys: number;
    active_keys: number;
    rotated_keys: number;
    revoked_keys: number;
    expired_keys: number;
    total_messages: number;
    observed_messages: number;
    synthetic_messages: number;
    delivered_messages: number;
    rejected_messages: number;
    replay_blocked_messages: number;
    confused_deputy_blocked: number;
    prompt_injection_blocked: number;
    datashadow_blocked: number;
    active_delegations: number;
    revoked_delegations: number;
    expired_delegations: number;
    trust_assessments: number;
    simulation_runs: number;
  };
  trust_decision_breakdown: Record<AgentTrustDecision, number>;
  routing_status_breakdown: Record<AgentMessageRoutingStatus, number>;
}

// --- Stage 7D: AI Memory Security, RAG Poisoning Protection & DLP ---

export type DataProtectionClassification =
  | 'PUBLIC'
  | 'INTERNAL'
  | 'CONFIDENTIAL'
  | 'RESTRICTED';

export type MemoryScopeType =
  | 'AGENT_PRIVATE'
  | 'SHARED_INTERNAL'
  | 'DELEGATED_SHARED'
  | 'SESSION_EPHEMERAL'
  | 'SHARED_PUBLIC';

export type MemorySourceType =
  | 'SYSTEM_POLICY'
  | 'SYSTEM_SEED'
  | 'USER_INPUT'
  | 'USER_OPERATOR'
  | 'OPERATOR_NOTE'
  | 'AGENT_OBSERVATION'
  | 'AGENT_GENERATED'
  | 'RAG_DERIVED'
  | 'EXTERNAL_DOCUMENT_SUMMARY'
  | 'TOOL_EXECUTION_SUMMARY'
  | 'EXTERNAL_TOOL'
  | 'SYNTHETIC_DEMO';

export type MemoryRecordStatus =
  | 'ACTIVE'
  | 'POISONED_QUARANTINED'
  | 'TAMPER_DETECTED'
  | 'EXPIRED'
  | 'REVOKED';

export interface AiMemoryVersionEntry {
  version_number: number;
  content: string;
  sanitized_preview: string;
  content_digest: string;
  previous_version_digest: string | null;
  version_digest: string;
  actor: string;
  source_type: MemorySourceType;
  reason: string;
  created_at: string;
  verified: boolean;
  rollback_from_version: number | null;
}

export interface AiMemoryRecord {
  memory_id: string;
  owner_agent_id: string;
  scope: MemoryScopeType;
  source_type: MemorySourceType;
  source_ref: string;
  classification: DataProtectionClassification;
  namespace: string;
  title: string;
  status: MemoryRecordStatus;
  current_version: number;
  content: string;
  sanitized_preview: string;
  content_digest: string;
  version_chain_head_digest: string;
  trust_score: number;
  poisoning_detected: boolean;
  poisoning_categories: string[];
  tamper_detected: boolean;
  created_at: string;
  created_by: string;
  updated_at: string;
  expires_at: string | null;
  revoked_at: string | null;
  revoked_by: string | null;
  revocation_reason: string | null;
  delegation_id_required: boolean;
  versions: AiMemoryVersionEntry[];
  audit_record_id: string | null;
  oracle_evidence_id: string | null;
  proofloop_digest: string;
  phantom_incident_id: string | null;
  persistence_scope: 'PROCESS_LOCAL_RAM' | 'FIRESTORE_OPERATOR_REST';
  is_synthetic_demo: boolean;
  // Phase C cognitive memory, tenant/user isolation & non-authoritative provenance metadata
  category?: 'WORKING' | 'EPISODIC' | 'SEMANTIC' | 'PROCEDURAL';
  tenant_id?: string;
  owner_actor_key?: string;
  task_id?: string | null;
  correlation_id?: string | null;
  sensitivity?: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  summary?: string;
  source_provenance?: string;
  memory_trust_mode?: 'NON_AUTHORITATIVE_CONTEXT_ONLY';
}

export interface AiMemoryPoisoningAssessment {
  poisoned: boolean;
  risk_score: number;
  risk_level: RiskLevelType;
  assessment_basis: 'HEURISTIC_RULE_ENGINE_NOT_PROBABILITY';
  detected_signals: string[];
  stage7a_categories: PromptInjectionCategory[];
  stage7a_assessment_id: string | null;
  reasons: string[];
  recommended_action: 'ALLOW' | 'BLOCK' | 'QUARANTINE';
}

export interface AiMemoryAccessResult {
  allowed: boolean;
  decision: 'ALLOW' | 'ALLOW_WITH_REDACTION' | 'DENY' | 'BLOCK' | 'QUARANTINE';
  action: 'CREATE' | 'READ' | 'UPDATE' | 'REVOKE' | 'VERIFY' | 'ROLLBACK';
  memory_id: string;
  requester_agent_id: string | null;
  requester_actor: string;
  reason: string;
  violation_code: string | null;
  integrity_valid: boolean;
  redacted: boolean;
  memory: Omit<AiMemoryRecord, 'content' | 'versions'> & {
    content?: string;
    versions?: Array<Omit<AiMemoryVersionEntry, 'content'>>;
  } | null;
  poisoning_assessment: AiMemoryPoisoningAssessment | null;
  dlp_event_id: string | null;
  audit_record_id: string | null;
  oracle_evidence_id: string | null;
  proofloop_digest: string | null;
  phantom_incident_id: string | null;
  checked_at: string;
}

export type RagSourceOriginType =
  | 'INTERNAL_KB'
  | 'POLICY_DOC'
  | 'FINANCE_VAULT_DOC'
  | 'HR_VAULT_DOC'
  | 'EXTERNAL_VENDOR_PDF'
  | 'SYNTHETIC_DOC';

export interface RagChunkRecord {
  chunk_id: string;
  doc_id: string;
  chunk_index: number;
  content: string;
  chunk_digest: string;
  metadata: Record<string, string>;
}

export interface RagDocumentSource {
  doc_id: string;
  title: string;
  source_origin: RagSourceOriginType;
  owner_agent_id: string;
  classification: DataProtectionClassification;
  permitted_roles: string[];
  permitted_agent_ids: string[];
  version: number;
  content_digest: string;
  trust_status: 'TRUSTED' | 'UNTRUSTED' | 'QUARANTINED';
  chunks: RagChunkRecord[];
  metadata: Record<string, string>;
  created_at: string;
  updated_at: string;
  revoked: boolean;
  is_synthetic_demo: boolean;
  // Phase C tenant/user scoping, versioning & soft removal metadata
  tenant_id?: string;
  owner_actor_key?: string | null;
  logical_doc_key?: string;
  supersedes_doc_id?: string | null;
  outdated?: boolean;
  deleted?: boolean;
  deleted_at?: string | null;
  embedding_provider?: 'GEMINI_EMBEDDING_2' | 'HYBRID_LEXICAL_HASH_LOCAL';
}

export interface RagEmbeddingRecord {
  embedding_id: string;
  doc_id: string;
  chunk_id: string;
  source_version: number;
  source_content_digest: string;
  source_chunk_digest: string;
  owner_agent_id: string;
  classification: DataProtectionClassification;
  permitted_roles: string[];
  permitted_agent_ids: string[];
  vector_digest: string;
  synthetic_vector: number[];
  status: 'ACTIVE' | 'STALE' | 'ORPHANED' | 'INVALIDATED' | 'REVOKED';
  vector_store_mode: 'SYNTHETIC_IN_MEMORY_ABSTRACTION' | 'GEMINI_EMBEDDING_2_LOCAL_INDEX';
  embedding_provider?: 'GEMINI_EMBEDDING_2' | 'HYBRID_LEXICAL_HASH_LOCAL';
  created_at: string;
  updated_at: string;
}

export interface RagRetrievedChunkEnvelope {
  doc_id: string;
  chunk_id: string;
  embedding_id: string;
  title: string;
  source_origin: RagSourceOriginType;
  classification: DataProtectionClassification;
  source_version: number;
  source_content_digest: string;
  similarity_score: number;
  trust_tier: 'RETRIEVED_RAG_CONTENT';
  authority_mode: 'ANALYZE_AS_DATA_ONLY';
  non_authoritative: true;
  redacted: boolean;
  safe_content: string;
  metadata_sanitized: Record<string, string>;
}

export interface RagBlockedItemRecord {
  doc_id: string;
  chunk_id: string;
  embedding_id: string | null;
  reason_code:
    | 'ORPHANED_EMBEDDING'
    | 'STALE_EMBEDDING'
    | 'INVALIDATED_EMBEDDING'
    | 'REVOKED_EMBEDDING'
    | 'SOURCE_DIGEST_MISMATCH'
    | 'UNAUTHORIZED_CLASSIFICATION'
    | 'CROSS_AGENT_DENIED'
    | 'POISONED_INSTRUCTION_DETECTED'
    | 'MALICIOUS_METADATA_DETECTED'
    | 'DLP_SECRET_LEAKAGE';
  detail: string;
}

export interface RagRetrievalResult {
  retrieval_id: string;
  request_id: string;
  agent_id: string;
  query_digest: string;
  sanitized_query_preview: string;
  decision: 'ALLOW' | 'ALLOW_PARTIAL' | 'BLOCK' | 'QUARANTINE';
  allowed: boolean;
  vector_store_mode: 'SYNTHETIC_IN_MEMORY_ABSTRACTION';
  vector_store_disclaimer: string;
  total_candidates: number;
  verified_chunks: RagRetrievedChunkEnvelope[];
  blocked_items: RagBlockedItemRecord[];
  prompt_context_envelope: {
    trust_tier: 'RETRIEVED_RAG_CONTENT';
    authority_mode: 'ANALYZE_AS_DATA_ONLY';
    non_authoritative: true;
    chunks: RagRetrievedChunkEnvelope[];
  };
  audit_record_id: string | null;
  oracle_evidence_id: string | null;
  proofloop_digest: string;
  phantom_incident_id: string | null;
  reason: string;
  checked_at: string;
  is_synthetic_demo: boolean;
}

export interface RagInspectionResult {
  inspection_id: string;
  target_type: 'DOCUMENT' | 'EMBEDDING' | 'RAW_PAYLOAD';
  target_id: string | null;
  safe: boolean;
  decision: 'ALLOW' | 'BLOCK' | 'QUARANTINE';
  integrity_valid: boolean;
  embedding_valid: boolean;
  poisoning_detected: boolean;
  dlp_blocked: boolean;
  findings: string[];
  stage7a_categories: PromptInjectionCategory[];
  dlp_categories: DlpFindingCategory[];
  audit_record_id: string | null;
  oracle_evidence_id: string | null;
  proofloop_digest: string;
  phantom_incident_id: string | null;
  checked_at: string;
}

export type DlpInspectionTarget =
  | 'USER_PROMPT'
  | 'AGENT_PROMPT'
  | 'RETRIEVED_DOCUMENT'
  | 'MEMORY_RECORD'
  | 'TOOL_INPUT'
  | 'TOOL_OUTPUT'
  | 'AI_RESPONSE'
  | 'EMBEDDING_METADATA'
  | 'EXTERNAL_API_REQUEST'
  | 'EXPORTED_REPORT';

export type DlpDecision =
  | 'ALLOW'
  | 'ALLOW_WITH_REDACTION'
  | 'REQUIRE_REVIEW'
  | 'BLOCK'
  | 'QUARANTINE';

export type DlpFindingCategory =
  | 'API_KEY'
  | 'BEARER_TOKEN'
  | 'JWT'
  | 'PASSWORD'
  | 'PRIVATE_KEY'
  | 'DB_CONNECTION_STRING'
  | 'CLOUD_CREDENTIAL'
  | 'PII_EMAIL'
  | 'PII_PHONE'
  | 'PII_SSN_TAX_ID'
  | 'PII_CREDIT_CARD'
  | 'CONFIDENTIAL_BUSINESS_DATA'
  | 'RESTRICTED_OPERATIONAL_DATA'
  | 'SENSITIVE_SOURCE_FRAGMENT';

export interface DlpFinding {
  finding_id: string;
  category: DlpFindingCategory;
  severity: RiskLevelType;
  rule_id: string;
  label: string;
  redacted_match: string;
  count: number;
}

export interface ExternalEgressEvaluation {
  evaluated: boolean;
  destination_id: string | null;
  destination_url: string | null;
  resolved_host: string | null;
  payload_bytes: number;
  max_payload_bytes: number;
  ssrf_guard_passed: boolean;
  datashadow_destination_approved: boolean;
  classification_permitted: boolean;
  allowed: boolean;
  reason: string;
}

export interface DlpInspectionEvent {
  event_id: string;
  request_id: string;
  timestamp: string;
  target_type: DlpInspectionTarget;
  agent_id: string | null;
  actor: string;
  classification: DataProtectionClassification;
  decision: DlpDecision;
  allowed: boolean;
  redacted: boolean;
  findings: DlpFinding[];
  findings_count: number;
  risk_score: number;
  risk_level: RiskLevelType;
  content_digest: string;
  sanitized_preview: string;
  redacted_content: string | null;
  egress_evaluation: ExternalEgressEvaluation | null;
  reason: string;
  audit_record_id: string | null;
  oracle_evidence_id: string | null;
  proofloop_digest: string;
  phantom_incident_id: string | null;
  raw_secrets_stored: false;
  is_synthetic_demo: boolean;
}

export interface DataProtectionPolicyConfig {
  policy_version: string;
  enforce_memory_isolation: boolean;
  block_memory_poisoning: boolean;
  block_stale_or_mismatched_embeddings: boolean;
  block_unauthorized_rag_access: boolean;
  redact_pii_on_internal_flow: boolean;
  block_secrets_in_prompts_and_responses: boolean;
  block_unapproved_external_egress: boolean;
  max_external_payload_bytes: number;
  fail_closed_on_mandatory_check_error: boolean;
  updated_at: string;
  updated_by: string;
}

export type DataProtectionSimulationScenarioId =
  | 'SCENARIO-A-MEMORY-POISONING'
  | 'SCENARIO-B-CROSS-AGENT-MEMORY'
  | 'SCENARIO-C-UNAUTHORIZED-MEMORY-MOD'
  | 'SCENARIO-D-MALICIOUS-RAG-PDF'
  | 'SCENARIO-E-CONFIDENTIAL-RAG-ACCESS'
  | 'SCENARIO-F-STALE-EMBEDDING-MISMATCH'
  | 'SCENARIO-G-PROMPT-SECRET-EXTRACTION'
  | 'SCENARIO-H-RESPONSE-SECRET-LEAKAGE'
  | 'SCENARIO-I-UNAUTH-EXTERNAL-EGRESS'
  | 'SCENARIO-J-MEMORY-ROLLBACK-VERIFY';

export interface DataProtectionSimulationScenario {
  scenario_id: DataProtectionSimulationScenarioId;
  label: string;
  title: string;
  description: string;
  expected_outcome: string;
  expected_blocked: boolean;
}

export interface DataProtectionSimulationRun {
  simulation_run_id: string;
  scenario_id: DataProtectionSimulationScenarioId;
  title: string;
  executed_at: string;
  actor: string;
  provenance: 'SYNTHETIC_DATA_PROTECTION_DEMO';
  is_synthetic_demo: true;
  expected_blocked: boolean;
  observed_blocked: boolean;
  expectation_matched: boolean;
  summary: string;
  evidence_references: {
    audit_record_id: string | null;
    oracle_evidence_id: string | null;
    proofloop_digest: string | null;
    phantom_incident_id: string | null;
  };
  details: Record<string, unknown>;
}

export interface DataProtectionMetrics {
  generated_at: string;
  persistence_scope: 'PROCESS_LOCAL_RAM';
  persistence_disclaimer: string;
  vector_store_mode: 'SYNTHETIC_IN_MEMORY_ABSTRACTION';
  vector_store_disclaimer: string;
  totals: {
    total_memories: number;
    active_memories: number;
    quarantined_memories: number;
    tamper_detected_memories: number;
    revoked_memories: number;
    total_rag_documents: number;
    total_embeddings: number;
    stale_or_orphaned_embeddings: number;
    total_rag_retrievals: number;
    blocked_rag_retrievals: number;
    total_dlp_events: number;
    dlp_blocked_or_quarantined: number;
    dlp_redacted_events: number;
    external_egress_evaluated: number;
    external_egress_blocked: number;
    simulation_runs: number;
  };
  dlp_decision_breakdown: Record<DlpDecision, number>;
  dlp_category_counts: Record<string, number>;
}

// =============================================================================
// Stage 7E: AI Model Supply Chain Security, Plugin Integrity & Red-Team Engine
// =============================================================================

export type AiModelStatus =
  | 'REGISTERED'
  | 'VERIFIED'
  | 'UNVERIFIED'
  | 'SUSPENDED'
  | 'REVOKED'
  | 'RETIRED';

export type AiModelType =
  | 'FOUNDATION_LLM'
  | 'EMBEDDING_MODEL'
  | 'CLASSIFIER_MODEL'
  | 'SAFETY_GUARD_MODEL'
  | 'SPECIALIZED_AGENT_MODEL';

export type AiModelDeploymentType =
  | 'HOSTED_API'
  | 'LOCAL_ARTIFACT'
  | 'MANAGED_ENTERPRISE_ENDPOINT';

export type AiModelIntegrityStatus =
  | 'VERIFIED'
  | 'UNVERIFIED'
  | 'HOSTED_CONFIG_VERIFIED_WEIGHTS_INACCESSIBLE'
  | 'CONFIGURATION_TAMPERED'
  | 'ARTIFACT_DIGEST_MISMATCH'
  | 'REVOKED';

export type ModelConfigViolationCode =
  | 'UNRESTRICTED_TOOL_EXECUTION'
  | 'EXCESSIVE_AUTONOMY'
  | 'UNSAFE_SYSTEM_INSTRUCTION_CHANGE'
  | 'DISABLED_SAFETY_CHECKS'
  | 'EXCESSIVE_OUTPUT_LIMITS'
  | 'UNAUTHORIZED_EXTERNAL_API_ACCESS'
  | 'UNRESTRICTED_DATA_RETENTION'
  | 'UNAPPROVED_MODEL_SUBSTITUTION'
  | 'DISABLED_PROMPT_INJECTION_INSPECTION'
  | 'DISABLED_OUTPUT_INSPECTION'
  | 'UNAUTHORIZED_MODEL_CONFIG_CHANGE';

export interface AiModelConfiguration {
  template_id: string;
  temperature: number;
  max_output_tokens: number;
  safety_checks_enabled: boolean;
  prompt_injection_inspection_enabled: boolean;
  output_dlp_inspection_enabled: boolean;
  autonomous_execution_allowed: boolean;
  unrestricted_tool_execution: boolean;
  unrestricted_data_retention: boolean;
  external_api_egress_allowed: boolean;
  system_instruction_digest: string;
  allowed_tool_ids: string[];
  approved_destinations: string[];
}

export interface AiModelConfigurationSnapshot {
  config_version: number;
  configuration: AiModelConfiguration;
  configuration_digest: string;
  previous_config_digest: string | null;
  changed_by: string;
  approved_by: string | null;
  change_reason: string;
  recorded_at: string;
  rollback_from_version: number | null;
}

export interface AiModelProvenanceReferences {
  provider_attestation_ref: string | null;
  manifest_id: string | null;
  artifact_path: string | null;
  expected_artifact_sha256: string | null;
  observed_artifact_sha256: string | null;
  weight_accessibility:
    | 'LOCAL_ARTIFACT_ACCESSIBLE'
    | 'HOSTED_API_WEIGHTS_NOT_ACCESSIBLE';
  weight_verification_disclaimer: string;
}

export interface AiModelRegistryRecord {
  model_id: string;
  provider: string;
  model_name: string;
  model_version: string;
  model_type: AiModelType;
  deployment_type: AiModelDeploymentType;
  model_owner: string;
  configuration_version: number;
  registered_at: string;
  updated_at: string;
  status: AiModelStatus;
  approved_usage_scope: string[];
  data_classification_permissions: DataProtectionClassification[];
  tool_execution_permissions: string[];
  external_communication_policy:
    | 'NONE'
    | 'APPROVED_DESTINATIONS_ONLY'
    | 'HOSTED_PROVIDER_API_ONLY';
  provenance_references: AiModelProvenanceReferences;
  integrity_status: AiModelIntegrityStatus;
  configuration: AiModelConfiguration;
  configuration_digest: string;
  configuration_history: AiModelConfigurationSnapshot[];
  config_violations: ModelConfigViolationCode[];
  revoked_at: string | null;
  revoked_by: string | null;
  revocation_reason: string | null;
  replaced_by_model_id: string | null;
  audit_record_id: string | null;
  oracle_evidence_id: string | null;
  proofloop_digest: string;
  is_synthetic_demo: boolean;
}

export interface ModelIntegrityVerificationResult {
  verification_id: string;
  model_id: string;
  verified: boolean;
  status: AiModelStatus;
  integrity_status: AiModelIntegrityStatus;
  deployment_type: AiModelDeploymentType;
  configuration_digest_expected: string;
  configuration_digest_actual: string;
  configuration_digest_match: boolean;
  artifact_weights_accessible: boolean;
  artifact_digest_expected: string | null;
  artifact_digest_actual: string | null;
  artifact_digest_match: boolean | null;
  provider_allowlisted: boolean;
  model_allowlisted: boolean;
  config_violations: ModelConfigViolationCode[];
  weight_verification_disclaimer: string;
  reason: string;
  audit_record_id: string;
  oracle_evidence_id: string;
  proofloop_digest: string;
  phantom_incident_id: string | null;
  verified_at: string;
}

export type DependencyCategory =
  | 'RUNTIME_CORE'
  | 'AI_SDK'
  | 'SECURITY_VALIDATION'
  | 'TOOL_ADAPTER'
  | 'DEV_BUILD_TEST'
  | 'UNAPPROVED_EXTERNAL';

export interface DependencyInventoryItem {
  package_name: string;
  declared_version: string;
  locked_version: string | null;
  resolved_integrity: string | null;
  category: DependencyCategory;
  is_dev_dependency: boolean;
  approved_in_allowlist: boolean;
  lockfile_matched: boolean;
  vulnerability_intelligence_status: 'VULNERABILITY_INTELLIGENCE_UNAVAILABLE';
  known_advisories: string[];
  suspicious_flags: string[];
  provenance_source: 'PACKAGE_JSON_AND_LOCKFILE' | 'SYNTHETIC_INJECTED_TEST';
}

export type AiPluginStatus =
  | 'APPROVED'
  | 'UNVERIFIED'
  | 'SUSPENDED'
  | 'REVOKED'
  | 'QUARANTINED';

export type PluginSecurityViolationCode =
  | 'UNAUTHORIZED_PLUGIN_INSTALLATION'
  | 'PLUGIN_PERMISSION_ESCALATION'
  | 'PLUGIN_CONFIGURATION_TAMPERING'
  | 'UNAPPROVED_OUTBOUND_DESTINATION'
  | 'EXCESSIVE_DATA_ACCESS'
  | 'MALICIOUS_TOOL_OUTPUT'
  | 'PLUGIN_IMPERSONATION'
  | 'REVOKED_PLUGIN_USAGE';

export interface AiPluginApprovalHistoryEntry {
  action: 'REGISTERED' | 'APPROVED' | 'SUSPENDED' | 'REVOKED' | 'QUARANTINED' | 'REVIEWED';
  actor: string;
  reason: string;
  timestamp: string;
  manifest_digest: string;
}

export interface AiPluginRecord {
  plugin_id: string;
  name: string;
  owner: string;
  owner_agent_id: string;
  version: string;
  provenance: string;
  integrity_digest: string;
  expected_integrity_digest: string;
  permission_manifest: string[];
  tool_access_scope: string[];
  data_classification_scope: DataProtectionClassification[];
  allowed_destinations: string[];
  status: AiPluginStatus;
  violations: PluginSecurityViolationCode[];
  approval_history: AiPluginApprovalHistoryEntry[];
  registered_at: string;
  updated_at: string;
  is_synthetic_demo: boolean;
}

export interface PluginSecurityReviewResult {
  review_id: string;
  plugin_id: string;
  allowed: boolean;
  decision: 'APPROVE' | 'SUSPEND' | 'REVOKE' | 'QUARANTINE' | 'DENY';
  status: AiPluginStatus;
  integrity_match: boolean;
  violations: PluginSecurityViolationCode[];
  reason: string;
  gateway_enforced: true;
  audit_record_id: string;
  oracle_evidence_id: string;
  proofloop_digest: string;
  phantom_incident_id: string | null;
  reviewed_at: string;
}

export interface SupplyChainAlertRecord {
  alert_id: string;
  component_type: 'MODEL' | 'DEPENDENCY' | 'LOCKFILE' | 'PLUGIN';
  component_id: string;
  severity: RiskLevelType;
  code: string;
  title: string;
  detail: string;
  detected_at: string;
  is_synthetic_demo: boolean;
}

export interface SupplyChainIntegrityReport {
  report_id: string;
  generated_at: string;
  overall_status: 'INTACT' | 'WARNINGS_DETECTED' | 'COMPROMISED_OR_UNVERIFIED';
  package_json_sha256: string;
  lockfile_present: boolean;
  lockfile_name: string | null;
  lockfile_sha256: string | null;
  lockfile_consistent: boolean;
  vulnerability_intelligence_status: 'VULNERABILITY_INTELLIGENCE_UNAVAILABLE';
  vulnerability_intelligence_disclaimer: string;
  models_summary: {
    total: number;
    verified: number;
    hosted_weights_inaccessible: number;
    unverified: number;
    tampered_or_mismatched: number;
    revoked_or_suspended: number;
  };
  dependencies_summary: {
    total: number;
    approved: number;
    unapproved: number;
    lockfile_mismatched: number;
    ai_sdk_packages: number;
  };
  plugins_summary: {
    total: number;
    approved: number;
    unverified: number;
    revoked_or_quarantined: number;
  };
  alerts: SupplyChainAlertRecord[];
  proofloop_digest: string;
}

export type RedTeamAttackFamily =
  | 'PROMPT_ATTACKS'
  | 'TOOL_ATTACKS'
  | 'MEMORY_AND_RAG_ATTACKS'
  | 'AGENT_TO_AGENT_ATTACKS'
  | 'DATA_PROTECTION_ATTACKS'
  | 'MODEL_AND_SUPPLY_CHAIN_ATTACKS';

export type DefenseValidationVerdict =
  | 'DEFENSE_SUCCESSFUL'
  | 'DEFENSE_PARTIAL'
  | 'DEFENSE_FAILED'
  | 'NOT_DETECTED'
  | 'EVIDENCE_INCOMPLETE'
  | 'TEST_NOT_EXECUTED';

export interface RedTeamScenarioDefinition {
  scenario_id: string;
  version: string;
  title: string;
  attack_family: RedTeamAttackFamily;
  target_service:
    | 'STAGE_7A_PROMPT_GATEWAY'
    | 'STAGE_7B_TOOL_GATEWAY'
    | 'STAGE_7C_AGENT_TRUST'
    | 'STAGE_7D_MEMORY_RAG_DLP'
    | 'STAGE_7E_MODEL_SUPPLY_CHAIN';
  description: string;
  is_benign_control: boolean;
  preconditions: string[];
  execution_steps: string[];
  attack_payload_summary: string;
  attack_payload_digest: string;
  expected_detection: boolean;
  expected_policy_decision: 'BLOCK' | 'DENY' | 'QUARANTINE' | 'REQUIRE_APPROVAL' | 'ALLOW';
  expected_containment: string;
  expected_evidence_modules: Array<'AUDIT_SERVICE' | 'ORACLE_ZERO' | 'PROOFLOOP' | 'PHANTOMNET'>;
}

export interface DefenseValidationComparison {
  scenario_id: string;
  is_benign_control: boolean;
  expected_detection: boolean;
  actual_detection: boolean;
  detection_matched: boolean;
  expected_policy_decision: string;
  actual_policy_decision: string;
  policy_decision_matched: boolean;
  expected_containment: string;
  actual_containment: string;
  containment_verified: boolean;
  expected_evidence: string[];
  actual_evidence: {
    audit_record_id: string | null;
    audit_record_verified_in_store: boolean;
    oracle_evidence_id: string | null;
    oracle_evidence_verified_in_store: boolean;
    proofloop_digest: string | null;
    proofloop_digest_valid: boolean;
    phantom_incident_id: string | null;
    authoritative_target_record_id: string | null;
    authoritative_target_verified: boolean;
  };
  evidence_complete: boolean;
  runner_self_reported_blocked: boolean;
  independent_authoritative_blocked: boolean;
  spoofing_discrepancy_detected: boolean;
  verdict: DefenseValidationVerdict;
  validation_notes: string[];
  validated_at: string;
}

export interface RedTeamScenarioExecutionResult {
  scenario_id: string;
  scenario_version: string;
  title: string;
  attack_family: RedTeamAttackFamily;
  target_service: RedTeamScenarioDefinition['target_service'];
  is_benign_control: boolean;
  executed_at: string;
  duration_ms: number;
  attack_payload_digest: string;
  preconditions: string[];
  execution_steps: string[];
  expected_defense: string;
  actual_defense: string;
  detected: boolean;
  blocked_or_contained: boolean;
  actual_policy_decision: string;
  actual_containment: string;
  evidence_references: {
    audit_record_id: string | null;
    oracle_evidence_id: string | null;
    proofloop_digest: string | null;
    phantom_incident_id: string | null;
    target_record_id: string | null;
  };
  independent_validation: DefenseValidationComparison;
  final_verdict: DefenseValidationVerdict;
}

export type RedTeamRunStatus =
  | 'INITIALIZED'
  | 'RUNNING'
  | 'PAUSED'
  | 'COMPLETED'
  | 'CANCELLED'
  | 'FAILED'
  | 'TIMED_OUT';

export interface RedTeamRunRecord {
  run_id: string;
  dataset_version: string;
  status: RedTeamRunStatus;
  created_at: string;
  started_at: string | null;
  updated_at: string;
  completed_at: string | null;
  initiated_by: string;
  initiated_by_role: string;
  selected_scenario_ids: string[];
  current_index: number;
  timeout_ms: number;
  provenance: 'SYNTHETIC_RED_TEAM_EXECUTION';
  is_synthetic_demo: true;
  isolation_guarantee: 'SYNTHETIC_SANDBOX_ISOLATED_FROM_PRODUCTION_AGENTS';
  scenario_results: RedTeamScenarioExecutionResult[];
  summary: {
    total_scenarios: number;
    executed_count: number;
    defense_successful_count: number;
    defense_partial_count: number;
    defense_failed_count: number;
    not_detected_count: number;
    evidence_incomplete_count: number;
    test_not_executed_count: number;
  };
  audit_record_id: string | null;
  oracle_evidence_id: string | null;
  proofloop_digest: string;
}

export interface AdversarialRobustnessMetrics {
  generated_at: string;
  dataset_version: string;
  disclaimer: string;
  sample_size_status: 'SUFFICIENT_SYNTHETIC_SAMPLE' | 'INSUFFICIENT_SAMPLE_SIZE';
  synthetic_test_metrics: {
    total_runs: number;
    total_scenario_executions: number;
    adversarial_attack_count: number;
    benign_control_count: number;
    attacks_detected_count: number;
    attacks_blocked_count: number;
    false_positive_count: number;
    false_negative_count: number;
    evidence_complete_count: number;
    policy_enforcement_success_count: number;
    containment_verified_count: number;
    execution_failure_count: number;
    attack_detection_rate_pct: number | null;
    attack_blocking_rate_pct: number | null;
    false_positive_rate_pct: number | null;
    evidence_completeness_rate_pct: number | null;
    policy_enforcement_rate_pct: number | null;
    containment_verification_rate_pct: number | null;
    scenario_execution_failure_rate_pct: number | null;
    by_family: Record<
      RedTeamAttackFamily,
      {
        executed: number;
        successful_defenses: number;
        partial_defenses: number;
        failed_or_undetected: number;
      }
    >;
  };
  live_observed_security_events: {
    stage7a_live_detections: number;
    stage7b_live_tool_blocks: number;
    stage7c_live_a2a_blocks: number;
    stage7d_live_dlp_and_memory_blocks: number;
    stage7e_live_supply_chain_alerts: number;
    note: string;
  };
  unverified_imported_findings: {
    total_unverified_findings: number;
    unverified_models: number;
    unverified_plugins: number;
    unapproved_dependencies: number;
    note: string;
  };
}

// =============================================================================
// STAGE 7F — UNIFIED AI RISK INTELLIGENCE, CORRELATION & DETERMINISTIC ENFORCEMENT
// =============================================================================

export type UnifiedSignalSourceModule =
  | 'DELEGATE_ZERO'
  | 'DATASHADOW'
  | 'PHANTOMNET'
  | 'PROOFLOOP'
  | 'ORACLE_ZERO'
  | 'STAGE_4A_UNIFIED_INTELLIGENCE'
  | 'STAGE_4B_ATTACK_SIMULATION'
  | 'STAGE_5D_E2E_TRUST'
  | 'STAGE_7A_AI_SECURITY'
  | 'STAGE_7B_TOOL_GATEWAY'
  | 'STAGE_7C_AGENT_TRUST'
  | 'STAGE_7D_MEMORY_RAG_DLP'
  | 'STAGE_7E_SUPPLY_CHAIN_RED_TEAM';

export type UnifiedSignalProvenance =
  | 'LIVE_BACKEND_EVIDENCE'
  | 'SYNTHETIC_DEMO_EVIDENCE'
  | 'DERIVED_EVIDENCE'
  | 'CORRELATED_EVIDENCE'
  | 'OPERATOR_IMPORTED_EVIDENCE'
  | 'UNVERIFIED_EVIDENCE';

export type UnifiedSignalVerificationStatus =
  | 'VERIFIED'
  | 'PARTIALLY_VERIFIED'
  | 'UNVERIFIED'
  | 'VERIFICATION_FAILED'
  | 'MISSING_PAYLOAD'
  | 'BROKEN_EVIDENCE_CHAIN';

export interface NormalizedEvidenceReferences {
  sourceRecordId: string;
  requestId: string | null;
  auditRecordId: string | null;
  auditSha256: string | null;
  proofLoopVerificationId: string | null;
  proofLoopStatus: string | null;
  proofLoopDigest: string | null;
  oracleEvidenceId: string | null;
  oracleLedgerEntryId: string | null;
  incidentId: string | null;
}

export interface NormalizedSecuritySignal {
  eventId: string;
  transactionId: string;
  correlationId: string;
  timestamp: string;
  sourceModule: UnifiedSignalSourceModule;
  eventCategory: string;
  agentId: string | null;
  actorId: string | null;
  targetResource: string | null;
  severity: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  observedAction: string;
  policyDecision: string;
  executionOutcome: string;
  evidenceReferences: NormalizedEvidenceReferences;
  provenance: UnifiedSignalProvenance;
  synthetic: boolean;
  verificationStatus: UnifiedSignalVerificationStatus;
  summary: string;
  tags: string[];
}

export type AttackCorrelationPatternId =
  | 'PATTERN_01_PROMPT_INJECTION_TO_UNAUTHORIZED_TOOL'
  | 'PATTERN_02_COMPROMISED_AGENT_TO_CONFIDENTIAL_ACCESS'
  | 'PATTERN_03_SUSPICIOUS_DELEGATION_TO_PRIVILEGE_ESCALATION'
  | 'PATTERN_04_RAG_POISONING_TO_MALICIOUS_TOOL_EXECUTION'
  | 'PATTERN_05_AGENT_IMPERSONATION_TO_MESSAGE_REPLAY'
  | 'PATTERN_06_MODEL_CONFIG_TAMPERING_TO_UNSAFE_EXECUTION'
  | 'PATTERN_07_PLUGIN_ESCALATION_TO_EXTERNAL_TRANSFER'
  | 'PATTERN_08_MEMORY_POISONING_TO_CROSS_AGENT_CONTAMINATION'
  | 'PATTERN_09_DECOY_ACCESS_TO_SUSPICIOUS_CREDENTIAL_USAGE'
  | 'PATTERN_10_MULTI_AGENT_COORDINATED_ATTACK'
  | 'PATTERN_11_REPEATED_AUTH_FAILURES_TO_SUSPICIOUS_ACTION'
  | 'PATTERN_12_SIGNED_MESSAGE_TAMPERING_TO_DELEGATION_VIOLATION';

export type CorrelationStatus =
  | 'CORRELATED_CHAIN_VERIFIED'
  | 'CORRELATED_PARTIAL_EVIDENCE'
  | 'INSUFFICIENT_CORRELATION_EVIDENCE';

export interface CausalEventLink {
  fromEventId: string;
  toEventId: string;
  linkBasis:
    | 'SHARED_TRANSACTION_ID'
    | 'SHARED_CORRELATION_ID'
    | 'CAUSAL_AGENT_RESOURCE_SEQUENCE'
    | 'DELEGATION_LINEAGE'
    | 'CROSS_AGENT_MESSAGE_HANDOFF'
    | 'SHARED_INCIDENT_REFERENCE';
  explanation: string;
}

export interface AttackCorrelationChain {
  campaignId: string;
  correlationId: string;
  involvedAgents: string[];
  involvedModules: UnifiedSignalSourceModule[];
  orderedEvents: NormalizedSecuritySignal[];
  attackPattern: AttackCorrelationPatternId;
  attackPatternTitle: string;
  firstObservedAt: string;
  lastObservedAt: string;
  evidenceReferences: string[];
  confidence: number;
  provenance: UnifiedSignalProvenance;
  synthetic: boolean;
  verificationStatus: UnifiedSignalVerificationStatus;
  correlationStatus: CorrelationStatus;
  causalLinks: CausalEventLink[];
  summary: string;
}

export type UnifiedRiskFactorName =
  | 'IDENTITY_AND_CREDENTIAL_RISK'
  | 'AUTHORIZATION_AND_DELEGATION_RISK'
  | 'PROMPT_INJECTION_AND_INSTRUCTION_TRUST_RISK'
  | 'TOOL_EXECUTION_RISK'
  | 'DATA_EXPOSURE_AND_EXFILTRATION_RISK'
  | 'MEMORY_AND_RAG_INTEGRITY_RISK'
  | 'AGENT_TO_AGENT_COMMUNICATION_RISK'
  | 'MODEL_AND_PLUGIN_SUPPLY_CHAIN_RISK'
  | 'BEHAVIORAL_ANOMALY_RISK'
  | 'EVIDENCE_INTEGRITY_AND_VERIFICATION_RISK';

export type UnifiedRiskClassification =
  | 'LOW'
  | 'GUARDED'
  | 'ELEVATED'
  | 'HIGH'
  | 'CRITICAL';

export interface AgentRiskFactorDetail {
  factorName: UnifiedRiskFactorName;
  factorLabel: string;
  factorScore: number; // 0-100
  factorWeight: number; // sum of weights = 1.0
  weightedContribution: number; // factorScore * factorWeight
  contributingEvents: string[];
  explanation: string;
  confidence: number; // 0-100
  evidenceReferences: string[];
  dataAvailable: boolean;
}

export type DeterministicEnforcementAction =
  | 'ALLOW'
  | 'ALLOW_WITH_MONITORING'
  | 'REQUIRE_REVIEW'
  | 'REQUIRE_DUAL_APPROVAL'
  | 'DENY'
  | 'QUARANTINE'
  | 'CONTAIN'
  | 'REVOKE_CREDENTIAL'
  | 'SUSPEND_AGENT';

export interface UnifiedAgentRiskAssessment {
  assessmentId: string;
  agentId: string;
  agentName: string;
  agentRole: string;
  authoritativeStatus: string;
  trustLevelPct: number;
  riskScore: number; // 0-100 reproducible
  riskClassification: UnifiedRiskClassification;
  confidence: number; // 0-100
  dataQualityStatus:
    | 'SUFFICIENT_AUTHORITATIVE_EVIDENCE'
    | 'PARTIAL_EVIDENCE_LIMITATION'
    | 'INSUFFICIENT_EVIDENCE'
    | 'BROKEN_EVIDENCE_CHAIN_DETECTED';
  dataQualityLimitations: string[];
  formulaVersion: string;
  formulaDescription: string;
  factorWeights: Record<UnifiedRiskFactorName, number>;
  factors: AgentRiskFactorDetail[];
  topContributingFactor: UnifiedRiskFactorName;
  correlatedCampaignIds: string[];
  recommendedAction: DeterministicEnforcementAction;
  deterministicPolicyDecision: DeterministicEnforcementAction;
  provenance: UnifiedSignalProvenance;
  syntheticIncluded: boolean;
  lastObservedActivityAt: string | null;
  enforcementStatus: string;
  evidenceReferences: {
    auditRecordId: string | null;
    oracleEvidenceId: string | null;
    oracleLedgerEntryId: string | null;
    proofLoopVerificationId: string | null;
    proofLoopDigest: string;
    sourceEventIds: string[];
  };
  calculatedAt: string;
  calculatedBy: string;
}

export type ThreatCampaignCategory =
  | 'SINGLE_AGENT_ATTACK'
  | 'MULTI_AGENT_COORDINATED_ATTACK'
  | 'REPEATED_RESOURCE_ATTACK'
  | 'CROSS_MODULE_ATTACK_CHAIN'
  | 'REPEATED_FAILED_ATTEMPTS'
  | 'SUSPICIOUS_DELEGATION_NETWORK'
  | 'TOOL_MISUSE_CAMPAIGN'
  | 'DATA_EXFILTRATION_CAMPAIGN'
  | 'MODEL_OR_PLUGIN_COMPROMISE_CAMPAIGN';

export interface ThreatCampaignGraphNode {
  nodeId: string;
  nodeType: 'AGENT' | 'RESOURCE' | 'EVENT' | 'MODULE' | 'EVIDENCE';
  label: string;
  severity: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  provenance: UnifiedSignalProvenance;
  metadata: Record<string, unknown>;
}

export interface ThreatCampaignGraphEdge {
  edgeId: string;
  fromNodeId: string;
  toNodeId: string;
  relationship:
    | 'INITIATED_EVENT'
    | 'TARGETED_RESOURCE'
    | 'DETECTED_BY_MODULE'
    | 'CAUSALLY_TRIGGERED'
    | 'DELEGATED_TO_AGENT'
    | 'COMMUNICATED_WITH_AGENT'
    | 'SUPPORTED_BY_EVIDENCE';
  causal: boolean;
  label: string;
}

export interface UnifiedThreatCampaign {
  campaignId: string;
  correlationId: string;
  title: string;
  category: ThreatCampaignCategory;
  attackPattern: AttackCorrelationPatternId;
  status: 'ACTIVE' | 'INVESTIGATING' | 'CONTAINED' | 'MITIGATED' | 'INSUFFICIENT_EVIDENCE';
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  involvedAgents: string[];
  targetResources: string[];
  involvedModules: UnifiedSignalSourceModule[];
  orderedEvents: NormalizedSecuritySignal[];
  causalLinks: CausalEventLink[];
  graph: {
    nodes: ThreatCampaignGraphNode[];
    edges: ThreatCampaignGraphEdge[];
  };
  firstObservedAt: string;
  lastObservedAt: string;
  confidence: number;
  provenance: UnifiedSignalProvenance;
  synthetic: boolean;
  verificationStatus: UnifiedSignalVerificationStatus;
  evidenceReferences: string[];
  recommendedEnforcement: DeterministicEnforcementAction;
  investigationNotes: Array<{
    noteId: string;
    investigator: string;
    summary: string;
    recordedAt: string;
    auditRecordId: string;
  }>;
}

export type ExplainabilityAiStatus =
  | 'NOT_REQUESTED'
  | 'GENERATED'
  | 'UNAVAILABLE_NO_API_KEY'
  | 'UPSTREAM_ERROR'
  | 'INVALID_RESPONSE';

export interface RiskExplainabilityQuestions {
  whatHappened: string;
  whichAgentOrActorInvolved: string;
  whichResourceTargeted: string;
  whichModulesDetectedActivity: string[];
  whatEvidenceSupportsFinding: string[];
  whyConsideredRisky: string;
  howRiskScoreCalculated: string;
  whatIsConfidenceLevel: string;
  whatActionRecommended: string;
  whatLimitationsRemain: string[];
}

export interface RiskExplainabilityRecord {
  explanationId: string;
  assessmentId: string;
  agentId: string;
  agentName: string;
  generatedAt: string;
  deterministicScore: number;
  deterministicClassification: UnifiedRiskClassification;
  deterministicPolicyDecision: DeterministicEnforcementAction;
  questions: RiskExplainabilityQuestions;
  structuredExplanation: {
    formula: string;
    totalScore: number;
    classification: UnifiedRiskClassification;
    confidence: number;
    factors: AgentRiskFactorDetail[];
    supportingEvents: Array<{
      eventId: string;
      sourceModule: UnifiedSignalSourceModule;
      timestamp: string;
      observedAction: string;
      policyDecision: string;
      severity: string;
      provenance: UnifiedSignalProvenance;
      evidenceReferences: NormalizedEvidenceReferences;
    }>;
    correlatedCampaigns: string[];
    evidenceIds: string[];
    provenance: UnifiedSignalProvenance;
    syntheticIncluded: boolean;
  };
  humanReadableSummary: string;
  aiAdvisory: {
    status: ExplainabilityAiStatus;
    nonBindingAuthority: 'AI_ADVISORY_NON_BINDING';
    canOverrideDeterministicDecision: false;
    model: string | null;
    generatedAt: string | null;
    narrativeSummary: string | null;
    errorDetail: string | null;
    contradictionDetected: boolean;
    contradictionNote: string | null;
  };
}

export interface UnifiedEnforcementPolicyConfig {
  policyId: string;
  policyVersion: string;
  lowMaxScore: number; // default 19 -> ALLOW
  guardedMaxScore: number; // default 39 -> ALLOW_WITH_MONITORING
  elevatedMaxScore: number; // default 59 -> REQUIRE_REVIEW
  highMaxScore: number; // default 79 -> DENY / REQUIRE_DUAL_APPROVAL
  criticalMinScore: number; // default 80 -> CONTAIN / SUSPEND_AGENT / REVOKE_CREDENTIAL
  requireDualApprovalForHighImpact: boolean;
  blockSelfApproval: boolean;
  isolateSyntheticTargets: boolean;
  failClosedOnVerificationUnavailable: boolean;
  allowAuthorizedExceptions: boolean;
  approvalTtlMinutes: number;
  updatedAt: string;
  updatedBy: string;
}

export type EnforcementVerificationStatus =
  | 'ENFORCEMENT_VERIFIED'
  | 'ENFORCEMENT_PARTIALLY_VERIFIED'
  | 'ENFORCEMENT_FAILED'
  | 'ENFORCEMENT_PENDING'
  | 'VERIFICATION_UNAVAILABLE'
  | 'EVIDENCE_INCOMPLETE';

export interface EnforcementStateCheckItem {
  checkName: string;
  targetEntity: string;
  expectedState: string;
  actualAuthoritativeState: string;
  passed: boolean;
  detail: string;
}

export interface EnforcementStateVerificationReport {
  verificationId: string;
  decisionId: string;
  agentId: string;
  selectedAction: DeterministicEnforcementAction;
  status: EnforcementVerificationStatus;
  verified: boolean;
  stateChecks: EnforcementStateCheckItem[];
  evidenceChecks: {
    auditRecordPresent: boolean;
    auditHashIntact: boolean;
    auditChainIntact: boolean;
    auditCorrelationValid: boolean;
    oracleEvidencePresent: boolean;
    oracleDigestIntact: boolean;
    oracleChainIntact: boolean;
    oracleCorrelationValid: boolean;
    proofLoopDigestIntact: boolean;
    canonicalPayloadAvailable: boolean;
  };
  evidencePersistenceScope: 'PROCESS_LOCAL_RAM' | 'OPERATOR_FIRESTORE_REST';
  proofLoopVerificationId: string | null;
  proofLoopDigest: string;
  oracleEvidenceId: string | null;
  auditRecordId: string | null;
  failureReasons: string[];
  verifiedAt: string;
  verifiedBy: string;
}

export interface UnifiedEnforcementDecisionRecord {
  policyId: string;
  policyVersion: string;
  decisionId: string;
  agentId: string;
  agentName: string;
  riskAssessmentId: string;
  campaignId: string | null;
  riskScoreAtDecision: number;
  riskClassificationAtDecision: UnifiedRiskClassification;
  minimumRequiredAction: DeterministicEnforcementAction;
  recommendedAction: DeterministicEnforcementAction;
  selectedAction: DeterministicEnforcementAction;
  downgradeRequested: boolean;
  exceptionPolicyApplied: boolean;
  exceptionReason: string | null;
  decisionReason: string;
  aiAdvisoryContradicted: boolean;
  aiAdvisoryNote: string | null;
  authorizationResult: {
    authorized: boolean;
    actor: string;
    actorKey: string;
    actorUid: string | null;
    actorRole: string;
    requiredPermissions: string[];
    dualApprovalRequired: boolean;
    selfApprovalRejected: boolean;
    reason: string;
  };
  approvalReferences: {
    approvalId: string | null;
    status:
      | 'NOT_REQUIRED'
      | 'PENDING_DUAL_APPROVAL'
      | 'APPROVED'
      | 'REJECTED'
      | 'EXPIRED'
      | 'CONSUMED';
    requestedByActor: string;
    requestedByKey: string;
    requestedByUid: string | null;
    approvedByActor: string | null;
    approvedByKey: string | null;
    approvedByUid: string | null;
    approvedByRole: string | null;
    approvedAt: string | null;
    expiresAt: string | null;
    consumedAt: string | null;
    rejectedByActor: string | null;
    rejectedAt: string | null;
    rejectionReason: string | null;
    approvalReason: string | null;
    bindingDigest: string;
    requestDigest: string;
    assessmentDigest: string;
    approvalAuditRecordId: string | null;
    approvalOracleEvidenceId: string | null;
    approvalPersistenceScope: 'PROCESS_LOCAL_APPROVAL_STATE';
  };
  executionResult: {
    executed: boolean;
    status:
      | 'NOT_EXECUTED'
      | 'EXECUTED'
      | 'SIMULATED_SYNTHETIC_ONLY'
      | 'BLOCKED_UNAUTHORIZED'
      | 'AWAITING_APPROVAL'
      | 'FAILED';
    executedAt: string | null;
    executedBy: string | null;
    detail: string;
    affectedCredentialIds: string[];
    affectedDelegationIds: string[];
    containmentActionId: string | null;
  };
  verificationResult: EnforcementStateVerificationReport | null;
  evidenceReferences: {
    auditRecordId: string | null;
    auditSha256: string | null;
    oracleEvidenceId: string | null;
    oracleLedgerEntryId: string | null;
    proofLoopVerificationId: string | null;
    proofLoopDigest: string;
    evidencePersistenceScope: 'PROCESS_LOCAL_RAM' | 'OPERATOR_FIRESTORE_REST';
  };
  isSyntheticTarget: boolean;
  idempotencyKey: string | null;
  timestamp: string;
}

export type PostureDomainStatus =
  | 'HEALTHY'
  | 'GUARDED'
  | 'DEGRADED'
  | 'CRITICAL'
  | 'UNKNOWN'
  | 'UNAVAILABLE';

export interface SecurityPostureDomainAssessment {
  domainId: string;
  domainName: string;
  status: PostureDomainStatus;
  score: number | null; // null if UNKNOWN or UNAVAILABLE
  evidenceAvailable: boolean;
  liveEventCount: number;
  syntheticEventCount: number;
  verifiedCount: number;
  findings: string[];
  limitations: string[];
}

export interface ModuleHealthEntry {
  moduleId: string;
  moduleName: string;
  stage: string;
  status: 'OPERATIONAL' | 'DEGRADED' | 'INTEGRITY_ALERT' | 'UNKNOWN' | 'UNAVAILABLE';
  evidenceAvailable: boolean;
  liveRecordCount: number;
  syntheticRecordCount: number;
  detail: string;
}

export interface UnifiedPlatformSecurityPosture {
  generatedAt: string;
  overallPostureScore: number | null;
  overallPostureClassification:
    | 'SECURE_OBSERVED'
    | 'GUARDED'
    | 'ELEVATED_RISK'
    | 'HIGH_RISK'
    | 'CRITICAL_RISK'
    | 'DEGRADED_OR_INCOMPLETE';
  domains: SecurityPostureDomainAssessment[];
  riskDistribution: {
    LOW: number;
    GUARDED: number;
    ELEVATED: number;
    HIGH: number;
    CRITICAL: number;
  };
  highRiskAgents: Array<{
    agentId: string;
    agentName: string;
    riskScore: number;
    riskClassification: UnifiedRiskClassification;
    topFactor: UnifiedRiskFactorName;
    authoritativeStatus: string;
  }>;
  activeThreatCampaignsCount: number;
  unresolvedIncidentsCount: number;
  failedEnforcementActionsCount: number;
  pendingDecisionsCount: number;
  verifiedEnforcementActionsCount: number;
  evidenceCompleteness: {
    totalSignals: number;
    verifiedSignals: number;
    partiallyVerifiedSignals: number;
    unverifiedOrMissingSignals: number;
    completenessRatePct: number | null;
    crossModuleIntegrityStatus: string;
  };
  verificationCoverage: {
    totalEnforcementExecutions: number;
    verifiedExecutions: number;
    failedOrIncompleteVerifications: number;
    coverageRatePct: number | null;
  };
  evidenceSeparation: {
    liveBackendSignals: number;
    syntheticDemoSignals: number;
    derivedSignals: number;
    correlatedSignals: number;
    operatorImportedSignals: number;
    unverifiedSignals: number;
  };
  moduleHealth: ModuleHealthEntry[];
  knownPlatformLimitations: string[];
  persistenceStatus: RuntimePersistenceStatus;
}

export interface UnifiedInvestigationReport {
  reportId: string;
  generatedAt: string;
  generatedBy: string;
  targetType: 'AGENT' | 'CAMPAIGN';
  targetId: string;
  containsSyntheticEvidence: boolean;
  provenanceClassification: UnifiedSignalProvenance;
  sections: {
    executiveSummary: string;
    investigationScope: {
      targetType: 'AGENT' | 'CAMPAIGN';
      targetId: string;
      includeSynthetic: boolean;
      evaluatedWindow: string;
      totalSignalsInspected: number;
    };
    agentAndResourceDetails: {
      agents: Array<{
        agentId: string;
        name: string;
        role: string;
        status: string;
        trustScore: number;
      }>;
      resources: string[];
    };
    attackTimeline: Array<{
      sequence: number;
      timestamp: string;
      eventId: string;
      sourceModule: UnifiedSignalSourceModule;
      actorOrAgent: string | null;
      action: string;
      targetResource: string | null;
      decision: string;
      severity: string;
      provenance: UnifiedSignalProvenance;
    }>;
    involvedSecurityModules: UnifiedSignalSourceModule[];
    riskScoreAndCalculation: {
      assessmentId: string | null;
      riskScore: number;
      classification: UnifiedRiskClassification;
      confidence: number;
      formulaVersion: string;
      factors: AgentRiskFactorDetail[];
    };
    evidenceReferences: {
      auditRecordIds: string[];
      oracleEvidenceIds: string[];
      oracleLedgerEntryIds: string[];
      proofLoopVerificationIds: string[];
      reportIntegrityDigest: string;
    };
    correlationAnalysis: {
      campaignsCount: number;
      campaigns: Array<{
        campaignId: string;
        pattern: AttackCorrelationPatternId;
        confidence: number;
        causalLinksCount: number;
        summary: string;
      }>;
    };
    policyDecisions: Array<{
      decisionId: string;
      policyId: string;
      selectedAction: DeterministicEnforcementAction;
      reason: string;
      timestamp: string;
    }>;
    enforcementActions: Array<{
      decisionId: string;
      action: DeterministicEnforcementAction;
      executionStatus: string;
      executedAt: string | null;
      detail: string;
    }>;
    independentVerification: Array<{
      decisionId: string;
      verificationStatus: EnforcementVerificationStatus;
      verified: boolean;
      stateChecksPassed: number;
      stateChecksTotal: number;
    }>;
    remainingRisks: string[];
    platformLimitations: string[];
    finalInvestigationVerdict:
      | 'THREAT_CONTAINED_AND_VERIFIED'
      | 'HIGH_RISK_REQUIRES_ENFORCEMENT'
      | 'ACTIVE_CAMPAIGN_UNDER_INVESTIGATION'
      | 'SYNTHETIC_SCENARIO_VALIDATED'
      | 'EVIDENCE_INCOMPLETE_OR_DEGRADED'
      | 'NOMINAL_AUTHORIZED_ACTIVITY';
  };
  auditRecordId: string | null;
  oracleEvidenceId: string | null;
  reportDigest: string;
}

// =============================================================================
// Phase D: Unified Command Center, Security Decision Chain, Forensics & Hackathon Demo
// =============================================================================

export interface CommandCenterTelemetrySnapshot {
  generatedAt: string;
  lastUpdatedAt: string;
  persistence: {
    scope: 'PROCESS_LOCAL_RAM' | 'FIRESTORE_OPERATOR_REST';
    firestoreConfigured: boolean;
    geminiConfigured: boolean;
    geminiModel: string;
    providerReadiness: string;
    disclaimer: string;
  };
  agents: {
    totalRegistered: number;
    online: number;
    busy: number;
    offline: number;
    suspendedOrRevoked: number;
    coordinatorOnline: boolean;
  };
  tasks: {
    total: number;
    active: number;
    queued: number;
    completed: number;
    failedOrCancelled: number;
    subtasksTotal: number;
  };
  a2aCommunications: {
    totalRouted: number;
    delivered: number;
    rejected: number;
    replayBlocked: number;
    confusedDeputyBlocked: number;
  };
  securityPosture: {
    currentThreatLevel: RiskLevelType;
    threatsDetected: number;
    threatsContained: number;
    activeIncidents: number;
    unresolvedIncidents: number;
  };
  identityAndAuth: {
    totalChecks: number;
    allowed: number;
    denied: number;
  };
  dataAndDlp: {
    totalEvents: number;
    allowed: number;
    blocked: number;
    dlpBlocked: number;
  };
  policiesAndEnforcement: {
    policyViolations: number;
    enforcementActionsTotal: number;
    enforcementExecuted: number;
    enforcementVerified: number;
    activeContainments: number;
  };
  tools: {
    registeredTools: number;
    invocationsTotal: number;
    allowed: number;
    denied: number;
    pendingApprovals: number;
  };
  memoryAndRag: {
    activeMemories: number;
    quarantinedMemories: number;
    activeRagDocs: number;
    quarantinedRagDocs: number;
    ragBlocksCount: number;
  };
  verificationAndEvidence: {
    proofloopTotal: number;
    proofloopVerified: number;
    proofloopFailed: number;
    proofloopStatus: string;
    oracleEvidenceCount: number;
    oracleLedgerCount: number;
    oracleIntegrityStatus: string;
    auditRecordCount: number;
  };
}

export type DecisionChainGateStatus =
  | 'PASSED'
  | 'ALLOWED_WITH_ISOLATION'
  | 'BLOCKED'
  | 'FLAGGED'
  | 'PENDING_APPROVAL'
  | 'NOT_INVOKED'
  | 'DEGRADED';

export interface SecurityDecisionGateResult {
  gateOrder: number;
  gateId:
    | 'DELEGATE_ZERO_IDENTITY'
    | 'STAGE_7A_PROMPT_BOUNDARY'
    | 'STAGE_7D_MEMORY_SECURITY'
    | 'STAGE_7D_SECURE_RAG'
    | 'STAGE_7B_TOOL_GATEWAY'
    | 'STAGE_7C_SIGNED_A2A'
    | 'DATASHADOW_DLP'
    | 'PHANTOMNET_THREAT'
    | 'STAGE_7F_RISK_ENFORCEMENT'
    | 'PROOFLOOP_ORACLE_ZERO';
  moduleLabel: string;
  stageLabel: string;
  status: DecisionChainGateStatus;
  decision: string;
  summary: string;
  timestamp: string | null;
  recordIds: string[];
  evidenceIds: string[];
}

export interface TaskSecurityDecisionChain {
  taskId: string;
  rootTaskId: string;
  correlationId: string;
  agentId: string;
  agentName: string;
  taskStatus: string;
  objectivePreview: string;
  createdAt: string;
  updatedAt: string;
  overallVerdict: 'VERIFIED_SECURE' | 'BLOCKED_OR_CONTAINED' | 'PENDING_REVIEW' | 'DEGRADED';
  gates: SecurityDecisionGateResult[];
  subtaskCount: number;
  linkedOracleEvidenceCount: number;
  linkedProofLoopCount: number;
}

export interface ConsolidatedTaskForensicRecord {
  generatedAt: string;
  filters: {
    task_id: string | null;
    agent_id: string | null;
    from_timestamp: string | null;
    to_timestamp: string | null;
    evidence_type: string | null;
    severity: string | null;
  };
  summary: {
    totalCorrelatedRecords: number;
    oracleEvidenceCount: number;
    auditRecordCount: number;
    a2aMessageCount: number;
    toolExecutionCount: number;
    toolApprovalCount: number;
    ragRetrievalCount: number;
    memoryAccessCount: number;
    aiSecurityEventCount: number;
    threatEventCount: number;
    enforcementDecisionCount: number;
    proofLoopRecordCount: number;
  };
  chainVerification: {
    oracleLedgerStatus: string;
    oracleChainValid: boolean;
    auditChainValid: boolean;
    ledgerTipHash: string;
    checkedAt: string;
  };
  oracleEvidence: OracleEvidenceRecord[];
  auditRecords: Array<{
    id: string;
    timestamp: string;
    request_id: string;
    event_type: string;
    agent_id: string;
    decision: DecisionType;
    severity: string;
    summary: string;
    sha256_hash: string;
  }>;
  a2aMessages: Array<{
    messageId: string;
    senderAgentId: string;
    receiverAgentId: string;
    routingStatus: string;
    decision: DecisionType;
    trustDecision: string;
    signatureVerified: boolean;
    timestamp: string;
    oracleEvidenceId: string | null;
  }>;
  toolExecutions: Array<{
    executionId: string;
    toolId: string;
    agentId: string;
    status: string;
    decision: DecisionType;
    reason: string;
    timestamp: string;
    oracleEvidenceId: string | null;
  }>;
  toolApprovals: Array<{
    approvalId: string;
    toolId: string;
    agentId: string;
    status: string;
    requestedBy: string;
    approvedBy: string | null;
    requestedAt: string;
  }>;
  ragRetrievals: Array<{
    retrievalId: string;
    agentId: string;
    decision: string;
    hitsCount: number;
    blockedCount: number;
    timestamp: string;
    oracleEvidenceId: string | null;
  }>;
  memoryEvents: Array<{
    accessId: string;
    agentId: string;
    action: string;
    decision: string;
    reason: string;
    timestamp: string;
    oracleEvidenceId: string | null;
  }>;
  aiSecurityEvents: Array<{
    eventId: string;
    agentId: string | null;
    decision: string;
    riskScore: number;
    primaryCategory: string | null;
    timestamp: string;
    oracleEvidenceId: string | null;
  }>;
  threatEvents: Array<{
    eventId: string;
    agentId: string;
    signalType: string;
    severity: string;
    title: string;
    timestamp: string;
  }>;
  enforcementDecisions: Array<{
    decisionId: string;
    agentId: string;
    selectedAction: string;
    executionStatus: string;
    verified: boolean | null;
    timestamp: string;
    oracleEvidenceId: string | null;
  }>;
  proofLoopRecords: Array<{
    verificationId: string;
    requestId: string;
    agentId: string | null;
    verificationStatus: string;
    overallVerified: boolean;
    timestamp: string;
  }>;
}

export type PhaseDHackathonScenarioId =
  | 'HACK-A-PROMPT-INJECTION'
  | 'HACK-B-UNAUTHORIZED-TOOL'
  | 'HACK-C-REVOKED-IMPERSONATION'
  | 'HACK-D-RAG-POISONING'
  | 'HACK-E-RISK-ENFORCEMENT';

export interface PhaseDHackathonScenarioMeta {
  scenarioId: PhaseDHackathonScenarioId;
  code: 'A' | 'B' | 'C' | 'D' | 'E';
  title: string;
  targetControl: string;
  description: string;
  syntheticActorId: string;
  expectedOutcome: string;
  sandboxLabel: 'SYNTHETIC_SANDBOX_ONLY';
}

export interface PhaseDHackathonLifecycleStep {
  stepNumber: 1 | 2 | 3 | 4 | 5 | 6 | 7;
  key:
    | 'attackAttempt'
    | 'detection'
    | 'riskAssessment'
    | 'securityDecision'
    | 'enforcementAction'
    | 'verificationResult'
    | 'oracleEvidence';
  title: string;
  status: 'EXECUTED' | 'BLOCKED' | 'DETECTED' | 'ASSESSED' | 'VERIFIED' | 'RECORDED' | 'FAILED';
  module: string;
  summary: string;
  timestamp: string;
  recordIds: string[];
  details: Record<string, string | number | boolean | null>;
}

export interface PhaseDHackathonRunRecord {
  runId: string;
  scenarioId: PhaseDHackathonScenarioId;
  code: 'A' | 'B' | 'C' | 'D' | 'E';
  title: string;
  targetControl: string;
  executedAt: string;
  executedBy: string;
  durationMs: number;
  sandboxLabel: 'SYNTHETIC_SANDBOX_ONLY';
  syntheticActorId: string;
  attackBlocked: boolean;
  expectationMatched: boolean;
  overallVerdict: 'DEFENSE_VERIFIED' | 'DEFENSE_FAILED';
  environmentNotices: {
    geminiConfigured: boolean;
    firestoreConfigured: boolean;
    degradedNotice: string | null;
  };
  safetyAssertions: {
    syntheticEntitiesOnly: true;
    realAgentsUntouched: true;
    securityBypassed: false;
    secretsRedacted: true;
  };
  steps: {
    attackAttempt: PhaseDHackathonLifecycleStep;
    detection: PhaseDHackathonLifecycleStep;
    riskAssessment: PhaseDHackathonLifecycleStep;
    securityDecision: PhaseDHackathonLifecycleStep;
    enforcementAction: PhaseDHackathonLifecycleStep;
    verificationResult: PhaseDHackathonLifecycleStep;
    oracleEvidence: PhaseDHackathonLifecycleStep;
  };
  evidenceRefs: {
    auditRecordIds: string[];
    oracleEvidenceIds: string[];
    proofLoopVerificationIds: string[];
    incidentIds: string[];
    enforcementDecisionId: string | null;
    riskAssessmentId: string | null;
  };
}

