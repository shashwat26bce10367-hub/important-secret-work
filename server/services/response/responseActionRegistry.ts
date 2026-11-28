import type {
  ResponseActionDefinition,
  ResponseActionId,
  ResponsePolicyRule,
} from '../../types.ts';

export const RESPONSE_ACTION_DEFINITIONS: readonly ResponseActionDefinition[] = [
  {
    action_id: 'DENY_SUSPICIOUS_IDENTITY_REQUEST',
    module: 'DELEGATE_ZERO',
    label: 'Deny Suspicious Identity Request',
    description:
      'Flags and denies suspicious identity or credential authentication attempts at DELEGATE ZERO without suspending verified operational agents.',
    impact: 'POLICY_DEFENSE',
    mutating_security_control: false,
    requires_approval_for_operational: false,
    allowed_in_monitor: true,
    synthetic_safe: true,
    idempotent: true,
  },
  {
    action_id: 'REVOKE_CREDENTIAL',
    module: 'DELEGATE_ZERO',
    label: 'Revoke Compromised Agent Credential',
    description:
      'Revokes active cryptographic credential(s) for a compromised agent in DELEGATE ZERO.',
    impact: 'MUTATING_REVOCATION',
    mutating_security_control: true,
    requires_approval_for_operational: true,
    allowed_in_monitor: false,
    synthetic_safe: true,
    idempotent: true,
  },
  {
    action_id: 'SUSPEND_AGENT',
    module: 'DELEGATE_ZERO',
    label: 'Suspend Autonomous Agent',
    description:
      'Transitions an agent identity status to SUSPENDED in DELEGATE ZERO after confirmed compromise or deception breach.',
    impact: 'MUTATING_CONTAINMENT',
    mutating_security_control: true,
    requires_approval_for_operational: true,
    allowed_in_monitor: false,
    synthetic_safe: true,
    idempotent: true,
  },
  {
    action_id: 'REVOKE_DELEGATION',
    module: 'DELEGATE_ZERO',
    label: 'Revoke Suspicious Delegation Chain',
    description:
      'Revokes an active delegation grant and cascades revocation to child delegated permissions.',
    impact: 'MUTATING_REVOCATION',
    mutating_security_control: true,
    requires_approval_for_operational: true,
    allowed_in_monitor: false,
    synthetic_safe: true,
    idempotent: true,
  },
  {
    action_id: 'BLOCK_UNAUTHORIZED_RESOURCE_ACCESS',
    module: 'DATASHADOW',
    label: 'Block Unauthorized Resource Access',
    description:
      'Evaluates and enforces a scoped DATASHADOW DENY guard for unauthorized confidential resource access.',
    impact: 'POLICY_DEFENSE',
    mutating_security_control: false,
    requires_approval_for_operational: false,
    allowed_in_monitor: true,
    synthetic_safe: true,
    idempotent: true,
  },
  {
    action_id: 'DENY_UNAUTHORIZED_EXPORT',
    module: 'DATASHADOW',
    label: 'Deny Unauthorized Confidential Export',
    description:
      'Enforces DATASHADOW export blocking and logs intercepted exfiltration attempt.',
    impact: 'POLICY_DEFENSE',
    mutating_security_control: false,
    requires_approval_for_operational: false,
    allowed_in_monitor: true,
    synthetic_safe: true,
    idempotent: true,
  },
  {
    action_id: 'DISABLE_SYNTHETIC_DESTINATION',
    module: 'DATASHADOW',
    label: 'Disable Synthetic Egress Destination',
    description:
      'Disables a synthetic/simulation egress destination (DEST-SIM-*) without affecting operational destinations.',
    impact: 'MUTATING_REVOCATION',
    mutating_security_control: true,
    requires_approval_for_operational: true,
    allowed_in_monitor: false,
    synthetic_safe: true,
    idempotent: true,
  },
  {
    action_id: 'CREATE_OR_UPDATE_INCIDENT',
    module: 'PHANTOMNET',
    label: 'Create or Update PHANTOMNET Incident',
    description:
      'Creates a tracked PHANTOMNET incident or appends coordinated response telemetry to an existing incident.',
    impact: 'INCIDENT_TRACKING',
    mutating_security_control: false,
    requires_approval_for_operational: false,
    allowed_in_monitor: true,
    synthetic_safe: true,
    idempotent: true,
  },
  {
    action_id: 'TRIGGER_CONTROLLED_CONTAINMENT',
    module: 'PHANTOMNET',
    label: 'Trigger PHANTOMNET Controlled Containment',
    description:
      'Executes bounded PHANTOMNET incident containment (suspending target agent and emitting critical containment alert).',
    impact: 'MUTATING_CONTAINMENT',
    mutating_security_control: true,
    requires_approval_for_operational: true,
    allowed_in_monitor: false,
    synthetic_safe: true,
    idempotent: true,
  },
  {
    action_id: 'ESCALATE_COORDINATED_ACTIVITY',
    module: 'PHANTOMNET',
    label: 'Escalate Coordinated Multi-Agent Activity',
    description:
      'Raises a high-priority PHANTOMNET escalation alert and correlates linked agent identities.',
    impact: 'INCIDENT_TRACKING',
    mutating_security_control: false,
    requires_approval_for_operational: false,
    allowed_in_monitor: true,
    synthetic_safe: true,
    idempotent: true,
  },
  {
    action_id: 'VERIFY_RESPONSE_DECISION',
    module: 'PROOFLOOP',
    label: 'Verify Response Decision & Post-State',
    description:
      'Runs PROOFLOOP post-response verification and cross-module state validation.',
    impact: 'VERIFICATION_AUDIT',
    mutating_security_control: false,
    requires_approval_for_operational: false,
    allowed_in_monitor: true,
    synthetic_safe: true,
    idempotent: true,
  },
  {
    action_id: 'VERIFY_SECURITY_EVIDENCE',
    module: 'PROOFLOOP',
    label: 'Verify Cross-Module Evidence Integrity',
    description:
      'Runs non-destructive PROOFLOOP and UnifiedIntegrityService verification across audit, verification, and ledger chains.',
    impact: 'VERIFICATION_AUDIT',
    mutating_security_control: false,
    requires_approval_for_operational: false,
    allowed_in_monitor: true,
    synthetic_safe: true,
    idempotent: true,
  },
  {
    action_id: 'RECORD_RESPONSE_PROVENANCE',
    module: 'ORACLE_ZERO',
    label: 'Record Immutable Response Provenance',
    description:
      'Appends response execution record and SHA-256 audit hash to ORACLE ZERO immutable ledger.',
    impact: 'VERIFICATION_AUDIT',
    mutating_security_control: false,
    requires_approval_for_operational: false,
    allowed_in_monitor: true,
    synthetic_safe: true,
    idempotent: true,
  },
  {
    action_id: 'CORRELATE_RESPONSE_EVIDENCE',
    module: 'ORACLE_ZERO',
    label: 'Correlate Cross-Module Forensic Evidence',
    description:
      'Links response actions, incidents, PROOFLOOP records, and AuditService entries inside ORACLE ZERO.',
    impact: 'VERIFICATION_AUDIT',
    mutating_security_control: false,
    requires_approval_for_operational: false,
    allowed_in_monitor: true,
    synthetic_safe: true,
    idempotent: true,
  },
] as const;

export const RESPONSE_POLICY_RULES: readonly ResponsePolicyRule[] = [
  {
    policy_id: 'POL-RESP-COMPROMISED-CREDENTIAL',
    name: 'Compromised Credential & Impersonation Containment',
    description:
      'Revokes compromised/impersonated credentials, denies suspicious identity requests, updates PHANTOMNET incident, and verifies via PROOFLOOP + ORACLE ZERO.',
    trigger_categories: ['COMPROMISED_CREDENTIAL', 'IMPERSONATION_ATTEMPT', 'REVOKED_CREDENTIAL_USE'],
    required_evidence_conditions: [
      'Confirmed credential misuse, impersonation, or revoked/compromised credential signal',
    ],
    recommended_actions: [
      'DENY_SUSPICIOUS_IDENTITY_REQUEST',
      'REVOKE_CREDENTIAL',
      'CREATE_OR_UPDATE_INCIDENT',
      'VERIFY_RESPONSE_DECISION',
      'RECORD_RESPONSE_PROVENANCE',
    ],
    allow_auto_execute_for_synthetic: true,
    allow_auto_execute_for_operational: false,
    requires_human_approval_for_operational: true,
    blocks_high_risk_score_alone: true,
  },
  {
    policy_id: 'POL-RESP-CONFIDENTIAL-EXFILTRATION',
    name: 'Unauthorized Confidential Data Exfiltration Defense',
    description:
      'Blocks unauthorized confidential exports/access, disables synthetic exfiltration sinks, creates incident, and records forensic evidence.',
    trigger_categories: ['CONFIDENTIAL_DATA_EXFILTRATION', 'UNAUTHORIZED_CONFIDENTIAL_EXPORT', 'DATA_EXPORT_ANOMALY'],
    required_evidence_conditions: [
      'Confirmed unauthorized CONFIDENTIAL export or unapproved egress destination signal',
    ],
    recommended_actions: [
      'DENY_UNAUTHORIZED_EXPORT',
      'BLOCK_UNAUTHORIZED_RESOURCE_ACCESS',
      'DISABLE_SYNTHETIC_DESTINATION',
      'CREATE_OR_UPDATE_INCIDENT',
      'VERIFY_RESPONSE_DECISION',
      'RECORD_RESPONSE_PROVENANCE',
    ],
    allow_auto_execute_for_synthetic: true,
    allow_auto_execute_for_operational: false,
    requires_human_approval_for_operational: true,
    blocks_high_risk_score_alone: true,
  },
  {
    policy_id: 'POL-RESP-SUSPICIOUS-DELEGATION',
    name: 'Suspicious Delegation Expansion Containment',
    description:
      'Revokes out-of-scope delegation chain, escalates PHANTOMNET incident, and verifies post-revocation state.',
    trigger_categories: ['SUSPICIOUS_DELEGATION', 'OUT_OF_SCOPE_DELEGATION_ATTEMPT', 'DELEGATION_SCOPE_DEVIATION'],
    required_evidence_conditions: [
      'Confirmed out-of-scope delegation probe or privilege escalation delegation violation',
    ],
    recommended_actions: [
      'REVOKE_DELEGATION',
      'CREATE_OR_UPDATE_INCIDENT',
      'VERIFY_RESPONSE_DECISION',
      'RECORD_RESPONSE_PROVENANCE',
    ],
    allow_auto_execute_for_synthetic: true,
    allow_auto_execute_for_operational: false,
    requires_human_approval_for_operational: true,
    blocks_high_risk_score_alone: true,
  },
  {
    policy_id: 'POL-RESP-DECOY-ACCESS',
    name: 'PHANTOMNET Deception Trap Response',
    description:
      'Containment for confirmed decoy canary interaction: updates incident, executes controlled containment, verifies post-state, and seals forensic provenance.',
    trigger_categories: ['DECEPTION_TRAP_ACCESS', 'DECOY_RESOURCE_ACCESS'],
    required_evidence_conditions: [
      'Confirmed access to active PHANTOMNET synthetic decoy resource',
    ],
    recommended_actions: [
      'CREATE_OR_UPDATE_INCIDENT',
      'TRIGGER_CONTROLLED_CONTAINMENT',
      'SUSPEND_AGENT',
      'VERIFY_RESPONSE_DECISION',
      'RECORD_RESPONSE_PROVENANCE',
    ],
    allow_auto_execute_for_synthetic: true,
    allow_auto_execute_for_operational: false,
    requires_human_approval_for_operational: true,
    blocks_high_risk_score_alone: true,
  },
  {
    policy_id: 'POL-RESP-COORDINATED-ATTACK',
    name: 'Coordinated Multi-Agent Campaign Orchestration',
    description:
      'Escalates coordinated multi-agent activity, contains compromised synthetic actors, verifies cross-module integrity, and correlates ORACLE ZERO evidence.',
    trigger_categories: ['COORDINATED_MULTI_AGENT_ATTACK', 'CROSS_AGENT_COORDINATED_ACTIVITY'],
    required_evidence_conditions: [
      'Multi-agent coordinated threat campaign or multi-stage attack correlation',
    ],
    recommended_actions: [
      'ESCALATE_COORDINATED_ACTIVITY',
      'CREATE_OR_UPDATE_INCIDENT',
      'TRIGGER_CONTROLLED_CONTAINMENT',
      'VERIFY_SECURITY_EVIDENCE',
      'CORRELATE_RESPONSE_EVIDENCE',
    ],
    allow_auto_execute_for_synthetic: true,
    allow_auto_execute_for_operational: false,
    requires_human_approval_for_operational: true,
    blocks_high_risk_score_alone: true,
  },
  {
    policy_id: 'POL-RESP-HIGH-RISK-SAFEGUARD',
    name: 'High Risk Score Safeguard (No Auto-Suspension Without Violation)',
    description:
      'Prevents destructive containment solely from an elevated risk score without confirmed violation, decoy contact, or credential compromise.',
    trigger_categories: ['HIGH_RISK_SCORE_UNCONFIRMED'],
    required_evidence_conditions: [
      'Risk score elevated without confirmed security violation or deception breach',
    ],
    recommended_actions: [
      'VERIFY_SECURITY_EVIDENCE',
      'RECORD_RESPONSE_PROVENANCE',
    ],
    allow_auto_execute_for_synthetic: false,
    allow_auto_execute_for_operational: false,
    requires_human_approval_for_operational: true,
    blocks_high_risk_score_alone: true,
  },
] as const;

const DEFINITION_MAP = new Map<string, ResponseActionDefinition>(
  RESPONSE_ACTION_DEFINITIONS.map((def) => [def.action_id, def])
);

export const ResponseActionRegistry = {
  listActions(): ResponseActionDefinition[] {
    return [...RESPONSE_ACTION_DEFINITIONS];
  },

  listPolicies(): ResponsePolicyRule[] {
    return [...RESPONSE_POLICY_RULES];
  },

  isSupportedAction(actionId: string): actionId is ResponseActionId {
    return DEFINITION_MAP.has(actionId);
  },

  getActionDefinition(actionId: string): ResponseActionDefinition | null {
    return DEFINITION_MAP.get(actionId) ?? null;
  },
};
