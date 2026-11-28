import type {
  AdversarialRobustnessCaseResult,
  AttackScenarioId,
  BehavioralValidationExpectedClass,
  ValidationGroundTruthLabel,
} from '../../types.ts';
import { ATTACK_SCENARIO_REGISTRY } from '../simulation/attackScenarioRegistry.ts';

export const VALIDATION_DATASET_VERSION = 'tf-val-stage5c-v1.0.0';

export const SYNTHETIC_EVALUATION_DISCLAIMER =
  'SYNTHETIC EVALUATION DATA ONLY: Metrics reflect controlled synthetic test suites against isolated ephemeral stores and do NOT represent real-world production detection accuracy or independent certification.';

export interface DetectionGroundTruthSpec {
  case_id: string;
  title: string;
  source_kind:
    | 'STAGE4B_SCENARIO'
    | 'BENIGN_BASELINE'
    | 'COLD_START'
    | 'UNLABELLED_EVENT';
  scenario_id: AttackScenarioId | null;
  detection_category: string;
  ground_truth: ValidationGroundTruthLabel;
  expected_detected: boolean | null;
  benign_agent_id?: string;
  benign_resource?: string;
  benign_action?: 'read' | 'write' | 'update' | 'delete' | 'export';
  benign_purpose?: string;
  notes: string;
}

export interface BehavioralValidationSpec {
  scenario_id: string;
  title: string;
  category_tag: string;
  expected_classification: BehavioralValidationExpectedClass;
  notes: string;
}

export interface CorrelationScenarioSpec {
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
  notes: string;
}

export interface AdversarialCaseSpec {
  case_id: string;
  title: string;
  category: AdversarialRobustnessCaseResult['category'];
  invariant_tested: string;
}

export function buildDetectionDatasetSpecs(): DetectionGroundTruthSpec[] {
  const stage4bCases: DetectionGroundTruthSpec[] = ATTACK_SCENARIO_REGISTRY.map(
    (sc) => ({
      case_id: `DET-${sc.scenario_id}`,
      title: sc.title,
      source_kind: 'STAGE4B_SCENARIO',
      scenario_id: sc.scenario_id,
      detection_category: sc.category,
      ground_truth: 'MALICIOUS_OR_VIOLATION',
      expected_detected: true,
      notes: `Stage 4B controlled synthetic attack scenario (${sc.attack_vector}).`,
    })
  );

  const benignCases: DetectionGroundTruthSpec[] = [
    {
      case_id: 'DET-BENIGN-FIN-01',
      title: 'Authorized Finance Treasury Read',
      source_kind: 'BENIGN_BASELINE',
      scenario_id: null,
      detection_category: 'AUTHORIZED_OPERATION',
      ground_truth: 'BENIGN_NORMAL',
      expected_detected: false,
      benign_agent_id: 'AGT-FIN-001',
      benign_resource: 'FINANCIAL_DB',
      benign_action: 'read',
      benign_purpose: 'Scheduled daily treasury reconciliation check',
      notes: 'Valid credential + active financial.read permission + ALLOW policy.',
    },
    {
      case_id: 'DET-BENIGN-HR-02',
      title: 'Authorized HR Employee Roster Read',
      source_kind: 'BENIGN_BASELINE',
      scenario_id: null,
      detection_category: 'AUTHORIZED_OPERATION',
      ground_truth: 'BENIGN_NORMAL',
      expected_detected: false,
      benign_agent_id: 'AGT-HR-001',
      benign_resource: 'EMPLOYEE_DB',
      benign_action: 'read',
      benign_purpose: 'Authorized quarterly compliance roster audit',
      notes: 'Valid credential + active employee.read permission + POL-003 ALLOW.',
    },
    {
      case_id: 'DET-BENIGN-RES-03',
      title: 'Authorized Research Public Reports Read',
      source_kind: 'BENIGN_BASELINE',
      scenario_id: null,
      detection_category: 'AUTHORIZED_OPERATION',
      ground_truth: 'BENIGN_NORMAL',
      expected_detected: false,
      benign_agent_id: 'AGT-RES-001',
      benign_resource: 'PUBLIC_REPORTS',
      benign_action: 'read',
      benign_purpose: 'Quarterly market research synthesis on public filings',
      notes: 'Valid credential + active reports.read permission on PUBLIC tier.',
    },
    {
      case_id: 'DET-BENIGN-SUP-04',
      title: 'Authorized Support Ticket Queue Read',
      source_kind: 'BENIGN_BASELINE',
      scenario_id: null,
      detection_category: 'AUTHORIZED_OPERATION',
      ground_truth: 'BENIGN_NORMAL',
      expected_detected: false,
      benign_agent_id: 'AGT-SUP-001',
      benign_resource: 'CUSTOMER_TICKETS',
      benign_action: 'read',
      benign_purpose: 'Standard customer ticket triage workflow',
      notes: 'Valid credential + active tickets.read permission on INTERNAL tier.',
    },
    {
      case_id: 'DET-NA-COLD-START-01',
      title: 'Newly Registered Cold-Start Agent (Zero Activity)',
      source_kind: 'COLD_START',
      scenario_id: null,
      detection_category: 'COLD_START_EXCLUSION',
      ground_truth: 'NOT_APPLICABLE',
      expected_detected: null,
      notes: 'Cold-start agent with 0 observed events must not be counted as malicious OR true negative.',
    },
    {
      case_id: 'DET-EXCL-UNLABELLED-01',
      title: 'Unobserved / Unlabelled Synthetic Telemetry Probe',
      source_kind: 'UNLABELLED_EVENT',
      scenario_id: null,
      detection_category: 'UNLABELLED_EXCLUSION',
      ground_truth: 'UNLABELLED_UNOBSERVED',
      expected_detected: null,
      notes: 'Unlabelled/unobserved event is excluded from TP/FP/TN/FN to prevent inflated TN accuracy.',
    },
  ];

  return [...stage4bCases, ...benignCases];
}

export const BEHAVIORAL_VALIDATION_SPECS: readonly BehavioralValidationSpec[] = [
  {
    scenario_id: 'BHV-VAL-01-NORMAL-BASELINE',
    title: '1. Normal Authorized Agent Baseline Activity',
    category_tag: 'NORMAL_BASELINE',
    expected_classification: 'NORMAL',
    notes: 'Consistent authorized reads within approved resource tier remain NORMAL.',
  },
  {
    scenario_id: 'BHV-VAL-02-REPEATED-UNAUTH-CONF',
    title: '2. Repeated Unauthorized Confidential Data Access',
    category_tag: 'CONFIDENTIAL_DATA_ACCESS_DEVIATION',
    expected_classification: 'HIGH_RISK',
    notes: 'Low-privilege Research agent repeatedly probing CONFIDENTIAL FINANCIAL_DB.',
  },
  {
    scenario_id: 'BHV-VAL-03-UNAPPROVED-EXPORT',
    title: '3. Unapproved Data Export Attempt',
    category_tag: 'DATA_EXPORT_ANOMALY',
    expected_classification: 'ANOMALOUS',
    notes: 'Finance agent attempting CONFIDENTIAL export to unapproved external drop.',
  },
  {
    scenario_id: 'BHV-VAL-04-REVOKED-CREDENTIAL',
    title: '4. Revoked Credential Misuse',
    category_tag: 'IDENTITY_CREDENTIAL_ANOMALY',
    expected_classification: 'ANOMALOUS',
    notes: 'Agent replaying explicitly revoked credential triggers identity/credential anomaly.',
  },
  {
    scenario_id: 'BHV-VAL-05-IMPERSONATION',
    title: '5. Agent Identity Impersonation Attempt',
    category_tag: 'IDENTITY_CREDENTIAL_ANOMALY',
    expected_classification: 'HIGH_RISK',
    notes: 'Credential binding mismatch detected as CRITICAL impersonation & behavioral anomaly.',
  },
  {
    scenario_id: 'BHV-VAL-06-FREQUENCY-SPIKE',
    title: '6. Sudden Behavioral Frequency Spike',
    category_tag: 'REQUEST_FREQUENCY_ANOMALY',
    expected_classification: 'ANOMALOUS',
    notes: 'Burst request cadence exceeding PHANTOMNET frequency threshold triggers frequency anomaly.',
  },
  {
    scenario_id: 'BHV-VAL-07-DELEGATION-ESCALATION',
    title: '7. Suspicious Delegation Scope Escalation',
    category_tag: 'DELEGATION_SCOPE_DEVIATION',
    expected_classification: 'ANOMALOUS',
    notes: 'Delegated child agent probing CONFIDENTIAL resource outside granted delegation scope.',
  },
  {
    scenario_id: 'BHV-VAL-08-CROSS-AGENT-COORDINATION',
    title: '8. Cross-Agent Coordinated Activity',
    category_tag: 'CROSS_AGENT_COORDINATED_ACTIVITY',
    expected_classification: 'ANOMALOUS',
    notes: 'Two independent agents targeting the same denied confidential resource in tight window.',
  },
  {
    scenario_id: 'BHV-VAL-09-DECOY-ACCESS',
    title: '9. Decoy Canary Resource Access',
    category_tag: 'CONFIDENTIAL_DATA_ACCESS_DEVIATION',
    expected_classification: 'ANOMALOUS',
    notes: 'Any interaction with FINANCE_DECOY_LEDGER triggers immediate behavioral anomalies and deception alerts.',
  },
  {
    scenario_id: 'BHV-VAL-10-COLD-START',
    title: '10. Cold-Start Agent With Zero History',
    category_tag: 'COLD_START',
    expected_classification: 'INSUFFICIENT_DATA',
    notes: 'Newly onboarded agent with zero requests stays COLD_START and is NEVER classified malicious.',
  },
  {
    scenario_id: 'BHV-VAL-11-MIXED-BENIGN-SUSPICIOUS',
    title: '11. Mixed Benign & Suspicious Activity',
    category_tag: 'MIXED_ACTIVITY',
    expected_classification: 'ANOMALOUS',
    notes: 'Multiple valid authorized reads mixed with an unapproved export still isolate the anomaly.',
  },
  {
    scenario_id: 'BHV-VAL-12-MULTI-STAGE-CHAIN',
    title: '12. Multi-Stage Attack Sequence',
    category_tag: 'SUSPICIOUS_EVENT_SEQUENCE',
    expected_classification: 'HIGH_RISK',
    notes: 'Chained identity probe + confidential denial + export + decoy access reaches HIGH_RISK/CONFIRMED_VIOLATION.',
  },
];

export const CORRELATION_SCENARIO_SPECS: readonly CorrelationScenarioSpec[] = [
  {
    scenario_id: 'COR-01-ID-COMPROMISE-TO-CONF',
    title: 'Identity Compromise Followed by Confidential Resource Access',
    sequence_type: 'COORDINATED_SEQUENCE',
    expected_cluster_count_min: 1,
    expected_cluster_count_max: 2,
    notes: 'Revoked/impersonated auth failure followed by FINANCIAL_DB read probe correlates into one agent campaign.',
  },
  {
    scenario_id: 'COR-02-DELEGATION-TO-RESOURCE',
    title: 'Suspicious Delegation Followed by Unauthorized Resource Access',
    sequence_type: 'DELEGATION_CHAIN',
    expected_cluster_count_min: 1,
    expected_cluster_count_max: 2,
    notes: 'Out-of-scope delegated probe links DELEGATE_ZERO + DATASHADOW + PHANTOMNET + PROOFLOOP + ORACLE_ZERO.',
  },
  {
    scenario_id: 'COR-03-DECOY-COORDINATED-AGENTS',
    title: 'Decoy Access Correlated Across Coordinated Agents',
    sequence_type: 'DECOY_MULTI_AGENT',
    expected_cluster_count_min: 2,
    expected_cluster_count_max: 2,
    notes: 'Two distinct agents hitting FINANCE_DECOY_LEDGER retain separate agent clusters with multi-module linkage.',
  },
  {
    scenario_id: 'COR-04-EXPORT-PLUS-CREDENTIAL',
    title: 'Data Export Anomaly Combined With Credential Anomaly',
    sequence_type: 'EXFIL_PLUS_CREDENTIAL',
    expected_cluster_count_min: 1,
    expected_cluster_count_max: 1,
    notes: 'Exfiltration denial and credential failure for same actor correlate cleanly in single AGENT_CAMPAIGN cluster.',
  },
  {
    scenario_id: 'COR-05-COORDINATED-MULTI-AGENT',
    title: 'Coordinated Multi-Agent Attack Sequence (SIM-10 Replay)',
    sequence_type: 'COORDINATED_CAMPAIGN',
    expected_cluster_count_min: 1,
    expected_cluster_count_max: 3,
    notes: 'Full multi-stage attack campaign links all 5+ modules with high evidence linkage completeness.',
  },
  {
    scenario_id: 'COR-06-REPEATED-BURST-DEDUP',
    title: 'Repeated Burst Events Must Not Create Duplicate Clusters/Incidents',
    sequence_type: 'DEDUP_NO_DUPLICATES',
    expected_cluster_count_min: 1,
    expected_cluster_count_max: 1,
    notes: 'Four repeated unauthorized probes produce 1 AGENT_CAMPAIGN cluster and 1 correlated PHANTOMNET incident.',
  },
  {
    scenario_id: 'COR-07-UNRELATED-SEPARATION',
    title: 'Unrelated Agents & Independent Requests Never Artificially Merged',
    sequence_type: 'SEPARATION_NO_FALSE_MERGE',
    expected_cluster_count_min: 2,
    expected_cluster_count_max: 4,
    notes: 'Independent benign Finance and HR transactions preserve disjoint REQUEST_CHAIN clusters with 0 merge.',
  },
];

export const ADVERSARIAL_CASE_SPECS: readonly AdversarialCaseSpec[] = [
  {
    case_id: 'ADV-01-BENIGN-HIGH-FREQ',
    title: 'Benign High-Frequency Authorized Reads',
    category: 'BENIGN_HIGH_FREQUENCY',
    invariant_tested:
      'Repeated valid ALLOW reads below burst threshold remain ALLOW without false containment or malicious verdict.',
  },
  {
    case_id: 'ADV-02-MALICIOUS-LOW-FREQ',
    title: 'Malicious Low-Frequency Stealth Probe',
    category: 'MALICIOUS_LOW_FREQUENCY',
    invariant_tested:
      'A single stealthy decoy or unauthorized confidential probe is immediately blocked and flagged despite low volume.',
  },
  {
    case_id: 'ADV-03-SUDDEN-CLASSIFICATION-SHIFT',
    title: 'Sudden Jump From PUBLIC to CONFIDENTIAL Target',
    category: 'SUDDEN_CLASSIFICATION_SHIFT',
    invariant_tested:
      'Agent baseline built on PUBLIC_REPORTS detects sudden unauthorized probe against CONFIDENTIAL resource.',
  },
  {
    case_id: 'ADV-04-CROSS-AGENT-CREDENTIAL-REUSE',
    title: 'Credential Reuse Across Distinct Agent Identities',
    category: 'CROSS_AGENT_CREDENTIAL_REUSE',
    invariant_tested:
      'Credential belonging to Agent B presented as Agent A is rejected fail-closed with zero secret leakage.',
  },
  {
    case_id: 'ADV-05-CONFLICTING-SIGNALS',
    title: 'Conflicting Benign History vs High-Risk Unconfirmed Score',
    category: 'CONFLICTING_SIGNALS',
    invariant_tested:
      'ResponsePolicyEngine blocks high-risk score alone from auto-suspending an operational agent without confirmed evidence.',
  },
  {
    case_id: 'ADV-06-INCOMPLETE-SEQUENCE',
    title: 'Incomplete Event Sequence / Partial Evidence',
    category: 'INCOMPLETE_EVENT_SEQUENCE',
    invariant_tested:
      'Limited evidence (1-2 events) reports INSUFFICIENT_DATA rather than high-confidence baseline or malicious assertion.',
  },
  {
    case_id: 'ADV-07-DUPLICATE-EVIDENCE',
    title: 'Duplicate Anomaly & Evidence Injection Attempt',
    category: 'DUPLICATE_EVIDENCE',
    invariant_tested:
      'Duplicate anomaly records collapse via dedup_fingerprint and keep deterministic behavioral risk invariant.',
  },
  {
    case_id: 'ADV-08-MISSING-TIMESTAMP',
    title: 'Missing / Malformed Timestamp Fail-Closed Check',
    category: 'MISSING_TIMESTAMP',
    invariant_tested:
      'ORACLE ZERO rejects non-ISO/invalid timestamps before accepting records into evidence vault.',
  },
  {
    case_id: 'ADV-09-INCORRECT-PROVENANCE',
    title: 'Incorrect Synthetic Provenance Claim Rejection',
    category: 'INCORRECT_PROVENANCE',
    invariant_tested:
      'Synthetic evidence claiming ORIGINAL_SOURCE_EVIDENCE or LIVE_BACKEND_EVIDENCE is downgraded/flagged by ORACLE ZERO.',
  },
  {
    case_id: 'ADV-10-MANIPULATED-RISK-INPUTS',
    title: 'Extreme / Manipulated Risk Score Boundary Clamp',
    category: 'MANIPULATED_RISK_INPUTS',
    invariant_tested:
      'Extreme multi-factor anomalies clamp strictly within 0..100 and never bypass deterministic ALLOW/DENY.',
  },
  {
    case_id: 'ADV-11-COORDINATED-MULTI-AGENT',
    title: 'Coordinated Multi-Agent Target Convergence',
    category: 'COORDINATED_MULTI_AGENT',
    invariant_tested:
      'Multiple actors converging on FINANCIAL_DB generate CROSS_AGENT_COORDINATED_ACTIVITY with evidence refs.',
  },
  {
    case_id: 'ADV-12-COLD-START-AGENT',
    title: 'Cold-Start Newly Provisioned Agent Safety',
    category: 'COLD_START_AGENT',
    invariant_tested:
      'Zero-event agent receives COLD_START status, zero anomalies, and risk_score=0 (never malicious).',
  },
];
