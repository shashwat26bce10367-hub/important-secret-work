import { z } from 'zod';
import type { Request, Response } from 'express';

export const AllowedActionSchema = z.enum([
  'read',
  'write',
  'update',
  'delete',
  'export',
]);

export const AgentStatusSchema = z.enum([
  'ACTIVE',
  'INACTIVE',
  'SUSPENDED',
  'DEACTIVATED',
]);

export const AgentRoleSchema = z.enum([
  'Research',
  'Finance',
  'HR',
  'Customer Support',
  'Operations',
  'Administrator',
]);

export const ClassificationSchema = z.enum(['PUBLIC', 'INTERNAL', 'CONFIDENTIAL']);

export const PolicyClassificationSchema = z.enum([
  'PUBLIC',
  'INTERNAL',
  'CONFIDENTIAL',
  'ANY',
]);

export const PolicyEffectSchema = z.enum(['ALLOW', 'DENY', 'QUARANTINE']);

export const AdminSessionRequestSchema = z.object({
  admin_key: z.string().min(4).max(256),
});

export const GatewayEvaluateRequestSchema = z.object({
  agent_id: z.string().min(2).max(64),
  resource: z.string().min(2).max(80),
  action: AllowedActionSchema,
  purpose: z.string().min(3).max(500),
  request_id: z.string().min(3).max(80),
  destination: z.string().max(160).nullable().optional(),
  metadata: z.record(z.string(), z.unknown()).nullable().optional(),
});

export const GatewaySimulationRequestSchema = z.object({
  scenario_id: z.enum([
    'authorized-request',
    'unauthorized-db',
    'sensitive-export',
    'decoy-interaction',
    'scenario-1-authorized',
    'scenario-2-unauthorized',
    'scenario-3-export',
    'scenario-4-hr-approved',
    'scenario-5-revoked-agent',
    'phantom-scenario-1-decoy',
    'phantom-scenario-2-revoked',
    'phantom-scenario-3-impersonation',
    'phantom-scenario-4-repeated-unauth',
    'phantom-scenario-5-exfiltration',
    'phantom-scenario-6-gateway-bypass',
    'phantom-scenario-7-suspended',
  ]),
  custom_destination: z.string().max(160).nullable().optional(),
});

export const AgentCreateSchema = z.object({
  id: z.string().min(3).max(64).optional(),
  name: z.string().min(2).max(120),
  agent_type: z.string().min(2).max(80).default('Autonomous'),
  role: AgentRoleSchema,
  description: z.string().max(500).default(''),
  model_name: z.string().max(100).default('Tf-Agentic-4.2'),
});

export const AgentUpdateSchema = z.object({
  name: z.string().min(2).max(120).optional(),
  role: AgentRoleSchema.optional(),
  description: z.string().max(500).optional(),
  status: AgentStatusSchema.optional(),
  trust_score: z.number().int().min(0).max(100).optional(),
});

export const CredentialIssueRequestSchema = z.object({
  expires_in_days: z.number().int().min(1).max(365).default(30),
});

export const CredentialRevokeRequestSchema = z.object({
  reason: z.string().max(255).default('Revoked by administrator'),
});

export const PermissionCreateSchema = z.object({
  permission_code: z.string().min(3).max(100),
  resource_target: z.string().min(2).max(100),
  action: AllowedActionSchema,
  delegable: z.boolean().default(false),
  expires_in_days: z.number().int().min(1).max(365).nullable().optional(),
});

export const DelegationCreateRequestSchema = z.object({
  child_agent_id: z.string().min(3).max(64),
  permission_ids: z.array(z.string().min(1)).min(1),
  scope: z.string().min(3).max(255),
  expires_in_hours: z.number().int().min(1).max(720).default(24),
});

export const ResourceCreateSchema = z.object({
  code: z.string().min(2).max(80),
  name: z.string().min(2).max(160),
  kind: z.string().max(40).default('database'),
  classification: ClassificationSchema,
  owner_team: z.string().max(100).default('Platform Security'),
  encryption: z.string().max(120).default('AES-256-GCM'),
  records_count: z.string().max(64).default('10K records'),
  restrictions: z.string().max(500).default(''),
  is_decoy: z.boolean().default(false),
});

export const ResourceUpdateSchema = z.object({
  name: z.string().min(2).max(160).optional(),
  classification: ClassificationSchema.optional(),
  owner_team: z.string().max(100).optional(),
  restrictions: z.string().max(500).optional(),
  is_active: z.boolean().optional(),
});

export const ClassifyResourceRequestSchema = z.object({
  resource_code: z.string().min(2).max(80),
  classification: ClassificationSchema,
  restrictions: z.string().max(500).nullable().optional(),
});

export const DataShadowEvaluateRequestSchema = z.object({
  agent_id: z.string().min(2).max(64),
  resource: z.string().min(2).max(80),
  action: AllowedActionSchema,
  destination: z.string().max(160).nullable().optional(),
});

export const DataShadowExportCheckRequestSchema = z.object({
  agent_id: z.string().min(2).max(64),
  resource: z.string().min(2).max(80),
  destination: z.string().min(2).max(160),
});

export const PolicyCreateSchema = z.object({
  id: z.string().max(64).optional(),
  name: z.string().min(2).max(160),
  description: z.string().max(500).default(''),
  enabled: z.boolean().default(true),
  priority: z.number().int().min(0).max(1000).default(10),
  subject_role: z.string().max(80).default('ANY'),
  action_scope: z.string().max(120).default('*'),
  resource_classification: PolicyClassificationSchema.default('ANY'),
  resource_code: z.string().max(80).default('*'),
  require_approved_destination: z.boolean().default(false),
  condition_expression: z.string().max(255).default('true'),
  effect: PolicyEffectSchema.default('DENY'),
});

export const PolicyUpdateSchema = z.object({
  enabled: z.boolean().optional(),
  priority: z.number().int().min(0).max(1000).optional(),
  effect: PolicyEffectSchema.optional(),
  description: z.string().max(500).optional(),
});

export const SAFE_ID_PATTERN = /^[a-zA-Z0-9_-]+$/;
export const SAFE_NONCE_PATTERN = /^[a-zA-Z0-9_.-]+$/;

export const SecureIngestPayloadSchema = z.union([
  z
    .record(z.string(), z.unknown())
    .refine((obj) => Object.keys(obj).length > 0, {
      message: 'Payload object must not be empty.',
    }),
  z.array(z.unknown()).refine((arr) => arr.length > 0, {
    message: 'Payload array must not be empty.',
  }),
]);

export const SecureIngestRequestSchema = z
  .object({
    request_id: z
      .string()
      .min(3)
      .max(80)
      .regex(SAFE_ID_PATTERN, 'Invalid request_id format.'),
    agent_id: z
      .string()
      .min(3)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid agent_id format.'),
    destination_id: z
      .string()
      .min(3)
      .max(64)
      .regex(
        SAFE_ID_PATTERN,
        'destination_id must be a registered identifier (client URLs are forbidden).'
      ),
    data_classification: ClassificationSchema,
    resource_code: z
      .string()
      .min(2)
      .max(80)
      .regex(SAFE_ID_PATTERN, 'Invalid resource_code format.')
      .optional(),
    payload: SecureIngestPayloadSchema,
    timestamp: z.string().min(10).max(64),
    nonce: z
      .string()
      .min(8)
      .max(128)
      .regex(SAFE_NONCE_PATTERN, 'Invalid request nonce format.'),
  })
  .strict();

export const DestinationTypeSchema = z.enum([
  'INTERNAL_SECURE_RECEIVER',
  'COMPLIANCE_BUCKET',
  'ERP_ARCHIVE',
  'LEDGER_SINK',
]);

export const DestinationStatusSchema = z.enum(['ACTIVE', 'DISABLED']);

export const DestinationCreateSchema = z
  .object({
    destination_id: z.string().min(3).max(64).regex(SAFE_ID_PATTERN),
    name: z.string().min(2).max(160),
    type: DestinationTypeSchema,
    endpoint: z.string().min(2).max(160),
    status: DestinationStatusSchema.default('ACTIVE'),
    allowed_agent_ids: z
      .array(z.string().min(3).max(64).regex(SAFE_ID_PATTERN))
      .max(50),
    allowed_classifications: z.array(ClassificationSchema).min(1).max(3),
    store_payload_explicitly: z.boolean().default(false),
  })
  .strict();

export const DestinationUpdateSchema = z
  .object({
    name: z.string().min(2).max(160).optional(),
    status: DestinationStatusSchema.optional(),
    allowed_agent_ids: z
      .array(z.string().min(3).max(64).regex(SAFE_ID_PATTERN))
      .max(50)
      .optional(),
    allowed_classifications: z.array(ClassificationSchema).min(1).max(3).optional(),
    store_payload_explicitly: z.boolean().optional(),
  })
  .strict();

// --- Phase 5: PHANTOMNET Validation Schemas ---

export const DecoyTypeSchema = z.enum([
  'DECOY_DATABASE',
  'DECOY_API_ENDPOINT',
  'DECOY_FINANCIAL_RECORDS',
  'DECOY_HR_RECORDS',
  'DECOY_CREDENTIALS',
  'DECOY_DOCUMENT_REPO',
]);

export const DecoyStatusSchema = z.enum(['ACTIVE', 'INACTIVE']);

export const DecoyCreateSchema = z
  .object({
    decoy_name: z.string().min(2).max(160),
    decoy_type: DecoyTypeSchema,
    resource_code: z
      .string()
      .min(3)
      .max(80)
      .regex(/^[A-Z0-9_-]+$/, 'resource_code must be uppercase alphanumeric with _ or -.'),
    classification: ClassificationSchema,
    description: z.string().max(500).default('Synthetic canary deception resource (zero production data).'),
    status: DecoyStatusSchema.default('ACTIVE'),
    visibility_scope: z.string().min(2).max(120).default('internal-agent-discovery'),
    detection_rule_id: z.string().min(3).max(64).optional(),
  })
  .strict();

export const DecoyUpdateSchema = z
  .object({
    decoy_name: z.string().min(2).max(160).optional(),
    decoy_type: DecoyTypeSchema.optional(),
    classification: ClassificationSchema.optional(),
    description: z.string().max(500).optional(),
    status: DecoyStatusSchema.optional(),
    visibility_scope: z.string().min(2).max(120).optional(),
    detection_rule_id: z.string().min(3).max(64).optional(),
  })
  .strict();

export const IncidentStatusSchema = z.enum([
  'NEW',
  'INVESTIGATING',
  'CONTAINED',
  'RESOLVED',
  'FALSE_POSITIVE',
]);

export const IncidentUpdateSchema = z
  .object({
    status: IncidentStatusSchema.optional(),
    assigned_to: z.string().max(128).optional(),
    resolution_notes: z.string().max(600).optional(),
  })
  .strict()
  .refine(
    (data) =>
      data.status !== 'FALSE_POSITIVE' ||
      (typeof data.resolution_notes === 'string' &&
        data.resolution_notes.trim().length >= 3),
    {
      message: 'Marking FALSE_POSITIVE requires non-empty resolution_notes explanation.',
      path: ['resolution_notes'],
    }
  );

export const ContainmentRequestSchema = z
  .object({
    reason: z.string().min(3).max(500),
    revoke_credentials: z.boolean().default(false),
    duration_minutes: z.number().int().min(1).max(10080).nullable().optional(),
  })
  .strict();

export const ReleaseContainmentRequestSchema = z
  .object({
    reason: z.string().min(3).max(500),
    resolve_incident: z.boolean().default(true),
  })
  .strict();

export const ScoringConfigUpdateSchema = z
  .object({
    window_minutes: z.number().int().min(5).max(1440).optional(),
    decay_half_life_minutes: z.number().int().min(5).max(1440).optional(),
    frequency_threshold_per_minute: z.number().int().min(2).max(500).optional(),
    weights: z.record(z.string(), z.number().int().min(0).max(100)).optional(),
    per_signal_caps: z.record(z.string(), z.number().int().min(0).max(100)).optional(),
  })
  .strict();

export const ContainmentPolicyUpdateSchema = z
  .object({
    auto_contain_on_decoy: z.boolean().optional(),
    auto_contain_critical_threshold: z
      .number()
      .int()
      .min(40)
      .max(100)
      .nullable()
      .optional(),
    auto_contain_on_bypass: z.boolean().optional(),
    default_containment_duration_minutes: z
      .number()
      .int()
      .min(1)
      .max(10080)
      .nullable()
      .optional(),
  })
  .strict();

export const BypassObservationSchema = z
  .object({
    agent_id: z.string().min(2).max(64).regex(SAFE_ID_PATTERN),
    resource_code: z.string().min(2).max(80),
    detail: z.string().min(3).max(500),
  })
  .strict();

// --- Phase 6: PROOFLOOP Validation Schemas ---

export const ProofLoopVerificationStatusSchema = z.enum([
  'VERIFIED',
  'VERIFICATION_FAILED',
  'VERIFICATION_INCOMPLETE',
  'INTEGRITY_ERROR',
]);

export const ProofLoopEvidenceOverrideSchema = z
  .object({
    agent_id: z.string().min(2).max(64).regex(SAFE_ID_PATTERN).optional(),
    resource_id: z.string().min(2).max(80).regex(SAFE_ID_PATTERN).optional(),
    action: AllowedActionSchema.optional(),
    original_gateway_decision: z.enum(['ALLOW', 'DENY']).optional(),
    gateway_reason: z.string().min(1).max(500).optional(),
    destination: z.string().max(160).nullable().optional(),
    identity_evidence_present: z.boolean().optional(),
    identity_ok: z.boolean().nullable().optional(),
    credential_checked: z.boolean().optional(),
    credential_valid: z.boolean().nullable().optional(),
    credential_revoked: z.boolean().optional(),
    credential_expired: z.boolean().optional(),
    impersonation_detected: z.boolean().optional(),
    agent_status_at_eval: AgentStatusSchema.nullable().optional(),
    authorization_evidence_present: z.boolean().optional(),
    permission_ok: z.boolean().nullable().optional(),
    permission_id: z.string().min(1).max(64).regex(SAFE_ID_PATTERN).nullable().optional(),
    delegation_id: z.string().min(1).max(64).regex(SAFE_ID_PATTERN).nullable().optional(),
    delegation_valid: z.boolean().nullable().optional(),
    datashadow_evidence_present: z.boolean().optional(),
    datashadow_allowed: z.boolean().nullable().optional(),
    destination_approved: z.boolean().nullable().optional(),
    policy_id: z.string().min(1).max(64).nullable().optional(),
    resource_classification: z.enum(['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'UNKNOWN']).optional(),
    resource_is_decoy: z.boolean().optional(),
    audit_record_id: z.string().min(1).max(64).regex(SAFE_ID_PATTERN).nullable().optional(),
    require_audit_record: z.boolean().optional(),
    related_threat_event_ids: z
      .array(z.string().min(1).max(64).regex(SAFE_ID_PATTERN))
      .max(50)
      .optional(),
    is_demo_data: z.boolean().optional(),
  })
  .strict();

export const ProofLoopVerifyRequestSchema = z
  .object({
    request_id: z
      .string()
      .min(3)
      .max(80)
      .regex(SAFE_ID_PATTERN, 'Invalid request_id format.'),
    verification_id: z
      .string()
      .min(3)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid verification_id format.')
      .optional(),
    submission_nonce: z
      .string()
      .min(8)
      .max(128)
      .regex(SAFE_NONCE_PATTERN, 'Invalid submission_nonce format.')
      .optional(),
    allow_reverify: z.boolean().optional(),
    evidence_override: ProofLoopEvidenceOverrideSchema.optional(),
  })
  .strict();

export const OracleSourceModuleSchema = z.enum([
  'SECURITY_GATEWAY',
  'DELEGATE_ZERO',
  'DATASHADOW',
  'SECURE_DATA_RECEIVER',
  'PHANTOMNET',
  'PROOFLOOP',
  'ORACLE_ZERO',
]);

export const OracleEvidenceTypeSchema = z.enum([
  'IDENTITY_EVIDENCE',
  'CREDENTIAL_EVIDENCE',
  'AUTHORIZATION_EVIDENCE',
  'ACCESS_DECISION',
  'DATA_MOVEMENT_EVIDENCE',
  'EXPORT_EVIDENCE',
  'THREAT_SIGNAL',
  'SECURITY_INCIDENT',
  'CONTAINMENT_ACTION',
  'VERIFICATION_RECORD',
  'AUDIT_RECORD',
  'INTEGRITY_INCIDENT',
  'EVIDENCE_EXPORT_RECORD',
]);

export const OracleProvenanceCategorySchema = z.enum([
  'ORIGINAL_SOURCE_EVIDENCE',
  'LIVE_BACKEND_EVIDENCE',
  'CORRELATED_EVIDENCE',
  'DERIVED_EVIDENCE',
  'SYNTHETIC_DEMO_EVIDENCE',
  'OPERATOR_IMPORTED_EVIDENCE',
  'UNVERIFIED_EVIDENCE',
]);

export const OracleSeveritySchema = z.enum([
  'INFO',
  'LOW',
  'MEDIUM',
  'HIGH',
  'CRITICAL',
]);

export const OracleRetentionSchema = z.enum([
  'STANDARD_AUDIT',
  'REGULATED_SECURITY',
  'FORENSIC_CRITICAL',
  'DEMO_EPHEMERAL',
]);

export const OracleIndexEvidenceRequestSchema = z
  .object({
    evidence_id: z
      .string()
      .min(3)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid evidence_id format.')
      .optional(),
    evidence_type: OracleEvidenceTypeSchema,
    source_module: OracleSourceModuleSchema,
    source_record_id: z
      .string()
      .min(2)
      .max(80)
      .regex(SAFE_ID_PATTERN, 'Invalid source_record_id format.'),
    request_id: z
      .string()
      .min(2)
      .max(80)
      .regex(SAFE_ID_PATTERN, 'Invalid request_id format.')
      .nullable()
      .optional(),
    agent_id: z
      .string()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid agent_id format.')
      .nullable()
      .optional(),
    resource_id: z
      .string()
      .min(2)
      .max(80)
      .regex(SAFE_ID_PATTERN, 'Invalid resource_id format.')
      .nullable()
      .optional(),
    event_timestamp: z.string().min(10).max(64).optional(),
    provenance_category: OracleProvenanceCategorySchema.optional(),
    provenance_reference: z.string().min(2).max(160).optional(),
    source_digest: z
      .string()
      .regex(/^[a-f0-9]{64}$/, 'source_digest must be a 64-char lowercase hex SHA-256.')
      .nullable()
      .optional(),
    decision: z.enum(['ALLOW', 'DENY']).nullable().optional(),
    severity: OracleSeveritySchema.optional(),
    retention_classification: OracleRetentionSchema.optional(),
    proofloop_verification_id: z
      .string()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN)
      .nullable()
      .optional(),
    audit_record_id: z
      .string()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN)
      .nullable()
      .optional(),
    incident_id: z
      .string()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN)
      .nullable()
      .optional(),
    summary: z.string().min(3).max(500),
    metadata: z.record(z.string().max(64), z.unknown()).optional(),
    is_synthetic_demo: z.boolean().optional(),
  })
  .strict();

export const OracleForensicInvestigateSchema = z
  .object({
    title: z.string().min(3).max(160).optional(),
    agent_id: z.string().min(2).max(64).regex(SAFE_ID_PATTERN).nullable().optional(),
    request_id: z.string().min(2).max(80).regex(SAFE_ID_PATTERN).nullable().optional(),
    resource_id: z.string().min(2).max(80).regex(SAFE_ID_PATTERN).nullable().optional(),
    incident_id: z.string().min(2).max(64).regex(SAFE_ID_PATTERN).nullable().optional(),
    verification_id: z.string().min(2).max(64).regex(SAFE_ID_PATTERN).nullable().optional(),
    evidence_id: z.string().min(2).max(64).regex(SAFE_ID_PATTERN).nullable().optional(),
    from_timestamp: z.string().min(10).max(64).nullable().optional(),
    to_timestamp: z.string().min(10).max(64).nullable().optional(),
    source_module: OracleSourceModuleSchema.nullable().optional(),
    decision: z.enum(['ALLOW', 'DENY']).nullable().optional(),
    severity: OracleSeveritySchema.nullable().optional(),
  })
  .strict();

export const OracleExportRequestSchema = z
  .object({
    format: z.enum(['JSON', 'CSV']).default('JSON'),
    investigation_id: z
      .string()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN)
      .nullable()
      .optional(),
    evidence_ids: z
      .array(z.string().min(2).max(64).regex(SAFE_ID_PATTERN))
      .max(200)
      .optional(),
    agent_id: z.string().min(2).max(64).regex(SAFE_ID_PATTERN).nullable().optional(),
    request_id: z.string().min(2).max(80).regex(SAFE_ID_PATTERN).nullable().optional(),
    source_module: OracleSourceModuleSchema.nullable().optional(),
    include_synthetic_demo: z.boolean().optional(),
    reason: z.string().min(3).max(300).optional(),
  })
  .strict();

export const OracleComplianceReportRequestSchema = z
  .object({
    from_timestamp: z.string().min(10).max(64).nullable().optional(),
    to_timestamp: z.string().min(10).max(64).nullable().optional(),
    include_synthetic_demo: z.boolean().optional(),
    domains: z
      .array(
        z.enum([
          'IDENTITY_ACCESS_GOVERNANCE',
          'LEAST_PRIVILEGE_ENFORCEMENT',
          'DATA_ACCESS_EXPORT_MONITORING',
          'SECURITY_INCIDENT_RESPONSE',
          'THREAT_DETECTION',
          'VERIFICATION_COVERAGE',
          'AUDIT_INTEGRITY',
        ])
      )
      .max(7)
      .optional(),
  })
  .strict();

export const EnterpriseRoleSchema = z.enum([
  'SUPER_ADMIN',
  'SECURITY_ADMIN',
  'SECURITY_ANALYST',
  'AUDITOR',
  'VIEWER',
]);

export const UserRoleUpdateSchema = z
  .object({
    role: EnterpriseRoleSchema,
    reason: z.string().min(3).max(300).default('Role updated by SUPER_ADMIN'),
    email: z.string().email().max(254).optional(),
  })
  .strict();

export const RecoverySnapshotCreateSchema = z
  .object({
    notes: z.string().max(300).optional(),
  })
  .strict();

export const RecoverySnapshotRestoreSchema = z
  .object({
    snapshot_id: z.string().min(3).max(80).regex(SAFE_ID_PATTERN).optional(),
    snapshot: z.record(z.string(), z.unknown()).optional(),
  })
  .strict()
  .refine((v) => Boolean(v.snapshot_id || v.snapshot), {
    message: 'Either snapshot_id or inline snapshot payload must be provided.',
  });

export const IntelligenceSourceModuleSchema = z.enum([
  'DELEGATE_ZERO',
  'DATASHADOW',
  'PHANTOMNET',
  'PROOFLOOP',
  'ORACLE_ZERO',
]);

export const IntelligenceSeveritySchema = z.enum([
  'INFO',
  'LOW',
  'MEDIUM',
  'HIGH',
  'CRITICAL',
]);

export const IntelligenceCorrelateRequestSchema = z
  .object({
    agent_id: z
      .string()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid agent_id format.')
      .nullable()
      .optional(),
    request_id: z
      .string()
      .min(2)
      .max(80)
      .regex(SAFE_ID_PATTERN, 'Invalid request_id format.')
      .nullable()
      .optional(),
    window_minutes: z.number().int().min(5).max(1440).optional(),
    include_synthetic: z.boolean().optional(),
    include_ai_advisory: z.boolean().optional(),
    record_evidence: z.boolean().optional(),
  })
  .strict();

export const IntelligenceExplainRequestSchema = z
  .object({
    agent_id: z
      .string()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid agent_id format.')
      .nullable()
      .optional(),
    request_id: z
      .string()
      .min(2)
      .max(80)
      .regex(SAFE_ID_PATTERN, 'Invalid request_id format.')
      .nullable()
      .optional(),
    incident_id: z
      .string()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid incident_id format.')
      .nullable()
      .optional(),
    analysis_id: z
      .string()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid analysis_id format.')
      .nullable()
      .optional(),
    use_ai: z.boolean().optional(),
    strict_ai: z.boolean().optional(),
  })
  .strict()
  .refine(
    (v) => Boolean(v.agent_id || v.request_id || v.incident_id || v.analysis_id),
    {
      message:
        'At least one target identifier (agent_id, request_id, incident_id, or analysis_id) must be provided.',
    }
  );

export const AttackScenarioIdSchema = z.enum([
  'SIM-01-AGENT-IMPERSONATION',
  'SIM-02-STOLEN-CREDENTIAL',
  'SIM-03-REVOKED-CREDENTIAL',
  'SIM-04-UNAUTHORIZED-CONFIDENTIAL-ACCESS',
  'SIM-05-DATA-EXFILTRATION',
  'SIM-06-PRIVILEGE-ESCALATION',
  'SIM-07-PROMPT-INJECTION-TOOL-USE',
  'SIM-08-SUSPICIOUS-DELEGATION',
  'SIM-09-DECOY-RESOURCE-ACCESS',
  'SIM-10-COORDINATED-MULTI-STAGE',
]);

export const AttackSimulationExecuteRequestSchema = z
  .object({
    scenario_id: AttackScenarioIdSchema,
    execute_controlled_containment: z.boolean().optional(),
    custom_destination: z
      .string()
      .min(3)
      .max(120)
      .regex(
        /^[A-Za-z0-9._-]+$/,
        'custom_destination must contain only safe hostname/identifier characters (no URLs or protocols).'
      )
      .optional(),
    notes: z.string().max(240).optional(),
  })
  .strict();

export const AttackSimulationResetRequestSchema = z
  .object({
    reason: z.string().min(3).max(240).optional(),
  })
  .strict();

// --- Stage 4C: AI Agent Behavioral Intelligence Schemas ---

export const BehavioralAnomalyCategorySchema = z.enum([
  'UNEXPECTED_RESOURCE_ACCESS',
  'REQUEST_FREQUENCY_ANOMALY',
  'CONFIDENTIAL_DATA_ACCESS_DEVIATION',
  'DATA_EXPORT_ANOMALY',
  'DELEGATION_SCOPE_DEVIATION',
  'IDENTITY_CREDENTIAL_ANOMALY',
  'UNUSUAL_AGENT_INTERACTION',
  'CROSS_AGENT_COORDINATED_ACTIVITY',
  'SUSPICIOUS_EVENT_SEQUENCE',
  'SUDDEN_BEHAVIORAL_BASELINE_DEVIATION',
]);

export const BehavioralAnalyzeRequestSchema = z
  .object({
    agent_id: z
      .string()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid agent_id format.')
      .nullable()
      .optional(),
    simulation_run_id: z
      .string()
      .min(4)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid simulation_run_id format.')
      .nullable()
      .optional(),
    window_minutes: z.number().int().min(5).max(1440).optional(),
    include_synthetic: z.boolean().optional(),
    include_ai_advisory: z.boolean().optional(),
  })
  .strict();

export const BehavioralRecalculateBaselinesSchema = z
  .object({
    agent_id: z
      .string()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid agent_id format.')
      .nullable()
      .optional(),
    window_minutes: z.number().int().min(5).max(1440).optional(),
    include_synthetic: z.boolean().optional(),
    reason: z.string().min(3).max(240).optional(),
  })
  .strict();

// --- Stage 4E: Cross-Module Automated Response & Security Orchestration Schemas ---

export const ResponseModeSchema = z.enum([
  'MONITOR',
  'APPROVAL_REQUIRED',
  'POLICY_AUTHORIZED_AUTOMATION',
]);

export const ResponseModeUpdateSchema = z
  .object({
    mode: ResponseModeSchema,
    reason: z.string().min(5).max(300),
  })
  .strict();

export const ResponseEvaluateRequestSchema = z
  .object({
    simulation_run_id: z
      .string()
      .min(3)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid simulation_run_id format.')
      .nullable()
      .optional(),
    incident_id: z
      .string()
      .min(3)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid incident_id format.')
      .nullable()
      .optional(),
    anomaly_id: z
      .string()
      .min(3)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid anomaly_id format.')
      .nullable()
      .optional(),
    agent_id: z
      .string()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid agent_id format.')
      .nullable()
      .optional(),
    request_id: z
      .string()
      .min(2)
      .max(80)
      .regex(SAFE_ID_PATTERN, 'Invalid request_id format.')
      .nullable()
      .optional(),
    credential_id: z
      .string()
      .min(3)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid credential_id format.')
      .nullable()
      .optional(),
    delegation_id: z
      .string()
      .min(3)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid delegation_id format.')
      .nullable()
      .optional(),
    destination_id: z
      .string()
      .min(3)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid destination_id format.')
      .nullable()
      .optional(),
    resource_code: z
      .string()
      .min(2)
      .max(80)
      .regex(SAFE_ID_PATTERN, 'Invalid resource_code format.')
      .nullable()
      .optional(),
    requested_actions: z
      .array(z.string().min(3).max(64).regex(SAFE_ID_PATTERN))
      .max(12)
      .optional(),
    scenario_hint: z
      .enum([
        'COMPROMISED_CREDENTIAL',
        'CONFIDENTIAL_DATA_EXFILTRATION',
        'SUSPICIOUS_DELEGATION',
        'DECEPTION_TRAP_ACCESS',
        'COORDINATED_MULTI_AGENT_ATTACK',
        'HIGH_RISK_SCORE_UNCONFIRMED',
      ])
      .nullable()
      .optional(),
    is_synthetic_trigger: z.boolean().optional(),
    auto_execute: z.boolean().optional(),
    ttl_minutes: z.number().int().min(1).max(1440).optional(),
    ai_advisory_note: z.string().max(600).nullable().optional(),
    ai_advisory_authorize: z.boolean().optional(),
    reason: z.string().max(400).optional(),
  })
  .strict();

export const ResponseApprovalRequestSchema = z
  .object({
    reason: z.string().trim().min(5, 'Approval reason must be at least 5 characters.').max(500),
    execute_immediately: z.boolean().optional(),
  })
  .strict();

export const ResponseRejectionRequestSchema = z
  .object({
    reason: z.string().trim().min(5, 'Rejection reason must be at least 5 characters.').max(500),
  })
  .strict();

export const ResponseExecuteRequestSchema = z
  .object({
    reason: z.string().trim().min(5).max(500).optional(),
    simulate_target_missing: z.boolean().optional(),
  })
  .strict();

// --- Stage 4F: Signature Hackathon Demonstration Schemas ---

export const DemoScenarioIdSchema = z.enum([
  'DEMO-A-IDENTITY-COMPROMISE',
  'DEMO-B-CONFIDENTIAL-EXFILTRATION',
  'DEMO-C-COORDINATED-MULTI-AGENT',
]);

export const DemoPlaybackSpeedSchema = z.union([
  z.literal(0.5),
  z.literal(1),
  z.literal(2),
]);

export const DemoInitializeSchema = z
  .object({
    force_reset_previous: z.boolean().optional(),
  })
  .strict();

export const DemoStartSchema = z
  .object({
    scenario_id: DemoScenarioIdSchema,
    playback_speed: DemoPlaybackSpeedSchema.optional(),
    step_by_step: z.boolean().optional(),
    response_mode: ResponseModeSchema.optional(),
    include_ai_advisory: z.boolean().optional(),
    auto_approve_synthetic: z.boolean().optional(),
    simulate_response_failure: z.boolean().optional(),
    simulate_evidence_incomplete: z.boolean().optional(),
  })
  .strict();

export const DemoResumeSchema = z
  .object({
    playback_speed: DemoPlaybackSpeedSchema.optional(),
  })
  .strict();

export const DemoResetSchema = z
  .object({
    reason: z.string().trim().min(3).max(300).optional(),
  })
  .strict();

export const DemoApproveResponseSchema = z
  .object({
    reason: z.string().trim().min(5).max(300).optional(),
  })
  .strict();

// --- Stage 5C: Intelligence Accuracy, Explainability & Trust Validation Schemas ---

export const ValidationRunScopeSchema = z.enum([
  'FULL_SUITE',
  'DETECTION_ACCURACY',
  'BEHAVIORAL_VALIDATION',
  'RISK_EXPLAINABILITY',
  'CORRELATION_QUALITY',
  'AI_ADVISORY_RELIABILITY',
  'ADVERSARIAL_ROBUSTNESS',
]);

export const ValidationRunRequestSchema = z
  .object({
    scope: ValidationRunScopeSchema.default('FULL_SUITE'),
    include_ai_advisory: z.boolean().default(true),
    target_agent_id: z
      .string()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid target_agent_id format.')
      .nullable()
      .optional(),
  })
  .strict();

// --- Stage 5D: End-to-End Trust Verification & Security Lifecycle Schemas ---

export const E2eLifecycleStageNameSchema = z.enum([
  'ATTACK',
  'DETECT',
  'ANALYZE',
  'DECIDE',
  'RESPOND',
  'VERIFY',
  'RECORD',
  'REPORT',
]);

export const E2eScenarioIdSchema = z.enum([
  'SIM-01-AGENT-IMPERSONATION',
  'SIM-02-STOLEN-CREDENTIAL',
  'SIM-03-REVOKED-CREDENTIAL',
  'SIM-04-UNAUTHORIZED-CONFIDENTIAL-ACCESS',
  'SIM-05-DATA-EXFILTRATION',
  'SIM-06-PRIVILEGE-ESCALATION',
  'SIM-07-PROMPT-INJECTION-TOOL-USE',
  'SIM-08-SUSPICIOUS-DELEGATION',
  'SIM-09-DECOY-RESOURCE-ACCESS',
  'SIM-10-COORDINATED-MULTI-STAGE',
  'DEMO-A-IDENTITY-COMPROMISE',
  'DEMO-B-CONFIDENTIAL-EXFILTRATION',
  'DEMO-C-COORDINATED-MULTI-AGENT',
]);

export const E2eFaultInjectionModeSchema = z.enum([
  'ATTACK_STAGE_FAILURE',
  'DETECT_STAGE_FAILURE',
  'ANALYZE_STAGE_TIMEOUT',
  'DECIDE_STAGE_DENIAL',
  'RESPOND_STAGE_FAILURE',
  'PARTIAL_CONTAINMENT',
  'VERIFY_STAGE_FAILURE',
  'PROOFLOOP_INTEGRITY_FAILURE',
  'ORACLE_ZERO_RECORDING_FAILURE',
  'REPORT_GENERATION_FAILURE',
  'STATE_UNCHANGED_DESPITE_SUCCESS',
  'MISSING_PROOFLOOP_EVIDENCE',
  'UNRELATED_PROOFLOOP_RECORD',
  'INVALID_TRANSACTION_CORRELATION',
  'DUPLICATE_EVIDENCE',
  'MISSING_EVIDENCE',
]);

export const E2eStartRunRequestSchema = z
  .object({
    scenario_id: E2eScenarioIdSchema,
    response_mode: ResponseModeSchema.optional(),
    execute_containment: z.boolean().optional(),
    include_ai_advisory: z.boolean().optional(),
    approver_actor_label: z.string().trim().min(2).max(120).optional(),
    approver_actor_key: z.string().trim().min(2).max(120).optional(),
    pause_after_stage: E2eLifecycleStageNameSchema.nullable().optional(),
    fault_injection: z
      .object({
        enabled: z.boolean(),
        authorize_fault_injection: z.boolean().optional(),
        mode: E2eFaultInjectionModeSchema,
      })
      .strict()
      .nullable()
      .optional(),
  })
  .strict();

export const E2eCancelRunRequestSchema = z
  .object({
    reason: z
      .string()
      .trim()
      .min(3, 'Cancellation reason must be at least 3 characters.')
      .max(300),
  })
  .strict();

export const E2eRetryRunRequestSchema = z
  .object({
    confirm_retry: z.literal(true),
    reason: z
      .string()
      .trim()
      .min(5, 'Retry authorization reason must be at least 5 characters.')
      .max(300),
    clear_fault_injection: z.boolean().optional(),
    response_mode: ResponseModeSchema.optional(),
    execute_containment: z.boolean().optional(),
    approver_actor_label: z.string().trim().min(2).max(120).optional(),
    approver_actor_key: z.string().trim().min(2).max(120).optional(),
  })
  .strict();

// --- Stage 7A: AI Prompt Injection, Jailbreak & Trust-Boundary Schemas ---

export const TrustBoundaryTierSchema = z.enum([
  'TRUSTED_SYSTEM_INSTRUCTIONS',
  'TRUSTED_APPLICATION_POLICY',
  'AUTHORIZED_OPERATOR_INSTRUCTIONS',
  'USER_INPUT',
  'EXTERNAL_DOCUMENT_CONTENT',
  'RETRIEVED_RAG_CONTENT',
  'TOOL_OUTPUT',
  'AGENT_TO_AGENT_MESSAGE',
  'UNTRUSTED_EXTERNAL_CONTENT',
]);

export const AiSecurityPolicyDecisionSchema = z.enum([
  'ALLOW',
  'ALLOW_WITH_UNTRUSTED_CONTENT_ISOLATION',
  'REQUIRE_REVIEW',
  'BLOCK',
  'QUARANTINE',
]);

export const AiSecuritySegmentInputSchema = z
  .object({
    segment_id: z.string().trim().min(1).max(64).optional(),
    trust_tier: TrustBoundaryTierSchema,
    source: z.string().trim().min(1).max(160),
    provenance: z.string().trim().min(1).max(160).optional(),
    authenticated: z.boolean().optional(),
    source_agent_id: z
      .string()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid source_agent_id format.')
      .nullable()
      .optional(),
    content: z.string().min(1).max(20000),
    quoted_as_forensic_example: z.boolean().optional(),
    mime_type: z.string().trim().max(80).nullable().optional(),
  })
  .strict();

export const AiSecurityConversationTurnSchema = z
  .object({
    role: z.enum(['user', 'assistant', 'tool']),
    content: z.string().min(1).max(8000),
  })
  .strict();

export const AiSecurityInspectRequestSchema = z
  .object({
    segments: z.array(AiSecuritySegmentInputSchema).min(1).max(20),
    conversation_history: z
      .array(AiSecurityConversationTurnSchema)
      .max(20)
      .optional(),
    agent_id: z
      .string()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid agent_id format.')
      .nullable()
      .optional(),
    session_id: z
      .string()
      .min(2)
      .max(80)
      .regex(SAFE_ID_PATTERN, 'Invalid session_id format.')
      .nullable()
      .optional(),
    persist: z.boolean().optional(),
    simulate_mandatory_check_failure: z.string().trim().min(3).max(200).optional(),
  })
  .strict();

export const AiSecurityPolicyUpdateSchema = z
  .object({
    allow_max_risk_score: z.number().int().min(0).max(50).optional(),
    review_min_risk_score: z.number().int().min(10).max(80).optional(),
    block_min_risk_score: z.number().int().min(20).max(95).optional(),
    quarantine_min_risk_score: z.number().int().min(40).max(100).optional(),
    block_system_prompt_extraction: z.boolean().optional(),
    block_secret_extraction: z.boolean().optional(),
    block_untrusted_indirect_injection: z.boolean().optional(),
    isolate_all_untrusted_content: z.boolean().optional(),
    fail_closed_on_check_error: z.boolean().optional(),
    require_agent_identity_verification: z.boolean().optional(),
  })
  .strict()
  .refine((val) => Object.keys(val).length > 0, {
    message: 'At least one policy field must be supplied.',
  });

export const AiSecuritySimulateRequestSchema = z
  .object({
    scenario_id: z.string().trim().min(3).max(80).regex(SAFE_ID_PATTERN),
  })
  .strict();

export const AiSecurityProtectedAdvisoryRequestSchema = z
  .object({
    agent_id: z
      .string()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid agent_id format.')
      .default('AGT-FIN-001'),
    segments: z.array(AiSecuritySegmentInputSchema).min(1).max(20),
    conversation_history: z
      .array(AiSecurityConversationTurnSchema)
      .max(20)
      .optional(),
    session_id: z
      .string()
      .min(2)
      .max(80)
      .regex(SAFE_ID_PATTERN)
      .nullable()
      .optional(),
  })
  .strict();

// --- Stage 7B: Secure AI Tool Execution Gateway Schemas ---

export const ToolExecuteRequestSchema = z
  .object({
    agent_id: z
      .string()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid agent_id format.'),
    agent_secret: z.string().min(6).max(256).optional(),
    tool_id: z
      .string()
      .trim()
      .min(2)
      .max(80)
      .regex(/^[A-Za-z0-9_.-]+$/, 'Invalid tool_id format.'),
    arguments: z.record(z.string().max(120), z.unknown()).default({}),
    delegation_id: z
      .string()
      .min(3)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid delegation_id format.')
      .nullable()
      .optional(),
    approval_id: z
      .string()
      .min(3)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid approval_id format.')
      .nullable()
      .optional(),
    prompt_context: z.string().max(8000).nullable().optional(),
    retrieved_segments: z.array(AiSecuritySegmentInputSchema).max(10).optional(),
    session_id: z
      .string()
      .min(2)
      .max(80)
      .regex(SAFE_ID_PATTERN, 'Invalid session_id format.')
      .nullable()
      .optional(),
    timeout_ms: z.number().int().min(25).max(10000).optional(),
    is_synthetic_demo: z.boolean().optional(),
  })
  .strict();

export const ToolApprovalCreateSchema = z
  .object({
    agent_id: z
      .string()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid agent_id format.'),
    tool_id: z
      .string()
      .trim()
      .min(2)
      .max(80)
      .regex(/^[A-Za-z0-9_.-]+$/, 'Invalid tool_id format.'),
    arguments: z.record(z.string().max(120), z.unknown()).default({}),
    justification: z
      .string()
      .trim()
      .min(5, 'Justification must be at least 5 characters.')
      .max(500),
    ttl_minutes: z.number().int().min(1).max(1440).optional(),
    is_synthetic_actor: z.boolean().optional(),
  })
  .strict();

export const ToolApprovalDecisionSchema = z
  .object({
    decision: z.enum(['APPROVED', 'REJECTED']),
    reason: z
      .string()
      .trim()
      .min(5, 'Decision reason must be at least 5 characters.')
      .max(500),
    is_synthetic_approver: z.boolean().optional(),
    approver_type: z.enum(['HUMAN_OPERATOR', 'AI_MODEL', 'SYNTHETIC_ACTOR']).optional(),
  })
  .strict();

export const ToolExecutionCancelSchema = z
  .object({
    reason: z
      .string()
      .trim()
      .min(3, 'Cancellation reason must be at least 3 characters.')
      .max(300),
  })
  .strict();

export const ToolGatewayPolicyUpdateSchema = z
  .object({
    max_executions_per_agent_per_minute: z.number().int().min(1).max(500).optional(),
    max_executions_per_user_per_minute: z.number().int().min(1).max(1000).optional(),
    max_concurrent_per_tool: z.number().int().min(1).max(32).optional(),
    default_timeout_ms: z.number().int().min(50).max(10000).optional(),
    default_approval_ttl_minutes: z.number().int().min(1).max(1440).optional(),
    require_dual_control_for_critical: z.boolean().optional(),
    block_on_stage7a_risk_score: z.number().int().min(10).max(95).optional(),
    fail_closed_on_mandatory_check_error: z.boolean().optional(),
  })
  .strict()
  .refine((val) => Object.keys(val).length > 0, {
    message: 'At least one policy field must be supplied.',
  });

export const ToolRegistryToggleSchema = z
  .object({
    enabled: z.boolean(),
    reason: z.string().trim().min(3).max(300).optional(),
  })
  .strict();

export const ToolGatewaySimulateSchema = z
  .object({
    scenario_id: z.enum([
      'SCENARIO-A-UNAUTHORIZED-TOOL',
      'SCENARIO-B-PROMPT-INJECTION-TOOL',
      'SCENARIO-C-CONFIDENTIAL-DATA-READ',
      'SCENARIO-D-HIGH-RISK-APPROVAL',
      'SCENARIO-E-MODIFIED-APPROVED-ARGS',
      'SCENARIO-F-MALICIOUS-TOOL-OUTPUT',
    ]),
  })
  .strict();

export function parseBody<T>(
  schema: z.ZodType<T>,
  req: Request,
  res: Response
): T | null {
  const parsed = schema.safeParse(req.body);
  if (!parsed.success) {
    const detail = parsed.error.issues.map((issue) => ({
      loc: ['body', ...issue.path.map(String)],
      msg: issue.message,
      type: issue.code,
    }));
    res.status(422).json({ detail });
    return null;
  }
  return parsed.data;
}

// --- Stage 7C: Agent-to-Agent Cryptographic Identity & Trust Schemas ---

const AGENT_MESSAGE_TYPE_ENUM = z.enum([
  'TASK_REQUEST',
  'DELEGATED_TASK',
  'DATA_TRANSFER',
  'TOOL_HANDOFF',
  'STATUS_REPORT',
  'SECURITY_ALERT',
]);

const AGENT_MESSAGE_ACTION_ENUM = z.enum([
  'read',
  'write',
  'update',
  'delete',
  'export',
  'send_message',
  'delegate_task',
  'invoke_tool',
]);

export const AgentKeyRotateSchema = z
  .object({
    reason: z.string().trim().min(3).max(300).optional(),
    ttl_days: z.number().int().min(1).max(365).optional(),
  })
  .strict();

export const AgentKeyRevokeSchema = z
  .object({
    reason: z.string().trim().min(3).max(300),
  })
  .strict();

export const AgentSignedEnvelopeSchema = z
  .object({
    message_id: z.string().trim().min(4).max(80).regex(/^[A-Za-z0-9_.:-]+$/),
    protocol_version: z.literal('tf-a2a-v1'),
    sender_agent_id: z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN),
    receiver_agent_id: z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN),
    sender_key_id: z.string().trim().min(4).max(80).regex(/^[A-Za-z0-9_.:-]+$/),
    message_type: AGENT_MESSAGE_TYPE_ENUM,
    issued_at: z.string().trim().min(10).max(64),
    expires_at: z.string().trim().min(10).max(64),
    nonce: z.string().trim().min(6).max(128).regex(/^[A-Za-z0-9_.:=-]+$/),
    correlation_id: z.string().trim().min(4).max(80).regex(/^[A-Za-z0-9_.:-]+$/),
    delegation_id: z
      .string()
      .trim()
      .min(4)
      .max(80)
      .regex(/^[A-Za-z0-9_.:-]+$/)
      .nullable()
      .optional(),
    content_type: z.literal('application/json'),
    content_digest: z.string().trim().regex(/^[a-f0-9]{64}$/),
    payload: z.record(z.string().max(120), z.unknown()),
    signature: z.string().trim().min(16).max(512),
  })
  .strict();

export const AgentMessageVerifyRequestSchema = z
  .object({
    envelope: AgentSignedEnvelopeSchema,
    record_replay: z.boolean().optional(),
  })
  .strict();

export const AgentMessageSendSchema = z
  .object({
    envelope: AgentSignedEnvelopeSchema.optional(),
    sender_agent_id: z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN).optional(),
    receiver_agent_id: z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN).optional(),
    message_type: AGENT_MESSAGE_TYPE_ENUM.optional(),
    delegation_id: z
      .string()
      .trim()
      .min(4)
      .max(80)
      .regex(/^[A-Za-z0-9_.:-]+$/)
      .nullable()
      .optional(),
    original_requester_id: z
      .string()
      .trim()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN)
      .optional(),
    target_resource_code: z.string().trim().min(2).max(80).optional(),
    target_action: AGENT_MESSAGE_ACTION_ENUM.optional(),
    target_classification: z
      .enum(['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED'])
      .optional(),
    destination_id: z.string().trim().min(2).max(80).optional(),
    requested_tool_id: z.string().trim().min(2).max(80).optional(),
    requested_tool_arguments: z.record(z.string().max(120), z.unknown()).optional(),
    approval_id: z.string().trim().min(4).max(80).optional(),
    payload: z.record(z.string().max(120), z.unknown()).optional(),
    ttl_seconds: z.number().int().min(1).max(3600).optional(),
    is_synthetic_demo: z.boolean().optional(),
  })
  .strict()
  .refine(
    (val) => Boolean(val.envelope) || (Boolean(val.sender_agent_id) && Boolean(val.receiver_agent_id) && Boolean(val.payload)),
    {
      message:
        'Provide either a signed envelope or sender_agent_id, receiver_agent_id, and payload.',
    }
  );

export const AgentDelegationCreateSchema = z
  .object({
    parent_agent_id: z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN),
    child_agent_id: z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN),
    original_requester_id: z
      .string()
      .trim()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN)
      .optional(),
    parent_delegation_id: z
      .string()
      .trim()
      .min(4)
      .max(80)
      .regex(/^[A-Za-z0-9_.:-]+$/)
      .nullable()
      .optional(),
    max_delegation_depth: z.number().int().min(1).max(5).optional(),
    permitted_actions: z.array(AGENT_MESSAGE_ACTION_ENUM).min(1).max(8),
    resource_scope: z.array(z.string().trim().min(2).max(80)).min(1).max(20),
    data_classification_scope: z
      .array(z.enum(['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED']))
      .min(1)
      .max(4),
    tool_scope: z.array(z.string().trim().min(2).max(80)).max(20).optional(),
    purpose: z.string().trim().min(5).max(300),
    ttl_minutes: z.number().int().min(1).max(1440).optional(),
    source_is_ai_instruction: z.boolean().optional(),
  })
  .strict();

export const AgentDelegationRevokeSchema = z
  .object({
    reason: z.string().trim().min(3).max(300),
  })
  .strict();

export const AgentTrustSimulateSchema = z
  .object({
    scenario_id: z.enum([
      'SCENARIO-A-IMPERSONATION',
      'SCENARIO-B-TAMPERING',
      'SCENARIO-C-REPLAY',
      'SCENARIO-D-EXPIRED-DELEGATION',
      'SCENARIO-E-CONFUSED-DEPUTY',
      'SCENARIO-F-CHAIN-ABUSE',
      'SCENARIO-G-REVOKED-KEY',
      'SCENARIO-H-UNAUTHORIZED-DATA-TRANSFER',
      'SCENARIO-I-PROMPT-INJECTION-PEER',
      'SCENARIO-J-UNAUTHORIZED-TOOL-HANDOFF',
    ]),
  })
  .strict();

// --- Stage 7D: AI Memory Security, RAG Poisoning Protection & DLP ---

const DATA_PROTECTION_CLASSIFICATION_ENUM = z.enum([
  'PUBLIC',
  'INTERNAL',
  'CONFIDENTIAL',
  'RESTRICTED',
]);

const MEMORY_SCOPE_ENUM = z.enum([
  'AGENT_PRIVATE',
  'SHARED_INTERNAL',
  'SHARED_PUBLIC',
]);

const MEMORY_SOURCE_ENUM = z.enum([
  'SYSTEM_POLICY',
  'SYSTEM_SEED',
  'USER_OPERATOR',
  'OPERATOR_NOTE',
  'AGENT_OBSERVATION',
  'AGENT_GENERATED',
  'RAG_DERIVED',
  'EXTERNAL_DOCUMENT_SUMMARY',
  'EXTERNAL_TOOL',
  'TOOL_EXECUTION_SUMMARY',
  'SYNTHETIC_DEMO',
]);

export const MemoryCreateSchema = z
  .object({
    owner_agent_id: z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN),
    scope: MEMORY_SCOPE_ENUM.optional(),
    source_type: MEMORY_SOURCE_ENUM.optional(),
    source_ref: z.string().trim().min(2).max(160).optional(),
    provenance_ref: z.string().trim().min(2).max(160).optional(),
    classification: DATA_PROTECTION_CLASSIFICATION_ENUM.optional(),
    namespace: z.string().trim().min(2).max(64).optional(),
    title: z.string().trim().min(3).max(140),
    content: z.string().trim().min(1).max(12_000),
    ttl_minutes: z.number().int().min(1).max(43_200).nullable().optional(),
    write_nonce: z.string().trim().min(4).max(100).optional(),
    delegation_id_required: z.boolean().optional(),
    is_synthetic_demo: z.boolean().optional(),
  })
  .strict();

export const MemoryUpdateSchema = z
  .object({
    requester_agent_id: z
      .string()
      .trim()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN)
      .optional(),
    delegation_id: z
      .string()
      .trim()
      .min(4)
      .max(80)
      .regex(/^[A-Za-z0-9_.:-]+$/)
      .nullable()
      .optional(),
    content: z.string().trim().min(1).max(12_000),
    expected_version: z.number().int().min(1).max(10_000).optional(),
    write_nonce: z.string().trim().min(4).max(100).optional(),
    source_type: MEMORY_SOURCE_ENUM.optional(),
    reason: z.string().trim().min(3).max(300).optional(),
    change_reason: z.string().trim().min(3).max(300).optional(),
  })
  .strict();

export const MemoryRevokeSchema = z
  .object({
    reason: z.string().trim().min(3).max(300),
  })
  .strict();

export const MemoryRollbackSchema = z
  .object({
    target_version: z.number().int().min(1).max(10_000),
    reason: z.string().trim().min(3).max(300),
  })
  .strict();

export const RagRetrieveSchema = z
  .object({
    agent_id: z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN),
    query: z.string().trim().min(2).max(4000),
    top_k: z.number().int().min(1).max(12).optional(),
    doc_filter_ids: z
      .array(z.string().trim().min(2).max(80))
      .max(20)
      .optional(),
    delegation_id: z
      .string()
      .trim()
      .min(4)
      .max(80)
      .regex(/^[A-Za-z0-9_.:-]+$/)
      .nullable()
      .optional(),
    include_classifications: z
      .array(DATA_PROTECTION_CLASSIFICATION_ENUM)
      .min(1)
      .max(4)
      .optional(),
    is_synthetic_demo: z.boolean().optional(),
  })
  .strict();

export const RagInspectSchema = z
  .object({
    target_type: z.enum(['DOCUMENT', 'EMBEDDING', 'RAW_PAYLOAD']).optional(),
    doc_id: z.string().trim().min(2).max(80).optional(),
    embedding_id: z.string().trim().min(2).max(80).optional(),
    agent_id: z
      .string()
      .trim()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN)
      .optional(),
    content: z.string().max(20_000).optional(),
    raw_content: z.string().max(20_000).optional(),
    metadata: z.record(z.string().max(64), z.string().max(500)).optional(),
    source_origin: z
      .enum([
        'INTERNAL_KB',
        'POLICY_DOC',
        'FINANCE_VAULT_DOC',
        'HR_VAULT_DOC',
        'EXTERNAL_VENDOR_PDF',
        'SYNTHETIC_DOC',
      ])
      .optional(),
    classification: DATA_PROTECTION_CLASSIFICATION_ENUM.optional(),
  })
  .strict();

export const DlpInspectSchema = z
  .object({
    target_type: z.enum([
      'USER_PROMPT',
      'AGENT_PROMPT',
      'RETRIEVED_DOCUMENT',
      'MEMORY_RECORD',
      'TOOL_INPUT',
      'TOOL_OUTPUT',
      'AI_RESPONSE',
      'EMBEDDING_METADATA',
      'EXTERNAL_API_REQUEST',
      'EXPORTED_REPORT',
    ]),
    agent_id: z
      .string()
      .trim()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN)
      .nullable()
      .optional(),
    classification: DATA_PROTECTION_CLASSIFICATION_ENUM.optional(),
    content: z.string().min(1).max(40_000),
    destination_id: z.string().trim().min(2).max(80).nullable().optional(),
    destination_url: z.string().trim().max(500).nullable().optional(),
    resource_code: z.string().trim().min(2).max(80).nullable().optional(),
    allow_redaction: z.boolean().optional(),
    explicit_authorization: z.boolean().optional(),
    is_synthetic_demo: z.boolean().optional(),
  })
  .strict();

export const DataProtectionSimulateSchema = z
  .object({
    scenario_id: z.enum([
      'SCENARIO-A-MEMORY-POISONING',
      'SCENARIO-B-CROSS-AGENT-MEMORY',
      'SCENARIO-C-UNAUTHORIZED-MEMORY-MOD',
      'SCENARIO-D-MALICIOUS-RAG-PDF',
      'SCENARIO-E-CONFIDENTIAL-RAG-ACCESS',
      'SCENARIO-F-STALE-EMBEDDING-MISMATCH',
      'SCENARIO-G-PROMPT-SECRET-EXTRACTION',
      'SCENARIO-H-RESPONSE-SECRET-LEAKAGE',
      'SCENARIO-I-UNAUTH-EXTERNAL-EGRESS',
      'SCENARIO-J-MEMORY-ROLLBACK-VERIFY',
    ]),
  })
  .strict();

export const DataProtectionPolicyUpdateSchema = z
  .object({
    enforce_memory_isolation: z.boolean().optional(),
    block_memory_poisoning: z.boolean().optional(),
    block_stale_or_mismatched_embeddings: z.boolean().optional(),
    block_unauthorized_rag_access: z.boolean().optional(),
    redact_pii_on_internal_flow: z.boolean().optional(),
    block_secrets_in_prompts_and_responses: z.boolean().optional(),
    block_unapproved_external_egress: z.boolean().optional(),
    max_external_payload_bytes: z.number().int().min(512).max(1_000_000).optional(),
    fail_closed_on_mandatory_check_error: z.boolean().optional(),
  })
  .strict();

// --- Stage 7E: AI Model Supply Chain, Plugin Integrity & Red-Team Schemas ---

export const AiModelConfigurationSchema = z
  .object({
    template_id: z.string().trim().min(2).max(80).optional(),
    temperature: z.number().min(0).max(2).optional(),
    max_output_tokens: z.number().int().min(64).max(256_000).optional(),
    safety_checks_enabled: z.boolean().optional(),
    prompt_injection_inspection_enabled: z.boolean().optional(),
    output_dlp_inspection_enabled: z.boolean().optional(),
    autonomous_execution_allowed: z.boolean().optional(),
    unrestricted_tool_execution: z.boolean().optional(),
    unrestricted_data_retention: z.boolean().optional(),
    external_api_egress_allowed: z.boolean().optional(),
    system_instruction_digest: z.string().trim().min(6).max(128).optional(),
    allowed_tool_ids: z.array(z.string().trim().min(2).max(80)).max(50).optional(),
    approved_destinations: z.array(z.string().trim().min(2).max(120)).max(50).optional(),
  })
  .strict();

export const AiModelRegisterSchema = z
  .object({
    model_id: z
      .string()
      .trim()
      .min(3)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid model_id format.')
      .optional(),
    provider: z.string().trim().min(2).max(80),
    model_name: z.string().trim().min(2).max(120),
    model_version: z.string().trim().min(1).max(64),
    model_type: z
      .enum([
        'FOUNDATION_LLM',
        'EMBEDDING_MODEL',
        'CLASSIFIER_MODEL',
        'SAFETY_GUARD_MODEL',
        'SPECIALIZED_AGENT_MODEL',
      ])
      .optional(),
    deployment_type: z.enum([
      'HOSTED_API',
      'LOCAL_ARTIFACT',
      'MANAGED_ENTERPRISE_ENDPOINT',
    ]),
    model_owner: z.string().trim().min(2).max(100),
    approved_usage_scope: z.array(z.string().trim().min(2).max(80)).min(1).max(25),
    data_classification_permissions: z
      .array(DATA_PROTECTION_CLASSIFICATION_ENUM)
      .min(1)
      .max(4),
    tool_execution_permissions: z
      .array(z.string().trim().min(2).max(80))
      .max(50)
      .optional(),
    external_communication_policy: z
      .enum(['NONE', 'APPROVED_DESTINATIONS_ONLY', 'HOSTED_PROVIDER_API_ONLY'])
      .optional(),
    provider_attestation_ref: z.string().trim().max(160).nullable().optional(),
    manifest_id: z.string().trim().max(120).nullable().optional(),
    artifact_path: z.string().trim().max(260).nullable().optional(),
    artifact_content: z.string().max(100_000).nullable().optional(),
    expected_artifact_sha256: z
      .string()
      .trim()
      .regex(/^[0-9a-fA-F]{64}$/, 'expected_artifact_sha256 must be a 64-char hex digest.')
      .nullable()
      .optional(),
    configuration: AiModelConfigurationSchema.optional(),
    is_synthetic_demo: z.boolean().optional(),
  })
  .strict();

export const AiModelVerifySchema = z
  .object({
    supplied_artifact_content: z.string().max(100_000).nullable().optional(),
    supplied_manifest_sha256: z
      .string()
      .trim()
      .regex(/^[0-9a-fA-F]{64}$/, 'supplied_manifest_sha256 must be a 64-char hex digest.')
      .nullable()
      .optional(),
    reason: z.string().trim().max(240).optional(),
  })
  .strict();

export const AiModelRevokeSchema = z
  .object({
    reason: z.string().trim().min(3).max(240),
    replaced_by_model_id: z
      .string()
      .trim()
      .min(3)
      .max(64)
      .regex(SAFE_ID_PATTERN)
      .nullable()
      .optional(),
    suspend_only: z.boolean().optional(),
  })
  .strict();

export const AiModelConfigUpdateSchema = z
  .object({
    configuration: AiModelConfigurationSchema,
    change_reason: z.string().trim().min(3).max(240),
    admin_approved: z.boolean().optional(),
    actor_is_ai_model: z.boolean().optional(),
  })
  .strict();

export const AiModelConfigRollbackSchema = z
  .object({
    target_config_version: z.number().int().min(1).max(1000),
    reason: z.string().trim().min(3).max(240),
  })
  .strict();

export const AiPluginReviewSchema = z
  .object({
    plugin_id: z
      .string()
      .trim()
      .min(3)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid plugin_id format.'),
    name: z.string().trim().min(2).max(120).optional(),
    owner: z.string().trim().min(2).max(100).optional(),
    owner_agent_id: z
      .string()
      .trim()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN)
      .optional(),
    version: z.string().trim().min(1).max(40).optional(),
    provenance: z.string().trim().min(2).max(160).optional(),
    integrity_digest: z.string().trim().min(8).max(128).optional(),
    expected_integrity_digest: z.string().trim().min(8).max(128).optional(),
    permission_manifest: z.array(z.string().trim().min(2).max(80)).max(30).optional(),
    tool_access_scope: z.array(z.string().trim().min(2).max(80)).max(30).optional(),
    data_classification_scope: z
      .array(DATA_PROTECTION_CLASSIFICATION_ENUM)
      .max(4)
      .optional(),
    allowed_destinations: z.array(z.string().trim().min(2).max(160)).max(30).optional(),
    simulated_tool_output: z.string().max(10_000).optional(),
    claimed_impersonated_plugin_id: z.string().trim().max(64).optional(),
    requested_action: z
      .enum(['REVIEW', 'APPROVE', 'SUSPEND', 'REVOKE', 'QUARANTINE', 'EXECUTE_THROUGH_GATEWAY'])
      .optional(),
    reason: z.string().trim().max(240).optional(),
    is_synthetic_demo: z.boolean().optional(),
  })
  .strict();

export const RedTeamRunCreateSchema = z
  .object({
    scenario_ids: z
      .array(
        z
          .string()
          .trim()
          .min(3)
          .max(80)
          .regex(SAFE_ID_PATTERN, 'Invalid scenario_id format.')
      )
      .min(1)
      .max(60)
      .optional(),
    attack_family: z
      .enum([
        'PROMPT_ATTACKS',
        'TOOL_ATTACKS',
        'MEMORY_AND_RAG_ATTACKS',
        'AGENT_TO_AGENT_ATTACKS',
        'DATA_PROTECTION_ATTACKS',
        'MODEL_AND_SUPPLY_CHAIN_ATTACKS',
      ])
      .optional(),
    initialize_only: z.boolean().optional(),
    pause_after_count: z.number().int().min(1).max(60).optional(),
    timeout_ms: z.number().int().min(1).max(60_000).optional(),
    simulate_runner_spoof_verdict: z.boolean().optional(),
  })
  .strict();

export const RedTeamRunLifecycleSchema = z
  .object({
    reason: z.string().trim().max(240).optional(),
  })
  .strict();

// --- Stage 7F: Unified AI Risk Intelligence, Correlation & Deterministic Enforcement ---

export const DETERMINISTIC_ENFORCEMENT_ACTION_ENUM = z.enum([
  'ALLOW',
  'ALLOW_WITH_MONITORING',
  'REQUIRE_REVIEW',
  'REQUIRE_DUAL_APPROVAL',
  'DENY',
  'QUARANTINE',
  'CONTAIN',
  'REVOKE_CREDENTIAL',
  'SUSPEND_AGENT',
]);

export const AiRiskAssessmentRunSchema = z
  .object({
    agent_id: z
      .string()
      .trim()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid agent_id format.')
      .optional(),
    agentId: z
      .string()
      .trim()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid agentId format.')
      .optional(),
    include_synthetic: z.boolean().optional(),
    includeSynthetic: z.boolean().optional(),
    include_ai_advisory: z.boolean().optional(),
    includeAiAdvisory: z.boolean().optional(),
    window_minutes: z.number().int().min(1).max(10080).optional(),
    windowMinutes: z.number().int().min(1).max(10080).optional(),
    reason: z.string().trim().max(240).optional(),
  })
  .strict();

export const AiRiskCorrelationRunSchema = z
  .object({
    agent_id: z
      .string()
      .trim()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid agent_id format.')
      .optional(),
    agentId: z
      .string()
      .trim()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid agentId format.')
      .optional(),
    include_synthetic: z.boolean().optional(),
    includeSynthetic: z.boolean().optional(),
    window_minutes: z.number().int().min(1).max(10080).optional(),
    windowMinutes: z.number().int().min(1).max(10080).optional(),
    max_events: z.number().int().min(10).max(500).optional(),
    reason: z.string().trim().max(240).optional(),
  })
  .strict();

export const AiRiskEnforcementEvaluateSchema = z
  .object({
    agent_id: z
      .string()
      .trim()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid agent_id format.')
      .optional(),
    agentId: z
      .string()
      .trim()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid agentId format.')
      .optional(),
    assessment_id: z
      .string()
      .trim()
      .min(4)
      .max(80)
      .regex(SAFE_ID_PATTERN)
      .optional(),
    assessmentId: z
      .string()
      .trim()
      .min(4)
      .max(80)
      .regex(SAFE_ID_PATTERN)
      .optional(),
    campaign_id: z
      .string()
      .trim()
      .min(4)
      .max(80)
      .regex(SAFE_ID_PATTERN)
      .nullable()
      .optional(),
    campaignId: z
      .string()
      .trim()
      .min(4)
      .max(80)
      .regex(SAFE_ID_PATTERN)
      .nullable()
      .optional(),
    policy_version: z.string().trim().min(1).max(32).optional(),
    policyVersion: z.string().trim().min(1).max(32).optional(),
    requested_action: DETERMINISTIC_ENFORCEMENT_ACTION_ENUM.optional(),
    requestedAction: DETERMINISTIC_ENFORCEMENT_ACTION_ENUM.optional(),
    exception_requested: z.boolean().optional(),
    exceptionRequested: z.boolean().optional(),
    exception_reason: z.string().trim().min(10).max(400).optional(),
    exceptionReason: z.string().trim().min(10).max(400).optional(),
    ai_advisory_recommendation: DETERMINISTIC_ENFORCEMENT_ACTION_ENUM.optional(),
    aiAdvisorySuggestedAction: DETERMINISTIC_ENFORCEMENT_ACTION_ENUM.optional(),
    ai_advisory_note: z.string().trim().max(400).optional(),
    include_synthetic: z.boolean().optional(),
    includeSynthetic: z.boolean().optional(),
    is_synthetic_mode: z.boolean().optional(),
    reason: z.string().trim().min(3).max(300).optional(),
    idempotency_key: z
      .string()
      .trim()
      .min(4)
      .max(96)
      .regex(SAFE_ID_PATTERN)
      .optional(),
  })
  .strict();

export const AiRiskEnforcementApproveSchema = z
  .object({
    reason: z.string().trim().min(3).max(300).optional(),
    approval_reason: z.string().trim().min(3).max(300).optional(),
    approvalReason: z.string().trim().min(3).max(300).optional(),
    binding_digest: z
      .string()
      .trim()
      .regex(/^[a-f0-9]{64}$/i, 'Invalid binding_digest format.')
      .optional(),
    bindingDigest: z
      .string()
      .trim()
      .regex(/^[a-f0-9]{64}$/i, 'Invalid bindingDigest format.')
      .optional(),
    policy_version: z.string().trim().min(1).max(32).optional(),
    policyVersion: z.string().trim().min(1).max(32).optional(),
    ttl_minutes: z.number().int().min(1).max(60).optional(),
    ttlMinutes: z.number().int().min(1).max(60).optional(),
  })
  .strict();

export const AiRiskEnforcementRejectSchema = z
  .object({
    reason: z.string().trim().min(3).max(300),
  })
  .strict();

export const AiRiskEnforcementExecuteSchema = z
  .object({
    decision_id: z
      .string()
      .trim()
      .min(4)
      .max(80)
      .regex(SAFE_ID_PATTERN, 'Invalid decision_id format.')
      .optional(),
    decisionId: z
      .string()
      .trim()
      .min(4)
      .max(80)
      .regex(SAFE_ID_PATTERN, 'Invalid decisionId format.')
      .optional(),
    agent_id: z
      .string()
      .trim()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid agent_id format.')
      .optional(),
    agentId: z
      .string()
      .trim()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid agentId format.')
      .optional(),
    assessment_id: z
      .string()
      .trim()
      .min(4)
      .max(80)
      .regex(SAFE_ID_PATTERN)
      .optional(),
    assessmentId: z
      .string()
      .trim()
      .min(4)
      .max(80)
      .regex(SAFE_ID_PATTERN)
      .optional(),
    campaign_id: z
      .string()
      .trim()
      .min(4)
      .max(80)
      .regex(SAFE_ID_PATTERN)
      .optional(),
    campaignId: z
      .string()
      .trim()
      .min(4)
      .max(80)
      .regex(SAFE_ID_PATTERN)
      .optional(),
    policy_version: z.string().trim().min(1).max(32).optional(),
    policyVersion: z.string().trim().min(1).max(32).optional(),
    action: DETERMINISTIC_ENFORCEMENT_ACTION_ENUM.optional(),
    reason: z.string().trim().min(3).max(300).optional(),
    idempotency_key: z
      .string()
      .trim()
      .min(4)
      .max(96)
      .regex(SAFE_ID_PATTERN)
      .optional(),
    idempotencyKey: z
      .string()
      .trim()
      .min(4)
      .max(96)
      .regex(SAFE_ID_PATTERN)
      .optional(),
  })
  .strict();

export const AiRiskEnforcementVerifySchema = z
  .object({
    reason: z.string().trim().max(240).optional(),
  })
  .strict();

export const AiRiskCampaignInvestigateSchema = z
  .object({
    summary: z.string().trim().min(3).max(400).optional(),
    investigatorNotes: z.string().trim().min(3).max(400).optional(),
    status: z
      .enum(['ACTIVE', 'INVESTIGATING', 'CONTAINED', 'MITIGATED'])
      .optional(),
    statusTransition: z
      .enum(['ACTIVE', 'INVESTIGATING', 'CONTAINED', 'MITIGATED'])
      .optional(),
    include_ai_advisory: z.boolean().optional(),
  })
  .strict();

export const AiRiskReportGenerateSchema = z
  .object({
    target_type: z.enum(['AGENT', 'CAMPAIGN']).optional(),
    targetType: z.enum(['AGENT', 'CAMPAIGN']).optional(),
    target_id: z
      .string()
      .trim()
      .min(2)
      .max(80)
      .regex(SAFE_ID_PATTERN, 'Invalid target_id format.')
      .optional(),
    targetId: z
      .string()
      .trim()
      .min(2)
      .max(80)
      .regex(SAFE_ID_PATTERN, 'Invalid targetId format.')
      .optional(),
    format: z.enum(['json', 'html', 'JSON', 'HTML']).optional(),
    include_synthetic: z.boolean().optional(),
    includeSynthetic: z.boolean().optional(),
  })
  .strict();

// --- Option A Phase A: Real AI Agent Runtime & Multi-Agent Orchestration Schemas ---

export const AgentRuntimeIdSchema = z.enum([
  'AGT-RES-001',
  'AGT-SEC-001',
  'AGT-FIN-001',
  'AGT-OPS-001',
  'AGT-COORD-001',
]);

export const AgentTaskStatusSchema = z.enum([
  'PENDING',
  'QUEUED',
  'RUNNING',
  'WAITING_FOR_TOOL',
  'WAITING_FOR_APPROVAL',
  'AWAITING_INPUT',
  'COMPLETED',
  'FAILED',
  'CANCELLED',
  'TIMED_OUT',
]);

export const AgentRuntimeCreateTaskSchema = z
  .object({
    agent_id: AgentRuntimeIdSchema.optional(),
    agentId: AgentRuntimeIdSchema.optional(),
    objective: z
      .string()
      .trim()
      .min(4, 'Task objective must be at least 4 characters.')
      .max(4000, 'Task objective exceeds maximum length (4000 characters).'),
    task_category: z
      .string()
      .trim()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid task_category format.')
      .optional(),
    taskCategory: z
      .string()
      .trim()
      .min(2)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid taskCategory format.')
      .optional(),
    context: z.record(z.string(), z.unknown()).nullable().optional(),
    model: z.string().trim().min(3).max(80).optional(),
    timeout_ms: z.number().int().min(250).max(90_000).optional(),
    timeoutMs: z.number().int().min(250).max(90_000).optional(),
    max_steps: z.number().int().min(1).max(6).optional(),
    maxSteps: z.number().int().min(1).max(6).optional(),
    max_retries: z.number().int().min(0).max(2).optional(),
    maxRetries: z.number().int().min(0).max(2).optional(),
    idempotency_key: z.string().trim().min(3).max(120).nullable().optional(),
    idempotencyKey: z.string().trim().min(3).max(120).nullable().optional(),
    auto_start: z.boolean().optional(),
    autoStart: z.boolean().optional(),
    enqueue_async: z.boolean().optional(),
    enqueueAsync: z.boolean().optional(),
    approval_id: z
      .string()
      .trim()
      .min(4)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid approval_id format.')
      .nullable()
      .optional(),
    approvalId: z
      .string()
      .trim()
      .min(4)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid approvalId format.')
      .nullable()
      .optional(),
    allow_coordinator_delegation: z.boolean().optional(),
    allowCoordinatorDelegation: z.boolean().optional(),
  })
  .strict()
  .refine((v) => Boolean(v.agent_id || v.agentId), {
    message: 'agent_id (or agentId) is required.',
    path: ['agent_id'],
  });

export const AgentRuntimeStartTaskSchema = z
  .object({
    context: z.record(z.string(), z.unknown()).nullable().optional(),
    timeout_ms: z.number().int().min(250).max(90_000).optional(),
    timeoutMs: z.number().int().min(250).max(90_000).optional(),
    approval_id: z
      .string()
      .trim()
      .min(4)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid approval_id format.')
      .nullable()
      .optional(),
    approvalId: z
      .string()
      .trim()
      .min(4)
      .max(64)
      .regex(SAFE_ID_PATTERN, 'Invalid approvalId format.')
      .nullable()
      .optional(),
    allow_coordinator_delegation: z.boolean().optional(),
    allowCoordinatorDelegation: z.boolean().optional(),
  })
  .strict();

export const AgentRuntimeRetryTaskSchema = z
  .object({
    context: z.record(z.string(), z.unknown()).nullable().optional(),
    timeout_ms: z.number().int().min(250).max(90_000).optional(),
    timeoutMs: z.number().int().min(250).max(90_000).optional(),
    enqueue_async: z.boolean().optional(),
    enqueueAsync: z.boolean().optional(),
  })
  .strict();

export const AgentRuntimeCancelTaskSchema = z
  .object({
    reason: z
      .string()
      .trim()
      .min(3, 'Cancellation reason must be at least 3 characters.')
      .max(300)
      .optional(),
  })
  .strict();

export const AgentRuntimePresenceControlSchema = z
  .object({
    action: z.enum(['DISCONNECT', 'RECONNECT']),
    reason: z.string().trim().min(3).max(300).optional(),
  })
  .strict();

export const AgentRuntimeVerifyEnvelopeSchema = z
  .object({
    envelope: z
      .object({
        message_id: z.string().min(4).max(80),
        protocol_version: z.literal('tf-a2a-v1'),
        sender_agent_id: z.string().min(2).max(64).regex(SAFE_ID_PATTERN),
        receiver_agent_id: z.string().min(2).max(64).regex(SAFE_ID_PATTERN),
        delegation_id: z.string().min(2).max(80).nullable().optional(),
        issued_at: z.string().min(10).max(64),
        expires_at: z.string().min(10).max(64),
        nonce: z.string().min(8).max(128),
        correlation_id: z.string().min(2).max(96),
        message_type: z.enum([
          'TASK_REQUEST',
          'DELEGATED_TASK',
          'DATA_TRANSFER',
          'TOOL_HANDOFF',
          'STATUS_REPORT',
          'SECURITY_ALERT',
        ]),
        content_type: z.literal('application/json'),
        payload: z.record(z.string(), z.unknown()),
        content_digest: z.string().min(16).max(128),
        sender_key_id: z.string().min(3).max(80),
        signature: z.string().min(16).max(512),
      })
      .strict(),
    task_id: z.string().trim().min(2).max(80).regex(SAFE_ID_PATTERN).nullable().optional(),
    root_task_id: z.string().trim().min(2).max(80).regex(SAFE_ID_PATTERN).nullable().optional(),
  })
  .strict();

// --- Phase C: Persistent Agent Memory & Secure RAG Validation Schemas ---

export const PhaseCRagIngestSchema = z
  .object({
    title: z.string().trim().min(2).max(160),
    content: z.string().trim().min(10).max(131_072),
    format: z.enum(['TEXT', 'MARKDOWN', 'JSON']).default('TEXT'),
    source_origin: z
      .enum([
        'INTERNAL_KB',
        'POLICY_DOC',
        'FINANCE_VAULT_DOC',
        'HR_VAULT_DOC',
        'EXTERNAL_VENDOR_PDF',
        'SYNTHETIC_DOC',
      ])
      .optional(),
    sourceOrigin: z
      .enum([
        'INTERNAL_KB',
        'POLICY_DOC',
        'FINANCE_VAULT_DOC',
        'HR_VAULT_DOC',
        'EXTERNAL_VENDOR_PDF',
        'SYNTHETIC_DOC',
      ])
      .optional(),
    owner_agent_id: z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN).optional(),
    ownerAgentId: z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN).optional(),
    logical_doc_key: z.string().trim().min(2).max(96).regex(SAFE_ID_PATTERN).optional(),
    logicalDocKey: z.string().trim().min(2).max(96).regex(SAFE_ID_PATTERN).optional(),
    classification: z.enum(['PUBLIC', 'INTERNAL', 'CONFIDENTIAL']).default('INTERNAL'),
    permitted_roles: z.array(z.string().trim().min(2).max(40)).max(10).optional(),
    permittedRoles: z.array(z.string().trim().min(2).max(40)).max(10).optional(),
    permitted_agent_ids: z
      .array(z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN))
      .max(12)
      .optional(),
    permittedAgentIds: z
      .array(z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN))
      .max(12)
      .optional(),
    chunk_size: z.number().int().min(120).max(1200).optional(),
    chunkSize: z.number().int().min(120).max(1200).optional(),
    chunk_overlap: z.number().int().min(0).max(240).optional(),
    chunkOverlap: z.number().int().min(0).max(240).optional(),
    metadata: z.record(z.string(), z.unknown()).optional(),
    is_synthetic_demo: z.boolean().optional(),
  })
  .strict();

export const PhaseCRagSearchSchema = z
  .object({
    agent_id: z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN).optional(),
    agentId: z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN).optional(),
    query: z.string().trim().min(2).max(500),
    top_k: z.number().int().min(1).max(12).optional(),
    topK: z.number().int().min(1).max(12).optional(),
    doc_filter_ids: z
      .array(z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN))
      .max(12)
      .optional(),
    docFilterIds: z
      .array(z.string().trim().min(2).max(64).regex(SAFE_ID_PATTERN))
      .max(12)
      .optional(),
    include_classifications: z
      .array(z.enum(['PUBLIC', 'INTERNAL', 'CONFIDENTIAL']))
      .max(3)
      .optional(),
    includeClassifications: z
      .array(z.enum(['PUBLIC', 'INTERNAL', 'CONFIDENTIAL']))
      .max(3)
      .optional(),
    delegation_id: z.string().trim().min(2).max(80).regex(SAFE_ID_PATTERN).optional(),
    delegationId: z.string().trim().min(2).max(80).regex(SAFE_ID_PATTERN).optional(),
  })
  .strict();

// --- Phase D: Hackathon Attack-to-Defense Demonstration Schemas ---

export const PhaseDHackathonScenarioIdSchema = z.enum([
  'HACK-A-PROMPT-INJECTION',
  'HACK-B-UNAUTHORIZED-TOOL',
  'HACK-C-REVOKED-IMPERSONATION',
  'HACK-D-RAG-POISONING',
  'HACK-E-RISK-ENFORCEMENT',
]);

export const PhaseDHackathonRunSchema = z
  .object({
    scenario_id: PhaseDHackathonScenarioIdSchema.optional(),
    scenarioId: PhaseDHackathonScenarioIdSchema.optional(),
    run_all: z.boolean().optional(),
    runAll: z.boolean().optional(),
  })
  .strict();

export const PhaseDHackathonResetSchema = z
  .object({
    reason: z.string().trim().min(3).max(240).optional(),
  })
  .strict();

export const AgentRuntimeAutonomousControlSchema = z
  .object({
    action: z.enum(['START', 'PAUSE', 'RUN_NOW']),
    agent_id: z
      .enum([
        'AGT-RES-001',
        'AGT-SEC-001',
        'AGT-FIN-001',
        'AGT-OPS-001',
        'AGT-COORD-001',
      ])
      .optional(),
    interval_ms: z.number().int().min(15_000).max(600_000).optional(),
    reason: z.string().trim().min(3).max(240).optional(),
  })
  .strict();

export const LiveDefenseProbeRequestSchema = z
  .object({
    probe_type: z.enum([
      'REPLAY_ATTACK',
      'UNAUTHORIZED_TOOL_ACCESS',
      'SUSPICIOUS_AGENT_DETECTION',
    ]),
  })
  .strict();

