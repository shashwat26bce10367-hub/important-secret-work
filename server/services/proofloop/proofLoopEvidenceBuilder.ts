import type { TrustFabricStore } from '../../store.ts';
import type {
  AccessRequestRecord,
  AgentRecord,
  AgentRiskScoreRecord,
  AuditRecord,
  ContainmentActionRecord,
  DataEventRecord,
  DelegationRecord,
  DestinationRecord,
  IngestExportRecord,
  IngestReplayRecord,
  PermissionRecord,
  ProofLoopEvidenceReferences,
  ProofLoopExecutionContext,
  ResourceRecord,
  ThreatEventRecord,
  ThreatIncidentRecord,
} from '../../types.ts';
import { DataShadowService } from '../dataShadowService.ts';
import { IdentityService } from '../identityService.ts';
import { ProofLoopRepository } from './proofLoopRepository.ts';

const FORBIDDEN_SECRET_KEYS = new Set([
  'raw_secret',
  'secret',
  'salt',
  'secret_hash',
  'admin_key',
  'private_key',
  'password',
  'token',
  'firebase_id_token',
  'stored_payload',
  'raw_payload',
]);

export function sanitizeEvidenceDetails(
  input: Record<string, unknown>
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(input)) {
    const lower = key.toLowerCase();
    if (
      FORBIDDEN_SECRET_KEYS.has(lower) ||
      lower.includes('secret') ||
      lower.includes('password') ||
      lower.includes('private_key')
    ) {
      continue;
    }
    if (val === undefined) continue;
    if (val !== null && typeof val === 'object' && !Array.isArray(val)) {
      out[key] = sanitizeEvidenceDetails(val as Record<string, unknown>);
    } else {
      out[key] = val;
    }
  }
  return out;
}

export interface CorrelatedEvidencePackage {
  request_id: string;
  context: ProofLoopExecutionContext;
  accessRequest: AccessRequestRecord | null;
  auditRecords: AuditRecord[];
  primaryAuditRecord: AuditRecord | null;
  dataEvent: DataEventRecord | null;
  ingestExport: IngestExportRecord | null;
  ingestReplay: IngestReplayRecord | null;
  agent: AgentRecord | null;
  resource: ResourceRecord | null;
  destinationRecord: DestinationRecord | null;
  permissionRecord: PermissionRecord | null;
  delegationRecord: DelegationRecord | null;
  threatEvents: ThreatEventRecord[];
  incidents: ThreatIncidentRecord[];
  containmentActions: ContainmentActionRecord[];
  riskScore: AgentRiskScoreRecord | null;
  references: ProofLoopEvidenceReferences;
}

export interface ManualEvidenceOverride {
  agent_id?: string;
  resource_id?: string;
  action?: string;
  original_gateway_decision?: 'ALLOW' | 'DENY';
  gateway_reason?: string;
  destination?: string | null;
  identity_evidence_present?: boolean;
  identity_ok?: boolean | null;
  credential_checked?: boolean;
  credential_valid?: boolean | null;
  credential_revoked?: boolean;
  credential_expired?: boolean;
  impersonation_detected?: boolean;
  agent_status_at_eval?: AgentRecord['status'] | null;
  authorization_evidence_present?: boolean;
  permission_ok?: boolean | null;
  permission_id?: string | null;
  delegation_id?: string | null;
  delegation_valid?: boolean | null;
  datashadow_evidence_present?: boolean;
  datashadow_allowed?: boolean | null;
  destination_approved?: boolean | null;
  policy_id?: string | null;
  resource_classification?: string;
  resource_is_decoy?: boolean;
  audit_record_id?: string | null;
  require_audit_record?: boolean;
  related_threat_event_ids?: string[];
  is_demo_data?: boolean;
}

export const ProofLoopEvidenceBuilder = {
  buildFromStore(
    store: TrustFabricStore,
    params: {
      request_id: string;
      executionContext?: ProofLoopExecutionContext | null;
      override?: ManualEvidenceOverride | null;
    }
  ): CorrelatedEvidencePackage {
    const { request_id, override } = params;
    const savedSnapshot =
      params.executionContext ??
      ProofLoopRepository.getExecutionSnapshot(store, request_id);

    const accessRequest =
      store.accessRequests.find((r) => r.request_id === request_id) ?? null;
    const dataEvent =
      store.dataEvents.find((e) => e.request_id === request_id) ?? null;
    const ingestExport =
      store.ingestExports.find((e) => e.request_id === request_id) ?? null;
    const ingestReplay =
      store.ingestReplayRecords.find((r) => r.request_id === request_id) ?? null;

    const matchingAudits = store.auditRecords.filter(
      (a) => a.request_id === request_id
    );
    const requestedAuditId =
      override?.audit_record_id !== undefined
        ? override.audit_record_id
        : savedSnapshot?.audit_record_id ?? null;

    let primaryAuditRecord: AuditRecord | null = null;
    if (requestedAuditId) {
      primaryAuditRecord =
        store.auditRecords.find((a) => a.id === requestedAuditId) ?? null;
    } else if (matchingAudits.length > 0) {
      primaryAuditRecord = matchingAudits[matchingAudits.length - 1];
    }

    // Reconstruct or merge execution context honestly (never invent evidence that wasn't recorded!)
    const agentId =
      override?.agent_id ??
      savedSnapshot?.claimed_agent_id ??
      accessRequest?.claimed_agent_id ??
      ingestExport?.agent_id ??
      primaryAuditRecord?.agent_id ??
      'UNKNOWN';

    const resourceCode = (
      override?.resource_id ??
      savedSnapshot?.resource_code ??
      accessRequest?.resource_code ??
      dataEvent?.source_resource ??
      ingestExport?.resource_code ??
      'UNKNOWN'
    ).toUpperCase();

    const action = (
      override?.action ??
      savedSnapshot?.action ??
      accessRequest?.action ??
      dataEvent?.action ??
      (ingestExport ? 'export' : 'read')
    ).toLowerCase();

    const destination =
      override?.destination !== undefined
        ? override.destination
        : savedSnapshot?.destination ??
          accessRequest?.destination ??
          dataEvent?.destination ??
          ingestExport?.destination_id ??
          null;

    const originalDecision =
      override?.original_gateway_decision ??
      savedSnapshot?.original_gateway_decision ??
      accessRequest?.decision ??
      ingestExport?.decision ??
      primaryAuditRecord?.decision ??
      'DENY';

    const agent = agentId !== 'UNKNOWN' ? IdentityService.getAgent(store, agentId) : null;
    const resource =
      resourceCode !== 'UNKNOWN'
        ? DataShadowService.getResourceByCodeOrId(store, resourceCode)
        : null;
    const destinationRecord = destination
      ? DataShadowService.resolveDestinationById(store, destination)
      : null;

    const hasBaselineRuntimeEvidence = Boolean(
      savedSnapshot || accessRequest || ingestExport
    );

    const identityEvidencePresent =
      override?.identity_evidence_present !== undefined
        ? override.identity_evidence_present
        : savedSnapshot
        ? savedSnapshot.identity_evidence_present
        : Boolean(accessRequest || ingestExport);

    const authReason =
      savedSnapshot?.auth_reason ??
      accessRequest?.reason ??
      ingestExport?.reason ??
      null;

    const inferredIdentityOk =
      savedSnapshot?.identity_ok ??
      (accessRequest
        ? accessRequest.authenticated_agent_id !== null &&
          accessRequest.authenticated_agent_id === accessRequest.claimed_agent_id
        : null);

    const identityOk =
      override?.identity_ok !== undefined
        ? override.identity_ok
        : identityEvidencePresent
        ? inferredIdentityOk
        : null;

    const credentialChecked =
      override?.credential_checked !== undefined
        ? override.credential_checked
        : savedSnapshot
        ? savedSnapshot.credential_checked
        : Boolean(accessRequest || ingestExport);

    const credentialValid =
      override?.credential_valid !== undefined
        ? override.credential_valid
        : savedSnapshot
        ? savedSnapshot.credential_valid
        : identityOk;

    const reasonLower = (authReason || '').toLowerCase();
    const credentialRevoked =
      override?.credential_revoked ??
      savedSnapshot?.credential_revoked ??
      (reasonLower.includes('revoked') ||
        ingestExport?.error_code === 'CREDENTIAL_REVOKED');
    const credentialExpired =
      override?.credential_expired ??
      savedSnapshot?.credential_expired ??
      (reasonLower.includes('expired') ||
        ingestExport?.error_code === 'CREDENTIAL_EXPIRED');
    const impersonationDetected =
      override?.impersonation_detected ??
      savedSnapshot?.impersonation_detected ??
      (reasonLower.includes('impersonate') ||
        ingestExport?.error_code === 'AGENT_IMPERSONATION_DENIED');

    const authorizationEvidencePresent =
      override?.authorization_evidence_present !== undefined
        ? override.authorization_evidence_present
        : savedSnapshot
        ? savedSnapshot.authorization_evidence_present
        : Boolean(dataEvent || ingestExport || (accessRequest && !identityOk));

    const permissionOk =
      override?.permission_ok !== undefined
        ? override.permission_ok
        : savedSnapshot
        ? savedSnapshot.permission_ok
        : originalDecision === 'ALLOW' && hasBaselineRuntimeEvidence
        ? true
        : null;

    const permissionId =
      override?.permission_id !== undefined
        ? override.permission_id
        : savedSnapshot?.permission_id ?? null;

    const delegationId =
      override?.delegation_id !== undefined
        ? override.delegation_id
        : savedSnapshot?.delegation_id ?? null;

    const permissionRecord = permissionId
      ? store.permissions.find((p) => p.id === permissionId) ?? null
      : null;
    const delegationRecord = delegationId
      ? store.delegations.find((d) => d.id === delegationId) ?? null
      : permissionRecord?.delegation_id
      ? store.delegations.find((d) => d.id === permissionRecord.delegation_id) ??
        null
      : null;

    const datashadowEvidencePresent =
      override?.datashadow_evidence_present !== undefined
        ? override.datashadow_evidence_present
        : savedSnapshot
        ? savedSnapshot.datashadow_evidence_present
        : Boolean(dataEvent || ingestExport);

    const datashadowAllowed =
      override?.datashadow_allowed !== undefined
        ? override.datashadow_allowed
        : savedSnapshot
        ? savedSnapshot.datashadow_allowed
        : dataEvent
        ? dataEvent.decision === 'ALLOW'
        : ingestExport
        ? ingestExport.decision === 'ALLOW'
        : null;

    const destinationApproved =
      override?.destination_approved !== undefined
        ? override.destination_approved
        : savedSnapshot?.destination_approved !== undefined
        ? savedSnapshot.destination_approved
        : destination
        ? DataShadowService.isDestinationApproved(destination, store)
        : null;

    const policyId =
      override?.policy_id !== undefined
        ? override.policy_id
        : savedSnapshot?.policy_id ??
          (dataEvent?.policy_result && dataEvent.policy_result !== 'DENIED'
            ? dataEvent.policy_result
            : primaryAuditRecord?.policy_id ?? null);

    const resourceClassification =
      override?.resource_classification ??
      savedSnapshot?.resource_classification ??
      resource?.classification ??
      dataEvent?.classification ??
      ingestExport?.data_classification ??
      null;

    const resourceIsDecoy =
      override?.resource_is_decoy ??
      savedSnapshot?.resource_is_decoy ??
      Boolean(resource?.is_decoy);

    // Correlate PHANTOMNET signals for this request_id
    const directThreats = store.phantomThreatEvents.filter(
      (e) => e.request_id === request_id
    );
    const overrideThreats = (override?.related_threat_event_ids ?? [])
      .map((id) => store.phantomThreatEvents.find((e) => e.event_id === id))
      .filter((e): e is ThreatEventRecord => Boolean(e));
    const threatMap = new Map<string, ThreatEventRecord>();
    for (const t of [...directThreats, ...overrideThreats]) {
      threatMap.set(t.event_id, t);
    }
    const threatEvents = Array.from(threatMap.values());

    const incidents = store.phantomIncidents.filter(
      (inc) =>
        inc.related_request_ids.includes(request_id) ||
        threatEvents.some((te) => inc.related_event_ids.includes(te.event_id))
    );

    const containmentActions = store.phantomContainmentActions.filter(
      (act) =>
        act.agent_id === agentId ||
        incidents.some((inc) => inc.incident_id === act.incident_id)
    );

    const riskScore =
      store.phantomRiskScores.find((r) => r.agent_id === agentId) ?? null;

    const isDemoData =
      override?.is_demo_data ??
      savedSnapshot?.is_demo_data ??
      Boolean(
        threatEvents.some((t) => t.is_demo_data) ||
          primaryAuditRecord?.payload?.is_demo_data === true
      );

    const context: ProofLoopExecutionContext = {
      request_id,
      claimed_agent_id: agentId,
      authenticated_agent_id:
        savedSnapshot?.authenticated_agent_id ??
        accessRequest?.authenticated_agent_id ??
        (identityOk ? agentId : null),
      agent_status_at_eval:
        override?.agent_status_at_eval !== undefined
          ? override.agent_status_at_eval
          : savedSnapshot?.agent_status_at_eval ?? agent?.status ?? null,
      agent_role_at_eval:
        savedSnapshot?.agent_role_at_eval ?? agent?.role ?? null,
      resource_code: resourceCode,
      resource_classification: resourceClassification,
      resource_is_decoy: resourceIsDecoy,
      resource_is_active:
        savedSnapshot?.resource_is_active ?? resource?.is_active ?? null,
      action,
      destination,
      destination_approved: destinationApproved,
      original_gateway_decision: originalDecision,
      gateway_reason:
        override?.gateway_reason ??
        savedSnapshot?.gateway_reason ??
        accessRequest?.reason ??
        ingestExport?.reason ??
        primaryAuditRecord?.summary ??
        'No gateway reason recorded.',
      identity_evidence_present: identityEvidencePresent,
      identity_ok: identityOk,
      credential_checked: credentialChecked,
      credential_valid: credentialValid,
      credential_revoked: credentialRevoked,
      credential_expired: credentialExpired,
      impersonation_detected: impersonationDetected,
      auth_reason: authReason,
      authorization_evidence_present: authorizationEvidencePresent,
      permission_ok: permissionOk,
      permission_id: permissionId,
      delegation_id: delegationId ?? delegationRecord?.id ?? null,
      delegation_valid:
        override?.delegation_valid !== undefined
          ? override.delegation_valid
          : savedSnapshot?.delegation_valid ??
            (delegationRecord
              ? delegationRecord.is_active &&
                delegationRecord.revoked_at === null &&
                Date.parse(delegationRecord.expires_at) > Date.now()
              : null),
      permission_reason: savedSnapshot?.permission_reason ?? null,
      datashadow_evidence_present: datashadowEvidencePresent,
      datashadow_allowed: datashadowAllowed,
      policy_id: policyId,
      datashadow_reason: savedSnapshot?.datashadow_reason ?? null,
      risk_signal:
        savedSnapshot?.risk_signal ?? dataEvent?.risk_signal ?? null,
      audit_record_id: primaryAuditRecord?.id ?? requestedAuditId ?? null,
      data_event_id: dataEvent?.id ?? savedSnapshot?.data_event_id ?? null,
      ingest_export_id:
        ingestExport?.event_id ?? savedSnapshot?.ingest_export_id ?? null,
      ingest_error_code:
        savedSnapshot?.ingest_error_code ?? ingestExport?.error_code ?? null,
      source_channel:
        savedSnapshot?.source_channel ??
        (ingestExport ? 'SECURE_INGEST' : 'MANUAL_VERIFICATION'),
      is_demo_data: isDemoData,
      captured_at: savedSnapshot?.captured_at ?? new Date().toISOString(),
    };

    const references: ProofLoopEvidenceReferences = {
      access_request_id: accessRequest?.request_id ?? null,
      audit_record_id: primaryAuditRecord?.id ?? null,
      audit_sha256: primaryAuditRecord?.sha256_hash ?? null,
      data_event_id: dataEvent?.id ?? null,
      ingest_export_id: ingestExport?.event_id ?? null,
      threat_event_ids: threatEvents.map((t) => t.event_id),
      incident_ids: incidents.map((i) => i.incident_id),
      containment_action_ids: containmentActions.map((c) => c.action_id),
      policy_id: policyId,
      permission_id: permissionId,
      delegation_id: context.delegation_id,
    };

    return {
      request_id,
      context,
      accessRequest,
      auditRecords: matchingAudits,
      primaryAuditRecord,
      dataEvent,
      ingestExport,
      ingestReplay,
      agent,
      resource,
      destinationRecord,
      permissionRecord,
      delegationRecord,
      threatEvents,
      incidents,
      containmentActions,
      riskScore,
      references,
    };
  },
};
