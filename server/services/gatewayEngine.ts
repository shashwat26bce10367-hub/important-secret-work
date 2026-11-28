import type { TrustFabricStore } from '../store.ts';
import type {
  AllowedAction,
  DecisionType,
  GatewayEvaluateResponse,
  GatewayStepResult,
  RiskLevelType,
} from '../types.ts';
import { AuditService } from './auditService.ts';
import { AuthorizationService } from './authorizationService.ts';
import { DataShadowService } from './dataShadowService.ts';
import { IdentityService } from './identityService.ts';
import { OracleZeroService } from './oracle/oracleZeroService.ts';
import { PhantomNetService } from './phantomNetService.ts';
import { ProofLoopService } from './proofloop/proofLoopService.ts';
import { safeCache } from './caching/safeCacheService.ts';

export class DuplicateRequestError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DuplicateRequestError';
  }
}

export function computeRiskLevel(params: {
  decision: DecisionType;
  resourceClassification: string;
  action: string;
  identityOk: boolean;
  riskSignal: string | null;
}): RiskLevelType {
  const { decision, resourceClassification, action, identityOk, riskSignal } =
    params;
  if (decision === 'ALLOW') {
    if (
      resourceClassification.toUpperCase() === 'CONFIDENTIAL' ||
      action === 'export'
    ) {
      return 'MEDIUM';
    }
    return 'LOW';
  }
  if (!identityOk) return 'CRITICAL';
  if (
    riskSignal &&
    (riskSignal.includes('Unapproved export') ||
      riskSignal.includes('Deception'))
  ) {
    return 'CRITICAL';
  }
  if (
    resourceClassification.toUpperCase() === 'CONFIDENTIAL' ||
    action === 'delete' ||
    action === 'export'
  ) {
    return 'HIGH';
  }
  return 'MEDIUM';
}

export const SecurityGatewayEngine = {
  evaluate(
    store: TrustFabricStore,
    payload: {
      agent_id: string;
      resource: string;
      action: AllowedAction;
      purpose: string;
      request_id: string;
      destination?: string | null;
      metadata?: Record<string, unknown> | null;
    },
    presentedCredential: string | null
  ): GatewayEvaluateResponse {
    const steps: GatewayStepResult[] = [];
    const modulesChecked: string[] = [];
    const moduleStatuses: Record<string, string> = {
      DELEGATE_ZERO: 'NOT_EXECUTED',
      DATASHADOW: 'NOT_EXECUTED',
      PHANTOMNET: 'ACTIVE_MONITORING',
      PROOFLOOP: 'PENDING_VERIFICATION',
    };

    const t0 = performance.now();
    const existing = store.accessRequests.find(
      (r) => r.request_id === payload.request_id
    );
    if (existing) {
      throw new DuplicateRequestError(
        `Duplicate request_id '${payload.request_id}' rejected to prevent replay execution.`
      );
    }

    steps.push({
      phase: 'request',
      label: 'Request Validated',
      detail: `Validated request ${payload.request_id} for ${payload.action} on ${payload.resource}.`,
      passed: true,
      duration_ms: Math.max(1, Math.round(performance.now() - t0)),
    });

    let decision: DecisionType = 'DENY';
    let reason = 'Fail-closed default denial.';
    let riskLevel: RiskLevelType = 'HIGH';
    let policyTriggered: string | null = null;
    let authenticatedAgentId: string | null = null;
    let authenticatedAgentObj: ReturnType<typeof IdentityService.getAgent> = null;
    let agentName = payload.agent_id;
    let resourceClassification = 'UNKNOWN';
    let resourceName = payload.resource;
    let resourceIsDecoy = false;
    let resourceIsActive: boolean | null = null;
    let identityOk = false;
    let authReason = 'Authentication not evaluated.';
    let credentialChecked = false;
    let credentialValid: boolean | null = null;
    let credentialRevoked = false;
    let credentialExpired = false;
    let impersonationDetected = false;
    let authorizationEvidencePresent = false;
    let permissionOk = false;
    let permissionId: string | null = null;
    let delegationId: string | null = null;
    let permissionReason: string | null = null;
    let datashadowEvidencePresent = false;
    let datashadowAllowed: boolean | null = null;
    let datashadowReason: string | null = null;
    let destinationApproved: boolean | null = null;
    let dataEventId: string | null = null;
    let riskSignal: string | null = null;

    try {
      const t1 = performance.now();
      const authRes = IdentityService.authenticateRequest(
        store,
        payload.agent_id,
        presentedCredential
      );
      credentialChecked = true;
      identityOk = authRes.ok;
      authReason = authRes.reason;
      const reasonLower = authRes.reason.toLowerCase();
      credentialRevoked =
        reasonLower.includes('revoked') || reasonLower.includes('deactivated');
      credentialExpired = reasonLower.includes('expired');
      impersonationDetected = reasonLower.includes('impersonate');
      if (authRes.ok) {
        credentialValid = true;
      } else if (
        credentialRevoked ||
        credentialExpired ||
        reasonLower.includes('missing agent authentication') ||
        reasonLower.includes('invalid agent credential') ||
        reasonLower.includes('identity record not found')
      ) {
        credentialValid = false;
      } else {
        // Suspended/revoked agent or impersonation: secret itself matched a credential record
        credentialValid = !impersonationDetected;
      }

      const agent = authRes.agent;
      authenticatedAgentObj = agent;
      modulesChecked.push('DELEGATE_ZERO');
      if (agent !== null) {
        authenticatedAgentId = agent.id;
        agentName = agent.name;
      }

      steps.push({
        phase: 'identity',
        label: 'DELEGATE ZERO Identity & Credential Check',
        detail: authRes.reason,
        passed: identityOk,
        duration_ms: Math.max(1, Math.round(performance.now() - t1)),
      });

      if (!identityOk || agent === null) {
        moduleStatuses.DELEGATE_ZERO = 'FAILED';
        reason = authRes.reason;
        riskSignal = 'Authentication or agent status failure';
      } else {
        const resource = DataShadowService.getResourceByCodeOrId(
          store,
          payload.resource
        );
        if (!resource || !resource.is_active) {
          resourceIsActive = resource ? resource.is_active : false;
          moduleStatuses.DELEGATE_ZERO = 'VERIFIED';
          moduleStatuses.DATASHADOW = 'FAILED';
          reason = `Protected resource '${payload.resource}' does not exist or is inactive.`;
          riskSignal = 'Unknown resource probe';
          steps.push({
            phase: 'policy',
            label: 'Resource Resolution',
            detail: reason,
            passed: false,
            duration_ms: 1,
          });
        } else {
          resourceClassification = resource.classification.toUpperCase();
          resourceName = resource.name;
          resourceIsDecoy = resource.is_decoy;
          resourceIsActive = resource.is_active;

          const t2 = performance.now();
          const permCheck = AuthorizationService.checkPermission(
            store,
            agent,
            resource,
            payload.action
          );
          authorizationEvidencePresent = true;
          permissionOk = permCheck.ok;
          permissionId = permCheck.permission?.id ?? null;
          delegationId = permCheck.permission?.delegation_id ?? null;
          permissionReason = permCheck.reason;
          moduleStatuses.DELEGATE_ZERO = permCheck.ok ? 'VERIFIED' : 'DENIED';
          steps.push({
            phase: 'authorization',
            label: 'DELEGATE ZERO Permission Check',
            detail: permCheck.reason,
            passed: permCheck.ok,
            duration_ms: Math.max(1, Math.round(performance.now() - t2)),
          });

          const t3 = performance.now();
          const dsCheck = DataShadowService.evaluateDataPolicy(store, {
            agent,
            resource,
            action: payload.action,
            destination: payload.destination ?? null,
            permissionGranted: permCheck.ok,
          });
          datashadowEvidencePresent = true;
          datashadowAllowed = dsCheck.allowed;
          datashadowReason = dsCheck.reason;
          if (payload.action === 'export') {
            destinationApproved = payload.destination
              ? DataShadowService.isDestinationApproved(
                  payload.destination,
                  store
                )
              : false;
          }
          modulesChecked.push('DATASHADOW');
          moduleStatuses.DATASHADOW = dsCheck.allowed ? 'VERIFIED' : 'DENIED';
          policyTriggered = dsCheck.policyId;
          riskSignal = dsCheck.riskSignal;

          steps.push({
            phase: 'policy',
            label: `DATASHADOW (${resourceClassification}) Policy Gate`,
            detail: dsCheck.reason,
            passed: dsCheck.allowed,
            duration_ms: Math.max(1, Math.round(performance.now() - t3)),
          });

          if (permCheck.ok && dsCheck.allowed) {
            decision = 'ALLOW';
            reason = `Authorized: ${permCheck.reason} ${dsCheck.reason}`;
          } else if (!permCheck.ok && !resource.is_decoy) {
            decision = 'DENY';
            reason = permCheck.reason;
          } else {
            decision = 'DENY';
            reason = dsCheck.reason;
          }

          const recordedDataEvent = DataShadowService.recordDataEvent(store, {
            request_id: payload.request_id,
            agent_id: agent.id,
            agent_name: agent.name,
            source_resource: resource.code,
            destination: payload.destination ?? null,
            action: payload.action,
            classification: resourceClassification,
            policy_result: dsCheck.policyId || 'DENIED',
            decision,
            risk_signal: riskSignal,
          });
          dataEventId = recordedDataEvent.id;
        }
      }
    } catch {
      decision = 'DENY';
      reason =
        'Gateway fail-closed: security evaluation encountered an internal error.';
      riskSignal = 'Gateway internal evaluation failure';
    }

    riskLevel = computeRiskLevel({
      decision,
      resourceClassification,
      action: payload.action,
      identityOk,
      riskSignal,
    });

    steps.push({
      phase: 'decision',
      label: `Gateway Verdict: ${decision}`,
      detail: reason,
      passed: decision === 'ALLOW',
      duration_ms: 1,
    });

    AuditService.recordAccessRequest(store, {
      request_id: payload.request_id,
      claimed_agent_id: payload.agent_id,
      authenticated_agent_id: authenticatedAgentId,
      resource_code: payload.resource.toUpperCase(),
      action: payload.action,
      purpose: payload.purpose,
      destination: payload.destination ?? null,
      decision,
      reason,
      risk_level: riskLevel,
    });

    // PHANTOMNET real-time monitoring & correlation
    const tPn = performance.now();
    modulesChecked.push('PHANTOMNET');
    PhantomNetService.observeGatewayEvaluation(store, {
      request_id: payload.request_id,
      claimed_agent_id: payload.agent_id,
      authenticated_agent: authenticatedAgentObj,
      resource_code: payload.resource.toUpperCase(),
      resource_classification: resourceClassification,
      is_decoy: resourceIsDecoy,
      action: payload.action,
      decision,
      identity_ok: identityOk,
      auth_reason: authReason,
      permission_ok: permissionOk,
      policy_reason: reason,
      risk_signal: riskSignal,
      is_demo_data: payload.metadata?.is_demo_data === true,
    });
    if (resourceIsDecoy) {
      moduleStatuses.PHANTOMNET = 'DECOY_TRIPPED';
    } else if (decision === 'DENY') {
      moduleStatuses.PHANTOMNET = 'THREAT_SIGNAL_CAPTURED';
    } else {
      moduleStatuses.PHANTOMNET = 'VERIFIED_CLEAR';
    }
    steps.push({
      phase: 'phantomnet',
      label: 'PHANTOMNET Threat & Deception Telemetry',
      detail:
        decision === 'ALLOW'
          ? 'Behavior baseline verified clear; zero threat signals raised.'
          : `Evaluated anomaly signals (${moduleStatuses.PHANTOMNET}).`,
      passed: decision === 'ALLOW',
      duration_ms: Math.max(1, Math.round(performance.now() - tPn)),
    });

    const auditRec = AuditService.recordAuditEvent(store, {
      request_id: payload.request_id,
      event_type: `Gateway ${decision}: ${payload.action} -> ${payload.resource}`,
      agent_id: authenticatedAgentId || payload.agent_id,
      agent_name: agentName,
      resource_name: resourceName,
      decision,
      severity:
        decision === 'ALLOW'
          ? 'INFO'
          : riskLevel === 'CRITICAL'
          ? 'CRITICAL'
          : 'WARNING',
      policy_id: policyTriggered || 'GATEWAY-CORE',
      summary: reason,
      payload: {
        request_id: payload.request_id,
        claimed_agent_id: payload.agent_id,
        authenticated_agent_id: authenticatedAgentId,
        resource: payload.resource,
        classification: resourceClassification,
        action: payload.action,
        destination: payload.destination ?? null,
        purpose: payload.purpose,
        risk_level: riskLevel,
        risk_signal: riskSignal,
        modules_checked: [...modulesChecked, 'PROOFLOOP'],
      },
    });

    steps.push({
      phase: 'evidence',
      label: 'Audit Record Sealed',
      detail: `Recorded ${auditRec.id} (SHA-256 ${auditRec.sha256_hash.slice(0, 16)}...).`,
      passed: true,
      duration_ms: 1,
    });

    // PROOFLOOP independent verification (never overrides Gateway ALLOW/DENY verdict)
    const tPl = performance.now();
    const plRecord = ProofLoopService.verifyTransactionSync(store, {
      request_id: payload.request_id,
      claimed_agent_id: payload.agent_id,
      authenticated_agent_id: authenticatedAgentId,
      agent_status_at_eval: authenticatedAgentObj?.status ?? null,
      agent_role_at_eval: authenticatedAgentObj?.role ?? null,
      resource_code: payload.resource.toUpperCase(),
      resource_classification:
        resourceClassification === 'UNKNOWN' ? null : resourceClassification,
      resource_is_decoy: resourceIsDecoy,
      resource_is_active: resourceIsActive,
      action: payload.action,
      destination: payload.destination ?? null,
      destination_approved: destinationApproved,
      original_gateway_decision: decision,
      gateway_reason: reason,
      identity_evidence_present: credentialChecked,
      identity_ok: identityOk,
      credential_checked: credentialChecked,
      credential_valid: credentialValid,
      credential_revoked: credentialRevoked,
      credential_expired: credentialExpired,
      impersonation_detected: impersonationDetected,
      auth_reason: authReason,
      authorization_evidence_present: authorizationEvidencePresent,
      permission_ok: authorizationEvidencePresent ? permissionOk : null,
      permission_id: permissionId,
      delegation_id: delegationId,
      delegation_valid: delegationId ? permissionOk : null,
      permission_reason: permissionReason,
      datashadow_evidence_present: datashadowEvidencePresent,
      datashadow_allowed: datashadowAllowed,
      policy_id: policyTriggered,
      datashadow_reason: datashadowReason,
      risk_signal: riskSignal,
      audit_record_id: auditRec.id,
      data_event_id: dataEventId,
      ingest_export_id: null,
      source_channel: 'GATEWAY',
      is_demo_data: payload.metadata?.is_demo_data === true,
      captured_at: new Date().toISOString(),
    });
    modulesChecked.push('PROOFLOOP');
    moduleStatuses.PROOFLOOP = plRecord.verification_status;

    steps.push({
      phase: 'proofloop',
      label: `PROOFLOOP Independent Verification (${plRecord.verification_status})`,
      detail: `Verified ${plRecord.verification_id} (digest ${plRecord.evidence_digest.slice(0, 16)}...) without modifying Gateway verdict.`,
      passed: plRecord.verification_status === 'VERIFIED',
      duration_ms: Math.max(1, Math.round(performance.now() - tPl)),
    });

    // ORACLE ZERO automatic evidence indexing & cryptographic ledger linkage (read-only over decisions)
    const accessReqRecord = store.accessRequests.find(
      (r) => r.request_id === payload.request_id
    );
    if (accessReqRecord) {
      const relatedDataEvent = dataEventId
        ? store.dataEvents.find((d) => d.id === dataEventId) ?? null
        : null;
      const relatedThreats = store.phantomThreatEvents.filter(
        (t) => t.request_id === payload.request_id
      );
      const relatedIncidents = store.phantomIncidents.filter((i) =>
        i.related_request_ids.includes(payload.request_id)
      );
      OracleZeroService.indexGatewayTransaction(store, {
        accessRequest: accessReqRecord,
        auditRecord: auditRec,
        dataEvent: relatedDataEvent,
        proofLoopRecord: plRecord,
        threatEvents: relatedThreats,
        incidents: relatedIncidents,
        isSyntheticDemo: payload.metadata?.is_demo_data === true,
      });
      modulesChecked.push('ORACLE_ZERO');
      moduleStatuses.ORACLE_ZERO = 'INDEXED';
    }

    safeCache.invalidateEvidence();
    safeCache.invalidateTag('behavioral');

    return {
      request_id: payload.request_id,
      agent_id: payload.agent_id,
      resource: payload.resource,
      action: payload.action,
      decision,
      reason,
      risk_level: riskLevel,
      modules_checked: modulesChecked,
      module_statuses: moduleStatuses,
      policy_triggered: policyTriggered,
      audit_recorded: true,
      audit_record_id: auditRec.id,
      audit_sha256: auditRec.sha256_hash,
      proofloop_verification_id: plRecord.verification_id,
      proofloop_status: plRecord.verification_status,
      proofloop_digest: plRecord.evidence_digest,
      steps,
      timestamp: new Date().toISOString(),
    };
  },
};

