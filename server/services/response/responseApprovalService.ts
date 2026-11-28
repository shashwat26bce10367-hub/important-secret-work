import crypto from 'node:crypto';
import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import type { ResponsePlanRecord, ResponseTargetContext } from '../../types.ts';
import { IdentityService } from '../identityService.ts';
import { AuditService } from '../auditService.ts';
import {
  ResponseConflictError,
  ResponseForbiddenError,
  ResponseNotFoundError,
  ResponseValidationError,
} from './responsePolicyEngine.ts';

function genPlanId(): string {
  return `RPL-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

export function captureTargetStateSnapshot(
  store: TrustFabricStore,
  target: ResponseTargetContext
): ResponsePlanRecord['target_state_snapshot'] {
  const agent = target.agent_id
    ? IdentityService.getAgent(store, target.agent_id)
    : null;
  const cred = target.credential_id
    ? store.credentials.find((c) => c.id === target.credential_id) ?? null
    : null;
  const del = target.delegation_id
    ? store.delegations.find((d) => d.id === target.delegation_id) ?? null
    : null;
  const dest = target.destination_id
    ? store.destinations.find(
        (d) =>
          d.destination_id === target.destination_id ||
          d.endpoint === target.destination_id
      ) ?? null
    : null;
  const inc = target.incident_id
    ? store.phantomIncidents.find((i) => i.incident_id === target.incident_id) ??
      null
    : null;

  return {
    agent_status: agent?.status ?? null,
    credential_active: cred ? cred.is_active : null,
    delegation_active: del ? del.is_active : null,
    destination_status: dest?.status ?? null,
    incident_status: inc?.status ?? null,
    incident_containment_status: inc?.containment_status ?? null,
  };
}

export function computeEvidenceFingerprint(
  store: TrustFabricStore,
  target: ResponseTargetContext
): string {
  const inc = target.incident_id
    ? store.phantomIncidents.find((i) => i.incident_id === target.incident_id) ??
      null
    : null;
  const sim = target.simulation_run_id
    ? store.attackSimulationRuns.find(
        (r) => r.run_id === target.simulation_run_id
      ) ?? null
    : null;
  const anm = target.anomaly_id
    ? store.behavioralAnomalies.find(
        (a) => a.anomaly_id === target.anomaly_id
      ) ?? null
    : null;
  const policyVersion = store.responsePolicyVersion;

  return sha256Hex(
    canonicalJsonStringify({
      policyVersion,
      agent_id: target.agent_id,
      credential_id: target.credential_id,
      delegation_id: target.delegation_id,
      destination_id: target.destination_id,
      incident_id: inc?.incident_id ?? null,
      incident_threat_score: inc?.threat_score ?? null,
      incident_type: inc?.incident_type ?? null,
      incident_event_ids: inc?.related_event_ids ?? [],
      simulation_run_digest: sim?.run_digest ?? null,
      anomaly_id: anm?.anomaly_id ?? null,
    })
  );
}

export function computePlanBindingDigest(
  _store: TrustFabricStore,
  planCore: {
    plan_id: string;
    mode_at_creation: ResponsePlanRecord['mode_at_creation'];
    target: ResponseTargetContext;
    planned_actions: ResponsePlanRecord['planned_actions'];
    policy_version: string;
    evidence_fingerprint: string;
    target_state_snapshot: ResponsePlanRecord['target_state_snapshot'];
  }
): string {
  return sha256Hex(
    canonicalJsonStringify({
      plan_id: planCore.plan_id,
      mode_at_creation: planCore.mode_at_creation,
      policy_version: planCore.policy_version,
      target: planCore.target,
      actions: planCore.planned_actions.map((a) => ({
        action_id: a.action_id,
        target_id: a.target_id,
        target_type: a.target_type,
        parameters: a.parameters,
      })),
      evidence_fingerprint: planCore.evidence_fingerprint,
      target_state_snapshot: planCore.target_state_snapshot,
    })
  );
}

const MAX_STORED_PLANS = 250;

export const ResponseApprovalService = {
  createPlan(
    store: TrustFabricStore,
    params: {
      mode: ResponsePlanRecord['mode_at_creation'];
      trigger_source: ResponsePlanRecord['trigger_source'];
      is_synthetic_trigger: boolean;
      target: ResponseTargetContext;
      planned_actions: ResponsePlanRecord['planned_actions'];
      policy_decision: ResponsePlanRecord['policy_decision'];
      ai_advisory_note: string | null;
      requested_by_actor: string;
      requested_by_key: string;
      ttl_minutes?: number;
    }
  ): ResponsePlanRecord {
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();
    const ttlMinutes = Math.max(1, Math.min(1440, params.ttl_minutes ?? 30));
    const expiresAt = new Date(nowMs + ttlMinutes * 60_000).toISOString();

    const planId = genPlanId();
    const policyVersion = store.responsePolicyVersion;
    const targetSnapshot = captureTargetStateSnapshot(store, params.target);
    const evidenceFp = computeEvidenceFingerprint(store, params.target);
    const bindingDigest = computePlanBindingDigest(store, {
      plan_id: planId,
      mode_at_creation: params.mode,
      target: params.target,
      planned_actions: params.planned_actions,
      policy_version: policyVersion,
      evidence_fingerprint: evidenceFp,
      target_state_snapshot: targetSnapshot,
    });

    // Determine initial plan status
    let status: ResponsePlanRecord['status'] = 'PENDING_APPROVAL';
    if (params.mode === 'MONITOR') {
      status = 'MONITOR_ONLY';
    } else if (params.planned_actions.length === 0) {
      status = 'NO_ACTION_REQUIRED';
    } else if (
      params.mode === 'POLICY_AUTHORIZED_AUTOMATION' &&
      params.policy_decision.auto_execute_permitted
    ) {
      status = 'APPROVED';
    }

    const plan: ResponsePlanRecord = {
      plan_id: planId,
      created_at: nowIso,
      updated_at: nowIso,
      expires_at: expiresAt,
      status,
      mode_at_creation: params.mode,
      policy_version: policyVersion,
      trigger_source: params.trigger_source,
      is_synthetic_trigger: params.is_synthetic_trigger,
      target: params.target,
      target_state_snapshot: targetSnapshot,
      evidence_fingerprint: evidenceFp,
      binding_digest: bindingDigest,
      planned_actions: params.planned_actions,
      policy_decision: params.policy_decision,
      ai_advisory_note: params.ai_advisory_note,
      requested_by_actor: params.requested_by_actor,
      requested_by_key: params.requested_by_key,
      approved_by_actor:
        status === 'APPROVED' ? 'POLICY_AUTHORIZED_AUTOMATION' : null,
      approved_by_key:
        status === 'APPROVED' ? 'SYSTEM_DETERMINISTIC_POLICY' : null,
      approved_at: status === 'APPROVED' ? nowIso : null,
      approval_reason:
        status === 'APPROVED'
          ? `Pre-authorized by deterministic policy ${params.policy_decision.permitting_policy_id ?? 'ENGINE'}.`
          : null,
      approval_binding_digest: status === 'APPROVED' ? bindingDigest : null,
      rejected_by_actor: null,
      rejected_at: null,
      rejection_reason: null,
      invalidation_reason: null,
      execution_id: null,
      audit_record_id: null,
      oracle_evidence_id: null,
    };

    store.responsePlans.push(plan);
    if (store.responsePlans.length > MAX_STORED_PLANS) {
      store.responsePlans.shift();
    }
    return plan;
  },

  validateBindingAndFreshness(
    store: TrustFabricStore,
    plan: ResponsePlanRecord
  ): void {
    const nowMs = Date.now();
    if (nowMs > Date.parse(plan.expires_at)) {
      plan.status = 'EXPIRED';
      plan.updated_at = new Date(nowMs).toISOString();
      plan.invalidation_reason = `Plan '${plan.plan_id}' expired at ${plan.expires_at}.`;
      throw new ResponseConflictError(
        plan.invalidation_reason,
        'PLAN_EXPIRED'
      );
    }

    const currentSnapshot = captureTargetStateSnapshot(store, plan.target);
    const currentEvidenceFp = computeEvidenceFingerprint(store, plan.target);
    const recomputedBinding = computePlanBindingDigest(store, {
      plan_id: plan.plan_id,
      mode_at_creation: plan.mode_at_creation,
      target: plan.target,
      planned_actions: plan.planned_actions,
      policy_version: plan.policy_version,
      evidence_fingerprint: currentEvidenceFp,
      target_state_snapshot: currentSnapshot,
    });

    const approvalBindingMismatch =
      plan.status === 'APPROVED' &&
      (!plan.approval_binding_digest ||
        plan.approval_binding_digest !== plan.binding_digest ||
        plan.approval_binding_digest !== recomputedBinding);

    if (
      recomputedBinding !== plan.binding_digest ||
      store.responsePolicyVersion !== plan.policy_version ||
      currentEvidenceFp !== plan.evidence_fingerprint ||
      approvalBindingMismatch
    ) {
      const reason = approvalBindingMismatch
        ? `Plan '${plan.plan_id}' invalidated because approval binding digest does not match current plan/target/action/evidence context.`
        : `Plan '${plan.plan_id}' invalidated because target state, policy version, or evidence context mutated since plan creation.`;
      plan.status = 'INVALIDATED';
      plan.updated_at = new Date(nowMs).toISOString();
      plan.invalidation_reason = reason;
      AuditService.recordAuditEvent(store, {
        request_id: plan.target.request_id,
        event_type: 'Response Plan Invalidated On Context Mutation',
        agent_id: plan.target.agent_id ?? 'TRUSTFABRIC-RESPONSE',
        agent_name: plan.target.agent_name ?? 'Response Orchestrator',
        resource_name: plan.plan_id,
        decision: 'DENY',
        severity: 'WARNING',
        policy_id: plan.policy_decision.permitting_policy_id ?? 'RESP-BINDING-GUARD',
        summary: reason,
        payload: {
          plan_id: plan.plan_id,
          original_snapshot: plan.target_state_snapshot,
          current_snapshot: currentSnapshot,
          original_policy_version: plan.policy_version,
          current_policy_version: store.responsePolicyVersion,
          approval_binding_mismatch: approvalBindingMismatch,
        },
      });
      throw new ResponseConflictError(reason, 'PLAN_BINDING_INVALIDATED');
    }
  },

  approvePlan(
    store: TrustFabricStore,
    planId: string,
    params: {
      approverActor: string;
      approverKey: string;
      reason: string;
    }
  ): ResponsePlanRecord {
    const plan = store.responsePlans.find((p) => p.plan_id === planId);
    if (!plan) {
      throw new ResponseNotFoundError(`Response plan '${planId}' not found.`);
    }

    const cleanReason = params.reason.trim();
    if (cleanReason.length < 5) {
      throw new ResponseValidationError(
        'Approval reason must be at least 5 characters.'
      );
    }

    if (plan.status === 'EXPIRED') {
      throw new ResponseConflictError(
        `Response plan '${planId}' has expired.`,
        'PLAN_EXPIRED'
      );
    }
    if (plan.status === 'INVALIDATED') {
      throw new ResponseConflictError(
        `Response plan '${planId}' was invalidated and cannot be approved.`,
        'PLAN_INVALIDATED'
      );
    }
    if (plan.status === 'APPROVED' || plan.status === 'EXECUTED') {
      throw new ResponseConflictError(
        `Duplicate approval rejected: plan '${planId}' is already '${plan.status}'.`,
        'DUPLICATE_APPROVAL'
      );
    }
    if (plan.status !== 'PENDING_APPROVAL') {
      throw new ResponseConflictError(
        `Response plan '${planId}' cannot be approved in status '${plan.status}'.`,
        'INVALID_PLAN_STATUS'
      );
    }

    // Strict separation of duties: reject empty identity or self-approval
    const cleanApproverKey = params.approverKey.trim();
    const cleanApproverActor = params.approverActor.trim();
    if (!cleanApproverKey || !cleanApproverActor) {
      throw new ResponseForbiddenError(
        'Independent authenticated operator identity is required to approve a response plan.',
        'APPROVER_IDENTITY_REQUIRED'
      );
    }
    if (
      cleanApproverKey === plan.requested_by_key ||
      cleanApproverActor === plan.requested_by_actor
    ) {
      throw new ResponseForbiddenError(
        `Self-approval forbidden: operator '${cleanApproverActor}' cannot approve a response plan they requested.`,
        'SELF_APPROVAL_FORBIDDEN'
      );
    }

    // Check expiry & binding integrity prior to approving
    this.validateBindingAndFreshness(store, plan);

    const nowIso = new Date().toISOString();
    plan.status = 'APPROVED';
    plan.approved_by_actor = cleanApproverActor;
    plan.approved_by_key = cleanApproverKey;
    plan.approved_at = nowIso;
    plan.approval_reason = cleanReason;
    plan.approval_binding_digest = plan.binding_digest;
    plan.updated_at = nowIso;

    AuditService.recordAuditEvent(store, {
      request_id: plan.target.request_id,
      event_type: 'Response Plan Approved',
      agent_id: plan.target.agent_id ?? 'TRUSTFABRIC-RESPONSE',
      agent_name: plan.target.agent_name ?? 'Response Orchestrator',
      resource_name: plan.plan_id,
      decision: 'ALLOW',
      severity: 'INFO',
      policy_id: plan.policy_decision.permitting_policy_id ?? 'RESP-APPROVAL',
      summary: `Response plan '${plan.plan_id}' approved by ${params.approverActor}: ${cleanReason}`,
      payload: {
        plan_id: plan.plan_id,
        approved_by: params.approverActor,
        requested_by: plan.requested_by_actor,
        reason: cleanReason,
        binding_digest: plan.binding_digest,
      },
    });

    return plan;
  },

  rejectPlan(
    store: TrustFabricStore,
    planId: string,
    params: {
      actor: string;
      reason: string;
    }
  ): ResponsePlanRecord {
    const plan = store.responsePlans.find((p) => p.plan_id === planId);
    if (!plan) {
      throw new ResponseNotFoundError(`Response plan '${planId}' not found.`);
    }

    const cleanReason = params.reason.trim();
    if (cleanReason.length < 5) {
      throw new ResponseValidationError(
        'Rejection reason must be at least 5 characters.'
      );
    }

    if (
      plan.status !== 'PENDING_APPROVAL' &&
      plan.status !== 'APPROVED'
    ) {
      throw new ResponseConflictError(
        `Response plan '${planId}' cannot be rejected in status '${plan.status}'.`,
        'INVALID_PLAN_STATUS'
      );
    }

    const nowIso = new Date().toISOString();
    plan.status = 'REJECTED';
    plan.rejected_by_actor = params.actor;
    plan.rejected_at = nowIso;
    plan.rejection_reason = cleanReason;
    plan.updated_at = nowIso;

    AuditService.recordAuditEvent(store, {
      request_id: plan.target.request_id,
      event_type: 'Response Plan Rejected',
      agent_id: plan.target.agent_id ?? 'TRUSTFABRIC-RESPONSE',
      agent_name: plan.target.agent_name ?? 'Response Orchestrator',
      resource_name: plan.plan_id,
      decision: 'DENY',
      severity: 'WARNING',
      policy_id: 'RESP-REJECTION',
      summary: `Response plan '${plan.plan_id}' rejected by ${params.actor}: ${cleanReason}`,
      payload: {
        plan_id: plan.plan_id,
        rejected_by: params.actor,
        reason: cleanReason,
      },
    });

    return plan;
  },
};
