import type { TrustFabricStore } from '../../store.ts';
import type {
  ResponseExecutionRecord,
  ResponsePlanRecord,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';

export const ResponseEvidenceService = {
  /**
   * Records immutable AuditService and ORACLE ZERO evidence entries for a completed
   * (or failed) Stage 4E response execution, preserving synthetic provenance tags and
   * guaranteeing UnifiedIntegrityService remains INTACT.
   */
  recordExecutionEvidence(
    store: TrustFabricStore,
    plan: ResponsePlanRecord,
    execution: ResponseExecutionRecord,
    actor: string
  ): void {
    const isSuccess = execution.status === 'SUCCEEDED';
    const severity =
      execution.status === 'FAILED' || execution.status === 'VERIFICATION_FAILED'
        ? 'CRITICAL'
        : plan.policy_decision.scenario_classification === 'HIGH_RISK_SCORE_UNCONFIRMED'
        ? 'INFO'
        : 'WARNING';

    const auditRec = AuditService.recordAuditEvent(store, {
      request_id: plan.target.request_id,
      event_type: isSuccess
        ? 'Automated Response Orchestration Succeeded'
        : `Automated Response Orchestration ${execution.status}`,
      agent_id: plan.target.agent_id ?? 'TRUSTFABRIC-RESPONSE',
      agent_name: plan.target.agent_name ?? 'Response Orchestration Engine',
      resource_name: execution.response_id,
      decision: isSuccess ? 'ALLOW' : 'DENY',
      severity,
      policy_id:
        plan.policy_decision.permitting_policy_id ??
        plan.policy_decision.blocking_policy_id ??
        'RESP-ORCHESTRATION',
      summary: `Response ${execution.response_id} (plan ${plan.plan_id}, mode=${execution.execution_mode}): status=${execution.status}, verified=${execution.verification.verified}.`,
      payload: {
        response_id: execution.response_id,
        plan_id: plan.plan_id,
        execution_mode: execution.execution_mode,
        status: execution.status,
        verified: execution.verification.verified,
        executed_by: actor,
        action_outcomes: execution.action_results.map((r) => ({
          action_id: r.action_id,
          status: r.status,
          target_id: r.target_id,
        })),
        failure_summary: execution.failure_summary,
        is_synthetic_trigger: execution.is_synthetic_trigger,
      },
    });

    execution.evidence_bundle.audit_record_ids.push(auditRec.id);

    // 1. Index the immutable AuditService entry in ORACLE ZERO
    const auditEvidence = OracleZeroService.indexEvidenceSync(store, {
      evidence_type: 'AUDIT_RECORD',
      source_module: 'ORACLE_ZERO',
      source_record_id: auditRec.id,
      request_id: plan.target.request_id,
      agent_id: plan.target.agent_id,
      resource_id: plan.target.resource_code ?? execution.response_id,
      event_timestamp: auditRec.created_at,
      provenance_category: execution.is_synthetic_trigger
        ? 'SYNTHETIC_DEMO_EVIDENCE'
        : 'ORIGINAL_SOURCE_EVIDENCE',
      provenance_reference: `RESPONSE_ORCHESTRATION:audit:${execution.response_id}`,
      source_digest: auditRec.sha256_hash,
      decision: isSuccess ? 'ALLOW' : 'DENY',
      severity:
        execution.status === 'FAILED' || execution.status === 'VERIFICATION_FAILED'
          ? 'CRITICAL'
          : 'HIGH',
      proofloop_verification_id: execution.verification.proofloop_verification_id,
      proofloop_status:
        execution.verification.proofloop_status === 'NOT_RUN' ||
        execution.verification.proofloop_status === 'UNLINKED_OR_NOT_APPLICABLE'
          ? null
          : execution.verification.proofloop_status,
      audit_record_id: auditRec.id,
      incident_id: execution.evidence_bundle.incident_ids[0] ?? plan.target.incident_id,
      summary: `Stage 4E Response ${execution.response_id} (${execution.status}) for ${plan.target.agent_id ?? 'PLATFORM'}`,
      metadata: {
        response_id: execution.response_id,
        plan_id: plan.plan_id,
        execution_mode: execution.execution_mode,
        status: execution.status,
        verified: execution.verification.verified,
      },
      is_synthetic_demo: execution.is_synthetic_trigger,
      actor_reference: actor,
    });

    // 2. Index the ResponseExecutionRecord itself in ORACLE ZERO (with execution_digest)
    const responseEvidence = OracleZeroService.indexEvidenceSync(store, {
      evidence_type: 'CONTAINMENT_ACTION',
      source_module: 'ORACLE_ZERO',
      source_record_id: execution.response_id,
      request_id: plan.target.request_id,
      agent_id: plan.target.agent_id,
      resource_id: plan.target.resource_code ?? execution.response_id,
      event_timestamp: execution.executed_at,
      provenance_category: execution.is_synthetic_trigger
        ? 'SYNTHETIC_DEMO_EVIDENCE'
        : 'LIVE_BACKEND_EVIDENCE',
      provenance_reference: `RESPONSE_ORCHESTRATION:execution:${execution.response_id}`,
      source_digest: execution.execution_digest,
      decision: isSuccess ? 'ALLOW' : 'DENY',
      severity:
        execution.status === 'FAILED' || execution.status === 'VERIFICATION_FAILED'
          ? 'CRITICAL'
          : 'HIGH',
      proofloop_verification_id: execution.verification.proofloop_verification_id,
      proofloop_status:
        execution.verification.proofloop_status === 'NOT_RUN' ||
        execution.verification.proofloop_status === 'UNLINKED_OR_NOT_APPLICABLE'
          ? null
          : execution.verification.proofloop_status,
      audit_record_id: auditRec.id,
      incident_id: execution.evidence_bundle.incident_ids[0] ?? plan.target.incident_id,
      summary: `Response orchestration provenance for ${execution.response_id}: ${execution.action_results.length} action(s), verified=${execution.verification.verified}.`,
      metadata: {
        response_id: execution.response_id,
        plan_id: plan.plan_id,
        action_ids: execution.action_results.map((a) => a.action_id),
        execution_digest: execution.execution_digest,
      },
      is_synthetic_demo: execution.is_synthetic_trigger,
      actor_reference: actor,
    });

    execution.evidence_bundle.oracle_evidence_ids.push(
      auditEvidence.evidence.evidence_id,
      responseEvidence.evidence.evidence_id
    );
    execution.evidence_bundle.oracle_ledger_entry_ids.push(
      auditEvidence.ledger_entry.ledger_entry_id,
      responseEvidence.ledger_entry.ledger_entry_id
    );
  },

  recordPlanEvaluationAudit(
    store: TrustFabricStore,
    plan: ResponsePlanRecord,
    actor: string
  ): void {
    const auditRec = AuditService.recordAuditEvent(store, {
      request_id: plan.target.request_id,
      event_type: 'Response Policy Plan Evaluated',
      agent_id: plan.target.agent_id ?? 'TRUSTFABRIC-RESPONSE',
      agent_name: plan.target.agent_name ?? 'Response Policy Engine',
      resource_name: plan.plan_id,
      decision: plan.policy_decision.eligibility_passed ? 'ALLOW' : 'DENY',
      severity: 'INFO',
      policy_id:
        plan.policy_decision.permitting_policy_id ??
        plan.policy_decision.blocking_policy_id ??
        'RESP-EVAL',
      summary: `Evaluated Stage 4E plan '${plan.plan_id}' (${plan.policy_decision.scenario_classification}, status=${plan.status}, mode=${plan.mode_at_creation}).`,
      payload: {
        plan_id: plan.plan_id,
        mode: plan.mode_at_creation,
        status: plan.status,
        binding_digest: plan.binding_digest,
        evaluated_by: actor,
        is_synthetic_trigger: plan.is_synthetic_trigger,
      },
    });
    plan.audit_record_id = auditRec.id;

    const indexed = OracleZeroService.indexEvidenceSync(store, {
      evidence_type: 'AUDIT_RECORD',
      source_module: 'ORACLE_ZERO',
      source_record_id: auditRec.id,
      request_id: plan.target.request_id,
      agent_id: plan.target.agent_id,
      resource_id: plan.target.resource_code ?? plan.plan_id,
      event_timestamp: auditRec.created_at,
      provenance_category: plan.is_synthetic_trigger
        ? 'SYNTHETIC_DEMO_EVIDENCE'
        : 'ORIGINAL_SOURCE_EVIDENCE',
      provenance_reference: `RESPONSE_ORCHESTRATION:plan:${plan.plan_id}`,
      source_digest: auditRec.sha256_hash,
      decision: plan.policy_decision.eligibility_passed ? 'ALLOW' : 'DENY',
      severity: 'INFO',
      audit_record_id: auditRec.id,
      incident_id: plan.target.incident_id,
      summary: `Response plan evaluation ${plan.plan_id}: ${plan.policy_decision.scenario_classification} (${plan.status})`,
      metadata: {
        plan_id: plan.plan_id,
        mode: plan.mode_at_creation,
        status: plan.status,
      },
      is_synthetic_demo: plan.is_synthetic_trigger,
      actor_reference: actor,
    });
    plan.oracle_evidence_id = indexed.evidence.evidence_id;
  },
};
