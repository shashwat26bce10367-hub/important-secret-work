import crypto from 'node:crypto';
import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import type {
  ResponseEngineHealth,
  ResponseExecutionRecord,
  ResponseMode,
  ResponsePlanRecord,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { UnifiedIntegrityService } from '../unifiedIntegrityService.ts';
import { ResponseActionRegistry } from './responseActionRegistry.ts';
import { ResponseApprovalService } from './responseApprovalService.ts';
import { ResponseEvidenceService } from './responseEvidenceService.ts';
import { ResponseExecutionService } from './responseExecutionService.ts';
import {
  ResponseConflictError,
  ResponseForbiddenError,
  ResponseNotFoundError,
  ResponsePolicyEngine,
  type ResponseEvaluateInput,
} from './responsePolicyEngine.ts';
import { ResponseVerificationService } from './responseVerificationService.ts';
import { safeCache } from '../caching/safeCacheService.ts';

function genResponseId(): string {
  return `RSP-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

const MAX_STORED_EXECUTIONS = 250;

// Per-store per-plan mutex to prevent race conditions under concurrent approve/execute calls
const storePlanLocks = new WeakMap<
  TrustFabricStore,
  Map<string, Promise<unknown>>
>();

function withPlanLock<T>(
  store: TrustFabricStore,
  planId: string,
  fn: () => Promise<T> | T
): Promise<T> {
  let locks = storePlanLocks.get(store);
  if (!locks) {
    locks = new Map();
    storePlanLocks.set(store, locks);
  }
  const previous = locks.get(planId) ?? Promise.resolve();
  const next = previous.then(
    () => fn(),
    () => fn()
  );
  const tail = next.catch(() => undefined);
  locks.set(planId, tail);
  return next.finally(() => {
    if (locks?.get(planId) === tail) {
      locks.delete(planId);
    }
  });
}

export interface OperatorActorContext {
  actorLabel: string;
  actorKey: string;
}

export const SecurityResponseOrchestrator = {
  getHealth(store: TrustFabricStore): ResponseEngineHealth {
    const integrity = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
    const pendingCount = store.responsePlans.filter(
      (p) => p.status === 'PENDING_APPROVAL'
    ).length;
    const approvedCount = store.responsePlans.filter(
      (p) => p.status === 'APPROVED'
    ).length;
    const succeededCount = store.responseExecutions.filter(
      (e) => e.status === 'SUCCEEDED'
    ).length;
    const failedCount = store.responseExecutions.filter(
      (e) => e.status !== 'SUCCEEDED'
    ).length;
    const lastExec =
      store.responseExecutions[store.responseExecutions.length - 1] ?? null;

    return {
      module: 'SECURITY_RESPONSE_ORCHESTRATION_ENGINE',
      stage: '4E',
      status: integrity.valid ? 'ACTIVE' : 'INTEGRITY_ALERT',
      mode: store.responseMode,
      policy_version: store.responsePolicyVersion,
      registered_actions_count: ResponseActionRegistry.listActions().length,
      policies_count: ResponseActionRegistry.listPolicies().length,
      plans_total: store.responsePlans.length,
      pending_approvals_count: pendingCount,
      approved_awaiting_execution_count: approvedCount,
      executions_total: store.responseExecutions.length,
      executions_succeeded: succeededCount,
      executions_failed: failedCount,
      last_execution_at: lastExec?.executed_at ?? null,
      cross_module_integrity_status: integrity.overall_status,
      safety_guarantees: {
        default_mode_is_monitor: true,
        ai_advisory_cannot_authorize: true,
        synthetic_triggers_isolated_from_real_agents: true,
        self_approval_forbidden: true,
        high_risk_score_alone_cannot_suspend: true,
      },
      timestamp: new Date().toISOString(),
    };
  },

  listPolicies() {
    return ResponseActionRegistry.listPolicies();
  },

  listActions() {
    return ResponseActionRegistry.listActions();
  },

  getMode(store: TrustFabricStore): {
    mode: ResponseMode;
    policy_version: string;
    default_mode: 'MONITOR';
  } {
    return {
      mode: store.responseMode,
      policy_version: store.responsePolicyVersion,
      default_mode: 'MONITOR',
    };
  },

  setMode(
    store: TrustFabricStore,
    params: { mode: ResponseMode; reason: string; actor: string }
  ): {
    previous_mode: ResponseMode;
    mode: ResponseMode;
    policy_version: string;
    audit_record_id: string;
    updated_at: string;
  } {
    const previousMode = store.responseMode;
    store.responseMode = params.mode;
    const updatedAt = new Date().toISOString();

    const audit = AuditService.recordAuditEvent(store, {
      request_id: null,
      event_type: 'Response Orchestration Mode Updated',
      agent_id: 'TRUSTFABRIC-RESPONSE',
      agent_name: 'Response Orchestration Engine',
      resource_name: 'RESPONSE_MODE',
      decision: 'ALLOW',
      severity:
        params.mode === 'POLICY_AUTHORIZED_AUTOMATION' ? 'WARNING' : 'INFO',
      policy_id: 'RESP-MODE-CONFIG',
      summary: `Response orchestration mode changed ${previousMode} -> ${params.mode} by ${params.actor}: ${params.reason}`,
      payload: {
        previous_mode: previousMode,
        new_mode: params.mode,
        reason: params.reason,
        updated_by: params.actor,
      },
    });

    safeCache.invalidateContainment();

    return {
      previous_mode: previousMode,
      mode: store.responseMode,
      policy_version: store.responsePolicyVersion,
      audit_record_id: audit.id,
      updated_at: updatedAt,
    };
  },

  listPlans(
    store: TrustFabricStore,
    options: { status?: string | null; limit?: number } = {}
  ): ResponsePlanRecord[] {
    const limit = Math.max(1, Math.min(250, Math.floor(options.limit ?? 50)));
    let items = [...store.responsePlans];
    if (options.status) {
      items = items.filter((p) => p.status === options.status);
    }
    return items.reverse().slice(0, limit);
  },

  getPlan(store: TrustFabricStore, planId: string): ResponsePlanRecord | null {
    return store.responsePlans.find((p) => p.plan_id === planId) ?? null;
  },

  listHistory(
    store: TrustFabricStore,
    options: { status?: string | null; limit?: number } = {}
  ): ResponseExecutionRecord[] {
    const limit = Math.max(1, Math.min(250, Math.floor(options.limit ?? 50)));
    let items = [...store.responseExecutions];
    if (options.status) {
      items = items.filter((e) => e.status === options.status);
    }
    return items.reverse().slice(0, limit);
  },

  getHistoryDetail(
    store: TrustFabricStore,
    responseId: string
  ): ResponseExecutionRecord | null {
    return (
      store.responseExecutions.find((e) => e.response_id === responseId) ?? null
    );
  },

  async evaluate(
    store: TrustFabricStore,
    input: ResponseEvaluateInput,
    actor: OperatorActorContext,
    options?: { modeOverride?: ResponseMode }
  ): Promise<{
    plan: ResponsePlanRecord;
    execution: ResponseExecutionRecord | null;
  }> {
    const evalResult = ResponsePolicyEngine.evaluate(
      store,
      input,
      options?.modeOverride
    );

    const plan = ResponseApprovalService.createPlan(store, {
      mode: evalResult.mode,
      trigger_source: evalResult.trigger_source,
      is_synthetic_trigger: evalResult.is_synthetic_trigger,
      target: evalResult.target,
      planned_actions: evalResult.planned_actions,
      policy_decision: evalResult.policy_decision,
      ai_advisory_note: input.ai_advisory_note ?? null,
      requested_by_actor: actor.actorLabel,
      requested_by_key: actor.actorKey,
      ttl_minutes: input.ttl_minutes,
    });

    ResponseEvidenceService.recordPlanEvaluationAudit(
      store,
      plan,
      actor.actorLabel
    );

    // If caller attempted to execute using AI advisory authorization while mode/policy does not permit auto-execute,
    // keep plan non-executed (or block execution cleanly).
    let execution: ResponseExecutionRecord | null = null;
    if (
      input.auto_execute === true &&
      evalResult.mode === 'POLICY_AUTHORIZED_AUTOMATION' &&
      evalResult.policy_decision.auto_execute_permitted &&
      plan.status === 'APPROVED'
    ) {
      execution = await this.executePlan(store, plan.plan_id, actor, {
        reason:
          input.reason ??
          `Automatic execution under POLICY_AUTHORIZED_AUTOMATION (${evalResult.policy_decision.permitting_policy_id ?? 'ENGINE'}).`,
      });
    }

    return { plan, execution };
  },

  async approvePlan(
    store: TrustFabricStore,
    planId: string,
    actor: OperatorActorContext,
    params: { reason: string; execute_immediately?: boolean }
  ): Promise<{
    plan: ResponsePlanRecord;
    execution: ResponseExecutionRecord | null;
  }> {
    const approvedPlan = await withPlanLock(store, planId, () =>
      ResponseApprovalService.approvePlan(store, planId, {
        approverActor: actor.actorLabel,
        approverKey: actor.actorKey,
        reason: params.reason,
      })
    );

    let execution: ResponseExecutionRecord | null = null;
    if (params.execute_immediately) {
      execution = await this.executePlan(store, planId, actor, {
        reason: params.reason,
      });
    }

    return { plan: approvedPlan, execution };
  },

  async rejectPlan(
    store: TrustFabricStore,
    planId: string,
    actor: OperatorActorContext,
    params: { reason: string }
  ): Promise<ResponsePlanRecord> {
    return withPlanLock(store, planId, () =>
      ResponseApprovalService.rejectPlan(store, planId, {
        actor: actor.actorLabel,
        reason: params.reason,
      })
    );
  },

  async executePlan(
    store: TrustFabricStore,
    planId: string,
    actor: OperatorActorContext,
    options: { reason?: string; simulate_target_missing?: boolean } = {}
  ): Promise<ResponseExecutionRecord> {
    return withPlanLock(store, planId, () => {
      const plan = store.responsePlans.find((p) => p.plan_id === planId);
      if (!plan) {
        throw new ResponseNotFoundError(`Response plan '${planId}' not found.`);
      }

      if (plan.status === 'MONITOR_ONLY') {
        throw new ResponseConflictError(
          `Execution refused: plan '${planId}' was created in MONITOR mode (read-only).`,
          'MONITOR_MODE_READONLY'
        );
      }
      if (plan.status === 'EXECUTED') {
        throw new ResponseConflictError(
          `Idempotent replay guard: plan '${planId}' was already executed (${String(plan.execution_id)}).`,
          'ALREADY_EXECUTED'
        );
      }
      if (plan.status === 'REJECTED') {
        throw new ResponseConflictError(
          `Execution refused: plan '${planId}' was rejected.`,
          'PLAN_REJECTED'
        );
      }
      if (plan.status === 'PENDING_APPROVAL') {
        throw new ResponseForbiddenError(
          `Execution refused: plan '${planId}' requires explicit human authorization prior to execution.`,
          'APPROVAL_REQUIRED'
        );
      }
      if (plan.status !== 'APPROVED') {
        throw new ResponseConflictError(
          `Execution refused: plan '${planId}' is in status '${plan.status}'.`,
          'INVALID_PLAN_STATUS'
        );
      }

      if (
        plan.approved_by_key === plan.requested_by_key ||
        plan.approved_by_actor === plan.requested_by_actor
      ) {
        throw new ResponseForbiddenError(
          `Execution refused: self-approval violation detected on plan '${planId}'.`,
          'SELF_APPROVAL_FORBIDDEN'
        );
      }

      // Check expiry & binding freshness before mutating any state
      ResponseApprovalService.validateBindingAndFreshness(store, plan);

      const startedIso = new Date().toISOString();
      const { action_results, accumulator } =
        ResponseExecutionService.executePlanActions(store, plan, {
          actor: actor.actorLabel,
          simulateTargetMissing: options.simulate_target_missing,
        });

      const verification = ResponseVerificationService.verifyPostExecution(
        store,
        plan,
        action_results,
        accumulator.incidentId
      );

      const hasFailedAction = action_results.some((r) => r.status === 'FAILED');
      const hasSucceededAction = action_results.some(
        (r) => r.status === 'SUCCEEDED' || r.status === 'SKIPPED_IDEMPOTENT'
      );
      const hasBlockedAction = action_results.some((r) => r.status === 'BLOCKED');

      let finalStatus: ResponseExecutionRecord['status'] = 'SUCCEEDED';
      if (hasFailedAction && hasSucceededAction) {
        finalStatus = 'PARTIAL_FAILURE';
      } else if (hasFailedAction) {
        finalStatus = 'FAILED';
      } else if (hasBlockedAction && !hasSucceededAction) {
        finalStatus = 'BLOCKED';
      } else if (!verification.verified) {
        finalStatus = 'VERIFICATION_FAILED';
      }

      const completedIso = new Date().toISOString();
      const responseId = genResponseId();

      const incidentIds = accumulator.incidentId
        ? [accumulator.incidentId]
        : plan.target.incident_id
        ? [plan.target.incident_id]
        : [];
      const plIds = verification.proofloop_verification_id
        ? [verification.proofloop_verification_id]
        : [];

      const failureParts: string[] = [];
      for (const r of action_results) {
        if (r.status === 'FAILED' || r.status === 'BLOCKED') {
          failureParts.push(`${r.action_id}: ${r.detail}`);
        }
      }
      if (verification.failure_reason) {
        failureParts.push(verification.failure_reason);
      }

      const executionDigest = sha256Hex(
        canonicalJsonStringify({
          response_id: responseId,
          plan_id: plan.plan_id,
          executed_at: startedIso,
          status: finalStatus,
          action_results: action_results.map((r) => ({
            action_id: r.action_id,
            status: r.status,
            target_id: r.target_id,
          })),
          verification_passed: verification.verified,
        })
      );

      const execution: ResponseExecutionRecord = {
        response_id: responseId,
        plan_id: plan.plan_id,
        executed_at: startedIso,
        completed_at: completedIso,
        executed_by_actor: actor.actorLabel,
        executed_by_key: actor.actorKey,
        execution_mode: plan.mode_at_creation,
        status: finalStatus,
        is_synthetic_trigger: plan.is_synthetic_trigger,
        target: plan.target,
        action_results,
        verification,
        evidence_bundle: {
          audit_record_ids: accumulator.auditRecordIds,
          oracle_evidence_ids: [],
          oracle_ledger_entry_ids: [],
          proofloop_verification_ids: plIds,
          incident_ids: incidentIds,
          containment_action_ids: accumulator.containmentActionIds,
        },
        execution_digest: executionDigest,
        failure_summary:
          failureParts.length > 0 ? failureParts.join(' | ') : null,
        timeline: [
          ...accumulator.timeline,
          {
            step: 'VERIFY_POST_STATE_AND_INTEGRITY',
            module: 'PROOFLOOP',
            status: verification.verified ? 'VERIFIED' : 'FAILED',
            detail:
              verification.failure_reason ??
              `Verified ${verification.post_state_checks.length} post-execution state & integrity check(s).`,
            timestamp: verification.checked_at,
          },
        ],
      };

      // Update plan state BEFORE sealing evidence
      plan.status = finalStatus === 'SUCCEEDED' ? 'EXECUTED' : 'FAILED';
      plan.execution_id = execution.response_id;
      plan.updated_at = completedIso;

      // Push execution BEFORE ORACLE ZERO indexing so source_record_id lookup resolves it cleanly!
      store.responseExecutions.push(execution);
      if (store.responseExecutions.length > MAX_STORED_EXECUTIONS) {
        store.responseExecutions.shift();
      }

      ResponseEvidenceService.recordExecutionEvidence(
        store,
        plan,
        execution,
        actor.actorLabel
      );

      execution.timeline.push({
        step: 'SEAL_IMMUTABLE_EVIDENCE',
        module: 'ORACLE_ZERO',
        status: 'RECORDED',
        detail: `Sealed ${execution.evidence_bundle.audit_record_ids.length} AuditService & ${execution.evidence_bundle.oracle_evidence_ids.length} ORACLE ZERO evidence record(s).`,
        timestamp: new Date().toISOString(),
      });

      safeCache.invalidateContainment();
      safeCache.invalidateEvidence();

      return execution;
    });
  },
};
