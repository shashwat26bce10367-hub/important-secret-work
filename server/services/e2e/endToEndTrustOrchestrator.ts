import type { TrustFabricStore } from '../../store.ts';
import type {
  E2eEvidenceCompletenessReport,
  E2eIndependentVerificationReport,
  E2eLifecycleStageName,
  E2eTimelineEvent,
  E2eTrustTransactionRecord,
  E2eVerdictEvaluation,
  ResponseMode,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import type { OperatorActorContext } from '../response/securityResponseOrchestrator.ts';
import {
  TrustFailureInjection,
  type FaultInjectionRequestInput,
} from './trustFailureInjection.ts';
import { TrustLifecycleEngine } from './trustLifecycleEngine.ts';
import { TrustReportGenerator } from './trustReportGenerator.ts';
import {
  E2E_LIFECYCLE_STAGES,
  E2eConflictError,
  E2eForbiddenError,
  E2eNotFoundError,
  E2eValidationError,
  TrustTransactionRegistry,
} from './trustTransactionRegistry.ts';
import { TrustVerdictEngine } from './trustVerdictEngine.ts';

export interface StartE2eRunParams {
  scenario_id: string;
  response_mode?: ResponseMode;
  execute_containment?: boolean;
  include_ai_advisory?: boolean;
  approver_actor_label?: string;
  approver_actor_key?: string;
  pause_after_stage?: E2eLifecycleStageName | null;
  fault_injection?: FaultInjectionRequestInput | null;
}

export interface RetryE2eRunParams {
  confirm_retry: boolean;
  reason: string;
  clear_fault_injection?: boolean;
  response_mode?: ResponseMode;
  execute_containment?: boolean;
  approver_actor_label?: string;
  approver_actor_key?: string;
}

export interface E2eCallerPermissions {
  canConfigureResponse: boolean;
  canApproveOrExecuteResponse: boolean;
  canInjectFaults: boolean;
}

export const EndToEndTrustOrchestrator = {
  listScenarios() {
    return TrustTransactionRegistry.listSupportedScenarios();
  },

  async startRun(
    store: TrustFabricStore,
    params: StartE2eRunParams,
    actor: OperatorActorContext,
    actorRole: string,
    permissions: E2eCallerPermissions,
    meta?: { attemptNumber?: number; retryOfTransactionId?: string | null }
  ): Promise<E2eTrustTransactionRecord> {
    const requestedMode = params.response_mode ?? store.responseMode;
    const executeContainment = Boolean(params.execute_containment);

    // Enforce RBAC for response mode override and containment execution
    if (
      params.response_mode &&
      params.response_mode !== store.responseMode &&
      !permissions.canConfigureResponse
    ) {
      throw new E2eForbiddenError(
        'Changing response orchestration mode for E2E execution requires response:configure privilege.',
        'E2E_MODE_OVERRIDE_FORBIDDEN'
      );
    }

    if (
      executeContainment &&
      requestedMode !== 'MONITOR' &&
      !permissions.canApproveOrExecuteResponse
    ) {
      throw new E2eForbiddenError(
        'Executing automated or approved containment during E2E verification requires response:approve and response:execute privileges.',
        'E2E_CONTAINMENT_EXECUTION_FORBIDDEN'
      );
    }

    const faultConfig = TrustFailureInjection.validateAndBuildConfig({
      input: params.fault_injection ?? null,
      actorLabel: actor.actorLabel,
      hasFaultInjectPermission: permissions.canInjectFaults,
      isSynthetic: true,
    });

    let approverActor: OperatorActorContext | null = null;
    if (params.approver_actor_label || params.approver_actor_key) {
      const label =
        params.approver_actor_label ??
        params.approver_actor_key ??
        'approver';
      const key =
        params.approver_actor_key ?? `actor:${label.toLowerCase()}`;
      approverActor = { actorLabel: label, actorKey: key };
    }

    const ctx = TrustTransactionRegistry.createContext({
      scenarioId: params.scenario_id,
      actor,
      actorRole,
      approverActor,
      responseModeUsed: requestedMode,
      executeContainment,
      includeAiAdvisory: Boolean(params.include_ai_advisory),
      faultInjection: faultConfig,
      pauseAfterStage: params.pause_after_stage ?? null,
      attemptNumber: meta?.attemptNumber ?? 1,
      retryOfTransactionId: meta?.retryOfTransactionId ?? null,
    });

    TrustTransactionRegistry.saveTransaction(store, ctx.record);
    await TrustLifecycleEngine.executeFullLifecycle(store, ctx);
    TrustTransactionRegistry.saveTransaction(store, ctx.record);

    return ctx.record;
  },

  listRuns(
    store: TrustFabricStore,
    options: {
      scenario_id?: string | null;
      status?: string | null;
      verdict?: string | null;
      limit?: number;
      offset?: number;
    } = {}
  ) {
    return TrustTransactionRegistry.listTransactions(store, options);
  },

  getRun(
    store: TrustFabricStore,
    transactionId: string
  ): E2eTrustTransactionRecord {
    const found = TrustTransactionRegistry.getTransaction(store, transactionId);
    if (!found) {
      throw new E2eNotFoundError(
        `End-to-End Trust transaction '${transactionId}' not found.`
      );
    }
    return found;
  },

  getTimeline(
    store: TrustFabricStore,
    transactionId: string
  ): {
    transaction_id: string;
    scenario_id: string;
    current_stage: E2eLifecycleStageName;
    status: string;
    stages: E2eTrustTransactionRecord['stages'];
    timeline: E2eTimelineEvent[];
  } {
    const run = this.getRun(store, transactionId);
    return {
      transaction_id: run.transaction_id,
      scenario_id: run.scenario_id,
      current_stage: run.current_stage,
      status: run.status,
      stages: run.stages,
      timeline: run.timeline,
    };
  },

  getEvidenceGraph(
    store: TrustFabricStore,
    transactionId: string
  ): E2eEvidenceCompletenessReport {
    const run = this.getRun(store, transactionId);
    if (!run.evidence_completeness) {
      throw new E2eNotFoundError(
        `Evidence completeness graph not available for transaction '${transactionId}'.`
      );
    }
    return run.evidence_completeness;
  },

  getVerification(
    store: TrustFabricStore,
    transactionId: string
  ): E2eIndependentVerificationReport {
    const run = this.getRun(store, transactionId);
    if (!run.verification) {
      throw new E2eNotFoundError(
        `Independent verification report not yet generated for transaction '${transactionId}'.`
      );
    }
    return run.verification;
  },

  getVerdict(
    store: TrustFabricStore,
    transactionId: string
  ): E2eVerdictEvaluation {
    const run = this.getRun(store, transactionId);
    return run.verdict;
  },

  getReport(
    store: TrustFabricStore,
    transactionId: string,
    format: 'json' | 'html' = 'json'
  ): { contentType: 'application/json' | 'text/html'; body: Record<string, unknown> | string } {
    const run = this.getRun(store, transactionId);
    if (
      run.stages.REPORT.status === 'FAILED' &&
      run.fault_injection.mode === 'REPORT_GENERATION_FAILURE'
    ) {
      throw new E2eConflictError(
        `Report generation failed for transaction '${transactionId}' due to REPORT_GENERATION_FAILURE.`,
        'REPORT_GENERATION_FAILED'
      );
    }

    if (format === 'html') {
      return {
        contentType: 'text/html',
        body: TrustReportGenerator.renderHtmlReport(store, run),
      };
    }

    return {
      contentType: 'application/json',
      body: TrustReportGenerator.buildJsonReport(store, run),
    };
  },

  cancelRun(
    store: TrustFabricStore,
    transactionId: string,
    actor: OperatorActorContext,
    reason: string
  ): E2eTrustTransactionRecord {
    const run = this.getRun(store, transactionId);
    if (run.status === 'CANCELLED') {
      throw new E2eConflictError(
        `Transaction '${transactionId}' is already cancelled.`,
        'E2E_ALREADY_CANCELLED'
      );
    }

    const now = new Date().toISOString();
    run.status = 'CANCELLED';
    run.cancelled_at = now;
    run.cancelled_by = actor.actorLabel;
    run.cancel_reason = reason;
    run.updated_at = now;

    for (const sName of E2E_LIFECYCLE_STAGES) {
      const st = run.stages[sName];
      if (st.status === 'PENDING' || st.status === 'RUNNING') {
        st.status = 'SKIPPED';
        st.summary = `Stage skipped: transaction cancelled by ${actor.actorLabel} (${reason}).`;
      }
    }

    run.timeline.push({
      event_id: `TL-5D-CANCEL-${run.timeline.length + 1}`,
      transaction_id: run.transaction_id,
      sequence: run.timeline.length + 1,
      stage: run.current_stage,
      module: 'E2E_TRUST_ORCHESTRATOR',
      title: 'Transaction Cancelled Safely',
      detail: `Cancelled by ${actor.actorLabel}: ${reason}. All previously collected forensic evidence preserved.`,
      status: 'SKIPPED',
      timestamp: now,
      duration_ms: 1,
      evidence_id: null,
      source_record_id: run.transaction_id,
      provenance: 'SYNTHETIC_E2E',
    });

    // Recompute verdict deterministically to LIFECYCLE_INCOMPLETE while preserving all evidence nodes
    const dummyCtx = {
      record: run,
      actor,
      approverActor: null,
      scenarioMeta: TrustTransactionRegistry.resolveScenarioMetadata(
        run.scenario_id
      ),
      pauseAfterStage: null,
      gatewayResponses: [],
      evidenceNodes: run.evidence_completeness?.nodes ?? [],
      lastEvidenceNodeId: null,
      primaryCredentialId: null,
      primaryDelegationId: null,
      syntheticDestinationId: null,
      createdIncidentIds: [],
      createdThreatEventIds: [],
      auditRecordIds: run.oracle_recording?.audit_record_ids ?? [],
      proofLoopVerificationIds:
        run.verification?.proofloop_verification_ids ?? [],
      oracleEvidenceIds: run.oracle_recording?.oracle_evidence_ids ?? [],
      oracleLedgerEntryIds: run.oracle_recording?.oracle_ledger_entry_ids ?? [],
      responsePlan: null,
      responseExecution: null,
    };
    TrustVerdictEngine.evaluateVerdict(dummyCtx);

    AuditService.recordAuditEvent(store, {
      request_id: null,
      event_type: `Stage 5D E2E Transaction Cancelled (${run.transaction_id})`,
      agent_id: run.target_synthetic_agent_id,
      agent_name: run.target_synthetic_agent_name,
      resource_name: run.target_resource_code,
      decision: 'ALLOW',
      severity: 'INFO',
      policy_id: 'E2E-5D-CANCEL',
      summary: `Transaction '${run.transaction_id}' cancelled by ${actor.actorLabel}: ${reason}. Historical evidence preserved.`,
      payload: {
        transaction_id: run.transaction_id,
        cancelled_by: actor.actorLabel,
        reason,
        forensic_evidence_preserved: true,
      },
    });

    TrustTransactionRegistry.saveTransaction(store, run);
    return run;
  },

  async retryRun(
    store: TrustFabricStore,
    transactionId: string,
    params: RetryE2eRunParams,
    actor: OperatorActorContext,
    actorRole: string,
    permissions: E2eCallerPermissions
  ): Promise<E2eTrustTransactionRecord> {
    if (params.confirm_retry !== true) {
      throw new E2eValidationError(
        'Retry requires explicit confirm_retry=true authorization to prevent silent destructive replay.',
        'RETRY_CONFIRMATION_REQUIRED'
      );
    }

    const original = this.getRun(store, transactionId);

    const clearFault = params.clear_fault_injection ?? true;
    const faultInput: FaultInjectionRequestInput | null =
      !clearFault && original.fault_injection.enabled && original.fault_injection.mode
        ? {
            enabled: true,
            authorize_fault_injection: true,
            mode: original.fault_injection.mode,
          }
        : null;

    AuditService.recordAuditEvent(store, {
      request_id: null,
      event_type: `Stage 5D E2E Transaction Retry Authorized (${original.transaction_id})`,
      agent_id: original.target_synthetic_agent_id,
      agent_name: original.target_synthetic_agent_name,
      resource_name: original.target_resource_code,
      decision: 'ALLOW',
      severity: 'INFO',
      policy_id: 'E2E-5D-RETRY',
      summary: `Authorized new attempt #${original.attempt_number + 1} for transaction '${original.transaction_id}' by ${actor.actorLabel}: ${params.reason}`,
      payload: {
        original_transaction_id: original.transaction_id,
        attempt_number: original.attempt_number + 1,
        authorized_by: actor.actorLabel,
        reason: params.reason,
        clear_fault_injection: clearFault,
      },
    });

    return this.startRun(
      store,
      {
        scenario_id: original.scenario_id,
        response_mode: params.response_mode ?? original.response_mode_used,
        execute_containment:
          params.execute_containment ?? original.execute_containment,
        include_ai_advisory: original.include_ai_advisory,
        approver_actor_label: params.approver_actor_label,
        approver_actor_key: params.approver_actor_key,
        fault_injection: faultInput,
      },
      actor,
      actorRole,
      permissions,
      {
        attemptNumber: original.attempt_number + 1,
        retryOfTransactionId: original.transaction_id,
      }
    );
  },
};
