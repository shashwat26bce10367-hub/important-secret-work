import crypto from 'node:crypto';
import type { TrustFabricStore } from '../../store.ts';
import type {
  AttackScenarioId,
  DemoScenarioId,
  E2eCausalEvidenceNode,
  E2eFaultInjectionConfig,
  E2eLifecycleStageName,
  E2eScenarioId,
  E2eStageRecord,
  E2eTrustTransactionRecord,
  GatewayEvaluateResponse,
  ResponseExecutionRecord,
  ResponseMode,
  ResponsePlanRecord,
} from '../../types.ts';
import { DemoScenarioRegistry } from '../demo/demoScenarioRegistry.ts';
import type { OperatorActorContext } from '../response/securityResponseOrchestrator.ts';
import { AttackScenarioRegistry } from '../simulation/attackScenarioRegistry.ts';

export const E2E_LIFECYCLE_STAGES: readonly E2eLifecycleStageName[] = [
  'ATTACK',
  'DETECT',
  'ANALYZE',
  'DECIDE',
  'RESPOND',
  'VERIFY',
  'RECORD',
  'REPORT',
] as const;

const MAX_E2E_TRANSACTIONS = 100;

export class E2eNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'E2eNotFoundError';
  }
}

export class E2eValidationError extends Error {
  readonly code: string;
  constructor(message: string, code = 'E2E_VALIDATION_ERROR') {
    super(message);
    this.name = 'E2eValidationError';
    this.code = code;
  }
}

export class E2eForbiddenError extends Error {
  readonly code: string;
  constructor(message: string, code = 'E2E_FORBIDDEN') {
    super(message);
    this.name = 'E2eForbiddenError';
    this.code = code;
  }
}

export class E2eConflictError extends Error {
  readonly code: string;
  constructor(message: string, code = 'E2E_CONFLICT') {
    super(message);
    this.name = 'E2eConflictError';
    this.code = code;
  }
}

export interface E2eScenarioMetadata {
  scenario_id: E2eScenarioId;
  source_engine: 'STAGE4B_SIMULATION' | 'STAGE4F_SIGNATURE_DEMO';
  mapped_stage4b_id: AttackScenarioId;
  title: string;
  category: string;
  target_resource_code: string;
  target_destination: string | null;
  supports_containment: boolean;
}

export interface E2eTransactionContext {
  record: E2eTrustTransactionRecord;
  actor: OperatorActorContext;
  approverActor: OperatorActorContext | null;
  scenarioMeta: E2eScenarioMetadata;
  pauseAfterStage: E2eLifecycleStageName | null;
  gatewayResponses: GatewayEvaluateResponse[];
  evidenceNodes: E2eCausalEvidenceNode[];
  lastEvidenceNodeId: string | null;
  primaryCredentialId: string | null;
  primaryDelegationId: string | null;
  syntheticDestinationId: string | null;
  createdIncidentIds: string[];
  createdThreatEventIds: string[];
  auditRecordIds: string[];
  proofLoopVerificationIds: string[];
  oracleEvidenceIds: string[];
  oracleLedgerEntryIds: string[];
  responsePlan: ResponsePlanRecord | null;
  responseExecution: ResponseExecutionRecord | null;
}

function generateTransactionId(): string {
  const hex = crypto.randomBytes(4).toString('hex').toUpperCase();
  return `TXN-E2E-${hex}`;
}

const DEMO_TO_STAGE4B_MAP: Record<DemoScenarioId, AttackScenarioId> = {
  'DEMO-A-IDENTITY-COMPROMISE': 'SIM-01-AGENT-IMPERSONATION',
  'DEMO-B-CONFIDENTIAL-EXFILTRATION': 'SIM-05-DATA-EXFILTRATION',
  'DEMO-C-COORDINATED-MULTI-AGENT': 'SIM-10-COORDINATED-MULTI-STAGE',
};

export const TrustTransactionRegistry = {
  resolveScenarioMetadata(rawScenarioId: string): E2eScenarioMetadata {
    const stage4b = AttackScenarioRegistry.getScenario(rawScenarioId);
    if (stage4b) {
      return {
        scenario_id: stage4b.scenario_id,
        source_engine: 'STAGE4B_SIMULATION',
        mapped_stage4b_id: stage4b.scenario_id,
        title: stage4b.title,
        category: stage4b.category,
        target_resource_code: stage4b.target_profile.resource_code,
        target_destination: stage4b.target_profile.destination,
        supports_containment: true,
      };
    }

    const stage4f = DemoScenarioRegistry.getScenario(rawScenarioId as DemoScenarioId);
    if (stage4f) {
      const mapped = DEMO_TO_STAGE4B_MAP[stage4f.scenario_id];
      return {
        scenario_id: stage4f.scenario_id,
        source_engine: 'STAGE4F_SIGNATURE_DEMO',
        mapped_stage4b_id: mapped,
        title: stage4f.title,
        category: 'SIGNATURE_DEMO_CAMPAIGN',
        target_resource_code: stage4f.target_resource,
        target_destination:
          stage4f.scenario_id === 'DEMO-A-IDENTITY-COMPROMISE'
            ? null
            : 'sim-exfil-drop.untrusted.invalid',
        supports_containment: true,
      };
    }

    throw new E2eValidationError(
      `Unknown or unapproved scenario '${rawScenarioId}'. Only registered Stage 4B and Stage 4F synthetic scenarios are permitted.`,
      'UNKNOWN_SCENARIO'
    );
  },

  listSupportedScenarios(): E2eScenarioMetadata[] {
    const s4b = AttackScenarioRegistry.listScenarios().map((s) =>
      this.resolveScenarioMetadata(s.scenario_id)
    );
    const s4f = DemoScenarioRegistry.listScenarios().map((s) =>
      this.resolveScenarioMetadata(s.scenario_id)
    );
    return [...s4b, ...s4f];
  },

  createContext(params: {
    scenarioId: string;
    actor: OperatorActorContext;
    actorRole: string;
    approverActor?: OperatorActorContext | null;
    responseModeUsed: ResponseMode;
    executeContainment: boolean;
    includeAiAdvisory: boolean;
    faultInjection: E2eFaultInjectionConfig;
    pauseAfterStage?: E2eLifecycleStageName | null;
    attemptNumber?: number;
    retryOfTransactionId?: string | null;
  }): E2eTransactionContext {
    const scenarioMeta = this.resolveScenarioMetadata(params.scenarioId);
    const transactionId = generateTransactionId();
    const now = new Date().toISOString();

    const stages = {} as Record<E2eLifecycleStageName, E2eStageRecord>;
    E2E_LIFECYCLE_STAGES.forEach((stageName, idx) => {
      stages[stageName] = {
        stage: stageName,
        order: idx + 1,
        status: 'PENDING',
        started_at: null,
        completed_at: null,
        duration_ms: 0,
        summary: 'Stage awaiting execution.',
        evidence_ids: [],
        failure_code: null,
        failure_detail: null,
        fault_injected: null,
      };
    });

    const record: E2eTrustTransactionRecord = {
      transaction_id: transactionId,
      attempt_number: params.attemptNumber ?? 1,
      retry_of_transaction_id: params.retryOfTransactionId ?? null,
      scenario_id: scenarioMeta.scenario_id,
      scenario_title: scenarioMeta.title,
      scenario_category: scenarioMeta.category,
      status: 'RUNNING',
      provenance: 'SYNTHETIC_E2E',
      is_synthetic: true,
      initiating_operator: params.actor.actorLabel,
      initiating_operator_key: params.actor.actorKey,
      initiating_role: params.actorRole,
      started_at: now,
      updated_at: now,
      completed_at: null,
      cancelled_at: null,
      cancelled_by: null,
      cancel_reason: null,
      duration_ms: 0,
      current_stage: 'ATTACK',
      response_mode_used: params.responseModeUsed,
      execute_containment: params.executeContainment,
      include_ai_advisory: params.includeAiAdvisory,
      target_synthetic_agent_id: 'PENDING_SYNTHETIC_PROVISION',
      target_synthetic_agent_name: 'Pending Synthetic Actor',
      auxiliary_synthetic_agent_id: null,
      victim_synthetic_agent_id: null,
      target_resource_code: scenarioMeta.target_resource_code,
      target_destination: scenarioMeta.target_destination,
      attack_request_ids: [],
      simulation_run_id: null,
      stages,
      stage_order: [...E2E_LIFECYCLE_STAGES],
      timeline: [],
      detection: null,
      analysis: null,
      decision: null,
      response: null,
      verification: null,
      evidence_completeness: null,
      oracle_recording: null,
      verdict: {
        outcome: 'LIFECYCLE_INCOMPLETE',
        evaluated_at: now,
        deterministic: true,
        http_200_insufficient_alone: true,
        summary: 'Lifecycle execution in progress.',
        reasons: ['Execution has not yet completed all 8 stages.'],
        evidence_complete: false,
        independent_verification_passed: false,
        all_required_stages_completed: false,
        outstanding_failures: [],
      },
      fault_injection: params.faultInjection,
      report_generated: false,
      report_digest: null,
      failure_info: null,
      safety_assertions: {
        isolated_synthetic_environment: true,
        real_agents_mutated: false,
        real_credentials_mutated: false,
        ai_advisory_cannot_authorize: true,
        http_200_never_trusted_without_state_check: true,
        forensic_evidence_preserved_on_cleanup: true,
        persistence_scope: 'PROCESS_LOCAL_RAM',
      },
    };

    return {
      record,
      actor: params.actor,
      approverActor: params.approverActor ?? null,
      scenarioMeta,
      pauseAfterStage: params.pauseAfterStage ?? null,
      gatewayResponses: [],
      evidenceNodes: [],
      lastEvidenceNodeId: null,
      primaryCredentialId: null,
      primaryDelegationId: null,
      syntheticDestinationId: null,
      createdIncidentIds: [],
      createdThreatEventIds: [],
      auditRecordIds: [],
      proofLoopVerificationIds: [],
      oracleEvidenceIds: [],
      oracleLedgerEntryIds: [],
      responsePlan: null,
      responseExecution: null,
    };
  },

  saveTransaction(
    store: TrustFabricStore,
    record: E2eTrustTransactionRecord
  ): E2eTrustTransactionRecord {
    const existingIdx = store.e2eTransactions.findIndex(
      (t) => t.transaction_id === record.transaction_id
    );
    if (existingIdx >= 0) {
      store.e2eTransactions[existingIdx] = record;
    } else {
      store.e2eTransactions.push(record);
      if (store.e2eTransactions.length > MAX_E2E_TRANSACTIONS) {
        store.e2eTransactions.shift();
      }
    }
    return record;
  },

  getTransaction(
    store: TrustFabricStore,
    transactionId: string
  ): E2eTrustTransactionRecord | null {
    return (
      store.e2eTransactions.find((t) => t.transaction_id === transactionId) ??
      null
    );
  },

  listTransactions(
    store: TrustFabricStore,
    options: {
      scenario_id?: string | null;
      status?: string | null;
      verdict?: string | null;
      limit?: number;
      offset?: number;
    } = {}
  ): {
    runs: E2eTrustTransactionRecord[];
    total: number;
    limit: number;
    offset: number;
  } {
    const limit = Math.max(1, Math.min(100, Math.floor(options.limit ?? 25)));
    const offset = Math.max(0, Math.floor(options.offset ?? 0));

    let items = [...store.e2eTransactions].reverse();
    if (options.scenario_id) {
      items = items.filter((r) => r.scenario_id === options.scenario_id);
    }
    if (options.status) {
      items = items.filter((r) => r.status === options.status);
    }
    if (options.verdict) {
      items = items.filter((r) => r.verdict.outcome === options.verdict);
    }

    const total = items.length;
    const paged = items.slice(offset, offset + limit);
    return {
      runs: paged,
      total,
      limit,
      offset,
    };
  },
};
