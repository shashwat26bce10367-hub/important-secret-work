import crypto from 'node:crypto';
import type { TrustFabricStore } from '../../store.ts';
import type {
  DemoPlaybackSpeed,
  DemoRunRecord,
  DemoScenarioId,
  ResponseMode,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import {
  SecurityResponseOrchestrator,
  type OperatorActorContext,
} from '../response/securityResponseOrchestrator.ts';
import { DemoExecutionController } from './demoExecutionController.ts';
import {
  DEMO_LIFECYCLE_STAGES,
  DemoScenarioRegistry,
} from './demoScenarioRegistry.ts';
import { appendTimelineEntry } from './demoTimelineService.ts';
import { DemoVerdictEngine } from './demoVerdictEngine.ts';

export class DemoNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DemoNotFoundError';
  }
}

export class DemoConflictError extends Error {
  readonly code: string;
  constructor(message: string, code = 'DEMO_CONFLICT') {
    super(message);
    this.name = 'DemoConflictError';
    this.code = code;
  }
}

export class DemoForbiddenError extends Error {
  readonly code: string;
  constructor(message: string, code = 'DEMO_FORBIDDEN') {
    super(message);
    this.name = 'DemoForbiddenError';
    this.code = code;
  }
}

export class DemoValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DemoValidationError';
  }
}

function genRunId(): string {
  return `DEMO-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

const MAX_RUN_HISTORY = 50;

function assertNoActiveConcurrentRun(store: TrustFabricStore): void {
  const activeId = store.demoState.active_run_id;
  if (!activeId) return;
  const activeRun = store.demoState.runs.find((r) => r.run_id === activeId);
  if (
    activeRun &&
    (activeRun.status === 'RUNNING' ||
      activeRun.status === 'PAUSED' ||
      activeRun.status === 'INITIALIZED')
  ) {
    throw new DemoConflictError(
      `Concurrent demonstration blocked: run '${activeRun.run_id}' is currently ${activeRun.status}. Pause/stop or complete it before starting a new run.`,
      'DEMO_CONCURRENT_RUN_FORBIDDEN'
    );
  }
  store.demoState.active_run_id = null;
}

function buildRunRecord(params: {
  store: TrustFabricStore;
  scenarioId: DemoScenarioId;
  actor: OperatorActorContext;
  actorRole: string;
  playbackSpeed: DemoPlaybackSpeed;
  responseModeUsed: ResponseMode;
  autoApproveSynthetic: boolean;
  includeAiAdvisory: boolean;
  simulateResponseFailure: boolean;
  simulateEvidenceIncomplete: boolean;
  initInfo: ReturnType<typeof DemoExecutionController.initializeEnvironment>;
}): DemoRunRecord {
  const scenario = DemoScenarioRegistry.getScenario(params.scenarioId);
  if (!scenario) {
    throw new DemoValidationError(`Unknown demo scenario '${params.scenarioId}'.`);
  }

  const u = params.initInfo.shortId;
  const resAgent = params.initInfo.syntheticProfiles.find((p) =>
    p.agent_id.includes('-RES-')
  )!;
  const finAgent = params.initInfo.syntheticProfiles.find((p) =>
    p.agent_id.includes('-FIN-')
  )!;
  const supAgent = params.initInfo.syntheticProfiles.find((p) =>
    p.agent_id.includes('-SUP-')
  )!;

  const now = new Date().toISOString();

  return {
    run_id: genRunId(),
    scenario_id: scenario.scenario_id,
    scenario_title: scenario.title,
    scenario_subtitle: scenario.subtitle,
    status: 'RUNNING',
    is_synthetic_demo: true,
    provenance_label: 'SYNTHETIC_SIGNATURE_DEMO',
    initiated_by: params.actor.actorLabel,
    initiated_role: params.actorRole,
    started_at: now,
    updated_at: now,
    completed_at: null,
    paused_at: null,
    stopped_at: null,
    reset_at: null,
    playback_speed: params.playbackSpeed,
    response_mode_used: params.responseModeUsed,
    auto_approve_synthetic: params.autoApproveSynthetic,
    include_ai_advisory: params.includeAiAdvisory,
    simulate_response_failure: params.simulateResponseFailure,
    simulate_evidence_incomplete: params.simulateEvidenceIncomplete,
    current_stage_index: -1,
    current_stage: null,
    total_stages: DEMO_LIFECYCLE_STAGES.length,
    synthetic_universe_agents: params.initInfo.syntheticProfiles.map((p) => ({
      ...p,
      position: [...p.position] as [number, number, number],
    })),
    synthetic_attacker_agent_ids:
      scenario.scenario_id === 'DEMO-C-COORDINATED-MULTI-AGENT'
        ? [resAgent.agent_id, supAgent.agent_id]
        : [resAgent.agent_id],
    target_resource_code: scenario.target_resource,
    target_destination:
      scenario.scenario_id === 'DEMO-A-IDENTITY-COMPROMISE'
        ? null
        : params.initInfo.destination.endpoint,
    baseline_request_ids: [...params.initInfo.baselineRequestIds],
    attack_request_ids: [],
    simulation_run_ids: [],
    behavioral_analysis_id: null,
    behavioral_summary: null,
    intelligence_analysis_id: null,
    intelligence_summary: null,
    ai_advisory: null,
    response_plan_id: null,
    response_execution_id: null,
    response_summary: null,
    proofloop_verification_ids: [],
    proofloop_summary: null,
    oracle_evidence_ids: [],
    oracle_ledger_entry_ids: [],
    audit_record_ids: [params.initInfo.initAuditId],
    incident_ids: [],
    cross_module_integrity: null,
    timeline: [],
    verdict: {
      outcome: null,
      summary: 'Demonstration in progress.',
      reasons: [],
      missing_controls: [],
      evaluated_at: null,
    },
    safety_assertions: {
      synthetic_entities_only: true,
      real_agents_mutated: false,
      real_credentials_mutated: false,
      ai_advisory_cannot_authorize: true,
      permanent_evidence_preserved: true,
    },
    reset_result: null,
    internal_context: {
      universe_short_id: u,
      attacker_agent_id: resAgent.agent_id,
      victim_agent_id: finAgent.agent_id,
      auxiliary_agent_id:
        scenario.scenario_id === 'DEMO-C-COORDINATED-MULTI-AGENT'
          ? supAgent.agent_id
          : null,
      attacker_credential_id:
        params.store.demoState.synthetic_agents.find(
          (a) => a.agent_id === resAgent.agent_id
        )?.credential_id ?? null,
      delegation_id: null,
      synthetic_destination_id: params.initInfo.destination.destination_id,
      attack_blocked: false,
      threat_detected: false,
      fatal_error: null,
    },
  };
}

export const SignatureDemoOrchestrator = {
  getHealth(store: TrustFabricStore) {
    const activeRun = store.demoState.active_run_id
      ? store.demoState.runs.find((r) => r.run_id === store.demoState.active_run_id) ?? null
      : null;

    return {
      module: 'SIGNATURE_DEMO_ORCHESTRATOR',
      stage: '4F',
      status: 'READY',
      initialized: store.demoState.initialized,
      universe_short_id: store.demoState.universe_short_id,
      active_run_id: store.demoState.active_run_id,
      active_run_status: activeRun?.status ?? null,
      total_runs: store.demoState.runs.length,
      scenarios_count: DemoScenarioRegistry.listScenarios().length,
      stages_count: DEMO_LIFECYCLE_STAGES.length,
      response_mode: store.responseMode,
      safety_guarantees: {
        synthetic_entities_only: true,
        real_agents_never_mutated: true,
        ai_advisory_non_binding: true,
        permanent_evidence_preserved_on_reset: true,
      },
      timestamp: new Date().toISOString(),
    };
  },

  getStatus(store: TrustFabricStore) {
    const activeRun = store.demoState.active_run_id
      ? store.demoState.runs.find((r) => r.run_id === store.demoState.active_run_id) ?? null
      : null;
    const latestRun =
      store.demoState.runs[store.demoState.runs.length - 1] ?? null;

    return {
      initialized: store.demoState.initialized,
      initialized_at: store.demoState.initialized_at,
      initialized_by: store.demoState.initialized_by,
      universe_short_id: store.demoState.universe_short_id,
      synthetic_agents: store.demoState.synthetic_agents,
      synthetic_destination_id: store.demoState.synthetic_destination_id,
      active_run_id: store.demoState.active_run_id,
      active_run: activeRun,
      latest_run: latestRun,
      response_mode: store.responseMode,
      stages: [...DEMO_LIFECYCLE_STAGES],
    };
  },

  listRuns(store: TrustFabricStore, limit = 25): DemoRunRecord[] {
    const bounded = Math.max(1, Math.min(50, Math.floor(limit)));
    return [...store.demoState.runs].reverse().slice(0, bounded);
  },

  getRun(store: TrustFabricStore, runId: string): DemoRunRecord | null {
    return store.demoState.runs.find((r) => r.run_id === runId) ?? null;
  },

  initializeEnvironment(
    store: TrustFabricStore,
    actor: OperatorActorContext,
    forceResetPrevious = false
  ) {
    assertNoActiveConcurrentRun(store);
    const info = DemoExecutionController.initializeEnvironment(
      store,
      actor,
      forceResetPrevious
    );
    return {
      initialized: true,
      universe_short_id: info.shortId,
      synthetic_agents: store.demoState.synthetic_agents,
      synthetic_destination_id: info.destination.destination_id,
      baseline_requests_count: info.baselineRequestIds.length,
      audit_record_id: info.initAuditId,
    };
  },

  async startDemo(
    store: TrustFabricStore,
    params: {
      scenario_id: DemoScenarioId;
      playback_speed?: DemoPlaybackSpeed;
      step_by_step?: boolean;
      response_mode?: ResponseMode;
      include_ai_advisory?: boolean;
      auto_approve_synthetic?: boolean;
      simulate_response_failure?: boolean;
      simulate_evidence_incomplete?: boolean;
    },
    actor: OperatorActorContext,
    actorRole: string
  ): Promise<DemoRunRecord> {
    assertNoActiveConcurrentRun(store);

    const initInfo = DemoExecutionController.initializeEnvironment(
      store,
      actor,
      true
    );

    const effectiveMode = params.response_mode ?? store.responseMode;
    const run = buildRunRecord({
      store,
      scenarioId: params.scenario_id,
      actor,
      actorRole,
      playbackSpeed: params.playback_speed ?? 1,
      responseModeUsed: effectiveMode,
      autoApproveSynthetic: Boolean(params.auto_approve_synthetic),
      includeAiAdvisory: Boolean(params.include_ai_advisory),
      simulateResponseFailure: Boolean(params.simulate_response_failure),
      simulateEvidenceIncomplete: Boolean(params.simulate_evidence_incomplete),
      initInfo,
    });

    store.demoState.runs.push(run);
    if (store.demoState.runs.length > MAX_RUN_HISTORY) {
      store.demoState.runs.splice(0, store.demoState.runs.length - MAX_RUN_HISTORY);
    }
    store.demoState.active_run_id = run.run_id;

    if (params.step_by_step) {
      // Execute only Stage 0 (INITIALIZATION) and wait for /advance calls
      await this.advanceRun(store, run.run_id, actor);
      return run;
    }

    // Full end-to-end execution across all 13 stages, stopping immediately if paused/stopped
    for (let idx = 0; idx < DEMO_LIFECYCLE_STAGES.length; idx += 1) {
      if (run.status === 'PAUSED' || run.status === 'STOPPED') {
        break;
      }
      await this.advanceRun(store, run.run_id, actor);
      if (run.status === 'FAILED') {
        break;
      }
    }

    return run;
  },

  async advanceRun(
    store: TrustFabricStore,
    runId: string,
    actor: OperatorActorContext
  ): Promise<DemoRunRecord> {
    const run = this.getRun(store, runId);
    if (!run) {
      throw new DemoNotFoundError(`Demo run '${runId}' not found.`);
    }

    if (run.status === 'PAUSED') {
      throw new DemoConflictError(
        `Demo run '${runId}' is PAUSED. Resume the run before advancing further.`,
        'DEMO_PAUSED'
      );
    }
    if (run.status === 'STOPPED' || run.status === 'COMPLETED' || run.status === 'FAILED' || run.status === 'RESET') {
      throw new DemoConflictError(
        `Demo run '${runId}' cannot advance in status '${run.status}'.`,
        'DEMO_NOT_RUNNING'
      );
    }

    const nextIdx = run.current_stage_index + 1;
    if (nextIdx >= DEMO_LIFECYCLE_STAGES.length) {
      return run;
    }

    const stageName = DEMO_LIFECYCLE_STAGES[nextIdx];
    run.current_stage_index = nextIdx;
    run.current_stage = stageName;
    run.updated_at = new Date().toISOString();

    await DemoExecutionController.executeStage(
      store,
      run,
      nextIdx,
      stageName,
      actor
    );

    const finalStatus: string = run.status;
    if (
      finalStatus === 'COMPLETED' ||
      finalStatus === 'FAILED' ||
      finalStatus === 'STOPPED'
    ) {
      if (store.demoState.active_run_id === run.run_id) {
        store.demoState.active_run_id = null;
      }
    }

    return run;
  },

  pauseRun(
    store: TrustFabricStore,
    runId: string,
    actor: OperatorActorContext
  ): DemoRunRecord {
    const run = this.getRun(store, runId);
    if (!run) {
      throw new DemoNotFoundError(`Demo run '${runId}' not found.`);
    }
    if (run.status !== 'RUNNING' && run.status !== 'INITIALIZED') {
      throw new DemoConflictError(
        `Cannot pause demo run '${runId}' in status '${run.status}'.`,
        'DEMO_INVALID_STATE'
      );
    }
    const now = new Date().toISOString();
    run.status = 'PAUSED';
    run.paused_at = now;
    run.updated_at = now;

    AuditService.recordAuditEvent(store, {
      request_id: null,
      event_type: `Stage 4F Demo Paused (${run.run_id})`,
      agent_id: run.internal_context.attacker_agent_id,
      agent_name: 'Signature Demo Orchestrator',
      resource_name: run.target_resource_code,
      decision: 'ALLOW',
      severity: 'INFO',
      policy_id: 'DEMO-4F-PAUSE',
      summary: `Demo run '${run.run_id}' paused at stage '${run.current_stage ?? 'INIT'}' by ${actor.actorLabel}.`,
      payload: { run_id: run.run_id, paused_by: actor.actorLabel },
    });

    return run;
  },

  resumeRun(
    store: TrustFabricStore,
    runId: string,
    actor: OperatorActorContext,
    playbackSpeed?: DemoPlaybackSpeed
  ): DemoRunRecord {
    const run = this.getRun(store, runId);
    if (!run) {
      throw new DemoNotFoundError(`Demo run '${runId}' not found.`);
    }
    if (run.status !== 'PAUSED') {
      throw new DemoConflictError(
        `Cannot resume demo run '${runId}' in status '${run.status}'.`,
        'DEMO_NOT_PAUSED'
      );
    }
    const now = new Date().toISOString();
    run.status = 'RUNNING';
    if (playbackSpeed !== undefined) {
      run.playback_speed = playbackSpeed;
    }
    run.updated_at = now;

    AuditService.recordAuditEvent(store, {
      request_id: null,
      event_type: `Stage 4F Demo Resumed (${run.run_id})`,
      agent_id: run.internal_context.attacker_agent_id,
      agent_name: 'Signature Demo Orchestrator',
      resource_name: run.target_resource_code,
      decision: 'ALLOW',
      severity: 'INFO',
      policy_id: 'DEMO-4F-RESUME',
      summary: `Demo run '${run.run_id}' resumed by ${actor.actorLabel} (speed=${run.playback_speed}x).`,
      payload: {
        run_id: run.run_id,
        resumed_by: actor.actorLabel,
        playback_speed: run.playback_speed,
      },
    });

    return run;
  },

  stopRun(
    store: TrustFabricStore,
    runId: string,
    actor: OperatorActorContext
  ): DemoRunRecord {
    const run = this.getRun(store, runId);
    if (!run) {
      throw new DemoNotFoundError(`Demo run '${runId}' not found.`);
    }
    if (
      run.status === 'COMPLETED' ||
      run.status === 'STOPPED' ||
      run.status === 'RESET'
    ) {
      throw new DemoConflictError(
        `Demo run '${runId}' is already in terminal status '${run.status}'.`,
        'DEMO_ALREADY_TERMINAL'
      );
    }

    const now = new Date().toISOString();
    run.status = 'STOPPED';
    run.stopped_at = now;
    run.updated_at = now;

    // Mark remaining unexecuted stages honestly as INCOMPLETE
    for (
      let idx = run.current_stage_index + 1;
      idx < DEMO_LIFECYCLE_STAGES.length - 1;
      idx += 1
    ) {
      appendTimelineEntry(run, {
        step_index: idx,
        stage: DEMO_LIFECYCLE_STAGES[idx],
        title: `${DEMO_LIFECYCLE_STAGES[idx]} (Halted)`,
        module: 'DEMO_ORCHESTRATOR',
        description: `Stage not executed: demonstration halted safely by ${actor.actorLabel}.`,
        execution_status: 'INCOMPLETE',
        duration_ms: 0,
      });
    }

    const verdict = DemoVerdictEngine.evaluate(store, run);
    run.verdict = verdict;
    appendTimelineEntry(run, {
      step_index: DEMO_LIFECYCLE_STAGES.length - 1,
      stage: 'FINAL_VERDICT',
      title: `Final Verdict: ${verdict.outcome}`,
      module: 'DEMO_VERDICT_ENGINE',
      event_id: run.run_id,
      description: verdict.summary,
      execution_status: 'INCOMPLETE',
      duration_ms: 1,
    });

    if (store.demoState.active_run_id === run.run_id) {
      store.demoState.active_run_id = null;
    }

    AuditService.recordAuditEvent(store, {
      request_id: null,
      event_type: `Stage 4F Demo Stopped (${run.run_id})`,
      agent_id: run.internal_context.attacker_agent_id,
      agent_name: 'Signature Demo Orchestrator',
      resource_name: run.target_resource_code,
      decision: 'ALLOW',
      severity: 'INFO',
      policy_id: 'DEMO-4F-STOP',
      summary: `Demo run '${run.run_id}' stopped safely by ${actor.actorLabel}; verdict=${verdict.outcome}.`,
      payload: { run_id: run.run_id, stopped_by: actor.actorLabel },
    });

    return run;
  },

  async restartRun(
    store: TrustFabricStore,
    runId: string,
    actor: OperatorActorContext,
    actorRole: string
  ): Promise<DemoRunRecord> {
    const existing = this.getRun(store, runId);
    if (!existing) {
      throw new DemoNotFoundError(`Demo run '${runId}' not found.`);
    }

    if (
      existing.status === 'RUNNING' ||
      existing.status === 'PAUSED' ||
      existing.status === 'INITIALIZED'
    ) {
      this.stopRun(store, runId, actor);
    }

    return this.startDemo(
      store,
      {
        scenario_id: existing.scenario_id,
        playback_speed: existing.playback_speed,
        step_by_step: existing.current_stage_index < DEMO_LIFECYCLE_STAGES.length - 1,
        response_mode: existing.response_mode_used,
        include_ai_advisory: existing.include_ai_advisory,
        auto_approve_synthetic: existing.auto_approve_synthetic,
        simulate_response_failure: existing.simulate_response_failure,
        simulate_evidence_incomplete: existing.simulate_evidence_incomplete,
      },
      actor,
      actorRole
    );
  },

  async approveRunResponse(
    store: TrustFabricStore,
    runId: string,
    actor: OperatorActorContext,
    reason = 'Approved synthetic containment during Stage 4F demonstration'
  ): Promise<DemoRunRecord> {
    const run = this.getRun(store, runId);
    if (!run) {
      throw new DemoNotFoundError(`Demo run '${runId}' not found.`);
    }
    if (!run.response_plan_id) {
      throw new DemoConflictError(
        `Demo run '${runId}' does not have an evaluated response plan yet.`,
        'DEMO_NO_RESPONSE_PLAN'
      );
    }

    const { plan, execution } = await SecurityResponseOrchestrator.approvePlan(
      store,
      run.response_plan_id,
      actor,
      {
        reason,
        execute_immediately: true,
      }
    );

    if (execution) {
      run.response_execution_id = execution.response_id;
      for (const aId of execution.evidence_bundle.audit_record_ids) {
        if (!run.audit_record_ids.includes(aId)) run.audit_record_ids.push(aId);
      }
      for (const oId of execution.evidence_bundle.oracle_evidence_ids) {
        if (!run.oracle_evidence_ids.includes(oId)) run.oracle_evidence_ids.push(oId);
      }
      for (const lId of execution.evidence_bundle.oracle_ledger_entry_ids) {
        if (!run.oracle_ledger_entry_ids.includes(lId)) {
          run.oracle_ledger_entry_ids.push(lId);
        }
      }
      for (const pId of execution.evidence_bundle.proofloop_verification_ids) {
        if (!run.proofloop_verification_ids.includes(pId)) {
          run.proofloop_verification_ids.push(pId);
        }
      }

      const attackerLive = store.agents.find(
        (a) => a.id === run.internal_context.attacker_agent_id
      );
      run.response_summary = {
        mode: execution.execution_mode,
        plan_status: plan.status,
        execution_status: execution.status,
        actions_planned: plan.planned_actions.map((a) => a.action_id),
        actions_executed: execution.action_results
          .filter((r) => r.status === 'SUCCEEDED')
          .map((r) => r.action_id),
        policy_justification: plan.policy_decision.rationale,
        approval_status: plan.status,
        verification_passed: execution.verification.verified,
        requires_approval: plan.policy_decision.requires_approval,
        synthetic_containment_applied:
          execution.status === 'SUCCEEDED' &&
          Boolean(
            attackerLive &&
              (attackerLive.status === 'SUSPENDED' ||
                attackerLive.status === 'DEACTIVATED')
          ),
      };

      for (const p of run.synthetic_universe_agents) {
        const live = store.agents.find((a) => a.id === p.agent_id);
        if (live) p.current_status = live.status;
      }

      if (run.current_stage_index >= DEMO_LIFECYCLE_STAGES.length - 1) {
        run.verdict = DemoVerdictEngine.evaluate(store, run);
      }
    }

    run.updated_at = new Date().toISOString();
    return run;
  },

  resetSyntheticEnvironment(
    store: TrustFabricStore,
    actor: OperatorActorContext,
    reason = 'Stage 4F synthetic demo environment reset'
  ) {
    if (store.demoState.active_run_id) {
      const activeRun = this.getRun(store, store.demoState.active_run_id);
      if (
        activeRun &&
        (activeRun.status === 'RUNNING' ||
          activeRun.status === 'PAUSED' ||
          activeRun.status === 'INITIALIZED')
      ) {
        this.stopRun(store, activeRun.run_id, actor);
      }
      store.demoState.active_run_id = null;
    }

    const cleanedIds = DemoExecutionController.cleanupSyntheticEntities(
      store,
      actor.actorLabel,
      reason
    );

    const now = new Date().toISOString();
    const resetAudit = AuditService.recordAuditEvent(store, {
      request_id: null,
      event_type: 'Stage 4F Synthetic Environment Reset',
      agent_id: 'TRUSTFABRIC-DEMO-4F',
      agent_name: 'Signature Demo Orchestrator',
      resource_name: 'SYNTHETIC_DEMO_UNIVERSE',
      decision: 'ALLOW',
      severity: 'INFO',
      policy_id: 'DEMO-4F-RESET',
      summary: `Cleaned ${cleanedIds.length} synthetic demo entity/entities; preserved all permanent Audit, PROOFLOOP, and ORACLE ZERO records.`,
      payload: {
        cleaned_synthetic_agents: cleanedIds,
        reason,
        permanent_evidence_preserved: true,
        real_agents_mutated: false,
      },
    });

    const idx = OracleZeroService.indexEvidenceSync(store, {
      evidence_type: 'AUDIT_RECORD',
      source_module: 'ORACLE_ZERO',
      source_record_id: resetAudit.id,
      audit_record_id: resetAudit.id,
      source_digest: resetAudit.sha256_hash,
      provenance_category: 'SYNTHETIC_DEMO_EVIDENCE',
      provenance_reference: `DEMO_4F_RESET:${now}`,
      decision: 'ALLOW',
      severity: 'INFO',
      summary: `Synthetic demo environment reset recorded (${cleanedIds.length} SIM-AGT-DEMO-* cleaned).`,
      metadata: {
        cleaned_synthetic_agents: cleanedIds,
        permanent_evidence_preserved: true,
      },
      is_synthetic_demo: true,
      actor_reference: actor.actorLabel,
    });

    const latestRun =
      store.demoState.runs[store.demoState.runs.length - 1] ?? null;
    if (latestRun) {
      latestRun.reset_at = now;
      latestRun.reset_result = {
        reset_at: now,
        reset_by: actor.actorLabel,
        synthetic_agents_cleaned: cleanedIds,
        permanent_evidence_preserved: true,
        audit_record_id: resetAudit.id,
        oracle_evidence_id: idx.evidence.evidence_id,
      };
      for (const p of latestRun.synthetic_universe_agents) {
        const live = store.agents.find((a) => a.id === p.agent_id);
        if (live) p.current_status = live.status;
      }
    }

    store.demoState.initialized = false;
    store.demoState.universe_short_id = null;
    store.demoState.synthetic_agents = [];
    store.demoState.synthetic_destination_id = null;
    store.demoState.baseline_request_ids = [];

    return {
      reset: true,
      reset_at: now,
      reset_by: actor.actorLabel,
      synthetic_agents_cleaned: cleanedIds,
      permanent_evidence_preserved: true,
      real_agents_mutated: false,
      audit_record_id: resetAudit.id,
      oracle_evidence_id: idx.evidence.evidence_id,
    };
  },
};
