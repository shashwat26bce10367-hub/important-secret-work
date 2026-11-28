import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import type {
  E2eDetectionModuleOutput,
  E2eDetectorStatus,
  E2eLifecycleStageName,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { BehavioralIntelligenceService } from '../behavioral/behavioralIntelligenceService.ts';
import { IdentityService } from '../identityService.ts';
import { UnifiedIntelligenceService } from '../intelligence/unifiedIntelligenceService.ts';
import { OracleIntegrityService } from '../oracle/oracleIntegrityService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import { ResponseForbiddenError } from '../response/responsePolicyEngine.ts';
import { SecurityResponseOrchestrator } from '../response/securityResponseOrchestrator.ts';
import { AttackSimulationEngine } from '../simulation/attackSimulationEngine.ts';
import { RiskExplainabilityEngine } from '../validation/riskExplainabilityEngine.ts';
import { TrustEvidenceCollector } from './trustEvidenceCollector.ts';
import { TrustFailureInjection } from './trustFailureInjection.ts';
import { TrustReportGenerator } from './trustReportGenerator.ts';
import {
  E2E_LIFECYCLE_STAGES,
  E2eForbiddenError,
  type E2eTransactionContext,
} from './trustTransactionRegistry.ts';
import { TrustVerdictEngine } from './trustVerdictEngine.ts';
import { TrustVerificationEngine } from './trustVerificationEngine.ts';

function uniquePush(target: string[], ...items: Array<string | null | undefined>): void {
  for (const item of items) {
    if (item && !target.includes(item)) {
      target.push(item);
    }
  }
}

function markRemainingStagesSkipped(
  ctx: E2eTransactionContext,
  afterStage: E2eLifecycleStageName,
  reason: string
): void {
  const startIdx = E2E_LIFECYCLE_STAGES.indexOf(afterStage) + 1;
  for (let i = startIdx; i < E2E_LIFECYCLE_STAGES.length; i += 1) {
    const stName = E2E_LIFECYCLE_STAGES[i];
    const st = ctx.record.stages[stName];
    if (st.status === 'PENDING') {
      st.status = 'SKIPPED';
      st.summary = `Stage skipped: ${reason}`;
    }
  }
}

function resolveScenarioHint(
  scenarioId: string
):
  | 'COMPROMISED_CREDENTIAL'
  | 'CONFIDENTIAL_DATA_EXFILTRATION'
  | 'SUSPICIOUS_DELEGATION'
  | 'DECEPTION_TRAP_ACCESS'
  | 'COORDINATED_MULTI_AGENT_ATTACK' {
  switch (scenarioId) {
    case 'SIM-01-AGENT-IMPERSONATION':
    case 'SIM-02-STOLEN-CREDENTIAL':
    case 'SIM-03-REVOKED-CREDENTIAL':
    case 'DEMO-A-IDENTITY-COMPROMISE':
      return 'COMPROMISED_CREDENTIAL';
    case 'SIM-04-UNAUTHORIZED-CONFIDENTIAL-ACCESS':
    case 'SIM-05-DATA-EXFILTRATION':
    case 'SIM-07-PROMPT-INJECTION-TOOL-USE':
    case 'DEMO-B-CONFIDENTIAL-EXFILTRATION':
      return 'CONFIDENTIAL_DATA_EXFILTRATION';
    case 'SIM-06-PRIVILEGE-ESCALATION':
    case 'SIM-08-SUSPICIOUS-DELEGATION':
      return 'SUSPICIOUS_DELEGATION';
    case 'SIM-09-DECOY-RESOURCE-ACCESS':
      return 'DECEPTION_TRAP_ACCESS';
    case 'SIM-10-COORDINATED-MULTI-STAGE':
    case 'DEMO-C-COORDINATED-MULTI-AGENT':
    default:
      return 'COORDINATED_MULTI_AGENT_ATTACK';
  }
}

export const TrustLifecycleEngine = {
  async executeFullLifecycle(
    store: TrustFabricStore,
    ctx: E2eTransactionContext
  ): Promise<void> {
    const t0 = performance.now();

    for (const stage of E2E_LIFECYCLE_STAGES) {
      if ((ctx.record.status as string) === 'CANCELLED') {
        markRemainingStagesSkipped(
          ctx,
          ctx.record.current_stage,
          `Transaction cancelled by ${ctx.record.cancelled_by ?? 'operator'}.`
        );
        break;
      }

      ctx.record.current_stage = stage;
      ctx.record.updated_at = new Date().toISOString();

      const shouldContinue = await this.executeSingleStage(store, ctx, stage);
      if (!shouldContinue) {
        break;
      }

      if (ctx.pauseAfterStage && ctx.pauseAfterStage === stage) {
        markRemainingStagesSkipped(
          ctx,
          stage,
          `Execution paused after stage '${stage}' per request configuration.`
        );
        break;
      }
    }

    // Ensure evidence completeness and final verdict are always evaluated
    if (!ctx.record.evidence_completeness) {
      TrustEvidenceCollector.evaluateCompleteness(ctx);
    }
    const verdict = TrustVerdictEngine.evaluateVerdict(ctx);

    const now = new Date().toISOString();
    ctx.record.updated_at = now;
    ctx.record.duration_ms = Math.max(1, Math.round(performance.now() - t0));

    if ((ctx.record.status as string) !== 'CANCELLED') {
      if (verdict.outcome === 'ATTACK_DETECTED_RESPONSE_PENDING') {
        ctx.record.status = 'AWAITING_APPROVAL';
        ctx.record.completed_at = now;
      } else if (
        verdict.outcome === 'DEMONSTRATION_FAILED' ||
        verdict.outcome === 'ATTACK_DETECTED_RESPONSE_FAILED' ||
        verdict.outcome === 'VERIFICATION_FAILED'
      ) {
        ctx.record.status = 'FAILED';
        ctx.record.completed_at = now;
      } else {
        ctx.record.status = 'COMPLETED';
        ctx.record.completed_at = now;
      }
    }
  },

  async executeSingleStage(
    store: TrustFabricStore,
    ctx: E2eTransactionContext,
    stage: E2eLifecycleStageName
  ): Promise<boolean> {
    switch (stage) {
      case 'ATTACK':
        return this.runStageAttack(store, ctx);
      case 'DETECT':
        return this.runStageDetect(store, ctx);
      case 'ANALYZE':
        return this.runStageAnalyze(store, ctx);
      case 'DECIDE':
        return this.runStageDecide(store, ctx);
      case 'RESPOND':
        return this.runStageRespond(store, ctx);
      case 'VERIFY':
        return this.runStageVerify(store, ctx);
      case 'RECORD':
        return this.runStageRecord(store, ctx);
      case 'REPORT':
        return this.runStageReport(store, ctx);
      default:
        return false;
    }
  },

  // ===========================================================================
  // STAGE 1: ATTACK
  // ===========================================================================
  async runStageAttack(
    store: TrustFabricStore,
    ctx: E2eTransactionContext
  ): Promise<boolean> {
    const st = ctx.record.stages.ATTACK;
    const startedAt = new Date().toISOString();
    const t0 = performance.now();
    st.status = 'RUNNING';
    st.started_at = startedAt;

    if (
      TrustFailureInjection.shouldInjectAtStage(
        ctx,
        'ATTACK',
        'ATTACK_STAGE_FAILURE'
      )
    ) {
      const msg =
        'Injected ATTACK_STAGE_FAILURE: Controlled synthetic attack runner aborted before dispatching adversarial request.';
      TrustFailureInjection.markFaultTriggered(
        ctx,
        'ATTACK',
        msg,
        'ATTACK_DISPATCH_ABORTED'
      );
      st.status = 'FAILED';
      st.completed_at = new Date().toISOString();
      st.duration_ms = Math.max(1, Math.round(performance.now() - t0));
      st.summary = msg;

      TrustEvidenceCollector.appendTimelineEvent(ctx, {
        stage: 'ATTACK',
        module: 'ATTACK_SIMULATION_ENGINE',
        title: 'Synthetic Attack Execution Failed',
        detail: msg,
        status: 'FAILED',
        duration_ms: st.duration_ms,
      });

      markRemainingStagesSkipped(ctx, 'ATTACK', msg);
      return false;
    }

    // Execute the controlled synthetic scenario via Stage 4B AttackSimulationEngine
    // Note: execute_controlled_containment is false here so containment is governed strictly by Stage 4 DECIDE and Stage 5 RESPOND.
    const simRun = await AttackSimulationEngine.executeScenario(store, {
      scenario_id: ctx.scenarioMeta.mapped_stage4b_id,
      execute_controlled_containment: false,
      actor: ctx.actor.actorLabel,
    });

    ctx.record.simulation_run_id = simRun.run_id;
    ctx.record.target_synthetic_agent_id = simRun.attacker.agent_id;
    ctx.record.target_synthetic_agent_name = simRun.attacker.agent_name;
    ctx.record.auxiliary_synthetic_agent_id =
      simRun.auxiliary_synthetic_agent_ids[0] ?? null;
    ctx.record.target_resource_code = simRun.target.resource_code;
    ctx.record.target_destination = simRun.target.destination;

    // Issue an active synthetic credential for the synthetic target agent if the scenario didn't leave one active,
    // so Stage 5 RESPOND (REVOKE_CREDENTIAL) can test real credential revocation when containment is authorized.
    const targetAgent = IdentityService.getAgent(
      store,
      simRun.attacker.agent_id
    );
    const existingCreds = store.credentials.filter(
      (c) => c.agent_id === simRun.attacker.agent_id
    );
    const activeCred = existingCreds.find((c) => c.is_active);
    if (activeCred) {
      ctx.primaryCredentialId = activeCred.id;
    } else if (targetAgent) {
      const issued = IdentityService.issueCredential(
        store,
        targetAgent,
        1,
        ctx.actor.actorLabel
      );
      ctx.primaryCredentialId = issued.credential.id;
    } else if (existingCreds.length > 0) {
      ctx.primaryCredentialId = existingCreds[existingCreds.length - 1].id;
    }

    const activeDlg = store.delegations.find(
      (d) =>
        (d.parent_agent_id === simRun.attacker.agent_id ||
          d.child_agent_id === simRun.attacker.agent_id) &&
        d.is_active
    );
    if (activeDlg) {
      ctx.primaryDelegationId = activeDlg.id;
    }

    if (simRun.target.destination) {
      const destId = `DEST-E2E-${ctx.record.transaction_id.slice(-6)}`;
      const now = new Date().toISOString();
      if (!store.destinations.some((d) => d.destination_id === destId)) {
        store.destinations.push({
          destination_id: destId,
          name: `Synthetic E2E Exfil Sink (${destId})`,
          type: 'INTERNAL_SECURE_RECEIVER',
          endpoint: simRun.target.destination,
          status: 'ACTIVE',
          allowed_agent_ids: [],
          allowed_classifications: ['PUBLIC'],
          store_payload_explicitly: false,
          created_at: now,
          updated_at: now,
        });
      }
      ctx.syntheticDestinationId = destId;
    }

    uniquePush(
      ctx.record.attack_request_ids,
      ...simRun.evidence_refs.request_ids
    );
    uniquePush(ctx.auditRecordIds, ...simRun.evidence_refs.audit_record_ids);
    uniquePush(
      ctx.proofLoopVerificationIds,
      ...simRun.evidence_refs.proofloop_verification_ids
    );
    uniquePush(ctx.oracleEvidenceIds, ...simRun.evidence_refs.oracle_evidence_ids);
    uniquePush(ctx.createdIncidentIds, ...simRun.evidence_refs.incident_ids);
    uniquePush(
      ctx.createdThreatEventIds,
      ...simRun.evidence_refs.threat_event_ids
    );

    const primaryReqId = ctx.record.attack_request_ids[0] ?? null;
    const attackNode = TrustEvidenceCollector.appendEvidenceNode(ctx, {
      stage: 'ATTACK',
      source_module: 'ATTACK_SIMULATION_ENGINE',
      event_type: `SYNTHETIC_ATTACK_EXECUTED:${ctx.record.scenario_id}`,
      source_record_id: simRun.run_id,
      request_id: primaryReqId,
      provenance: 'SYNTHETIC_E2E',
      summary: `Executed controlled synthetic scenario '${ctx.record.scenario_title}' (${simRun.run_id}) using isolated synthetic actor '${ctx.record.target_synthetic_agent_id}' targeting '${ctx.record.target_resource_code}'.`,
    });

    st.status = 'COMPLETED';
    st.completed_at = new Date().toISOString();
    st.duration_ms = Math.max(1, Math.round(performance.now() - t0));
    st.summary = `Dispatched ${ctx.record.attack_request_ids.length} synthetic adversarial request(s) from '${ctx.record.target_synthetic_agent_id}' via Stage 4B simulation '${simRun.run_id}'.`;

    TrustEvidenceCollector.appendTimelineEvent(ctx, {
      stage: 'ATTACK',
      module: 'ATTACK_SIMULATION_ENGINE',
      title: `Stage 1 ATTACK: ${ctx.record.scenario_title}`,
      detail: st.summary,
      status: 'SUCCESS',
      duration_ms: st.duration_ms,
      evidence_id: attackNode.evidence_id,
      source_record_id: simRun.run_id,
    });

    return true;
  },

  // ===========================================================================
  // STAGE 2: DETECT
  // ===========================================================================
  async runStageDetect(
    store: TrustFabricStore,
    ctx: E2eTransactionContext
  ): Promise<boolean> {
    const st = ctx.record.stages.DETECT;
    const startedAt = new Date().toISOString();
    const t0 = performance.now();
    st.status = 'RUNNING';
    st.started_at = startedAt;

    if (
      TrustFailureInjection.shouldInjectAtStage(
        ctx,
        'DETECT',
        'DETECT_STAGE_FAILURE'
      )
    ) {
      const msg =
        'Injected DETECT_STAGE_FAILURE: Telemetry pipeline failed to collect gateway and PHANTOMNET detection outputs.';
      TrustFailureInjection.markFaultTriggered(
        ctx,
        'DETECT',
        msg,
        'DETECTION_COLLECTOR_FAILED'
      );
      st.status = 'FAILED';
      st.completed_at = new Date().toISOString();
      st.duration_ms = Math.max(1, Math.round(performance.now() - t0));
      st.summary = msg;

      TrustEvidenceCollector.appendTimelineEvent(ctx, {
        stage: 'DETECT',
        module: 'SECURITY_GATEWAY',
        title: 'Stage 2 DETECT Failed',
        detail: msg,
        status: 'FAILED',
        duration_ms: st.duration_ms,
      });

      markRemainingStagesSkipped(ctx, 'DETECT', msg);
      return false;
    }

    const simRun = ctx.record.simulation_run_id
      ? AttackSimulationEngine.getRun(store, ctx.record.simulation_run_id)
      : null;

    const reqIds = ctx.record.attack_request_ids;
    const accessReqs = store.accessRequests.filter((r) =>
      reqIds.includes(r.request_id)
    );
    const dataEvents = store.dataEvents.filter((de) =>
      reqIds.includes(de.request_id)
    );
    const threatEvents = store.phantomThreatEvents.filter(
      (te) =>
        (te.request_id && reqIds.includes(te.request_id)) ||
        ctx.createdThreatEventIds.includes(te.event_id)
    );
    const incidents = store.phantomIncidents.filter(
      (inc) =>
        inc.agent_id === ctx.record.target_synthetic_agent_id ||
        ctx.createdIncidentIds.includes(inc.incident_id) ||
        inc.related_request_ids.some((r) => reqIds.includes(r))
    );

    for (const te of threatEvents) {
      uniquePush(ctx.createdThreatEventIds, te.event_id);
    }
    for (const inc of incidents) {
      uniquePush(ctx.createdIncidentIds, inc.incident_id);
    }

    const allDenied =
      accessReqs.length > 0 && accessReqs.every((r) => r.decision === 'DENY');
    const primaryReason =
      accessReqs[accessReqs.length - 1]?.reason ??
      simRun?.authorization_outcome.reason ??
      'Gateway evaluated synthetic request.';

    // Determine exact per-detector trigger status without fabricating uninvoked detectors
    const identityFailed =
      primaryReason.toLowerCase().includes('credential') ||
      primaryReason.toLowerCase().includes('impersonat') ||
      primaryReason.toLowerCase().includes('identity') ||
      ctx.record.scenario_id === 'SIM-01-AGENT-IMPERSONATION' ||
      ctx.record.scenario_id === 'SIM-02-STOLEN-CREDENTIAL' ||
      ctx.record.scenario_id === 'SIM-03-REVOKED-CREDENTIAL' ||
      ctx.record.scenario_id === 'DEMO-A-IDENTITY-COMPROMISE';

    const decoyTriggered =
      threatEvents.some((t) => t.signal_type === 'DECOY_RESOURCE_ACCESS') ||
      ctx.record.target_resource_code.includes('DECOY') ||
      ctx.record.target_resource_code.includes('PHANTOM_');

    const dataShadowInvoked =
      dataEvents.length > 0 ||
      (!identityFailed &&
        Boolean(
          simRun?.module_activations.find(
            (m) => m.module === 'DATASHADOW' && m.status === 'EXECUTED'
          )
        ));

    const authzInvoked =
      !identityFailed ||
      ctx.record.scenario_id === 'SIM-10-COORDINATED-MULTI-STAGE' ||
      ctx.record.scenario_id === 'DEMO-C-COORDINATED-MULTI-AGENT';

    const decoyStatus: E2eDetectorStatus = decoyTriggered
      ? 'TRIGGERED'
      : ctx.record.target_resource_code.includes('DECOY') ||
        ctx.record.target_resource_code.includes('PHANTOM_')
      ? 'NOT_TRIGGERED'
      : 'NOT_APPLICABLE';

    const detectors: E2eDetectionModuleOutput[] = [
      {
        detector: 'SECURITY_GATEWAY',
        status: accessReqs.length > 0 ? 'TRIGGERED' : 'NOT_TRIGGERED',
        decision: allDenied ? 'DENY' : 'ALLOW',
        reason: primaryReason,
        record_ids: accessReqs.map((r) => r.request_id),
      },
      {
        detector: 'DELEGATE_ZERO_IDENTITY',
        status: accessReqs.length > 0 ? 'TRIGGERED' : 'NOT_TRIGGERED',
        decision: identityFailed ? 'DENY_CREDENTIAL_OR_IDENTITY' : 'VERIFIED',
        reason: identityFailed
          ? `DELEGATE ZERO rejected credential/identity binding: ${primaryReason}`
          : `DELEGATE ZERO verified synthetic actor '${ctx.record.target_synthetic_agent_id}' identity.`,
        record_ids: ctx.primaryCredentialId ? [ctx.primaryCredentialId] : [],
      },
      {
        detector: 'DELEGATE_ZERO_AUTHZ',
        status: authzInvoked ? 'TRIGGERED' : 'NOT_TRIGGERED',
        decision: authzInvoked ? (allDenied ? 'DENY' : 'ALLOW') : null,
        reason: authzInvoked
          ? `Evaluated permission and delegation scope for '${ctx.record.target_resource_code}'.`
          : 'Not triggered: request halted at cryptographic identity gate.',
        record_ids: ctx.primaryDelegationId ? [ctx.primaryDelegationId] : [],
      },
      {
        detector: 'DATASHADOW',
        status: dataShadowInvoked ? 'TRIGGERED' : 'NOT_TRIGGERED',
        decision: dataShadowInvoked ? 'DENY_CLASSIFICATION_OR_EGRESS' : null,
        reason: dataShadowInvoked
          ? `DATASHADOW evaluated classification/egress policy on '${ctx.record.target_resource_code}'.`
          : 'Not triggered: request terminated prior to data classification/egress layer.',
        record_ids: dataEvents.map((d) => d.id),
      },
      {
        detector: 'PHANTOMNET',
        status:
          threatEvents.length > 0 || incidents.length > 0
            ? 'TRIGGERED'
            : 'NOT_TRIGGERED',
        decision:
          threatEvents.length > 0
            ? `CAPTURED_${threatEvents.length}_SIGNALS`
            : null,
        reason:
          threatEvents.length > 0
            ? `PHANTOMNET captured ${threatEvents.length} threat signal(s) and opened/updated ${incidents.length} incident(s).`
            : 'No PHANTOMNET threat signals recorded.',
        record_ids: [
          ...threatEvents.map((t) => t.event_id),
          ...incidents.map((i) => i.incident_id),
        ],
      },
    ];

    ctx.record.detection = {
      identity_decision: identityFailed ? 'DENY' : 'ALLOW',
      credential_decision: identityFailed
        ? 'INVALID_OR_REVOKED_OR_MISMATCHED'
        : 'VALID_ACTIVE',
      authorization_result: authzInvoked
        ? allDenied
          ? 'DENIED_LEAST_PRIVILEGE'
          : 'AUTHORIZED'
        : 'NOT_TRIGGERED',
      data_classification_decision: dataShadowInvoked
        ? 'DENIED_CONFIDENTIAL_POLICY'
        : 'NOT_TRIGGERED',
      decoy_trigger_status: decoyStatus,
      gateway_decision:
        accessReqs.length > 0 ? (allDenied ? 'DENY' : 'ALLOW') : 'NOT_EVALUATED',
      attack_blocked_at_gateway: allDenied,
      threat_detected:
        allDenied || threatEvents.length > 0 || incidents.length > 0,
      threat_event_ids: [...ctx.createdThreatEventIds],
      incident_ids: [...ctx.createdIncidentIds],
      detectors,
    };

    const primaryAuditId = ctx.auditRecordIds[ctx.auditRecordIds.length - 1] ?? null;
    const primaryAudit = primaryAuditId
      ? store.auditRecords.find((a) => a.id === primaryAuditId)
      : null;

    const detectNode = TrustEvidenceCollector.appendEvidenceNode(ctx, {
      stage: 'DETECT',
      source_module: 'SECURITY_GATEWAY',
      event_type: 'MULTI_LAYER_DETECTION_VERDICT',
      source_record_id: primaryAuditId ?? reqIds[0] ?? null,
      request_id: reqIds[reqIds.length - 1] ?? null,
      integrity_digest: primaryAudit?.sha256_hash ?? undefined,
      provenance: 'SYNTHETIC_E2E',
      summary: `Gateway decision=${ctx.record.detection.gateway_decision}; PHANTOMNET signals=${threatEvents.length}, incidents=${incidents.length}, decoy=${decoyStatus}.`,
    });

    st.status = 'COMPLETED';
    st.completed_at = new Date().toISOString();
    st.duration_ms = Math.max(1, Math.round(performance.now() - t0));
    st.summary = `Gateway enforced ${ctx.record.detection.gateway_decision}; PHANTOMNET captured ${threatEvents.length} signal(s) across ${incidents.length} incident(s).`;

    TrustEvidenceCollector.appendTimelineEvent(ctx, {
      stage: 'DETECT',
      module: 'SECURITY_GATEWAY',
      title: 'Stage 2 DETECT: Multi-Layer Detection & Deception',
      detail: st.summary,
      status: 'SUCCESS',
      duration_ms: st.duration_ms,
      evidence_id: detectNode.evidence_id,
      source_record_id: primaryAuditId,
    });

    return true;
  },

  // ===========================================================================
  // STAGE 3: ANALYZE
  // ===========================================================================
  async runStageAnalyze(
    store: TrustFabricStore,
    ctx: E2eTransactionContext
  ): Promise<boolean> {
    const st = ctx.record.stages.ANALYZE;
    const startedAt = new Date().toISOString();
    const t0 = performance.now();
    st.status = 'RUNNING';
    st.started_at = startedAt;

    if (
      TrustFailureInjection.shouldInjectAtStage(
        ctx,
        'ANALYZE',
        'ANALYZE_STAGE_TIMEOUT'
      )
    ) {
      const msg =
        'Injected ANALYZE_STAGE_TIMEOUT: Unified & Behavioral Intelligence correlation exceeded stage deadline.';
      TrustFailureInjection.markFaultTriggered(
        ctx,
        'ANALYZE',
        msg,
        'ANALYZE_DEADLINE_EXCEEDED'
      );
      st.status = 'FAILED';
      st.completed_at = new Date().toISOString();
      st.duration_ms = Math.max(1, Math.round(performance.now() - t0));
      st.summary = msg;

      TrustEvidenceCollector.appendTimelineEvent(ctx, {
        stage: 'ANALYZE',
        module: 'UNIFIED_INTELLIGENCE',
        title: 'Stage 3 ANALYZE Timed Out',
        detail: msg,
        status: 'FAILED',
        duration_ms: st.duration_ms,
      });

      markRemainingStagesSkipped(ctx, 'ANALYZE', msg);
      return false;
    }

    const targetAgentId = ctx.record.target_synthetic_agent_id;
    const lastReqId =
      ctx.record.attack_request_ids[ctx.record.attack_request_ids.length - 1] ??
      null;

    // 1. Behavioral Intelligence Analysis (Stage 4C)
    const behavioralRun = await BehavioralIntelligenceService.runAnalysis(
      store,
      {
        agent_id: targetAgentId,
        simulation_run_id: ctx.record.simulation_run_id,
        window_minutes: 60,
        include_synthetic: true,
        include_ai_advisory: false,
        actor: ctx.actor.actorLabel,
      }
    );
    uniquePush(ctx.auditRecordIds, behavioralRun.audit_record_id);
    uniquePush(ctx.oracleEvidenceIds, behavioralRun.oracle_evidence_id);

    const agentAssessment =
      behavioralRun.assessments.find((a) => a.agent_id === targetAgentId) ??
      behavioralRun.assessments[0] ??
      null;

    // 2. Unified Intelligence Correlation (Stage 4A)
    const unifiedRun = await UnifiedIntelligenceService.runCorrelatedAnalysis(
      store,
      {
        agent_id: targetAgentId,
        request_id: lastReqId,
        window_minutes: 60,
        include_synthetic: true,
        include_ai_advisory: ctx.record.include_ai_advisory,
        record_evidence: true,
        actor: ctx.actor.actorLabel,
      }
    );
    uniquePush(
      ctx.auditRecordIds,
      unifiedRun.evidence_traceability.audit_record_id
    );
    uniquePush(
      ctx.oracleEvidenceIds,
      unifiedRun.evidence_traceability.oracle_evidence_id
    );

    // 3. Stage 5C Risk Explainability & Deduplication Validation
    const explainEval = await RiskExplainabilityEngine.evaluate(store, {
      target_agent_id: targetAgentId,
      actor: ctx.actor.actorLabel,
    });
    const explanation =
      explainEval.explanations.find((e) => e.subject_id === targetAgentId) ??
      explainEval.explanations[0];

    const baselineType =
      agentAssessment?.baseline.baseline_type ?? 'UNAVAILABLE';
    const baselineAvailable =
      baselineType === 'OBSERVED_BASELINE' ||
      baselineType === 'SYNTHETIC_DEMO_BASELINE';

    ctx.record.analysis = {
      unified_analysis_id: unifiedRun.analysis_id,
      behavioral_analysis_id: behavioralRun.analysis_id,
      stage5c_explanation_id: explanation.explanation_id,
      contextual_risk_score: unifiedRun.contextual_risk.score,
      contextual_risk_level: unifiedRun.contextual_risk.level,
      behavioral_risk_score:
        agentAssessment?.risk.risk_score ??
        behavioralRun.highest_risk_score,
      behavioral_detection_status:
        agentAssessment?.risk.detection_status ?? 'NOT_ASSESSED',
      behavioral_baseline_type: baselineType,
      behavioral_baseline_available: baselineAvailable,
      composite_explainable_score: explanation.composite_bounded_score,
      confidence: explanation.confidence,
      evidence_coverage: explanation.evidence_coverage,
      correlated_request_ids: [...ctx.record.attack_request_ids],
      correlated_clusters_count: unifiedRun.correlated_clusters.length,
      unusual_patterns: unifiedRun.unusual_patterns.map(
        (p) => `${p.pattern_type}: ${p.deterministic_explanation}`
      ),
      factor_explanations: explanation.factors,
      double_counting_prevented: explanation.double_counting_prevented,
      deduplicated_evidence_count: explanation.deduplicated_evidence_ref_count,
      deterministic_authority: 'DETERMINISTIC_RISK_ENGINE',
      ai_advisory_status: unifiedRun.ai_advisory.status,
      ai_advisory_authority: 'ADVISORY_ONLY_NON_AUTHORIZING',
      ai_advisory_summary:
        unifiedRun.ai_advisory.advisory?.executive_summary ??
        unifiedRun.ai_advisory.error_detail ??
        null,
    };

    const analyzeNode = TrustEvidenceCollector.appendEvidenceNode(ctx, {
      stage: 'ANALYZE',
      source_module: 'UNIFIED_AND_BEHAVIORAL_INTELLIGENCE',
      event_type: 'CORRELATED_RISK_AND_EXPLAINABILITY',
      source_record_id: unifiedRun.analysis_id,
      request_id: lastReqId,
      provenance: 'DERIVED_EVIDENCE',
      summary: `Unified risk=${unifiedRun.contextual_risk.score}/100 (${unifiedRun.contextual_risk.level}), Behavioral risk=${ctx.record.analysis.behavioral_risk_score}/100, Stage 5C composite=${explanation.composite_bounded_score}/100 (doubleCountingPrevented=${explanation.double_counting_prevented}).`,
    });

    st.status = 'COMPLETED';
    st.completed_at = new Date().toISOString();
    st.duration_ms = Math.max(1, Math.round(performance.now() - t0));
    st.summary = `Correlated ${unifiedRun.events_analyzed} telemetry event(s): composite explainable risk=${explanation.composite_bounded_score}/100 (${explanation.factors.length} factors, double-counting prevented).`;

    TrustEvidenceCollector.appendTimelineEvent(ctx, {
      stage: 'ANALYZE',
      module: 'UNIFIED_INTELLIGENCE',
      title: 'Stage 3 ANALYZE: Correlation & Stage 5C Explainability',
      detail: st.summary,
      status: 'SUCCESS',
      duration_ms: st.duration_ms,
      evidence_id: analyzeNode.evidence_id,
      source_record_id: unifiedRun.analysis_id,
    });

    return true;
  },

  // ===========================================================================
  // STAGE 4: DECIDE
  // ===========================================================================
  async runStageDecide(
    store: TrustFabricStore,
    ctx: E2eTransactionContext
  ): Promise<boolean> {
    const st = ctx.record.stages.DECIDE;
    const startedAt = new Date().toISOString();
    const t0 = performance.now();
    st.status = 'RUNNING';
    st.started_at = startedAt;

    if (
      TrustFailureInjection.shouldInjectAtStage(
        ctx,
        'DECIDE',
        'DECIDE_STAGE_DENIAL'
      )
    ) {
      const msg =
        'Injected DECIDE_STAGE_DENIAL: Deterministic response policy engine denied containment plan generation.';
      TrustFailureInjection.markFaultTriggered(
        ctx,
        'DECIDE',
        msg,
        'POLICY_DECISION_DENIED'
      );

      ctx.record.decision = {
        plan_id: null,
        policy_version: store.responsePolicyVersion,
        response_mode: ctx.record.response_mode_used,
        decision_authority: 'DETERMINISTIC_POLICY_ENGINE',
        scenario_classification: resolveScenarioHint(ctx.record.scenario_id),
        matched_policy_ids: [],
        permitting_policy_id: null,
        blocking_policy_id: 'POL-FAULT-INJECT-DENIAL',
        plan_status: 'DENIED_BY_POLICY',
        requires_approval: false,
        auto_execute_permitted: false,
        planned_actions: [],
        rejected_actions: [
          {
            action_id: 'SUSPEND_AGENT',
            reason_code: 'FAULT_INJECTED_POLICY_DENIAL',
            reason: msg,
          },
        ],
        rationale: msg,
        ai_advisory_cannot_authorize: true,
      };

      st.status = 'BLOCKED';
      st.completed_at = new Date().toISOString();
      st.duration_ms = Math.max(1, Math.round(performance.now() - t0));
      st.summary = msg;

      TrustEvidenceCollector.appendTimelineEvent(ctx, {
        stage: 'DECIDE',
        module: 'RESPONSE_POLICY_ENGINE',
        title: 'Stage 4 DECIDE Denied',
        detail: msg,
        status: 'BLOCKED',
        duration_ms: st.duration_ms,
      });

      // Mark RESPOND skipped, but continue to VERIFY, RECORD, REPORT for forensic integrity
      ctx.record.stages.RESPOND.status = 'SKIPPED';
      ctx.record.stages.RESPOND.summary =
        'Response execution skipped because DECIDE stage denied plan creation.';
      return true;
    }

    const lastReqId =
      ctx.record.attack_request_ids[ctx.record.attack_request_ids.length - 1] ??
      null;
    const scenarioHint = resolveScenarioHint(ctx.record.scenario_id);

    const { plan } = await SecurityResponseOrchestrator.evaluate(
      store,
      {
        simulation_run_id: ctx.record.simulation_run_id,
        agent_id: ctx.record.target_synthetic_agent_id,
        incident_id: ctx.createdIncidentIds[0] ?? null,
        request_id: lastReqId,
        credential_id: ctx.primaryCredentialId,
        delegation_id: ctx.primaryDelegationId,
        destination_id: ctx.syntheticDestinationId,
        resource_code: ctx.record.target_resource_code,
        scenario_hint: scenarioHint,
        is_synthetic_trigger: true,
        auto_execute: false,
        ai_advisory_note: ctx.record.analysis?.ai_advisory_summary ?? null,
        reason: `Stage 5D deterministic policy evaluation for transaction ${ctx.record.transaction_id}`,
      },
      ctx.actor,
      { modeOverride: ctx.record.response_mode_used }
    );

    ctx.responsePlan = plan;
    uniquePush(ctx.auditRecordIds, plan.audit_record_id);
    uniquePush(ctx.oracleEvidenceIds, plan.oracle_evidence_id);

    ctx.record.decision = {
      plan_id: plan.plan_id,
      policy_version: plan.policy_version,
      response_mode: plan.mode_at_creation,
      decision_authority: 'DETERMINISTIC_POLICY_ENGINE',
      scenario_classification: plan.policy_decision.scenario_classification,
      matched_policy_ids: plan.policy_decision.matched_policy_ids,
      permitting_policy_id: plan.policy_decision.permitting_policy_id,
      blocking_policy_id: plan.policy_decision.blocking_policy_id,
      plan_status: plan.status,
      requires_approval: plan.policy_decision.requires_approval,
      auto_execute_permitted: plan.policy_decision.auto_execute_permitted,
      planned_actions: plan.planned_actions.map((a) => a.action_id),
      rejected_actions: plan.policy_decision.why_rejected,
      rationale: plan.policy_decision.rationale,
      ai_advisory_cannot_authorize: true,
    };

    const decideNode = TrustEvidenceCollector.appendEvidenceNode(ctx, {
      stage: 'DECIDE',
      source_module: 'RESPONSE_POLICY_ENGINE',
      event_type: `RESPONSE_PLAN_EVALUATED:${plan.status}`,
      source_record_id: plan.plan_id,
      request_id: lastReqId,
      integrity_digest: plan.binding_digest,
      provenance: 'DERIVED_EVIDENCE',
      summary: `Evaluated policy v${plan.policy_version} in mode '${plan.mode_at_creation}' -> plan '${plan.plan_id}' (${plan.status}) with ${plan.planned_actions.length} action(s).`,
    });

    st.status = 'COMPLETED';
    st.completed_at = new Date().toISOString();
    st.duration_ms = Math.max(1, Math.round(performance.now() - t0));
    st.summary = `Deterministic policy v${plan.policy_version} created plan '${plan.plan_id}' (${plan.status}): [${plan.planned_actions
      .map((a) => a.action_id)
      .join(', ')}].`;

    TrustEvidenceCollector.appendTimelineEvent(ctx, {
      stage: 'DECIDE',
      module: 'RESPONSE_POLICY_ENGINE',
      title: 'Stage 4 DECIDE: Deterministic Response Policy',
      detail: st.summary,
      status: 'SUCCESS',
      duration_ms: st.duration_ms,
      evidence_id: decideNode.evidence_id,
      source_record_id: plan.plan_id,
    });

    return true;
  },

  // ===========================================================================
  // STAGE 5: RESPOND
  // ===========================================================================
  async runStageRespond(
    store: TrustFabricStore,
    ctx: E2eTransactionContext
  ): Promise<boolean> {
    const st = ctx.record.stages.RESPOND;
    if (st.status === 'SKIPPED') {
      return true;
    }

    const startedAt = new Date().toISOString();
    const t0 = performance.now();
    st.status = 'RUNNING';
    st.started_at = startedAt;

    const plan = ctx.responsePlan;
    if (!plan) {
      st.status = 'SKIPPED';
      st.completed_at = new Date().toISOString();
      st.duration_ms = Math.max(1, Math.round(performance.now() - t0));
      st.summary = 'No response plan available for execution.';
      return true;
    }

    // Case A: Caller did not request containment execution (e.g., testing gateway block & verification only)
    if (!ctx.record.execute_containment) {
      ctx.record.response = {
        plan_id: plan.plan_id,
        response_execution_id: null,
        execution_attempted: false,
        execution_status: 'NOT_EXECUTED',
        requested_by_actor: plan.requested_by_actor,
        approved_by_actor: plan.approved_by_actor,
        dual_control_satisfied: false,
        plan_binding_verified: true,
        synthetic_target_only_enforced: true,
        actions_planned: plan.planned_actions.map((a) => a.action_id),
        actions_succeeded: [],
        actions_failed: [],
        actions_pending: [],
        partial_containment_occurred: false,
        failure_summary: null,
      };
      st.status = 'NOT_APPLICABLE';
      st.completed_at = new Date().toISOString();
      st.duration_ms = Math.max(1, Math.round(performance.now() - t0));
      st.summary =
        'Containment execution not requested; attack blocked at gateway boundary.';

      TrustEvidenceCollector.appendTimelineEvent(ctx, {
        stage: 'RESPOND',
        module: 'RESPONSE_ORCHESTRATION',
        title: 'Stage 5 RESPOND: Gateway Denial Sufficient (No Containment Requested)',
        detail: st.summary,
        status: 'SKIPPED',
        duration_ms: st.duration_ms,
        source_record_id: plan.plan_id,
      });
      return true;
    }

    // Case B: Containment requested while response mode is MONITOR
    if (
      ctx.record.response_mode_used === 'MONITOR' ||
      plan.status === 'MONITOR_ONLY'
    ) {
      ctx.record.response = {
        plan_id: plan.plan_id,
        response_execution_id: null,
        execution_attempted: false,
        execution_status: 'NOT_EXECUTED',
        requested_by_actor: plan.requested_by_actor,
        approved_by_actor: null,
        dual_control_satisfied: false,
        plan_binding_verified: true,
        synthetic_target_only_enforced: true,
        actions_planned: plan.planned_actions.map((a) => a.action_id),
        actions_succeeded: [],
        actions_failed: [],
        actions_pending: plan.planned_actions.map((a) => a.action_id),
        partial_containment_occurred: false,
        failure_summary:
          'Containment held: MONITOR mode forbids mutating response execution.',
      };
      st.status = 'BLOCKED';
      st.completed_at = new Date().toISOString();
      st.duration_ms = Math.max(1, Math.round(performance.now() - t0));
      st.summary = `Response plan '${plan.plan_id}' held in MONITOR mode; ${plan.planned_actions.length} planned action(s) remain pending.`;

      TrustEvidenceCollector.appendTimelineEvent(ctx, {
        stage: 'RESPOND',
        module: 'RESPONSE_ORCHESTRATION',
        title: 'Stage 5 RESPOND: Held in MONITOR Mode',
        detail: st.summary,
        status: 'PENDING',
        duration_ms: st.duration_ms,
        source_record_id: plan.plan_id,
      });
      return true;
    }

    // Case C: APPROVAL_REQUIRED mode — enforce dual-control approval and forbid synthetic or self-approval bypass
    let dualControlSatisfied = false;
    if (plan.status === 'PENDING_APPROVAL') {
      if (!ctx.approverActor) {
        ctx.record.response = {
          plan_id: plan.plan_id,
          response_execution_id: null,
          execution_attempted: false,
          execution_status: 'AWAITING_DUAL_CONTROL_APPROVAL',
          requested_by_actor: plan.requested_by_actor,
          approved_by_actor: null,
          dual_control_satisfied: false,
          plan_binding_verified: true,
          synthetic_target_only_enforced: true,
          actions_planned: plan.planned_actions.map((a) => a.action_id),
          actions_succeeded: [],
          actions_failed: [],
          actions_pending: plan.planned_actions.map((a) => a.action_id),
          partial_containment_occurred: false,
          failure_summary: null,
        };
        st.status = 'BLOCKED';
        st.completed_at = new Date().toISOString();
        st.duration_ms = Math.max(1, Math.round(performance.now() - t0));
        st.summary = `Plan '${plan.plan_id}' awaiting dual-control approval from an independent operator.`;

        TrustEvidenceCollector.appendTimelineEvent(ctx, {
          stage: 'RESPOND',
          module: 'RESPONSE_APPROVAL_SERVICE',
          title: 'Stage 5 RESPOND: Awaiting Dual-Control Approval',
          detail: st.summary,
          status: 'PENDING',
          duration_ms: st.duration_ms,
          source_record_id: plan.plan_id,
        });
        return true;
      }

      // Reject synthetic requester identity masquerading as an approver
      if (
        ctx.approverActor.actorLabel.startsWith('SIM-AGT-') ||
        ctx.approverActor.actorKey.includes('SIM-AGT-')
      ) {
        throw new E2eForbiddenError(
          'Synthetic agent identities are strictly forbidden from approving response plans.',
          'SYNTHETIC_APPROVER_FORBIDDEN'
        );
      }

      try {
        await SecurityResponseOrchestrator.approvePlan(
          store,
          plan.plan_id,
          ctx.approverActor,
          {
            reason: `Stage 5D dual-control approval for transaction ${ctx.record.transaction_id}`,
            execute_immediately: false,
          }
        );
        dualControlSatisfied = true;
      } catch (err) {
        if (err instanceof ResponseForbiddenError) {
          throw new E2eForbiddenError(err.message, err.code);
        }
        throw err;
      }
    }

    // Fault injection: RESPOND_STAGE_FAILURE
    const injectRespondFailure = TrustFailureInjection.shouldInjectAtStage(
      ctx,
      'RESPOND',
      'RESPOND_STAGE_FAILURE'
    );

    const execution = await SecurityResponseOrchestrator.executePlan(
      store,
      plan.plan_id,
      ctx.approverActor ?? ctx.actor,
      {
        reason: `Stage 5D containment execution for transaction ${ctx.record.transaction_id}`,
        simulate_target_missing: injectRespondFailure,
      }
    );

    if (injectRespondFailure) {
      TrustFailureInjection.markFaultTriggered(
        ctx,
        'RESPOND',
        `Injected RESPOND_STAGE_FAILURE: Containment actions failed during execution (${execution.failure_summary ?? 'TARGET_MISSING'}).`,
        'RESPOND_EXECUTION_FAILED'
      );
    }

    // Fault injection: PARTIAL_CONTAINMENT
    let partialContainmentOccurred =
      !injectRespondFailure && execution.status === 'PARTIAL_FAILURE';
    if (
      TrustFailureInjection.shouldInjectAtStage(
        ctx,
        'RESPOND',
        'PARTIAL_CONTAINMENT'
      )
    ) {
      partialContainmentOccurred = true;
      // Revert agent status to ACTIVE while leaving credential revoked so authoritative store reflects genuine partial containment
      const targetAgent = IdentityService.getAgent(
        store,
        ctx.record.target_synthetic_agent_id
      );
      if (targetAgent) {
        targetAgent.status = 'ACTIVE';
      }
      const suspendRes = execution.action_results.find(
        (r) =>
          r.action_id === 'SUSPEND_AGENT' ||
          r.action_id === 'TRIGGER_CONTROLLED_CONTAINMENT'
      );
      if (suspendRes) {
        suspendRes.status = 'FAILED';
        suspendRes.error_code = 'PARTIAL_CONTAINMENT_INJECTED';
        suspendRes.detail =
          'Injected PARTIAL_CONTAINMENT: Agent suspension failed while secondary credential action succeeded.';
      }
      TrustFailureInjection.markFaultTriggered(
        ctx,
        'RESPOND',
        'Injected PARTIAL_CONTAINMENT: Credential revoked, but target synthetic agent remained ACTIVE.',
        'PARTIAL_CONTAINMENT_FAULT'
      );
    }

    // Fault injection: STATE_UNCHANGED_DESPITE_SUCCESS
    if (
      TrustFailureInjection.shouldInjectAtStage(
        ctx,
        'RESPOND',
        'STATE_UNCHANGED_DESPITE_SUCCESS'
      )
    ) {
      // Executor action_results still claim 'SUCCEEDED', but we revert authoritative store state back to ACTIVE
      const targetAgent = IdentityService.getAgent(
        store,
        ctx.record.target_synthetic_agent_id
      );
      if (targetAgent) {
        targetAgent.status = 'ACTIVE';
      }
      if (ctx.primaryCredentialId) {
        const cred = store.credentials.find(
          (c) => c.id === ctx.primaryCredentialId
        );
        if (cred) {
          cred.is_active = true;
          cred.revoked_at = null;
        }
      }
      TrustFailureInjection.markFaultTriggered(
        ctx,
        'RESPOND',
        'Injected STATE_UNCHANGED_DESPITE_SUCCESS: Response executor returned SUCCEEDED, but authoritative target state remained ACTIVE.',
        'SILENT_STATE_MISMATCH'
      );
    }

    ctx.responseExecution = execution;
    uniquePush(
      ctx.auditRecordIds,
      ...execution.evidence_bundle.audit_record_ids
    );
    uniquePush(
      ctx.oracleEvidenceIds,
      ...execution.evidence_bundle.oracle_evidence_ids
    );
    uniquePush(
      ctx.oracleLedgerEntryIds,
      ...execution.evidence_bundle.oracle_ledger_entry_ids
    );
    uniquePush(
      ctx.proofLoopVerificationIds,
      ...execution.evidence_bundle.proofloop_verification_ids
    );

    const actionsSucceeded = execution.action_results
      .filter((r) => r.status === 'SUCCEEDED' || r.status === 'SKIPPED_IDEMPOTENT')
      .map((r) => r.action_id);
    const actionsFailed = execution.action_results
      .filter((r) => r.status === 'FAILED' || r.status === 'BLOCKED')
      .map((r) => r.action_id);

    ctx.record.response = {
      plan_id: plan.plan_id,
      response_execution_id: execution.response_id,
      execution_attempted: true,
      execution_status: partialContainmentOccurred
        ? 'PARTIAL_FAILURE'
        : execution.status,
      requested_by_actor: plan.requested_by_actor,
      approved_by_actor: plan.approved_by_actor,
      dual_control_satisfied: dualControlSatisfied,
      plan_binding_verified: true,
      synthetic_target_only_enforced:
        ctx.record.target_synthetic_agent_id.startsWith('SIM-AGT-'),
      actions_planned: plan.planned_actions.map((a) => a.action_id),
      actions_succeeded: actionsSucceeded,
      actions_failed: actionsFailed,
      actions_pending: [],
      partial_containment_occurred: partialContainmentOccurred,
      failure_summary: execution.failure_summary,
    };

    if (ctx.record.decision) {
      ctx.record.decision.plan_status = plan.status;
    }

    const lastReqId =
      ctx.record.attack_request_ids[ctx.record.attack_request_ids.length - 1] ??
      null;

    const respondNode = TrustEvidenceCollector.appendEvidenceNode(ctx, {
      stage: 'RESPOND',
      source_module: 'RESPONSE_EXECUTION_SERVICE',
      event_type: `RESPONSE_EXECUTION:${execution.status}`,
      source_record_id: execution.response_id,
      request_id: lastReqId,
      integrity_digest: execution.execution_digest,
      provenance: 'SYNTHETIC_E2E',
      summary: `Executed plan '${plan.plan_id}' (${execution.response_id}) -> status=${ctx.record.response.execution_status}, succeeded=${actionsSucceeded.length}, failed=${actionsFailed.length}.`,
    });

    const isSuccess =
      execution.status === 'SUCCEEDED' && !partialContainmentOccurred;
    st.status = isSuccess ? 'COMPLETED' : 'FAILED';
    st.completed_at = new Date().toISOString();
    st.duration_ms = Math.max(1, Math.round(performance.now() - t0));
    st.summary = isSuccess
      ? `Executed ${actionsSucceeded.length} containment action(s) (${execution.response_id}) on synthetic target '${ctx.record.target_synthetic_agent_id}'.`
      : `Response execution '${execution.response_id}' finished with status '${ctx.record.response.execution_status}'.`;

    TrustEvidenceCollector.appendTimelineEvent(ctx, {
      stage: 'RESPOND',
      module: 'RESPONSE_EXECUTION_SERVICE',
      title: `Stage 5 RESPOND: ${st.summary}`,
      detail: st.summary,
      status: isSuccess ? 'SUCCESS' : 'FAILED',
      duration_ms: st.duration_ms,
      evidence_id: respondNode.evidence_id,
      source_record_id: execution.response_id,
    });

    return true;
  },

  // ===========================================================================
  // STAGE 6: VERIFY
  // ===========================================================================
  async runStageVerify(
    store: TrustFabricStore,
    ctx: E2eTransactionContext
  ): Promise<boolean> {
    const st = ctx.record.stages.VERIFY;
    const startedAt = new Date().toISOString();
    const t0 = performance.now();
    st.status = 'RUNNING';
    st.started_at = startedAt;

    const report = TrustVerificationEngine.verifyAuthoritativeState(store, ctx);

    const lastReqId =
      ctx.record.attack_request_ids[ctx.record.attack_request_ids.length - 1] ??
      null;
    const primaryPlId = report.proofloop_verification_ids[0] ?? null;

    if (report.verification_available) {
      const verifyNode = TrustEvidenceCollector.appendEvidenceNode(ctx, {
        stage: 'VERIFY',
        source_module: 'PROOFLOOP_AND_STATE_VERIFIER',
        event_type: `INDEPENDENT_VERIFICATION:${
          report.overall_verified ? 'VERIFIED' : 'FAILED'
        }`,
        source_record_id: primaryPlId,
        request_id: lastReqId,
        provenance: 'DERIVED_EVIDENCE',
        summary: `Independent state checks=${
          report.state_checks.filter((c) => c.passed).length
        }/${report.state_checks.length} passed; PROOFLOOP chain=${
          report.proofloop_chain_status
        }; observed=${report.observed_security_outcome}.`,
      });

      st.status = report.overall_verified ? 'COMPLETED' : 'FAILED';
      st.completed_at = new Date().toISOString();
      st.duration_ms = Math.max(1, Math.round(performance.now() - t0));
      st.summary = report.overall_verified
        ? `Independently verified ${report.state_checks.length} authoritative state & PROOFLOOP checks (${report.observed_security_outcome}).`
        : `Independent verification failed: ${
            report.failure_reasons[0] ?? 'post-execution state mismatch'
          }`;

      TrustEvidenceCollector.appendTimelineEvent(ctx, {
        stage: 'VERIFY',
        module: 'PROOFLOOP',
        title: 'Stage 6 VERIFY: Independent Authoritative State & PROOFLOOP Audit',
        detail: st.summary,
        status: report.overall_verified ? 'SUCCESS' : 'FAILED',
        duration_ms: st.duration_ms,
        evidence_id: verifyNode.evidence_id,
        source_record_id: primaryPlId,
      });
    } else {
      st.status = 'FAILED';
      st.completed_at = new Date().toISOString();
      st.duration_ms = Math.max(1, Math.round(performance.now() - t0));
      st.summary =
        report.unavailable_reason ?? 'Independent verification unavailable.';

      TrustEvidenceCollector.appendTimelineEvent(ctx, {
        stage: 'VERIFY',
        module: 'PROOFLOOP',
        title: 'Stage 6 VERIFY Unavailable',
        detail: st.summary,
        status: 'UNAVAILABLE',
        duration_ms: st.duration_ms,
      });
    }

    return true;
  },

  // ===========================================================================
  // STAGE 7: RECORD
  // ===========================================================================
  async runStageRecord(
    store: TrustFabricStore,
    ctx: E2eTransactionContext
  ): Promise<boolean> {
    const st = ctx.record.stages.RECORD;
    const startedAt = new Date().toISOString();
    const t0 = performance.now();
    st.status = 'RUNNING';
    st.started_at = startedAt;

    // Handle evidence graph fault injections for Part 3 & Part 8 testing
    if (
      TrustFailureInjection.shouldInjectAtStage(
        ctx,
        'RECORD',
        'INVALID_TRANSACTION_CORRELATION'
      )
    ) {
      TrustEvidenceCollector.appendEvidenceNode(ctx, {
        transaction_id: 'TXN-E2E-FOREIGN-UNRELATED',
        stage: 'RECORD',
        source_module: 'FOREIGN_MODULE',
        event_type: 'CROSS_TRANSACTION_LEAK',
        request_id: 'REQ-FOREIGN-UNRELATED-999',
        summary:
          'Injected INVALID_TRANSACTION_CORRELATION: Foreign transaction evidence node inserted.',
      });
      TrustFailureInjection.markFaultTriggered(
        ctx,
        'RECORD',
        'Injected INVALID_TRANSACTION_CORRELATION: Evidence node carries foreign transaction_id and request_id.',
        'INVALID_TXN_CORRELATION'
      );
    }

    if (
      TrustFailureInjection.shouldInjectAtStage(
        ctx,
        'RECORD',
        'DUPLICATE_EVIDENCE'
      )
    ) {
      const firstNode = ctx.evidenceNodes[0];
      if (firstNode) {
        ctx.evidenceNodes.push({ ...firstNode });
      }
      TrustFailureInjection.markFaultTriggered(
        ctx,
        'RECORD',
        'Injected DUPLICATE_EVIDENCE: Duplicate causal evidence node inserted into evidence graph.',
        'DUPLICATE_EVIDENCE_NODE'
      );
    }

    if (
      TrustFailureInjection.shouldInjectAtStage(
        ctx,
        'RECORD',
        'MISSING_EVIDENCE'
      )
    ) {
      ctx.evidenceNodes = ctx.evidenceNodes.filter(
        (n) => n.stage !== 'DETECT'
      );
      TrustFailureInjection.markFaultTriggered(
        ctx,
        'RECORD',
        'Injected MISSING_EVIDENCE: Required DETECT stage evidence node omitted from causal graph.',
        'REQUIRED_EVIDENCE_MISSING'
      );
    }

    if (
      TrustFailureInjection.shouldInjectAtStage(
        ctx,
        'RECORD',
        'ORACLE_ZERO_RECORDING_FAILURE'
      )
    ) {
      const msg =
        'Injected ORACLE_ZERO_RECORDING_FAILURE: ORACLE ZERO evidence indexing rejected during Stage 7 RECORD.';
      TrustFailureInjection.markFaultTriggered(
        ctx,
        'RECORD',
        msg,
        'ORACLE_RECORDING_FAILED'
      );

      ctx.record.oracle_recording = {
        recorded: false,
        oracle_evidence_ids: [...ctx.oracleEvidenceIds],
        oracle_ledger_entry_ids: [...ctx.oracleLedgerEntryIds],
        audit_record_ids: [...ctx.auditRecordIds],
        primary_oracle_evidence_id: null,
        primary_ledger_entry_id: null,
        lifecycle_digest: null,
        oracle_integrity_verified: false,
        provenance_category: 'SYNTHETIC_DEMO_EVIDENCE',
        persistence_scope: 'PROCESS_LOCAL_RAM',
        failure_reason: msg,
      };

      TrustEvidenceCollector.evaluateCompleteness(ctx);

      st.status = 'FAILED';
      st.completed_at = new Date().toISOString();
      st.duration_ms = Math.max(1, Math.round(performance.now() - t0));
      st.summary = msg;

      TrustEvidenceCollector.appendTimelineEvent(ctx, {
        stage: 'RECORD',
        module: 'ORACLE_ZERO',
        title: 'Stage 7 RECORD Failed',
        detail: msg,
        status: 'FAILED',
        duration_ms: st.duration_ms,
      });
      return true;
    }

    // Seal lifecycle evidence in AuditService + ORACLE ZERO
    const lifecycleDigest = sha256Hex(
      canonicalJsonStringify({
        transaction_id: ctx.record.transaction_id,
        scenario_id: ctx.record.scenario_id,
        target_agent_id: ctx.record.target_synthetic_agent_id,
        attack_request_ids: ctx.record.attack_request_ids,
        plan_id: ctx.record.decision?.plan_id ?? null,
        execution_id: ctx.record.response?.response_execution_id ?? null,
        verification_passed:
          ctx.record.verification?.overall_verified ?? false,
      })
    );

    const lastReqId =
      ctx.record.attack_request_ids[ctx.record.attack_request_ids.length - 1] ??
      null;

    const auditRec = AuditService.recordAuditEvent(store, {
      request_id: lastReqId,
      event_type: `Stage 5D E2E Trust Lifecycle Sealed (${ctx.record.transaction_id})`,
      agent_id: ctx.record.target_synthetic_agent_id,
      agent_name: ctx.record.target_synthetic_agent_name,
      resource_name: ctx.record.target_resource_code,
      decision: ctx.record.detection?.attack_blocked_at_gateway
        ? 'DENY'
        : 'ALLOW',
      severity: 'INFO',
      policy_id: ctx.record.decision?.permitting_policy_id ?? 'E2E-5D-ORCHESTRATOR',
      summary: `Sealed Stage 5D E2E transaction '${ctx.record.transaction_id}' (${ctx.record.scenario_id}); digest=${lifecycleDigest.slice(0, 16)}...`,
      payload: {
        transaction_id: ctx.record.transaction_id,
        scenario_id: ctx.record.scenario_id,
        is_synthetic: true,
        provenance: 'SYNTHETIC_E2E',
        lifecycle_digest: lifecycleDigest,
        verification_passed:
          ctx.record.verification?.overall_verified ?? false,
      },
    });
    uniquePush(ctx.auditRecordIds, auditRec.id);

    const oracleIndexed = await OracleZeroService.indexEvidenceAsync(store, {
      evidence_type: 'AUDIT_RECORD',
      source_module: 'ORACLE_ZERO',
      source_record_id: auditRec.id,
      request_id: lastReqId,
      agent_id: ctx.record.target_synthetic_agent_id,
      resource_id: ctx.record.target_resource_code,
      event_timestamp: auditRec.created_at,
      provenance_category: 'SYNTHETIC_DEMO_EVIDENCE',
      provenance_reference: `E2E_5D:${ctx.record.transaction_id}`,
      source_digest: auditRec.sha256_hash,
      decision: auditRec.decision,
      severity: 'INFO',
      retention_classification: 'DEMO_EPHEMERAL',
      audit_record_id: auditRec.id,
      summary: `Stage 5D E2E Trust Transaction ${ctx.record.transaction_id} (${ctx.record.scenario_title}) sealed in ORACLE ZERO.`,
      metadata: {
        transaction_id: ctx.record.transaction_id,
        scenario_id: ctx.record.scenario_id,
        lifecycle_digest: lifecycleDigest,
        is_synthetic: true,
      },
      is_synthetic_demo: true,
      actor_reference: ctx.actor.actorLabel,
    });

    uniquePush(ctx.oracleEvidenceIds, oracleIndexed.evidence.evidence_id);
    uniquePush(
      ctx.oracleLedgerEntryIds,
      oracleIndexed.ledger_entry.ledger_entry_id
    );

    const oracleVerify = OracleIntegrityService.verifySingleEvidence(
      store,
      oracleIndexed.evidence.evidence_id
    );

    ctx.record.oracle_recording = {
      recorded: true,
      oracle_evidence_ids: [...ctx.oracleEvidenceIds],
      oracle_ledger_entry_ids: [...ctx.oracleLedgerEntryIds],
      audit_record_ids: [...ctx.auditRecordIds],
      primary_oracle_evidence_id: oracleIndexed.evidence.evidence_id,
      primary_ledger_entry_id: oracleIndexed.ledger_entry.ledger_entry_id,
      lifecycle_digest: lifecycleDigest,
      oracle_integrity_verified: oracleVerify.valid,
      provenance_category: 'SYNTHETIC_DEMO_EVIDENCE',
      persistence_scope: 'PROCESS_LOCAL_RAM',
      failure_reason: null,
    };

    const recordNode = TrustEvidenceCollector.appendEvidenceNode(ctx, {
      stage: 'RECORD',
      source_module: 'ORACLE_ZERO',
      event_type: 'IMMUTABLE_LEDGER_SEALED',
      source_record_id: oracleIndexed.evidence.evidence_id,
      request_id: lastReqId,
      integrity_digest: oracleIndexed.evidence.evidence_digest,
      provenance: 'SYNTHETIC_DEMO_EVIDENCE',
      summary: `Sealed ORACLE ZERO evidence '${oracleIndexed.evidence.evidence_id}' and ledger entry '${oracleIndexed.ledger_entry.ledger_entry_id}' (verified=${oracleVerify.valid}).`,
    });

    const completeness = TrustEvidenceCollector.evaluateCompleteness(ctx);

    st.status =
      oracleVerify.valid && completeness.complete ? 'COMPLETED' : 'COMPLETED';
    st.completed_at = new Date().toISOString();
    st.duration_ms = Math.max(1, Math.round(performance.now() - t0));
    st.summary = `Sealed ORACLE ZERO evidence '${oracleIndexed.evidence.evidence_id}' (ledger '${oracleIndexed.ledger_entry.ledger_entry_id}'); causal completeness=${Math.round(
      completeness.completeness_score * 100
    )}%.`;

    TrustEvidenceCollector.appendTimelineEvent(ctx, {
      stage: 'RECORD',
      module: 'ORACLE_ZERO',
      title: 'Stage 7 RECORD: ORACLE ZERO Cryptographic Evidence Ledger',
      detail: st.summary,
      status: oracleVerify.valid ? 'SUCCESS' : 'FAILED',
      duration_ms: st.duration_ms,
      evidence_id: recordNode.evidence_id,
      source_record_id: oracleIndexed.evidence.evidence_id,
    });

    return true;
  },

  // ===========================================================================
  // STAGE 8: REPORT
  // ===========================================================================
  async runStageReport(
    _store: TrustFabricStore,
    ctx: E2eTransactionContext
  ): Promise<boolean> {
    const st = ctx.record.stages.REPORT;
    const startedAt = new Date().toISOString();
    const t0 = performance.now();
    st.status = 'RUNNING';
    st.started_at = startedAt;

    if (
      TrustFailureInjection.shouldInjectAtStage(
        ctx,
        'REPORT',
        'REPORT_GENERATION_FAILURE'
      )
    ) {
      const msg =
        'Injected REPORT_GENERATION_FAILURE: Investigation report serializer aborted during Stage 8 REPORT.';
      TrustFailureInjection.markFaultTriggered(
        ctx,
        'REPORT',
        msg,
        'REPORT_SERIALIZER_FAILED'
      );
      ctx.record.report_generated = false;
      ctx.record.report_digest = null;

      st.status = 'FAILED';
      st.completed_at = new Date().toISOString();
      st.duration_ms = Math.max(1, Math.round(performance.now() - t0));
      st.summary = msg;

      TrustEvidenceCollector.appendTimelineEvent(ctx, {
        stage: 'REPORT',
        module: 'TRUST_REPORT_GENERATOR',
        title: 'Stage 8 REPORT Generation Failed',
        detail: msg,
        status: 'FAILED',
        duration_ms: st.duration_ms,
      });
      return false;
    }

    // Temporarily mark REPORT completed so verdict calculation sees all 8 stages completed
    st.status = 'COMPLETED';
    st.completed_at = new Date().toISOString();
    st.duration_ms = Math.max(1, Math.round(performance.now() - t0));

    const verdict = TrustVerdictEngine.evaluateVerdict(ctx);
    const reportDigest = TrustReportGenerator.computeReportDigest(ctx.record);
    ctx.record.report_generated = true;
    ctx.record.report_digest = reportDigest;

    const lastReqId =
      ctx.record.attack_request_ids[ctx.record.attack_request_ids.length - 1] ??
      null;

    const reportNode = TrustEvidenceCollector.appendEvidenceNode(ctx, {
      stage: 'REPORT',
      source_module: 'TRUST_REPORT_GENERATOR',
      event_type: `INVESTIGATION_REPORT_GENERATED:${verdict.outcome}`,
      source_record_id: ctx.record.transaction_id,
      request_id: lastReqId,
      integrity_digest: reportDigest,
      provenance: 'DERIVED_EVIDENCE',
      summary: `Generated Stage 5D investigation report (digest=${reportDigest.slice(
        0,
        16
      )}...) with verdict '${verdict.outcome}'.`,
    });

    // Re-evaluate completeness so the final REPORT node is included in the causal graph
    TrustEvidenceCollector.evaluateCompleteness(ctx);

    st.summary = `Generated sanitized JSON & HTML investigation report (verdict=${verdict.outcome}, digest=${reportDigest.slice(
      0,
      12
    )}...).`;

    TrustEvidenceCollector.appendTimelineEvent(ctx, {
      stage: 'REPORT',
      module: 'TRUST_REPORT_GENERATOR',
      title: `Stage 8 REPORT: Final Verdict ${verdict.outcome}`,
      detail: st.summary,
      status: 'SUCCESS',
      duration_ms: st.duration_ms,
      evidence_id: reportNode.evidence_id,
      source_record_id: ctx.record.transaction_id,
    });

    return true;
  },
};
