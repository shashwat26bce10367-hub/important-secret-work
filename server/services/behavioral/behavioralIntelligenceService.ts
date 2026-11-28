import crypto from 'node:crypto';
import type { TrustFabricStore } from '../../store.ts';
import type {
  AgentRecord,
  AiAdvisoryEnvelope,
  BehavioralAgentAssessment,
  BehavioralAgentBaseline,
  BehavioralAnalysisRunRecord,
  BehavioralAnomalyCategory,
  BehavioralAnomalyRecord,
  BehavioralOverview,
  BehavioralProvenance,
  RiskLevelType,
  UnifiedSecurityEvent,
} from '../../types.ts';
import {
  AiAdvisoryService,
  createNotRequestedAiEnvelope,
  isAiAdvisoryConfigured,
  resolveAiAdvisoryModel,
} from '../intelligence/aiAdvisoryService.ts';
import { IntelligenceCorrelationEngine } from '../intelligence/intelligenceCorrelationEngine.ts';
import { UnifiedEventCollector } from '../intelligence/unifiedEventCollector.ts';
import { UnifiedIntegrityService } from '../unifiedIntegrityService.ts';
import { BehavioralAnomalyDetector } from './behavioralAnomalyDetector.ts';
import {
  BehavioralBaselineService,
  CORE_BEHAVIORAL_AGENT_IDS,
} from './behavioralBaselineService.ts';
import { BehavioralEvidenceService } from './behavioralEvidenceService.ts';
import { BehavioralRiskEngine } from './behavioralRiskEngine.ts';

const MAX_STORED_ANOMALIES = 400;
const MAX_STORED_ANALYSES = 100;

export class BehavioralNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BehavioralNotFoundError';
  }
}

function genAnalysisId(): string {
  return `BHV-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

function uniqueStrings(values: Array<string | null | undefined>): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const v of values) {
    if (v && !seen.has(v)) {
      seen.add(v);
      out.push(v);
    }
  }
  return out;
}

function mergeAnomaliesIntoStore(
  store: TrustFabricStore,
  incoming: BehavioralAnomalyRecord[]
): void {
  const existingByFp = new Map(
    store.behavioralAnomalies.map((a) => [a.dedup_fingerprint, a])
  );
  for (const anm of incoming) {
    existingByFp.set(anm.dedup_fingerprint, anm);
  }
  const merged = Array.from(existingByFp.values()).sort((a, b) =>
    b.detected_at.localeCompare(a.detected_at)
  );
  store.behavioralAnomalies = merged.slice(0, MAX_STORED_ANOMALIES);
}

function buildRiskTrendBuckets(
  agentEvents: UnifiedSecurityEvent[],
  agentAnomalies: BehavioralAnomalyRecord[],
  windowMinutes: number,
  currentRiskScore: number
): BehavioralAgentAssessment['risk_trend'] {
  const bucketCount = 6;
  const nowMs = Date.now();
  const bucketMs = (windowMinutes * 60_000) / bucketCount;
  const buckets: BehavioralAgentAssessment['risk_trend'] = [];

  for (let i = 0; i < bucketCount; i += 1) {
    const startMs = nowMs - (bucketCount - i) * bucketMs;
    const endMs = startMs + bucketMs;
    const bEvents = agentEvents.filter((e) => {
      const t = Date.parse(e.timestamp);
      return t >= startMs && t < endMs;
    });
    const bAnoms = agentAnomalies.filter((a) => {
      const t = Date.parse(a.detected_at);
      return t >= startMs && t < endMs;
    });
    const denyEvents = bEvents.filter(
      (e) => e.deterministic_decision === 'DENY'
    ).length;
    const estRisk =
      i === bucketCount - 1
        ? currentRiskScore
        : Math.min(100, bAnoms.length * 18 + denyEvents * 10);

    const minsAgo = Math.round((nowMs - endMs) / 60_000);
    buckets.push({
      bucket_label: minsAgo <= 0 ? 'Now' : `-${minsAgo}m`,
      risk_score: estRisk,
      anomaly_count: bAnoms.length,
      event_count: bEvents.length,
    });
  }

  return buckets;
}

function computeAssessmentProvenance(
  baseline: BehavioralAgentBaseline,
  anomalies: BehavioralAnomalyRecord[]
): BehavioralProvenance {
  if (baseline.is_synthetic_actor) return 'SYNTHETIC_DEMO';
  const hasSyn =
    baseline.contains_synthetic_demo_data ||
    anomalies.some((a) => a.is_synthetic_demo);
  const hasObs =
    baseline.observed_event_count > 0 ||
    anomalies.some((a) => !a.is_synthetic_demo);
  if (hasSyn && hasObs) return 'MIXED_OBSERVED_AND_SYNTHETIC';
  if (hasSyn) return 'SYNTHETIC_DEMO';
  return 'OBSERVED_RUNTIME';
}

function evaluateAgentsSnapshot(
  store: TrustFabricStore,
  options: {
    targetAgents: AgentRecord[];
    window_minutes: number;
    include_synthetic: boolean;
    simulation_run_id?: string | null;
    recalculated_by?: string;
    persist_anomalies?: boolean;
  }
): {
  assessments: BehavioralAgentAssessment[];
  anomalies: BehavioralAnomalyRecord[];
  interaction_edges: ReturnType<typeof BehavioralAnomalyDetector.detect>['interaction_edges'];
  events: UnifiedSecurityEvent[];
} {
  const {
    targetAgents,
    window_minutes,
    include_synthetic,
    simulation_run_id,
    recalculated_by,
    persist_anomalies,
  } = options;
  const sinceIso = new Date(Date.now() - window_minutes * 60_000).toISOString();

  const events = UnifiedEventCollector.collect(store, {
    since_iso: sinceIso,
    include_synthetic,
    limit: 500,
  }).events;

  const baselinesMap = new Map<string, BehavioralAgentBaseline>();
  for (const agent of targetAgents) {
    const baseline = BehavioralBaselineService.computeBaselineForAgent(
      store,
      agent,
      {
        window_minutes,
        include_synthetic,
        recalculated_by,
        precollected_events: events,
      }
    );
    baselinesMap.set(agent.id, baseline);
  }

  const detected = BehavioralAnomalyDetector.detect({
    store,
    agents: targetAgents,
    baselines: baselinesMap,
    events,
    window_minutes,
    include_synthetic,
    simulation_run_id,
  });

  if (persist_anomalies !== false) {
    mergeAnomaliesIntoStore(store, detected.anomalies);
  }

  const assessments: BehavioralAgentAssessment[] = targetAgents.map((agent) => {
    const baseline = baselinesMap.get(agent.id)!;
    const agentEvents = events.filter((e) => e.agent_id === agent.id);
    const agentAnomalies = detected.anomalies.filter(
      (a) => a.agent_id === agent.id
    );

    // Integrate Stage 4A Contextual Risk (read-only) to avoid double counting
    const stage4aPatterns = IntelligenceCorrelationEngine.detectUnusualPatterns(
      store,
      agentEvents
    );
    const stage4aRisk = IntelligenceCorrelationEngine.calculateContextualRisk(
      store,
      {
        subject_type: 'AGENT',
        subject_id: agent.id,
        subject_name: agent.name,
        events: agentEvents,
        agent,
      }
    );

    const risk = BehavioralRiskEngine.calculateRisk({
      store,
      agent,
      baseline,
      anomalies: agentAnomalies,
      stage4aRisk,
      window_minutes,
      include_synthetic,
    });

    const relatedSimRuns = store.attackSimulationRuns
      .filter(
        (r) =>
          r.attacker.agent_id === agent.id ||
          r.auxiliary_synthetic_agent_ids.includes(agent.id) ||
          agentAnomalies.some((a) => a.simulation_run_id === r.run_id)
      )
      .map((r) => r.run_id);

    const deviationTimeline: BehavioralAgentAssessment['deviation_timeline'] = [
      ...agentAnomalies.map((a) => ({
        timestamp: a.detected_at,
        category: a.category,
        severity: a.severity,
        label: a.observed_behavior,
        record_id: a.anomaly_id,
        is_synthetic_demo: a.is_synthetic_demo,
      })),
      ...agentEvents.slice(0, 8).map((e) => ({
        timestamp: e.timestamp,
        category: 'BASELINE_EVENT' as const,
        severity: e.severity,
        label: e.summary,
        record_id: e.source_record_id,
        is_synthetic_demo: e.is_synthetic_demo,
      })),
    ]
      .sort((a, b) => b.timestamp.localeCompare(a.timestamp))
      .slice(0, 20);

    const riskTrend = buildRiskTrendBuckets(
      agentEvents,
      agentAnomalies,
      window_minutes,
      risk.risk_score
    );

    const assessment: BehavioralAgentAssessment = {
      agent_id: agent.id,
      agent_name: agent.name,
      agent_role: agent.role,
      is_core_profile: baseline.is_core_profile,
      is_synthetic_actor: baseline.is_synthetic_actor,
      baseline,
      risk,
      anomalies: agentAnomalies,
      anomaly_count: agentAnomalies.length,
      stage4a_reference: {
        contextual_risk_score: stage4aRisk.score,
        contextual_risk_level: stage4aRisk.level,
        unusual_patterns_count: stage4aPatterns.length,
      },
      stage4b_simulation_runs: uniqueStrings(relatedSimRuns),
      deviation_timeline: deviationTimeline,
      risk_trend: riskTrend,
      ai_advisory: createNotRequestedAiEnvelope(),
      provenance: computeAssessmentProvenance(baseline, agentAnomalies),
      assessed_at: new Date().toISOString(),
    };

    store.behavioralAssessments.set(agent.id, assessment);
    return assessment;
  });

  assessments.sort((a, b) => {
    if (b.risk.risk_score !== a.risk.risk_score) {
      return b.risk.risk_score - a.risk.risk_score;
    }
    if (a.is_core_profile !== b.is_core_profile) {
      return a.is_core_profile ? -1 : 1;
    }
    return a.agent_id.localeCompare(b.agent_id);
  });

  return {
    assessments,
    anomalies: detected.anomalies,
    interaction_edges: detected.interaction_edges,
    events,
  };
}

function selectTargetAgents(
  store: TrustFabricStore,
  options: {
    agent_id?: string | null;
    simulation_run_id?: string | null;
    include_synthetic?: boolean;
  }
): AgentRecord[] {
  if (options.simulation_run_id) {
    const run = store.attackSimulationRuns.find(
      (r) => r.run_id === options.simulation_run_id
    );
    if (!run) {
      throw new BehavioralNotFoundError(
        `Simulation run '${options.simulation_run_id}' not found.`
      );
    }
    const runAgentIds = new Set([
      run.attacker.agent_id,
      ...run.auxiliary_synthetic_agent_ids,
    ]);
    return store.agents.filter((a) => runAgentIds.has(a.id));
  }

  if (options.agent_id) {
    const found = store.agents.find((a) => a.id === options.agent_id);
    if (!found) {
      throw new BehavioralNotFoundError(`Agent '${options.agent_id}' not found.`);
    }
    return [found];
  }

  const includeSynthetic = options.include_synthetic !== false;
  if (!includeSynthetic) {
    return store.agents.filter((a) => !a.id.startsWith('SIM-AGT-'));
  }

  // Include all core/real agents plus active or recently simulated synthetic actors (capped to avoid clutter)
  const realAgents = store.agents.filter((a) => !a.id.startsWith('SIM-AGT-'));
  const recentSynAgents = store.agents
    .filter((a) => a.id.startsWith('SIM-AGT-'))
    .slice(-15);
  return [...realAgents, ...recentSynAgents];
}

export const BehavioralIntelligenceService = {
  getHealth(store: TrustFabricStore) {
    const integrity = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
    const coreProfiles = CORE_BEHAVIORAL_AGENT_IDS.filter((id) =>
      store.agents.some((a) => a.id === id)
    );

    return {
      module: 'AI_AGENT_BEHAVIORAL_INTELLIGENCE_ENGINE',
      stage: '4C',
      tagline: 'INTELLIGENCE WITHOUT BLIND TRUST',
      status: integrity.valid ? 'OPERATIONAL' : 'INTEGRITY_ALERT',
      decision_authority: 'DETERMINISTIC_BEHAVIORAL_ENGINE' as const,
      core_agent_profiles: coreProfiles,
      total_baselines_cached: store.behavioralBaselines.size,
      total_anomalies_recorded: store.behavioralAnomalies.length,
      total_analyses_recorded: store.behavioralAnalyses.length,
      anomaly_categories_supported: 10,
      cross_module_integrity_status: integrity.overall_status,
      ai_advisory_layer: {
        status: isAiAdvisoryConfigured()
          ? 'CONFIGURED'
          : 'API_KEY_NOT_CONFIGURED',
        model: resolveAiAdvisoryModel().model,
        authority: 'AI_ADVISORY_NON_BINDING' as const,
        can_override_deterministic_decision: false as const,
      },
      autonomous_durable_persistence: false as const,
      persistence_scope: 'PROCESS_LOCAL_RAM' as const,
      timestamp: new Date().toISOString(),
    };
  },

  listAgentProfiles(
    store: TrustFabricStore,
    options: { window_minutes?: number; include_synthetic?: boolean } = {}
  ) {
    const windowMinutes = Math.max(5, Math.min(1440, options.window_minutes ?? 60));
    const includeSynthetic = options.include_synthetic !== false;
    const targets = selectTargetAgents(store, { include_synthetic: includeSynthetic });
    const snapshot = evaluateAgentsSnapshot(store, {
      targetAgents: targets,
      window_minutes: windowMinutes,
      include_synthetic: includeSynthetic,
    });

    return {
      agents: snapshot.assessments,
      total: snapshot.assessments.length,
      core_profiles_count: snapshot.assessments.filter((a) => a.is_core_profile).length,
      window_minutes: windowMinutes,
      include_synthetic: includeSynthetic,
      generated_at: new Date().toISOString(),
    };
  },

  getAgentBaseline(
    store: TrustFabricStore,
    agentId: string,
    options: { window_minutes?: number; include_synthetic?: boolean } = {}
  ): BehavioralAgentBaseline {
    const agent = store.agents.find((a) => a.id === agentId);
    if (!agent) {
      throw new BehavioralNotFoundError(`Agent '${agentId}' not found.`);
    }
    return BehavioralBaselineService.computeBaselineForAgent(store, agent, {
      window_minutes: options.window_minutes ?? 60,
      include_synthetic: options.include_synthetic !== false,
    });
  },

  getAgentAssessment(
    store: TrustFabricStore,
    agentId: string,
    options: { window_minutes?: number; include_synthetic?: boolean } = {}
  ): BehavioralAgentAssessment {
    const agent = store.agents.find((a) => a.id === agentId);
    if (!agent) {
      throw new BehavioralNotFoundError(`Agent '${agentId}' not found.`);
    }
    const windowMinutes = Math.max(5, Math.min(1440, options.window_minutes ?? 60));
    const includeSynthetic = options.include_synthetic !== false;

    // Include peers in detection so cross-agent coordination & interaction edges evaluate accurately
    const allTargets = selectTargetAgents(store, {
      include_synthetic: includeSynthetic || agent.id.startsWith('SIM-AGT-'),
    });
    if (!allTargets.some((a) => a.id === agent.id)) {
      allTargets.push(agent);
    }

    const snapshot = evaluateAgentsSnapshot(store, {
      targetAgents: allTargets,
      window_minutes: windowMinutes,
      include_synthetic: includeSynthetic || agent.id.startsWith('SIM-AGT-'),
    });

    const assessment = snapshot.assessments.find((a) => a.agent_id === agent.id);
    if (!assessment) {
      throw new BehavioralNotFoundError(`Assessment for agent '${agentId}' unavailable.`);
    }
    return assessment;
  },

  listAnomalies(
    store: TrustFabricStore,
    options: {
      agent_id?: string | null;
      category?: BehavioralAnomalyCategory | null;
      severity?: RiskLevelType | null;
      include_synthetic?: boolean;
      window_minutes?: number;
      limit?: number;
    } = {}
  ) {
    const windowMinutes = Math.max(5, Math.min(1440, options.window_minutes ?? 60));
    const includeSynthetic = options.include_synthetic !== false;
    const limit = Math.max(1, Math.min(200, Math.floor(options.limit ?? 50)));

    // Refresh detection across current runtime telemetry so list is always up-to-date
    const targets = selectTargetAgents(store, {
      include_synthetic: includeSynthetic,
    });
    evaluateAgentsSnapshot(store, {
      targetAgents: targets,
      window_minutes: windowMinutes,
      include_synthetic: includeSynthetic,
    });

    let items = [...store.behavioralAnomalies];
    if (!includeSynthetic) {
      items = items.filter((a) => !a.is_synthetic_demo);
    }
    if (options.agent_id) {
      items = items.filter((a) => a.agent_id === options.agent_id);
    }
    if (options.category) {
      items = items.filter((a) => a.category === options.category);
    }
    if (options.severity) {
      items = items.filter((a) => a.severity === options.severity);
    }

    return {
      anomalies: items.slice(0, limit),
      total: items.length,
      returned: Math.min(items.length, limit),
      generated_at: new Date().toISOString(),
    };
  },

  getAnomalyById(
    store: TrustFabricStore,
    anomalyId: string
  ): BehavioralAnomalyRecord {
    const found = store.behavioralAnomalies.find(
      (a) => a.anomaly_id === anomalyId
    );
    if (!found) {
      throw new BehavioralNotFoundError(`Behavioral anomaly '${anomalyId}' not found.`);
    }
    return found;
  },

  getOverview(
    store: TrustFabricStore,
    options: { window_minutes?: number; include_synthetic?: boolean } = {}
  ): BehavioralOverview {
    const windowMinutes = Math.max(5, Math.min(1440, options.window_minutes ?? 60));
    const includeSynthetic = options.include_synthetic !== false;
    const targets = selectTargetAgents(store, {
      include_synthetic: includeSynthetic,
    });

    const snapshot = evaluateAgentsSnapshot(store, {
      targetAgents: targets,
      window_minutes: windowMinutes,
      include_synthetic: includeSynthetic,
    });

    const assessments = snapshot.assessments;
    const anomalies = snapshot.anomalies;

    const topAgent = assessments[0] ?? null;

    return {
      generated_at: new Date().toISOString(),
      window_minutes: windowMinutes,
      include_synthetic: includeSynthetic,
      decision_authority: 'DETERMINISTIC_BEHAVIORAL_ENGINE',
      summary: {
        core_agents_monitored: assessments.filter((a) => a.is_core_profile).length,
        total_agents_assessed: assessments.length,
        observed_baselines: assessments.filter(
          (a) => a.baseline.baseline_type === 'OBSERVED_BASELINE'
        ).length,
        synthetic_demo_baselines: assessments.filter(
          (a) => a.baseline.baseline_type === 'SYNTHETIC_DEMO_BASELINE'
        ).length,
        cold_start_agents: assessments.filter(
          (a) => a.baseline.baseline_type === 'COLD_START'
        ).length,
        insufficient_data_agents: assessments.filter(
          (a) => a.baseline.baseline_type === 'INSUFFICIENT_DATA'
        ).length,
        total_anomalies: anomalies.length,
        critical_or_high_anomalies: anomalies.filter(
          (a) => a.severity === 'CRITICAL' || a.severity === 'HIGH'
        ).length,
        highest_risk_agent_id:
          topAgent && topAgent.risk.risk_score > 0 ? topAgent.agent_id : null,
        highest_risk_score: topAgent?.risk.risk_score ?? 0,
        contains_synthetic_demo_data:
          assessments.some((a) => a.baseline.contains_synthetic_demo_data) ||
          anomalies.some((a) => a.is_synthetic_demo),
      },
      agent_assessments: assessments,
      recent_anomalies: anomalies.slice(0, 40),
      interaction_graph: {
        nodes: assessments.map((a) => ({
          agent_id: a.agent_id,
          agent_name: a.agent_name,
          role: a.agent_role,
          risk_score: a.risk.risk_score,
          detection_status: a.risk.detection_status,
          baseline_type: a.baseline.baseline_type,
          is_synthetic_actor: a.is_synthetic_actor,
        })),
        edges: snapshot.interaction_edges,
      },
      deviation_timeline: anomalies.slice(0, 30).map((a) => ({
        timestamp: a.detected_at,
        agent_id: a.agent_id,
        agent_name: a.agent_name,
        category: a.category,
        severity: a.severity,
        summary: a.observed_behavior,
        anomaly_id: a.anomaly_id,
        is_synthetic_demo: a.is_synthetic_demo,
      })),
      ai_advisory_status: {
        configured: isAiAdvisoryConfigured(),
        model: resolveAiAdvisoryModel().model,
        authority: 'AI_ADVISORY_NON_BINDING',
        can_override_deterministic_decision: false,
      },
    };
  },

  /**
   * Executes an operator-initiated behavioral analysis (optionally scoped to a
   * single agent or Stage 4B simulation run) with optional strictly-advisory
   * Gemini explanation via Stage 4A AiAdvisoryService, and records immutable
   * AuditService + ORACLE ZERO evidence.
   */
  async runAnalysis(
    store: TrustFabricStore,
    options: {
      agent_id?: string | null;
      simulation_run_id?: string | null;
      window_minutes?: number;
      include_synthetic?: boolean;
      include_ai_advisory?: boolean;
      actor: string;
    }
  ): Promise<BehavioralAnalysisRunRecord> {
    const windowMinutes = Math.max(5, Math.min(1440, options.window_minutes ?? 60));
    const includeSynthetic = options.simulation_run_id
      ? true
      : options.include_synthetic !== false;

    const scopedTargets = selectTargetAgents(store, {
      agent_id: options.agent_id,
      simulation_run_id: options.simulation_run_id,
      include_synthetic: includeSynthetic,
    });

    // If evaluating a single agent, still evaluate peers in memory so cross-agent coordination is visible, then filter output cleanly to scopedTargets
    const evalTargets =
      options.agent_id || options.simulation_run_id
        ? [
            ...scopedTargets,
            ...store.agents.filter(
              (a) =>
                !scopedTargets.some((s) => s.id === a.id) &&
                (!a.id.startsWith('SIM-AGT-') || includeSynthetic)
            ),
          ]
        : scopedTargets;

    const snapshot = evaluateAgentsSnapshot(store, {
      targetAgents: evalTargets,
      window_minutes: windowMinutes,
      include_synthetic: includeSynthetic,
      simulation_run_id: options.simulation_run_id ?? null,
      recalculated_by: options.actor,
    });

    const scopedIds = new Set(scopedTargets.map((a) => a.id));
    const scopedAssessments = snapshot.assessments.filter((a) =>
      scopedIds.has(a.agent_id)
    );
    const scopedAnomalies = snapshot.anomalies.filter((a) =>
      scopedIds.has(a.agent_id)
    );
    const scopedEdges = snapshot.interaction_edges.filter(
      (e) =>
        scopedIds.has(e.source_agent_id) || scopedIds.has(e.target_agent_id)
    );

    const topAssessment = scopedAssessments[0] ?? null;
    const containsSynthetic =
      Boolean(options.simulation_run_id) ||
      scopedAssessments.some((a) => a.baseline.contains_synthetic_demo_data) ||
      scopedAnomalies.some((a) => a.is_synthetic_demo);

    // Optional strictly non-binding AI Advisory reusing Stage 4A AiAdvisoryService
    let aiAdvisory: AiAdvisoryEnvelope = createNotRequestedAiEnvelope();
    if (options.include_ai_advisory) {
      const subjectId =
        options.simulation_run_id ??
        options.agent_id ??
        topAssessment?.agent_id ??
        'TRUSTFABRIC-BEHAVIORAL';
      const subjectName =
        topAssessment?.agent_name ?? 'TRUSTFABRIC Behavioral Intelligence';
      const subjectEvents = snapshot.events.filter(
        (e) => !e.agent_id || scopedIds.has(e.agent_id)
      );
      const subjectAgent = topAssessment
        ? store.agents.find((a) => a.id === topAssessment.agent_id) ?? null
        : null;

      const stage4aPatterns =
        IntelligenceCorrelationEngine.detectUnusualPatterns(
          store,
          subjectEvents
        );
      const stage4aRisk =
        IntelligenceCorrelationEngine.calculateContextualRisk(store, {
          subject_type: subjectAgent ? 'AGENT' : 'PLATFORM',
          subject_id: subjectId,
          subject_name: subjectName,
          events: subjectEvents,
          agent: subjectAgent,
        });
      const suspicion =
        IntelligenceCorrelationEngine.buildDeterministicSuspicionExplanation(
          subjectEvents,
          stage4aPatterns,
          stage4aRisk
        );
      const deterministicRecs =
        IntelligenceCorrelationEngine.generateRecommendedResponses(store, {
          agentId: subjectAgent?.id ?? null,
          risk: stage4aRisk,
          patterns: stage4aPatterns,
          events: subjectEvents,
        });

      aiAdvisory = await AiAdvisoryService.generateAdvisory({
        subject_id: subjectId,
        subject_name: subjectName,
        contextual_risk: {
          ...stage4aRisk,
          score: topAssessment?.risk.risk_score ?? stage4aRisk.score,
          level: topAssessment?.risk.severity ?? stage4aRisk.level,
        },
        suspicion_explanation: {
          ...suspicion,
          is_suspicious:
            suspicion.is_suspicious || scopedAnomalies.length > 0,
          primary_reason:
            scopedAnomalies.length > 0
              ? `${scopedAnomalies.length} behavioral anomaly(ies) detected: ${scopedAnomalies
                  .slice(0, 3)
                  .map((a) => `${a.category} (${a.severity})`)
                  .join(', ')}.`
              : suspicion.primary_reason,
        },
        unusual_patterns: stage4aPatterns,
        deterministic_recommendations: deterministicRecs,
        contains_synthetic_demo_data: containsSynthetic,
      });

      // Attach non-binding advisory to top assessment (never mutates risk/decision)
      if (topAssessment) {
        topAssessment.ai_advisory = aiAdvisory;
      }
    }

    const analysisId = genAnalysisId();
    const { audit_record_id, oracle_evidence_id } =
      BehavioralEvidenceService.recordBehavioralAnalysis(store, {
        analysis_id: analysisId,
        actor: options.actor,
        scope_agent_id: options.agent_id ?? topAssessment?.agent_id ?? null,
        simulation_run_id: options.simulation_run_id ?? null,
        agents_analyzed: scopedAssessments.length,
        anomalies: scopedAnomalies,
        highest_risk_score: topAssessment?.risk.risk_score ?? 0,
        contains_synthetic_demo_data: containsSynthetic,
      });

    const record: BehavioralAnalysisRunRecord = {
      analysis_id: analysisId,
      analyzed_at: new Date().toISOString(),
      analyzed_by: options.actor,
      scope_agent_id: options.agent_id ?? null,
      simulation_run_id: options.simulation_run_id ?? null,
      window_minutes: windowMinutes,
      include_synthetic: includeSynthetic,
      agents_analyzed: scopedAssessments.length,
      anomalies_detected: scopedAnomalies.length,
      highest_risk_agent_id:
        topAssessment && topAssessment.risk.risk_score > 0
          ? topAssessment.agent_id
          : null,
      highest_risk_score: topAssessment?.risk.risk_score ?? 0,
      contains_synthetic_demo_data: containsSynthetic,
      decision_authority: 'DETERMINISTIC_BEHAVIORAL_ENGINE',
      audit_record_id,
      oracle_evidence_id,
      ai_advisory: aiAdvisory,
      assessments: scopedAssessments,
      anomalies: scopedAnomalies,
      interaction_edges: scopedEdges,
    };

    store.behavioralAnalyses.unshift(record);
    if (store.behavioralAnalyses.length > MAX_STORED_ANALYSES) {
      store.behavioralAnalyses.pop();
    }

    return record;
  },

  recalculateBaselines(
    store: TrustFabricStore,
    options: {
      agent_id?: string | null;
      window_minutes?: number;
      include_synthetic?: boolean;
      reason?: string;
      actor: string;
    }
  ) {
    if (options.agent_id) {
      const exists = store.agents.some((a) => a.id === options.agent_id);
      if (!exists) {
        throw new BehavioralNotFoundError(
          `Agent '${options.agent_id}' not found.`
        );
      }
    }

    const baselines = BehavioralBaselineService.recalculateAllBaselines(store, {
      agent_id: options.agent_id,
      window_minutes: options.window_minutes ?? 60,
      include_synthetic: options.include_synthetic !== false,
      recalculated_by: options.actor,
    });

    const containsSynthetic = baselines.some(
      (b) => b.contains_synthetic_demo_data
    );
    const { audit_record_id, oracle_evidence_id } =
      BehavioralEvidenceService.recordBaselineRecalculation(store, {
        actor: options.actor,
        agent_id: options.agent_id ?? null,
        recalculated_count: baselines.length,
        contains_synthetic_demo_data: containsSynthetic,
        reason: options.reason ?? 'Operator-initiated behavioral baseline recalculation.',
      });

    return {
      recalculated_at: new Date().toISOString(),
      recalculated_by: options.actor,
      recalculated_count: baselines.length,
      contains_synthetic_demo_data: containsSynthetic,
      audit_record_id,
      oracle_evidence_id,
      baselines,
    };
  },
};
