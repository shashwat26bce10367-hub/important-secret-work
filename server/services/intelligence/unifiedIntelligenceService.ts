import crypto from 'node:crypto';
import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import type {
  AiAdvisoryEnvelope,
  ContextualRiskAssessment,
  IntelligenceAnalysisRecord,
  IntelligenceSeverity,
  IntelligenceSourceModule,
  UnifiedSecurityEvent,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import { UnifiedIntegrityService } from '../unifiedIntegrityService.ts';
import {
  AiAdvisoryService,
  createNotRequestedAiEnvelope,
  isAiAdvisoryConfigured,
  resolveAiAdvisoryModel,
} from './aiAdvisoryService.ts';
import { IntelligenceCorrelationEngine } from './intelligenceCorrelationEngine.ts';
import {
  ALL_INTELLIGENCE_MODULES,
  UnifiedEventCollector,
  type UnifiedEventFilter,
} from './unifiedEventCollector.ts';

function genAnalysisId(): string {
  return `INT-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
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

const MAX_STORED_ANALYSES = 200;

export const UnifiedIntelligenceService = {
  getHealth(store: TrustFabricStore) {
    const collected = UnifiedEventCollector.collect(store, { limit: 500 });
    const integrity = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);

    return {
      module: 'UNIFIED_INTELLIGENCE_ENGINE',
      stage: '4A',
      tagline: 'INTELLIGENCE WITHOUT BLIND TRUST',
      status: integrity.valid ? 'OPERATIONAL' : 'INTEGRITY_ALERT',
      decision_authority: 'DETERMINISTIC_ENGINE' as const,
      connected_modules: [...ALL_INTELLIGENCE_MODULES],
      module_event_counts: collected.module_breakdown,
      total_unified_events: collected.total_before_limit,
      recorded_analyses_count: store.intelligenceAnalyses.length,
      cross_module_integrity_status: integrity.overall_status,
      ai_advisory_layer: {
        status: isAiAdvisoryConfigured() ? 'CONFIGURED' : 'API_KEY_NOT_CONFIGURED',
        model: resolveAiAdvisoryModel().model,
        authority: 'AI_ADVISORY_NON_BINDING' as const,
        can_override_deterministic_decision: false as const,
      },
      autonomous_durable_persistence: false as const,
      persistence_scope: 'PROCESS_LOCAL_RAM' as const,
      timestamp: new Date().toISOString(),
    };
  },

  listEvents(store: TrustFabricStore, filter: UnifiedEventFilter = {}) {
    const collected = UnifiedEventCollector.collect(store, filter);
    return {
      events: collected.events,
      total: collected.events.length,
      total_matching: collected.total_before_limit,
      module_breakdown: collected.module_breakdown,
      decision_authority: 'DETERMINISTIC_ENGINE' as const,
      generated_at: new Date().toISOString(),
    };
  },

  getOverview(
    store: TrustFabricStore,
    options: { window_minutes?: number; include_synthetic?: boolean } = {}
  ) {
    const windowMinutes = Math.max(5, Math.min(1440, options.window_minutes ?? 60));
    const includeSynthetic = options.include_synthetic !== false;
    const sinceIso = new Date(Date.now() - windowMinutes * 60_000).toISOString();

    const collected = UnifiedEventCollector.collect(store, {
      since_iso: sinceIso,
      include_synthetic: includeSynthetic,
      limit: 500,
    });

    const events = collected.events;
    const patterns = IntelligenceCorrelationEngine.detectUnusualPatterns(store, events);
    const clusters = IntelligenceCorrelationEngine.correlateEvents(store, events);
    const integrity = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);

    const agentRiskProfiles: ContextualRiskAssessment[] = store.agents.map((agent) => {
      const agentEvents = events.filter((e) => e.agent_id === agent.id);
      return IntelligenceCorrelationEngine.calculateContextualRisk(store, {
        subject_type: 'AGENT',
        subject_id: agent.id,
        subject_name: agent.name,
        events: agentEvents,
        agent,
      });
    });

    // Also include any external/unknown agent IDs seen in events (e.g., spoofed IDs)
    const knownAgentIds = new Set(store.agents.map((a) => a.id));
    const unknownAgentIds = uniqueStrings(
      events.map((e) => (e.agent_id && !knownAgentIds.has(e.agent_id) ? e.agent_id : null))
    );
    for (const uId of unknownAgentIds) {
      const uEvents = events.filter((e) => e.agent_id === uId);
      agentRiskProfiles.push(
        IntelligenceCorrelationEngine.calculateContextualRisk(store, {
          subject_type: 'AGENT',
          subject_id: uId,
          subject_name: uEvents[0]?.agent_name || uId,
          events: uEvents,
          agent: null,
        })
      );
    }

    agentRiskProfiles.sort((a, b) => b.score - a.score);

    const platformRisk = IntelligenceCorrelationEngine.calculateContextualRisk(store, {
      subject_type: 'PLATFORM',
      subject_id: 'TRUSTFABRIC-PLATFORM',
      subject_name: 'TRUSTFABRIC NEXUS Platform',
      events,
      agent: null,
    });

    const suspicionExplanation =
      IntelligenceCorrelationEngine.buildDeterministicSuspicionExplanation(
        events,
        patterns,
        platformRisk
      );

    const recommendedResponses =
      IntelligenceCorrelationEngine.generateRecommendedResponses(store, {
        agentId: agentRiskProfiles[0]?.score ? agentRiskProfiles[0].subject_id : null,
        risk: platformRisk,
        patterns,
        events,
      });

    return {
      generated_at: new Date().toISOString(),
      window_minutes: windowMinutes,
      include_synthetic: includeSynthetic,
      decision_authority: 'DETERMINISTIC_ENGINE' as const,
      summary: {
        total_events: collected.total_before_limit,
        correlated_clusters: clusters.length,
        unusual_patterns_count: patterns.length,
        high_or_critical_agents: agentRiskProfiles.filter(
          (p) => p.level === 'HIGH' || p.level === 'CRITICAL'
        ).length,
        contained_agents: store.agents.filter(
          (a) => a.status === 'SUSPENDED' || a.status === 'DEACTIVATED'
        ).length,
        platform_risk_score: platformRisk.score,
        platform_risk_level: platformRisk.level,
        cross_module_integrity_valid: integrity.valid,
        cross_module_integrity_status: integrity.overall_status,
        contains_synthetic_demo_data: events.some((e) => e.is_synthetic_demo),
      },
      module_telemetry: {
        connected_modules: [...ALL_INTELLIGENCE_MODULES],
        event_counts: collected.module_breakdown,
      },
      platform_risk: platformRisk,
      suspicion_explanation: suspicionExplanation,
      agent_risk_profiles: agentRiskProfiles,
      unusual_patterns: patterns,
      correlated_clusters: clusters.slice(0, 25),
      recommended_responses: recommendedResponses,
      recent_events: events.slice(0, 40),
      ai_advisory: createNotRequestedAiEnvelope(),
    };
  },

  getAgentAssessment(
    store: TrustFabricStore,
    agentId: string,
    options: { window_minutes?: number; include_synthetic?: boolean } = {}
  ) {
    const windowMinutes = Math.max(5, Math.min(1440, options.window_minutes ?? 60));
    const includeSynthetic = options.include_synthetic !== false;
    const sinceIso = new Date(Date.now() - windowMinutes * 60_000).toISOString();

    const agent = store.agents.find((a) => a.id === agentId) ?? null;
    const collected = UnifiedEventCollector.collect(store, {
      agent_id: agentId,
      since_iso: sinceIso,
      include_synthetic: includeSynthetic,
      limit: 300,
    });

    if (!agent && collected.events.length === 0) {
      return null;
    }

    const events = collected.events;
    const patterns = IntelligenceCorrelationEngine.detectUnusualPatterns(store, events);
    const clusters = IntelligenceCorrelationEngine.correlateEvents(store, events);
    const contextualRisk = IntelligenceCorrelationEngine.calculateContextualRisk(store, {
      subject_type: 'AGENT',
      subject_id: agentId,
      subject_name: agent?.name || events[0]?.agent_name || agentId,
      events,
      agent,
    });
    const suspicionExplanation =
      IntelligenceCorrelationEngine.buildDeterministicSuspicionExplanation(
        events,
        patterns,
        contextualRisk
      );
    const recommendedResponses =
      IntelligenceCorrelationEngine.generateRecommendedResponses(store, {
        agentId,
        risk: contextualRisk,
        patterns,
        events,
      });

    const activeCredentials = store.credentials.filter(
      (c) => c.agent_id === agentId && c.is_active
    ).length;
    const revokedCredentials = store.credentials.filter(
      (c) => c.agent_id === agentId && !c.is_active
    ).length;
    const activePermissions = store.permissions.filter(
      (p) => p.agent_id === agentId && p.status === 'ACTIVE'
    ).length;
    const activeDelegations = store.delegations.filter(
      (d) => (d.parent_agent_id === agentId || d.child_agent_id === agentId) && d.is_active
    ).length;

    return {
      generated_at: new Date().toISOString(),
      decision_authority: 'DETERMINISTIC_ENGINE' as const,
      agent_id: agentId,
      agent_name: agent?.name || events[0]?.agent_name || agentId,
      registered_in_delegate_zero: Boolean(agent),
      posture: {
        status: agent?.status ?? null,
        role: agent?.role ?? null,
        delegation_depth: agent?.delegation_depth ?? null,
        active_credentials: activeCredentials,
        revoked_credentials: revokedCredentials,
        active_permissions: activePermissions,
        active_delegations: activeDelegations,
      },
      module_event_counts: collected.module_breakdown,
      contextual_risk: contextualRisk,
      suspicion_explanation: suspicionExplanation,
      unusual_patterns: patterns,
      correlated_clusters: clusters,
      recommended_responses: recommendedResponses,
      recent_events: events.slice(0, 50),
      evidence_traceability: {
        request_ids: uniqueStrings(events.map((e) => e.request_id)),
        audit_record_ids: uniqueStrings(events.map((e) => e.evidence_refs.audit_record_id)),
        proofloop_verification_ids: uniqueStrings(
          events.map((e) => e.evidence_refs.proofloop_verification_id)
        ),
        oracle_evidence_ids: uniqueStrings(
          events.map((e) => e.evidence_refs.oracle_evidence_id)
        ),
        incident_ids: uniqueStrings(events.map((e) => e.evidence_refs.incident_id)),
      },
      contains_synthetic_demo_data: events.some((e) => e.is_synthetic_demo),
      ai_advisory: createNotRequestedAiEnvelope(),
    };
  },

  /**
   * Executes a correlated cross-module intelligence analysis, optionally enriches with
   * strictly-separated Gemini AI advisory output, and preserves tamper-evident traceability
   * in AuditService + ORACLE ZERO.
   */
  async runCorrelatedAnalysis(
    store: TrustFabricStore,
    params: {
      agent_id?: string | null;
      request_id?: string | null;
      window_minutes?: number;
      include_synthetic?: boolean;
      include_ai_advisory?: boolean;
      record_evidence?: boolean;
      actor: string;
    }
  ): Promise<IntelligenceAnalysisRecord> {
    const windowMinutes = Math.max(5, Math.min(1440, params.window_minutes ?? 60));
    const includeSynthetic = params.include_synthetic !== false;
    const sinceIso = params.request_id
      ? null
      : new Date(Date.now() - windowMinutes * 60_000).toISOString();

    const collected = UnifiedEventCollector.collect(store, {
      agent_id: params.agent_id ?? null,
      request_id: params.request_id ?? null,
      since_iso: sinceIso,
      include_synthetic: includeSynthetic,
      limit: 500,
    });

    const events = collected.events;
    const patterns = IntelligenceCorrelationEngine.detectUnusualPatterns(store, events);
    const clusters = IntelligenceCorrelationEngine.correlateEvents(store, events);

    const targetAgentId =
      params.agent_id ??
      (params.request_id ? events.find((e) => e.agent_id)?.agent_id ?? null : null);
    const targetAgent = targetAgentId
      ? store.agents.find((a) => a.id === targetAgentId) ?? null
      : null;

    const subjectType = params.agent_id
      ? 'AGENT'
      : params.request_id
      ? 'CLUSTER'
      : 'PLATFORM';
    const subjectId =
      params.agent_id ?? params.request_id ?? 'TRUSTFABRIC-PLATFORM';
    const subjectName =
      targetAgent?.name ??
      (params.request_id
        ? `Transaction ${params.request_id}`
        : 'TRUSTFABRIC NEXUS Platform');

    const contextualRisk = IntelligenceCorrelationEngine.calculateContextualRisk(store, {
      subject_type: subjectType,
      subject_id: subjectId,
      subject_name: subjectName,
      events,
      agent: targetAgent,
    });

    const suspicionExplanation =
      IntelligenceCorrelationEngine.buildDeterministicSuspicionExplanation(
        events,
        patterns,
        contextualRisk
      );

    const recommendedResponses =
      IntelligenceCorrelationEngine.generateRecommendedResponses(store, {
        agentId: targetAgentId,
        risk: contextualRisk,
        patterns,
        events,
      });

    const containsSynthetic = events.some((e) => e.is_synthetic_demo);

    let aiAdvisory: AiAdvisoryEnvelope = createNotRequestedAiEnvelope();
    if (params.include_ai_advisory) {
      aiAdvisory = await AiAdvisoryService.generateAdvisory({
        subject_id: subjectId,
        subject_name: subjectName,
        contextual_risk: contextualRisk,
        suspicion_explanation: suspicionExplanation,
        unusual_patterns: patterns,
        deterministic_recommendations: recommendedResponses,
        contains_synthetic_demo_data: containsSynthetic,
      });
    }

    const analysisId = genAnalysisId();
    const createdAt = new Date().toISOString();
    const referencedRequestIds = uniqueStrings(events.map((e) => e.request_id));
    const referencedIncidentIds = uniqueStrings(
      events.map((e) => e.evidence_refs.incident_id)
    );
    const referencedProofLoopIds = uniqueStrings(
      events.map((e) => e.evidence_refs.proofloop_verification_id)
    );
    const referencedOracleIds = uniqueStrings(
      events.map((e) => e.evidence_refs.oracle_evidence_id)
    );

    const analysisDigest = sha256Hex(
      canonicalJsonStringify({
        analysis_id: analysisId,
        created_at: createdAt,
        scope: {
          agent_id: params.agent_id ?? null,
          request_id: params.request_id ?? null,
          window_minutes: windowMinutes,
          include_synthetic: includeSynthetic,
        },
        events_analyzed: events.length,
        risk_score: contextualRisk.score,
        risk_level: contextualRisk.level,
        pattern_ids: patterns.map((p) => p.pattern_id),
        referenced_request_ids: referencedRequestIds,
      })
    );

    let auditRecordId: string | null = null;
    let auditSha256: string | null = null;
    let oracleEvidenceId: string | null = null;
    let oracleLedgerEntryId: string | null = null;

    if (params.record_evidence !== false) {
      const auditRec = AuditService.recordAuditEvent(store, {
        request_id: params.request_id ?? null,
        event_type: 'Unified Intelligence Correlation',
        agent_id: targetAgentId ?? 'UNIFIED-INTELLIGENCE',
        agent_name: targetAgent?.name ?? 'Unified Intelligence Engine',
        resource_name: subjectId,
        decision: suspicionExplanation.is_suspicious ? 'DENY' : 'ALLOW',
        severity:
          contextualRisk.level === 'CRITICAL'
            ? 'CRITICAL'
            : contextualRisk.level === 'HIGH' || contextualRisk.level === 'MEDIUM'
            ? 'WARNING'
            : 'INFO',
        policy_id: analysisId,
        summary: `Unified Intelligence analysis ${analysisId}: risk=${contextualRisk.score}/100 (${contextualRisk.level}), patterns=${patterns.length}, events=${events.length}.`,
        payload: {
          analysis_id: analysisId,
          analysis_digest: analysisDigest,
          created_by: params.actor,
          risk_score: contextualRisk.score,
          risk_level: contextualRisk.level,
          patterns_detected: patterns.map((p) => p.pattern_type),
          modules_observed: contextualRisk.modules_observed,
          ai_advisory_status: aiAdvisory.status,
          contains_synthetic_demo_data: containsSynthetic,
        },
      });
      auditRecordId = auditRec.id;
      auditSha256 = auditRec.sha256_hash;

      // Index into ORACLE ZERO linked strictly to the real AuditService record so
      // UnifiedIntegrityService & OracleProvenanceService remain 100% INTACT.
      const indexed = OracleZeroService.indexEvidenceSync(store, {
        evidence_type: 'AUDIT_RECORD',
        source_module: 'ORACLE_ZERO',
        source_record_id: auditRec.id,
        request_id: params.request_id ?? null,
        agent_id: targetAgentId ?? 'UNIFIED-INTELLIGENCE',
        resource_id: subjectId,
        event_timestamp: auditRec.created_at,
        provenance_category: containsSynthetic
          ? 'SYNTHETIC_DEMO_EVIDENCE'
          : 'CORRELATED_EVIDENCE',
        provenance_reference: `UNIFIED_INTELLIGENCE:analysis:${analysisId}`,
        source_digest: auditRec.sha256_hash,
        decision: auditRec.decision,
        severity:
          contextualRisk.level === 'CRITICAL'
            ? 'CRITICAL'
            : contextualRisk.level === 'HIGH'
            ? 'HIGH'
            : contextualRisk.level === 'MEDIUM'
            ? 'MEDIUM'
            : 'INFO',
        audit_record_id: auditRec.id,
        incident_id: referencedIncidentIds[0] ?? null,
        summary: `Unified Intelligence analysis ${analysisId} (${contextualRisk.level}, score ${contextualRisk.score}/100, ${patterns.length} pattern(s))`,
        metadata: {
          analysis_id: analysisId,
          analysis_digest: analysisDigest,
          events_analyzed: events.length,
          patterns_count: patterns.length,
          ai_advisory_status: aiAdvisory.status,
          decision_authority: 'DETERMINISTIC_ENGINE',
        },
        is_synthetic_demo: containsSynthetic,
        actor_reference: params.actor,
      });
      oracleEvidenceId = indexed.evidence.evidence_id;
      oracleLedgerEntryId = indexed.ledger_entry.ledger_entry_id;
    }

    const record: IntelligenceAnalysisRecord = {
      analysis_id: analysisId,
      created_at: createdAt,
      created_by: params.actor,
      scope: {
        agent_id: params.agent_id ?? null,
        request_id: params.request_id ?? null,
        window_minutes: windowMinutes,
        include_synthetic: includeSynthetic,
      },
      decision_authority: 'DETERMINISTIC_ENGINE',
      events_analyzed: events.length,
      modules_connected: [...ALL_INTELLIGENCE_MODULES],
      module_event_counts: collected.module_breakdown,
      contextual_risk: contextualRisk,
      unusual_patterns: patterns,
      correlated_clusters: clusters.slice(0, 25),
      suspicion_explanation: suspicionExplanation,
      recommended_responses: recommendedResponses,
      ai_advisory: aiAdvisory,
      evidence_traceability: {
        analysis_digest: analysisDigest,
        audit_record_id: auditRecordId,
        audit_sha256: auditSha256,
        oracle_evidence_id: oracleEvidenceId,
        oracle_ledger_entry_id: oracleLedgerEntryId,
        referenced_request_ids: referencedRequestIds,
        referenced_incident_ids: referencedIncidentIds,
        referenced_proofloop_ids: referencedProofLoopIds,
        referenced_oracle_evidence_ids: referencedOracleIds,
      },
      contains_synthetic_demo_data: containsSynthetic,
      persistence_scope: 'PROCESS_LOCAL_RAM',
    };

    if (params.record_evidence !== false) {
      store.intelligenceAnalyses.push(record);
      if (store.intelligenceAnalyses.length > MAX_STORED_ANALYSES) {
        store.intelligenceAnalyses.shift();
      }
    }

    return record;
  },

  listAnalyses(store: TrustFabricStore, limit = 50): IntelligenceAnalysisRecord[] {
    const safeLimit = Math.max(1, Math.min(200, Math.floor(limit)));
    return [...store.intelligenceAnalyses].reverse().slice(0, safeLimit);
  },

  getAnalysisById(
    store: TrustFabricStore,
    analysisId: string
  ): IntelligenceAnalysisRecord | null {
    return (
      store.intelligenceAnalyses.find((a) => a.analysis_id === analysisId) ?? null
    );
  },

  /**
   * Produces a structured explanation of why a specific request, agent, incident, or
   * preserved analysis is suspicious, with clear structural separation between
   * deterministic rule-engine explanations and optional Gemini AI advisory output.
   */
  async explainTarget(
    store: TrustFabricStore,
    params: {
      agent_id?: string | null;
      request_id?: string | null;
      incident_id?: string | null;
      analysis_id?: string | null;
      use_ai?: boolean;
    }
  ): Promise<{
    found: boolean;
    target_type: 'ANALYSIS' | 'INCIDENT' | 'REQUEST' | 'AGENT';
    target_id: string;
    deterministic_risk: ContextualRiskAssessment;
    deterministic_explanation: ReturnType<
      typeof IntelligenceCorrelationEngine.buildDeterministicSuspicionExplanation
    >;
    deterministic_recommendations: ReturnType<
      typeof IntelligenceCorrelationEngine.generateRecommendedResponses
    >;
    unusual_patterns: ReturnType<
      typeof IntelligenceCorrelationEngine.detectUnusualPatterns
    >;
    evidence_traceability: {
      event_ids: string[];
      request_ids: string[];
      audit_record_ids: string[];
      proofloop_verification_ids: string[];
      oracle_evidence_ids: string[];
      incident_ids: string[];
    };
    contains_synthetic_demo_data: boolean;
    ai_advisory: AiAdvisoryEnvelope;
  } | null> {
    let targetType: 'ANALYSIS' | 'INCIDENT' | 'REQUEST' | 'AGENT' = 'AGENT';
    let targetId = '';
    let events: UnifiedSecurityEvent[] = [];
    let resolvedAgentId: string | null = params.agent_id ?? null;

    if (params.analysis_id) {
      const analysis = this.getAnalysisById(store, params.analysis_id);
      if (!analysis) return null;
      const aiAdvisory = params.use_ai
        ? await AiAdvisoryService.generateAdvisory({
            subject_id: analysis.analysis_id,
            subject_name: analysis.contextual_risk.subject_name,
            contextual_risk: analysis.contextual_risk,
            suspicion_explanation: analysis.suspicion_explanation,
            unusual_patterns: analysis.unusual_patterns,
            deterministic_recommendations: analysis.recommended_responses,
            contains_synthetic_demo_data: analysis.contains_synthetic_demo_data,
          })
        : createNotRequestedAiEnvelope();
      return {
        found: true,
        target_type: 'ANALYSIS',
        target_id: analysis.analysis_id,
        deterministic_risk: analysis.contextual_risk,
        deterministic_explanation: analysis.suspicion_explanation,
        deterministic_recommendations: analysis.recommended_responses,
        unusual_patterns: analysis.unusual_patterns,
        evidence_traceability: {
          event_ids: analysis.correlated_clusters.flatMap((c) =>
            c.timeline.map((t) => t.event_id)
          ),
          request_ids: analysis.evidence_traceability.referenced_request_ids,
          audit_record_ids: uniqueStrings([
            analysis.evidence_traceability.audit_record_id,
          ]),
          proofloop_verification_ids:
            analysis.evidence_traceability.referenced_proofloop_ids,
          oracle_evidence_ids: uniqueStrings([
            analysis.evidence_traceability.oracle_evidence_id,
            ...analysis.evidence_traceability.referenced_oracle_evidence_ids,
          ]),
          incident_ids: analysis.evidence_traceability.referenced_incident_ids,
        },
        contains_synthetic_demo_data: analysis.contains_synthetic_demo_data,
        ai_advisory: aiAdvisory,
      };
    }

    if (params.incident_id) {
      targetType = 'INCIDENT';
      targetId = params.incident_id;
      const inc = store.phantomIncidents.find(
        (i) => i.incident_id === params.incident_id
      );
      if (!inc) return null;
      resolvedAgentId = inc.agent_id;
      const allForAgent = UnifiedEventCollector.collect(store, {
        agent_id: inc.agent_id,
        limit: 300,
      }).events;
      events = allForAgent.filter(
        (e) =>
          e.evidence_refs.incident_id === inc.incident_id ||
          (e.request_id && inc.related_request_ids.includes(e.request_id)) ||
          inc.related_event_ids.includes(e.source_record_id)
      );
      if (events.length === 0) {
        events = allForAgent;
      }
    } else if (params.request_id) {
      targetType = 'REQUEST';
      targetId = params.request_id;
      events = UnifiedEventCollector.collect(store, {
        request_id: params.request_id,
        limit: 200,
      }).events;
      if (events.length === 0) return null;
      resolvedAgentId = events.find((e) => e.agent_id)?.agent_id ?? null;
    } else if (params.agent_id) {
      targetType = 'AGENT';
      targetId = params.agent_id;
      const agentExists = store.agents.some((a) => a.id === params.agent_id);
      events = UnifiedEventCollector.collect(store, {
        agent_id: params.agent_id,
        limit: 300,
      }).events;
      if (!agentExists && events.length === 0) return null;
    }

    const agentObj = resolvedAgentId
      ? store.agents.find((a) => a.id === resolvedAgentId) ?? null
      : null;

    const patterns = IntelligenceCorrelationEngine.detectUnusualPatterns(store, events);
    const risk = IntelligenceCorrelationEngine.calculateContextualRisk(store, {
      subject_type: targetType === 'AGENT' ? 'AGENT' : 'CLUSTER',
      subject_id: targetId,
      subject_name: agentObj?.name || targetId,
      events,
      agent: agentObj,
    });
    const explanation =
      IntelligenceCorrelationEngine.buildDeterministicSuspicionExplanation(
        events,
        patterns,
        risk
      );
    const recommendations =
      IntelligenceCorrelationEngine.generateRecommendedResponses(store, {
        agentId: resolvedAgentId,
        risk,
        patterns,
        events,
      });

    const containsSynthetic = events.some((e) => e.is_synthetic_demo);
    const aiAdvisory = params.use_ai
      ? await AiAdvisoryService.generateAdvisory({
          subject_id: targetId,
          subject_name: agentObj?.name || targetId,
          contextual_risk: risk,
          suspicion_explanation: explanation,
          unusual_patterns: patterns,
          deterministic_recommendations: recommendations,
          contains_synthetic_demo_data: containsSynthetic,
        })
      : createNotRequestedAiEnvelope();

    return {
      found: true,
      target_type: targetType,
      target_id: targetId,
      deterministic_risk: risk,
      deterministic_explanation: explanation,
      deterministic_recommendations: recommendations,
      unusual_patterns: patterns,
      evidence_traceability: {
        event_ids: events.map((e) => e.event_id),
        request_ids: uniqueStrings(events.map((e) => e.request_id)),
        audit_record_ids: uniqueStrings(
          events.map((e) => e.evidence_refs.audit_record_id)
        ),
        proofloop_verification_ids: uniqueStrings(
          events.map((e) => e.evidence_refs.proofloop_verification_id)
        ),
        oracle_evidence_ids: uniqueStrings(
          events.map((e) => e.evidence_refs.oracle_evidence_id)
        ),
        incident_ids: uniqueStrings(events.map((e) => e.evidence_refs.incident_id)),
      },
      contains_synthetic_demo_data: containsSynthetic,
      ai_advisory: aiAdvisory,
    };
  },
};

export type { IntelligenceSeverity, IntelligenceSourceModule };
