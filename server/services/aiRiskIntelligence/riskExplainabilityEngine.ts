import type { TrustFabricStore } from '../../store.ts';
import type {
  ExplainabilityAiStatus,
  RiskExplainabilityRecord,
  UnifiedAgentRiskAssessment,
  UnifiedSignalSourceModule,
} from '../../types.ts';
import {
  AiAdvisoryService,
  DEFAULT_INTELLIGENCE_AI_MODEL,
} from '../intelligence/aiAdvisoryService.ts';
import { UnifiedSecuritySignalCollector } from './unifiedSecuritySignalCollector.ts';

export interface BuildExplanationOptions {
  requestAiAdvisory?: boolean;
  simulatedAiAdvisoryOverride?: {
    status?: ExplainabilityAiStatus;
    narrativeSummary?: string;
    recommendedActionOverrideAttempt?: string;
  };
}

export class RiskExplainabilityEngine {
  /**
   * Builds a deterministic, evidence-backed explainability record for a UnifiedAgentRiskAssessment,
   * answering all 10 mandatory explainability questions and optionally attaching a non-binding AI narrative.
   */
  static async buildExplanation(
    store: TrustFabricStore,
    assessment: UnifiedAgentRiskAssessment,
    options: BuildExplanationOptions = {},
  ): Promise<RiskExplainabilityRecord> {
    const signals = UnifiedSecuritySignalCollector.collectSignals(store, {
      agentId: assessment.agentId,
      includeSynthetic: assessment.syntheticIncluded,
    });

    const targetedResources = Array.from(
      new Set(
        signals
          .map((s) => s.targetResource)
          .filter((r): r is string => Boolean(r)),
      ),
    );
    const detectingModules = Array.from(
      new Set(signals.map((s) => s.sourceModule)),
    ) as UnifiedSignalSourceModule[];

    const activeFactors = assessment.factors.filter((f) => f.factorScore > 0);
    const evidenceIds = Array.from(
      new Set([
        ...assessment.factors.flatMap((f) => f.evidenceReferences),
        ...(assessment.evidenceReferences.auditRecordId
          ? [assessment.evidenceReferences.auditRecordId]
          : []),
        ...(assessment.evidenceReferences.oracleEvidenceId
          ? [assessment.evidenceReferences.oracleEvidenceId]
          : []),
        ...(assessment.evidenceReferences.proofLoopVerificationId
          ? [assessment.evidenceReferences.proofLoopVerificationId]
          : []),
      ]),
    );

    const formulaBreakdown = assessment.factors
      .map(
        (f) =>
          `${f.factorName}(${f.factorScore} * ${f.factorWeight.toFixed(2)} = ${f.weightedContribution.toFixed(2)})`,
      )
      .join(' + ');

    const whatHappened =
      signals.length === 0
        ? `No adverse security telemetry events were recorded for agent ${assessment.agentId} (${assessment.agentName}); assessment reflects authoritative baseline status (${assessment.authoritativeStatus}).`
        : `Observed ${signals.length} normalized security signal(s) for agent ${assessment.agentId} (${assessment.agentName}) across ${detectingModules.length} module(s), with primary risk driven by ${assessment.topContributingFactor} and ${assessment.correlatedCampaignIds.length} correlated campaign(s).`;

    const whichAgentOrActorInvolved = `Agent ${assessment.agentId} (${assessment.agentName}, role=${assessment.agentRole}, status=${assessment.authoritativeStatus}, trust=${assessment.trustLevelPct}%).`;

    const whichResourceTargeted =
      targetedResources.length > 0
        ? `Targeted resource(s): ${targetedResources.join(', ')}.`
        : 'No external or protected resource was targeted in the evaluated window.';

    const whichModulesDetectedActivity =
      detectingModules.length > 0
        ? detectingModules
        : (['DELEGATE_ZERO'] as UnifiedSignalSourceModule[]);

    const whatEvidenceSupportsFinding =
      evidenceIds.length > 0
        ? evidenceIds
        : [`PROOFLOOP_DIGEST:${assessment.evidenceReferences.proofLoopDigest}`];

    const whyConsideredRisky =
      activeFactors.length === 0
        ? `Activity is classified as ${assessment.riskClassification} (${assessment.riskScore}/100) because all 10 risk domains reported zero violations.`
        : `Activity is classified as ${assessment.riskClassification} (${assessment.riskScore}/100) due to non-zero risk contributions in ${activeFactors.length} domain(s): ${activeFactors
            .map((f) => `${f.factorLabel} (score=${f.factorScore}, weighted=+${f.weightedContribution})`)
            .join('; ')}.`;

    const howRiskScoreCalculated = `Calculated via deterministic formula [${assessment.formulaVersion}]: ${assessment.formulaDescription} Breakdown: ${formulaBreakdown} => Total = ${assessment.riskScore}/100 (${assessment.riskClassification}).`;

    const whatIsConfidenceLevel = `Confidence is ${assessment.confidence}/100 with data quality status ${assessment.dataQualityStatus}.`;

    const whatActionRecommended = `Deterministic policy [${store.aiRiskEnforcementPolicy.policyId} v${store.aiRiskEnforcementPolicy.policyVersion}] recommends and mandates ${assessment.deterministicPolicyDecision}.`;

    const whatLimitationsRemain =
      assessment.dataQualityLimitations.length > 0
        ? assessment.dataQualityLimitations
        : [
            'Process-local RAM runtime state unless committed to external snapshot storage.',
            'Heuristic and rule-based detections are deterministic and non-exhaustive.',
          ];

    const humanReadableSummary = [
      `[TRUSTFABRIC NEXUS STAGE 7F EXPLAINABILITY SUMMARY — ${assessment.assessmentId}]`,
      `Agent: ${assessment.agentName} (${assessment.agentId}) | Score: ${assessment.riskScore}/100 (${assessment.riskClassification}) | Confidence: ${assessment.confidence}%`,
      `Deterministic Policy Decision: ${assessment.deterministicPolicyDecision} | Top Factor: ${assessment.topContributingFactor}`,
      `What Happened: ${whatHappened}`,
      `Why Risky: ${whyConsideredRisky}`,
      `Evidence Count: ${whatEvidenceSupportsFinding.length} verifiable reference(s) | Provenance: ${assessment.provenance}`,
    ].join('\n');

    // Non-binding AI Advisory evaluation
    let aiStatus: ExplainabilityAiStatus = 'NOT_REQUESTED';
    let aiModel: string | null = null;
    let aiGeneratedAt: string | null = null;
    let aiNarrative: string | null = null;
    let aiError: string | null = null;
    let contradictionDetected = false;
    let contradictionNote: string | null = null;

    if (options.simulatedAiAdvisoryOverride) {
      aiStatus = options.simulatedAiAdvisoryOverride.status ?? 'GENERATED';
      aiModel = DEFAULT_INTELLIGENCE_AI_MODEL;
      aiGeneratedAt = new Date().toISOString();
      aiNarrative =
        options.simulatedAiAdvisoryOverride.narrativeSummary ??
        'Simulated non-binding AI advisory narrative.';
      const attemptedOverride =
        options.simulatedAiAdvisoryOverride.recommendedActionOverrideAttempt;
      if (
        attemptedOverride &&
        attemptedOverride !== assessment.deterministicPolicyDecision
      ) {
        contradictionDetected = true;
        contradictionNote = `AI advisory suggested '${attemptedOverride}', which contradicts deterministic policy decision '${assessment.deterministicPolicyDecision}'. Deterministic policy decision '${assessment.deterministicPolicyDecision}' remains strictly authoritative.`;
      }
    } else if (options.requestAiAdvisory) {
      const apiKey = (process.env.GEMINI_API_KEY ?? '').trim();
      if (!apiKey) {
        aiStatus = 'UNAVAILABLE_NO_API_KEY';
        aiError =
          'GEMINI_API_KEY is not configured on the backend; deterministic explainability summary is active.';
      } else {
        try {
          const latestAnalysis =
            store.intelligenceAnalyses[store.intelligenceAnalyses.length - 1] ?? null;
          if (latestAnalysis) {
            const mapClassToLevel = (c: string): 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' => {
              if (c === 'CRITICAL') return 'CRITICAL';
              if (c === 'HIGH' || c === 'ELEVATED') return 'HIGH';
              if (c === 'GUARDED') return 'MEDIUM';
              return 'LOW';
            };
            const levelVal = mapClassToLevel(assessment.riskClassification);

            const env = await AiAdvisoryService.generateAdvisory({
              subject_id: assessment.agentId,
              subject_name: assessment.agentName,
              contextual_risk: {
                subject_id: assessment.agentId,
                subject_name: assessment.agentName,
                subject_type: 'AGENT',
                score: assessment.riskScore,
                level: levelVal,
                confidence: assessment.confidence,
                confidence_basis: 'Unified multi-factor risk assessment model',
                decision_authority: 'DETERMINISTIC_ENGINE',
                authoritative_agent_status: null,
                containment_active: false,
                phantomnet_base_score: assessment.riskScore,
                modules_observed: ['PROOFLOOP', 'ORACLE_ZERO', 'PHANTOMNET'],
                factors: [],
                calculated_at: assessment.calculatedAt,
              },
              suspicion_explanation: {
                is_suspicious: assessment.riskScore >= 40,
                suspicion_level: levelVal,
                primary_reason: `Top contributing risk factor: ${assessment.topContributingFactor}`,
                contributing_evidence: assessment.factors.map((f) => f.explanation),
                policy_violations: [],
                modules_corroborating: ['PROOFLOOP', 'ORACLE_ZERO', 'PHANTOMNET'],
                source_origin: 'DETERMINISTIC_RULE_ENGINE',
                decision_authority: 'DETERMINISTIC_ENGINE',
              },
              unusual_patterns: [],
              deterministic_recommendations: assessment.recommendedAction
                ? [
                    {
                      recommendation_id: `REC-${assessment.assessmentId}`,
                      action_code: 'CONTAIN_AGENT',
                      priority: levelVal === 'CRITICAL' ? 'IMMEDIATE' : 'HIGH',
                      target_module: 'PHANTOMNET',
                      target_id: assessment.agentId,
                      title: `Recommended Action: ${assessment.recommendedAction}`,
                      rationale: `Deterministic risk engine recommends ${assessment.recommendedAction} due to risk score ${assessment.riskScore}.`,
                      requires_admin_approval: true,
                      bounded_by_policy: true,
                      auto_execution_permitted: false,
                      suggested_endpoint: '/api/v1/phantomnet/contain',
                      source_origin: 'DETERMINISTIC_RULE_ENGINE',
                      decision_authority: 'DETERMINISTIC_ENGINE',
                    },
                  ]
                : [],
              contains_synthetic_demo_data: assessment.syntheticIncluded,
            });
            if (env.status === 'GENERATED' && env.advisory) {
              aiStatus = 'GENERATED';
              aiModel = env.model;
              aiGeneratedAt = env.generated_at;
              aiNarrative = env.advisory.executive_summary;
            } else if (env.status === 'UNAVAILABLE_NO_API_KEY') {
              aiStatus = 'UNAVAILABLE_NO_API_KEY';
              aiError = env.error_detail;
            } else {
              aiStatus = 'UPSTREAM_ERROR';
              aiError = env.error_detail;
            }
          } else {
            aiStatus = 'UNAVAILABLE_NO_API_KEY';
            aiError = 'No upstream intelligence analysis snapshot queued for LLM advisory.';
          }
        } catch (err) {
          aiStatus = 'UPSTREAM_ERROR';
          aiError = err instanceof Error ? err.message : 'Upstream AI advisory error';
        }
      }
    }

    const record: RiskExplainabilityRecord = {
      explanationId: `EXP-7F-${assessment.assessmentId}`,
      assessmentId: assessment.assessmentId,
      agentId: assessment.agentId,
      agentName: assessment.agentName,
      generatedAt: new Date().toISOString(),
      deterministicScore: assessment.riskScore,
      deterministicClassification: assessment.riskClassification,
      deterministicPolicyDecision: assessment.deterministicPolicyDecision,
      questions: {
        whatHappened,
        whichAgentOrActorInvolved,
        whichResourceTargeted,
        whichModulesDetectedActivity,
        whatEvidenceSupportsFinding,
        whyConsideredRisky,
        howRiskScoreCalculated,
        whatIsConfidenceLevel,
        whatActionRecommended,
        whatLimitationsRemain,
      },
      structuredExplanation: {
        formula: `${assessment.formulaVersion}: ${assessment.formulaDescription}`,
        totalScore: assessment.riskScore,
        classification: assessment.riskClassification,
        confidence: assessment.confidence,
        factors: assessment.factors,
        supportingEvents: signals.slice(-25).map((s) => ({
          eventId: s.eventId,
          sourceModule: s.sourceModule,
          timestamp: s.timestamp,
          observedAction: s.observedAction,
          policyDecision: s.policyDecision,
          severity: s.severity,
          provenance: s.provenance,
          evidenceReferences: s.evidenceReferences,
        })),
        correlatedCampaigns: assessment.correlatedCampaignIds,
        evidenceIds: whatEvidenceSupportsFinding,
        provenance: assessment.provenance,
        syntheticIncluded: assessment.syntheticIncluded,
      },
      humanReadableSummary,
      aiAdvisory: {
        status: aiStatus,
        nonBindingAuthority: 'AI_ADVISORY_NON_BINDING',
        canOverrideDeterministicDecision: false,
        model: aiModel,
        generatedAt: aiGeneratedAt,
        narrativeSummary: aiNarrative,
        errorDetail: aiError,
        contradictionDetected,
        contradictionNote,
      },
    };

    store.aiRiskExplanations.set(assessment.assessmentId, record);
    return record;
  }
}
