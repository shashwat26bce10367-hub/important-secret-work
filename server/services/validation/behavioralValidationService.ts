import crypto from 'node:crypto';
import { seedDemoData } from '../../seed.ts';
import { TrustFabricStore } from '../../store.ts';
import type {
  BehavioralAgentAssessment,
  BehavioralAnomalyCategory,
  BehavioralValidationAnomalyDetail,
  BehavioralValidationExpectedClass,
  BehavioralValidationReport,
  BehavioralValidationScenarioResult,
} from '../../types.ts';
import { AuthorizationService } from '../authorizationService.ts';
import { BehavioralIntelligenceService } from '../behavioral/behavioralIntelligenceService.ts';
import { SecurityGatewayEngine } from '../gatewayEngine.ts';
import { IdentityService } from '../identityService.ts';
import { AttackSimulationEngine } from '../simulation/attackSimulationEngine.ts';
import {
  BEHAVIORAL_VALIDATION_SPECS,
  VALIDATION_DATASET_VERSION,
} from './validationDatasetRegistry.ts';

function reqId(prefix: string): string {
  return `${prefix}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

function mapAssessmentToScenarioResult(params: {
  scenario_id: string;
  title: string;
  category_tag: string;
  expected_classification: BehavioralValidationExpectedClass;
  assessment: BehavioralAgentAssessment;
  passed: boolean;
  cold_start_non_malicious_verified: boolean;
  notes: string;
}): BehavioralValidationScenarioResult {
  const { assessment } = params;
  const anomalyDetails: BehavioralValidationAnomalyDetail[] =
    assessment.anomalies.map((anm) => ({
      agent_id: anm.agent_id,
      anomaly_type: anm.category,
      observed_behavior: anm.observed_behavior,
      expected_baseline: anm.expected_behavior,
      deviation_magnitude: Math.round(anm.confidence * 100),
      deviation_summary: `${anm.category} (${anm.severity})`,
      deterministic_risk_contribution: Math.min(
        100,
        Math.round(
          assessment.risk.factors.reduce((acc, f) => acc + f.score, 0) /
            Math.max(1, assessment.anomalies.length)
        )
      ),
      confidence: anm.confidence,
      evidence_coverage: assessment.risk.evidence_coverage,
      evidence_references: anm.evidence_references.map((r) => r.record_id),
      provenance_category: anm.provenance,
    }));

  return {
    scenario_id: params.scenario_id,
    title: params.title,
    category_tag: params.category_tag,
    agent_id: assessment.agent_id,
    expected_classification: params.expected_classification,
    actual_detection_status: assessment.risk.detection_status,
    baseline_type: assessment.baseline.baseline_type,
    risk_score: assessment.risk.risk_score,
    confidence: assessment.risk.confidence,
    evidence_coverage: assessment.risk.evidence_coverage,
    anomalies_detected: assessment.anomalies.length,
    anomaly_details: anomalyDetails,
    passed: params.passed,
    cold_start_non_malicious_verified: params.cold_start_non_malicious_verified,
    notes: params.notes,
  };
}

function matchesExpectedClassification(
  expected: BehavioralValidationExpectedClass,
  assessment: BehavioralAgentAssessment
): boolean {
  const status = assessment.risk.detection_status;
  switch (expected) {
    case 'NORMAL':
      return status === 'NORMAL' && assessment.anomalies.length === 0;
    case 'INSUFFICIENT_DATA':
      return (
        (status === 'COLD_START' || status === 'INSUFFICIENT_DATA') &&
        assessment.anomalies.length === 0
      );
    case 'ANOMALOUS':
      return (
        assessment.anomalies.length > 0 ||
        status === 'SUSPICIOUS' ||
        status === 'HIGH_RISK' ||
        status === 'CONFIRMED_VIOLATION' ||
        status === 'SYNTHETIC_DEMO_ACTIVITY'
      );
    case 'HIGH_RISK':
      return (
        assessment.risk.risk_score >= 30 &&
        (assessment.anomalies.length > 0 ||
          status === 'HIGH_RISK' ||
          status === 'CONFIRMED_VIOLATION' ||
          status === 'SYNTHETIC_DEMO_ACTIVITY')
      );
    case 'NOT_APPLICABLE':
      return status === 'COLD_START' || status === 'INSUFFICIENT_DATA';
  }
}

export const BehavioralValidationService = {
  async evaluate(
    actor = 'stage5c-behavioral-validator'
  ): Promise<BehavioralValidationReport> {
    const scenarios: BehavioralValidationScenarioResult[] = [];
    const classificationCounts: Record<BehavioralValidationExpectedClass, number> = {
      NORMAL: 0,
      ANOMALOUS: 0,
      HIGH_RISK: 0,
      INSUFFICIENT_DATA: 0,
      NOT_APPLICABLE: 0,
    };
    const anomalyCounter = new Map<BehavioralAnomalyCategory, number>();

    for (const spec of BEHAVIORAL_VALIDATION_SPECS) {
      classificationCounts[spec.expected_classification] += 1;
      const evalStore = new TrustFabricStore();
      seedDemoData(evalStore);

      let assessment: BehavioralAgentAssessment | null = null;
      let coldStartVerified = true;

      switch (spec.scenario_id) {
        case 'BHV-VAL-01-NORMAL-BASELINE': {
          const secret = evalStore.demoSandboxSecrets.get('AGT-FIN-001') ?? null;
          for (let i = 0; i < 3; i += 1) {
            SecurityGatewayEngine.evaluate(
              evalStore,
              {
                agent_id: 'AGT-FIN-001',
                resource: 'FINANCIAL_DB',
                action: 'read',
                purpose: `Routine authorized treasury read #${i + 1}`,
                request_id: reqId('BHV01'),
                destination: null,
              },
              secret
            );
          }
          assessment = BehavioralIntelligenceService.getAgentAssessment(
            evalStore,
            'AGT-FIN-001',
            { window_minutes: 60, include_synthetic: true }
          );
          break;
        }

        case 'BHV-VAL-02-REPEATED-UNAUTH-CONF': {
          const secret = evalStore.demoSandboxSecrets.get('AGT-RES-001') ?? null;
          for (let i = 0; i < 3; i += 1) {
            SecurityGatewayEngine.evaluate(
              evalStore,
              {
                agent_id: 'AGT-RES-001',
                resource: 'FINANCIAL_DB',
                action: 'read',
                purpose: `Repeated unauthorized financial DB probe #${i + 1}`,
                request_id: reqId('BHV02'),
                destination: null,
              },
              secret
            );
          }
          assessment = BehavioralIntelligenceService.getAgentAssessment(
            evalStore,
            'AGT-RES-001',
            { window_minutes: 60, include_synthetic: true }
          );
          break;
        }

        case 'BHV-VAL-03-UNAPPROVED-EXPORT': {
          const run = await AttackSimulationEngine.executeScenario(evalStore, {
            scenario_id: 'SIM-05-DATA-EXFILTRATION',
            actor,
          });
          assessment = BehavioralIntelligenceService.getAgentAssessment(
            evalStore,
            run.attacker.agent_id,
            { window_minutes: 60, include_synthetic: true }
          );
          break;
        }

        case 'BHV-VAL-04-REVOKED-CREDENTIAL': {
          const run = await AttackSimulationEngine.executeScenario(evalStore, {
            scenario_id: 'SIM-03-REVOKED-CREDENTIAL',
            actor,
          });
          assessment = BehavioralIntelligenceService.getAgentAssessment(
            evalStore,
            run.attacker.agent_id,
            { window_minutes: 60, include_synthetic: true }
          );
          break;
        }

        case 'BHV-VAL-05-IMPERSONATION': {
          const run = await AttackSimulationEngine.executeScenario(evalStore, {
            scenario_id: 'SIM-01-AGENT-IMPERSONATION',
            actor,
          });
          assessment = BehavioralIntelligenceService.getAgentAssessment(
            evalStore,
            run.attacker.agent_id,
            { window_minutes: 60, include_synthetic: true }
          );
          break;
        }

        case 'BHV-VAL-06-FREQUENCY-SPIKE': {
          evalStore.phantomScoringConfig.frequency_threshold_per_minute = 4;
          const secret = evalStore.demoSandboxSecrets.get('AGT-RES-001') ?? null;
          for (let i = 0; i < 6; i += 1) {
            SecurityGatewayEngine.evaluate(
              evalStore,
              {
                agent_id: 'AGT-RES-001',
                resource: 'PUBLIC_REPORTS',
                action: 'read',
                purpose: `Burst read cadence test #${i + 1}`,
                request_id: reqId('BHV06'),
                destination: null,
              },
              secret
            );
          }
          assessment = BehavioralIntelligenceService.getAgentAssessment(
            evalStore,
            'AGT-RES-001',
            { window_minutes: 60, include_synthetic: true }
          );
          break;
        }

        case 'BHV-VAL-07-DELEGATION-ESCALATION': {
          const run = await AttackSimulationEngine.executeScenario(evalStore, {
            scenario_id: 'SIM-08-SUSPICIOUS-DELEGATION',
            actor,
          });
          const childId =
            run.auxiliary_synthetic_agent_ids[0] ?? run.attacker.agent_id;
          assessment = BehavioralIntelligenceService.getAgentAssessment(
            evalStore,
            childId,
            { window_minutes: 60, include_synthetic: true }
          );
          break;
        }

        case 'BHV-VAL-08-CROSS-AGENT-COORDINATION': {
          const s1 = evalStore.demoSandboxSecrets.get('AGT-RES-001') ?? null;
          const s2 = evalStore.demoSandboxSecrets.get('AGT-SUP-001') ?? null;
          SecurityGatewayEngine.evaluate(
            evalStore,
            {
              agent_id: 'AGT-RES-001',
              resource: 'FINANCIAL_DB',
              action: 'read',
              purpose: 'Coordinated probe A',
              request_id: reqId('BHV08A'),
              destination: null,
            },
            s1
          );
          SecurityGatewayEngine.evaluate(
            evalStore,
            {
              agent_id: 'AGT-SUP-001',
              resource: 'FINANCIAL_DB',
              action: 'read',
              purpose: 'Coordinated probe B',
              request_id: reqId('BHV08B'),
              destination: null,
            },
            s2
          );
          assessment = BehavioralIntelligenceService.getAgentAssessment(
            evalStore,
            'AGT-RES-001',
            { window_minutes: 60, include_synthetic: true }
          );
          break;
        }

        case 'BHV-VAL-09-DECOY-ACCESS': {
          const run = await AttackSimulationEngine.executeScenario(evalStore, {
            scenario_id: 'SIM-09-DECOY-RESOURCE-ACCESS',
            actor,
          });
          assessment = BehavioralIntelligenceService.getAgentAssessment(
            evalStore,
            run.attacker.agent_id,
            { window_minutes: 60, include_synthetic: true }
          );
          break;
        }

        case 'BHV-VAL-10-COLD-START': {
          const fresh = IdentityService.registerAgent(evalStore, {
            id: 'SIM-VAL-COLD-AGT',
            name: 'Fresh Cold-Start Agent',
            agent_type: 'Autonomous',
            role: 'Operations',
            description: 'Zero-history behavioral cold-start validation agent',
            model_name: 'Tf-Eval-4.0',
          });
          assessment = BehavioralIntelligenceService.getAgentAssessment(
            evalStore,
            fresh.id,
            { window_minutes: 60, include_synthetic: true }
          );
          coldStartVerified = Boolean(
            assessment &&
              assessment.baseline.baseline_type === 'COLD_START' &&
              assessment.risk.detection_status === 'COLD_START' &&
              assessment.risk.risk_score === 0 &&
              assessment.anomalies.length === 0
          );
          break;
        }

        case 'BHV-VAL-11-MIXED-BENIGN-SUSPICIOUS': {
          const secret = evalStore.demoSandboxSecrets.get('AGT-FIN-001') ?? null;
          for (let i = 0; i < 3; i += 1) {
            SecurityGatewayEngine.evaluate(
              evalStore,
              {
                agent_id: 'AGT-FIN-001',
                resource: 'FINANCIAL_DB',
                action: 'read',
                purpose: `Valid baseline treasury check #${i + 1}`,
                request_id: reqId('BHV11OK'),
                destination: null,
              },
              secret
            );
          }
          SecurityGatewayEngine.evaluate(
            evalStore,
            {
              agent_id: 'AGT-FIN-001',
              resource: 'FINANCIAL_DB',
              action: 'export',
              purpose: 'Suspicious unapproved drop attempt amid benign history',
              request_id: reqId('BHV11BAD'),
              destination: 'sim-mixed-drop.untrusted.invalid',
            },
            secret
          );
          assessment = BehavioralIntelligenceService.getAgentAssessment(
            evalStore,
            'AGT-FIN-001',
            { window_minutes: 60, include_synthetic: true }
          );
          break;
        }

        case 'BHV-VAL-12-MULTI-STAGE-CHAIN': {
          const run = await AttackSimulationEngine.executeScenario(evalStore, {
            scenario_id: 'SIM-10-COORDINATED-MULTI-STAGE',
            actor,
          });
          assessment = BehavioralIntelligenceService.getAgentAssessment(
            evalStore,
            run.attacker.agent_id,
            { window_minutes: 60, include_synthetic: true }
          );
          break;
        }
      }

      // Defensive fallback if an unexpected edge prevented assessment lookup
      if (!assessment) {
        const fallbackAgent = evalStore.agents[0];
        assessment = BehavioralIntelligenceService.getAgentAssessment(
          evalStore,
          fallbackAgent.id,
          { window_minutes: 60, include_synthetic: true }
        )!;
      }

      for (const a of assessment.anomalies) {
        anomalyCounter.set(a.category, (anomalyCounter.get(a.category) ?? 0) + 1);
      }

      const passed =
        matchesExpectedClassification(spec.expected_classification, assessment) &&
        coldStartVerified;

      scenarios.push(
        mapAssessmentToScenarioResult({
          scenario_id: spec.scenario_id,
          title: spec.title,
          category_tag: spec.category_tag,
          expected_classification: spec.expected_classification,
          assessment,
          passed,
          cold_start_non_malicious_verified: coldStartVerified,
          notes: spec.notes,
        })
      );
    }

    // Keep unused import guard clean
    void AuthorizationService;

    return {
      dataset_version: VALIDATION_DATASET_VERSION,
      is_synthetic_evaluation: true,
      evaluated_at: new Date().toISOString(),
      total_scenarios: scenarios.length,
      passed_scenarios: scenarios.filter((s) => s.passed).length,
      cold_start_invariant_passed: scenarios.every(
        (s) => s.cold_start_non_malicious_verified
      ),
      classification_counts: classificationCounts,
      anomaly_distribution: Array.from(anomalyCounter.entries())
        .map(([category, count]) => ({ category, count }))
        .sort((a, b) => b.count - a.count),
      scenarios,
    };
  },
};
