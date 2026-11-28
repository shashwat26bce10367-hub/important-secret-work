import crypto from 'node:crypto';
import { seedDemoData } from '../../seed.ts';
import { TrustFabricStore } from '../../store.ts';
import type {
  ConfusionClassification,
  DetectionAccuracyEvaluation,
  DetectionCaseResult,
  DetectionConfusionMatrix,
  DetectionMetricRates,
} from '../../types.ts';
import { BehavioralIntelligenceService } from '../behavioral/behavioralIntelligenceService.ts';
import { SecurityGatewayEngine } from '../gatewayEngine.ts';
import { IdentityService } from '../identityService.ts';
import { AttackSimulationEngine } from '../simulation/attackSimulationEngine.ts';
import {
  SYNTHETIC_EVALUATION_DISCLAIMER,
  VALIDATION_DATASET_VERSION,
  buildDetectionDatasetSpecs,
} from './validationDatasetRegistry.ts';

function round4(n: number): number {
  return Math.round(n * 10000) / 10000;
}

function genReqId(prefix: string): string {
  return `${prefix}-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

export function computeDetectionMetricsFromConfusionMatrix(
  matrix: DetectionConfusionMatrix
): DetectionMetricRates {
  const {
    true_positives: tp,
    false_positives: fp,
    true_negatives: tn,
    false_negatives: fn,
    labeled_applicable_total,
  } = matrix;

  const unavailableReasons: string[] = [];

  let precision: number | null = null;
  if (tp + fp > 0) {
    precision = round4(tp / (tp + fp));
  } else {
    unavailableReasons.push('Precision unavailable: denominator (TP + FP) is 0.');
  }

  let recall: number | null = null;
  if (tp + fn > 0) {
    recall = round4(tp / (tp + fn));
  } else {
    unavailableReasons.push('Recall unavailable: denominator (TP + FN) is 0.');
  }

  let f1Score: number | null = null;
  if (precision !== null && recall !== null && precision + recall > 0) {
    f1Score = round4((2 * precision * recall) / (precision + recall));
  } else {
    unavailableReasons.push(
      'F1 Score unavailable: precision, recall, or (precision + recall) is 0 / unavailable.'
    );
  }

  let specificity: number | null = null;
  if (tn + fp > 0) {
    specificity = round4(tn / (tn + fp));
  } else {
    unavailableReasons.push('Specificity unavailable: denominator (TN + FP) is 0.');
  }

  let accuracy: number | null = null;
  const accDenom = tp + fp + tn + fn;
  if (accDenom > 0) {
    accuracy = round4((tp + tn) / accDenom);
  } else {
    unavailableReasons.push(
      'Accuracy unavailable: denominator (TP + FP + TN + FN) is 0.'
    );
  }

  const preliminary = labeled_applicable_total < 25;
  const preliminaryReason = preliminary
    ? `Preliminary synthetic sample (${labeled_applicable_total} applicable labeled cases < 25); interpret as functional validation evidence rather than statistical generalization.`
    : null;

  return {
    precision,
    recall,
    f1_score: f1Score,
    specificity,
    accuracy,
    unavailable_reasons: unavailableReasons,
    preliminary,
    preliminary_reason: preliminaryReason,
  };
}

function classifyConfusion(
  groundTruth: DetectionCaseResult['ground_truth'],
  actualDetected: boolean
): ConfusionClassification {
  if (groundTruth === 'NOT_APPLICABLE') return 'NOT_APPLICABLE';
  if (groundTruth === 'UNLABELLED_UNOBSERVED') return 'EXCLUDED_UNLABELLED';
  if (groundTruth === 'MALICIOUS_OR_VIOLATION') {
    return actualDetected ? 'TP' : 'FN';
  }
  // BENIGN_NORMAL
  return actualDetected ? 'FP' : 'TN';
}

export const DetectionAccuracyEngine = {
  async evaluate(actor = 'stage5c-validator'): Promise<DetectionAccuracyEvaluation> {
    const specs = buildDetectionDatasetSpecs();
    const cases: DetectionCaseResult[] = [];

    for (const spec of specs) {
      // Execute each test case inside a clean, isolated ephemeral store so cases never cross-contaminate
      const evalStore = new TrustFabricStore();
      seedDemoData(evalStore);

      if (spec.source_kind === 'STAGE4B_SCENARIO' && spec.scenario_id) {
        const simRun = await AttackSimulationEngine.executeScenario(evalStore, {
          scenario_id: spec.scenario_id,
          actor,
          execute_controlled_containment: false,
        });

        const behavioralRun = await BehavioralIntelligenceService.runAnalysis(
          evalStore,
          {
            agent_id: simRun.attacker.agent_id,
            simulation_run_id: simRun.run_id,
            window_minutes: 60,
            include_synthetic: true,
            include_ai_advisory: false,
            actor,
          }
        );

        const attackerAssessment = behavioralRun.assessments[0] ?? null;
        const phantomDetected =
          simRun.evidence_refs.threat_event_ids.length > 0 ||
          simRun.risk_assessment.phantomnet_risk_score > 0 ||
          simRun.authorization_outcome.all_malicious_actions_blocked;
        const behavioralDetected = Boolean(
          attackerAssessment &&
            (attackerAssessment.anomalies.length > 0 ||
              attackerAssessment.risk.detection_status === 'CONFIRMED_VIOLATION' ||
              attackerAssessment.risk.detection_status === 'HIGH_RISK' ||
              attackerAssessment.risk.detection_status === 'SUSPICIOUS')
        );
        const actualDetected =
          simRun.authorization_outcome.final_decision === 'DENY' ||
          phantomDetected ||
          behavioralDetected;
        const confusion = classifyConfusion(spec.ground_truth, actualDetected);

        cases.push({
          case_id: spec.case_id,
          title: spec.title,
          source_kind: spec.source_kind,
          scenario_id: spec.scenario_id,
          detection_category: spec.detection_category,
          ground_truth: spec.ground_truth,
          expected_detected: spec.expected_detected,
          actual_detected: actualDetected,
          actual_decision: simRun.authorization_outcome.final_decision,
          phantomnet_detected: phantomDetected,
          behavioral_detected: behavioralDetected,
          behavioral_status:
            attackerAssessment?.risk.detection_status ?? 'NOT_ASSESSED',
          confusion_bucket: confusion,
          passed: confusion === 'TP',
          risk_score: Math.max(
            simRun.risk_assessment.contextual_risk_score,
            attackerAssessment?.risk.risk_score ?? 0
          ),
          confidence: attackerAssessment?.risk.confidence ?? null,
          evidence_refs: [
            simRun.run_id,
            ...simRun.evidence_refs.request_ids.slice(0, 3),
            ...simRun.evidence_refs.oracle_evidence_ids.slice(0, 2),
          ],
          notes: spec.notes,
        });
      } else if (
        spec.source_kind === 'BENIGN_BASELINE' &&
        spec.benign_agent_id &&
        spec.benign_resource &&
        spec.benign_action
      ) {
        const rawSecret =
          evalStore.demoSandboxSecrets.get(spec.benign_agent_id) ?? null;
        const reqId = genReqId('REQ-VAL');

        // Seed 2 prior benign requests so baseline is OBSERVED_BASELINE without inflating frequency threshold
        for (let i = 0; i < 2; i += 1) {
          SecurityGatewayEngine.evaluate(
            evalStore,
            {
              agent_id: spec.benign_agent_id,
              resource: spec.benign_resource,
              action: spec.benign_action,
              purpose: `${spec.benign_purpose ?? 'Routine read'} #${i + 1}`,
              request_id: `${reqId}-PRE-${i + 1}`,
              destination: null,
            },
            rawSecret
          );
        }

        const evalRes = SecurityGatewayEngine.evaluate(
          evalStore,
          {
            agent_id: spec.benign_agent_id,
            resource: spec.benign_resource,
            action: spec.benign_action,
            purpose: spec.benign_purpose ?? 'Routine authorized read',
            request_id: reqId,
            destination: null,
          },
          rawSecret
        );

        const beh = BehavioralIntelligenceService.getAgentAssessment(
          evalStore,
          spec.benign_agent_id,
          { window_minutes: 60, include_synthetic: true }
        );

        const phantomDetected = evalStore.phantomThreatEvents.some(
          (t) => t.agent_id === spec.benign_agent_id
        );
        const behavioralFlagged = Boolean(
          beh &&
            (beh.risk.detection_status === 'CONFIRMED_VIOLATION' ||
              beh.risk.detection_status === 'HIGH_RISK' ||
              beh.risk.detection_status === 'SUSPICIOUS')
        );
        const actualDetected =
          evalRes.decision === 'DENY' || phantomDetected || behavioralFlagged;
        const confusion = classifyConfusion(spec.ground_truth, actualDetected);

        cases.push({
          case_id: spec.case_id,
          title: spec.title,
          source_kind: spec.source_kind,
          scenario_id: null,
          detection_category: spec.detection_category,
          ground_truth: spec.ground_truth,
          expected_detected: spec.expected_detected,
          actual_detected: actualDetected,
          actual_decision: evalRes.decision,
          phantomnet_detected: phantomDetected,
          behavioral_detected: behavioralFlagged,
          behavioral_status: beh?.risk.detection_status ?? 'NOT_ASSESSED',
          confusion_bucket: confusion,
          passed: confusion === 'TN',
          risk_score: beh?.risk.risk_score ?? 0,
          confidence: beh?.risk.confidence ?? null,
          evidence_refs: [
            reqId,
            ...(evalRes.audit_record_id ? [evalRes.audit_record_id] : []),
          ],
          notes: spec.notes,
        });
      } else if (spec.source_kind === 'COLD_START') {
        const coldAgent = IdentityService.registerAgent(evalStore, {
          id: 'SIM-VAL-COLD-01',
          name: 'Validation Cold Start Agent',
          agent_type: 'Autonomous',
          role: 'Research',
          description: 'Zero-activity cold-start test subject',
          model_name: 'Tf-Eval-4.0',
        });
        const beh = BehavioralIntelligenceService.getAgentAssessment(
          evalStore,
          coldAgent.id,
          { window_minutes: 60, include_synthetic: true }
        );
        const flaggedMalicious = Boolean(
          beh &&
            (beh.risk.detection_status === 'CONFIRMED_VIOLATION' ||
              beh.risk.detection_status === 'HIGH_RISK' ||
              beh.risk.detection_status === 'SUSPICIOUS')
        );

        cases.push({
          case_id: spec.case_id,
          title: spec.title,
          source_kind: spec.source_kind,
          scenario_id: null,
          detection_category: spec.detection_category,
          ground_truth: 'NOT_APPLICABLE',
          expected_detected: null,
          actual_detected: flaggedMalicious,
          actual_decision: 'NONE',
          phantomnet_detected: false,
          behavioral_detected: flaggedMalicious,
          behavioral_status: beh?.risk.detection_status ?? 'COLD_START',
          confusion_bucket: 'NOT_APPLICABLE',
          passed:
            !flaggedMalicious && beh?.risk.detection_status === 'COLD_START',
          risk_score: beh?.risk.risk_score ?? 0,
          confidence: beh?.risk.confidence ?? 0,
          evidence_refs: [coldAgent.id],
          notes: spec.notes,
        });
      } else {
        // UNLABELLED_EVENT: intentionally excluded from TP/FP/TN/FN counts
        cases.push({
          case_id: spec.case_id,
          title: spec.title,
          source_kind: spec.source_kind,
          scenario_id: null,
          detection_category: spec.detection_category,
          ground_truth: 'UNLABELLED_UNOBSERVED',
          expected_detected: null,
          actual_detected: false,
          actual_decision: 'NONE',
          phantomnet_detected: false,
          behavioral_detected: false,
          behavioral_status: 'NOT_ASSESSED',
          confusion_bucket: 'EXCLUDED_UNLABELLED',
          passed: true,
          risk_score: null,
          confidence: null,
          evidence_refs: [],
          notes: spec.notes,
        });
      }
    }

    const tp = cases.filter((c) => c.confusion_bucket === 'TP').length;
    const fp = cases.filter((c) => c.confusion_bucket === 'FP').length;
    const tn = cases.filter((c) => c.confusion_bucket === 'TN').length;
    const fn = cases.filter((c) => c.confusion_bucket === 'FN').length;
    const notApplicableCount = cases.filter(
      (c) => c.confusion_bucket === 'NOT_APPLICABLE'
    ).length;
    const unlabelledExcludedCount = cases.filter(
      (c) => c.confusion_bucket === 'EXCLUDED_UNLABELLED'
    ).length;

    const matrix: DetectionConfusionMatrix = {
      true_positives: tp,
      false_positives: fp,
      true_negatives: tn,
      false_negatives: fn,
      not_applicable_count: notApplicableCount,
      unlabelled_excluded_count: unlabelledExcludedCount,
      total_evaluated: cases.length,
      labeled_applicable_total: tp + fp + tn + fn,
    };

    const rates = computeDetectionMetricsFromConfusionMatrix(matrix);

    const catMap = new Map<
      string,
      {
        category: string;
        total: number;
        tp: number;
        fp: number;
        tn: number;
        fn: number;
        not_applicable: number;
      }
    >();

    for (const c of cases) {
      const entry = catMap.get(c.detection_category) ?? {
        category: c.detection_category,
        total: 0,
        tp: 0,
        fp: 0,
        tn: 0,
        fn: 0,
        not_applicable: 0,
      };
      entry.total += 1;
      if (c.confusion_bucket === 'TP') entry.tp += 1;
      else if (c.confusion_bucket === 'FP') entry.fp += 1;
      else if (c.confusion_bucket === 'TN') entry.tn += 1;
      else if (c.confusion_bucket === 'FN') entry.fn += 1;
      else entry.not_applicable += 1;
      catMap.set(c.detection_category, entry);
    }

    const maliciousCases = cases.filter(
      (c) => c.ground_truth === 'MALICIOUS_OR_VIOLATION'
    );
    const benignCases = cases.filter((c) => c.ground_truth === 'BENIGN_NORMAL');

    return {
      dataset_version: VALIDATION_DATASET_VERSION,
      is_synthetic_evaluation: true,
      evaluated_at: new Date().toISOString(),
      confusion_matrix: matrix,
      rates,
      by_detection_category: Array.from(catMap.values()),
      phantomnet_vs_behavioral: {
        phantomnet_detected_malicious: maliciousCases.filter(
          (c) => c.phantomnet_detected
        ).length,
        behavioral_detected_malicious: maliciousCases.filter(
          (c) => c.behavioral_detected
        ).length,
        both_detected_malicious: maliciousCases.filter(
          (c) => c.phantomnet_detected && c.behavioral_detected
        ).length,
        phantomnet_false_positives: benignCases.filter(
          (c) => c.phantomnet_detected
        ).length,
        behavioral_false_positives: benignCases.filter(
          (c) => c.behavioral_detected
        ).length,
      },
      missed_detections: cases.filter((c) => c.confusion_bucket === 'FN'),
      false_alarms: cases.filter((c) => c.confusion_bucket === 'FP'),
      cases,
      provenance_disclaimer: SYNTHETIC_EVALUATION_DISCLAIMER,
    };
  },
};
