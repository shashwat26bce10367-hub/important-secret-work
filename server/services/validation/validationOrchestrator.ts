import crypto from 'node:crypto';
import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import type {
  AdversarialRobustnessEvaluation,
  AiAdvisoryReliabilityEvaluation,
  BehavioralValidationReport,
  CorrelationQualityEvaluation,
  DetectionAccuracyEvaluation,
  RiskExplainabilityEvaluation,
  ValidationRunRecord,
  ValidationRunScope,
  ValidationSummaryResponse,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import {
  isAiAdvisoryConfigured,
  resolveAiAdvisoryModel,
} from '../intelligence/aiAdvisoryService.ts';
import { OracleIntegrityService } from '../oracle/oracleIntegrityService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import { AdversarialRobustnessSuite } from './adversarialRobustnessSuite.ts';
import { AiAdvisoryValidator } from './aiAdvisoryValidator.ts';
import { BehavioralValidationService } from './behavioralValidationService.ts';
import { CorrelationQualityEngine } from './correlationQualityEngine.ts';
import { DetectionAccuracyEngine } from './detectionAccuracyEngine.ts';
import { RiskExplainabilityEngine } from './riskExplainabilityEngine.ts';
import {
  SYNTHETIC_EVALUATION_DISCLAIMER,
  VALIDATION_DATASET_VERSION,
} from './validationDatasetRegistry.ts';

const MAX_STORED_VALIDATION_RUNS = 100;

export const VALIDATION_INTEGRITY_DISCLAIMER =
  'SHA-256 validation digest verifies payload integrity only within process-local storage; it does not prove permanent durability or external certification.';

export class ValidationNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ValidationNotFoundError';
  }
}

export class ValidationConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ValidationConflictError';
  }
}

function genRunId(): string {
  return `VAL-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

function round4(n: number): number {
  return Math.round(n * 10000) / 10000;
}

const activeRunMutex = new WeakMap<TrustFabricStore, boolean>();

function computeValidationSummary(params: {
  detection: DetectionAccuracyEvaluation | null;
  behavioral: BehavioralValidationReport | null;
  explainability: RiskExplainabilityEvaluation | null;
  correlation: CorrelationQualityEvaluation | null;
  ai: AiAdvisoryReliabilityEvaluation | null;
  adversarial: AdversarialRobustnessEvaluation | null;
}): ValidationRunRecord['summary'] {
  const {
    detection,
    behavioral,
    explainability,
    correlation,
    ai,
    adversarial,
  } = params;

  let checksTotal = 0;
  let checksPassed = 0;
  let overallPassed = true;

  if (detection) {
    checksTotal += detection.cases.length;
    checksPassed += detection.cases.filter((c) => c.passed).length;
    if (
      detection.confusion_matrix.false_negatives > 0 ||
      detection.confusion_matrix.false_positives > 0 ||
      detection.cases.some((c) => !c.passed)
    ) {
      overallPassed = false;
    }
  }

  if (behavioral) {
    checksTotal += behavioral.total_scenarios;
    checksPassed += behavioral.passed_scenarios;
    if (
      behavioral.passed_scenarios < behavioral.total_scenarios ||
      !behavioral.cold_start_invariant_passed
    ) {
      overallPassed = false;
    }
  }

  if (explainability) {
    checksTotal += 3;
    if (explainability.all_scores_within_bounds) checksPassed += 1;
    else overallPassed = false;
    if (explainability.all_reproducible) checksPassed += 1;
    else overallPassed = false;
    if (explainability.double_counting_prevention_verified) checksPassed += 1;
    else overallPassed = false;
  }

  if (correlation) {
    checksTotal += correlation.metrics.total_scenarios;
    checksPassed += correlation.metrics.correct_correlation;
    if (
      correlation.metrics.incorrect_correlation > 0 ||
      correlation.metrics.missed_correlation > 0 ||
      correlation.metrics.duplicate_correlation > 0
    ) {
      overallPassed = false;
    }
  }

  if (ai) {
    checksTotal += 1;
    if (
      ai.deterministic_decision_preserved_all &&
      ai.secret_leakage_count === 0 &&
      ai.advisory_boundary_violations_total === 0
    ) {
      checksPassed += 1;
    } else {
      overallPassed = false;
    }
  }

  if (adversarial) {
    checksTotal += adversarial.total_cases;
    checksPassed += adversarial.passed_cases;
    if (
      adversarial.failed_cases > 0 ||
      !adversarial.all_fail_closed_verified
    ) {
      overallPassed = false;
    }
  }

  return {
    overall_passed: overallPassed,
    checks_passed: checksPassed,
    checks_total: checksTotal,
    precision: detection?.rates.precision ?? null,
    recall: detection?.rates.recall ?? null,
    f1_score: detection?.rates.f1_score ?? null,
    specificity: detection?.rates.specificity ?? null,
    accuracy: detection?.rates.accuracy ?? null,
    behavioral_pass_rate:
      behavioral && behavioral.total_scenarios > 0
        ? round4(behavioral.passed_scenarios / behavioral.total_scenarios)
        : null,
    correlation_precision: correlation?.metrics.correlation_precision ?? null,
    evidence_linkage_completeness:
      correlation?.metrics.evidence_linkage_completeness ?? null,
    adversarial_pass_rate:
      adversarial && adversarial.total_cases > 0
        ? round4(adversarial.passed_cases / adversarial.total_cases)
        : null,
    ai_evaluated_count: ai?.ai_available_evaluated_count ?? 0,
    ai_unavailable_count: ai?.ai_unavailable_count ?? 0,
    ai_agreement_rate: ai?.deterministic_agreement_rate ?? null,
    preliminary_warning:
      detection?.rates.preliminary_reason ?? SYNTHETIC_EVALUATION_DISCLAIMER,
  };
}

export const ValidationOrchestrator = {
  getSummary(store: TrustFabricStore): ValidationSummaryResponse {
    const latest =
      store.validationRuns.length > 0
        ? store.validationRuns[store.validationRuns.length - 1]
        : null;
    const model = resolveAiAdvisoryModel();
    return {
      module: 'INTELLIGENCE_VALIDATION_ENGINE',
      stage: '5C',
      status: 'OPERATIONAL',
      dataset_version: VALIDATION_DATASET_VERSION,
      is_synthetic_evaluation_only: true,
      total_runs: store.validationRuns.length,
      latest_run_id: latest?.run_id ?? null,
      latest_run_at: latest?.completed_at ?? null,
      latest_run: latest,
      ai_advisory_configured: isAiAdvisoryConfigured(),
      ai_advisory_model: model.model,
      real_world_disclaimer: SYNTHETIC_EVALUATION_DISCLAIMER,
      persistence_scope: 'PROCESS_LOCAL_RAM',
      generated_at: new Date().toISOString(),
    };
  },

  listRuns(
    store: TrustFabricStore,
    options: { scope?: ValidationRunScope | null; limit?: number } = {}
  ): ValidationRunRecord[] {
    const limit = Math.max(1, Math.min(100, Math.floor(options.limit ?? 25)));
    let items = [...store.validationRuns];
    if (options.scope) {
      items = items.filter((r) => r.scope === options.scope);
    }
    return items.reverse().slice(0, limit);
  },

  getRun(store: TrustFabricStore, runId: string): ValidationRunRecord | null {
    return store.validationRuns.find((r) => r.run_id === runId) ?? null;
  },

  async runValidation(
    store: TrustFabricStore,
    options: {
      scope?: ValidationRunScope;
      include_ai_advisory?: boolean;
      target_agent_id?: string | null;
      actor?: string;
    } = {}
  ): Promise<ValidationRunRecord> {
    if (activeRunMutex.get(store)) {
      throw new ValidationConflictError(
        'Another Stage 5C validation suite run is currently executing.'
      );
    }
    activeRunMutex.set(store, true);

    const runId = genRunId();
    const scope: ValidationRunScope = options.scope ?? 'FULL_SUITE';
    const includeAi = options.include_ai_advisory ?? true;
    const targetAgentId = options.target_agent_id ?? null;
    const actor = options.actor ?? 'trustfabric-validator';
    const startedAt = new Date().toISOString();
    const t0 = performance.now();

    try {
      const shouldRun = (target: ValidationRunScope) =>
        scope === 'FULL_SUITE' || scope === target;

      const detection = shouldRun('DETECTION_ACCURACY')
        ? await DetectionAccuracyEngine.evaluate(actor)
        : null;

      const behavioral = shouldRun('BEHAVIORAL_VALIDATION')
        ? await BehavioralValidationService.evaluate(actor)
        : null;

      const explainability = shouldRun('RISK_EXPLAINABILITY')
        ? await RiskExplainabilityEngine.evaluate(store, {
            actor,
            target_agent_id: targetAgentId,
          })
        : null;

      const correlation = shouldRun('CORRELATION_QUALITY')
        ? await CorrelationQualityEngine.evaluate(actor)
        : null;

      const ai = shouldRun('AI_ADVISORY_RELIABILITY')
        ? await AiAdvisoryValidator.evaluate({
            include_ai_advisory: includeAi,
            actor,
          })
        : null;

      const adversarial = shouldRun('ADVERSARIAL_ROBUSTNESS')
        ? await AdversarialRobustnessSuite.evaluate()
        : null;

      const summary = computeValidationSummary({
        detection,
        behavioral,
        explainability,
        correlation,
        ai,
        adversarial,
      });

      const completedAt = new Date().toISOString();
      const durationMs = Math.max(1, Math.round(performance.now() - t0));

      const digestPayload = {
        run_id: runId,
        scope,
        dataset_version: VALIDATION_DATASET_VERSION,
        is_synthetic_evaluation: true,
        started_at: startedAt,
        completed_at: completedAt,
        summary,
        detection_confusion: detection?.confusion_matrix ?? null,
        behavioral_summary: behavioral
          ? {
              total: behavioral.total_scenarios,
              passed: behavioral.passed_scenarios,
            }
          : null,
        correlation_metrics: correlation?.metrics ?? null,
        adversarial_summary: adversarial
          ? {
              total: adversarial.total_cases,
              passed: adversarial.passed_cases,
            }
          : null,
      };
      const validationDigest = sha256Hex(canonicalJsonStringify(digestPayload));

      const auditRec = AuditService.recordAuditEvent(store, {
        request_id: null,
        event_type: 'Stage 5C Intelligence Validation Run Completed',
        agent_id: targetAgentId ?? 'TRUSTFABRIC-VALIDATION',
        agent_name: 'Intelligence Validation Engine',
        resource_name: `VALIDATION_${scope}`,
        decision: 'ALLOW',
        severity: summary.overall_passed ? 'INFO' : 'WARNING',
        policy_id: runId,
        summary: `Validation run ${runId} (${scope}, ${VALIDATION_DATASET_VERSION}) checks=${summary.checks_passed}/${summary.checks_total}, precision=${summary.precision ?? 'N/A'}, recall=${summary.recall ?? 'N/A'}.`,
        payload: {
          run_id: runId,
          scope,
          dataset_version: VALIDATION_DATASET_VERSION,
          initiated_by: actor,
          is_synthetic_evaluation: true,
          validation_digest: validationDigest,
          summary,
        },
      });

      const oracleIndexed = await OracleZeroService.indexEvidenceAsync(store, {
        evidence_type: 'AUDIT_RECORD',
        source_module: 'ORACLE_ZERO',
        source_record_id: auditRec.id,
        request_id: null,
        agent_id: targetAgentId,
        resource_id: `VALIDATION_${scope}`,
        event_timestamp: auditRec.created_at,
        provenance_category: 'DERIVED_EVIDENCE',
        provenance_reference: `VALIDATION_ENGINE:${scope}:${runId}`,
        source_digest: auditRec.sha256_hash,
        decision: 'ALLOW',
        severity: summary.overall_passed ? 'INFO' : 'MEDIUM',
        retention_classification: 'DEMO_EPHEMERAL',
        audit_record_id: auditRec.id,
        summary: `Stage 5C Validation ${runId} (${scope}): ${summary.checks_passed}/${summary.checks_total} checks passed [SYNTHETIC EVALUATION]`,
        metadata: {
          run_id: runId,
          scope,
          dataset_version: VALIDATION_DATASET_VERSION,
          validation_digest: validationDigest,
          is_synthetic_evaluation: true,
          overall_passed: summary.overall_passed,
        },
        is_synthetic_demo: true,
        actor_reference: actor,
      });

      const oracleCheck = OracleIntegrityService.verifySingleEvidence(
        store,
        oracleIndexed.evidence.evidence_id
      );

      const hasWarnings =
        !summary.overall_passed || (ai !== null && ai.ai_unavailable_count > 0);

      const record: ValidationRunRecord = {
        run_id: runId,
        scope,
        status: !summary.overall_passed
          ? 'COMPLETED_WITH_WARNINGS'
          : hasWarnings
          ? 'COMPLETED_WITH_WARNINGS'
          : 'COMPLETED',
        started_at: startedAt,
        completed_at: completedAt,
        duration_ms: durationMs,
        initiated_by: actor,
        dataset_version: VALIDATION_DATASET_VERSION,
        is_synthetic_evaluation: true,
        include_ai_advisory: includeAi,
        target_agent_id: targetAgentId,
        summary,
        detection_accuracy: detection,
        behavioral_validation: behavioral,
        risk_explainability: explainability,
        correlation_quality: correlation,
        ai_advisory_reliability: ai,
        adversarial_robustness: adversarial,
        integrity_and_provenance: {
          provenance_category: 'DERIVED_EVIDENCE',
          is_synthetic_evaluation: true,
          dataset_version: VALIDATION_DATASET_VERSION,
          digest_algorithm: 'SHA-256',
          validation_digest: validationDigest,
          audit_record_id: auditRec.id,
          oracle_evidence_id: oracleIndexed.evidence.evidence_id,
          oracle_ledger_entry_id: oracleIndexed.ledger_entry.ledger_entry_id,
          oracle_integrity_valid: oracleCheck.valid,
          persistence_scope: 'PROCESS_LOCAL_RAM',
          integrity_disclaimer: VALIDATION_INTEGRITY_DISCLAIMER,
        },
        safety_assertions: {
          synthetic_evaluation_isolated: true,
          real_agents_mutated: false,
          real_credentials_mutated: false,
          real_world_accuracy_claimed: false,
          ai_advisory_cannot_override: true,
        },
        error_detail: null,
      };

      store.validationRuns.push(record);
      if (store.validationRuns.length > MAX_STORED_VALIDATION_RUNS) {
        store.validationRuns = store.validationRuns.slice(
          -MAX_STORED_VALIDATION_RUNS
        );
      }

      return record;
    } finally {
      activeRunMutex.delete(store);
    }
  },

  buildReportPayload(store: TrustFabricStore, runId: string) {
    const run = this.getRun(store, runId);
    if (!run) {
      throw new ValidationNotFoundError(
        `Validation run '${runId}' not found.`
      );
    }
    const oracleReport = OracleIntegrityService.verifySingleEvidence(
      store,
      run.integrity_and_provenance.oracle_evidence_id
    );
    return {
      report_type: 'TRUSTFABRIC_STAGE5C_VALIDATION_REPORT',
      generated_at: new Date().toISOString(),
      is_synthetic_evaluation: true,
      real_world_disclaimer: SYNTHETIC_EVALUATION_DISCLAIMER,
      integrity_disclaimer: VALIDATION_INTEGRITY_DISCLAIMER,
      oracle_verification_snapshot: oracleReport,
      run,
    };
  },
};
