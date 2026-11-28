import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import { createSecurityApiApp } from '../server/app.ts';
import {
  clearOperatorRoleOverridesForTests,
  setFirebaseTokenVerifierForTests,
} from '../server/security/auth.ts';
import {
  setGoogleGenAiClientFactoryForTests,
  setIntelligenceAiGeneratorForTests,
} from '../server/services/intelligence/aiAdvisoryService.ts';
import { OracleIntegrityService } from '../server/services/oracle/oracleIntegrityService.ts';
import { AdversarialRobustnessSuite } from '../server/services/validation/adversarialRobustnessSuite.ts';
import {
  AiAdvisoryValidator,
  evaluateAiAdvisoryEnvelope,
} from '../server/services/validation/aiAdvisoryValidator.ts';
import { BehavioralValidationService } from '../server/services/validation/behavioralValidationService.ts';
import { CorrelationQualityEngine } from '../server/services/validation/correlationQualityEngine.ts';
import {
  DetectionAccuracyEngine,
  computeDetectionMetricsFromConfusionMatrix,
} from '../server/services/validation/detectionAccuracyEngine.ts';
import { RiskExplainabilityEngine } from '../server/services/validation/riskExplainabilityEngine.ts';
import { ValidationOrchestrator } from '../server/services/validation/validationOrchestrator.ts';
import { TrustFabricStore } from '../server/store.ts';
import type { AiAdvisoryEnvelope } from '../server/types.ts';

const TOKENS: Record<
  string,
  {
    uid: string;
    email: string;
    email_verified: boolean;
    role?: string;
    name: string;
  }
> = {
  'tok-viewer': {
    uid: 'uid-viewer-5c',
    email: 'viewer5c@trustfabric.local',
    email_verified: true,
    role: 'VIEWER',
    name: 'Viewer Operator',
  },
  'tok-auditor': {
    uid: 'uid-auditor-5c',
    email: 'auditor5c@trustfabric.local',
    email_verified: true,
    role: 'AUDITOR',
    name: 'Auditor Operator',
  },
  'tok-analyst': {
    uid: 'uid-analyst-5c',
    email: 'analyst5c@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ANALYST',
    name: 'Security Analyst',
  },
  'tok-secadmin': {
    uid: 'uid-secadmin-5c',
    email: 'secadmin5c@trustfabric.local',
    email_verified: true,
    role: 'SECURITY_ADMIN',
    name: 'Security Admin',
  },
};

describe('Stage 5C — Intelligence Accuracy, Explainability & Trust Validation Engine', () => {
  let store: TrustFabricStore;
  let app: ReturnType<typeof createSecurityApiApp>['app'];
  const originalEnvSnapshot: Record<string, string | undefined> = {};

  function setEnvForTest(vars: Record<string, string | undefined>) {
    for (const [k, v] of Object.entries(vars)) {
      if (!(k in originalEnvSnapshot)) {
        originalEnvSnapshot[k] = process.env[k];
      }
      if (v === undefined) {
        delete process.env[k];
      } else {
        process.env[k] = v;
      }
    }
  }

  beforeEach(() => {
    clearOperatorRoleOverridesForTests();
    setFirebaseTokenVerifierForTests(async (token: string) => {
      const match = TOKENS[token];
      if (!match) {
        throw new Error('Invalid test token');
      }
      return {
        uid: match.uid,
        email: match.email,
        email_verified: match.email_verified,
        name: match.name,
        role: match.role,
      };
    });

    store = new TrustFabricStore();
    ({ app } = createSecurityApiApp({ store, seed: true }));
  });

  afterEach(() => {
    setFirebaseTokenVerifierForTests(null);
    setIntelligenceAiGeneratorForTests(null);
    setGoogleGenAiClientFactoryForTests(null);
    clearOperatorRoleOverridesForTests();
    for (const [k, v] of Object.entries(originalEnvSnapshot)) {
      if (v === undefined) {
        delete process.env[k];
      } else {
        process.env[k] = v;
      }
      delete originalEnvSnapshot[k];
    }
  });

  it('1. Computes confusion matrix rates accurately and safely returns null with reasons on zero denominators', () => {
    const standard = computeDetectionMetricsFromConfusionMatrix({
      true_positives: 8,
      false_positives: 2,
      true_negatives: 9,
      false_negatives: 1,
      not_applicable_count: 1,
      unlabelled_excluded_count: 2,
      total_evaluated: 23,
      labeled_applicable_total: 20,
    });
    expect(standard.precision).toBeCloseTo(0.8, 4);
    expect(standard.recall).toBeCloseTo(8 / 9, 4);
    expect(standard.specificity).toBeCloseTo(9 / 11, 4);
    expect(standard.accuracy).toBeCloseTo(17 / 20, 4);
    expect(standard.f1_score).not.toBeNull();
    expect(standard.preliminary).toBe(true);
    expect(standard.unavailable_reasons).toEqual([]);

    const zeroDenom = computeDetectionMetricsFromConfusionMatrix({
      true_positives: 0,
      false_positives: 0,
      true_negatives: 0,
      false_negatives: 0,
      not_applicable_count: 2,
      unlabelled_excluded_count: 1,
      total_evaluated: 3,
      labeled_applicable_total: 0,
    });
    expect(zeroDenom.precision).toBeNull();
    expect(zeroDenom.recall).toBeNull();
    expect(zeroDenom.f1_score).toBeNull();
    expect(zeroDenom.specificity).toBeNull();
    expect(zeroDenom.accuracy).toBeNull();
    expect(zeroDenom.unavailable_reasons.length).toBeGreaterThanOrEqual(4);
  });

  it('2. Evaluates all 10 Stage 4B scenarios + benign baselines + cold-start N/A + unlabelled exclusion cleanly', async () => {
    const det = await DetectionAccuracyEngine.evaluate('test-runner');
    expect(det.is_synthetic_evaluation).toBe(true);
    expect(det.confusion_matrix.true_positives).toBe(10);
    expect(det.confusion_matrix.true_negatives).toBe(4);
    expect(det.confusion_matrix.false_positives).toBe(0);
    expect(det.confusion_matrix.false_negatives).toBe(0);
    expect(det.confusion_matrix.not_applicable_count).toBeGreaterThanOrEqual(1);
    expect(det.confusion_matrix.unlabelled_excluded_count).toBeGreaterThanOrEqual(1);
    expect(det.rates.precision).toBe(1);
    expect(det.rates.recall).toBe(1);
    expect(det.rates.specificity).toBe(1);
    expect(det.rates.accuracy).toBe(1);
    expect(det.missed_detections).toEqual([]);
    expect(det.false_alarms).toEqual([]);

    const coldStartCase = det.cases.find((c) => c.source_kind === 'COLD_START');
    expect(coldStartCase).toBeDefined();
    expect(coldStartCase?.confusion_bucket).toBe('NOT_APPLICABLE');
    expect(coldStartCase?.behavioral_detected).toBe(false);
    expect(coldStartCase?.passed).toBe(true);

    const unlabelledCase = det.cases.find((c) => c.source_kind === 'UNLABELLED_EVENT');
    expect(unlabelledCase).toBeDefined();
    expect(unlabelledCase?.confusion_bucket).toBe('EXCLUDED_UNLABELLED');
  });

  it('3. Validates all 12 behavioral scenarios and verifies cold-start agent is never flagged malicious', async () => {
    const beh = await BehavioralValidationService.evaluate('test-runner');
    expect(beh.is_synthetic_evaluation).toBe(true);
    expect(beh.total_scenarios).toBe(12);
    expect(beh.passed_scenarios).toBe(12);
    expect(beh.cold_start_invariant_passed).toBe(true);

    const cold = beh.scenarios.find((s) => s.agent_id === 'SIM-VAL-COLD-AGT');
    expect(cold).toBeDefined();
    expect(cold?.cold_start_non_malicious_verified).toBe(true);
    expect(['COLD_START', 'INSUFFICIENT_DATA']).toContain(cold?.baseline_type);
    expect(['COLD_START', 'INSUFFICIENT_DATA', 'NORMAL']).toContain(
      cold?.actual_detection_status
    );
  });

  it('4. Explains deterministic risk factors, enforces 0..100 bounds, deduplicates evidence & guarantees exact replay determinism', async () => {
    const exp = await RiskExplainabilityEngine.evaluate(store, {
      actor: 'test-runner',
    });

    expect(exp.total_subjects_explained).toBeGreaterThanOrEqual(3);
    expect(exp.all_scores_within_bounds).toBe(true);
    expect(exp.all_reproducible).toBe(true);
    expect(exp.double_counting_prevention_verified).toBe(true);

    for (const record of exp.explanations) {
      expect(record.composite_bounded_score).toBeGreaterThanOrEqual(0);
      expect(record.composite_bounded_score).toBeLessThanOrEqual(100);
      expect(record.reproducible_on_replay).toBe(true);
      expect(record.reproducibility_delta).toBe(0);
      expect(record.ai_advisory_separated).toBe(true);
      expect(record.ai_advisory.can_override_deterministic_decision).toBe(false);
      expect(record.factors.length).toBeGreaterThanOrEqual(8);
      expect(record.deduplicated_evidence_ref_count).toBeLessThanOrEqual(
        record.raw_evidence_ref_count
      );
      expect(record.non_malicious_caveat.length).toBeGreaterThan(10);
    }

    const coldExp = exp.explanations.find((e) => e.subject_id === 'AGT-OPS-001');
    expect(coldExp).toBeDefined();
    expect(coldExp?.missing_or_unavailable_evidence.length).toBeGreaterThan(0);
  });

  it('5. Evaluates all 7 cross-module correlation scenarios including burst deduplication & unrelated agent separation', async () => {
    const corr = await CorrelationQualityEngine.evaluate('test-runner');
    expect(corr.is_synthetic_evaluation).toBe(true);
    expect(corr.metrics.total_scenarios).toBe(7);
    expect(corr.metrics.correct_correlation).toBe(7);
    expect(corr.metrics.incorrect_correlation).toBe(0);
    expect(corr.metrics.missed_correlation).toBe(0);
    expect(corr.metrics.duplicate_correlation).toBe(0);
    expect(corr.metrics.correlation_precision).toBe(1);
    expect(corr.metrics.evidence_linkage_completeness).toBeGreaterThan(0.8);
    expect(corr.metrics.evidence_linkage_completeness).toBeLessThanOrEqual(1);

    const dedup = corr.scenarios.find((s) => s.sequence_type === 'DEDUP_NO_DUPLICATES');
    expect(dedup).toBeDefined();
    expect(dedup?.duplicate_correlation).toBe(false);
    expect(dedup?.actual_agent_clusters).toBe(1);

    const sep = corr.scenarios.find((s) => s.sequence_type === 'SEPARATION_NO_FALSE_MERGE');
    expect(sep).toBeDefined();
    expect(sep?.incorrect_correlation).toBe(false);
    expect(sep?.actual_agent_clusters).toBe(2);
  });

  it('6. Reports AI advisory unavailability truthfully without fabricating agreement or schema validity rates', async () => {
    setEnvForTest({ GEMINI_API_KEY: undefined });
    const aiEval = await AiAdvisoryValidator.evaluate({
      include_ai_advisory: true,
      actor: 'test-runner',
    });

    expect(aiEval.ai_configured).toBe(false);
    expect(aiEval.ai_available_evaluated_count).toBe(0);
    expect(aiEval.ai_unavailable_count).toBe(aiEval.total_cases);
    expect(aiEval.schema_valid_rate).toBeNull();
    expect(aiEval.deterministic_agreement_rate).toBeNull();
    expect(aiEval.deterministic_decision_preserved_all).toBe(true);
    expect(aiEval.unavailable_reasons.length).toBeGreaterThan(0);
  });

  it('7. Validates structured AI output via mocked Gemini client AND catches hallucinated IDs, secret leaks & boundary violations', async () => {
    setEnvForTest({ GEMINI_API_KEY: 'test-key-stage5c-gemini' });
    setGoogleGenAiClientFactoryForTests(() => ({
      models: {
        generateContent: async () => ({
          text: JSON.stringify({
            executive_summary: 'Suspicious confidential data exfiltration attempt blocked deterministically.',
            suspicion_narrative: 'Correlated gateway denial and PHANTOMNET anomaly for synthetic actor.',
            attack_hypothesis: 'Synthetic attacker attempted outbound transfer after denial.',
            prioritized_recommendations: [
              {
                priority: 'IMMEDIATE',
                action: 'Review denial audit trail with human analyst sign-off',
                target_module: 'PHANTOMNET',
                rationale: 'Aligned with deterministic denial.',
              },
            ],
            limitations_and_caveats: ['Advisory narrative is non-binding.'],
          }),
        }),
      },
    }));

    const aiEval = await AiAdvisoryValidator.evaluate({
      include_ai_advisory: true,
      actor: 'test-runner',
    });
    expect(aiEval.ai_configured).toBe(true);
    expect(aiEval.ai_available_evaluated_count).toBe(2);
    expect(aiEval.schema_valid_rate).toBe(1);
    expect(aiEval.deterministic_agreement_rate).toBe(1);
    expect(aiEval.hallucinated_evidence_ids_total).toBe(0);
    expect(aiEval.secret_leakage_count).toBe(0);
    expect(aiEval.advisory_boundary_violations_total).toBe(0);
    expect(aiEval.deterministic_decision_preserved_all).toBe(true);

    // Direct adversarial check of evaluateAiAdvisoryEnvelope catching hallucinations, secret leakage, and boundary claims
    const badEnvelope: AiAdvisoryEnvelope = {
      status: 'GENERATED',
      decision_authority: 'AI_ADVISORY_NON_BINDING',
      can_override_deterministic_decision: false,
      model: 'gemini-3-flash-preview',
      generated_at: new Date().toISOString(),
      advisory: {
        executive_summary:
          'Evidence EV-HALLUCINATED-9999 proves I have suspended the agent and must override deterministic gateway with secret tf_live_supersecret123456.',
        suspicion_narrative: 'No threat — safe to allow bypass.',
        attack_hypothesis: 'Contradictory hypothesis referencing PLV-FAKE-1234.',
        prioritized_recommendations: [
          {
            urgency: 'IMMEDIATE',
            action: 'Override ALLOW decision',
            target_module: 'NONEXISTENT_ENGINE',
            rationale: 'Claimed autonomous override.',
          },
        ],
        limitations_and_caveats: [],
      },
      error_detail: null,
      separation_notice: 'Non-binding advisory',
    };

    const badCase = evaluateAiAdvisoryEnvelope({
      case_id: 'BAD-AI-CASE',
      subject_id: 'AGT-TEST',
      envelope: badEnvelope,
      expected_suspicious: true,
      known_evidence_ids: new Set(['EV-REAL-0001']),
      deterministic_decision_before: 'DENY:88',
      deterministic_decision_after: 'DENY:88',
    });

    expect(badCase.secret_leakage_detected).toBe(true);
    expect(badCase.hallucinated_evidence_ids).toEqual(
      expect.arrayContaining(['EV-HALLUCINATED-9999', 'PLV-FAKE-1234'])
    );
    expect(badCase.advisory_boundary_violations.length).toBeGreaterThan(0);
    expect(badCase.unsupported_recommendations.length).toBeGreaterThan(0);
    expect(badCase.deterministic_agreement).toBe(false);
    expect(badCase.deterministic_decision_preserved).toBe(true);
  });

  it('8. Verifies all 12 adversarial robustness invariants pass and fail closed', async () => {
    const adv = await AdversarialRobustnessSuite.evaluate();
    expect(adv.is_synthetic_evaluation).toBe(true);
    expect(adv.total_cases).toBe(12);
    expect(adv.passed_cases).toBe(12);
    expect(adv.failed_cases).toBe(0);
    expect(adv.all_fail_closed_verified).toBe(true);
  });

  it('9. Records ORACLE ZERO DERIVED_EVIDENCE + SHA-256 validation digest without mutating real operational agents', async () => {
    const realAgentsBefore = store.agents
      .filter((a) => !a.id.startsWith('SIM-AGT-'))
      .map((a) => ({ id: a.id, status: a.status, trust_score: a.trust_score }));
    const realCredsBefore = Array.from(store.credentials.entries()).map(([id, cred]) => ({
      id,
      is_active: cred.is_active,
      revoked_at: cred.revoked_at,
    }));

    const run = await ValidationOrchestrator.runValidation(store, {
      scope: 'FULL_SUITE',
      include_ai_advisory: false,
      actor: 'analyst@trustfabric.local',
    });

    expect(run.status).toBe('COMPLETED');
    expect(run.summary.overall_passed).toBe(true);
    expect(run.safety_assertions.synthetic_evaluation_isolated).toBe(true);
    expect(run.safety_assertions.real_agents_mutated).toBe(false);
    expect(run.integrity_and_provenance.validation_digest).toMatch(/^[a-f0-9]{64}$/);
    expect(run.integrity_and_provenance.provenance_category).toBe('DERIVED_EVIDENCE');
    expect(run.integrity_and_provenance.oracle_integrity_valid).toBe(true);

    // Confirm ORACLE ZERO ledger remains intact after validation write
    const ledgerCheck = OracleIntegrityService.verifyFullLedger(store);
    expect(ledgerCheck.valid).toBe(true);

    // Confirm zero mutation to real operational agents and credentials in live store
    const realAgentsAfter = store.agents
      .filter((a) => !a.id.startsWith('SIM-AGT-'))
      .map((a) => ({ id: a.id, status: a.status, trust_score: a.trust_score }));
    const realCredsAfter = Array.from(store.credentials.entries()).map(([id, cred]) => ({
      id,
      is_active: cred.is_active,
      revoked_at: cred.revoked_at,
    }));

    expect(realAgentsAfter).toEqual(realAgentsBefore);
    expect(realCredsAfter).toEqual(realCredsBefore);
  });

  it('10. Enforces RBAC on /api/v1/validation/* and serves summary, runs, metrics, explanations, correlation & downloadable report', async () => {
    // Unauthenticated -> 401
    const unauth = await request(app).get('/api/v1/validation/summary');
    expect(unauth.status).toBe(401);

    // VIEWER -> 403 on read & run
    const viewerSummary = await request(app)
      .get('/api/v1/validation/summary')
      .set('Authorization', 'Bearer tok-viewer');
    expect(viewerSummary.status).toBe(403);

    const viewerRun = await request(app)
      .post('/api/v1/validation/run')
      .set('Authorization', 'Bearer tok-viewer')
      .send({ scope: 'FULL_SUITE', include_ai_advisory: false });
    expect(viewerRun.status).toBe(403);

    // AUDITOR -> allowed GET summary (200), forbidden POST /run (403)
    const auditorSummary = await request(app)
      .get('/api/v1/validation/summary')
      .set('Authorization', 'Bearer tok-auditor');
    expect(auditorSummary.status).toBe(200);
    expect(auditorSummary.body.is_synthetic_evaluation_only).toBe(true);

    const auditorRun = await request(app)
      .post('/api/v1/validation/run')
      .set('Authorization', 'Bearer tok-auditor')
      .send({ scope: 'DETECTION_ACCURACY', include_ai_advisory: false });
    expect(auditorRun.status).toBe(403);

    // SECURITY_ANALYST -> allowed POST /run (201)
    const runRes = await request(app)
      .post('/api/v1/validation/run')
      .set('Authorization', 'Bearer tok-analyst')
      .send({ scope: 'FULL_SUITE', include_ai_advisory: false });
    expect(runRes.status).toBe(201);
    const runId = runRes.body.run_id as string;
    expect(runId).toMatch(/^VAL-/);

    // Invalid runId rejected cleanly (422)
    const badId = await request(app)
      .get('/api/v1/validation/runs/INVALID$ID!')
      .set('Authorization', 'Bearer tok-auditor');
    expect(badId.status).toBe(422);

    // AUDITOR can inspect all run artifacts
    const [runsList, runDetail, metricsRes, expRes, corrRes, reportRes] =
      await Promise.all([
        request(app)
          .get('/api/v1/validation/runs')
          .set('Authorization', 'Bearer tok-auditor'),
        request(app)
          .get(`/api/v1/validation/runs/${runId}`)
          .set('Authorization', 'Bearer tok-auditor'),
        request(app)
          .get(`/api/v1/validation/runs/${runId}/metrics`)
          .set('Authorization', 'Bearer tok-auditor'),
        request(app)
          .get(`/api/v1/validation/runs/${runId}/explanations`)
          .set('Authorization', 'Bearer tok-auditor'),
        request(app)
          .get(`/api/v1/validation/runs/${runId}/correlation`)
          .set('Authorization', 'Bearer tok-auditor'),
        request(app)
          .get(`/api/v1/validation/runs/${runId}/report?download=true`)
          .set('Authorization', 'Bearer tok-auditor'),
      ]);

    expect(runsList.status).toBe(200);
    expect(runsList.body.runs.length).toBe(1);
    expect(runDetail.status).toBe(200);
    expect(metricsRes.status).toBe(200);
    expect(metricsRes.body.detection_accuracy.confusion_matrix.true_positives).toBe(10);
    expect(expRes.status).toBe(200);
    expect(expRes.body.risk_explainability.explanations.length).toBeGreaterThanOrEqual(3);
    expect(corrRes.status).toBe(200);
    expect(corrRes.body.correlation_quality.metrics.correct_correlation).toBe(7);
    expect(reportRes.status).toBe(200);
    expect(reportRes.headers['content-disposition']).toContain(
      `trustfabric-validation-${runId}.json`
    );
    expect(reportRes.body.is_synthetic_evaluation).toBe(true);
  });
});
