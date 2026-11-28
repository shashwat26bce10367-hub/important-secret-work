import type { TrustFabricStore } from '../../store.ts';
import type {
  AgentRecord,
  BehavioralAgentBaseline,
  BehavioralAnomalyRecord,
  BehavioralDetectionStatus,
  BehavioralEvidenceCoverage,
  BehavioralRiskAssessment,
  BehavioralRiskFactor,
  ContextualRiskAssessment,
  RiskLevelType,
} from '../../types.ts';
import { PhantomNetService } from '../phantomNetService.ts';

export const NON_MALICIOUS_RISK_CAVEAT =
  'A high behavioral risk score indicates elevated deviation from expected agent patterns and warrants analyst review; it does NOT automatically assert malicious intent or authorize autonomous enforcement.';

function severityFromScore(score: number): RiskLevelType {
  if (score >= 75) return 'CRITICAL';
  if (score >= 50) return 'HIGH';
  if (score >= 25) return 'MEDIUM';
  return 'LOW';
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

export interface BehavioralRiskInput {
  store: TrustFabricStore;
  agent: AgentRecord;
  baseline: BehavioralAgentBaseline;
  anomalies: BehavioralAnomalyRecord[];
  stage4aRisk: ContextualRiskAssessment | null;
  window_minutes: number;
  include_synthetic: boolean;
}

export const BehavioralRiskEngine = {
  /**
   * Deterministic, bounded (0..100) behavioral risk scoring across 8 documented factors:
   *  1. BASELINE_DEVIATION          (max 20)
   *  2. RESOURCE_SENSITIVITY        (max 15)
   *  3. IDENTITY_CREDENTIAL_POSTURE (max 15)
   *  4. ACCESS_FREQUENCY            (max 10)
   *  5. DELEGATION_SCOPE            (max 10)
   *  6. CROSS_AGENT_ACTIVITY        (max 10)
   *  7. PHANTOMNET_SIGNALS          (max 12) — deduplicated against Stage 4A overlap
   *  8. PROOFLOOP_INTEGRITY         (max  8)
   *                                 --------
   *                          Total  max 100
   */
  calculateRisk(input: BehavioralRiskInput): BehavioralRiskAssessment {
    const {
      store,
      agent,
      baseline,
      anomalies,
      stage4aRisk,
      window_minutes,
      include_synthetic,
    } = input;

    const sinceMs = Date.now() - window_minutes * 60_000;
    const byCat = (cat: BehavioralAnomalyRecord['category']) =>
      anomalies.filter((a) => a.category === cat);

    // 1. Behavioral Baseline Deviation (max 20)
    const unexpectedAnoms = byCat('UNEXPECTED_RESOURCE_ACCESS');
    const suddenAnoms = byCat('SUDDEN_BEHAVIORAL_BASELINE_DEVIATION');
    const seqAnoms = byCat('SUSPICIOUS_EVENT_SEQUENCE');
    const baselineDeviationRaw =
      (unexpectedAnoms.length > 0 ? 7 : 0) +
      (suddenAnoms.length > 0 ? 7 : 0) +
      (seqAnoms.length > 0 ? 6 : 0);
    const baselineDeviationScore = Math.min(20, baselineDeviationRaw);

    // 2. Resource Sensitivity (max 15)
    const confAnoms = byCat('CONFIDENTIAL_DATA_ACCESS_DEVIATION');
    const exportAnoms = byCat('DATA_EXPORT_ANOMALY');
    const resourceSensitivityScore = Math.min(
      15,
      (confAnoms.length > 0 ? (confAnoms.some((a) => a.severity === 'CRITICAL') ? 10 : 8) : 0) +
        (exportAnoms.length > 0 ? 7 : 0)
    );

    // 3. Identity & Credential Posture (max 15)
    const idAnoms = byCat('IDENTITY_CREDENTIAL_ANOMALY');
    let idScore = 0;
    if (idAnoms.length > 0) {
      idScore += idAnoms.some((a) => a.severity === 'CRITICAL') ? 12 : 9;
    }
    if (agent.status === 'SUSPENDED') idScore += 4;
    if (baseline.identity_posture.has_expired_credentials) idScore += 3;
    const identityPostureScore = Math.min(15, idScore);

    // 4. Access Frequency (max 10)
    const freqAnoms = byCat('REQUEST_FREQUENCY_ANOMALY');
    const accessFrequencyScore = Math.min(
      10,
      freqAnoms.length > 0
        ? freqAnoms.some((a) => a.severity === 'HIGH' || a.severity === 'CRITICAL')
          ? 10
          : 6
        : 0
    );

    // 5. Delegation Scope (max 10)
    const delAnoms = byCat('DELEGATION_SCOPE_DEVIATION');
    const delegationScopeScore = Math.min(
      10,
      delAnoms.length > 0
        ? delAnoms.some((a) => a.severity === 'HIGH' || a.severity === 'CRITICAL')
          ? 10
          : 6
        : 0
    );

    // 6. Cross-Agent Activity (max 10)
    const interactAnoms = byCat('UNUSUAL_AGENT_INTERACTION');
    const coordAnoms = byCat('CROSS_AGENT_COORDINATED_ACTIVITY');
    const crossAgentScore = Math.min(
      10,
      (interactAnoms.length > 0 ? 5 : 0) + (coordAnoms.length > 0 ? 6 : 0)
    );

    // 7. Existing PHANTOMNET Threat Signals (max 12, deduplicated against Stage 4A)
    const phantomRisk = PhantomNetService.calculateAgentRisk(store, agent.id);
    const recentThreats = store.phantomThreatEvents.filter((t) => {
      if (t.agent_id !== agent.id) return false;
      if (Date.parse(t.created_at) < sinceMs) return false;
      const isSyn = Boolean(t.is_demo_data || t.agent_id.startsWith('SIM-AGT-'));
      return include_synthetic || !isSyn;
    });

    // Avoid double-counting: if Stage 4A already scored PHANTOMNET threat factor,
    // apply only a bounded residual contribution (capped at 12, scaled by 0.65 when Stage 4A overlaps).
    const stage4aAlreadyScoredPhantom = Boolean(
      stage4aRisk &&
        stage4aRisk.factors.some(
          (f) => f.category === 'PHANTOMNET_THREAT' && f.weight_applied > 0
        )
    );
    const rawPhantomContribution =
      recentThreats.length > 0 ? Math.round((phantomRisk.score / 100) * 12) : 0;
    const phantomSignalScore = Math.min(
      12,
      stage4aAlreadyScoredPhantom
        ? Math.round(rawPhantomContribution * 0.65)
        : rawPhantomContribution
    );

    // 8. PROOFLOOP Verification & Integrity Posture (max 8)
    const agentProofs = store.proofLoopRecords.filter(
      (p) => p.agent_id === agent.id && Date.parse(p.verification_timestamp) >= sinceMs
    );
    const failedProofs = agentProofs.filter(
      (p) =>
        p.verification_status === 'VERIFICATION_FAILED' ||
        p.verification_status === 'INTEGRITY_ERROR'
    );
    const incompleteProofs = agentProofs.filter(
      (p) => p.verification_status === 'VERIFICATION_INCOMPLETE'
    );
    const proofIntegrityScore = Math.min(
      8,
      failedProofs.length * 6 + incompleteProofs.length * 3
    );

    const factors: BehavioralRiskFactor[] = [
      {
        factor_key: 'BASELINE_DEVIATION',
        label: 'Behavioral Baseline Deviation',
        score: baselineDeviationScore,
        max_score: 20,
        rationale:
          baselineDeviationScore > 0
            ? `${unexpectedAnoms.length} unexpected resource, ${suddenAnoms.length} sudden shift, ${seqAnoms.length} multi-step sequence anomaly(ies).`
            : baseline.baseline_type === 'COLD_START'
            ? 'No observed activity yet (cold-start baseline).'
            : 'Activity aligns with configured/observed resource baseline.',
        evidence_ids: uniqueStrings(
          [...unexpectedAnoms, ...suddenAnoms, ...seqAnoms].map((a) => a.anomaly_id)
        ),
        deduplicated_against_stage4a: false,
      },
      {
        factor_key: 'RESOURCE_SENSITIVITY',
        label: 'Resource Sensitivity & Export Exposure',
        score: resourceSensitivityScore,
        max_score: 15,
        rationale:
          resourceSensitivityScore > 0
            ? `${confAnoms.length} confidential/decoy deviation(s) and ${exportAnoms.length} abnormal export attempt(s).`
            : 'No anomalous CONFIDENTIAL resource or unapproved export activity.',
        evidence_ids: uniqueStrings(
          [...confAnoms, ...exportAnoms].map((a) => a.anomaly_id)
        ),
        deduplicated_against_stage4a: false,
      },
      {
        factor_key: 'IDENTITY_CREDENTIAL_POSTURE',
        label: 'Identity & Credential Posture',
        score: identityPostureScore,
        max_score: 15,
        rationale:
          identityPostureScore > 0
            ? `${idAnoms.length} identity/credential anomaly(ies); agent status=${agent.status}.`
            : `Healthy identity posture (status=${agent.status}, active credentials=${baseline.identity_posture.active_credentials}).`,
        evidence_ids: uniqueStrings(idAnoms.map((a) => a.anomaly_id)),
        deduplicated_against_stage4a: false,
      },
      {
        factor_key: 'ACCESS_FREQUENCY',
        label: 'Access Frequency & Burst Velocity',
        score: accessFrequencyScore,
        max_score: 10,
        rationale:
          accessFrequencyScore > 0
            ? `Observed ${baseline.observed_requests_per_window} request(s) vs expected <= ${baseline.typical_requests_per_window} in ${window_minutes}m.`
            : `Request volume (${baseline.observed_requests_per_window}) within nominal cadence.`,
        evidence_ids: uniqueStrings(freqAnoms.map((a) => a.anomaly_id)),
        deduplicated_against_stage4a: false,
      },
      {
        factor_key: 'DELEGATION_SCOPE',
        label: 'Delegation Scope Hygiene',
        score: delegationScopeScore,
        max_score: 10,
        rationale:
          delegationScopeScore > 0
            ? `${delAnoms.length} delegation scope deviation(s) detected.`
            : `Delegation depth L${baseline.delegation_profile.delegation_depth} within authorized boundaries.`,
        evidence_ids: uniqueStrings(delAnoms.map((a) => a.anomaly_id)),
        deduplicated_against_stage4a: false,
      },
      {
        factor_key: 'CROSS_AGENT_ACTIVITY',
        label: 'Cross-Agent Interaction & Coordination',
        score: crossAgentScore,
        max_score: 10,
        rationale:
          crossAgentScore > 0
            ? `${interactAnoms.length} unusual peer interaction(s) and ${coordAnoms.length} coordinated activity finding(s).`
            : 'No suspicious cross-agent interaction or overlapping campaign targeting.',
        evidence_ids: uniqueStrings(
          [...interactAnoms, ...coordAnoms].map((a) => a.anomaly_id)
        ),
        deduplicated_against_stage4a: false,
      },
      {
        factor_key: 'PHANTOMNET_SIGNALS',
        label: 'PHANTOMNET Threat Signal Context',
        score: phantomSignalScore,
        max_score: 12,
        rationale:
          phantomSignalScore > 0
            ? `PHANTOMNET risk=${phantomRisk.score}/100 across ${recentThreats.length} signal(s)${
                stage4aAlreadyScoredPhantom
                  ? ' (attenuated by 35% to prevent double-counting with Stage 4A).'
                  : '.'
              }`
            : 'No active PHANTOMNET threat signals in analysis window.',
        evidence_ids: uniqueStrings(recentThreats.slice(0, 6).map((t) => t.event_id)),
        deduplicated_against_stage4a: stage4aAlreadyScoredPhantom,
      },
      {
        factor_key: 'PROOFLOOP_INTEGRITY',
        label: 'PROOFLOOP Verification & Integrity Posture',
        score: proofIntegrityScore,
        max_score: 8,
        rationale:
          proofIntegrityScore > 0
            ? `${failedProofs.length} failed and ${incompleteProofs.length} incomplete PROOFLOOP verification(s).`
            : agentProofs.length > 0
            ? `All ${agentProofs.length} PROOFLOOP verification(s) intact.`
            : 'No PROOFLOOP verification anomalies observed.',
        evidence_ids: uniqueStrings(
          [...failedProofs, ...incompleteProofs].map((p) => p.verification_id)
        ),
        deduplicated_against_stage4a: false,
      },
    ];

    const totalScore = Math.max(
      0,
      Math.min(
        100,
        factors.reduce((sum, f) => sum + f.score, 0)
      )
    );
    const severity = severityFromScore(totalScore);

    // Separate confidence & evidence coverage from risk score
    const evidenceCoverage: BehavioralEvidenceCoverage = baseline.evidence_coverage;
    const confidence =
      baseline.baseline_type === 'COLD_START' && anomalies.length === 0
        ? 0
        : anomalies.length > 0
        ? Number(
            Math.min(
              0.96,
              (baseline.baseline_confidence * 0.4 +
                (anomalies.reduce((s, a) => s + a.confidence, 0) / anomalies.length) *
                  0.6)
            ).toFixed(2)
          )
        : baseline.baseline_confidence;

    // Separate detection status (visually maps to Three.js aura & UI states)
    const hasOnlySynthetic =
      baseline.is_synthetic_actor ||
      (anomalies.length > 0 && anomalies.every((a) => a.is_synthetic_demo)) ||
      baseline.baseline_type === 'SYNTHETIC_DEMO_BASELINE';

    const hasConfirmedPolicyViolation =
      anomalies.some(
        (a) =>
          a.category === 'CONFIDENTIAL_DATA_ACCESS_DEVIATION' ||
          a.category === 'DATA_EXPORT_ANOMALY' ||
          a.category === 'IDENTITY_CREDENTIAL_ANOMALY'
      ) ||
      baseline.authorization_history.deny_count > 0;

    let detectionStatus: BehavioralDetectionStatus;
    if (baseline.baseline_type === 'COLD_START' && anomalies.length === 0) {
      detectionStatus = 'COLD_START';
    } else if (baseline.baseline_type === 'INSUFFICIENT_DATA' && anomalies.length === 0) {
      detectionStatus = 'INSUFFICIENT_DATA';
    } else if (hasOnlySynthetic && (anomalies.length > 0 || totalScore > 0)) {
      detectionStatus = 'SYNTHETIC_DEMO_ACTIVITY';
    } else if (hasConfirmedPolicyViolation && totalScore >= 50) {
      detectionStatus = 'CONFIRMED_VIOLATION';
    } else if (totalScore >= 50) {
      detectionStatus = 'HIGH_RISK';
    } else if (totalScore >= 20 || anomalies.length > 0) {
      detectionStatus = 'SUSPICIOUS';
    } else {
      detectionStatus = 'NORMAL';
    }

    return {
      agent_id: agent.id,
      risk_score: totalScore,
      severity,
      confidence,
      evidence_coverage: evidenceCoverage,
      detection_status: detectionStatus,
      stage4a_contextual_risk_score: stage4aRisk?.score ?? null,
      stage4a_overlap_prevented: stage4aAlreadyScoredPhantom,
      factors,
      non_malicious_caveat: NON_MALICIOUS_RISK_CAVEAT,
      calculated_at: new Date().toISOString(),
    };
  },
};
