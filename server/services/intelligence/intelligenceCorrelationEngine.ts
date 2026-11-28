import type { TrustFabricStore } from '../../store.ts';
import type {
  AgentRecord,
  ContextualRiskAssessment,
  ContextualRiskFactor,
  CorrelatedSecurityCluster,
  DeterministicSuspicionExplanation,
  IntelligenceSeverity,
  IntelligenceSourceModule,
  RecommendedSecurityResponse,
  RiskLevelType,
  UnifiedSecurityEvent,
  UnusualActivityPattern,
  UnusualPatternType,
} from '../../types.ts';
import { PhantomNetService, mapScoreToSeverity } from '../phantomNetService.ts';
import { UnifiedIntegrityService } from '../unifiedIntegrityService.ts';

const SEVERITY_ORDER: Record<IntelligenceSeverity, number> = {
  INFO: 0,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

const RISK_ORDER: Record<RiskLevelType, number> = {
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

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

function highestSeverity(events: UnifiedSecurityEvent[]): IntelligenceSeverity {
  let max: IntelligenceSeverity = 'INFO';
  for (const ev of events) {
    if (SEVERITY_ORDER[ev.severity] > SEVERITY_ORDER[max]) {
      max = ev.severity;
    }
  }
  return max;
}

function collectModules(events: UnifiedSecurityEvent[]): IntelligenceSourceModule[] {
  const set = new Set<IntelligenceSourceModule>();
  for (const ev of events) set.add(ev.source_module);
  return Array.from(set);
}

function collectEvidenceRefs(events: UnifiedSecurityEvent[]) {
  return {
    audit_record_ids: uniqueStrings(events.map((e) => e.evidence_refs.audit_record_id)),
    audit_digests: uniqueStrings(events.map((e) => e.evidence_refs.audit_sha256)),
    proofloop_verification_ids: uniqueStrings(
      events.map((e) => e.evidence_refs.proofloop_verification_id)
    ),
    oracle_evidence_ids: uniqueStrings(
      events.map((e) => e.evidence_refs.oracle_evidence_id)
    ),
    incident_ids: uniqueStrings(events.map((e) => e.evidence_refs.incident_id)),
  };
}

function sortedTimeline(events: UnifiedSecurityEvent[]): UnifiedSecurityEvent[] {
  return [...events].sort((a, b) => {
    const ta = Date.parse(a.timestamp) || 0;
    const tb = Date.parse(b.timestamp) || 0;
    if (ta !== tb) return ta - tb;
    return a.event_id.localeCompare(b.event_id);
  });
}

function isSuspiciousEvent(ev: UnifiedSecurityEvent): boolean {
  if (ev.deterministic_decision === 'DENY' || ev.deterministic_decision === 'FLAGGED') {
    return true;
  }
  if (ev.deterministic_decision === 'CONTAINED') return true;
  if (ev.severity === 'HIGH' || ev.severity === 'CRITICAL') return true;
  if (
    ev.signal_tags.some(
      (t) =>
        t === 'DECOY_RESOURCE_ACCESS' ||
        t === 'IMPERSONATION_ATTEMPT' ||
        t === 'REVOKED_CREDENTIAL' ||
        t === 'REVOKED_CREDENTIAL_USE' ||
        t === 'POLICY_INTERRUPTED' ||
        t === 'INTEGRITY_INCIDENT' ||
        t === 'PROOFLOOP_VERIFICATION_FAILED' ||
        t === 'PROOFLOOP_INTEGRITY_ERROR'
    )
  ) {
    return true;
  }
  return false;
}

/**
 * Deterministic cross-module intelligence correlation, contextual risk scoring,
 * unusual activity pattern detection, suspicion explanation, and policy-bounded
 * response recommendation engine.
 *
 * All outputs produced here are strictly deterministic (`decision_authority: 'DETERMINISTIC_ENGINE'`),
 * read-only, and never override authoritative Gateway/PHANTOMNET/PROOFLOOP decisions.
 */
export const IntelligenceCorrelationEngine = {
  /**
   * Computes a contextual risk score (0..100) for an agent, cluster, or platform
   * across all five security modules with full factor attribution and evidence-coverage confidence.
   */
  calculateContextualRisk(
    store: TrustFabricStore,
    params: {
      subject_type: 'AGENT' | 'CLUSTER' | 'PLATFORM';
      subject_id: string;
      subject_name: string;
      events: UnifiedSecurityEvent[];
      agent?: AgentRecord | null;
    }
  ): ContextualRiskAssessment {
    const { subject_type, subject_id, subject_name, events, agent } = params;
    const modulesObserved = collectModules(events);
    const suspiciousEvents = events.filter(isSuspiciousEvent);
    const factors: ContextualRiskFactor[] = [];

    // Factor 1: PHANTOMNET Threat Baseline (max 40 pts)
    let phantomBaseScore = 0;
    let criticalFloor = false;
    if (subject_type === 'AGENT') {
      const pnRisk = PhantomNetService.calculateAgentRisk(store, subject_id);
      phantomBaseScore = pnRisk.score;
      criticalFloor = pnRisk.critical_floor_locked;
    } else {
      const relatedAgentIds = uniqueStrings(events.map((e) => e.agent_id));
      for (const aid of relatedAgentIds) {
        const pnRisk = PhantomNetService.calculateAgentRisk(store, aid);
        if (pnRisk.score > phantomBaseScore) {
          phantomBaseScore = pnRisk.score;
        }
        if (pnRisk.critical_floor_locked) {
          criticalFloor = true;
        }
      }
    }
    const f1Weight = Math.min(40, Math.round(phantomBaseScore * 0.4));
    factors.push({
      factor_id: 'F1-PHANTOMNET-BASELINE',
      category: 'PHANTOMNET_THREAT',
      label: 'PHANTOMNET Threat Telemetry Baseline',
      weight_applied: f1Weight,
      max_weight: 40,
      evidence_count: events.filter((e) => e.source_module === 'PHANTOMNET').length,
      rationale:
        phantomBaseScore > 0
          ? `PHANTOMNET deterministic score ${phantomBaseScore}/100${criticalFloor ? ' (critical-floor locked due to decoy/impersonation/bypass)' : ''}.`
          : 'No active PHANTOMNET threat score contribution in current window.',
    });

    // Factor 2: Cross-Module Blast Radius (max 20 pts)
    const suspiciousModules = collectModules(suspiciousEvents);
    const f2Weight =
      suspiciousModules.length >= 4
        ? 20
        : suspiciousModules.length === 3
        ? 15
        : suspiciousModules.length === 2
        ? 9
        : suspiciousModules.length === 1
        ? 4
        : 0;
    factors.push({
      factor_id: 'F2-CROSS-MODULE-BLAST',
      category: 'CROSS_MODULE_BLAST_RADIUS',
      label: 'Cross-Module Corroboration & Blast Radius',
      weight_applied: f2Weight,
      max_weight: 20,
      evidence_count: suspiciousEvents.length,
      rationale:
        suspiciousModules.length > 0
          ? `Suspicious telemetry corroborated across ${suspiciousModules.length} module(s): ${suspiciousModules.join(', ')}.`
          : 'No suspicious multi-module correlation detected.',
    });

    // Factor 3: Data Sensitivity & Exfiltration Context (max 20 pts)
    const confidentialDenials = events.filter(
      (e) =>
        (e.deterministic_decision === 'DENY' || e.signal_tags.includes('POLICY_INTERRUPTED')) &&
        (e.signal_tags.includes('CONFIDENTIAL_RESOURCE') ||
          e.signal_tags.includes('CLASSIFICATION_CONFIDENTIAL'))
    );
    const exportDenials = events.filter(
      (e) =>
        (e.deterministic_decision === 'DENY' || e.signal_tags.includes('EXPORT_DENIED')) &&
        e.signal_tags.includes('DATA_EXPORT_ATTEMPT')
    );
    const decoyHits = events.filter(
      (e) =>
        e.event_type === 'DECOY_RESOURCE_ACCESS' ||
        e.signal_tags.includes('DECOY_RESOURCE_ACCESS')
    );
    const f3Raw =
      decoyHits.length * 15 + exportDenials.length * 10 + confidentialDenials.length * 6;
    const f3Weight = Math.min(20, f3Raw);
    factors.push({
      factor_id: 'F3-DATA-SENSITIVITY',
      category: 'DATA_SENSITIVITY',
      label: 'Data Sensitivity, Exfiltration & Deception Exposure',
      weight_applied: f3Weight,
      max_weight: 20,
      evidence_count: confidentialDenials.length + exportDenials.length + decoyHits.length,
      rationale:
        f3Weight > 0
          ? `Observed ${decoyHits.length} decoy trap hit(s), ${exportDenials.length} blocked export attempt(s), and ${confidentialDenials.length} denied confidential access(es).`
          : 'No denied confidential data, unapproved export, or decoy resource interactions.',
    });

    // Factor 4: Identity, Credential & Delegation Posture (max 15 pts)
    const identityAnomalies = events.filter(
      (e) =>
        e.signal_tags.includes('IMPERSONATION_ATTEMPT') ||
        e.signal_tags.includes('REVOKED_CREDENTIAL') ||
        e.signal_tags.includes('REVOKED_CREDENTIAL_USE') ||
        e.signal_tags.includes('EXPIRED_CREDENTIAL') ||
        e.signal_tags.includes('EXPIRED_CREDENTIAL_USE') ||
        e.signal_tags.includes('INACTIVE_OR_SUSPENDED_AGENT') ||
        e.signal_tags.includes('POST_SUSPENSION_ACTIVITY') ||
        e.signal_tags.includes('OUT_OF_SCOPE_DELEGATION_ATTEMPT')
    );
    const agentSuspendedOrDeactivated =
      agent?.status === 'SUSPENDED' || agent?.status === 'DEACTIVATED';
    const f4Raw =
      identityAnomalies.length * 6 +
      (agentSuspendedOrDeactivated ? 5 : 0) +
      (agent && agent.delegation_depth > 2 ? 3 : 0);
    const f4Weight = Math.min(15, f4Raw);
    factors.push({
      factor_id: 'F4-IDENTITY-POSTURE',
      category: 'IDENTITY_DELEGATION_POSTURE',
      label: 'Identity, Credential & Delegation Boundary Posture',
      weight_applied: f4Weight,
      max_weight: 15,
      evidence_count: identityAnomalies.length,
      rationale:
        f4Weight > 0
          ? `${identityAnomalies.length} identity/credential/delegation anomaly signal(s)${agentSuspendedOrDeactivated ? `; agent currently ${agent?.status}` : ''}.`
          : 'Identity credentials and delegation boundaries intact.',
    });

    // Factor 5: Verification & Integrity Posture (max 15 pts)
    const verificationOrIntegrityIssues = events.filter(
      (e) =>
        e.signal_tags.includes('INTEGRITY_INCIDENT') ||
        e.signal_tags.includes('PROOFLOOP_VERIFICATION_FAILED') ||
        e.signal_tags.includes('PROOFLOOP_INTEGRITY_ERROR') ||
        e.signal_tags.includes('INTEGRITY_TAMPERED') ||
        e.signal_tags.includes('INTEGRITY_BROKEN_CHAIN')
    );
    const f5Weight = Math.min(15, verificationOrIntegrityIssues.length * 8);
    factors.push({
      factor_id: 'F5-VERIFICATION-INTEGRITY',
      category: 'VERIFICATION_INTEGRITY',
      label: 'PROOFLOOP Verification & ORACLE ZERO Integrity Posture',
      weight_applied: f5Weight,
      max_weight: 15,
      evidence_count: verificationOrIntegrityIssues.length,
      rationale:
        f5Weight > 0
          ? `Detected ${verificationOrIntegrityIssues.length} verification failure(s) or evidence integrity incident(s).`
          : 'All observed PROOFLOOP verifications and ORACLE ZERO integrity checks intact.',
    });

    let totalScore = Math.min(
      100,
      f1Weight + f2Weight + f3Weight + f4Weight + f5Weight
    );
    if (criticalFloor || decoyHits.length > 0) {
      totalScore = Math.max(totalScore, 75);
    }

    const level: RiskLevelType =
      criticalFloor || decoyHits.length > 0 ? 'CRITICAL' : mapScoreToSeverity(totalScore);

    // Deterministic confidence based strictly on actual multi-module telemetry coverage
    const hasProofLoop = events.some(
      (e) =>
        e.source_module === 'PROOFLOOP' || Boolean(e.evidence_refs.proofloop_verification_id)
    );
    const hasAuditOrOracle = events.some(
      (e) =>
        e.source_module === 'ORACLE_ZERO' ||
        Boolean(e.evidence_refs.audit_record_id) ||
        Boolean(e.evidence_refs.oracle_evidence_id)
    );
    const coverageRatio = Math.min(1, modulesObserved.length / 5);
    const rawConfidence =
      events.length === 0
        ? 0.25
        : Math.min(
            0.98,
            0.4 +
              coverageRatio * 0.35 +
              (hasProofLoop ? 0.13 : 0) +
              (hasAuditOrOracle ? 0.1 : 0)
          );
    const confidence = Math.round(rawConfidence * 100) / 100;
    const confidenceBasis =
      events.length === 0
        ? 'Low confidence (0.25): no recorded module events for this subject in window.'
        : `Evidence-coverage confidence ${confidence} derived from ${events.length} event(s) across ${modulesObserved.length}/5 modules (${modulesObserved.join(', ')})${hasProofLoop ? ', corroborated by PROOFLOOP' : ''}${hasAuditOrOracle ? ', linked to Audit/ORACLE ZERO' : ''}.`;

    const containmentActive =
      agent?.status === 'SUSPENDED' ||
      agent?.status === 'DEACTIVATED' ||
      store.phantomIncidents.some(
        (i) => i.agent_id === subject_id && i.containment_status === 'CONTAINED'
      );

    return {
      subject_type,
      subject_id,
      subject_name,
      score: totalScore,
      level,
      confidence,
      confidence_basis: confidenceBasis,
      decision_authority: 'DETERMINISTIC_ENGINE',
      authoritative_agent_status: agent?.status ?? null,
      containment_active: containmentActive,
      phantomnet_base_score: phantomBaseScore,
      modules_observed: modulesObserved,
      factors,
      calculated_at: new Date().toISOString(),
    };
  },

  /**
   * Detects concrete, explainable unusual activity patterns across the normalized multi-module event stream.
   */
  detectUnusualPatterns(
    store: TrustFabricStore,
    events: UnifiedSecurityEvent[]
  ): UnusualActivityPattern[] {
    const patterns: UnusualActivityPattern[] = [];
    const eventsByAgent = new Map<string, UnifiedSecurityEvent[]>();

    for (const ev of events) {
      if (ev.agent_id) {
        const list = eventsByAgent.get(ev.agent_id) ?? [];
        list.push(ev);
        eventsByAgent.set(ev.agent_id, list);
      }
    }

    const pushPattern = (params: {
      pattern_type: UnusualPatternType;
      severity: RiskLevelType;
      agent_id: string | null;
      agent_name: string | null;
      matched: UnifiedSecurityEvent[];
      detection_rule: string;
      explanation: string;
    }) => {
      if (params.matched.length === 0) return;
      const ordered = sortedTimeline(params.matched);
      const refs = collectEvidenceRefs(ordered);
      const key = `${params.pattern_type}-${params.agent_id || 'PLATFORM'}`;
      patterns.push({
        pattern_id: `PAT-${key.replace(/[^A-Z0-9_-]/gi, '').slice(0, 48)}`,
        pattern_type: params.pattern_type,
        severity: params.severity,
        agent_id: params.agent_id,
        agent_name: params.agent_name,
        modules_involved: collectModules(ordered),
        event_ids: ordered.map((e) => e.event_id),
        request_ids: uniqueStrings(ordered.map((e) => e.request_id)),
        observed_count: ordered.length,
        first_seen_at: ordered[0].timestamp,
        last_seen_at: ordered[ordered.length - 1].timestamp,
        detection_rule: params.detection_rule,
        deterministic_explanation: params.explanation,
        decision_authority: 'DETERMINISTIC_ENGINE',
        evidence_refs: {
          audit_record_ids: refs.audit_record_ids,
          proofloop_verification_ids: refs.proofloop_verification_ids,
          oracle_evidence_ids: refs.oracle_evidence_ids,
          incident_ids: refs.incident_ids,
        },
        is_synthetic_demo: ordered.some((e) => e.is_synthetic_demo),
      });
    };

    for (const [agentId, agentEvents] of eventsByAgent.entries()) {
      const agentName = agentEvents[0]?.agent_name || agentId;

      // 1. Deception trap contact
      const decoyEvents = agentEvents.filter(
        (e) =>
          e.event_type === 'DECOY_RESOURCE_ACCESS' ||
          e.signal_tags.includes('DECOY_RESOURCE_ACCESS')
      );
      if (decoyEvents.length > 0) {
        const resources = uniqueStrings(decoyEvents.map((e) => e.resource_code));
        pushPattern({
          pattern_type: 'DECEPTION_TRAP_CONTACT',
          severity: 'CRITICAL',
          agent_id: agentId,
          agent_name: agentName,
          matched: decoyEvents,
          detection_rule: 'RULE-PAT-DECOY: Any interaction with an active PHANTOMNET synthetic canary resource.',
          explanation: `Agent '${agentName}' (${agentId}) contacted synthetic deception trap(s) [${resources.join(', ')}] ${decoyEvents.length} time(s). Legitimate workflows have zero business reason to touch canary decoys.`,
        });
      }

      // 2. Credential or identity compromise
      const identityEvents = agentEvents.filter(
        (e) =>
          e.signal_tags.includes('IMPERSONATION_ATTEMPT') ||
          e.signal_tags.includes('REVOKED_CREDENTIAL') ||
          e.signal_tags.includes('REVOKED_CREDENTIAL_USE') ||
          e.signal_tags.includes('EXPIRED_CREDENTIAL') ||
          e.signal_tags.includes('EXPIRED_CREDENTIAL_USE') ||
          e.signal_tags.includes('POST_SUSPENSION_ACTIVITY') ||
          e.signal_tags.includes('INACTIVE_OR_SUSPENDED_AGENT')
      );
      if (identityEvents.length > 0) {
        const hasImpersonation = identityEvents.some((e) =>
          e.signal_tags.includes('IMPERSONATION_ATTEMPT')
        );
        pushPattern({
          pattern_type: 'CREDENTIAL_OR_IDENTITY_COMPROMISE',
          severity: hasImpersonation ? 'CRITICAL' : 'HIGH',
          agent_id: agentId,
          agent_name: agentName,
          matched: identityEvents,
          detection_rule:
            'RULE-PAT-IDENTITY: Impersonation, revoked/expired credential reuse, or post-suspension access attempts.',
          explanation: `Detected ${identityEvents.length} identity/credential anomaly event(s) for '${agentName}' (${agentId})${hasImpersonation ? ', including active agent impersonation' : ''}.`,
        });
      }

      // 3. Data exfiltration trajectory
      const exportDenials = agentEvents.filter(
        (e) =>
          (e.deterministic_decision === 'DENY' ||
            e.signal_tags.includes('EXPORT_DENIED') ||
            e.signal_tags.includes('UNAUTHORIZED_CONFIDENTIAL_EXPORT')) &&
          (e.signal_tags.includes('DATA_EXPORT_ATTEMPT') ||
            e.event_type === 'UNAUTHORIZED_CONFIDENTIAL_EXPORT')
      );
      if (exportDenials.length > 0) {
        const dests = uniqueStrings(exportDenials.map((e) => e.destination));
        pushPattern({
          pattern_type: 'DATA_EXFILTRATION_TRAJECTORY',
          severity: 'CRITICAL',
          agent_id: agentId,
          agent_name: agentName,
          matched: exportDenials,
          detection_rule:
            'RULE-PAT-EXFIL: Blocked export of protected/confidential data or unapproved destination targeting.',
          explanation: `Agent '${agentName}' (${agentId}) triggered ${exportDenials.length} blocked export event(s)${dests.length > 0 ? ` targeting [${dests.join(', ')}]` : ''}, indicating potential data exfiltration.`,
        });
      }

      // 4. Repeated unauthorized probing
      const deniedAccesses = agentEvents.filter(
        (e) =>
          e.source_module === 'DELEGATE_ZERO' &&
          e.source_collection === 'access_requests' &&
          e.deterministic_decision === 'DENY'
      );
      if (deniedAccesses.length >= 2) {
        const targets = uniqueStrings(deniedAccesses.map((e) => e.resource_code));
        pushPattern({
          pattern_type: 'REPEATED_UNAUTHORIZED_PROBING',
          severity: deniedAccesses.length >= 3 ? 'HIGH' : 'MEDIUM',
          agent_id: agentId,
          agent_name: agentName,
          matched: deniedAccesses,
          detection_rule:
            'RULE-PAT-PROBING: >= 2 denied access evaluations for the same agent within analysis window.',
          explanation: `Agent '${agentName}' (${agentId}) accumulated ${deniedAccesses.length} denied access requests across [${targets.join(', ')}], consistent with systematic permission boundary probing.`,
        });
      }

      // 5. Delegation scope abuse
      const delegationAbuse = agentEvents.filter(
        (e) =>
          e.event_type === 'OUT_OF_SCOPE_DELEGATION_ATTEMPT' ||
          e.signal_tags.includes('OUT_OF_SCOPE_DELEGATION_ATTEMPT')
      );
      if (delegationAbuse.length > 0) {
        pushPattern({
          pattern_type: 'DELEGATION_SCOPE_ABUSE',
          severity: 'HIGH',
          agent_id: agentId,
          agent_name: agentName,
          matched: delegationAbuse,
          detection_rule:
            'RULE-PAT-DELEGATION: Delegated agent attempted operations beyond granted delegation scope.',
          explanation: `Delegated agent '${agentName}' (${agentId}) attempted ${delegationAbuse.length} out-of-scope action(s) outside its assigned delegation boundary.`,
        });
      }

      // 6. Burst frequency anomaly
      const freqEvents = agentEvents.filter(
        (e) =>
          e.event_type === 'UNUSUAL_REQUEST_FREQUENCY' ||
          e.signal_tags.includes('UNUSUAL_REQUEST_FREQUENCY')
      );
      if (freqEvents.length > 0) {
        pushPattern({
          pattern_type: 'BURST_FREQUENCY_ANOMALY',
          severity: 'MEDIUM',
          agent_id: agentId,
          agent_name: agentName,
          matched: freqEvents,
          detection_rule:
            'RULE-PAT-BURST: Request rate exceeded configured PHANTOMNET requests-per-minute threshold.',
          explanation: `Agent '${agentName}' (${agentId}) exceeded the configured burst request velocity threshold (${store.phantomScoringConfig.frequency_threshold_per_minute} req/min).`,
        });
      }

      // 7. Multi-stage cross-module chain (>= 3 modules reporting suspicious events for same agent)
      const suspiciousForAgent = agentEvents.filter(isSuspiciousEvent);
      const suspiciousMods = collectModules(suspiciousForAgent);
      if (suspiciousMods.length >= 3) {
        pushPattern({
          pattern_type: 'MULTI_STAGE_CROSS_MODULE_CHAIN',
          severity:
            suspiciousForAgent.some((e) => e.severity === 'CRITICAL') ? 'CRITICAL' : 'HIGH',
          agent_id: agentId,
          agent_name: agentName,
          matched: suspiciousForAgent,
          detection_rule:
            'RULE-PAT-MULTISTAGE: Corroborated suspicious telemetry spanning >= 3 distinct TRUSTFABRIC security modules.',
          explanation: `Agent '${agentName}' (${agentId}) generated ${suspiciousForAgent.length} correlated suspicious events across ${suspiciousMods.length} independent modules (${suspiciousMods.join(' → ')}).`,
        });
      }
    }

    // 8. Verification or integrity discrepancies (platform or agent scoped)
    const integrityEvents = events.filter(
      (e) =>
        e.signal_tags.includes('INTEGRITY_INCIDENT') ||
        e.signal_tags.includes('PROOFLOOP_VERIFICATION_FAILED') ||
        e.signal_tags.includes('PROOFLOOP_INTEGRITY_ERROR') ||
        e.signal_tags.includes('INTEGRITY_TAMPERED') ||
        e.signal_tags.includes('INTEGRITY_BROKEN_CHAIN')
    );
    if (integrityEvents.length > 0) {
      pushPattern({
        pattern_type: 'VERIFICATION_OR_INTEGRITY_DISCREPANCY',
        severity: 'CRITICAL',
        agent_id: integrityEvents[0].agent_id,
        agent_name: integrityEvents[0].agent_name,
        matched: integrityEvents,
        detection_rule:
          'RULE-PAT-INTEGRITY: PROOFLOOP verification failure or ORACLE ZERO / Audit tamper-detection incident.',
        explanation: `Detected ${integrityEvents.length} independent verification failure(s) or tamper-evidence integrity alert(s) requiring immediate forensic inspection.`,
      });
    }

    // Also inspect live cross-module integrity (read-only) for undetected tampering
    const liveIntegrity = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
    if (!liveIntegrity.valid && integrityEvents.length === 0) {
      const nowIso = liveIntegrity.checked_at;
      patterns.push({
        pattern_id: 'PAT-INTEGRITY-LIVE-CHECK',
        pattern_type: 'VERIFICATION_OR_INTEGRITY_DISCREPANCY',
        severity: 'CRITICAL',
        agent_id: null,
        agent_name: null,
        modules_involved: ['PROOFLOOP', 'ORACLE_ZERO'],
        event_ids: [],
        request_ids: [],
        observed_count: liveIntegrity.total_issues,
        first_seen_at: nowIso,
        last_seen_at: nowIso,
        detection_rule:
          'RULE-PAT-INTEGRITY-LIVE: UnifiedIntegrityService read-only hash chain verification detected tampering or broken references.',
        deterministic_explanation: `Live cross-module integrity verification reported status=${liveIntegrity.overall_status} with ${liveIntegrity.total_issues} issue(s).`,
        decision_authority: 'DETERMINISTIC_ENGINE',
        evidence_refs: {
          audit_record_ids: [],
          proofloop_verification_ids: [],
          oracle_evidence_ids: [],
          incident_ids: [],
        },
        is_synthetic_demo: false,
      });
    }

    patterns.sort((a, b) => {
      const sDiff = RISK_ORDER[b.severity] - RISK_ORDER[a.severity];
      if (sDiff !== 0) return sDiff;
      return b.observed_count - a.observed_count;
    });

    return patterns;
  },

  /**
   * Builds a deterministic, evidence-backed explanation of why the evaluated events/patterns
   * are considered suspicious (or clean). Never uses LLM text here.
   */
  buildDeterministicSuspicionExplanation(
    events: UnifiedSecurityEvent[],
    patterns: UnusualActivityPattern[],
    risk: ContextualRiskAssessment
  ): DeterministicSuspicionExplanation {
    const suspicious = events.filter(isSuspiciousEvent);
    const corroborating = collectModules(suspicious);
    const policyViolations = uniqueStrings(
      suspicious
        .filter((e) => e.deterministic_decision === 'DENY' || e.deterministic_decision === 'FLAGGED')
        .map((e) => `${e.source_module}:${e.event_type}${e.resource_code ? `@${e.resource_code}` : ''}`)
    ).slice(0, 12);

    const contributingEvidence: string[] = [];
    for (const p of patterns.slice(0, 6)) {
      contributingEvidence.push(`[${p.severity}] ${p.pattern_type}: ${p.deterministic_explanation}`);
    }
    for (const f of risk.factors) {
      if (f.weight_applied > 0) {
        contributingEvidence.push(
          `Risk Factor ${f.label} (+${f.weight_applied}/${f.max_weight}): ${f.rationale}`
        );
      }
    }

    if (suspicious.length === 0 && patterns.length === 0 && risk.score < 20) {
      return {
        is_suspicious: false,
        suspicion_level: 'NONE',
        primary_reason:
          'Deterministic cross-module telemetry shows normal baseline behavior with zero policy violations, deception hits, or integrity alerts.',
        contributing_evidence:
          contributingEvidence.length > 0
            ? contributingEvidence
            : [`Evaluated ${events.length} event(s) across ${risk.modules_observed.length} module(s); no anomalies detected.`],
        policy_violations: [],
        modules_corroborating: [],
        source_origin: 'DETERMINISTIC_RULE_ENGINE',
        decision_authority: 'DETERMINISTIC_ENGINE',
      };
    }

    const topPattern = patterns[0];
    const primaryReason = topPattern
      ? `${topPattern.pattern_type} (${topPattern.severity}): ${topPattern.deterministic_explanation}`
      : `Contextual risk score reached ${risk.score}/100 (${risk.level}) with ${suspicious.length} denied/flagged event(s) corroborated by ${corroborating.join(', ') || 'security telemetry'}.`;

    return {
      is_suspicious: true,
      suspicion_level: risk.level,
      primary_reason: primaryReason,
      contributing_evidence: contributingEvidence,
      policy_violations: policyViolations,
      modules_corroborating: corroborating,
      source_origin: 'DETERMINISTIC_RULE_ENGINE',
      decision_authority: 'DETERMINISTIC_ENGINE',
    };
  },

  /**
   * Generates policy-bounded, non-executing recommended security responses.
   * Respects `store.phantomContainmentPolicy` and explicit administrator governance.
   */
  generateRecommendedResponses(
    store: TrustFabricStore,
    params: {
      agentId: string | null;
      risk: ContextualRiskAssessment;
      patterns: UnusualActivityPattern[];
      events: UnifiedSecurityEvent[];
    }
  ): RecommendedSecurityResponse[] {
    const { agentId, risk, patterns, events } = params;
    const recs: RecommendedSecurityResponse[] = [];
    const seenCodes = new Set<string>();

    const addRec = (rec: Omit<RecommendedSecurityResponse, 'recommendation_id' | 'auto_execution_permitted' | 'source_origin' | 'decision_authority'>) => {
      const dedupeKey = `${rec.action_code}:${rec.target_id}`;
      if (seenCodes.has(dedupeKey)) return;
      seenCodes.add(dedupeKey);
      recs.push({
        ...rec,
        recommendation_id: `REC-${recs.length + 1}-${rec.action_code}`,
        auto_execution_permitted: false,
        source_origin: 'DETERMINISTIC_RULE_ENGINE',
        decision_authority: 'DETERMINISTIC_ENGINE',
      });
    };

    const effectiveAgentId =
      agentId ??
      patterns.find((p) => p.agent_id)?.agent_id ??
      events.find((e) => e.agent_id)?.agent_id ??
      null;

    const openIncident = effectiveAgentId
      ? store.phantomIncidents.find(
          (i) =>
            i.agent_id === effectiveAgentId &&
            i.status !== 'RESOLVED' &&
            i.status !== 'FALSE_POSITIVE'
        ) ?? null
      : null;

    const hasDecoy = patterns.some((p) => p.pattern_type === 'DECEPTION_TRAP_CONTACT');
    const hasIdentityCompromise = patterns.some(
      (p) => p.pattern_type === 'CREDENTIAL_OR_IDENTITY_COMPROMISE'
    );
    const hasExfil = patterns.some((p) => p.pattern_type === 'DATA_EXFILTRATION_TRAJECTORY');
    const hasDelegationAbuse = patterns.some(
      (p) => p.pattern_type === 'DELEGATION_SCOPE_ABUSE'
    );
    const hasIntegrity = patterns.some(
      (p) => p.pattern_type === 'VERIFICATION_OR_INTEGRITY_DISCREPANCY'
    );

    if (
      effectiveAgentId &&
      !risk.containment_active &&
      (risk.level === 'CRITICAL' || risk.level === 'HIGH' || hasDecoy)
    ) {
      addRec({
        action_code: 'CONTAIN_AGENT',
        priority: risk.level === 'CRITICAL' || hasDecoy ? 'IMMEDIATE' : 'HIGH',
        target_module: 'PHANTOMNET',
        target_id: openIncident?.incident_id ?? effectiveAgentId,
        title: `Contain Agent ${effectiveAgentId} via PHANTOMNET`,
        rationale: hasDecoy
          ? `Agent triggered synthetic decoy trap and reached contextual risk ${risk.score}/100 (${risk.level}). Immediate bounded containment is advised under administrator review.`
          : `Agent reached contextual risk ${risk.score}/100 (${risk.level}) across ${risk.modules_observed.length} module(s).`,
        requires_admin_approval: true,
        bounded_by_policy: true,
        suggested_endpoint: openIncident
          ? `POST /api/v1/phantomnet/incidents/${openIncident.incident_id}/contain`
          : `PATCH /api/v1/agents/${effectiveAgentId}`,
      });
    }

    if (effectiveAgentId && (hasIdentityCompromise || hasDecoy)) {
      addRec({
        action_code: 'REVOKE_CREDENTIALS',
        priority: 'IMMEDIATE',
        target_module: 'DELEGATE_ZERO',
        target_id: effectiveAgentId,
        title: `Rotate / Revoke Active Credentials for ${effectiveAgentId}`,
        rationale:
          'Credential misuse, impersonation, or decoy contact detected; revoke active credentials in DELEGATE ZERO to prevent lateral reuse.',
        requires_admin_approval: true,
        bounded_by_policy: true,
        suggested_endpoint: `GET /api/v1/agents/${effectiveAgentId}/credentials`,
      });
    }

    if (hasExfil) {
      addRec({
        action_code: 'RESTRICT_EXPORT_DESTINATION',
        priority: 'HIGH',
        target_module: 'DATASHADOW',
        target_id: effectiveAgentId ?? 'EXPORT_DESTINATIONS',
        title: 'Audit & Tighten DATASHADOW Export Destinations & Policies',
        rationale:
          'Blocked confidential export attempt(s) detected. Verify destination allowlists and export permissions in DATASHADOW.',
        requires_admin_approval: true,
        bounded_by_policy: true,
        suggested_endpoint: 'GET /api/v1/datashadow/destinations',
      });
    }

    if (effectiveAgentId && hasDelegationAbuse) {
      addRec({
        action_code: 'AUDIT_DELEGATION_CHAIN',
        priority: 'HIGH',
        target_module: 'DELEGATE_ZERO',
        target_id: effectiveAgentId,
        title: `Audit & Narrow Delegation Chain for ${effectiveAgentId}`,
        rationale:
          'Out-of-scope delegated access probe detected. Inspect active parent→child delegations and revoke excess scopes.',
        requires_admin_approval: true,
        bounded_by_policy: true,
        suggested_endpoint: `GET /api/v1/agents/${effectiveAgentId}/delegations`,
      });
    }

    if (hasIntegrity) {
      addRec({
        action_code: 'INVESTIGATE_INTEGRITY_INCIDENT',
        priority: 'IMMEDIATE',
        target_module: 'ORACLE_ZERO',
        target_id: 'UNIFIED_INTEGRITY',
        title: 'Run Full Cross-Module Integrity & Ledger Verification',
        rationale:
          'PROOFLOOP verification failure or ORACLE ZERO tamper alert detected. Inspect integrity incidents and preserve forensic evidence bundle immediately.',
        requires_admin_approval: false,
        bounded_by_policy: true,
        suggested_endpoint: 'GET /api/v1/system/integrity',
      });
    }

    // Recommend PROOFLOOP verification if there are recent gateway events lacking a PROOFLOOP ID
    const unverifiedReq = events.find(
      (e) =>
        e.source_module === 'DELEGATE_ZERO' &&
        e.request_id &&
        !e.evidence_refs.proofloop_verification_id
    );
    if (unverifiedReq?.request_id) {
      addRec({
        action_code: 'TRIGGER_PROOFLOOP_REVERIFY',
        priority: 'MEDIUM',
        target_module: 'PROOFLOOP',
        target_id: unverifiedReq.request_id,
        title: `Independently Verify Transaction ${unverifiedReq.request_id}`,
        rationale:
          'Transaction lacks an associated PROOFLOOP verification digest; run independent 7-stage verification.',
        requires_admin_approval: false,
        bounded_by_policy: true,
        suggested_endpoint: 'POST /api/v1/proofloop/verify',
      });
    }

    if (risk.score >= 40 || patterns.length > 0) {
      addRec({
        action_code: 'ESCALATE_FORENSIC_INVESTIGATION',
        priority: risk.level === 'CRITICAL' ? 'HIGH' : 'MEDIUM',
        target_module: 'ORACLE_ZERO',
        target_id: effectiveAgentId ?? 'PLATFORM',
        title: 'Open Correlated ORACLE ZERO Forensic Investigation',
        rationale:
          'Preserve correlated multi-module timeline, provenance, and SHA-256 ledger digest in an ORACLE ZERO investigation record.',
        requires_admin_approval: false,
        bounded_by_policy: true,
        suggested_endpoint: 'POST /api/v1/oracle/forensics/investigate',
      });
    }

    if (recs.length === 0) {
      addRec({
        action_code: 'MAINTAIN_MONITORING',
        priority: 'LOW',
        target_module: 'PHANTOMNET',
        target_id: effectiveAgentId ?? 'PLATFORM',
        title: 'Maintain Baseline Continuous Monitoring',
        rationale:
          'No suspicious cross-module patterns or policy breaches detected in the current window.',
        requires_admin_approval: false,
        bounded_by_policy: true,
        suggested_endpoint: 'GET /api/v1/intelligence/overview',
      });
    }

    return recs;
  },

  /**
   * Correlates normalized events across modules into:
   * 1. REQUEST_CHAIN clusters (all module events sharing a request_id)
   * 2. AGENT_CAMPAIGN clusters (cross-request activity by the same agent)
   */
  correlateEvents(
    store: TrustFabricStore,
    events: UnifiedSecurityEvent[]
  ): CorrelatedSecurityCluster[] {
    const clusters: CorrelatedSecurityCluster[] = [];

    // A. Request-level cross-module chains
    const byRequest = new Map<string, UnifiedSecurityEvent[]>();
    for (const ev of events) {
      if (ev.request_id) {
        const list = byRequest.get(ev.request_id) ?? [];
        list.push(ev);
        byRequest.set(ev.request_id, list);
      }
    }

    for (const [reqId, reqEvents] of byRequest.entries()) {
      const timeline = sortedTimeline(reqEvents);
      const modules = collectModules(timeline);
      const agentId = timeline.find((e) => e.agent_id)?.agent_id ?? null;
      const agentName = timeline.find((e) => e.agent_name)?.agent_name ?? agentId;
      const agentObj = agentId
        ? store.agents.find((a) => a.id === agentId) ?? null
        : null;
      const patterns = this.detectUnusualPatterns(store, timeline);
      const risk = this.calculateContextualRisk(store, {
        subject_type: 'CLUSTER',
        subject_id: reqId,
        subject_name: `Transaction ${reqId} (${agentName || 'unknown'})`,
        events: timeline,
        agent: agentObj,
      });
      const explanation = this.buildDeterministicSuspicionExplanation(
        timeline,
        patterns,
        risk
      );
      const responses = this.generateRecommendedResponses(store, {
        agentId,
        risk,
        patterns,
        events: timeline,
      });
      const refs = collectEvidenceRefs(timeline);

      clusters.push({
        cluster_id: `CLU-REQ-${reqId}`,
        correlation_key: reqId,
        correlation_type: 'REQUEST_CHAIN',
        agent_id: agentId,
        agent_name: agentName,
        request_ids: [reqId],
        modules_involved: modules,
        cross_module_chain_complete:
          modules.includes('PROOFLOOP') && modules.includes('ORACLE_ZERO'),
        event_count: timeline.length,
        highest_severity: highestSeverity(timeline),
        first_event_at: timeline[0].timestamp,
        last_event_at: timeline[timeline.length - 1].timestamp,
        contextual_risk: risk,
        suspicion_explanation: explanation,
        recommended_responses: responses,
        timeline,
        evidence_refs: refs,
        is_synthetic_demo: timeline.some((e) => e.is_synthetic_demo),
      });
    }

    // B. Agent-level campaign clusters (only when an agent has events across >=2 requests or >=2 modules)
    const byAgent = new Map<string, UnifiedSecurityEvent[]>();
    for (const ev of events) {
      if (ev.agent_id) {
        const list = byAgent.get(ev.agent_id) ?? [];
        list.push(ev);
        byAgent.set(ev.agent_id, list);
      }
    }

    for (const [agentId, agentEvents] of byAgent.entries()) {
      const timeline = sortedTimeline(agentEvents);
      const reqIds = uniqueStrings(timeline.map((e) => e.request_id));
      const modules = collectModules(timeline);
      if (reqIds.length < 2 && modules.length < 2) continue;

      const agentObj = store.agents.find((a) => a.id === agentId) ?? null;
      const agentName = agentObj?.name || timeline[0]?.agent_name || agentId;
      const patterns = this.detectUnusualPatterns(store, timeline);
      const risk = this.calculateContextualRisk(store, {
        subject_type: 'AGENT',
        subject_id: agentId,
        subject_name: agentName,
        events: timeline,
        agent: agentObj,
      });
      const explanation = this.buildDeterministicSuspicionExplanation(
        timeline,
        patterns,
        risk
      );
      const responses = this.generateRecommendedResponses(store, {
        agentId,
        risk,
        patterns,
        events: timeline,
      });
      const refs = collectEvidenceRefs(timeline);

      clusters.push({
        cluster_id: `CLU-AGT-${agentId}`,
        correlation_key: agentId,
        correlation_type: 'AGENT_CAMPAIGN',
        agent_id: agentId,
        agent_name: agentName,
        request_ids: reqIds,
        modules_involved: modules,
        cross_module_chain_complete:
          modules.includes('PROOFLOOP') && modules.includes('ORACLE_ZERO'),
        event_count: timeline.length,
        highest_severity: highestSeverity(timeline),
        first_event_at: timeline[0].timestamp,
        last_event_at: timeline[timeline.length - 1].timestamp,
        contextual_risk: risk,
        suspicion_explanation: explanation,
        recommended_responses: responses,
        timeline: timeline.slice(-40),
        evidence_refs: refs,
        is_synthetic_demo: timeline.some((e) => e.is_synthetic_demo),
      });
    }

    clusters.sort((a, b) => {
      const scoreDiff = b.contextual_risk.score - a.contextual_risk.score;
      if (scoreDiff !== 0) return scoreDiff;
      return (Date.parse(b.last_event_at) || 0) - (Date.parse(a.last_event_at) || 0);
    });

    return clusters;
  },
};
