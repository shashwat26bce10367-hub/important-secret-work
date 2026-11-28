import crypto from 'node:crypto';
import type { TrustFabricStore } from '../../store.ts';
import type {
  UnifiedInvestigationReport,
  UnifiedSignalProvenance,
  UnifiedSignalSourceModule,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import { UnifiedAgentRiskEngine } from './unifiedAgentRiskEngine.ts';
import { UnifiedSecuritySignalCollector } from './unifiedSecuritySignalCollector.ts';
import { UnifiedThreatCampaignEngine } from './unifiedThreatCampaignEngine.ts';

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export interface GenerateInvestigationReportInput {
  targetType: 'AGENT' | 'CAMPAIGN';
  targetId: string;
  includeSynthetic?: boolean;
  format?: 'JSON' | 'HTML';
}

export class UnifiedInvestigationReportGenerator {
  /**
   * Generates a complete 14-section UnifiedInvestigationReport for an AGENT or CAMPAIGN,
   * indexes it into AuditService and ORACLE ZERO, and returns both JSON and optional HTML rendering.
   */
  static generateReport(
    store: TrustFabricStore,
    input: GenerateInvestigationReportInput,
    actor = 'security-investigator',
  ): {
    report: UnifiedInvestigationReport;
    html?: string;
  } {
    const includeSynthetic = input.includeSynthetic ?? true;
    const generatedAt = new Date().toISOString();
    const reportId = `RPT-7F-${String(++store.aiRiskSequence).padStart(4, '0')}`;

    const campaigns = UnifiedThreatCampaignEngine.buildCampaigns(store, {
      includeSynthetic,
    });

    let involvedAgentIds: string[] = [];
    let matchedCampaigns = campaigns;

    if (input.targetType === 'AGENT') {
      involvedAgentIds = [input.targetId];
      matchedCampaigns = campaigns.filter((c) =>
        c.involvedAgents.includes(input.targetId),
      );
    } else {
      const targetCamp = campaigns.find((c) => c.campaignId === input.targetId);
      matchedCampaigns = targetCamp ? [targetCamp] : [];
      involvedAgentIds = targetCamp ? targetCamp.involvedAgents : [];
    }

    const primaryAgentId = involvedAgentIds[0] ?? input.targetId;
    const assessment = UnifiedAgentRiskEngine.assessAgentRisk(
      store,
      primaryAgentId,
      {
        includeSynthetic,
        actor,
        persist: true,
      },
    );

    const allSignals = UnifiedSecuritySignalCollector.collectSignals(store, {
      includeSynthetic,
    });
    const scopedSignals =
      input.targetType === 'AGENT'
        ? allSignals.filter((s) => s.agentId === input.targetId)
        : matchedCampaigns.length > 0
        ? matchedCampaigns[0].orderedEvents
        : allSignals.filter((s) =>
            s.agentId ? involvedAgentIds.includes(s.agentId) : false,
          );

    const containsSyntheticEvidence =
      scopedSignals.some((s) => s.synthetic) ||
      assessment.syntheticIncluded ||
      matchedCampaigns.some((c) => c.synthetic);

    const provenanceClassification: UnifiedSignalProvenance = containsSyntheticEvidence
      ? 'SYNTHETIC_DEMO_EVIDENCE'
      : matchedCampaigns.length > 0
      ? 'CORRELATED_EVIDENCE'
      : 'LIVE_BACKEND_EVIDENCE';

    const agentDetails = involvedAgentIds.map((id) => {
      const ag = store.agents.find((a) => a.id === id);
      return {
        agentId: id,
        name: ag?.name ?? `Agent ${id}`,
        role: ag?.role ?? 'Operations',
        status: ag?.status ?? 'UNKNOWN',
        trustScore: ag?.trust_score ?? 50,
      };
    });

    const resources = Array.from(
      new Set(
        scopedSignals
          .map((s) => s.targetResource)
          .filter((r): r is string => Boolean(r)),
      ),
    );

    const involvedSecurityModules = Array.from(
      new Set(scopedSignals.map((s) => s.sourceModule)),
    ) as UnifiedSignalSourceModule[];

    const attackTimeline = scopedSignals.map((s, idx) => ({
      sequence: idx + 1,
      timestamp: s.timestamp,
      eventId: s.eventId,
      sourceModule: s.sourceModule,
      actorOrAgent: s.agentId ?? s.actorId,
      action: s.observedAction,
      targetResource: s.targetResource,
      decision: s.policyDecision,
      severity: s.severity,
      provenance: s.provenance,
    }));

    const relevantDecisions = store.aiRiskEnforcementDecisions.filter(
      (d) =>
        involvedAgentIds.includes(d.agentId) ||
        (input.targetType === 'CAMPAIGN' && d.campaignId === input.targetId),
    );

    const auditRecordIds = Array.from(
      new Set([
        ...scopedSignals
          .map((s) => s.evidenceReferences.auditRecordId)
          .filter((x): x is string => Boolean(x)),
        ...relevantDecisions
          .map((d) => d.evidenceReferences.auditRecordId)
          .filter((x): x is string => Boolean(x)),
        ...(assessment.evidenceReferences.auditRecordId
          ? [assessment.evidenceReferences.auditRecordId]
          : []),
      ]),
    );

    const oracleEvidenceIds = Array.from(
      new Set([
        ...scopedSignals
          .map((s) => s.evidenceReferences.oracleEvidenceId)
          .filter((x): x is string => Boolean(x)),
        ...relevantDecisions
          .map((d) => d.evidenceReferences.oracleEvidenceId)
          .filter((x): x is string => Boolean(x)),
        ...(assessment.evidenceReferences.oracleEvidenceId
          ? [assessment.evidenceReferences.oracleEvidenceId]
          : []),
      ]),
    );

    const oracleLedgerEntryIds = Array.from(
      new Set([
        ...scopedSignals
          .map((s) => s.evidenceReferences.oracleLedgerEntryId)
          .filter((x): x is string => Boolean(x)),
        ...relevantDecisions
          .map((d) => d.evidenceReferences.oracleLedgerEntryId)
          .filter((x): x is string => Boolean(x)),
        ...(assessment.evidenceReferences.oracleLedgerEntryId
          ? [assessment.evidenceReferences.oracleLedgerEntryId]
          : []),
      ]),
    );

    const proofLoopVerificationIds = Array.from(
      new Set([
        ...scopedSignals
          .map((s) => s.evidenceReferences.proofLoopVerificationId)
          .filter((x): x is string => Boolean(x)),
        ...relevantDecisions
          .map((d) => d.evidenceReferences.proofLoopVerificationId)
          .filter((x): x is string => Boolean(x)),
        ...(assessment.evidenceReferences.proofLoopVerificationId
          ? [assessment.evidenceReferences.proofLoopVerificationId]
          : []),
      ]),
    );

    const anyVerifiedContainment = relevantDecisions.some(
      (d) =>
        (d.selectedAction === 'CONTAIN' ||
          d.selectedAction === 'SUSPEND_AGENT' ||
          d.selectedAction === 'REVOKE_CREDENTIAL' ||
          d.selectedAction === 'QUARANTINE') &&
        d.verificationResult?.status === 'ENFORCEMENT_VERIFIED',
    );
    const anyBrokenOrIncomplete =
      assessment.dataQualityStatus === 'BROKEN_EVIDENCE_CHAIN_DETECTED' ||
      relevantDecisions.some(
        (d) =>
          d.verificationResult?.status === 'EVIDENCE_INCOMPLETE' ||
          d.verificationResult?.status === 'VERIFICATION_UNAVAILABLE' ||
          d.verificationResult?.status === 'ENFORCEMENT_FAILED',
      );

    let finalInvestigationVerdict: UnifiedInvestigationReport['sections']['finalInvestigationVerdict'];
    if (anyBrokenOrIncomplete) {
      finalInvestigationVerdict = 'EVIDENCE_INCOMPLETE_OR_DEGRADED';
    } else if (anyVerifiedContainment) {
      finalInvestigationVerdict = containsSyntheticEvidence
        ? 'SYNTHETIC_SCENARIO_VALIDATED'
        : 'THREAT_CONTAINED_AND_VERIFIED';
    } else if (
      assessment.riskClassification === 'CRITICAL' ||
      assessment.riskClassification === 'HIGH'
    ) {
      finalInvestigationVerdict = 'HIGH_RISK_REQUIRES_ENFORCEMENT';
    } else if (matchedCampaigns.length > 0) {
      finalInvestigationVerdict = 'ACTIVE_CAMPAIGN_UNDER_INVESTIGATION';
    } else if (containsSyntheticEvidence) {
      finalInvestigationVerdict = 'SYNTHETIC_SCENARIO_VALIDATED';
    } else {
      finalInvestigationVerdict = 'NOMINAL_AUTHORIZED_ACTIVITY';
    }

    const executiveSummary = [
      `Stage 7F Unified Investigation Report ${reportId} for ${input.targetType} '${input.targetId}'.`,
      `Evaluated ${scopedSignals.length} normalized security signal(s) across ${involvedSecurityModules.length} module(s).`,
      `Deterministic risk score: ${assessment.riskScore}/100 (${assessment.riskClassification}), top contributing factor: ${assessment.topContributingFactor}.`,
      `Correlated threat campaigns: ${matchedCampaigns.length}. Enforcement decisions: ${relevantDecisions.length}.`,
      `Contains synthetic evidence: ${containsSyntheticEvidence ? 'YES (labeled SYNTHETIC_DEMO_EVIDENCE)' : 'NO (LIVE_BACKEND_EVIDENCE)'}.`,
      `Final Investigation Verdict: ${finalInvestigationVerdict}.`,
    ].join(' ');

    const canonicalDigestInput = JSON.stringify({
      reportId,
      targetType: input.targetType,
      targetId: input.targetId,
      riskScore: assessment.riskScore,
      classification: assessment.riskClassification,
      signalsCount: scopedSignals.length,
      campaignsCount: matchedCampaigns.length,
      decisionsCount: relevantDecisions.length,
      finalInvestigationVerdict,
    });
    const reportDigest = crypto
      .createHash('sha256')
      .update(canonicalDigestInput)
      .digest('hex');

    const report: UnifiedInvestigationReport = {
      reportId,
      generatedAt,
      generatedBy: actor,
      targetType: input.targetType,
      targetId: input.targetId,
      containsSyntheticEvidence,
      provenanceClassification,
      sections: {
        executiveSummary,
        investigationScope: {
          targetType: input.targetType,
          targetId: input.targetId,
          includeSynthetic,
          evaluatedWindow: 'FULL_AUTHORITATIVE_STORE_HISTORY',
          totalSignalsInspected: scopedSignals.length,
        },
        agentAndResourceDetails: {
          agents: agentDetails,
          resources,
        },
        attackTimeline,
        involvedSecurityModules,
        riskScoreAndCalculation: {
          assessmentId: assessment.assessmentId,
          riskScore: assessment.riskScore,
          classification: assessment.riskClassification,
          confidence: assessment.confidence,
          formulaVersion: assessment.formulaVersion,
          factors: assessment.factors,
        },
        evidenceReferences: {
          auditRecordIds,
          oracleEvidenceIds,
          oracleLedgerEntryIds,
          proofLoopVerificationIds,
          reportIntegrityDigest: reportDigest,
        },
        correlationAnalysis: {
          campaignsCount: matchedCampaigns.length,
          campaigns: matchedCampaigns.map((c) => ({
            campaignId: c.campaignId,
            pattern: c.attackPattern,
            confidence: c.confidence,
            causalLinksCount: c.causalLinks.length,
            summary: `${c.title} (${c.category}) involving [${c.involvedAgents.join(', ')}]`,
          })),
        },
        policyDecisions: relevantDecisions.map((d) => ({
          decisionId: d.decisionId,
          policyId: d.policyId,
          selectedAction: d.selectedAction,
          reason: d.decisionReason,
          timestamp: d.timestamp,
        })),
        enforcementActions: relevantDecisions.map((d) => ({
          decisionId: d.decisionId,
          action: d.selectedAction,
          executionStatus: d.executionResult.status,
          executedAt: d.executionResult.executedAt,
          detail: d.executionResult.detail,
        })),
        independentVerification: relevantDecisions
          .filter((d) => Boolean(d.verificationResult))
          .map((d) => {
            const vr = d.verificationResult!;
            return {
              decisionId: d.decisionId,
              verificationStatus: vr.status,
              verified: vr.verified,
              stateChecksPassed: vr.stateChecks.filter((c) => c.passed).length,
              stateChecksTotal: vr.stateChecks.length,
            };
          }),
        remainingRisks:
          assessment.riskScore >= 40 && !anyVerifiedContainment
            ? [
                `Target ${input.targetId} remains at ${assessment.riskClassification} (${assessment.riskScore}/100) without a verified containment action.`,
                `Recommended deterministic action: ${assessment.deterministicPolicyDecision}.`,
              ]
            : ['No unmitigated high-severity deterministic risk findings remain active.'],
        platformLimitations: [
          ...assessment.dataQualityLimitations,
          'Runtime evidence is maintained in process-local RAM unless committed to Firestore recovery snapshots.',
          'AI advisory narratives are non-binding and excluded from deterministic enforcement decisions.',
        ],
        finalInvestigationVerdict,
      },
      auditRecordId: null,
      oracleEvidenceId: null,
      reportDigest,
    };

    store.aiRiskInvestigationReports.push(report);

    if (store.auditRecordingAvailable) {
      const auditRec = AuditService.recordAuditEvent(store, {
        request_id: reportId,
        event_type: 'STAGE_7F_INVESTIGATION_REPORT_GENERATED',
        agent_id: primaryAgentId,
        agent_name: assessment.agentName,
        resource_name: `${input.targetType}:${input.targetId}`,
        decision: 'ALLOW',
        severity:
          assessment.riskClassification === 'CRITICAL' ? 'CRITICAL' : 'INFO',
        policy_id: store.aiRiskEnforcementPolicy.policyId,
        summary: `Stage 7F Investigation Report ${reportId} generated for ${input.targetType} ${input.targetId}: verdict=${finalInvestigationVerdict}`,
        payload: {
          reportId,
          targetType: input.targetType,
          targetId: input.targetId,
          finalInvestigationVerdict,
          reportDigest,
        },
      });
      report.auditRecordId = auditRec.id;
    }

    if (store.oracleZeroRecordingAvailable) {
      const indexed = OracleZeroService.indexEvidenceSync(store, {
        evidence_type: 'FORENSIC_INVESTIGATION',
        source_module: 'ORACLE_ZERO',
        source_record_id: reportId,
        request_id: reportId,
        agent_id: primaryAgentId,
        resource_id: `${input.targetType}:${input.targetId}`,
        source_digest: reportDigest,
        decision: 'ALLOW',
        severity:
          assessment.riskClassification === 'CRITICAL' ? 'CRITICAL' : 'INFO',
        audit_record_id: report.auditRecordId,
        summary: `Stage 7F Unified Investigation Report ${reportId} (${finalInvestigationVerdict})`,
        metadata: {
          reportId,
          targetType: input.targetType,
          targetId: input.targetId,
          finalInvestigationVerdict,
        },
        is_synthetic_demo: containsSyntheticEvidence,
        actor_reference: actor,
      });
      report.oracleEvidenceId = indexed.evidence.evidence_id;
    }

    const html =
      input.format === 'HTML' ? this.renderHtmlReport(report) : undefined;

    return { report, html };
  }

  /**
   * Renders a safe, self-contained HTML forensic investigation report with strict HTML escaping.
   */
  static renderHtmlReport(report: UnifiedInvestigationReport): string {
    const s = report.sections;
    const timelineRows = s.attackTimeline
      .map(
        (t) => `
        <tr>
          <td>${t.sequence}</td>
          <td>${escapeHtml(t.timestamp)}</td>
          <td>${escapeHtml(t.eventId)}</td>
          <td>${escapeHtml(t.sourceModule)}</td>
          <td>${escapeHtml(t.actorOrAgent ?? 'N/A')}</td>
          <td>${escapeHtml(t.action)}</td>
          <td>${escapeHtml(t.decision)}</td>
          <td>${escapeHtml(t.severity)}</td>
          <td>${escapeHtml(t.provenance)}</td>
        </tr>`,
      )
      .join('');

    const factorRows = s.riskScoreAndCalculation.factors
      .map(
        (f) => `
        <tr>
          <td>${escapeHtml(f.factorName)}</td>
          <td>${f.factorScore}</td>
          <td>${f.factorWeight.toFixed(2)}</td>
          <td>${f.weightedContribution.toFixed(2)}</td>
          <td>${f.confidence}%</td>
          <td>${escapeHtml(f.explanation)}</td>
        </tr>`,
      )
      .join('');

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>TRUSTFABRIC NEXUS — Stage 7F Investigation Report ${escapeHtml(report.reportId)}</title>
  <style>
    body { font-family: monospace; background: #070B12; color: #F1F5F9; padding: 24px; line-height: 1.5; }
    h1, h2 { color: #00F0FF; border-bottom: 1px solid #1E293B; padding-bottom: 6px; }
    .meta { background: #0D131F; border: 1px solid #1E293B; padding: 12px; margin-bottom: 16px; }
    table { width: 100%; border-collapse: collapse; margin-bottom: 20px; font-size: 12px; }
    th, td { border: 1px solid #1E293B; padding: 6px 8px; text-align: left; }
    th { background: #131C2E; color: #00F0FF; }
  </style>
</head>
<body>
  <h1>TRUSTFABRIC NEXUS — STAGE 7F UNIFIED INVESTIGATION REPORT</h1>
  <div class="meta">
    <div><strong>Report ID:</strong> ${escapeHtml(report.reportId)}</div>
    <div><strong>Generated At:</strong> ${escapeHtml(report.generatedAt)} | <strong>By:</strong> ${escapeHtml(report.generatedBy)}</div>
    <div><strong>Target:</strong> ${escapeHtml(report.targetType)} / ${escapeHtml(report.targetId)}</div>
    <div><strong>Provenance:</strong> ${escapeHtml(report.provenanceClassification)} | <strong>Synthetic Evidence Included:</strong> ${report.containsSyntheticEvidence ? 'YES' : 'NO'}</div>
    <div><strong>Final Verdict:</strong> ${escapeHtml(s.finalInvestigationVerdict)}</div>
    <div><strong>Report SHA-256 Digest:</strong> ${escapeHtml(report.reportDigest)}</div>
  </div>
  <h2>1. Executive Summary</h2>
  <p>${escapeHtml(s.executiveSummary)}</p>
  <h2>2. Deterministic Risk Calculation (${s.riskScoreAndCalculation.riskScore}/100 — ${escapeHtml(s.riskScoreAndCalculation.classification)})</h2>
  <table>
    <thead>
      <tr><th>Factor</th><th>Score</th><th>Weight</th><th>Weighted</th><th>Confidence</th><th>Explanation</th></tr>
    </thead>
    <tbody>${factorRows}</tbody>
  </table>
  <h2>3. Chronological Attack & Telemetry Timeline (${s.attackTimeline.length} Events)</h2>
  <table>
    <thead>
      <tr><th>#</th><th>Timestamp</th><th>Event ID</th><th>Module</th><th>Agent/Actor</th><th>Action</th><th>Decision</th><th>Severity</th><th>Provenance</th></tr>
    </thead>
    <tbody>${timelineRows}</tbody>
  </table>
  <h2>4. Remaining Risks & Platform Limitations</h2>
  <ul>
    ${s.remainingRisks.map((r) => `<li>${escapeHtml(r)}</li>`).join('')}
    ${s.platformLimitations.map((l) => `<li>[Limitation] ${escapeHtml(l)}</li>`).join('')}
  </ul>
</body>
</html>`;
  }
}
