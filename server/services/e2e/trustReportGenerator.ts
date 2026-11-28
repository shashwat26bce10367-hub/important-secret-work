import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import { redactSecrets } from '../../security/secretsSanitizer.ts';
import type { TrustFabricStore } from '../../store.ts';
import type { E2eTrustTransactionRecord } from '../../types.ts';
import { redactSensitiveText } from '../demo/demoTimelineService.ts';

export const E2E_UNRESOLVED_LIMITATIONS = [
  'All Stage 5D lifecycle executions run strictly inside an isolated process-local synthetic environment (SIM-AGT-* entities only).',
  'Process-local in-memory evidence and transaction state do not provide autonomous durable persistence across Cloud Run instance restarts unless explicitly committed via operator-authenticated Firestore REST recovery.',
  'AI advisory output, when configured, is strictly non-authorizing and cannot override deterministic gateway, policy, or response controls.',
  'Synthetic scenario results validate deterministic platform controls and must not be represented as independent third-party certification or live internet operational accuracy.',
] as const;

function sanitizeReportValue(value: unknown): unknown {
  if (typeof value === 'string') {
    return redactSecrets(redactSensitiveText(value));
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeReportValue(item));
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const lower = k.toLowerCase();
      if (
        lower.includes('secret') ||
        lower === 'salt' ||
        lower.includes('token') ||
        lower.includes('password') ||
        lower.includes('api_key')
      ) {
        out[k] = '[REDACTED]';
      } else {
        out[k] = sanitizeReportValue(v);
      }
    }
    return out;
  }
  return value;
}

function escapeHtml(raw: string): string {
  return redactSecrets(raw)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export const TrustReportGenerator = {
  computeReportDigest(record: E2eTrustTransactionRecord): string {
    return sha256Hex(
      canonicalJsonStringify({
        transaction_id: record.transaction_id,
        scenario_id: record.scenario_id,
        started_at: record.started_at,
        verdict: record.verdict.outcome,
        evidence_complete: record.evidence_completeness?.complete ?? false,
        independent_verified: record.verification?.overall_verified ?? false,
        oracle_digest: record.oracle_recording?.lifecycle_digest ?? null,
      })
    );
  },

  buildJsonReport(
    store: TrustFabricStore,
    record: E2eTrustTransactionRecord
  ): Record<string, unknown> {
    const proofloopRefs = store.proofLoopRecords
      .filter((r) =>
        (record.verification?.proofloop_verification_ids ?? []).includes(
          r.verification_id
        )
      )
      .map((r) => ({
        verification_id: r.verification_id,
        request_id: r.request_id,
        status: r.verification_status,
        verified_at: r.verification_timestamp,
        chain_hash: r.evidence_digest,
      }));

    const oracleRefs = store.oracleEvidence
      .filter((e) =>
        (record.oracle_recording?.oracle_evidence_ids ?? []).includes(
          e.evidence_id
        )
      )
      .map((e) => ({
        evidence_id: e.evidence_id,
        evidence_type: e.evidence_type,
        source_module: e.source_module,
        provenance_category: e.provenance_category,
        evidence_digest: e.evidence_digest,
        recorded_timestamp: e.recorded_timestamp,
      }));

    const missingEvidence = [
      ...(record.evidence_completeness?.missing_required_artifacts ?? []),
      ...(record.evidence_completeness?.anomalies.map(
        (a) => `${a.anomaly_type}: ${a.detail}`
      ) ?? []),
    ];

    const payload = {
      report_type: 'TRUSTFABRIC_NEXUS_STAGE5D_E2E_TRUST_INVESTIGATION_REPORT',
      stage: '5D',
      generated_at: new Date().toISOString(),
      report_digest: record.report_digest ?? this.computeReportDigest(record),
      transaction_summary: {
        transaction_id: record.transaction_id,
        attempt_number: record.attempt_number,
        retry_of_transaction_id: record.retry_of_transaction_id,
        status: record.status,
        provenance: record.provenance,
        is_synthetic: record.is_synthetic,
        initiating_operator: record.initiating_operator,
        initiating_role: record.initiating_role,
        started_at: record.started_at,
        completed_at: record.completed_at,
        duration_ms: record.duration_ms,
        current_stage: record.current_stage,
      },
      attack_scenario: {
        scenario_id: record.scenario_id,
        scenario_title: record.scenario_title,
        scenario_category: record.scenario_category,
        target_resource_code: record.target_resource_code,
        target_destination: record.target_destination,
        attack_request_ids: record.attack_request_ids,
        simulation_run_id: record.simulation_run_id,
      },
      target_synthetic_agent: {
        agent_id: record.target_synthetic_agent_id,
        agent_name: record.target_synthetic_agent_name,
        auxiliary_agent_id: record.auxiliary_synthetic_agent_id,
        victim_agent_id: record.victim_synthetic_agent_id,
        synthetic_isolation_enforced: true,
      },
      detection_results: record.detection,
      intelligence_analysis: record.analysis
        ? {
            unified_analysis_id: record.analysis.unified_analysis_id,
            behavioral_analysis_id: record.analysis.behavioral_analysis_id,
            contextual_risk_score: record.analysis.contextual_risk_score,
            contextual_risk_level: record.analysis.contextual_risk_level,
            behavioral_risk_score: record.analysis.behavioral_risk_score,
            behavioral_detection_status:
              record.analysis.behavioral_detection_status,
            behavioral_baseline_type: record.analysis.behavioral_baseline_type,
            behavioral_baseline_available:
              record.analysis.behavioral_baseline_available,
            correlated_request_ids: record.analysis.correlated_request_ids,
            correlated_clusters_count:
              record.analysis.correlated_clusters_count,
            unusual_patterns: record.analysis.unusual_patterns,
            ai_advisory_status: record.analysis.ai_advisory_status,
            ai_advisory_authority: record.analysis.ai_advisory_authority,
            ai_advisory_summary: record.analysis.ai_advisory_summary,
          }
        : null,
      risk_explanation: record.analysis
        ? {
            stage5c_explanation_id: record.analysis.stage5c_explanation_id,
            deterministic_authority: record.analysis.deterministic_authority,
            composite_explainable_score:
              record.analysis.composite_explainable_score,
            confidence: record.analysis.confidence,
            evidence_coverage: record.analysis.evidence_coverage,
            double_counting_prevented:
              record.analysis.double_counting_prevented,
            deduplicated_evidence_count:
              record.analysis.deduplicated_evidence_count,
            factor_explanations: record.analysis.factor_explanations,
          }
        : null,
      policy_decision: record.decision,
      approval_details: {
        response_mode: record.response_mode_used,
        requires_approval: record.decision?.requires_approval ?? false,
        requested_by_actor:
          record.response?.requested_by_actor ?? record.initiating_operator,
        approved_by_actor: record.response?.approved_by_actor ?? null,
        dual_control_satisfied:
          record.response?.dual_control_satisfied ?? false,
        plan_binding_verified: record.response?.plan_binding_verified ?? false,
      },
      response_execution: record.response,
      independent_verification: record.verification,
      proofloop_references: {
        verification_ids:
          record.verification?.proofloop_verification_ids ?? [],
        chain_intact: record.verification?.proofloop_chain_intact ?? false,
        chain_status:
          record.verification?.proofloop_chain_status ?? 'NOT_EVALUATED',
        records: proofloopRefs,
      },
      oracle_zero_evidence_references: {
        recorded: record.oracle_recording?.recorded ?? false,
        primary_oracle_evidence_id:
          record.oracle_recording?.primary_oracle_evidence_id ?? null,
        primary_ledger_entry_id:
          record.oracle_recording?.primary_ledger_entry_id ?? null,
        lifecycle_digest: record.oracle_recording?.lifecycle_digest ?? null,
        oracle_integrity_verified:
          record.oracle_recording?.oracle_integrity_verified ?? false,
        evidence_records: oracleRefs,
        audit_record_ids: record.oracle_recording?.audit_record_ids ?? [],
      },
      causal_evidence_graph: record.evidence_completeness,
      fault_injection: record.fault_injection,
      final_verdict: record.verdict,
      missing_evidence: missingEvidence,
      unresolved_limitations: [...E2E_UNRESOLVED_LIMITATIONS],
      stages: record.stages,
      timeline: record.timeline,
    };

    return sanitizeReportValue(payload) as Record<string, unknown>;
  },

  renderHtmlReport(
    store: TrustFabricStore,
    record: E2eTrustTransactionRecord
  ): string {
    const json = this.buildJsonReport(store, record);
    const stageRows = record.stage_order
      .map((sName) => {
        const st = record.stages[sName];
        return `
        <tr>
          <td>${st.order}</td>
          <td><code>${escapeHtml(st.stage)}</code></td>
          <td><span class="badge status-${escapeHtml(st.status)}">${escapeHtml(st.status)}</span></td>
          <td>${st.duration_ms} ms</td>
          <td>${escapeHtml(redactSensitiveText(st.summary))}</td>
          <td><code>${escapeHtml(st.evidence_ids.join(', ') || '-')}</code></td>
        </tr>`;
      })
      .join('');

    const checkRows = (record.verification?.state_checks ?? [])
      .map(
        (chk) => `
        <tr>
          <td><code>${escapeHtml(chk.check_name)}</code></td>
          <td><code>${escapeHtml(chk.target_id)}</code></td>
          <td>${escapeHtml(chk.expected_state)}</td>
          <td>${escapeHtml(chk.observed_state)}</td>
          <td><span class="badge ${chk.passed ? 'status-COMPLETED' : 'status-FAILED'}">${chk.passed ? 'PASSED' : 'FAILED'}</span></td>
        </tr>`
      )
      .join('');

    const missingList = ((json.missing_evidence as string[]) ?? [])
      .map((m) => `<li>${escapeHtml(m)}</li>`)
      .join('');

    const limitationsList = E2E_UNRESOLVED_LIMITATIONS.map(
      (lim) => `<li>${escapeHtml(lim)}</li>`
    ).join('');

    return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>TRUSTFABRIC NEXUS · Stage 5D End-to-End Trust Verification Report · ${escapeHtml(record.transaction_id)}</title>
  <style>
    body { font-family: ui-sans-serif, system-ui, sans-serif; background: #060a12; color: #e2e8f0; margin: 0; padding: 32px; line-height: 1.5; }
    .container { max-width: 1140px; margin: 0 auto; }
    .header { border-bottom: 1px solid #1e293b; padding-bottom: 16px; margin-bottom: 20px; }
    h1 { font-size: 22px; margin: 0 0 6px; color: #38bdf8; }
    h2 { font-size: 14px; margin: 22px 0 10px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.06em; }
    .meta { font-size: 12px; color: #94a3b8; }
    .card { background: #0f172a; border: 1px solid #1e293b; border-radius: 8px; padding: 16px; margin-bottom: 16px; }
    .verdict { font-size: 18px; font-weight: 700; color: #34d399; margin-bottom: 6px; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { border-bottom: 1px solid #1e293b; text-align: left; padding: 8px 10px; vertical-align: top; }
    th { color: #94a3b8; font-weight: 600; background: #0b1220; }
    code { font-family: ui-monospace, monospace; font-size: 11px; color: #93c5fd; }
    .badge { font-weight: 700; font-size: 11px; }
    .status-COMPLETED { color: #34d399; }
    .status-BLOCKED { color: #fb923c; }
    .status-FAILED, .status-UNAVAILABLE { color: #f87171; }
    .status-PENDING, .status-SKIPPED, .status-NOT_APPLICABLE { color: #94a3b8; }
    ul { margin: 6px 0; padding-left: 20px; font-size: 12px; color: #cbd5e1; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>TRUSTFABRIC NEXUS · Stage 5D End-to-End Trust Verification Report</h1>
      <div class="meta">Transaction ID: <code>${escapeHtml(record.transaction_id)}</code> · Scenario: ${escapeHtml(record.scenario_title)} (<code>${escapeHtml(record.scenario_id)}</code>) · Provenance: <code>${escapeHtml(record.provenance)}</code></div>
    </div>

    <div class="card">
      <div class="verdict">Final Verdict: ${escapeHtml(record.verdict.outcome)}</div>
      <div>${escapeHtml(record.verdict.summary)}</div>
      <div class="meta" style="margin-top:8px;">Operator: ${escapeHtml(record.initiating_operator)} (${escapeHtml(record.initiating_role)}) · Target Synthetic Agent: <code>${escapeHtml(record.target_synthetic_agent_id)}</code> · Resource: <code>${escapeHtml(record.target_resource_code)}</code> · Mode: <code>${escapeHtml(record.response_mode_used)}</code></div>
    </div>

    <h2>Eight-Stage Lifecycle Execution</h2>
    <div class="card" style="padding:0;overflow-x:auto;">
      <table>
        <thead>
          <tr><th>#</th><th>Stage</th><th>Status</th><th>Duration</th><th>Summary</th><th>Evidence IDs</th></tr>
        </thead>
        <tbody>${stageRows}</tbody>
      </table>
    </div>

    <h2>Independent Post-Execution Verification (Stage 6: VERIFY)</h2>
    <div class="card" style="padding:0;overflow-x:auto;">
      <table>
        <thead>
          <tr><th>Check</th><th>Target</th><th>Expected State</th><th>Observed State</th><th>Result</th></tr>
        </thead>
        <tbody>${checkRows || '<tr><td colspan="5">No verification state checks executed.</td></tr>'}</tbody>
      </table>
    </div>

    <h2>Missing Evidence &amp; Causal Completeness</h2>
    <div class="card">
      <div><strong>Completeness Score:</strong> ${Math.round((record.evidence_completeness?.completeness_score ?? 0) * 100)}% · <strong>Causal Nodes:</strong> ${record.evidence_completeness?.total_nodes ?? 0} · <strong>Anomalies:</strong> ${record.evidence_completeness?.anomalies.length ?? 0}</div>
      ${missingList ? `<ul>${missingList}</ul>` : '<div class="meta" style="margin-top:6px;">All required lifecycle evidence artifacts verified present.</div>'}
    </div>

    <h2>Unresolved Runtime Limitations</h2>
    <div class="card">
      <ul>${limitationsList}</ul>
    </div>
  </div>
</body>
</html>`;
  },
};
