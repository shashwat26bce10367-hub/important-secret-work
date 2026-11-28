import type { TrustFabricStore } from '../../store.ts';
import type { DemoRunRecord } from '../../types.ts';
import { redactSensitiveText } from './demoTimelineService.ts';

export const REPORT_LIMITATIONS_NOTICE =
  'This report covers an isolated synthetic demonstration run (SIM-AGT-DEMO-* entities only). ' +
  'Process-local demonstration state is ephemeral unless explicitly persisted to Firestore by an authorized operator. ' +
  'AI advisory output, when present, is strictly non-authorizing.';

function sanitizeValue(value: unknown): unknown {
  if (typeof value === 'string') {
    return redactSensitiveText(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeValue(item));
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
        out[k] = sanitizeValue(v);
      }
    }
    return out;
  }
  return value;
}

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export const DemoReportGenerator = {
  buildJsonReport(store: TrustFabricStore, run: DemoRunRecord) {
    const sanitizedRun = sanitizeValue({
      ...run,
      internal_context: {
        ...run.internal_context,
      },
    });

    const proofloopRecords = store.proofLoopRecords
      .filter((r) => run.proofloop_verification_ids.includes(r.verification_id))
      .map((r) => ({
        verification_id: r.verification_id,
        request_id: r.request_id,
        status: r.verification_status,
        summary: redactSensitiveText(r.decision_consistency.summary),
        verified_at: r.verification_timestamp,
      }));

    const oracleRecords = store.oracleEvidence
      .filter((e) => run.oracle_evidence_ids.includes(e.evidence_id))
      .map((e) => ({
        evidence_id: e.evidence_id,
        evidence_type: e.evidence_type,
        source_module: e.source_module,
        provenance_category: e.provenance_category,
        evidence_digest: e.evidence_digest,
        indexed_at: e.recorded_timestamp,
      }));

    return {
      report_type: 'TRUSTFABRIC_NEXUS_SIGNATURE_DEMO_INVESTIGATION_REPORT',
      stage: '4F',
      generated_at: new Date().toISOString(),
      provenance: 'SYNTHETIC_SIGNATURE_DEMO',
      limitations_notice: REPORT_LIMITATIONS_NOTICE,
      executive_summary: {
        run_id: run.run_id,
        scenario_id: run.scenario_id,
        scenario_title: run.scenario_title,
        status: run.status,
        verdict_outcome: run.verdict.outcome,
        verdict_summary: run.verdict.summary,
        response_mode_used: run.response_mode_used,
        initiated_by: run.initiated_by,
        started_at: run.started_at,
        completed_at: run.completed_at,
      },
      synthetic_universe: run.synthetic_universe_agents,
      behavioral_analysis: sanitizeValue(run.behavioral_summary),
      unified_intelligence: sanitizeValue(run.intelligence_summary),
      ai_advisory: sanitizeValue(run.ai_advisory),
      automated_response: sanitizeValue(run.response_summary),
      verification_and_evidence: {
        proofloop_summary: run.proofloop_summary,
        proofloop_records: proofloopRecords,
        oracle_records: oracleRecords,
        audit_record_ids: run.audit_record_ids,
        cross_module_integrity: run.cross_module_integrity,
      },
      safety_assertions: run.safety_assertions,
      timeline: sanitizeValue((sanitizedRun as DemoRunRecord).timeline),
    };
  },

  renderHtmlReport(store: TrustFabricStore, run: DemoRunRecord): string {
    const report = this.buildJsonReport(store, run);
    const timelineRows = run.timeline
      .map(
        (t) => `
      <tr>
        <td>${t.step_index + 1}</td>
        <td><code>${escapeHtml(t.stage)}</code></td>
        <td>${escapeHtml(t.module)}</td>
        <td><span class="status status-${escapeHtml(t.execution_status)}">${escapeHtml(t.execution_status)}</span></td>
        <td>${escapeHtml(redactSensitiveText(t.description))}</td>
        <td><code>${escapeHtml(t.evidence_ref || t.audit_record_id || t.proofloop_verification_id || t.oracle_evidence_id || '-')}</code></td>
      </tr>`
      )
      .join('');

    return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>TRUSTFABRIC NEXUS · Stage 4F Investigation Report · ${escapeHtml(run.run_id)}</title>
  <style>
    body { font-family: ui-sans-serif, system-ui, sans-serif; background: #070b14; color: #e2e8f0; margin: 0; padding: 32px; line-height: 1.5; }
    .container { max-width: 1100px; margin: 0 auto; }
    .header { border-bottom: 1px solid #1e293b; padding-bottom: 16px; margin-bottom: 24px; }
    h1 { font-size: 22px; margin: 0 0 6px; color: #38bdf8; }
    h2 { font-size: 15px; margin: 24px 0 10px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.06em; }
    .meta { font-size: 13px; color: #94a3b8; }
    .card { background: #0f172a; border: 1px solid #1e293b; border-radius: 6px; padding: 16px; margin-bottom: 16px; }
    .verdict { font-size: 18px; font-weight: 700; color: #34d399; margin-bottom: 6px; }
    .notice { background: #1e293b; border-left: 3px solid #f59e0b; padding: 12px 14px; font-size: 12px; color: #fde68a; margin-bottom: 20px; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { border-bottom: 1px solid #1e293b; text-align: left; padding: 8px 10px; vertical-align: top; }
    th { color: #94a3b8; font-weight: 600; background: #0b1220; }
    code { font-family: ui-monospace, monospace; font-size: 11px; color: #93c5fd; }
    .status { font-weight: 700; font-size: 11px; }
    .status-COMPLETED { color: #34d399; }
    .status-BLOCKED { color: #fb923c; }
    .status-FAILED, .status-INCOMPLETE { color: #f87171; }
    .status-NOT_TRIGGERED, .status-NOT_APPLICABLE { color: #94a3b8; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>TRUSTFABRIC NEXUS · Compromised Agent Investigation Report</h1>
      <div class="meta">Run ID: <code>${escapeHtml(run.run_id)}</code> · Scenario: ${escapeHtml(run.scenario_title)} · Provenance: <code>SYNTHETIC_SIGNATURE_DEMO</code></div>
    </div>

    <div class="notice">${escapeHtml(REPORT_LIMITATIONS_NOTICE)}</div>

    <div class="card">
      <div class="verdict">${escapeHtml(run.verdict.outcome || 'PENDING')}</div>
      <div>${escapeHtml(run.verdict.summary || 'Verdict not finalized.')}</div>
      <div class="meta" style="margin-top:8px;">Initiated by: ${escapeHtml(run.initiated_by)} · Mode: ${escapeHtml(run.response_mode_used)} · Started: ${escapeHtml(run.started_at)}</div>
    </div>

    <h2>13-Stage Execution &amp; Verification Timeline</h2>
    <div class="card" style="padding:0;overflow-x:auto;">
      <table>
        <thead>
          <tr><th>#</th><th>Stage</th><th>Module</th><th>Status</th><th>Description</th><th>Evidence Ref</th></tr>
        </thead>
        <tbody>${timelineRows}</tbody>
      </table>
    </div>

    <h2>Cross-Module Telemetry &amp; Verification Summary</h2>
    <div class="card">
      <div><strong>Behavioral Anomalies:</strong> ${report.behavioral_analysis ? escapeHtml(String((report.behavioral_analysis as Record<string, unknown>).anomalies_detected ?? 0)) : '0'} · <strong>Highest Risk Score:</strong> ${report.behavioral_analysis ? escapeHtml(String((report.behavioral_analysis as Record<string, unknown>).highest_risk_score ?? 0)) : '0'}</div>
      <div><strong>Unified Contextual Risk:</strong> ${report.unified_intelligence ? escapeHtml(String((report.unified_intelligence as Record<string, unknown>).contextual_risk_score ?? 0)) : '0'} (${report.unified_intelligence ? escapeHtml(String((report.unified_intelligence as Record<string, unknown>).contextual_risk_level ?? 'LOW')) : 'LOW'})</div>
      <div><strong>PROOFLOOP Verified:</strong> ${escapeHtml(String(run.proofloop_summary?.verified_count ?? 0))}/${escapeHtml(String(run.proofloop_summary?.total_checked ?? 0))} · <strong>ORACLE ZERO Evidence Records:</strong> ${escapeHtml(String(run.oracle_evidence_ids.length))} · <strong>Cross-Module Integrity:</strong> ${escapeHtml(run.cross_module_integrity?.overall_status ?? 'NOT_CHECKED')}</div>
    </div>
  </div>
</body>
</html>`;
  },
};
