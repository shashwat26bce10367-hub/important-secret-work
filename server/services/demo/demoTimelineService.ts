import crypto from 'node:crypto';
import type {
  DemoLifecycleStageName,
  DemoRunRecord,
  DemoStageExecutionStatus,
  DemoTimelineEntry,
} from '../../types.ts';

export function redactSensitiveText(input: string): string {
  return input
    .replace(/tf_[A-Za-z0-9_-]{4,}/g, '[REDACTED_AGENT_SECRET]')
    .replace(/Bearer\s+[A-Za-z0-9._-]{8,}/gi, 'Bearer [REDACTED_TOKEN]')
    .replace(/AIza[0-9A-Za-z_-]{10,}/g, '[REDACTED_API_KEY]')
    .replace(/(secret_hash|secretHash|rawSecret|api_key|apiKey|salt)\s*[:=]\s*[^\s,;}"']+/gi, '$1=[REDACTED]');
}

export function appendTimelineEntry(
  run: DemoRunRecord,
  params: {
    step_index: number;
    stage: DemoLifecycleStageName;
    title: string;
    module: string;
    event_id?: string | null;
    description: string;
    execution_status: DemoStageExecutionStatus;
    evidence_ref?: string | null;
    audit_record_id?: string | null;
    proofloop_verification_id?: string | null;
    oracle_evidence_id?: string | null;
    duration_ms?: number;
  }
): DemoTimelineEntry {
  const entry: DemoTimelineEntry = {
    entry_id: `DTL-${crypto.randomBytes(4).toString('hex').toUpperCase()}`,
    step_index: params.step_index,
    stage: params.stage,
    title: params.title,
    module: params.module,
    timestamp: new Date().toISOString(),
    event_id: params.event_id ?? null,
    description: redactSensitiveText(params.description),
    execution_status: params.execution_status,
    evidence_ref: params.evidence_ref ?? null,
    audit_record_id: params.audit_record_id ?? null,
    proofloop_verification_id: params.proofloop_verification_id ?? null,
    oracle_evidence_id: params.oracle_evidence_id ?? null,
    duration_ms: Math.max(0, Math.round(params.duration_ms ?? 1)),
    provenance: 'SYNTHETIC_DEMO',
  };

  run.timeline.push(entry);
  run.updated_at = entry.timestamp;
  return entry;
}
