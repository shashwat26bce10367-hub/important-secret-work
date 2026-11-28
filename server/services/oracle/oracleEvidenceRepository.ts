import type { TrustFabricStore } from '../../store.ts';
import type {
  DecisionType,
  OracleEvidenceRecord,
  OracleEvidenceType,
  OracleIntegrityStatus,
  OracleProvenanceCategory,
  OracleSourceModule,
} from '../../types.ts';

export class DuplicateOracleEvidenceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DuplicateOracleEvidenceError';
  }
}

const SENSITIVE_KEY_PATTERN =
  /(secret|password|passwd|token|api[_-]?key|private[_-]?key|credential|authorization|raw[_-]?payload|stored[_-]?payload|bearer|cookie)/i;

/**
 * Recursively strips raw credentials, secrets, private keys, and confidential payload contents
 * so ORACLE ZERO only indexes safe bounded forensic metadata and cryptographic references.
 */
export function sanitizeOracleMetadata(
  input: Record<string, unknown> | undefined | null,
  depth = 0
): Record<string, unknown> {
  if (!input || typeof input !== 'object' || Array.isArray(input) || depth > 3) {
    return {};
  }
  const out: Record<string, unknown> = {};
  let keysAdded = 0;
  for (const [k, v] of Object.entries(input)) {
    if (keysAdded >= 30) break;
    const safeKey = k.slice(0, 64);
    if (SENSITIVE_KEY_PATTERN.test(safeKey)) {
      continue;
    }
    if (v === null || typeof v === 'boolean') {
      out[safeKey] = v;
      keysAdded += 1;
    } else if (typeof v === 'number') {
      out[safeKey] = Number.isFinite(v) ? v : 0;
      keysAdded += 1;
    } else if (typeof v === 'string') {
      if (v.startsWith('tf_live_') || v.startsWith('tf_demo_') || v.startsWith('tf_admin_')) {
        out[safeKey] = '[REDACTED_CREDENTIAL]';
      } else {
        out[safeKey] = v.slice(0, 300);
      }
      keysAdded += 1;
    } else if (Array.isArray(v)) {
      out[safeKey] = v
        .slice(0, 20)
        .filter((item) => item === null || typeof item === 'string' || typeof item === 'number' || typeof item === 'boolean')
        .map((item) => (typeof item === 'string' ? item.slice(0, 120) : item));
      keysAdded += 1;
    } else if (typeof v === 'object') {
      out[safeKey] = sanitizeOracleMetadata(v as Record<string, unknown>, depth + 1);
      keysAdded += 1;
    }
  }
  return out;
}

export interface OracleEvidenceSearchFilter {
  q?: string | null;
  source_module?: OracleSourceModule | null;
  evidence_type?: OracleEvidenceType | null;
  agent_id?: string | null;
  task_id?: string | null;
  request_id?: string | null;
  resource_id?: string | null;
  incident_id?: string | null;
  verification_id?: string | null;
  decision?: DecisionType | null;
  severity?: 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | null;
  integrity_status?: OracleIntegrityStatus | null;
  provenance_category?: OracleProvenanceCategory | null;
  include_synthetic?: boolean;
  from_timestamp?: string | null;
  to_timestamp?: string | null;
  limit?: number;
  offset?: number;
}

export const OracleEvidenceRepository = {
  appendEvidence(
    store: TrustFabricStore,
    record: OracleEvidenceRecord
  ): OracleEvidenceRecord {
    if (store.oracleEvidence.some((e) => e.evidence_id === record.evidence_id)) {
      throw new DuplicateOracleEvidenceError(
        `Duplicate ORACLE ZERO evidence_id '${record.evidence_id}' rejected.`
      );
    }
    store.oracleEvidence.push(record);
    return record;
  },

  getById(
    store: TrustFabricStore,
    evidenceId: string
  ): OracleEvidenceRecord | null {
    return (
      store.oracleEvidence.find((e) => e.evidence_id === evidenceId) ?? null
    );
  },

  findBySourceRecord(
    store: TrustFabricStore,
    sourceModule: OracleSourceModule,
    sourceRecordId: string,
    evidenceType?: OracleEvidenceType
  ): OracleEvidenceRecord | null {
    return (
      store.oracleEvidence.find(
        (e) =>
          e.source_module === sourceModule &&
          e.source_record_id === sourceRecordId &&
          (evidenceType ? e.evidence_type === evidenceType : true)
      ) ?? null
    );
  },

  latestEvidenceDigest(store: TrustFabricStore): string {
    const last = store.oracleEvidence[store.oracleEvidence.length - 1];
    return last ? last.evidence_digest : '0'.repeat(64);
  },

  listEvidence(
    store: TrustFabricStore,
    filter: OracleEvidenceSearchFilter = {}
  ): { items: OracleEvidenceRecord[]; total_matching: number } {
    const qLower = filter.q ? filter.q.trim().toLowerCase() : null;
    const fromMs = filter.from_timestamp ? Date.parse(filter.from_timestamp) : NaN;
    const toMs = filter.to_timestamp ? Date.parse(filter.to_timestamp) : NaN;

    const matching = store.oracleEvidence.filter((rec) => {
      if (filter.source_module && rec.source_module !== filter.source_module) return false;
      if (filter.evidence_type && rec.evidence_type !== filter.evidence_type) return false;
      if (filter.agent_id && rec.agent_id !== filter.agent_id) return false;
      if (filter.task_id) {
        const tid = filter.task_id;
        const metaTask =
          typeof rec.metadata?.task_id === 'string' ? rec.metadata.task_id : null;
        const metaRoot =
          typeof rec.metadata?.root_task_id === 'string'
            ? rec.metadata.root_task_id
            : null;
        const metaCorr =
          typeof rec.metadata?.correlation_id === 'string'
            ? rec.metadata.correlation_id
            : null;
        const matched =
          rec.request_id === tid ||
          rec.source_record_id === tid ||
          metaTask === tid ||
          metaRoot === tid ||
          metaCorr === tid ||
          rec.provenance_reference.includes(tid) ||
          rec.summary.includes(tid);
        if (!matched) return false;
      }
      if (filter.request_id && rec.request_id !== filter.request_id) return false;
      if (filter.resource_id && rec.resource_id !== filter.resource_id) return false;
      if (filter.incident_id && rec.incident_id !== filter.incident_id) return false;
      if (
        filter.verification_id &&
        rec.proofloop_verification_id !== filter.verification_id &&
        rec.source_record_id !== filter.verification_id
      ) {
        return false;
      }
      if (filter.decision && rec.decision !== filter.decision) return false;
      if (filter.severity && rec.severity !== filter.severity) return false;
      if (filter.integrity_status && rec.integrity_status !== filter.integrity_status) {
        return false;
      }
      if (
        filter.provenance_category &&
        rec.provenance_category !== filter.provenance_category
      ) {
        return false;
      }
      if (filter.include_synthetic === false && rec.is_synthetic_demo) {
        return false;
      }
      if (Number.isFinite(fromMs)) {
        const evMs = Date.parse(rec.event_timestamp);
        if (Number.isFinite(evMs) && evMs < fromMs) return false;
      }
      if (Number.isFinite(toMs)) {
        const evMs = Date.parse(rec.event_timestamp);
        if (Number.isFinite(evMs) && evMs > toMs) return false;
      }
      if (qLower) {
        const hay = [
          rec.evidence_id,
          rec.evidence_type,
          rec.source_module,
          rec.source_record_id,
          rec.request_id ?? '',
          rec.agent_id ?? '',
          rec.resource_id ?? '',
          rec.summary,
          rec.provenance_reference,
          rec.proofloop_verification_id ?? '',
          rec.audit_record_id ?? '',
          rec.incident_id ?? '',
        ]
          .join(' ')
          .toLowerCase();
        if (!hay.includes(qLower)) return false;
      }
      return true;
    });

    const ordered = [...matching].reverse();
    const offset = Math.max(0, filter.offset ?? 0);
    const limit = Math.min(Math.max(1, filter.limit ?? 100), 500);
    return {
      items: ordered.slice(offset, offset + limit),
      total_matching: ordered.length,
    };
  },
};
