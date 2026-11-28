import crypto from 'node:crypto';
import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import type {
  OracleEvidenceRecord,
  OracleLedgerEntry,
  OraclePersistenceScope,
  OracleSourceModule,
} from '../../types.ts';

export const ORACLE_LEDGER_GENESIS_HASH = '0'.repeat(64);
export const ORACLE_EVIDENCE_GENESIS_DIGEST = '0'.repeat(64);
export const ORACLE_LEDGER_VERSION = 'oracle-zero-ledger-1.0.0';

export class DuplicateOracleLedgerEntryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DuplicateOracleLedgerEntryError';
  }
}

function genLedgerId(seq: number): string {
  const rand = crypto.randomBytes(4).toString('hex').toUpperCase();
  return `OLG-${String(seq).padStart(6, '0')}-${rand}`;
}

/**
 * Deterministic canonical SHA-256 digest of immutable ORACLE ZERO evidence core fields.
 * Excludes mutable bookkeeping fields (exported_count, last_verified_at, persistence_scope, integrity_status)
 * so digest stability is preserved while any tampering of evidence content is immediately detected.
 */
export function computeOracleEvidenceDigest(
  record: Pick<
    OracleEvidenceRecord,
    | 'evidence_id'
    | 'evidence_type'
    | 'source_module'
    | 'source_record_id'
    | 'request_id'
    | 'agent_id'
    | 'resource_id'
    | 'event_timestamp'
    | 'recorded_timestamp'
    | 'provenance_category'
    | 'provenance_reference'
    | 'source_digest'
    | 'previous_evidence_digest'
    | 'retention_classification'
    | 'decision'
    | 'severity'
    | 'proofloop_verification_id'
    | 'proofloop_status'
    | 'audit_record_id'
    | 'incident_id'
    | 'summary'
    | 'metadata'
    | 'is_synthetic_demo'
  >
): string {
  const canonical = canonicalJsonStringify({
    evidence_id: record.evidence_id,
    evidence_type: record.evidence_type,
    source_module: record.source_module,
    source_record_id: record.source_record_id,
    request_id: record.request_id,
    agent_id: record.agent_id,
    resource_id: record.resource_id,
    event_timestamp: record.event_timestamp,
    recorded_timestamp: record.recorded_timestamp,
    provenance_category: record.provenance_category,
    provenance_reference: record.provenance_reference,
    source_digest: record.source_digest,
    previous_evidence_digest: record.previous_evidence_digest,
    retention_classification: record.retention_classification,
    decision: record.decision,
    severity: record.severity,
    proofloop_verification_id: record.proofloop_verification_id,
    proofloop_status: record.proofloop_status,
    audit_record_id: record.audit_record_id,
    incident_id: record.incident_id,
    summary: record.summary,
    metadata: record.metadata,
    is_synthetic_demo: record.is_synthetic_demo,
  });
  return sha256Hex(canonical);
}

/**
 * Deterministic canonical SHA-256 hash of a sequential ORACLE ZERO ledger entry.
 */
export function computeOracleLedgerHash(
  entry: Omit<OracleLedgerEntry, 'current_ledger_hash' | 'persistence_scope'>
): string {
  const canonical = canonicalJsonStringify({
    ledger_entry_id: entry.ledger_entry_id,
    sequence_number: entry.sequence_number,
    evidence_id: entry.evidence_id,
    event_type: entry.event_type,
    source_module: entry.source_module,
    event_timestamp: entry.event_timestamp,
    recorded_timestamp: entry.recorded_timestamp,
    actor_reference: entry.actor_reference,
    request_reference: entry.request_reference,
    evidence_digest: entry.evidence_digest,
    previous_ledger_hash: entry.previous_ledger_hash,
    ledger_version: entry.ledger_version,
    is_synthetic_demo: entry.is_synthetic_demo,
  });
  return sha256Hex(canonical);
}

// Per-store async serialization lock to prevent sequence/hash races on concurrent appends
const ledgerAppendQueues = new WeakMap<TrustFabricStore, Promise<unknown>>();

export function runSerializedOracleAppend<T>(
  store: TrustFabricStore,
  fn: () => T | Promise<T>
): Promise<T> {
  const prev = ledgerAppendQueues.get(store) ?? Promise.resolve();
  const next = prev.then(() => fn());
  ledgerAppendQueues.set(
    store,
    next.catch(() => undefined)
  );
  return next;
}

export interface AppendLedgerInput {
  ledger_entry_id?: string;
  evidence_id: string;
  event_type: string;
  source_module: OracleSourceModule;
  event_timestamp: string;
  recorded_timestamp: string;
  actor_reference: string;
  request_reference: string | null;
  evidence_digest: string;
  persistence_scope: OraclePersistenceScope;
  is_synthetic_demo: boolean;
}

export const OracleAuditLedger = {
  latestLedgerHash(store: TrustFabricStore): string {
    const last = store.oracleLedger[store.oracleLedger.length - 1];
    return last ? last.current_ledger_hash : ORACLE_LEDGER_GENESIS_HASH;
  },

  nextSequenceNumber(store: TrustFabricStore): number {
    const maxInLedger = store.oracleLedger.reduce(
      (max, e) => (e.sequence_number > max ? e.sequence_number : max),
      0
    );
    const next = Math.max(store.oracleLedgerSequence, maxInLedger) + 1;
    store.oracleLedgerSequence = next;
    return next;
  },

  appendEntrySync(
    store: TrustFabricStore,
    input: AppendLedgerInput
  ): OracleLedgerEntry {
    const seq = this.nextSequenceNumber(store);
    const entryId = input.ledger_entry_id ?? genLedgerId(seq);
    if (store.oracleLedger.some((e) => e.ledger_entry_id === entryId)) {
      throw new DuplicateOracleLedgerEntryError(
        `Duplicate ORACLE ZERO ledger_entry_id '${entryId}' rejected.`
      );
    }
    if (store.oracleLedger.some((e) => e.sequence_number === seq)) {
      throw new DuplicateOracleLedgerEntryError(
        `Duplicate ORACLE ZERO ledger sequence_number ${seq} rejected.`
      );
    }

    const previousHash = this.latestLedgerHash(store);
    const core = {
      ledger_entry_id: entryId,
      sequence_number: seq,
      evidence_id: input.evidence_id,
      event_type: input.event_type,
      source_module: input.source_module,
      event_timestamp: input.event_timestamp,
      recorded_timestamp: input.recorded_timestamp,
      actor_reference: input.actor_reference,
      request_reference: input.request_reference,
      evidence_digest: input.evidence_digest,
      previous_ledger_hash: previousHash,
      ledger_version: ORACLE_LEDGER_VERSION,
      is_synthetic_demo: input.is_synthetic_demo,
    };

    const currentHash = computeOracleLedgerHash(core);
    const entry: OracleLedgerEntry = {
      ...core,
      current_ledger_hash: currentHash,
      persistence_scope: input.persistence_scope,
    };

    store.oracleLedger.push(entry);
    return entry;
  },

  appendEntryAsync(
    store: TrustFabricStore,
    input: AppendLedgerInput
  ): Promise<OracleLedgerEntry> {
    return runSerializedOracleAppend(store, () => this.appendEntrySync(store, input));
  },

  listEntries(
    store: TrustFabricStore,
    opts: {
      source_module?: OracleSourceModule | null;
      limit?: number;
      offset?: number;
      order?: 'asc' | 'desc';
    } = {}
  ): { entries: OracleLedgerEntry[]; total_matching: number } {
    const filtered = store.oracleLedger.filter((e) => {
      if (opts.source_module && e.source_module !== opts.source_module) {
        return false;
      }
      return true;
    });
    const ordered = opts.order === 'asc' ? [...filtered] : [...filtered].reverse();
    const offset = Math.max(0, opts.offset ?? 0);
    const limit = Math.min(Math.max(1, opts.limit ?? 100), 500);
    return {
      entries: ordered.slice(offset, offset + limit),
      total_matching: ordered.length,
    };
  },
};
