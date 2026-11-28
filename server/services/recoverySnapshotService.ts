import crypto from 'node:crypto';
import {
  getConfig,
  parseBackupProviderSetting,
  type BackupProviderName,
} from '../config.ts';
import { canonicalJsonStringify, sha256Hex } from '../security/hashing.ts';
import { safeOutboundFetch } from '../security/outboundGuard.ts';
import { SecurityTelemetryService } from '../security/securityTelemetryService.ts';
import type { TrustFabricStore } from '../store.ts';
import type {
  AtomicRecoveryResult,
  AuditRecord,
  OracleEvidenceRecord,
  OracleLedgerEntry,
  OracleProvenanceCategory,
  ProofLoopVerificationRecord,
  RecoverySnapshotDataBundle,
  RecoverySnapshotRecord,
  RecoveryValidationIssue,
  RecoveryValidationResult,
  RuntimePersistenceStatus,
} from '../types.ts';
import { AuditService, GENESIS_HASH } from './auditService.ts';
import {
  ORACLE_LEDGER_GENESIS_HASH,
  computeOracleEvidenceDigest,
  computeOracleLedgerHash,
} from './oracle/oracleAuditLedger.ts';
import {
  PROOFLOOP_GENESIS_DIGEST,
  computeEvidenceDigest as computeProofLoopEvidenceDigest,
} from './proofloop/proofLoopIntegrityService.ts';

export const RECOVERY_SNAPSHOT_SCHEMA_VERSION = 'trustfabric.recovery.v2' as const;
export const HASH_SEMANTICS_DISCLAIMER =
  'SHA-256 digests verify structural consistency with the hashed records and detect post-sealing tampering, but do NOT constitute independent external proof of the original event or autonomous durable persistence across Starter Tier restarts.';

const SHA256_HEX_RE = /^[a-f0-9]{64}$/;
const SAFE_ID_RE = /^[a-zA-Z0-9_-]{2,80}$/;

const VALID_PROVENANCE_CATEGORIES = new Set<OracleProvenanceCategory>([
  'ORIGINAL_SOURCE_EVIDENCE',
  'LIVE_BACKEND_EVIDENCE',
  'CORRELATED_EVIDENCE',
  'DERIVED_EVIDENCE',
  'SYNTHETIC_DEMO_EVIDENCE',
  'OPERATOR_IMPORTED_EVIDENCE',
  'UNVERIFIED_EVIDENCE',
]);

const VALID_AGENT_STATUSES = new Set([
  'ACTIVE',
  'INACTIVE',
  'SUSPENDED',
  'DEACTIVATED',
]);

function deepClone<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

function isValidIsoTimestamp(value: unknown): boolean {
  if (typeof value !== 'string' || value.length < 10) return false;
  return Number.isFinite(Date.parse(value));
}

export function computeRecoverySnapshotDigest(
  snapshot: Pick<
    RecoverySnapshotRecord,
    | 'snapshot_id'
    | 'schema_version'
    | 'created_at'
    | 'created_by'
    | 'source_runtime_version'
    | 'manifest'
    | 'record_counts'
    | 'previous_snapshot_id'
    | 'data'
  >
): string {
  const canonical = canonicalJsonStringify({
    snapshot_id: snapshot.snapshot_id,
    schema_version: snapshot.schema_version,
    created_at: snapshot.created_at,
    created_by: snapshot.created_by,
    source_runtime_version: snapshot.source_runtime_version,
    manifest: snapshot.manifest,
    record_counts: snapshot.record_counts,
    previous_snapshot_id: snapshot.previous_snapshot_id,
    data: snapshot.data,
  });
  return sha256Hex(canonical);
}

function captureDataBundle(store: TrustFabricStore): RecoverySnapshotDataBundle {
  return deepClone({
    agents: store.agents,
    credentials: store.credentials,
    resources: store.resources,
    permissions: store.permissions,
    delegations: store.delegations,
    policies: store.policies,
    destinations: store.destinations,
    accessRequests: store.accessRequests,
    dataEvents: store.dataEvents,
    auditRecords: store.auditRecords,
    ingestReplayMap: store.ingestReplayRecords,
    ingestNonces: store.ingestNonces,
    ingestExports: store.ingestExports,
    decoys: store.decoys,
    phantomThreatEvents: store.phantomThreatEvents,
    phantomIncidents: store.phantomIncidents,
    phantomAlerts: store.phantomAlerts,
    phantomRiskScores: store.phantomRiskScores,
    phantomContainmentActions: store.phantomContainmentActions,
    phantomScoringConfig: store.phantomScoringConfig,
    phantomContainmentPolicy: store.phantomContainmentPolicy,
    proofLoopRecords: store.proofLoopRecords,
    proofLoopIntegrityIncidents: store.proofLoopIntegrityIncidents,
    oracleEvidence: store.oracleEvidence,
    oracleLedger: store.oracleLedger,
    oracleIntegrityIncidents: store.oracleIntegrityIncidents,
    oracleInvestigations: store.oracleInvestigations,
    oracleExports: store.oracleExports,
  });
}

function computeRecordCounts(data: RecoverySnapshotDataBundle): Record<string, number> {
  return {
    agents: data.agents.length,
    credentials: data.credentials.length,
    resources: data.resources.length,
    permissions: data.permissions.length,
    delegations: data.delegations.length,
    policies: data.policies.length,
    destinations: data.destinations.length,
    access_requests: data.accessRequests.length,
    data_events: data.dataEvents.length,
    audit_records: data.auditRecords.length,
    ingest_replay: data.ingestReplayMap.length,
    ingest_nonces: data.ingestNonces.length,
    ingest_exports: data.ingestExports.length,
    decoys: data.decoys.length,
    phantom_threat_events: data.phantomThreatEvents.length,
    phantom_incidents: data.phantomIncidents.length,
    phantom_alerts: data.phantomAlerts.length,
    phantom_risk_scores: data.phantomRiskScores.length,
    phantom_containment_actions: data.phantomContainmentActions.length,
    proofloop_records: data.proofLoopRecords.length,
    proofloop_integrity_incidents: data.proofLoopIntegrityIncidents.length,
    oracle_evidence: data.oracleEvidence.length,
    oracle_ledger: data.oracleLedger.length,
    oracle_integrity_incidents: data.oracleIntegrityIncidents.length,
    oracle_investigations: data.oracleInvestigations.length,
    oracle_exports: data.oracleExports.length,
  };
}

/**
 * Validates a single ORACLE ZERO evidence record before acceptance or recovery.
 * Rejects invalid schemas, missing IDs, invalid timestamps, invalid provenance,
 * malformed hashes, or mismatched recomputed canonical SHA-256 digests.
 */
export function validateEvidenceRecordBeforeAcceptance(
  record: Partial<OracleEvidenceRecord>
): { valid: boolean; issues: string[] } {
  const issues: string[] = [];
  if (!record || typeof record !== 'object') {
    return { valid: false, issues: ['Evidence record must be a non-null object.'] };
  }
  if (!record.evidence_id || !SAFE_ID_RE.test(record.evidence_id)) {
    issues.push(`Invalid evidence_id '${String(record.evidence_id ?? '')}'.`);
  }
  if (!record.source_record_id || typeof record.source_record_id !== 'string' || !record.source_record_id.trim()) {
    issues.push('Missing source_record_id.');
  }
  if (!isValidIsoTimestamp(record.event_timestamp)) {
    issues.push(`Invalid event_timestamp '${String(record.event_timestamp ?? '')}'.`);
  }
  if (!isValidIsoTimestamp(record.recorded_timestamp)) {
    issues.push(`Invalid recorded_timestamp '${String(record.recorded_timestamp ?? '')}'.`);
  }
  if (
    !record.provenance_category ||
    !VALID_PROVENANCE_CATEGORIES.has(record.provenance_category)
  ) {
    issues.push(`Invalid provenance_category '${String(record.provenance_category ?? '')}'.`);
  }
  if (
    record.is_synthetic_demo === true &&
    (record.provenance_category === 'ORIGINAL_SOURCE_EVIDENCE' ||
      record.provenance_category === 'LIVE_BACKEND_EVIDENCE')
  ) {
    issues.push(
      `Synthetic demo evidence cannot claim provenance '${record.provenance_category}'.`
    );
  }
  if (!record.evidence_digest || !SHA256_HEX_RE.test(record.evidence_digest)) {
    issues.push('Invalid evidence_digest format (expected 64-char hex SHA-256).');
  }
  if (
    !record.previous_evidence_digest ||
    !SHA256_HEX_RE.test(record.previous_evidence_digest)
  ) {
    issues.push('Invalid previous_evidence_digest format.');
  }
  if (
    record.source_digest !== null &&
    record.source_digest !== undefined &&
    !SHA256_HEX_RE.test(record.source_digest)
  ) {
    issues.push('Invalid source_digest format.');
  }
  if (issues.length === 0) {
    const recomputed = computeOracleEvidenceDigest(record as OracleEvidenceRecord);
    if (recomputed !== record.evidence_digest) {
      issues.push(
        `Evidence digest mismatch: expected '${recomputed.slice(0, 16)}...' vs actual '${String(record.evidence_digest).slice(0, 16)}...'.`
      );
    }
  }
  return { valid: issues.length === 0, issues };
}

function checkUniqueIds<T>(
  items: T[],
  getId: (item: T) => string | undefined,
  moduleName: string,
  issues: RecoveryValidationIssue[]
): Set<string> {
  const seen = new Set<string>();
  for (const item of items) {
    const id = getId(item);
    if (!id || typeof id !== 'string' || !id.trim()) {
      issues.push({
        code: 'MISSING_RECORD_ID',
        module: moduleName,
        record_id: null,
        detail: `Record in ${moduleName} is missing a valid identifier.`,
      });
      continue;
    }
    if (seen.has(id)) {
      issues.push({
        code: 'DUPLICATE_ID',
        module: moduleName,
        record_id: id,
        detail: `Duplicate identifier '${id}' detected in ${moduleName}.`,
      });
    } else {
      seen.add(id);
    }
  }
  return seen;
}

function verifyAuditRecordsInSnapshot(
  records: AuditRecord[],
  issues: RecoveryValidationIssue[]
): boolean {
  let ok = true;
  let expectedPrev = GENESIS_HASH;
  for (const rec of records) {
    if (!isValidIsoTimestamp(rec.created_at)) {
      ok = false;
      issues.push({
        code: 'INVALID_TIMESTAMP',
        module: 'AUDIT_SERVICE',
        record_id: rec.id,
        detail: `Audit record '${rec.id}' has invalid timestamp '${rec.created_at}'.`,
      });
    }
    if (rec.prev_hash !== expectedPrev) {
      ok = false;
      issues.push({
        code: 'BROKEN_AUDIT_CHAIN',
        module: 'AUDIT_SERVICE',
        record_id: rec.id,
        detail: `Audit record '${rec.id}' prev_hash mismatch.`,
      });
    }
    const recomputed = AuditService.computeRecordHash({
      id: rec.id,
      request_id: rec.request_id,
      event_type: rec.event_type,
      agent_id: rec.agent_id,
      resource_name: rec.resource_name,
      decision: rec.decision,
      policy_id: rec.policy_id,
      payload: rec.payload,
      prev_hash: rec.prev_hash,
    });
    if (recomputed !== rec.sha256_hash) {
      ok = false;
      issues.push({
        code: 'TAMPERED_AUDIT_RECORD',
        module: 'AUDIT_SERVICE',
        record_id: rec.id,
        detail: `Audit record '${rec.id}' SHA-256 hash mismatch.`,
      });
    }
    expectedPrev = rec.sha256_hash;
  }
  return ok;
}

function verifyProofLoopRecordsInSnapshot(
  records: ProofLoopVerificationRecord[],
  issues: RecoveryValidationIssue[]
): boolean {
  let ok = true;
  let expectedPrev = PROOFLOOP_GENESIS_DIGEST;
  for (const rec of records) {
    if (!isValidIsoTimestamp(rec.verification_timestamp)) {
      ok = false;
      issues.push({
        code: 'INVALID_TIMESTAMP',
        module: 'PROOFLOOP',
        record_id: rec.verification_id,
        detail: `PROOFLOOP record '${rec.verification_id}' has invalid timestamp.`,
      });
    }
    if (rec.previous_evidence_digest !== expectedPrev) {
      ok = false;
      issues.push({
        code: 'BROKEN_PROOFLOOP_CHAIN',
        module: 'PROOFLOOP',
        record_id: rec.verification_id,
        detail: `PROOFLOOP record '${rec.verification_id}' previous_evidence_digest mismatch.`,
      });
    }
    const recomputed = computeProofLoopEvidenceDigest(rec);
    if (recomputed !== rec.evidence_digest) {
      ok = false;
      issues.push({
        code: 'TAMPERED_PROOFLOOP_RECORD',
        module: 'PROOFLOOP',
        record_id: rec.verification_id,
        detail: `PROOFLOOP record '${rec.verification_id}' digest mismatch.`,
      });
    }
    expectedPrev = rec.evidence_digest;
  }
  return ok;
}

function verifyOracleInSnapshot(
  evidence: OracleEvidenceRecord[],
  ledger: OracleLedgerEntry[],
  issues: RecoveryValidationIssue[]
): boolean {
  let ok = true;
  const evidenceMap = new Map<string, OracleEvidenceRecord>();

  for (const ev of evidence) {
    const res = validateEvidenceRecordBeforeAcceptance(ev);
    if (!res.valid) {
      ok = false;
      for (const msg of res.issues) {
        issues.push({
          code: 'INVALID_EVIDENCE_RECORD',
          module: 'ORACLE_ZERO',
          record_id: ev.evidence_id ?? null,
          detail: msg,
        });
      }
    }
    if (ev.evidence_id) {
      evidenceMap.set(ev.evidence_id, ev);
    }
  }

  let expectedPrev = ORACLE_LEDGER_GENESIS_HASH;
  let expectedSeq = 1;
  const seenSeq = new Set<number>();

  for (const entry of ledger) {
    if (seenSeq.has(entry.sequence_number)) {
      ok = false;
      issues.push({
        code: 'DUPLICATE_LEDGER_SEQUENCE',
        module: 'ORACLE_ZERO',
        record_id: entry.ledger_entry_id,
        detail: `Duplicate ledger sequence ${entry.sequence_number}.`,
      });
    } else {
      seenSeq.add(entry.sequence_number);
    }
    if (entry.sequence_number !== expectedSeq) {
      ok = false;
      issues.push({
        code: 'MISSING_LEDGER_SEQUENCE',
        module: 'ORACLE_ZERO',
        record_id: entry.ledger_entry_id,
        detail: `Expected ledger sequence ${expectedSeq}, got ${entry.sequence_number}.`,
      });
    }
    expectedSeq = Math.max(expectedSeq, entry.sequence_number) + 1;

    if (entry.previous_ledger_hash !== expectedPrev) {
      ok = false;
      issues.push({
        code: 'BROKEN_ORACLE_LEDGER_LINK',
        module: 'ORACLE_ZERO',
        record_id: entry.ledger_entry_id,
        detail: `Ledger entry '${entry.ledger_entry_id}' previous_ledger_hash mismatch.`,
      });
    }
    const recomputed = computeOracleLedgerHash({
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
    if (recomputed !== entry.current_ledger_hash) {
      ok = false;
      issues.push({
        code: 'TAMPERED_ORACLE_LEDGER_ENTRY',
        module: 'ORACLE_ZERO',
        record_id: entry.ledger_entry_id,
        detail: `Ledger entry '${entry.ledger_entry_id}' current_ledger_hash mismatch.`,
      });
    }
    const ev = evidenceMap.get(entry.evidence_id);
    if (!ev) {
      ok = false;
      issues.push({
        code: 'MISSING_REFERENCED_EVIDENCE',
        module: 'ORACLE_ZERO',
        record_id: entry.ledger_entry_id,
        detail: `Ledger entry '${entry.ledger_entry_id}' references missing evidence '${entry.evidence_id}'.`,
      });
    } else if (ev.evidence_digest !== entry.evidence_digest) {
      ok = false;
      issues.push({
        code: 'LEDGER_EVIDENCE_DIGEST_MISMATCH',
        module: 'ORACLE_ZERO',
        record_id: entry.ledger_entry_id,
        detail: `Ledger entry '${entry.ledger_entry_id}' digest does not match evidence '${ev.evidence_id}'.`,
      });
    }
    expectedPrev = entry.current_ledger_hash;
  }

  return ok;
}

export const RecoverySnapshotService = {
  /**
   * Creates a versioned, SHA-256 sealed recovery snapshot across all TRUSTFABRIC modules.
   */
  createSnapshot(
    store: TrustFabricStore,
    actor: string,
    persistenceScope: 'PROCESS_LOCAL_RAM' | 'OPERATOR_FIRESTORE_REST' = 'PROCESS_LOCAL_RAM'
  ): RecoverySnapshotRecord {
    const cfg = getConfig();
    const nowIso = new Date().toISOString();
    const snapshotId = `SNAP-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
    const prev = store.recoverySnapshots[store.recoverySnapshots.length - 1];
    const data = captureDataBundle(store);
    const manifest = [
      'DELEGATE_ZERO',
      'DATASHADOW',
      'SECURE_DATA_RECEIVER',
      'PHANTOMNET',
      'AUDIT_SERVICE',
      'PROOFLOOP',
      'ORACLE_ZERO',
    ];
    const recordCounts = computeRecordCounts(data);
    const core = {
      snapshot_id: snapshotId,
      schema_version: RECOVERY_SNAPSHOT_SCHEMA_VERSION,
      created_at: nowIso,
      created_by: actor,
      source_runtime_version: cfg.apiVersion,
      manifest,
      record_counts: recordCounts,
      previous_snapshot_id: prev ? prev.snapshot_id : null,
      data,
    };
    const digest = computeRecoverySnapshotDigest(core);
    const snapshot: RecoverySnapshotRecord = {
      ...core,
      snapshot_digest: digest,
      recovery_status: 'CREATED',
      persistence_scope: persistenceScope,
      hash_semantics_disclaimer: HASH_SEMANTICS_DISCLAIMER,
    };
    store.recoverySnapshots.push(snapshot);
    return deepClone(snapshot);
  },

  /**
   * Lists metadata for versioned snapshots stored in memory (omitting full data blobs for compact responses).
   */
  listSnapshotSummaries(store: TrustFabricStore) {
    return [...store.recoverySnapshots].reverse().map((s) => ({
      snapshot_id: s.snapshot_id,
      schema_version: s.schema_version,
      created_at: s.created_at,
      created_by: s.created_by,
      source_runtime_version: s.source_runtime_version,
      manifest: s.manifest,
      record_counts: s.record_counts,
      snapshot_digest: s.snapshot_digest,
      previous_snapshot_id: s.previous_snapshot_id,
      recovery_status: s.recovery_status,
      persistence_scope: s.persistence_scope,
      hash_semantics_disclaimer: s.hash_semantics_disclaimer,
    }));
  },

  /**
   * Fail-closed validator verifying schema version, digest, record counts, unique IDs,
   * agent statuses, audit chain, PROOFLOOP chain, and ORACLE ZERO ledger before recovery.
   */
  validateSnapshot(snapshot: unknown): RecoveryValidationResult {
    const checkedAt = new Date().toISOString();
    const issues: RecoveryValidationIssue[] = [];

    if (!snapshot || typeof snapshot !== 'object') {
      return {
        valid: false,
        snapshot_id: 'UNKNOWN',
        schema_version: 'UNKNOWN',
        checked_at: checkedAt,
        digest_valid: false,
        audit_chain_valid: false,
        proofloop_chain_valid: false,
        oracle_ledger_valid: false,
        issues: [
          {
            code: 'INVALID_SNAPSHOT_OBJECT',
            module: 'RECOVERY',
            detail: 'Recovery snapshot must be a non-null JSON object.',
          },
        ],
      };
    }

    const snap = snapshot as Partial<RecoverySnapshotRecord>;
    const snapshotId = typeof snap.snapshot_id === 'string' ? snap.snapshot_id : 'UNKNOWN';
    const schemaVersion =
      typeof snap.schema_version === 'string' ? snap.schema_version : 'UNKNOWN';

    if (!SAFE_ID_RE.test(snapshotId)) {
      issues.push({
        code: 'INVALID_SNAPSHOT_ID',
        module: 'RECOVERY',
        record_id: snapshotId,
        detail: `Invalid snapshot_id '${snapshotId}'.`,
      });
    }

    if (snap.schema_version !== RECOVERY_SNAPSHOT_SCHEMA_VERSION) {
      issues.push({
        code: 'UNSUPPORTED_SCHEMA_VERSION',
        module: 'RECOVERY',
        record_id: snapshotId,
        detail: `Unsupported schema_version '${schemaVersion}'; expected '${RECOVERY_SNAPSHOT_SCHEMA_VERSION}'.`,
      });
    }

    if (!isValidIsoTimestamp(snap.created_at)) {
      issues.push({
        code: 'INVALID_TIMESTAMP',
        module: 'RECOVERY',
        record_id: snapshotId,
        detail: 'Snapshot created_at is not a valid ISO timestamp.',
      });
    }

    if (!Array.isArray(snap.manifest) || snap.manifest.length === 0) {
      issues.push({
        code: 'MISSING_MANIFEST',
        module: 'RECOVERY',
        record_id: snapshotId,
        detail: 'Snapshot manifest must be a non-empty array of modules.',
      });
    }

    const data = snap.data;
    if (
      !data ||
      typeof data !== 'object' ||
      !Array.isArray(data.agents) ||
      !Array.isArray(data.credentials) ||
      !Array.isArray(data.resources) ||
      !Array.isArray(data.policies) ||
      !Array.isArray(data.auditRecords) ||
      !Array.isArray(data.proofLoopRecords) ||
      !Array.isArray(data.oracleEvidence) ||
      !Array.isArray(data.oracleLedger)
    ) {
      issues.push({
        code: 'INCOMPLETE_DATA_BUNDLE',
        module: 'RECOVERY',
        record_id: snapshotId,
        detail: 'Snapshot data bundle is missing required module arrays.',
      });
      return {
        valid: false,
        snapshot_id: snapshotId,
        schema_version: schemaVersion,
        checked_at: checkedAt,
        digest_valid: false,
        audit_chain_valid: false,
        proofloop_chain_valid: false,
        oracle_ledger_valid: false,
        issues,
      };
    }

    // Verify canonical SHA-256 snapshot digest
    let digestValid = false;
    if (typeof snap.snapshot_digest === 'string' && SHA256_HEX_RE.test(snap.snapshot_digest)) {
      const recomputed = computeRecoverySnapshotDigest({
        snapshot_id: snapshotId,
        schema_version: snap.schema_version as 'trustfabric.recovery.v2',
        created_at: String(snap.created_at ?? ''),
        created_by: String(snap.created_by ?? ''),
        source_runtime_version: String(snap.source_runtime_version ?? ''),
        manifest: Array.isArray(snap.manifest) ? snap.manifest : [],
        record_counts: snap.record_counts ?? {},
        previous_snapshot_id: snap.previous_snapshot_id ?? null,
        data,
      });
      digestValid = recomputed === snap.snapshot_digest;
      if (!digestValid) {
        issues.push({
          code: 'SNAPSHOT_DIGEST_MISMATCH',
          module: 'RECOVERY',
          record_id: snapshotId,
          detail: 'Snapshot SHA-256 digest does not match recomputed canonical digest.',
        });
      }
    } else {
      issues.push({
        code: 'INVALID_SNAPSHOT_DIGEST',
        module: 'RECOVERY',
        record_id: snapshotId,
        detail: 'Snapshot missing valid 64-char hex snapshot_digest.',
      });
    }

    // Verify record counts match actual bundle arrays
    const expectedCounts = computeRecordCounts(data);
    if (snap.record_counts && typeof snap.record_counts === 'object') {
      for (const [key, actual] of Object.entries(expectedCounts)) {
        if (
          snap.record_counts[key] !== undefined &&
          snap.record_counts[key] !== actual
        ) {
          issues.push({
            code: 'RECORD_COUNT_MISMATCH',
            module: 'RECOVERY',
            record_id: key,
            detail: `Manifest count mismatch for '${key}': declared ${snap.record_counts[key]}, found ${actual}.`,
          });
        }
      }
    }

    // Validate unique IDs and agent statuses
    checkUniqueIds(data.agents, (a) => a.id, 'DELEGATE_ZERO_AGENTS', issues);
    for (const ag of data.agents) {
      if (!VALID_AGENT_STATUSES.has(ag.status)) {
        issues.push({
          code: 'INVALID_AGENT_STATUS',
          module: 'DELEGATE_ZERO_AGENTS',
          record_id: ag.id,
          detail: `Agent '${ag.id}' has untrusted status '${String(ag.status)}'.`,
        });
      }
    }
    checkUniqueIds(data.credentials, (c) => c.id, 'DELEGATE_ZERO_CREDENTIALS', issues);
    checkUniqueIds(data.policies, (p) => p.id, 'DATASHADOW_POLICIES', issues);
    checkUniqueIds(data.auditRecords, (a) => a.id, 'AUDIT_SERVICE', issues);
    checkUniqueIds(data.proofLoopRecords, (r) => r.verification_id, 'PROOFLOOP', issues);
    checkUniqueIds(data.oracleEvidence, (e) => e.evidence_id, 'ORACLE_ZERO_EVIDENCE', issues);
    checkUniqueIds(data.oracleLedger, (l) => l.ledger_entry_id, 'ORACLE_ZERO_LEDGER', issues);

    // Verify all cryptographic chains
    const auditChainValid = verifyAuditRecordsInSnapshot(data.auditRecords, issues);
    const proofLoopChainValid = verifyProofLoopRecordsInSnapshot(
      data.proofLoopRecords,
      issues
    );
    const oracleLedgerValid = verifyOracleInSnapshot(
      data.oracleEvidence,
      data.oracleLedger,
      issues
    );

    return {
      valid:
        issues.length === 0 &&
        digestValid &&
        auditChainValid &&
        proofLoopChainValid &&
        oracleLedgerValid,
      snapshot_id: snapshotId,
      schema_version: schemaVersion,
      checked_at: checkedAt,
      digest_valid: digestValid,
      audit_chain_valid: auditChainValid,
      proofloop_chain_valid: proofLoopChainValid,
      oracle_ledger_valid: oracleLedgerValid,
      issues,
    };
  },

  /**
   * Executes atomic, fail-closed recovery from a versioned snapshot.
   * - Validates the entire snapshot BEFORE touching active runtime state.
   * - Never leaves partially mutated state if validation or restore fails.
   * - Preserves suspended agents and revoked credentials.
   * - Always records an audit event documenting the recovery attempt outcome.
   */
  recoverAtomically(
    store: TrustFabricStore,
    snapshotInput: unknown,
    actor: string
  ): AtomicRecoveryResult {
    const startedAt = new Date().toISOString();
    const prevPersistenceStatus: RuntimePersistenceStatus =
      store.runtimePersistenceStatus;
    store.runtimePersistenceStatus = 'RECOVERY_IN_PROGRESS';

    const validation = this.validateSnapshot(snapshotInput);
    if (!validation.valid) {
      store.runtimePersistenceStatus = 'RECOVERY_FAILED';
      const failureSummary =
        validation.issues.map((i) => `${i.code}: ${i.detail}`).slice(0, 3).join('; ') ||
        'Snapshot failed fail-closed validation.';

      const auditRec = AuditService.recordAuditEvent(store, {
        request_id: null,
        event_type: 'System Recovery Failed Closed',
        agent_id: 'ADMINISTRATOR',
        agent_name: actor,
        resource_name: validation.snapshot_id,
        decision: 'DENY',
        severity: 'CRITICAL',
        policy_id: 'RECOVERY-ATOMIC-GUARD',
        summary: `Rejected corrupted or invalid recovery snapshot '${validation.snapshot_id}' (${validation.issues.length} issue(s)). Active state unchanged.`,
        payload: {
          snapshot_id: validation.snapshot_id,
          schema_version: validation.schema_version,
          validation_passed: false,
          issue_count: validation.issues.length,
          failure_codes: validation.issues.map((i) => i.code).slice(0, 10),
        },
      });

      return {
        recovered: false,
        snapshot_id: validation.snapshot_id,
        schema_version: validation.schema_version,
        restored_at: startedAt,
        actor,
        persistence_status: 'RECOVERY_FAILED',
        modules_restored: [],
        record_counts: {},
        suspended_agents_preserved: 0,
        revoked_credentials_preserved: 0,
        validation,
        audit_record_id: auditRec.id,
        failure_reason: failureSummary,
      };
    }

    const snap = deepClone(snapshotInput as RecoverySnapshotRecord);
    const rollbackBundle = captureDataBundle(store);
    const rollbackSeq = store.oracleLedgerSequence;
    const rollbackLastReport = store.oracleLastIntegrityReport;

    try {
      const d = snap.data;
      store.agents = d.agents;
      store.credentials = d.credentials;
      store.resources = d.resources;
      store.permissions = d.permissions;
      store.delegations = d.delegations;
      store.policies = d.policies;
      store.destinations = d.destinations;
      store.accessRequests = d.accessRequests;
      store.dataEvents = d.dataEvents;
      store.auditRecords = d.auditRecords;
      store.ingestReplayRecords = d.ingestReplayMap;
      store.ingestNonces = d.ingestNonces;
      store.ingestExports = d.ingestExports;
      store.decoys = d.decoys;
      store.phantomThreatEvents = d.phantomThreatEvents;
      store.phantomIncidents = d.phantomIncidents;
      store.phantomAlerts = d.phantomAlerts;
      store.phantomRiskScores = d.phantomRiskScores;
      store.phantomContainmentActions = d.phantomContainmentActions;
      store.phantomScoringConfig = d.phantomScoringConfig;
      store.phantomContainmentPolicy = d.phantomContainmentPolicy;
      store.proofLoopRecords = d.proofLoopRecords;
      store.proofLoopIntegrityIncidents = d.proofLoopIntegrityIncidents;
      store.oracleEvidence = d.oracleEvidence;
      store.oracleLedger = d.oracleLedger;
      store.oracleIntegrityIncidents = d.oracleIntegrityIncidents;
      store.oracleInvestigations = d.oracleInvestigations;
      store.oracleExports = d.oracleExports;
      store.oracleLedgerSequence = d.oracleLedger.reduce(
        (max, e) => (e.sequence_number > max ? e.sequence_number : max),
        0
      );

      // Stage 3.5 Monotonic Security Preservation:
      // Never roll back newer revocations, suspensions, deactivations, or containment controls
      // by restoring an older snapshot. Always preserve the most restrictive state between
      // current pre-recovery runtime (rollbackBundle) and the restored snapshot.
      const agentRestrictivenessRank = (status: string): number => {
        if (status === 'DEACTIVATED') return 3;
        if (status === 'SUSPENDED') return 2;
        if (status === 'INACTIVE') return 1;
        return 0; // ACTIVE
      };

      const currentAgentsById = new Map(
        rollbackBundle.agents.map((ag) => [ag.id, ag])
      );
      const currentCredsById = new Map(
        rollbackBundle.credentials.map((cred) => [cred.id, cred])
      );
      const currentPermsById = new Map(
        rollbackBundle.permissions.map((perm) => [perm.id, perm])
      );
      const currentDelegationsById = new Map(
        rollbackBundle.delegations.map((del) => [del.id, del])
      );
      const currentDestinationsById = new Map(
        rollbackBundle.destinations.map((dest) => [dest.destination_id, dest])
      );

      let suspendedAgents = 0;
      let revokedCredentials = 0;
      let newerSuspensionsPreserved = 0;
      let newerRevocationsPreserved = 0;
      let newerSecurityControlsPreserved = 0;

      // 1. Preserve most restrictive agent status (DEACTIVATED > SUSPENDED > INACTIVE > ACTIVE)
      const preservedContainedAgentIds = new Set<string>();
      for (const ag of store.agents) {
        const currentAg = currentAgentsById.get(ag.id);
        if (
          currentAg &&
          agentRestrictivenessRank(currentAg.status) >
            agentRestrictivenessRank(ag.status)
        ) {
          ag.status = currentAg.status;
          if (currentAg.updated_at) {
            ag.updated_at = currentAg.updated_at;
          }
          newerSuspensionsPreserved += 1;
        }
        if (ag.status === 'SUSPENDED' || ag.status === 'DEACTIVATED') {
          suspendedAgents += 1;
          preservedContainedAgentIds.add(ag.id);
        }
      }

      // 2. Preserve all credential revocations & revocation metadata (revoked_at, revocation_reason)
      for (const cred of store.credentials) {
        const currentCred = currentCredsById.get(cred.id);
        const currentIsRevoked =
          Boolean(currentCred) &&
          (!currentCred!.is_active || currentCred!.revoked_at !== null);
        const snapshotIsRevoked = !cred.is_active || cred.revoked_at !== null;

        if (currentIsRevoked && !snapshotIsRevoked) {
          cred.is_active = false;
          cred.revoked_at =
            currentCred!.revoked_at ?? new Date().toISOString();
          if (currentCred!.revocation_reason) {
            cred.revocation_reason = currentCred!.revocation_reason;
          }
          newerRevocationsPreserved += 1;
        } else if (currentIsRevoked && snapshotIsRevoked) {
          cred.is_active = false;
          if (!cred.revoked_at && currentCred!.revoked_at) {
            cred.revoked_at = currentCred!.revoked_at;
          }
          if (!cred.revocation_reason && currentCred!.revocation_reason) {
            cred.revocation_reason = currentCred!.revocation_reason;
          }
        } else if (snapshotIsRevoked) {
          cred.is_active = false;
        }

        if (!cred.is_active || cred.revoked_at !== null) {
          cred.is_active = false;
          revokedCredentials += 1;
        }
      }

      // 3. Preserve revoked permissions (never reactivate revoked permissions via older snapshot)
      for (const perm of store.permissions) {
        const currentPerm = currentPermsById.get(perm.id);
        if (
          currentPerm &&
          (currentPerm.status === 'REVOKED' || currentPerm.revoked_at !== null) &&
          perm.status !== 'REVOKED'
        ) {
          perm.status = 'REVOKED';
          perm.revoked_at =
            currentPerm.revoked_at ?? new Date().toISOString();
          newerSecurityControlsPreserved += 1;
        }
      }

      // 4. Preserve revoked delegations (never reactivate revoked delegations via older snapshot)
      for (const del of store.delegations) {
        const currentDel = currentDelegationsById.get(del.id);
        if (
          currentDel &&
          (!currentDel.is_active || currentDel.revoked_at !== null) &&
          del.is_active
        ) {
          del.is_active = false;
          del.revoked_at =
            currentDel.revoked_at ?? new Date().toISOString();
          newerSecurityControlsPreserved += 1;
        }
      }

      // 5. Preserve disabled destinations (never re-enable a disabled egress destination)
      for (const dest of store.destinations) {
        const currentDest = currentDestinationsById.get(dest.destination_id);
        if (
          currentDest &&
          currentDest.status === 'DISABLED' &&
          dest.status !== 'DISABLED'
        ) {
          dest.status = 'DISABLED';
          if (currentDest.updated_at) {
            dest.updated_at = currentDest.updated_at;
          }
          newerSecurityControlsPreserved += 1;
        }
      }

      // 6. Preserve newer replay-protection nonces & request IDs (prevent replay window reopening)
      const restoredReplayIds = new Set(
        store.ingestReplayRecords.map((r) => r.request_id)
      );
      for (const rec of rollbackBundle.ingestReplayMap) {
        if (!restoredReplayIds.has(rec.request_id)) {
          store.ingestReplayRecords.push(rec);
          restoredReplayIds.add(rec.request_id);
          newerSecurityControlsPreserved += 1;
        }
      }
      const restoredNonceKeys = new Set(
        store.ingestNonces.map((n) => n.nonce_key)
      );
      for (const nonce of rollbackBundle.ingestNonces) {
        if (!restoredNonceKeys.has(nonce.nonce_key)) {
          store.ingestNonces.push(nonce);
          restoredNonceKeys.add(nonce.nonce_key);
          newerSecurityControlsPreserved += 1;
        }
      }

      // 7. Preserve newer PHANTOMNET containment actions for preserved contained agents
      const restoredContainmentIds = new Set(
        store.phantomContainmentActions.map((a) => a.action_id)
      );
      for (const act of rollbackBundle.phantomContainmentActions) {
        if (
          !restoredContainmentIds.has(act.action_id) &&
          (act.action_type === 'CONTAIN' || act.action_type === 'AUTO_CONTAIN') &&
          preservedContainedAgentIds.has(act.agent_id)
        ) {
          store.phantomContainmentActions.push(act);
          restoredContainmentIds.add(act.action_id);
          newerSecurityControlsPreserved += 1;
        }
      }

      const finalPersistenceStatus: RuntimePersistenceStatus =
        snap.persistence_scope === 'OPERATOR_FIRESTORE_REST'
          ? 'FIRESTORE_VERIFIED'
          : 'PROCESS_LOCAL_RAM';
      store.runtimePersistenceStatus = finalPersistenceStatus;

      const auditRec = AuditService.recordAuditEvent(store, {
        request_id: null,
        event_type: 'System Recovery Succeeded',
        agent_id: 'ADMINISTRATOR',
        agent_name: actor,
        resource_name: snap.snapshot_id,
        decision: 'ALLOW',
        severity: 'INFO',
        policy_id: 'RECOVERY-ATOMIC-OK',
        summary: `Atomically restored snapshot '${snap.snapshot_id}' (${snap.manifest.length} modules; ${suspendedAgents} suspended/deactivated agents [${newerSuspensionsPreserved} newer] and ${revokedCredentials} revoked credentials [${newerRevocationsPreserved} newer] preserved).`,
        payload: {
          snapshot_id: snap.snapshot_id,
          schema_version: snap.schema_version,
          modules_restored: snap.manifest,
          suspended_agents_preserved: suspendedAgents,
          revoked_credentials_preserved: revokedCredentials,
          newer_suspensions_preserved: newerSuspensionsPreserved,
          newer_revocations_preserved: newerRevocationsPreserved,
          newer_security_controls_preserved: newerSecurityControlsPreserved,
        },
      });

      return {
        recovered: true,
        snapshot_id: snap.snapshot_id,
        schema_version: snap.schema_version,
        restored_at: new Date().toISOString(),
        actor,
        persistence_status: finalPersistenceStatus,
        modules_restored: snap.manifest,
        record_counts: computeRecordCounts(d),
        suspended_agents_preserved: suspendedAgents,
        revoked_credentials_preserved: revokedCredentials,
        newer_suspensions_preserved: newerSuspensionsPreserved,
        newer_revocations_preserved: newerRevocationsPreserved,
        newer_security_controls_preserved: newerSecurityControlsPreserved,
        validation,
        audit_record_id: auditRec.id,
        failure_reason: null,
      };
    } catch (err) {
      // Atomic rollback on unexpected error
      store.agents = rollbackBundle.agents;
      store.credentials = rollbackBundle.credentials;
      store.resources = rollbackBundle.resources;
      store.permissions = rollbackBundle.permissions;
      store.delegations = rollbackBundle.delegations;
      store.policies = rollbackBundle.policies;
      store.destinations = rollbackBundle.destinations;
      store.accessRequests = rollbackBundle.accessRequests;
      store.dataEvents = rollbackBundle.dataEvents;
      store.auditRecords = rollbackBundle.auditRecords;
      store.ingestReplayRecords = rollbackBundle.ingestReplayMap;
      store.ingestNonces = rollbackBundle.ingestNonces;
      store.ingestExports = rollbackBundle.ingestExports;
      store.decoys = rollbackBundle.decoys;
      store.phantomThreatEvents = rollbackBundle.phantomThreatEvents;
      store.phantomIncidents = rollbackBundle.phantomIncidents;
      store.phantomAlerts = rollbackBundle.phantomAlerts;
      store.phantomRiskScores = rollbackBundle.phantomRiskScores;
      store.phantomContainmentActions = rollbackBundle.phantomContainmentActions;
      store.phantomScoringConfig = rollbackBundle.phantomScoringConfig;
      store.phantomContainmentPolicy = rollbackBundle.phantomContainmentPolicy;
      store.proofLoopRecords = rollbackBundle.proofLoopRecords;
      store.proofLoopIntegrityIncidents = rollbackBundle.proofLoopIntegrityIncidents;
      store.oracleEvidence = rollbackBundle.oracleEvidence;
      store.oracleLedger = rollbackBundle.oracleLedger;
      store.oracleIntegrityIncidents = rollbackBundle.oracleIntegrityIncidents;
      store.oracleInvestigations = rollbackBundle.oracleInvestigations;
      store.oracleExports = rollbackBundle.oracleExports;
      store.oracleLedgerSequence = rollbackSeq;
      store.oracleLastIntegrityReport = rollbackLastReport;
      store.runtimePersistenceStatus = prevPersistenceStatus;

      const reason =
        err instanceof Error ? err.message : 'Unexpected atomic recovery failure.';
      const auditRec = AuditService.recordAuditEvent(store, {
        request_id: null,
        event_type: 'System Recovery Rolled Back',
        agent_id: 'ADMINISTRATOR',
        agent_name: actor,
        resource_name: snap.snapshot_id,
        decision: 'DENY',
        severity: 'CRITICAL',
        policy_id: 'RECOVERY-ATOMIC-ROLLBACK',
        summary: `Recovery of '${snap.snapshot_id}' aborted and rolled back cleanly: ${reason}`,
        payload: { snapshot_id: snap.snapshot_id, reason },
      });

      return {
        recovered: false,
        snapshot_id: snap.snapshot_id,
        schema_version: snap.schema_version,
        restored_at: new Date().toISOString(),
        actor,
        persistence_status: 'RECOVERY_FAILED',
        modules_restored: [],
        record_counts: {},
        suspended_agents_preserved: 0,
        revoked_credentials_preserved: 0,
        validation,
        audit_record_id: auditRec.id,
        failure_reason: reason,
      };
    }
  },
};

// =============================================================================
// P2: Authenticated AES-256-GCM Encrypted Disaster Recovery Backup Envelopes
// =============================================================================

export interface EncryptedBackupEnvelope {
  schema_version: 'trustfabric.encrypted-backup.v1';
  algorithm: 'AES-256-GCM';
  kdf: 'scrypt-n16384-r8-p1';
  snapshot_id: string;
  snapshot_digest: string;
  created_at: string;
  salt_base64: string;
  iv_base64: string;
  auth_tag_base64: string;
  ciphertext_base64: string;
  secrets_stripped: true;
}

export interface BackupReadinessSnapshot {
  provider: string;
  status: 'OPERATIONAL' | 'DEGRADED' | 'UNCONFIGURED' | 'BLOCKED';
  encryption_algorithm: 'AES-256-GCM';
  encryption_key_configured: boolean;
  bucket_configured: boolean;
  credentials_configured: boolean;
  cloud_backup_active: boolean;
  invalid_provider_rejected: boolean;
  retention_days: number;
  target_rpo_minutes: number;
  target_rto_minutes: number;
  disclaimer: string;
}

const BACKUP_SECRET_FIELD_RE = /^(?:secret_hash|api_key|private_key|password|access_token)$/i;

function scrubSensitiveBackupFields(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => scrubSensitiveBackupFields(item));
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (BACKUP_SECRET_FIELD_RE.test(k) && k !== 'secret_hash') {
        continue;
      }
      out[k] = scrubSensitiveBackupFields(v);
    }
    return out;
  }
  return value;
}

function deriveAes256Key(passphrase: string, salt: Buffer): Buffer {
  if (!passphrase || passphrase.trim().length < 24) {
    throw new Error(
      'Backup encryption key must be at least 24 characters long.'
    );
  }
  return crypto.scryptSync(passphrase.trim(), salt, 32, {
    N: 16384,
    r: 8,
    p: 1,
  });
}

export function encryptRecoverySnapshot(
  snapshot: RecoverySnapshotRecord,
  encryptionKey: string
): EncryptedBackupEnvelope {
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const key = deriveAes256Key(encryptionKey, salt);
  const sanitizedSnapshot = scrubSensitiveBackupFields(snapshot);
  const plaintext = Buffer.from(JSON.stringify(sanitizedSnapshot), 'utf8');

  const aad = Buffer.from(
    `trustfabric.encrypted-backup.v1:${snapshot.snapshot_id}:${snapshot.snapshot_digest}`,
    'utf8'
  );
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(aad);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    schema_version: 'trustfabric.encrypted-backup.v1',
    algorithm: 'AES-256-GCM',
    kdf: 'scrypt-n16384-r8-p1',
    snapshot_id: snapshot.snapshot_id,
    snapshot_digest: snapshot.snapshot_digest,
    created_at: new Date().toISOString(),
    salt_base64: salt.toString('base64'),
    iv_base64: iv.toString('base64'),
    auth_tag_base64: authTag.toString('base64'),
    ciphertext_base64: ciphertext.toString('base64'),
    secrets_stripped: true,
  };
}

export function decryptRecoverySnapshot(
  envelope: EncryptedBackupEnvelope,
  encryptionKey: string
): RecoverySnapshotRecord {
  if (
    !envelope ||
    envelope.schema_version !== 'trustfabric.encrypted-backup.v1' ||
    envelope.algorithm !== 'AES-256-GCM'
  ) {
    throw new Error('Unsupported or invalid encrypted backup envelope.');
  }
  const salt = Buffer.from(envelope.salt_base64, 'base64');
  const iv = Buffer.from(envelope.iv_base64, 'base64');
  const authTag = Buffer.from(envelope.auth_tag_base64, 'base64');
  const ciphertext = Buffer.from(envelope.ciphertext_base64, 'base64');

  const key = deriveAes256Key(encryptionKey, salt);
  const aad = Buffer.from(
    `trustfabric.encrypted-backup.v1:${envelope.snapshot_id}:${envelope.snapshot_digest}`,
    'utf8'
  );
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(aad);
  decipher.setAuthTag(authTag);

  const plaintext = Buffer.concat([
    decipher.update(ciphertext),
    decipher.final(),
  ]).toString('utf8');
  const parsed = JSON.parse(plaintext) as RecoverySnapshotRecord;

  const validation = RecoverySnapshotService.validateSnapshot(parsed);
  if (!validation.valid) {
    throw new Error(
      `Decrypted recovery snapshot failed integrity validation (${validation.issues.length} issue(s)).`
    );
  }
  return parsed;
}

// =============================================================================
// Phase 6: Off-Host Encrypted Backup Transport Providers (GCS & S3), Retention & Runbooks
// =============================================================================

export interface StoredBackupObjectMeta {
  object_key: string;
  provider: 'gcs' | 's3';
  bucket: string;
  size_bytes: number;
  envelope_sha256: string;
  uploaded_at: string;
  snapshot_id?: string;
}

export interface BackupStorageTransport {
  readonly provider: 'gcs' | 's3';
  readonly bucket: string;
  uploadObject(
    objectKey: string,
    payloadJson: string,
    metadata: Record<string, string>
  ): Promise<StoredBackupObjectMeta>;
  downloadObject(objectKey: string): Promise<string>;
  listObjects(prefix: string): Promise<StoredBackupObjectMeta[]>;
  deleteObject(objectKey: string): Promise<void>;
}

export interface BackupUploadResult {
  uploaded: boolean;
  provider: 'gcs' | 's3';
  bucket: string;
  object_key: string;
  snapshot_id: string;
  snapshot_digest: string;
  envelope_sha256: string;
  size_bytes: number;
  uploaded_at: string;
  retention_days: number;
}

export interface BackupRestoreVerificationResult {
  verified: boolean;
  provider: 'gcs' | 's3';
  bucket: string;
  object_key: string;
  snapshot_id: string;
  snapshot_digest: string;
  envelope_sha256: string;
  validation: RecoveryValidationResult;
  snapshot: RecoverySnapshotRecord;
  verified_at: string;
}

export interface BackupRetentionEnforcementResult {
  provider: 'gcs' | 's3';
  bucket: string;
  retention_days: number;
  inspected_count: number;
  deleted_keys: string[];
  retained_keys: string[];
  executed_at: string;
}

export interface DisasterRecoveryRunbook {
  runbook_version: 'trustfabric.dr-runbook.v2';
  generated_at: string;
  readiness: BackupReadinessSnapshot;
  target_rpo_minutes: number;
  target_rto_minutes: number;
  encryption_standard: 'AES-256-GCM + scrypt(N=16384,r=8,p=1) + AAD';
  steps: Array<{
    step: number;
    phase: 'PREPARE' | 'RETRIEVE' | 'VERIFY' | 'RESTORE' | 'POST_CHECK';
    title: string;
    action: string;
    fail_closed_rule: string;
  }>;
}

let testBackupTransportOverride: BackupStorageTransport | null = null;

export function setBackupStorageTransportForTests(
  transport: BackupStorageTransport | null
): void {
  testBackupTransportOverride = transport;
}

function getBackupRetentionDays(): number {
  const raw = Number(process.env.TRUSTFABRIC_BACKUP_RETENTION_DAYS);
  if (Number.isFinite(raw) && raw >= 1 && raw <= 3650) {
    return Math.floor(raw);
  }
  return 30;
}

function resolveGcsAccessToken(): string | null {
  const raw = (process.env.TRUSTFABRIC_BACKUP_CREDENTIALS || '').trim();
  if (!raw) return null;
  if (raw.startsWith('{')) {
    try {
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      if (typeof parsed.access_token === 'string' && parsed.access_token.trim()) {
        return parsed.access_token.trim();
      }
      return null;
    } catch {
      return null;
    }
  }
  return raw.length >= 16 ? raw : null;
}

function resolveS3Credentials(): {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
} | null {
  const accessKeyId = (process.env.TRUSTFABRIC_BACKUP_ACCESS_KEY_ID || '').trim();
  const secretAccessKey = (process.env.TRUSTFABRIC_BACKUP_SECRET_ACCESS_KEY || '').trim();
  const sessionToken = (process.env.TRUSTFABRIC_BACKUP_SESSION_TOKEN || '').trim() || undefined;
  if (accessKeyId && secretAccessKey) {
    return { accessKeyId, secretAccessKey, sessionToken };
  }
  const raw = (process.env.TRUSTFABRIC_BACKUP_CREDENTIALS || '').trim();
  if (raw.startsWith('{')) {
    try {
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      if (
        typeof parsed.accessKeyId === 'string' &&
        parsed.accessKeyId.trim() &&
        typeof parsed.secretAccessKey === 'string' &&
        parsed.secretAccessKey.trim()
      ) {
        return {
          accessKeyId: parsed.accessKeyId.trim(),
          secretAccessKey: parsed.secretAccessKey.trim(),
          sessionToken:
            typeof parsed.sessionToken === 'string' && parsed.sessionToken.trim()
              ? parsed.sessionToken.trim()
              : undefined,
        };
      }
    } catch {
      return null;
    }
  }
  return null;
}

function hmacSha256(key: Buffer | string, data: string): Buffer {
  return crypto.createHmac('sha256', key).update(data, 'utf8').digest();
}

function signAwsSigV4Headers(params: {
  method: string;
  url: URL;
  region: string;
  service: string;
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
  payload: string;
  extraHeaders?: Record<string, string>;
}): Record<string, string> {
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const payloadHash = sha256Hex(params.payload);

  const headers: Record<string, string> = {
    host: params.url.host,
    'x-amz-content-sha256': payloadHash,
    'x-amz-date': amzDate,
    ...(params.sessionToken ? { 'x-amz-security-token': params.sessionToken } : {}),
  };
  for (const [k, v] of Object.entries(params.extraHeaders ?? {})) {
    headers[k.toLowerCase()] = v;
  }

  const sortedKeys = Object.keys(headers).sort();
  const canonicalHeaders = sortedKeys
    .map((k) => `${k}:${headers[k].trim()}\n`)
    .join('');
  const signedHeaders = sortedKeys.join(';');

  const queryParams = [...params.url.searchParams.entries()].sort((a, b) =>
    a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])
  );
  const canonicalQuery = queryParams
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join('&');

  const canonicalRequest = [
    params.method.toUpperCase(),
    params.url.pathname || '/',
    canonicalQuery,
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n');

  const credentialScope = `${dateStamp}/${params.region}/${params.service}/aws4_request`;
  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest),
  ].join('\n');

  const kDate = hmacSha256(`AWS4${params.secretAccessKey}`, dateStamp);
  const kRegion = hmacSha256(kDate, params.region);
  const kService = hmacSha256(kRegion, params.service);
  const kSigning = hmacSha256(kService, 'aws4_request');
  const signature = crypto
    .createHmac('sha256', kSigning)
    .update(stringToSign, 'utf8')
    .digest('hex');

  return {
    ...headers,
    Authorization: `AWS4-HMAC-SHA256 Credential=${params.accessKeyId}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
}

const GCS_ALLOWED_HOSTS = ['storage.googleapis.com'] as const;

export class GcsBackupStorageProvider implements BackupStorageTransport {
  readonly provider = 'gcs' as const;
  readonly bucket: string;
  private readonly accessToken: string;

  constructor(bucket: string, accessToken: string) {
    if (!/^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$/.test(bucket)) {
      throw new Error(`Invalid GCS backup bucket name '${bucket}'.`);
    }
    this.bucket = bucket;
    this.accessToken = accessToken;
  }

  async uploadObject(
    objectKey: string,
    payloadJson: string,
    metadata: Record<string, string>
  ): Promise<StoredBackupObjectMeta> {
    const encodedObject = encodeURIComponent(objectKey);
    const url = `https://storage.googleapis.com/upload/storage/v1/b/${encodeURIComponent(this.bucket)}/o?uploadType=media&name=${encodedObject}`;
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.accessToken}`,
      'Content-Type': 'application/json',
    };
    for (const [k, v] of Object.entries(metadata)) {
      headers[`x-goog-meta-${k.toLowerCase().replace(/[^a-z0-9_-]/g, '')}`] = v;
    }
    const res = await safeOutboundFetch(
      url,
      { method: 'POST', headers, body: payloadJson },
      { allowedHosts: GCS_ALLOWED_HOSTS, timeoutMs: 15_000 }
    );
    if (!res.ok) {
      throw new Error(`GCS encrypted backup upload failed with HTTP ${res.status}.`);
    }
    return {
      object_key: objectKey,
      provider: 'gcs',
      bucket: this.bucket,
      size_bytes: Buffer.byteLength(payloadJson, 'utf8'),
      envelope_sha256: sha256Hex(payloadJson),
      uploaded_at: new Date().toISOString(),
      snapshot_id: metadata.snapshot_id,
    };
  }

  async downloadObject(objectKey: string): Promise<string> {
    const url = `https://storage.googleapis.com/storage/v1/b/${encodeURIComponent(this.bucket)}/o/${encodeURIComponent(objectKey)}?alt=media`;
    const res = await safeOutboundFetch(
      url,
      {
        method: 'GET',
        headers: { Authorization: `Bearer ${this.accessToken}` },
      },
      { allowedHosts: GCS_ALLOWED_HOSTS, timeoutMs: 15_000, expectJsonContentType: true }
    );
    if (!res.ok) {
      throw new Error(`GCS encrypted backup download failed with HTTP ${res.status}.`);
    }
    return await res.text();
  }

  async listObjects(prefix: string): Promise<StoredBackupObjectMeta[]> {
    const url = `https://storage.googleapis.com/storage/v1/b/${encodeURIComponent(this.bucket)}/o?prefix=${encodeURIComponent(prefix)}`;
    const res = await safeOutboundFetch(
      url,
      {
        method: 'GET',
        headers: { Authorization: `Bearer ${this.accessToken}` },
      },
      { allowedHosts: GCS_ALLOWED_HOSTS, timeoutMs: 10_000, expectJsonContentType: true }
    );
    if (!res.ok) {
      throw new Error(`GCS backup list failed with HTTP ${res.status}.`);
    }
    const parsed = (await res.json()) as {
      items?: Array<{ name?: string; size?: string; timeCreated?: string; metadata?: Record<string, string> }>;
    };
    return (parsed.items ?? [])
      .filter((item) => typeof item.name === 'string')
      .map((item) => ({
        object_key: item.name!,
        provider: 'gcs' as const,
        bucket: this.bucket,
        size_bytes: Number(item.size ?? 0),
        envelope_sha256: item.metadata?.envelope_sha256 ?? '',
        uploaded_at: item.timeCreated ?? new Date().toISOString(),
        snapshot_id: item.metadata?.snapshot_id,
      }));
  }

  async deleteObject(objectKey: string): Promise<void> {
    const url = `https://storage.googleapis.com/storage/v1/b/${encodeURIComponent(this.bucket)}/o/${encodeURIComponent(objectKey)}`;
    const res = await safeOutboundFetch(
      url,
      {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${this.accessToken}` },
      },
      { allowedHosts: GCS_ALLOWED_HOSTS, timeoutMs: 10_000 }
    );
    if (!res.ok && res.status !== 404) {
      throw new Error(`GCS backup retention delete failed with HTTP ${res.status}.`);
    }
  }
}

export class S3BackupStorageProvider implements BackupStorageTransport {
  readonly provider = 's3' as const;
  readonly bucket: string;
  private readonly region: string;
  private readonly host: string;
  private readonly accessKeyId: string;
  private readonly secretAccessKey: string;
  private readonly sessionToken?: string;

  constructor(params: {
    bucket: string;
    region: string;
    accessKeyId: string;
    secretAccessKey: string;
    sessionToken?: string;
    endpointHost?: string;
  }) {
    if (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(params.bucket)) {
      throw new Error(`Invalid S3 backup bucket name '${params.bucket}'.`);
    }
    if (!/^[a-z]{2}-[a-z]+-\d+$/.test(params.region)) {
      throw new Error(`Invalid AWS S3 region '${params.region}'.`);
    }
    this.bucket = params.bucket;
    this.region = params.region;
    this.host = params.endpointHost || `s3.${params.region}.amazonaws.com`;
    this.accessKeyId = params.accessKeyId;
    this.secretAccessKey = params.secretAccessKey;
    this.sessionToken = params.sessionToken;
  }

  async uploadObject(
    objectKey: string,
    payloadJson: string,
    metadata: Record<string, string>
  ): Promise<StoredBackupObjectMeta> {
    const cleanKey = objectKey.replace(/^\/+/, '');
    const url = new URL(`https://${this.host}/${encodeURIComponent(this.bucket)}/${cleanKey}`);
    const extraHeaders: Record<string, string> = {
      'content-type': 'application/json',
    };
    for (const [k, v] of Object.entries(metadata)) {
      extraHeaders[`x-amz-meta-${k.toLowerCase().replace(/[^a-z0-9_-]/g, '')}`] = v;
    }
    const headers = signAwsSigV4Headers({
      method: 'PUT',
      url,
      region: this.region,
      service: 's3',
      accessKeyId: this.accessKeyId,
      secretAccessKey: this.secretAccessKey,
      sessionToken: this.sessionToken,
      payload: payloadJson,
      extraHeaders,
    });
    const res = await safeOutboundFetch(
      url.toString(),
      { method: 'PUT', headers, body: payloadJson },
      { allowedHosts: [this.host], timeoutMs: 15_000 }
    );
    if (!res.ok) {
      throw new Error(`S3 encrypted backup upload failed with HTTP ${res.status}.`);
    }
    return {
      object_key: cleanKey,
      provider: 's3',
      bucket: this.bucket,
      size_bytes: Buffer.byteLength(payloadJson, 'utf8'),
      envelope_sha256: sha256Hex(payloadJson),
      uploaded_at: new Date().toISOString(),
      snapshot_id: metadata.snapshot_id,
    };
  }

  async downloadObject(objectKey: string): Promise<string> {
    const cleanKey = objectKey.replace(/^\/+/, '');
    const url = new URL(`https://${this.host}/${encodeURIComponent(this.bucket)}/${cleanKey}`);
    const headers = signAwsSigV4Headers({
      method: 'GET',
      url,
      region: this.region,
      service: 's3',
      accessKeyId: this.accessKeyId,
      secretAccessKey: this.secretAccessKey,
      sessionToken: this.sessionToken,
      payload: '',
    });
    const res = await safeOutboundFetch(
      url.toString(),
      { method: 'GET', headers },
      { allowedHosts: [this.host], timeoutMs: 15_000 }
    );
    if (!res.ok) {
      throw new Error(`S3 encrypted backup download failed with HTTP ${res.status}.`);
    }
    return await res.text();
  }

  async listObjects(prefix: string): Promise<StoredBackupObjectMeta[]> {
    const url = new URL(`https://${this.host}/${encodeURIComponent(this.bucket)}?list-type=2&prefix=${encodeURIComponent(prefix)}`);
    const headers = signAwsSigV4Headers({
      method: 'GET',
      url,
      region: this.region,
      service: 's3',
      accessKeyId: this.accessKeyId,
      secretAccessKey: this.secretAccessKey,
      sessionToken: this.sessionToken,
      payload: '',
    });
    const res = await safeOutboundFetch(
      url.toString(),
      { method: 'GET', headers },
      { allowedHosts: [this.host], timeoutMs: 10_000 }
    );
    if (!res.ok) {
      throw new Error(`S3 backup list failed with HTTP ${res.status}.`);
    }
    const xml = await res.text();
    const results: StoredBackupObjectMeta[] = [];
    const entryRe = /<Contents>([\s\S]*?)<\/Contents>/g;
    let match: RegExpExecArray | null;
    while ((match = entryRe.exec(xml)) !== null) {
      const block = match[1];
      const key = /<Key>([^<]+)<\/Key>/.exec(block)?.[1];
      const lastModified = /<LastModified>([^<]+)<\/LastModified>/.exec(block)?.[1];
      const size = Number(/<Size>(\d+)<\/Size>/.exec(block)?.[1] ?? 0);
      if (key) {
        results.push({
          object_key: key,
          provider: 's3',
          bucket: this.bucket,
          size_bytes: size,
          envelope_sha256: '',
          uploaded_at: lastModified ?? new Date().toISOString(),
        });
      }
    }
    return results;
  }

  async deleteObject(objectKey: string): Promise<void> {
    const cleanKey = objectKey.replace(/^\/+/, '');
    const url = new URL(`https://${this.host}/${encodeURIComponent(this.bucket)}/${cleanKey}`);
    const headers = signAwsSigV4Headers({
      method: 'DELETE',
      url,
      region: this.region,
      service: 's3',
      accessKeyId: this.accessKeyId,
      secretAccessKey: this.secretAccessKey,
      sessionToken: this.sessionToken,
      payload: '',
    });
    const res = await safeOutboundFetch(
      url.toString(),
      { method: 'DELETE', headers },
      { allowedHosts: [this.host], timeoutMs: 10_000 }
    );
    if (!res.ok && res.status !== 404) {
      throw new Error(`S3 backup retention delete failed with HTTP ${res.status}.`);
    }
  }
}

export function getActiveBackupStorageTransport(): BackupStorageTransport {
  if (testBackupTransportOverride) {
    return testBackupTransportOverride;
  }
  const provider = parseBackupProviderSetting(process.env.TRUSTFABRIC_BACKUP_PROVIDER);
  if (provider === 'unconfigured') {
    throw new Error(
      'Off-host backup storage is UNCONFIGURED. Set TRUSTFABRIC_BACKUP_PROVIDER to "gcs" or "s3" along with bucket, credentials, and a 24+ char TRUSTFABRIC_BACKUP_ENCRYPTION_KEY.'
    );
  }
  const bucket = (process.env.TRUSTFABRIC_BACKUP_BUCKET || '').trim();
  if (!bucket) {
    throw new Error(
      `TRUSTFABRIC_BACKUP_BUCKET is required when TRUSTFABRIC_BACKUP_PROVIDER="${provider}".`
    );
  }
  if (provider === 'gcs') {
    const token = resolveGcsAccessToken();
    if (!token) {
      throw new Error(
        'TRUSTFABRIC_BACKUP_CREDENTIALS (OAuth2 access_token) is required for GCS backups.'
      );
    }
    return new GcsBackupStorageProvider(bucket, token);
  }
  const s3Creds = resolveS3Credentials();
  if (!s3Creds) {
    throw new Error(
      'TRUSTFABRIC_BACKUP_ACCESS_KEY_ID and TRUSTFABRIC_BACKUP_SECRET_ACCESS_KEY (or TRUSTFABRIC_BACKUP_CREDENTIALS JSON) are required for S3 backups.'
    );
  }
  const region = (process.env.TRUSTFABRIC_BACKUP_REGION || 'us-east-1').trim();
  return new S3BackupStorageProvider({
    bucket,
    region,
    accessKeyId: s3Creds.accessKeyId,
    secretAccessKey: s3Creds.secretAccessKey,
    sessionToken: s3Creds.sessionToken,
  });
}

export async function uploadEncryptedBackup(
  store: TrustFabricStore,
  snapshot: RecoverySnapshotRecord,
  actor: string,
  encryptionKeyOverride?: string
): Promise<BackupUploadResult> {
  const key = (
    encryptionKeyOverride ??
    process.env.TRUSTFABRIC_BACKUP_ENCRYPTION_KEY ??
    ''
  ).trim();
  const envelope = encryptRecoverySnapshot(snapshot, key);
  const payloadJson = canonicalJsonStringify(envelope);
  const envelopeSha256 = sha256Hex(payloadJson);
  const transport = getActiveBackupStorageTransport();
  const datePrefix = new Date().toISOString().slice(0, 10);
  const objectKey = `trustfabric-backups/${datePrefix}/${snapshot.snapshot_id}.enc.json`;

  const stored = await transport.uploadObject(objectKey, payloadJson, {
    snapshot_id: snapshot.snapshot_id,
    snapshot_digest: snapshot.snapshot_digest,
    envelope_sha256: envelopeSha256,
    schema_version: envelope.schema_version,
    created_by: actor.slice(0, 64),
  });

  AuditService.recordAuditEvent(store, {
    request_id: null,
    event_type: 'Encrypted Off-Host Backup Uploaded',
    agent_id: 'ADMINISTRATOR',
    agent_name: actor,
    resource_name: `${transport.provider}://${transport.bucket}/${objectKey}`,
    decision: 'ALLOW',
    severity: 'INFO',
    policy_id: 'DR-ENCRYPTED-OFFHOST-BACKUP',
    summary: `Uploaded AES-256-GCM encrypted backup '${snapshot.snapshot_id}' to ${transport.provider}://${transport.bucket}/${objectKey}.`,
    payload: {
      provider: transport.provider,
      bucket: transport.bucket,
      object_key: objectKey,
      snapshot_id: snapshot.snapshot_id,
      snapshot_digest: snapshot.snapshot_digest,
      envelope_sha256: envelopeSha256,
      size_bytes: stored.size_bytes,
    },
  });

  SecurityTelemetryService.record(
    {
      category: 'ADMIN_ACTION',
      severity: 'INFO',
      source_module: 'DISASTER_RECOVERY_BACKUP',
      actor,
      resource: `${transport.provider}://${transport.bucket}/${objectKey}`,
      decision: 'ALLOW',
      summary: `Uploaded AES-256-GCM encrypted backup '${snapshot.snapshot_id}' to ${transport.provider}.`,
      metadata: {
        provider: transport.provider,
        bucket: transport.bucket,
        object_key: objectKey,
        snapshot_id: snapshot.snapshot_id,
        envelope_sha256: envelopeSha256,
      },
    },
    store
  );

  return {
    uploaded: true,
    provider: transport.provider,
    bucket: transport.bucket,
    object_key: objectKey,
    snapshot_id: snapshot.snapshot_id,
    snapshot_digest: snapshot.snapshot_digest,
    envelope_sha256: envelopeSha256,
    size_bytes: stored.size_bytes,
    uploaded_at: stored.uploaded_at,
    retention_days: getBackupRetentionDays(),
  };
}

export async function downloadAndVerifyBackupRestore(
  objectKey: string,
  actor: string,
  store?: TrustFabricStore | null,
  encryptionKeyOverride?: string
): Promise<BackupRestoreVerificationResult> {
  const key = (
    encryptionKeyOverride ??
    process.env.TRUSTFABRIC_BACKUP_ENCRYPTION_KEY ??
    ''
  ).trim();
  const transport = getActiveBackupStorageTransport();
  const rawPayload = await transport.downloadObject(objectKey);
  const envelopeSha256 = sha256Hex(rawPayload);
  const envelope = JSON.parse(rawPayload) as EncryptedBackupEnvelope;
  const snapshot = decryptRecoverySnapshot(envelope, key);
  const validation = RecoverySnapshotService.validateSnapshot(snapshot);
  if (!validation.valid) {
    throw new Error(
      `Off-host backup '${objectKey}' failed integrity validation (${validation.issues.length} issue(s)).`
    );
  }

  if (store) {
    AuditService.recordAuditEvent(store, {
      request_id: null,
      event_type: 'Off-Host Backup Restore Verified',
      agent_id: 'ADMINISTRATOR',
      agent_name: actor,
      resource_name: `${transport.provider}://${transport.bucket}/${objectKey}`,
      decision: 'ALLOW',
      severity: 'INFO',
      policy_id: 'DR-RESTORE-VERIFICATION',
      summary: `Downloaded, decrypted, and verified integrity of off-host backup '${snapshot.snapshot_id}'.`,
      payload: {
        provider: transport.provider,
        bucket: transport.bucket,
        object_key: objectKey,
        snapshot_id: snapshot.snapshot_id,
        snapshot_digest: snapshot.snapshot_digest,
        envelope_sha256: envelopeSha256,
      },
    });
  }

  SecurityTelemetryService.record(
    {
      category: 'ADMIN_ACTION',
      severity: 'INFO',
      source_module: 'DISASTER_RECOVERY_BACKUP',
      actor,
      resource: `${transport.provider}://${transport.bucket}/${objectKey}`,
      decision: 'ALLOW',
      summary: `Verified encrypted off-host backup restore for '${snapshot.snapshot_id}'.`,
      metadata: {
        provider: transport.provider,
        bucket: transport.bucket,
        object_key: objectKey,
        snapshot_id: snapshot.snapshot_id,
      },
    },
    store ?? null
  );

  return {
    verified: true,
    provider: transport.provider,
    bucket: transport.bucket,
    object_key: objectKey,
    snapshot_id: snapshot.snapshot_id,
    snapshot_digest: snapshot.snapshot_digest,
    envelope_sha256: envelopeSha256,
    validation,
    snapshot,
    verified_at: new Date().toISOString(),
  };
}

export async function applyBackupRetentionPolicy(
  actor: string,
  store?: TrustFabricStore | null,
  retentionDaysOverride?: number
): Promise<BackupRetentionEnforcementResult> {
  const retentionDays =
    typeof retentionDaysOverride === 'number' &&
    Number.isFinite(retentionDaysOverride) &&
    retentionDaysOverride >= 1
      ? Math.floor(retentionDaysOverride)
      : getBackupRetentionDays();
  const transport = getActiveBackupStorageTransport();
  const objects = await transport.listObjects('trustfabric-backups/');
  const cutoffMs = Date.now() - retentionDays * 24 * 60 * 60 * 1000;
  const deletedKeys: string[] = [];
  const retainedKeys: string[] = [];

  for (const obj of objects) {
    const uploadedMs = Date.parse(obj.uploaded_at);
    if (Number.isFinite(uploadedMs) && uploadedMs < cutoffMs) {
      await transport.deleteObject(obj.object_key);
      deletedKeys.push(obj.object_key);
    } else {
      retainedKeys.push(obj.object_key);
    }
  }

  if (store) {
    AuditService.recordAuditEvent(store, {
      request_id: null,
      event_type: 'Backup Retention Policy Applied',
      agent_id: 'ADMINISTRATOR',
      agent_name: actor,
      resource_name: `${transport.provider}://${transport.bucket}/trustfabric-backups/`,
      decision: 'ALLOW',
      severity: 'INFO',
      policy_id: 'DR-BACKUP-RETENTION',
      summary: `Applied ${retentionDays}-day retention policy on ${transport.provider}://${transport.bucket}: deleted ${deletedKeys.length}, retained ${retainedKeys.length}.`,
      payload: {
        provider: transport.provider,
        bucket: transport.bucket,
        retention_days: retentionDays,
        deleted_count: deletedKeys.length,
        retained_count: retainedKeys.length,
      },
    });
  }

  return {
    provider: transport.provider,
    bucket: transport.bucket,
    retention_days: retentionDays,
    inspected_count: objects.length,
    deleted_keys: deletedKeys,
    retained_keys: retainedKeys,
    executed_at: new Date().toISOString(),
  };
}

export function getDisasterRecoveryRunbook(): DisasterRecoveryRunbook {
  const readiness = getBackupReadinessStatus();
  return {
    runbook_version: 'trustfabric.dr-runbook.v2',
    generated_at: new Date().toISOString(),
    readiness,
    target_rpo_minutes: readiness.target_rpo_minutes,
    target_rto_minutes: readiness.target_rto_minutes,
    encryption_standard: 'AES-256-GCM + scrypt(N=16384,r=8,p=1) + AAD',
    steps: [
      {
        step: 1,
        phase: 'PREPARE',
        title: 'Verify Production Configuration & Break-Glass MFA',
        action:
          'Confirm TRUSTFABRIC_ENV=production, strong ADMIN_KEY/SESSION_SECRET, valid KMS/Redis/Backup credentials, and fresh MFA step-up session for SUPER_ADMIN.',
        fail_closed_rule:
          'Abort recovery if any mandatory production secret or MFA step-up verification fails.',
      },
      {
        step: 2,
        phase: 'RETRIEVE',
        title: 'Download Latest Encrypted Backup Envelope Off-Host',
        action:
          'Invoke downloadAndVerifyBackupRestore(objectKey) targeting configured GCS or S3 bucket via SSRF-pinned HTTPS transport.',
        fail_closed_rule:
          'Never restore unencrypted snapshots or snapshots fetched from unapproved hosts.',
      },
      {
        step: 3,
        phase: 'VERIFY',
        title: 'Decrypt & Validate Cryptographic Chains',
        action:
          'Verify AES-256-GCM auth tag + AAD, SHA-256 snapshot digest, Audit chain, PROOFLOOP chain, and ORACLE ZERO ledger sequence.',
        fail_closed_rule:
          'Reject snapshot completely (422) if any single chain link, digest, or record count mismatches.',
      },
      {
        step: 4,
        phase: 'RESTORE',
        title: 'Execute Atomic Monotonic Restore',
        action:
          'Run RecoverySnapshotService.recoverAtomically() which guarantees rollback on error and preserves newer agent suspensions, credential revocations, and replay nonces.',
        fail_closed_rule:
          'Never reactivate revoked credentials, suspended agents, or disabled egress destinations.',
      },
      {
        step: 5,
        phase: 'POST_CHECK',
        title: 'Verify Unified Cross-Module Integrity & Security Health',
        action:
          'Run GET /api/v1/system/integrity and GET /api/v1/security/hardening-status, confirm zero tampering, and archive recovery audit record.',
        fail_closed_rule:
          'Keep external traffic paused if cross-module integrity or Redis/KMS health reports BLOCKED.',
      },
    ],
  };
}

export function getBackupReadinessStatus(): BackupReadinessSnapshot {
  const rawProvider = (process.env.TRUSTFABRIC_BACKUP_PROVIDER || '').trim();
  const key = (process.env.TRUSTFABRIC_BACKUP_ENCRYPTION_KEY || '').trim();
  const keyConfigured = key.length >= 24;
  const bucket = (process.env.TRUSTFABRIC_BACKUP_BUCKET || '').trim();
  const bucketConfigured = Boolean(bucket) || Boolean(testBackupTransportOverride);
  const retentionDays = getBackupRetentionDays();

  let provider: BackupProviderName;
  try {
    provider = parseBackupProviderSetting(rawProvider);
  } catch (err) {
    return {
      provider: rawProvider || 'invalid',
      status: 'BLOCKED',
      encryption_algorithm: 'AES-256-GCM',
      encryption_key_configured: keyConfigured,
      bucket_configured: bucketConfigured,
      credentials_configured: false,
      cloud_backup_active: false,
      invalid_provider_rejected: true,
      retention_days: retentionDays,
      target_rpo_minutes: 15,
      target_rto_minutes: 30,
      disclaimer:
        err instanceof Error
          ? err.message
          : `Invalid TRUSTFABRIC_BACKUP_PROVIDER "${rawProvider}". Accepted values: unconfigured, gcs, s3.`,
    };
  }

  const credentialsConfigured =
    Boolean(testBackupTransportOverride) ||
    (provider === 'gcs'
      ? Boolean(resolveGcsAccessToken())
      : provider === 's3'
      ? Boolean(resolveS3Credentials())
      : false);

  const cloudActive =
    (provider === 'gcs' || provider === 's3') &&
    bucketConfigured &&
    credentialsConfigured &&
    keyConfigured;

  if (provider === 'unconfigured') {
    return {
      provider,
      status: 'UNCONFIGURED',
      encryption_algorithm: 'AES-256-GCM',
      encryption_key_configured: keyConfigured,
      bucket_configured: false,
      credentials_configured: false,
      cloud_backup_active: false,
      invalid_provider_rejected: false,
      retention_days: retentionDays,
      target_rpo_minutes: 15,
      target_rto_minutes: 30,
      disclaimer:
        'Off-host encrypted cloud backup storage is UNCONFIGURED. Local AES-256-GCM encryption/decryption primitives are available, but no off-host GCS/S3 provider, bucket, or credentials are configured.',
    };
  }

  const missing: string[] = [];
  if (!bucketConfigured) missing.push('TRUSTFABRIC_BACKUP_BUCKET');
  if (!credentialsConfigured) {
    missing.push(
      provider === 'gcs'
        ? 'TRUSTFABRIC_BACKUP_CREDENTIALS'
        : 'TRUSTFABRIC_BACKUP_ACCESS_KEY_ID/SECRET_ACCESS_KEY'
    );
  }
  if (!keyConfigured) missing.push('TRUSTFABRIC_BACKUP_ENCRYPTION_KEY (min 24 chars)');

  return {
    provider,
    status: cloudActive ? 'OPERATIONAL' : 'UNCONFIGURED',
    encryption_algorithm: 'AES-256-GCM',
    encryption_key_configured: keyConfigured,
    bucket_configured: bucketConfigured,
    credentials_configured: credentialsConfigured,
    cloud_backup_active: cloudActive,
    invalid_provider_rejected: false,
    retention_days: retentionDays,
    target_rpo_minutes: 15,
    target_rto_minutes: 30,
    disclaimer: cloudActive
      ? `Encrypted AES-256-GCM off-host backups configured via '${provider}' (bucket='${testBackupTransportOverride?.bucket ?? bucket}', retention=${retentionDays}d).`
      : `Backup provider '${provider}' is UNCONFIGURED because mandatory off-host settings are missing: ${missing.join(', ')}.`,
  };
}

