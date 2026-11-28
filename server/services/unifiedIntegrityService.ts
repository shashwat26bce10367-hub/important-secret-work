import type { TrustFabricStore } from '../store.ts';
import type {
  UnifiedIntegrityModuleCheck,
  UnifiedIntegrityReport,
} from '../types.ts';
import { AuditService, GENESIS_HASH } from './auditService.ts';
import {
  ORACLE_LEDGER_GENESIS_HASH,
  computeOracleEvidenceDigest,
  computeOracleLedgerHash,
} from './oracle/oracleAuditLedger.ts';
import { lookupUpstreamSourceRecord } from './oracle/oracleProvenanceService.ts';
import {
  PROOFLOOP_GENESIS_DIGEST,
  computeEvidenceDigest as computeProofLoopEvidenceDigest,
} from './proofloop/proofLoopIntegrityService.ts';
import {
  HASH_SEMANTICS_DISCLAIMER,
  computeRecoverySnapshotDigest,
  validateEvidenceRecordBeforeAcceptance,
} from './recoverySnapshotService.ts';

function isValidIso(ts: string): boolean {
  return typeof ts === 'string' && ts.length >= 10 && Number.isFinite(Date.parse(ts));
}

/**
 * Stage 3D: Unified Cross-Module Audit, Verification & Evidence Integrity Engine.
 *
 * STRICTLY READ-ONLY:
 * - Never mutates store.auditRecords, store.proofLoopRecords, store.oracleEvidence,
 *   store.oracleLedger, or store.recoverySnapshots.
 * - Never repairs or hides tampering.
 * - Never overrides Security Gateway decisions.
 */
export const UnifiedIntegrityService = {
  verifyCrossModuleIntegrity(store: TrustFabricStore): UnifiedIntegrityReport {
    const checkedAt = new Date().toISOString();
    const modules: UnifiedIntegrityModuleCheck[] = [];

    // -------------------------------------------------------------------------
    // 1. AuditService Hash Chain, Duplicate IDs & Timestamp Consistency
    // -------------------------------------------------------------------------
    const auditIssues: UnifiedIntegrityModuleCheck['issues'] = [];
    const seenAuditIds = new Set<string>();
    let expectedAuditPrev = GENESIS_HASH;
    let prevAuditMs = -Infinity;

    for (const rec of store.auditRecords) {
      if (seenAuditIds.has(rec.id)) {
        auditIssues.push({
          code: 'DUPLICATE_AUDIT_ID',
          record_id: rec.id,
          detail: `Duplicate AuditService record ID '${rec.id}'.`,
          severity: 'CRITICAL',
        });
      } else {
        seenAuditIds.add(rec.id);
      }

      if (!isValidIso(rec.created_at)) {
        auditIssues.push({
          code: 'INVALID_AUDIT_TIMESTAMP',
          record_id: rec.id,
          detail: `Audit record '${rec.id}' has invalid timestamp '${rec.created_at}'.`,
          severity: 'HIGH',
        });
      } else {
        const ms = Date.parse(rec.created_at);
        if (prevAuditMs !== -Infinity && ms + 5000 < prevAuditMs) {
          auditIssues.push({
            code: 'NON_MONOTONIC_AUDIT_TIMESTAMP',
            record_id: rec.id,
            detail: `Audit record '${rec.id}' timestamp regressed beyond 5s skew tolerance.`,
            severity: 'MEDIUM',
          });
        }
        prevAuditMs = Math.max(prevAuditMs, ms);
      }

      if (rec.prev_hash !== expectedAuditPrev) {
        auditIssues.push({
          code: 'BROKEN_AUDIT_PREV_HASH',
          record_id: rec.id,
          detail: `Audit record '${rec.id}' prev_hash does not match preceding SHA-256 hash.`,
          severity: 'CRITICAL',
        });
      }

      const recomputedAudit = AuditService.computeRecordHash({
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
      if (recomputedAudit !== rec.sha256_hash) {
        auditIssues.push({
          code: 'TAMPERED_AUDIT_RECORD',
          record_id: rec.id,
          detail: `Audit record '${rec.id}' content digest diverges from stored sha256_hash.`,
          severity: 'CRITICAL',
        });
      }
      expectedAuditPrev = rec.sha256_hash;
    }

    modules.push({
      module: 'AUDIT_SERVICE',
      valid: auditIssues.length === 0,
      status:
        store.auditRecords.length === 0
          ? 'EMPTY'
          : auditIssues.some((i) => i.code === 'TAMPERED_AUDIT_RECORD')
          ? 'TAMPERED'
          : auditIssues.some((i) => i.code === 'BROKEN_AUDIT_PREV_HASH')
          ? 'BROKEN_CHAIN'
          : auditIssues.length > 0
          ? 'INCONSISTENT'
          : 'INTACT',
      records_checked: store.auditRecords.length,
      issues: auditIssues,
    });

    // -------------------------------------------------------------------------
    // 2. PROOFLOOP Verification Chain & Duplicate IDs
    // -------------------------------------------------------------------------
    const plIssues: UnifiedIntegrityModuleCheck['issues'] = [];
    const seenPlIds = new Set<string>();
    let expectedPlPrev = PROOFLOOP_GENESIS_DIGEST;

    for (const rec of store.proofLoopRecords) {
      if (seenPlIds.has(rec.verification_id)) {
        plIssues.push({
          code: 'DUPLICATE_PROOFLOOP_ID',
          record_id: rec.verification_id,
          detail: `Duplicate PROOFLOOP verification_id '${rec.verification_id}'.`,
          severity: 'CRITICAL',
        });
      } else {
        seenPlIds.add(rec.verification_id);
      }

      if (!isValidIso(rec.verification_timestamp)) {
        plIssues.push({
          code: 'INVALID_PROOFLOOP_TIMESTAMP',
          record_id: rec.verification_id,
          detail: `PROOFLOOP record '${rec.verification_id}' has invalid verification_timestamp.`,
          severity: 'HIGH',
        });
      }

      if (rec.previous_evidence_digest !== expectedPlPrev) {
        plIssues.push({
          code: 'BROKEN_PROOFLOOP_LINK',
          record_id: rec.verification_id,
          detail: `PROOFLOOP record '${rec.verification_id}' previous_evidence_digest mismatch.`,
          severity: 'CRITICAL',
        });
      }

      const recomputedPl = computeProofLoopEvidenceDigest(rec);
      if (recomputedPl !== rec.evidence_digest) {
        plIssues.push({
          code: 'TAMPERED_PROOFLOOP_RECORD',
          record_id: rec.verification_id,
          detail: `PROOFLOOP record '${rec.verification_id}' evidence_digest mismatch.`,
          severity: 'CRITICAL',
        });
      }
      expectedPlPrev = rec.evidence_digest;
    }

    modules.push({
      module: 'PROOFLOOP',
      valid: plIssues.length === 0,
      status:
        store.proofLoopRecords.length === 0
          ? 'EMPTY'
          : plIssues.some((i) => i.code === 'TAMPERED_PROOFLOOP_RECORD')
          ? 'TAMPERED'
          : plIssues.some((i) => i.code === 'BROKEN_PROOFLOOP_LINK')
          ? 'BROKEN_CHAIN'
          : plIssues.length > 0
          ? 'INCONSISTENT'
          : 'INTACT',
      records_checked: store.proofLoopRecords.length,
      issues: plIssues,
    });

    // -------------------------------------------------------------------------
    // 3. ORACLE ZERO Evidence Repository & Sequential Ledger (Read-Only!)
    // -------------------------------------------------------------------------
    const oracleIssues: UnifiedIntegrityModuleCheck['issues'] = [];
    const seenEvidenceIds = new Set<string>();
    const evidenceById = new Map<string, (typeof store.oracleEvidence)[number]>();

    for (const ev of store.oracleEvidence) {
      if (seenEvidenceIds.has(ev.evidence_id)) {
        oracleIssues.push({
          code: 'DUPLICATE_ORACLE_EVIDENCE_ID',
          record_id: ev.evidence_id,
          detail: `Duplicate ORACLE ZERO evidence_id '${ev.evidence_id}'.`,
          severity: 'CRITICAL',
        });
      } else {
        seenEvidenceIds.add(ev.evidence_id);
        evidenceById.set(ev.evidence_id, ev);
      }

      const val = validateEvidenceRecordBeforeAcceptance(ev);
      if (!val.valid) {
        for (const msg of val.issues) {
          oracleIssues.push({
            code: msg.includes('digest mismatch')
              ? 'TAMPERED_ORACLE_EVIDENCE'
              : 'INVALID_ORACLE_EVIDENCE',
            record_id: ev.evidence_id,
            detail: msg,
            severity: 'CRITICAL',
          });
        }
      }
    }

    const seenLedgerIds = new Set<string>();
    const seenLedgerSeqs = new Set<number>();
    let expectedLedgerPrev = ORACLE_LEDGER_GENESIS_HASH;
    let expectedSeq = 1;

    for (const entry of store.oracleLedger) {
      if (seenLedgerIds.has(entry.ledger_entry_id)) {
        oracleIssues.push({
          code: 'DUPLICATE_ORACLE_LEDGER_ID',
          record_id: entry.ledger_entry_id,
          detail: `Duplicate ledger_entry_id '${entry.ledger_entry_id}'.`,
          severity: 'CRITICAL',
        });
      } else {
        seenLedgerIds.add(entry.ledger_entry_id);
      }

      if (seenLedgerSeqs.has(entry.sequence_number)) {
        oracleIssues.push({
          code: 'DUPLICATE_ORACLE_SEQUENCE',
          record_id: entry.ledger_entry_id,
          detail: `Duplicate ledger sequence_number ${entry.sequence_number}.`,
          severity: 'CRITICAL',
        });
      } else {
        seenLedgerSeqs.add(entry.sequence_number);
      }

      if (entry.sequence_number > expectedSeq) {
        oracleIssues.push({
          code: 'ORACLE_SEQUENCE_GAP',
          record_id: entry.ledger_entry_id,
          detail: `Ledger sequence gap detected before seq ${entry.sequence_number} (expected ${expectedSeq}).`,
          severity: 'CRITICAL',
        });
      }
      expectedSeq = Math.max(expectedSeq, entry.sequence_number) + 1;

      if (entry.previous_ledger_hash !== expectedLedgerPrev) {
        oracleIssues.push({
          code: 'BROKEN_ORACLE_LEDGER_LINK',
          record_id: entry.ledger_entry_id,
          detail: `Ledger entry '${entry.ledger_entry_id}' previous_ledger_hash mismatch.`,
          severity: 'CRITICAL',
        });
      }

      const recomputedEntry = computeOracleLedgerHash({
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

      if (recomputedEntry !== entry.current_ledger_hash) {
        oracleIssues.push({
          code: 'TAMPERED_ORACLE_LEDGER_ENTRY',
          record_id: entry.ledger_entry_id,
          detail: `Ledger entry '${entry.ledger_entry_id}' hash mismatch.`,
          severity: 'CRITICAL',
        });
      }

      const linkedEv = evidenceById.get(entry.evidence_id);
      if (!linkedEv) {
        oracleIssues.push({
          code: 'ORPHAN_LEDGER_ENTRY',
          record_id: entry.ledger_entry_id,
          detail: `Ledger entry '${entry.ledger_entry_id}' references missing evidence '${entry.evidence_id}'.`,
          severity: 'CRITICAL',
        });
      } else {
        const recomputedEv = computeOracleEvidenceDigest(linkedEv);
        if (entry.evidence_digest !== linkedEv.evidence_digest || entry.evidence_digest !== recomputedEv) {
          oracleIssues.push({
            code: 'LEDGER_EVIDENCE_DIGEST_DIVERGENCE',
            record_id: entry.ledger_entry_id,
            detail: `Ledger entry '${entry.ledger_entry_id}' digest diverges from evidence '${linkedEv.evidence_id}'.`,
            severity: 'CRITICAL',
          });
        }
      }

      expectedLedgerPrev = entry.current_ledger_hash;
    }

    modules.push({
      module: 'ORACLE_ZERO',
      valid: oracleIssues.length === 0,
      status:
        store.oracleEvidence.length === 0 && store.oracleLedger.length === 0
          ? 'EMPTY'
          : oracleIssues.some(
              (i) =>
                i.code === 'TAMPERED_ORACLE_EVIDENCE' ||
                i.code === 'TAMPERED_ORACLE_LEDGER_ENTRY'
            )
          ? 'TAMPERED'
          : oracleIssues.some(
              (i) =>
                i.code === 'BROKEN_ORACLE_LEDGER_LINK' ||
                i.code === 'ORACLE_SEQUENCE_GAP'
            )
          ? 'BROKEN_CHAIN'
          : oracleIssues.length > 0
          ? 'INCONSISTENT'
          : 'INTACT',
      records_checked: store.oracleEvidence.length + store.oracleLedger.length,
      issues: oracleIssues,
    });

    // -------------------------------------------------------------------------
    // 4. Cross-Module Referential Consistency (Audit <-> PROOFLOOP <-> ORACLE ZERO)
    // -------------------------------------------------------------------------
    const xrefIssues: UnifiedIntegrityModuleCheck['issues'] = [];

    for (const pl of store.proofLoopRecords) {
      const refAuditId = pl.evidence_references.audit_record_id;
      if (refAuditId && !seenAuditIds.has(refAuditId)) {
        xrefIssues.push({
          code: 'BROKEN_PROOFLOOP_AUDIT_REF',
          record_id: pl.verification_id,
          detail: `PROOFLOOP '${pl.verification_id}' references missing AuditService record '${refAuditId}'.`,
          severity: 'HIGH',
        });
      }
    }

    for (const ev of store.oracleEvidence) {
      const upstream = lookupUpstreamSourceRecord(store, ev);
      if (!upstream.exists) {
        xrefIssues.push({
          code: 'BROKEN_ORACLE_SOURCE_REF',
          record_id: ev.evidence_id,
          detail:
            upstream.reason ??
            `ORACLE evidence '${ev.evidence_id}' references missing source '${ev.source_record_id}'.`,
          severity: 'HIGH',
        });
      }
      if (ev.audit_record_id && !seenAuditIds.has(ev.audit_record_id)) {
        xrefIssues.push({
          code: 'BROKEN_ORACLE_AUDIT_REF',
          record_id: ev.evidence_id,
          detail: `ORACLE evidence '${ev.evidence_id}' references missing audit record '${ev.audit_record_id}'.`,
          severity: 'HIGH',
        });
      }
      if (
        ev.proofloop_verification_id &&
        !seenPlIds.has(ev.proofloop_verification_id)
      ) {
        xrefIssues.push({
          code: 'BROKEN_ORACLE_PROOFLOOP_REF',
          record_id: ev.evidence_id,
          detail: `ORACLE evidence '${ev.evidence_id}' references missing PROOFLOOP record '${ev.proofloop_verification_id}'.`,
          severity: 'HIGH',
        });
      }
    }

    modules.push({
      module: 'CROSS_MODULE_REFERENCES',
      valid: xrefIssues.length === 0,
      status:
        store.oracleEvidence.length === 0 && store.proofLoopRecords.length === 0
          ? 'EMPTY'
          : xrefIssues.length > 0
          ? 'INCONSISTENT'
          : 'INTACT',
      records_checked: store.oracleEvidence.length + store.proofLoopRecords.length,
      issues: xrefIssues,
    });

    // -------------------------------------------------------------------------
    // 5. Recovery Snapshots Integrity & Version Chain
    // -------------------------------------------------------------------------
    const snapIssues: UnifiedIntegrityModuleCheck['issues'] = [];
    let prevSnapId: string | null = null;
    for (const snap of store.recoverySnapshots) {
      if (snap.previous_snapshot_id !== prevSnapId) {
        snapIssues.push({
          code: 'BROKEN_SNAPSHOT_CHAIN',
          record_id: snap.snapshot_id,
          detail: `Snapshot '${snap.snapshot_id}' previous_snapshot_id '${String(snap.previous_snapshot_id)}' does not match '${String(prevSnapId)}'.`,
          severity: 'HIGH',
        });
      }
      const recomputedSnap = computeRecoverySnapshotDigest(snap);
      if (recomputedSnap !== snap.snapshot_digest) {
        snapIssues.push({
          code: 'TAMPERED_RECOVERY_SNAPSHOT',
          record_id: snap.snapshot_id,
          detail: `Recovery snapshot '${snap.snapshot_id}' digest mismatch.`,
          severity: 'CRITICAL',
        });
      }
      prevSnapId = snap.snapshot_id;
    }

    modules.push({
      module: 'RECOVERY_SNAPSHOTS',
      valid: snapIssues.length === 0,
      status:
        store.recoverySnapshots.length === 0
          ? 'EMPTY'
          : snapIssues.some((i) => i.code === 'TAMPERED_RECOVERY_SNAPSHOT')
          ? 'TAMPERED'
          : snapIssues.length > 0
          ? 'INCONSISTENT'
          : 'INTACT',
      records_checked: store.recoverySnapshots.length,
      issues: snapIssues,
    });

    const totalIssues = modules.reduce((sum, m) => sum + m.issues.length, 0);
    const totalRecords = modules.reduce((sum, m) => sum + m.records_checked, 0);
    const hasCritical = modules.some((m) =>
      m.issues.some((i) => i.severity === 'CRITICAL')
    );

    const overallStatus: UnifiedIntegrityReport['overall_status'] =
      totalIssues === 0
        ? 'INTACT'
        : hasCritical
        ? 'INTEGRITY_ERROR'
        : 'INCONSISTENT';

    return {
      valid: totalIssues === 0,
      overall_status: overallStatus,
      checked_at: checkedAt,
      read_only_verification: true,
      total_records_verified: totalRecords,
      total_issues: totalIssues,
      modules,
      persistence_status: store.runtimePersistenceStatus,
      autonomous_durable_persistence: false,
      hash_semantics_disclaimer: HASH_SEMANTICS_DISCLAIMER,
    };
  },
};
