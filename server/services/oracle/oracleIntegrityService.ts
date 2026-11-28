import crypto from 'node:crypto';
import type { TrustFabricStore } from '../../store.ts';
import type {
  OracleIntegrityFailureType,
  OracleIntegrityIncident,
  OracleIntegrityReport,
  OracleIntegrityStatus,
  OraclePersistenceScope,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { ProofLoopIntegrityService } from '../proofloop/proofLoopIntegrityService.ts';
import {
  ORACLE_LEDGER_GENESIS_HASH,
  computeOracleEvidenceDigest,
  computeOracleLedgerHash,
} from './oracleAuditLedger.ts';
import { lookupUpstreamSourceRecord } from './oracleProvenanceService.ts';

function genIncidentId(): string {
  return `OINC-${crypto.randomBytes(4).toString('hex').toUpperCase()}`;
}

export const ORACLE_INTEGRITY_DISCLAIMER =
  'Internal SHA-256 ledger verification detects post-sealing modification, broken links, missing sequences, and duplicate entries within the active runtime store. It does NOT provide external cryptographic anchoring, autonomous durable persistence across Starter Tier restarts, or independent legal admissibility.';

function recordIncident(
  store: TrustFabricStore,
  input: {
    failure_type: OracleIntegrityFailureType;
    severity: 'CRITICAL' | 'HIGH';
    evidence_id: string | null;
    ledger_entry_id: string | null;
    sequence_number: number | null;
    expected_hash: string | null;
    actual_hash: string | null;
    detail: string;
    persistence_scope: OraclePersistenceScope;
  }
): OracleIntegrityIncident {
  const incident: OracleIntegrityIncident = {
    incident_id: genIncidentId(),
    detected_at: new Date().toISOString(),
    ...input,
  };
  store.oracleIntegrityIncidents.push(incident);
  return incident;
}

export const OracleIntegrityService = {
  /**
   * Verifies a single evidence record's canonical SHA-256 digest, ledger binding, and upstream source reference.
   * Non-destructive: never overwrites or repairs tampered fields.
   */
  verifySingleEvidence(
    store: TrustFabricStore,
    evidenceId: string
  ): {
    evidence_id: string;
    valid: boolean;
    status: OracleIntegrityStatus;
    checked_at: string;
    expected_digest: string | null;
    actual_digest: string | null;
    source_record_exists: boolean;
    ledger_linked: boolean;
    issues: string[];
  } {
    const checkedAt = new Date().toISOString();
    const record = store.oracleEvidence.find((e) => e.evidence_id === evidenceId);
    if (!record) {
      return {
        evidence_id: evidenceId,
        valid: false,
        status: 'MISSING_EVIDENCE',
        checked_at: checkedAt,
        expected_digest: null,
        actual_digest: null,
        source_record_exists: false,
        ledger_linked: false,
        issues: [`Evidence '${evidenceId}' not found in ORACLE ZERO repository.`],
      };
    }

    const issues: string[] = [];
    const expectedDigest = computeOracleEvidenceDigest(record);
    const digestOk = expectedDigest === record.evidence_digest;
    if (!digestOk) {
      issues.push(
        `Evidence digest mismatch: expected '${expectedDigest.slice(0, 16)}...' vs stored '${record.evidence_digest.slice(0, 16)}...'.`
      );
    }

    const sourceLookup = lookupUpstreamSourceRecord(store, record);
    if (!sourceLookup.exists) {
      issues.push(
        sourceLookup.reason ?? `Upstream source '${record.source_record_id}' missing.`
      );
    }
    if (
      sourceLookup.exists &&
      sourceLookup.digest &&
      record.source_digest &&
      sourceLookup.digest !== record.source_digest
    ) {
      issues.push('Recorded source_digest does not match upstream source record digest.');
    }
    if (
      record.is_synthetic_demo &&
      record.provenance_category === 'ORIGINAL_SOURCE_EVIDENCE'
    ) {
      issues.push(
        'Synthetic demo evidence falsely tagged as ORIGINAL_SOURCE_EVIDENCE.'
      );
    }

    const ledgerEntry = store.oracleLedger.find((l) => l.evidence_id === evidenceId);
    if (!ledgerEntry) {
      issues.push('No corresponding ORACLE ZERO ledger entry found for this evidence.');
    } else if (ledgerEntry.evidence_digest !== record.evidence_digest) {
      issues.push('Ledger entry evidence_digest diverges from evidence record digest.');
    }

    let status: OracleIntegrityStatus = 'INTACT';
    if (!digestOk || (ledgerEntry && ledgerEntry.evidence_digest !== record.evidence_digest)) {
      status = 'TAMPERED';
    } else if (!ledgerEntry) {
      status = 'BROKEN_CHAIN';
    } else if (!sourceLookup.exists) {
      status = 'MISSING_EVIDENCE';
    } else if (issues.length > 0) {
      status = 'INCOMPLETE';
    }

    return {
      evidence_id: evidenceId,
      valid: status === 'INTACT',
      status,
      checked_at: checkedAt,
      expected_digest: expectedDigest,
      actual_digest: record.evidence_digest,
      source_record_exists: sourceLookup.exists,
      ledger_linked: Boolean(ledgerEntry),
      issues,
    };
  },

  /**
   * Executes full cryptographic ledger, evidence digest, sequence continuity, duplicate,
   * provenance, and cross-module chain verification (AuditService + ProofLoopIntegrityService).
   * Non-destructive: never silently repairs or overwrites tampered historical records.
   */
  verifyFullLedger(
    store: TrustFabricStore,
    options: { recordIncidents?: boolean } = {}
  ): OracleIntegrityReport {
    const shouldRecord = options.recordIncidents ?? true;
    const checkedAt = new Date().toISOString();
    const persistenceScope: OraclePersistenceScope =
      store.oracleLedger.some((e) => e.persistence_scope === 'OPERATOR_FIRESTORE_REST')
        ? 'OPERATOR_FIRESTORE_REST'
        : 'PROCESS_LOCAL_RAM';

    const brokenLinks: OracleIntegrityReport['broken_links'] = [];
    const missingSequences: number[] = [];
    const duplicateEntries: string[] = [];
    const tamperedEvidence: OracleIntegrityReport['tampered_evidence'] = [];
    const modifiedLedgerEntries: OracleIntegrityReport['modified_ledger_entries'] = [];
    const missingSourceReferences: OracleIntegrityReport['missing_source_references'] = [];
    const provenanceMismatches: OracleIntegrityReport['provenance_mismatches'] = [];
    let incidentsGenerated = 0;

    // 1. Verify ORACLE ZERO sequential ledger
    const seenEntryIds = new Set<string>();
    const seenSequences = new Set<number>();
    let expectedPreviousHash = ORACLE_LEDGER_GENESIS_HASH;
    let expectedSeq = 1;

    for (const entry of store.oracleLedger) {
      // Duplicate entry ID or sequence detection
      if (seenEntryIds.has(entry.ledger_entry_id)) {
        duplicateEntries.push(entry.ledger_entry_id);
        if (shouldRecord) {
          recordIncident(store, {
            failure_type: 'DUPLICATE_LEDGER_ENTRY',
            severity: 'CRITICAL',
            evidence_id: entry.evidence_id,
            ledger_entry_id: entry.ledger_entry_id,
            sequence_number: entry.sequence_number,
            expected_hash: null,
            actual_hash: entry.current_ledger_hash,
            detail: `Duplicate ledger_entry_id '${entry.ledger_entry_id}' detected in ORACLE ZERO ledger.`,
            persistence_scope: entry.persistence_scope,
          });
          incidentsGenerated += 1;
        }
      } else {
        seenEntryIds.add(entry.ledger_entry_id);
      }

      if (seenSequences.has(entry.sequence_number)) {
        duplicateEntries.push(`SEQ-${entry.sequence_number}`);
        if (shouldRecord) {
          recordIncident(store, {
            failure_type: 'DUPLICATE_LEDGER_ENTRY',
            severity: 'CRITICAL',
            evidence_id: entry.evidence_id,
            ledger_entry_id: entry.ledger_entry_id,
            sequence_number: entry.sequence_number,
            expected_hash: null,
            actual_hash: entry.current_ledger_hash,
            detail: `Duplicate sequence_number ${entry.sequence_number} detected at '${entry.ledger_entry_id}'.`,
            persistence_scope: entry.persistence_scope,
          });
          incidentsGenerated += 1;
        }
      } else {
        seenSequences.add(entry.sequence_number);
      }

      // Missing sequence detection
      if (entry.sequence_number > expectedSeq) {
        for (let missing = expectedSeq; missing < entry.sequence_number; missing += 1) {
          missingSequences.push(missing);
          if (shouldRecord) {
            recordIncident(store, {
              failure_type: 'MISSING_SEQUENCE',
              severity: 'CRITICAL',
              evidence_id: null,
              ledger_entry_id: entry.ledger_entry_id,
              sequence_number: missing,
              expected_hash: expectedPreviousHash,
              actual_hash: entry.previous_ledger_hash,
              detail: `Missing ledger sequence number ${missing} before '${entry.ledger_entry_id}' (seq ${entry.sequence_number}).`,
              persistence_scope: entry.persistence_scope,
            });
            incidentsGenerated += 1;
          }
        }
      }
      expectedSeq = Math.max(expectedSeq, entry.sequence_number) + 1;

      // Previous hash link check
      if (entry.previous_ledger_hash !== expectedPreviousHash) {
        brokenLinks.push({
          ledger_entry_id: entry.ledger_entry_id,
          sequence_number: entry.sequence_number,
          expected_previous: expectedPreviousHash,
          actual_previous: entry.previous_ledger_hash,
        });
        if (shouldRecord) {
          recordIncident(store, {
            failure_type: 'BROKEN_LEDGER_LINK',
            severity: 'CRITICAL',
            evidence_id: entry.evidence_id,
            ledger_entry_id: entry.ledger_entry_id,
            sequence_number: entry.sequence_number,
            expected_hash: expectedPreviousHash,
            actual_hash: entry.previous_ledger_hash,
            detail: `Broken previous_ledger_hash link at '${entry.ledger_entry_id}' (seq ${entry.sequence_number}).`,
            persistence_scope: entry.persistence_scope,
          });
          incidentsGenerated += 1;
        }
      }

      // Recompute canonical SHA-256 ledger entry hash
      const recomputedHash = computeOracleLedgerHash({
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

      if (recomputedHash !== entry.current_ledger_hash) {
        modifiedLedgerEntries.push({
          ledger_entry_id: entry.ledger_entry_id,
          sequence_number: entry.sequence_number,
          expected_hash: recomputedHash,
          actual_hash: entry.current_ledger_hash,
        });
        if (shouldRecord) {
          recordIncident(store, {
            failure_type: 'MODIFIED_LEDGER_ENTRY',
            severity: 'CRITICAL',
            evidence_id: entry.evidence_id,
            ledger_entry_id: entry.ledger_entry_id,
            sequence_number: entry.sequence_number,
            expected_hash: recomputedHash,
            actual_hash: entry.current_ledger_hash,
            detail: `Modified ledger entry detected at '${entry.ledger_entry_id}' (seq ${entry.sequence_number}). Historical hash preserved without silent repair.`,
            persistence_scope: entry.persistence_scope,
          });
          incidentsGenerated += 1;
        }
      }

      expectedPreviousHash = entry.current_ledger_hash;
    }

    // 2. Verify every ORACLE ZERO evidence record digest, provenance, and upstream source existence
    for (const ev of store.oracleEvidence) {
      const recomputed = computeOracleEvidenceDigest(ev);
      const ledgerRef = store.oracleLedger.find((l) => l.evidence_id === ev.evidence_id);

      let evTampered = false;
      if (recomputed !== ev.evidence_digest) {
        evTampered = true;
        tamperedEvidence.push({
          evidence_id: ev.evidence_id,
          expected_digest: recomputed,
          actual_digest: ev.evidence_digest,
        });
        if (shouldRecord) {
          recordIncident(store, {
            failure_type: 'TAMPERED_EVIDENCE',
            severity: 'CRITICAL',
            evidence_id: ev.evidence_id,
            ledger_entry_id: ledgerRef?.ledger_entry_id ?? null,
            sequence_number: ledgerRef?.sequence_number ?? null,
            expected_hash: recomputed,
            actual_hash: ev.evidence_digest,
            detail: `Tampered evidence digest detected for '${ev.evidence_id}'. Stored digest left unmodified.`,
            persistence_scope: ev.persistence_scope,
          });
          incidentsGenerated += 1;
        }
      } else if (ledgerRef && ledgerRef.evidence_digest !== ev.evidence_digest) {
        evTampered = true;
        tamperedEvidence.push({
          evidence_id: ev.evidence_id,
          expected_digest: ledgerRef.evidence_digest,
          actual_digest: ev.evidence_digest,
        });
        if (shouldRecord) {
          recordIncident(store, {
            failure_type: 'TAMPERED_EVIDENCE',
            severity: 'CRITICAL',
            evidence_id: ev.evidence_id,
            ledger_entry_id: ledgerRef.ledger_entry_id,
            sequence_number: ledgerRef.sequence_number,
            expected_hash: ledgerRef.evidence_digest,
            actual_hash: ev.evidence_digest,
            detail: `Evidence '${ev.evidence_id}' digest diverges from sealed ledger entry '${ledgerRef.ledger_entry_id}'.`,
            persistence_scope: ev.persistence_scope,
          });
          incidentsGenerated += 1;
        }
      }

      const sourceLookup = lookupUpstreamSourceRecord(store, ev);
      if (!sourceLookup.exists) {
        missingSourceReferences.push({
          evidence_id: ev.evidence_id,
          source_module: ev.source_module,
          source_record_id: ev.source_record_id,
          reason:
            sourceLookup.reason ??
            `Upstream source record '${ev.source_record_id}' missing.`,
        });
        if (shouldRecord) {
          recordIncident(store, {
            failure_type: 'MISSING_SOURCE_EVIDENCE',
            severity: 'HIGH',
            evidence_id: ev.evidence_id,
            ledger_entry_id: ledgerRef?.ledger_entry_id ?? null,
            sequence_number: ledgerRef?.sequence_number ?? null,
            expected_hash: ev.source_digest,
            actual_hash: null,
            detail:
              sourceLookup.reason ??
              `Missing upstream source record '${ev.source_record_id}' referenced by '${ev.evidence_id}'.`,
            persistence_scope: ev.persistence_scope,
          });
          incidentsGenerated += 1;
        }
      } else {
        // Check provenance consistency
        const mismatchReasons: string[] = [];
        if (
          ev.is_synthetic_demo &&
          ev.provenance_category === 'ORIGINAL_SOURCE_EVIDENCE'
        ) {
          mismatchReasons.push(
            'Synthetic demo evidence falsely classified as ORIGINAL_SOURCE_EVIDENCE.'
          );
        }
        if (
          sourceLookup.digest &&
          ev.source_digest &&
          sourceLookup.digest !== ev.source_digest
        ) {
          mismatchReasons.push('Source digest mismatch with upstream source record.');
        }
        if (
          sourceLookup.agent_id &&
          ev.agent_id &&
          sourceLookup.agent_id !== ev.agent_id
        ) {
          mismatchReasons.push(
            `Claimed agent '${ev.agent_id}' mismatches upstream source agent '${sourceLookup.agent_id}'.`
          );
        }
        if (
          sourceLookup.request_id &&
          ev.request_id &&
          sourceLookup.request_id !== ev.request_id
        ) {
          mismatchReasons.push(
            `Claimed request '${ev.request_id}' mismatches upstream source request '${sourceLookup.request_id}'.`
          );
        }

        if (mismatchReasons.length > 0) {
          const reason = mismatchReasons.join(' ');
          provenanceMismatches.push({
            evidence_id: ev.evidence_id,
            reason,
          });
          if (shouldRecord) {
            recordIncident(store, {
              failure_type: 'PROVENANCE_MISMATCH',
              severity: 'HIGH',
              evidence_id: ev.evidence_id,
              ledger_entry_id: ledgerRef?.ledger_entry_id ?? null,
              sequence_number: ledgerRef?.sequence_number ?? null,
              expected_hash: sourceLookup.digest,
              actual_hash: ev.source_digest,
              detail: `Provenance mismatch for '${ev.evidence_id}': ${reason}`,
              persistence_scope: ev.persistence_scope,
            });
            incidentsGenerated += 1;
          }
        }
      }

      // Update non-digest verification status markers on evidence (never mutating digest or core content!)
      if (evTampered) {
        ev.integrity_status = 'TAMPERED';
        ev.evidence_status = 'CORRUPTED';
      } else if (!sourceLookup.exists) {
        ev.integrity_status = 'MISSING_EVIDENCE';
        ev.evidence_status = 'INCOMPLETE';
      } else if (provenanceMismatches.some((p) => p.evidence_id === ev.evidence_id)) {
        ev.integrity_status = 'INCOMPLETE';
        ev.evidence_status = 'FLAGGED';
      } else {
        ev.integrity_status = 'INTACT';
      }
      ev.last_verified_at = checkedAt;
    }

    // 3. Cross-verify AuditService SHA-256 chain & PROOFLOOP digest chain
    const auditChain = AuditService.verifyAuditChain(store);
    const proofLoopChain = ProofLoopIntegrityService.verifyChain(store, {
      recordIncidents: false,
    });

    if (!auditChain.valid && shouldRecord) {
      recordIncident(store, {
        failure_type: 'DOWNSTREAM_CHAIN_BROKEN',
        severity: 'CRITICAL',
        evidence_id: null,
        ledger_entry_id: null,
        sequence_number: null,
        expected_hash: null,
        actual_hash: null,
        detail: `AuditService SHA-256 chain failed verification at '${auditChain.brokenAtId ?? 'UNKNOWN'}'.`,
        persistence_scope: persistenceScope,
      });
      incidentsGenerated += 1;
    }

    if (!proofLoopChain.valid && shouldRecord) {
      recordIncident(store, {
        failure_type: 'DOWNSTREAM_CHAIN_BROKEN',
        severity: 'CRITICAL',
        evidence_id: null,
        ledger_entry_id: null,
        sequence_number: null,
        expected_hash: null,
        actual_hash: null,
        detail: `PROOFLOOP evidence chain failed verification (${proofLoopChain.modified_records.length} modified, ${proofLoopChain.broken_links.length} broken links).`,
        persistence_scope: persistenceScope,
      });
      incidentsGenerated += 1;
    }

    // 4. Determine honest overall status
    let status: OracleIntegrityStatus = 'INTACT';
    if (tamperedEvidence.length > 0 || modifiedLedgerEntries.length > 0) {
      status = 'TAMPERED';
    } else if (
      brokenLinks.length > 0 ||
      missingSequences.length > 0 ||
      duplicateEntries.length > 0 ||
      !auditChain.valid ||
      !proofLoopChain.valid
    ) {
      status = 'BROKEN_CHAIN';
    } else if (missingSourceReferences.length > 0) {
      status = 'MISSING_EVIDENCE';
    } else if (provenanceMismatches.length > 0) {
      status = 'INCOMPLETE';
    } else if (store.oracleLedger.length === 0 && store.oracleEvidence.length === 0) {
      status = 'NOT_VERIFIED';
    }

    const report: OracleIntegrityReport = {
      valid: status === 'INTACT',
      status,
      checked_at: checkedAt,
      total_ledger_entries: store.oracleLedger.length,
      total_evidence_records: store.oracleEvidence.length,
      records_checked: store.oracleLedger.length + store.oracleEvidence.length,
      broken_links: brokenLinks,
      missing_sequences: missingSequences,
      duplicate_entries: duplicateEntries,
      tampered_evidence: tamperedEvidence,
      modified_ledger_entries: modifiedLedgerEntries,
      missing_source_references: missingSourceReferences,
      provenance_mismatches: provenanceMismatches,
      audit_chain_valid: auditChain.valid,
      proofloop_chain_valid: proofLoopChain.valid,
      incidents_generated: incidentsGenerated,
      persistence_scope: persistenceScope,
      autonomous_durable_persistence: false,
      integrity_disclaimer: ORACLE_INTEGRITY_DISCLAIMER,
    };

    store.oracleLastIntegrityReport = report;
    return report;
  },
};
