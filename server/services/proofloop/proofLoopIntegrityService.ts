import { canonicalJsonStringify, sha256Hex } from '../../security/hashing.ts';
import type { TrustFabricStore } from '../../store.ts';
import type {
  ProofLoopIntegrityReport,
  ProofLoopPersistenceScope,
  ProofLoopVerificationRecord,
} from '../../types.ts';
import { AuditService } from '../auditService.ts';
import { ProofLoopRepository } from './proofLoopRepository.ts';

export const PROOFLOOP_ENGINE_VERSION = 'proofloop-1.0.0';
export const PROOFLOOP_GENESIS_DIGEST = '0'.repeat(64);
export const HEX64_REGEX = /^[a-f0-9]{64}$/;

export type ProofLoopDigestableFields = Omit<
  ProofLoopVerificationRecord,
  'evidence_digest'
>;

export function extractDigestablePayload(
  record: ProofLoopDigestableFields
): Record<string, unknown> {
  return {
    verification_id: record.verification_id,
    request_id: record.request_id,
    agent_id: record.agent_id,
    resource_id: record.resource_id,
    action: record.action,
    original_gateway_decision: record.original_gateway_decision,
    verification_status: record.verification_status,
    verification_timestamp: record.verification_timestamp,
    identity_verification: record.identity_verification,
    credential_verification: record.credential_verification,
    authorization_verification: record.authorization_verification,
    data_security_verification: record.data_security_verification,
    threat_verification: record.threat_verification,
    decision_consistency: record.decision_consistency,
    audit_integrity_verification: record.audit_integrity_verification,
    failed_checks: record.failed_checks,
    incomplete_checks: record.incomplete_checks,
    evidence_references: record.evidence_references,
    previous_evidence_digest: record.previous_evidence_digest,
    verification_engine_version: record.verification_engine_version,
    is_demo_data: record.is_demo_data,
    source_channel: record.source_channel,
  };
}

export function computeEvidenceDigest(
  record: ProofLoopDigestableFields
): string {
  const canonical = canonicalJsonStringify(extractDigestablePayload(record));
  return sha256Hex(`${record.previous_evidence_digest}|${canonical}`);
}

export const ProofLoopIntegrityService = {
  computeEvidenceDigest,

  verifySingleRecordDigest(record: ProofLoopVerificationRecord): {
    valid: boolean;
    expectedDigest: string;
  } {
    const expectedDigest = computeEvidenceDigest(record);
    return {
      valid:
        HEX64_REGEX.test(record.evidence_digest) &&
        record.evidence_digest === expectedDigest,
      expectedDigest,
    };
  },

  verifyChain(
    store: TrustFabricStore,
    options?: {
      recordIncidents?: boolean;
      persistenceScope?: ProofLoopPersistenceScope;
    }
  ): ProofLoopIntegrityReport {
    const recordIncidents = options?.recordIncidents ?? true;
    const checkedAt = new Date().toISOString();
    const records = store.proofLoopRecords;

    const brokenLinks: ProofLoopIntegrityReport['broken_links'] = [];
    const modifiedRecords: ProofLoopIntegrityReport['modified_records'] = [];
    const missingRecords: ProofLoopIntegrityReport['missing_records'] = [];
    const duplicateIds: string[] = [];

    const seenIds = new Set<string>();
    const knownDigests = new Set<string>([PROOFLOOP_GENESIS_DIGEST]);
    let incidentsGenerated = 0;

    for (let i = 0; i < records.length; i += 1) {
      const rec = records[i];

      // 1. Duplicate verification_id detection
      if (seenIds.has(rec.verification_id)) {
        duplicateIds.push(rec.verification_id);
        if (recordIncidents) {
          const { created } = ProofLoopRepository.recordIntegrityIncident(
            store,
            {
              failure_type: 'DUPLICATE_ID',
              verification_id: rec.verification_id,
              request_id: rec.request_id,
              expected_digest: null,
              actual_digest: rec.evidence_digest,
              detail: `Duplicate PROOFLOOP verification_id '${rec.verification_id}' detected at chain index ${i}.`,
              severity: 'CRITICAL',
              chain_position: i,
            }
          );
          if (created) incidentsGenerated += 1;
        }
      } else {
        seenIds.add(rec.verification_id);
      }

      // 2. Previous-record digest linkage & missing-record detection
      const expectedPrev =
        i === 0 ? PROOFLOOP_GENESIS_DIGEST : records[i - 1].evidence_digest;

      if (rec.previous_evidence_digest !== expectedPrev) {
        brokenLinks.push({
          verification_id: rec.verification_id,
          expected_previous: expectedPrev,
          actual_previous: rec.previous_evidence_digest,
          index: i,
        });

        const referencesUnknownPrior =
          HEX64_REGEX.test(rec.previous_evidence_digest) &&
          !knownDigests.has(rec.previous_evidence_digest);

        if (referencesUnknownPrior) {
          missingRecords.push({
            expected_digest: rec.previous_evidence_digest,
            referenced_by: rec.verification_id,
            index: i,
          });
          if (recordIncidents) {
            const { created } = ProofLoopRepository.recordIntegrityIncident(
              store,
              {
                failure_type: 'MISSING_RECORD',
                verification_id: rec.verification_id,
                request_id: rec.request_id,
                expected_digest: expectedPrev,
                actual_digest: rec.previous_evidence_digest,
                detail: `Record '${rec.verification_id}' at index ${i} references unknown prior digest ${rec.previous_evidence_digest.slice(0, 16)}... (expected ${expectedPrev.slice(0, 16)}...), indicating a missing intermediate record or broken chain.`,
                severity: 'CRITICAL',
                chain_position: i,
              }
            );
            if (created) incidentsGenerated += 1;
          }
        }

        if (recordIncidents) {
          const { created } = ProofLoopRepository.recordIntegrityIncident(
            store,
            {
              failure_type: 'BROKEN_LINK',
              verification_id: rec.verification_id,
              request_id: rec.request_id,
              expected_digest: expectedPrev,
              actual_digest: rec.previous_evidence_digest,
              detail: `Broken previous_evidence_digest link at '${rec.verification_id}' (index ${i}): expected ${expectedPrev.slice(0, 16)}..., found ${String(rec.previous_evidence_digest).slice(0, 16)}...`,
              severity: 'CRITICAL',
              chain_position: i,
            }
          );
          if (created) incidentsGenerated += 1;
        }
      }

      // 3. Deterministic canonical SHA-256 digest verification (modified-record detection)
      const { valid: digestValid, expectedDigest } =
        this.verifySingleRecordDigest(rec);
      if (!digestValid) {
        modifiedRecords.push({
          verification_id: rec.verification_id,
          expected_digest: expectedDigest,
          actual_digest: rec.evidence_digest,
          index: i,
        });
        if (recordIncidents) {
          const { created } = ProofLoopRepository.recordIntegrityIncident(
            store,
            {
              failure_type: 'MODIFIED_RECORD',
              verification_id: rec.verification_id,
              request_id: rec.request_id,
              expected_digest: expectedDigest,
              actual_digest: rec.evidence_digest,
              detail: `Tampered or modified PROOFLOOP evidence record '${rec.verification_id}' (index ${i}): recomputed SHA-256 digest does not match stored evidence_digest.`,
              severity: 'CRITICAL',
              chain_position: i,
            }
          );
          if (created) incidentsGenerated += 1;
        }
      }

      knownDigests.add(rec.evidence_digest);
    }

    // 4. Cross-verify underlying AuditService SHA-256 hash chain
    const auditVerify = AuditService.verifyAuditChain(store);
    if (!auditVerify.valid && recordIncidents) {
      const { created } = ProofLoopRepository.recordIntegrityIncident(store, {
        failure_type: 'AUDIT_CHAIN_BROKEN',
        verification_id: null,
        request_id: null,
        expected_digest: null,
        actual_digest: auditVerify.brokenAtId,
        detail: `Underlying AuditService SHA-256 hash chain failed integrity verification at record '${auditVerify.brokenAtId ?? 'UNKNOWN'}'.`,
        severity: 'CRITICAL',
        chain_position: null,
      });
      if (created) incidentsGenerated += 1;
    }

    const valid =
      brokenLinks.length === 0 &&
      modifiedRecords.length === 0 &&
      missingRecords.length === 0 &&
      duplicateIds.length === 0 &&
      auditVerify.valid;

    const persistenceScope: ProofLoopPersistenceScope =
      options?.persistenceScope ??
      (records.some((r) => r.persistence_scope === 'OPERATOR_FIRESTORE_REST')
        ? 'OPERATOR_FIRESTORE_REST'
        : 'PROCESS_LOCAL_RAM');

    const report: ProofLoopIntegrityReport = {
      valid,
      status: valid ? 'INTACT' : 'INTEGRITY_ERROR',
      checked_at: checkedAt,
      total_records: records.length,
      broken_links: brokenLinks,
      modified_records: modifiedRecords,
      missing_records: missingRecords,
      duplicate_ids: duplicateIds,
      audit_chain_valid: auditVerify.valid,
      audit_chain_broken_at: auditVerify.brokenAtId,
      incidents_generated: incidentsGenerated,
      persistence_scope: persistenceScope,
      autonomous_durable_persistence: false,
      persistence_disclaimer:
        'SHA-256 chain verification confirms internal consistency of records present in the current runtime store. It does NOT independently prove external event truth or guarantee permanent storage across autonomous restarts on Google AI Studio Starter Tier.',
    };

    store.proofLoopLastIntegrityReport = report;
    return report;
  },
};
