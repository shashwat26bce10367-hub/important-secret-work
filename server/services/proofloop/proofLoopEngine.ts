import type { TrustFabricStore } from '../../store.ts';
import type {
  ProofLoopExecutionContext,
  ProofLoopPersistenceScope,
  ProofLoopVerificationRecord,
  ProofLoopVerificationStatus,
} from '../../types.ts';
import {
  ProofLoopEvidenceBuilder,
  type ManualEvidenceOverride,
} from './proofLoopEvidenceBuilder.ts';
import {
  computeEvidenceDigest,
  PROOFLOOP_ENGINE_VERSION,
} from './proofLoopIntegrityService.ts';
import {
  DuplicateVerificationIdError,
  ProofLoopRepository,
} from './proofLoopRepository.ts';
import { ProofLoopValidator } from './proofLoopValidator.ts';

export const ProofLoopEngine = {
  /**
   * Executes independent verification for a transaction and builds a
   * deterministically hashed ProofLoopVerificationRecord linked to the current
   * chain tip. Never modifies or overrides original_gateway_decision.
   */
  verifyAndBuildRecord(
    store: TrustFabricStore,
    params: {
      request_id: string;
      verification_id?: string;
      executionContext?: ProofLoopExecutionContext | null;
      override?: ManualEvidenceOverride | null;
      persistenceScope?: ProofLoopPersistenceScope;
    }
  ): ProofLoopVerificationRecord {
    const verificationId =
      params.verification_id ?? ProofLoopRepository.generateVerificationId(store);

    // Fail-closed duplicate verification_id check BEFORE appending
    if (
      store.proofLoopRecords.some(
        (existing) => existing.verification_id === verificationId
      )
    ) {
      throw new DuplicateVerificationIdError(verificationId);
    }

    const pkg = ProofLoopEvidenceBuilder.buildFromStore(store, {
      request_id: params.request_id,
      executionContext: params.executionContext,
      override: params.override,
    });

    const validation = ProofLoopValidator.validateAll(store, pkg);

    // Deterministic fail-closed overall status resolution
    let verificationStatus: ProofLoopVerificationStatus;
    if (validation.integrity_error_detected) {
      verificationStatus = 'INTEGRITY_ERROR';
    } else if (validation.failed_checks.length > 0) {
      verificationStatus = 'VERIFICATION_FAILED';
    } else if (validation.incomplete_checks.length > 0) {
      verificationStatus = 'VERIFICATION_INCOMPLETE';
    } else {
      verificationStatus = 'VERIFIED';
    }

    const previousDigest = ProofLoopRepository.latestDigest(store);
    const verificationTimestamp = new Date().toISOString();

    const baseRecord: Omit<ProofLoopVerificationRecord, 'evidence_digest'> = {
      verification_id: verificationId,
      request_id: pkg.request_id,
      agent_id: pkg.context.claimed_agent_id,
      resource_id: pkg.context.resource_code,
      action: pkg.context.action,
      original_gateway_decision: pkg.context.original_gateway_decision,
      verification_status: verificationStatus,
      verification_timestamp: verificationTimestamp,
      identity_verification: validation.identity_verification,
      credential_verification: validation.credential_verification,
      authorization_verification: validation.authorization_verification,
      data_security_verification: validation.data_security_verification,
      threat_verification: validation.threat_verification,
      decision_consistency: validation.decision_consistency,
      audit_integrity_verification: validation.audit_integrity_verification,
      failed_checks: validation.failed_checks,
      incomplete_checks: validation.incomplete_checks,
      evidence_references: pkg.references,
      previous_evidence_digest: previousDigest,
      verification_engine_version: PROOFLOOP_ENGINE_VERSION,
      is_demo_data: pkg.context.is_demo_data,
      source_channel: pkg.context.source_channel,
      persistence_scope: params.persistenceScope ?? 'PROCESS_LOCAL_RAM',
    };

    const evidenceDigest = computeEvidenceDigest(baseRecord);

    const record: ProofLoopVerificationRecord = {
      ...baseRecord,
      evidence_digest: evidenceDigest,
    };

    return ProofLoopRepository.appendVerificationRecord(store, record);
  },
};
