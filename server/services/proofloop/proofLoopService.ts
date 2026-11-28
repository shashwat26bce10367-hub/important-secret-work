import type { TrustFabricStore } from '../../store.ts';
import type {
  ProofLoopExecutionContext,
  ProofLoopFailedCheckItem,
  ProofLoopIntegrityIncident,
  ProofLoopIntegrityReport,
  ProofLoopStatistics,
  ProofLoopVerificationRecord,
  ProofLoopVerificationStatus,
} from '../../types.ts';
import { OracleZeroService } from '../oracle/oracleZeroService.ts';
import { getPhantomNetPersistenceState } from '../phantomNetPersistence.ts';
import { ProofLoopEngine } from './proofLoopEngine.ts';
import type { ManualEvidenceOverride } from './proofLoopEvidenceBuilder.ts';
import {
  PROOFLOOP_ENGINE_VERSION,
  ProofLoopIntegrityService,
} from './proofLoopIntegrityService.ts';
import {
  ProofLoopRepository,
  ReplaySubmissionError,
} from './proofLoopRepository.ts';

export const ProofLoopService = {
  /**
   * Synchronous automatic verification hook invoked by SecurityGatewayEngine
   * and SecureIngestService right after the original decision and AuditService seal.
   * Never mutates or overrides the Gateway ALLOW/DENY verdict.
   */
  verifyTransactionSync(
    store: TrustFabricStore,
    context: ProofLoopExecutionContext
  ): ProofLoopVerificationRecord {
    ProofLoopRepository.saveExecutionSnapshot(store, context);
    const record = ProofLoopEngine.verifyAndBuildRecord(store, {
      request_id: context.request_id,
      executionContext: context,
      persistenceScope: 'PROCESS_LOCAL_RAM',
    });

    // Link AuditRecord -> ProofLoopVerificationRecord cleanly outside hashed audit payload
    if (context.audit_record_id) {
      const auditRec = store.auditRecords.find(
        (a) => a.id === context.audit_record_id
      );
      if (auditRec) {
        auditRec.proofloop_verification_id = record.verification_id;
      }
    }

    return record;
  },

  /**
   * Concurrency-protected verification entrypoint for POST /api/v1/proofloop/verify.
   */
  async verifyTransactionAsync(
    store: TrustFabricStore,
    params: {
      request_id: string;
      verification_id?: string;
      submission_nonce?: string;
      allow_reverify?: boolean;
      override?: ManualEvidenceOverride | null;
    }
  ): Promise<ProofLoopVerificationRecord> {
    return ProofLoopRepository.withWriteLock(store, () => {
      ProofLoopRepository.assertAndRecordSubmissionNonce(
        store,
        params.submission_nonce
      );

      // Replay guard: reject duplicate request_id submission unless allow_reverify is explicitly true
      const existingForRequest = ProofLoopRepository.getByRequestId(
        store,
        params.request_id
      );
      if (existingForRequest.length > 0 && !params.allow_reverify) {
        throw new ReplaySubmissionError(
          `Request '${params.request_id}' already has PROOFLOOP verification '${existingForRequest[0].verification_id}'. Supply allow_reverify: true with a unique verification_id or submission_nonce to re-verify.`
        );
      }

      const record = ProofLoopEngine.verifyAndBuildRecord(store, {
        request_id: params.request_id,
        verification_id: params.verification_id,
        override: params.override,
        persistenceScope: 'PROCESS_LOCAL_RAM',
      });

      OracleZeroService.indexProofLoopRecordIfMissing(store, record, null);

      return record;
    });
  },

  verifyIntegrity(store: TrustFabricStore): ProofLoopIntegrityReport {
    const pState = getPhantomNetPersistenceState(store);
    const scope =
      pState.persistence_mode === 'FIRESTORE_REST'
        ? 'OPERATOR_FIRESTORE_REST'
        : 'PROCESS_LOCAL_RAM';
    return ProofLoopIntegrityService.verifyChain(store, {
      recordIncidents: true,
      persistenceScope: scope,
    });
  },

  listRecords(
    store: TrustFabricStore,
    filters?: {
      status?: ProofLoopVerificationStatus | null;
      agent_id?: string | null;
      request_id?: string | null;
      limit?: number;
    }
  ): ProofLoopVerificationRecord[] {
    return ProofLoopRepository.listRecords(store, filters);
  },

  getRecordById(
    store: TrustFabricStore,
    verificationId: string
  ): ProofLoopVerificationRecord | null {
    return ProofLoopRepository.getById(store, verificationId);
  },

  getStatistics(store: TrustFabricStore): ProofLoopStatistics {
    return ProofLoopRepository.getStatistics(store);
  },

  listFailedChecks(
    store: TrustFabricStore,
    limit = 100
  ): ProofLoopFailedCheckItem[] {
    return ProofLoopRepository.listFailedChecks(store, limit);
  },

  listIntegrityIncidents(
    store: TrustFabricStore,
    limit = 100
  ): ProofLoopIntegrityIncident[] {
    return ProofLoopRepository.listIntegrityIncidents(store, limit);
  },

  getHealth(store: TrustFabricStore) {
    const pState = getPhantomNetPersistenceState(store);
    const stats = ProofLoopRepository.getStatistics(store);
    const chainCheck = ProofLoopIntegrityService.verifyChain(store, {
      recordIncidents: false,
      persistenceScope:
        pState.persistence_mode === 'FIRESTORE_REST'
          ? 'OPERATOR_FIRESTORE_REST'
          : 'PROCESS_LOCAL_RAM',
    });

    const persistedCount = store.proofLoopRecords.filter(
      (r) => r.persistence_scope === 'OPERATOR_FIRESTORE_REST'
    ).length;
    const ramOnlyCount = store.proofLoopRecords.length - persistedCount;

    return {
      status: chainCheck.valid ? 'ACTIVE' : 'INTEGRITY_DEGRADED',
      engine_version: PROOFLOOP_ENGINE_VERSION,
      chain_status: chainCheck.status,
      total_verifications: stats.total_verifications,
      verified_count: stats.verified_count,
      failed_count: stats.failed_count,
      incomplete_count: stats.incomplete_count,
      integrity_error_count: stats.integrity_error_count,
      integrity_incidents_count: stats.integrity_incidents_count,
      process_local_records: ramOnlyCount,
      operator_persisted_records: persistedCount,
      runtime_storage_mode: pState.runtime_storage_mode,
      firestore_connection_status: pState.firestore_connection_status,
      firestore_write_capability: pState.firestore_write_capability,
      autonomous_durable_persistence: false as const,
      survives_autonomous_server_restart: false as const,
      rehydration_status: pState.rehydration_status,
      recovery_integrity_status: pState.recovery_integrity_status,
      last_successful_persistence: pState.last_successful_persistence,
      last_integrity_check_at: chainCheck.checked_at,
      persistence_limitation_notice:
        'PROOFLOOP evidence is stored in process-local RAM by default. Operator-authenticated Firestore REST commits and operator-triggered recovery are supported, but autonomous server-side persistence across restarts is unavailable on Google AI Studio Starter Tier. SHA-256 digests verify chain integrity only and do not independently prove permanent storage or external event truth.',
      timestamp: new Date().toISOString(),
    };
  },
};
