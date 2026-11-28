import crypto from 'node:crypto';
import type { TrustFabricStore } from '../../store.ts';
import type {
  ProofLoopExecutionContext,
  ProofLoopFailedCheckItem,
  ProofLoopIntegrityFailureType,
  ProofLoopIntegrityIncident,
  ProofLoopStatistics,
  ProofLoopVerificationRecord,
  ProofLoopVerificationStatus,
} from '../../types.ts';

export class DuplicateVerificationIdError extends Error {
  constructor(verificationId: string) {
    super(
      `Duplicate verification_id '${verificationId}' rejected; historical PROOFLOOP records cannot be overwritten.`
    );
    this.name = 'DuplicateVerificationIdError';
  }
}

export class ReplaySubmissionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ReplaySubmissionError';
  }
}

const storeWriteLocks = new WeakMap<TrustFabricStore, Promise<void>>();

function genId(prefix: string, hexLen: number): string {
  return `${prefix}-${crypto
    .randomBytes(Math.ceil(hexLen / 2))
    .toString('hex')
    .slice(0, hexLen)
    .toUpperCase()}`;
}

export const ProofLoopRepository = {
  /**
   * Serializes concurrent async writes per TrustFabricStore instance to prevent
   * fork conditions on previous_evidence_digest or duplicate verification_id races.
   */
  async withWriteLock<T>(
    store: TrustFabricStore,
    fn: () => Promise<T> | T
  ): Promise<T> {
    const previous = storeWriteLocks.get(store) ?? Promise.resolve();
    let release!: () => void;
    const nextLock = new Promise<void>((resolve) => {
      release = resolve;
    });
    const chained = previous.then(() => nextLock);
    storeWriteLocks.set(store, chained);

    await previous;
    try {
      return await fn();
    } finally {
      release();
    }
  },

  generateVerificationId(store: TrustFabricStore): string {
    store.proofLoopSequence += 1;
    const seq = String(store.proofLoopSequence).padStart(4, '0');
    const suffix = crypto.randomBytes(3).toString('hex').toUpperCase();
    return `PLV-${seq}-${suffix}`;
  },

  latestDigest(store: TrustFabricStore): string {
    if (store.proofLoopRecords.length === 0) {
      return '0'.repeat(64);
    }
    return store.proofLoopRecords[store.proofLoopRecords.length - 1]
      .evidence_digest;
  },

  saveExecutionSnapshot(
    store: TrustFabricStore,
    snapshot: ProofLoopExecutionContext
  ): void {
    store.proofLoopEvidenceSnapshots.set(snapshot.request_id, { ...snapshot });
  },

  getExecutionSnapshot(
    store: TrustFabricStore,
    requestId: string
  ): ProofLoopExecutionContext | null {
    return store.proofLoopEvidenceSnapshots.get(requestId) ?? null;
  },

  assertAndRecordSubmissionNonce(
    store: TrustFabricStore,
    nonce?: string
  ): void {
    if (!nonce) return;
    if (store.proofLoopSubmissionNonces.has(nonce)) {
      throw new ReplaySubmissionError(
        `Replayed PROOFLOOP submission_nonce '${nonce}' rejected.`
      );
    }
    store.proofLoopSubmissionNonces.add(nonce);
  },

  appendVerificationRecord(
    store: TrustFabricStore,
    record: ProofLoopVerificationRecord
  ): ProofLoopVerificationRecord {
    if (
      store.proofLoopRecords.some(
        (existing) => existing.verification_id === record.verification_id
      )
    ) {
      throw new DuplicateVerificationIdError(record.verification_id);
    }
    store.proofLoopRecords.push(record);
    return record;
  },

  recordIntegrityIncident(
    store: TrustFabricStore,
    params: {
      failure_type: ProofLoopIntegrityFailureType;
      verification_id: string | null;
      request_id: string | null;
      expected_digest: string | null;
      actual_digest: string | null;
      detail: string;
      severity?: 'CRITICAL' | 'HIGH';
      chain_position?: number | null;
    }
  ): { incident: ProofLoopIntegrityIncident; created: boolean } {
    const existing = store.proofLoopIntegrityIncidents.find(
      (i) =>
        i.failure_type === params.failure_type &&
        i.verification_id === params.verification_id &&
        i.actual_digest === params.actual_digest &&
        i.expected_digest === params.expected_digest
    );
    if (existing) {
      return { incident: existing, created: false };
    }

    const incident: ProofLoopIntegrityIncident = {
      incident_id: genId('PLI', 8),
      detected_at: new Date().toISOString(),
      failure_type: params.failure_type,
      verification_id: params.verification_id,
      request_id: params.request_id,
      expected_digest: params.expected_digest,
      actual_digest: params.actual_digest,
      detail: params.detail,
      severity: params.severity ?? 'CRITICAL',
      chain_position: params.chain_position ?? null,
    };
    store.proofLoopIntegrityIncidents.push(incident);
    return { incident, created: true };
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
    let items = [...store.proofLoopRecords];
    if (filters?.status) {
      items = items.filter((r) => r.verification_status === filters.status);
    }
    if (filters?.agent_id) {
      items = items.filter((r) => r.agent_id === filters.agent_id);
    }
    if (filters?.request_id) {
      items = items.filter((r) => r.request_id === filters.request_id);
    }
    const limit = Math.max(1, Math.min(200, filters?.limit ?? 100));
    return items.reverse().slice(0, limit);
  },

  getById(
    store: TrustFabricStore,
    verificationId: string
  ): ProofLoopVerificationRecord | null {
    return (
      store.proofLoopRecords.find(
        (r) => r.verification_id === verificationId
      ) ?? null
    );
  },

  getByRequestId(
    store: TrustFabricStore,
    requestId: string
  ): ProofLoopVerificationRecord[] {
    return store.proofLoopRecords.filter((r) => r.request_id === requestId);
  },

  listIntegrityIncidents(
    store: TrustFabricStore,
    limit = 100
  ): ProofLoopIntegrityIncident[] {
    return [...store.proofLoopIntegrityIncidents]
      .reverse()
      .slice(0, Math.max(1, Math.min(200, limit)));
  },

  listFailedChecks(
    store: TrustFabricStore,
    limit = 100
  ): ProofLoopFailedCheckItem[] {
    const failed = store.proofLoopRecords.filter(
      (r) => r.verification_status !== 'VERIFIED'
    );
    return failed
      .map((rec): ProofLoopFailedCheckItem => {
        const failureReason = buildFailureSummary(rec);
        const recommendedInvestigation = buildRecommendedInvestigation(rec);
        return {
          verification_id: rec.verification_id,
          request_id: rec.request_id,
          agent_id: rec.agent_id,
          resource_id: rec.resource_id,
          action: rec.action,
          original_gateway_decision: rec.original_gateway_decision,
          verification_status: rec.verification_status,
          verification_timestamp: rec.verification_timestamp,
          failed_checks: [...rec.failed_checks],
          incomplete_checks: [...rec.incomplete_checks],
          failure_reason: failureReason,
          recommended_investigation: recommendedInvestigation,
          is_demo_data: rec.is_demo_data,
        };
      })
      .reverse()
      .slice(0, Math.max(1, Math.min(200, limit)));
  },

  getStatistics(store: TrustFabricStore): ProofLoopStatistics {
    const total = store.proofLoopRecords.length;
    let verified = 0;
    let failed = 0;
    let incomplete = 0;
    let integrityErrors = 0;
    let demoCount = 0;
    let liveCount = 0;

    for (const r of store.proofLoopRecords) {
      if (r.verification_status === 'VERIFIED') verified += 1;
      else if (r.verification_status === 'VERIFICATION_FAILED') failed += 1;
      else if (r.verification_status === 'VERIFICATION_INCOMPLETE') incomplete += 1;
      else if (r.verification_status === 'INTEGRITY_ERROR') integrityErrors += 1;

      if (r.is_demo_data) demoCount += 1;
      else liveCount += 1;
    }

    const successRate =
      total === 0 ? 0 : Math.round((verified / total) * 1000) / 10;

    const lastReport = store.proofLoopLastIntegrityReport;
    const chainStatus = lastReport
      ? lastReport.status
      : store.proofLoopIntegrityIncidents.length > 0
      ? 'INTEGRITY_ERROR'
      : 'UNVERIFIED';

    return {
      total_verifications: total,
      verified_count: verified,
      failed_count: failed,
      incomplete_count: incomplete,
      integrity_error_count: integrityErrors,
      verification_success_rate: successRate,
      integrity_incidents_count: store.proofLoopIntegrityIncidents.length,
      demo_records_count: demoCount,
      live_records_count: liveCount,
      chain_status: chainStatus,
      last_integrity_check_at: lastReport?.checked_at ?? null,
    };
  },
};

function buildFailureSummary(rec: ProofLoopVerificationRecord): string {
  if (rec.verification_status === 'INTEGRITY_ERROR') {
    return rec.audit_integrity_verification.summary;
  }
  if (rec.failed_checks.length > 0) {
    return `Failed checks (${rec.failed_checks.join(', ')}): ${rec.decision_consistency.summary}`;
  }
  if (rec.incomplete_checks.length > 0) {
    return `Incomplete evidence (${rec.incomplete_checks.join(', ')}): required verification evidence unavailable.`;
  }
  return rec.decision_consistency.summary;
}

function buildRecommendedInvestigation(rec: ProofLoopVerificationRecord): string {
  if (rec.verification_status === 'INTEGRITY_ERROR') {
    return 'Freeze audit exports, inspect Evidence Vault & Integrity Monitor for tampered or broken hash links, and preserve forensic snapshot.';
  }
  if (rec.failed_checks.some((c) => c.startsWith('authorization'))) {
    return `Audit DELEGATE ZERO permissions, delegation expiry, and policy bindings for agent ${rec.agent_id} on ${rec.resource_id}.`;
  }
  if (rec.failed_checks.some((c) => c.startsWith('identity') || c.startsWith('credential'))) {
    return `Inspect DELEGATE ZERO credential lifecycle, revocation status, and potential impersonation for agent ${rec.agent_id}.`;
  }
  if (rec.failed_checks.some((c) => c.startsWith('data_security'))) {
    return `Review DATASHADOW classification policies and approved export destinations for ${rec.resource_id}.`;
  }
  if (rec.failed_checks.some((c) => c.startsWith('threat'))) {
    return `Correlate PHANTOMNET threat events, decoy hits, and containment status for agent ${rec.agent_id}.`;
  }
  if (rec.incomplete_checks.some((c) => c.startsWith('audit'))) {
    return `Verify Audit Service linkage for request ${rec.request_id}; check whether records were truncated or lost across a restart.`;
  }
  return `Collect missing telemetry for request ${rec.request_id} and re-run independent PROOFLOOP verification.`;
}
