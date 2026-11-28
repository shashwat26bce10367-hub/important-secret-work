import crypto from 'node:crypto';
import { getConfig } from '../config.ts';
import {
  resolveFirebaseOperatorRole,
  verifyFirebaseIdToken,
} from '../security/auth.ts';
import { computeAuditHash, sha256Hex } from '../security/hashing.ts';
import type { TrustFabricStore } from '../store.ts';
import type {
  AccessRequestRecord,
  AgentRecord,
  AuditRecord,
  ClassificationLevel,
  DataEventRecord,
  DecisionType,
  DestinationRecord,
  IngestExportRecord,
  IngestNonceRecord,
  IngestReplayRecord,
  ResourceRecord,
  RiskLevelType,
  SecureIngestAllowResponse,
  SecureIngestDenyResponse,
  SecureIngestErrorCode,
} from '../types.ts';
import { AuditService } from './auditService.ts';
import { AuthorizationService } from './authorizationService.ts';
import { DataShadowService } from './dataShadowService.ts';
import { commitIngestBundleToFirestoreRest } from './firestoreRestAdapter.ts';
import { IdentityService } from './identityService.ts';
import {
  recordFirestoreWriteFailure,
  recordFirestoreWriteSuccess,
} from './phantomNetPersistence.ts';
import { OracleZeroService } from './oracle/oracleZeroService.ts';
import { PhantomNetService } from './phantomNetService.ts';
import { ProofLoopService } from './proofloop/proofLoopService.ts';
import { safeCache } from './caching/safeCacheService.ts';

const MAX_TIMESTAMP_PAST_SKEW_MS = 15 * 60 * 1000;
const MAX_TIMESTAMP_FUTURE_SKEW_MS = 5 * 60 * 1000;
const MAX_EXPLICIT_PAYLOAD_STORE_BYTES = 128 * 1024; // Strictly well under Firestore 1 MiB limit

function genId(prefix: string, hexLen: number): string {
  return `${prefix}-${crypto
    .randomBytes(Math.ceil(hexLen / 2))
    .toString('hex')
    .slice(0, hexLen)
    .toUpperCase()}`;
}

export interface SecureIngestInput {
  request_id: string;
  agent_id: string;
  destination_id: string;
  data_classification: ClassificationLevel;
  resource_code?: string;
  payload: Record<string, unknown> | unknown[];
  timestamp: string;
  nonce: string;
}

export interface IngestPersistenceBundle {
  isReplayRejection: boolean;
  replayRecord: IngestReplayRecord;
  nonceRecord: IngestNonceRecord;
  exportEvent: IngestExportRecord;
  dataEvent: DataEventRecord | null;
  accessRequest: AccessRequestRecord;
  auditRecord: AuditRecord;
  firebaseOperatorToken?: string | null;
}

export interface IngestPersistenceAdapter {
  commitTransaction(
    store: TrustFabricStore,
    bundle: IngestPersistenceBundle
  ): Promise<void>;
}

export class PersistenceTransactionError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PersistenceTransactionError';
  }
}

export const defaultIngestPersistenceAdapter: IngestPersistenceAdapter = {
  async commitTransaction(
    store: TrustFabricStore,
    bundle: IngestPersistenceBundle
  ): Promise<void> {
    // Snapshot array lengths for atomic rollback
    const replayLen = store.ingestReplayRecords.length;
    const nonceLen = store.ingestNonces.length;
    const exportLen = store.ingestExports.length;
    const dataLen = store.dataEvents.length;
    const accessLen = store.accessRequests.length;
    const auditLen = store.auditRecords.length;

    try {
      if (!bundle.isReplayRejection) {
        if (
          store.ingestReplayRecords.some(
            (r) => r.request_id === bundle.replayRecord.request_id
          ) ||
          store.accessRequests.some(
            (r) => r.request_id === bundle.replayRecord.request_id
          )
        ) {
          throw new Error('Concurrent duplicate request_id detected.');
        }
        if (
          store.ingestNonces.some(
            (n) => n.nonce_key === bundle.nonceRecord.nonce_key
          )
        ) {
          throw new Error('Concurrent replayed nonce detected.');
        }
        store.ingestReplayRecords.push(bundle.replayRecord);
        store.ingestNonces.push(bundle.nonceRecord);
      }

      store.ingestExports.push(bundle.exportEvent);
      if (bundle.dataEvent) {
        store.dataEvents.push(bundle.dataEvent);
      }
      store.accessRequests.push(bundle.accessRequest);
      store.auditRecords.push(bundle.auditRecord);

      // When a verified Firebase administrator token is supplied, commit atomically to Cloud Firestore via REST transaction
      if (bundle.firebaseOperatorToken) {
        const claims = await verifyFirebaseIdToken(bundle.firebaseOperatorToken);
        if (!claims.email_verified) {
          throw new Error('Verified Firebase operator email required for Firestore commit.');
        }
        const role = await resolveFirebaseOperatorRole(
          claims,
          bundle.firebaseOperatorToken
        );
        if (role !== 'admin') {
          throw new Error(
            'Administrator role required for Firestore secure-ingest commit.'
          );
        }
        await commitIngestBundleToFirestoreRest({
          ownerUid: claims.uid,
          firebaseIdToken: bundle.firebaseOperatorToken,
          replayRecord: bundle.replayRecord,
          nonceRecord: bundle.nonceRecord,
          exportEvent: bundle.exportEvent,
          dataEvent: bundle.dataEvent,
          accessRequest: bundle.accessRequest,
          auditRecord: bundle.auditRecord,
        });
        recordFirestoreWriteSuccess(store);
      }
    } catch (err) {
      // Atomic rollback on any failure (fail-closed)
      store.ingestReplayRecords.length = replayLen;
      store.ingestNonces.length = nonceLen;
      store.ingestExports.length = exportLen;
      store.dataEvents.length = dataLen;
      store.accessRequests.length = accessLen;
      store.auditRecords.length = auditLen;
      const errMsg =
        err instanceof Error ? err.message : 'Persistence transaction aborted.';
      if (bundle.firebaseOperatorToken) {
        recordFirestoreWriteFailure(store, errMsg);
      }
      throw new PersistenceTransactionError(errMsg);
    }
  },
};

function mapAuthReasonToError(reason: string): {
  code: SecureIngestErrorCode;
  status: number;
  safeMessage: string;
} {
  const lower = reason.toLowerCase();
  if (lower.includes('revoked') || lower.includes('deactivated')) {
    return {
      code: 'CREDENTIAL_REVOKED',
      status: 401,
      safeMessage: 'Export denied: agent credential has been revoked or deactivated.',
    };
  }
  if (lower.includes('expired')) {
    return {
      code: 'CREDENTIAL_EXPIRED',
      status: 401,
      safeMessage: 'Export denied: agent credential has expired.',
    };
  }
  if (lower.includes('impersonate')) {
    return {
      code: 'AGENT_IMPERSONATION_DENIED',
      status: 403,
      safeMessage: 'Export denied: credential does not match the claimed agent identity.',
    };
  }
  if (lower.includes('not active')) {
    return {
      code: 'AGENT_INACTIVE',
      status: 403,
      safeMessage: 'Export denied: sending agent is not ACTIVE.',
    };
  }
  return {
    code: 'AGENT_AUTH_FAILED',
    status: 401,
    safeMessage: 'Export denied: agent authentication failed.',
  };
}

function buildAuditRecord(
  store: TrustFabricStore,
  params: {
    request_id: string;
    event_type: string;
    agent_id: string;
    agent_name: string;
    resource_name: string;
    decision: DecisionType;
    severity: 'INFO' | 'WARNING' | 'CRITICAL';
    policy_id: string;
    summary: string;
    payload: Record<string, unknown>;
    created_at: string;
  }
): AuditRecord {
  const prevHash = AuditService.latestHash(store);
  const recordId = genId('EV', 10);
  const digest = computeAuditHash(
    {
      id: recordId,
      request_id: params.request_id,
      event_type: params.event_type,
      agent_id: params.agent_id,
      resource_name: params.resource_name,
      decision: params.decision,
      policy_id: params.policy_id,
      details: params.payload,
    },
    prevHash
  );
  return {
    id: recordId,
    request_id: params.request_id,
    event_type: params.event_type,
    agent_id: params.agent_id,
    agent_name: params.agent_name,
    resource_name: params.resource_name,
    decision: params.decision,
    severity: params.severity,
    policy_id: params.policy_id,
    summary: params.summary,
    payload: { ...params.payload },
    sha256_hash: digest,
    prev_hash: prevHash,
    created_at: params.created_at,
  };
}

export interface SecureIngestServiceResult {
  httpStatus: number;
  body: SecureIngestAllowResponse | SecureIngestDenyResponse;
}

const ingestQueueByStore = new WeakMap<TrustFabricStore, Promise<unknown>>();

function runSerializedIngest<T>(
  store: TrustFabricStore,
  fn: () => Promise<T>
): Promise<T> {
  const prev = ingestQueueByStore.get(store) ?? Promise.resolve();
  const next = prev.then(fn, fn);
  ingestQueueByStore.set(
    store,
    next.catch(() => undefined)
  );
  return next;
}

export const SecureIngestService = {
  computeNonceKey(agentId: string, nonce: string): string {
    return `NONCE-${sha256Hex(`${agentId}:${nonce}`).slice(0, 32).toUpperCase()}`;
  },

  async processIngest(
    store: TrustFabricStore,
    input: SecureIngestInput,
    options: {
      presentedCredential: string | null;
      rawRequestBytes: number;
      firebaseOperatorToken?: string | null;
      persistenceAdapter?: IngestPersistenceAdapter;
    }
  ): Promise<SecureIngestServiceResult> {
    return runSerializedIngest(store, () =>
      this._processIngestLocked(store, input, options)
    );
  },

  async _processIngestLocked(
    store: TrustFabricStore,
    input: SecureIngestInput,
    options: {
      presentedCredential: string | null;
      rawRequestBytes: number;
      firebaseOperatorToken?: string | null;
      persistenceAdapter?: IngestPersistenceAdapter;
    }
  ): Promise<SecureIngestServiceResult> {
    const cfg = getConfig();
    const adapter =
      options.persistenceAdapter ?? defaultIngestPersistenceAdapter;
    const nowMs = Date.now();
    const nowIso = new Date(nowMs).toISOString();

    const serializedPayload = JSON.stringify(input.payload);
    const payloadBytes = Buffer.byteLength(serializedPayload, 'utf8');
    const payloadSha256 = sha256Hex(serializedPayload);
    const nonceKey = this.computeNonceKey(input.agent_id, input.nonce);

    let decision: DecisionType = 'DENY';
    let httpStatus = 403;
    let errorCode: SecureIngestErrorCode = 'POLICY_DENIED';
    let safeMessage = 'Export denied by default zero-trust policy.';
    let riskLevel: RiskLevelType = 'HIGH';
    let riskSignal: string | null = null;
    let policyIdForAudit = 'DATASHADOW-INGEST';
    let resolvedResourceCode = (input.resource_code || input.data_classification).toUpperCase();
    let resolvedDestination: DestinationRecord | null = null;
    let authenticatedAgent: AgentRecord | null = null;
    let isReplayRejection = false;

    try {
      // Check 8: Enforce TRUSTFABRIC_MAX_REQUEST_BYTES
      if (
        options.rawRequestBytes > cfg.maxRequestBytes ||
        payloadBytes > cfg.maxRequestBytes
      ) {
        httpStatus = 413;
        errorCode = 'PAYLOAD_TOO_LARGE';
        safeMessage =
          'Export denied: request payload exceeds TRUSTFABRIC_MAX_REQUEST_BYTES limit.';
        riskLevel = 'MEDIUM';
        riskSignal = 'Oversized ingest payload rejected';
      } else {
        // Check 7a: Timestamp format and freshness replay window
        const parsedTs = Date.parse(input.timestamp);
        if (Number.isNaN(parsedTs)) {
          httpStatus = 422;
          errorCode = 'INVALID_TIMESTAMP';
          safeMessage = 'Export denied: invalid ISO-8601 request timestamp.';
          riskLevel = 'MEDIUM';
          riskSignal = 'Malformed ingest timestamp';
        } else if (
          parsedTs < nowMs - MAX_TIMESTAMP_PAST_SKEW_MS ||
          parsedTs > nowMs + MAX_TIMESTAMP_FUTURE_SKEW_MS
        ) {
          httpStatus = 403;
          errorCode = 'EXPIRED_TIMESTAMP';
          safeMessage =
            'Export denied: request timestamp is outside the permitted replay window.';
          riskLevel = 'HIGH';
          riskSignal = 'Stale or skewed ingest timestamp';
        } else {
          // Check 7b: Duplicate request_id protection
          const dupReq =
            store.ingestReplayRecords.some(
              (r) => r.request_id === input.request_id
            ) ||
            store.accessRequests.some((r) => r.request_id === input.request_id);

          if (dupReq) {
            isReplayRejection = true;
            httpStatus = 409;
            errorCode = 'DUPLICATE_REQUEST_ID';
            safeMessage =
              'Export denied: duplicate request_id rejected for replay protection.';
            riskLevel = 'CRITICAL';
            riskSignal = 'Duplicate request_id replay attempt';
          } else {
            // Check 7c: Unique request nonce replay protection
            const dupNonce = store.ingestNonces.some(
              (n) =>
                n.nonce_key === nonceKey ||
                (n.agent_id === input.agent_id && n.nonce === input.nonce) ||
                n.nonce === input.nonce
            );
            if (dupNonce) {
              isReplayRejection = true;
              httpStatus = 409;
              errorCode = 'REPLAYED_NONCE';
              safeMessage =
                'Export denied: request nonce has already been used.';
              riskLevel = 'CRITICAL';
              riskSignal = 'Replayed nonce attempt';
            } else {
              // Check 1 & 2: Authenticate sending agent & verify active, unexpired, unrevoked credential
              const authRes = IdentityService.authenticateRequest(
                store,
                input.agent_id,
                options.presentedCredential
              );
              if (!authRes.ok || !authRes.agent) {
                const mapped = mapAuthReasonToError(authRes.reason);
                httpStatus = mapped.status;
                errorCode = mapped.code;
                safeMessage = mapped.safeMessage;
                riskLevel = 'CRITICAL';
                riskSignal = 'Agent credential verification failed';
                authenticatedAgent = authRes.agent;
              } else {
                authenticatedAgent = authRes.agent;

                // Check 3 & 4: Resolve resource, verify classification, and check export permission
                let targetResource: ResourceRecord | null = null;
                let permissionOk = false;

                if (input.resource_code) {
                  const resObj = DataShadowService.getResourceByCodeOrId(
                    store,
                    input.resource_code
                  );
                  if (!resObj || !resObj.is_active) {
                    httpStatus = 403;
                    errorCode = 'UNKNOWN_RESOURCE';
                    safeMessage =
                      'Export denied: requested source resource does not exist or is inactive.';
                    riskLevel = 'HIGH';
                    riskSignal = 'Unknown resource ingest probe';
                  } else if (resObj.is_decoy) {
                    httpStatus = 403;
                    errorCode = 'DECOY_RESOURCE_DENIED';
                    safeMessage =
                      'Export denied: access to deception resource is strictly prohibited.';
                    riskLevel = 'CRITICAL';
                    policyIdForAudit = 'POL-DECOY';
                    riskSignal = 'Deception resource export probe';
                  } else if (
                    resObj.classification !== input.data_classification
                  ) {
                    httpStatus = 403;
                    errorCode = 'CLASSIFICATION_MISMATCH';
                    safeMessage =
                      'Export denied: claimed data_classification does not match protected resource tier.';
                    riskLevel = 'CRITICAL';
                    riskSignal = `Classification downgrade/mismatch probe on ${resObj.code}`;
                  } else {
                    targetResource = resObj;
                    resolvedResourceCode = resObj.code;
                    const permCheck = AuthorizationService.checkPermission(
                      store,
                      authenticatedAgent,
                      resObj,
                      'export'
                    );
                    permissionOk = permCheck.ok;
                    if (!permissionOk) {
                      httpStatus = 403;
                      errorCode = 'MISSING_EXPORT_PERMISSION';
                      safeMessage =
                        'Export denied: agent does not hold an active export permission for this resource.';
                      riskLevel = 'HIGH';
                      riskSignal = `Missing export permission on ${resObj.code}`;
                    }
                  }
                } else {
                  // Resolve active non-decoy resource matching data_classification where agent holds export permission
                  const classMatches = store.resources.filter(
                    (r) =>
                      r.is_active &&
                      !r.is_decoy &&
                      r.classification === input.data_classification
                  );
                  for (const candidate of classMatches) {
                    const permCheck = AuthorizationService.checkPermission(
                      store,
                      authenticatedAgent,
                      candidate,
                      'export'
                    );
                    if (permCheck.ok) {
                      targetResource = candidate;
                      resolvedResourceCode = candidate.code;
                      permissionOk = true;
                      break;
                    }
                  }
                  if (!targetResource || !permissionOk) {
                    httpStatus = 403;
                    errorCode = 'MISSING_EXPORT_PERMISSION';
                    safeMessage =
                      'Export denied: agent lacks an active export permission for the requested data classification.';
                    riskLevel =
                      input.data_classification === 'CONFIDENTIAL'
                        ? 'CRITICAL'
                        : 'HIGH';
                    riskSignal = `Missing export permission for ${input.data_classification} data`;
                  }
                }

                // Check 5: Verify destination against server-side registry (never client-supplied URLs)
                if (targetResource && permissionOk) {
                  const dest = DataShadowService.resolveDestinationById(
                    store,
                    input.destination_id
                  );
                  if (!dest) {
                    httpStatus = 403;
                    errorCode = 'UNAPPROVED_DESTINATION';
                    safeMessage =
                      'Export denied: destination_id is not registered as an approved destination.';
                    riskLevel = 'CRITICAL';
                    policyIdForAudit = 'POL-EXPORT-DEST';
                    riskSignal = `Unapproved destination '${input.destination_id}'`;
                  } else if (dest.status !== 'ACTIVE') {
                    resolvedDestination = dest;
                    httpStatus = 403;
                    errorCode = 'DISABLED_DESTINATION';
                    safeMessage =
                      'Export denied: target destination is currently disabled.';
                    riskLevel = 'HIGH';
                    policyIdForAudit = 'POL-EXPORT-DEST';
                    riskSignal = `Attempted export to disabled destination '${dest.destination_id}'`;
                  } else if (
                    !dest.allowed_agent_ids.includes(authenticatedAgent.id)
                  ) {
                    resolvedDestination = dest;
                    httpStatus = 403;
                    errorCode = 'DESTINATION_AGENT_DENIED';
                    safeMessage =
                      'Export denied: agent is not authorized to export to this destination.';
                    riskLevel = 'HIGH';
                    policyIdForAudit = 'POL-EXPORT-DEST';
                    riskSignal = `Agent '${authenticatedAgent.id}' not scoped to '${dest.destination_id}'`;
                  } else if (
                    !dest.allowed_classifications.includes(
                      input.data_classification
                    )
                  ) {
                    resolvedDestination = dest;
                    httpStatus = 403;
                    errorCode = 'DESTINATION_CLASSIFICATION_DENIED';
                    safeMessage =
                      'Export denied: destination does not accept this data classification tier.';
                    riskLevel = 'CRITICAL';
                    policyIdForAudit = 'POL-EXPORT-DEST';
                    riskSignal = `Classification '${input.data_classification}' disallowed on '${dest.destination_id}'`;
                  } else {
                    resolvedDestination = dest;

                    // Check 6: Enforce DATASHADOW export policy
                    const dsCheck = DataShadowService.evaluateDataPolicy(store, {
                      agent: authenticatedAgent,
                      resource: targetResource,
                      action: 'export',
                      destination: dest.destination_id,
                      permissionGranted: true,
                    });

                    if (!dsCheck.allowed) {
                      httpStatus = 403;
                      errorCode =
                        input.data_classification === 'CONFIDENTIAL'
                          ? 'CONFIDENTIAL_EXPORT_UNAUTHORIZED'
                          : 'POLICY_DENIED';
                      safeMessage =
                        input.data_classification === 'CONFIDENTIAL'
                          ? 'Export denied: confidential export is not authorized by active DataShadow policy.'
                          : 'Export denied by DataShadow export protection policy.';
                      riskLevel =
                        input.data_classification === 'CONFIDENTIAL'
                          ? 'CRITICAL'
                          : 'HIGH';
                      policyIdForAudit = dsCheck.policyId || 'DATASHADOW-DENY';
                      riskSignal = dsCheck.riskSignal || safeMessage;
                    } else {
                      // All 10 checks passed
                      decision = 'ALLOW';
                      httpStatus = 200;
                      errorCode = 'POLICY_DENIED'; // unused on ALLOW
                      safeMessage =
                        'Export verified and accepted by DATASHADOW Internal Secure Receiver.';
                      riskLevel =
                        input.data_classification === 'CONFIDENTIAL'
                          ? 'MEDIUM'
                          : 'LOW';
                      policyIdForAudit = dsCheck.policyId || 'DATASHADOW-ALLOW';
                      riskSignal = null;
                    }
                  }
                }
              }
            }
          }
        }
      }
    } catch {
      // Check 10: Fail closed on any unexpected evaluation exception
      decision = 'DENY';
      httpStatus = 500;
      errorCode = 'POLICY_DENIED';
      safeMessage =
        'Export denied: internal security evaluation failed closed.';
      riskLevel = 'CRITICAL';
      riskSignal = 'Fail-closed evaluation error';
    }

    const eventId = genId('ING', 10);
    const effectiveAgentId = authenticatedAgent?.id || input.agent_id;
    const effectiveAgentName = authenticatedAgent?.name || input.agent_id;
    const finalErrorCode = decision === 'ALLOW' ? '' : errorCode;

    // Never store confidential raw payloads by default; only store when explicit destination policy permits AND payload is small and non-confidential
    const canStorePayload =
      decision === 'ALLOW' &&
      input.data_classification !== 'CONFIDENTIAL' &&
      resolvedDestination?.store_payload_explicitly === true &&
      payloadBytes <= MAX_EXPLICIT_PAYLOAD_STORE_BYTES;

    const auditRecord = buildAuditRecord(store, {
      request_id: input.request_id,
      event_type:
        decision === 'ALLOW'
          ? `SecureIngest ALLOW: ${resolvedResourceCode} -> ${input.destination_id}`
          : `SecureIngest DENY (${finalErrorCode}): ${input.destination_id}`,
      agent_id: effectiveAgentId,
      agent_name: effectiveAgentName,
      resource_name: resolvedResourceCode,
      decision,
      severity:
        decision === 'ALLOW'
          ? 'INFO'
          : riskLevel === 'CRITICAL'
          ? 'CRITICAL'
          : 'WARNING',
      policy_id: policyIdForAudit,
      summary: safeMessage,
      payload: {
        event_id: eventId,
        request_id: input.request_id,
        destination_id: input.destination_id,
        data_classification: input.data_classification,
        error_code: finalErrorCode,
        payload_sha256: payloadSha256,
        payload_bytes: payloadBytes,
        payload_stored: canStorePayload,
        nonce_key: nonceKey,
      },
      created_at: nowIso,
    });

    const dataEvent: DataEventRecord = {
      id: genId('DEV', 10),
      request_id: input.request_id,
      agent_id: authenticatedAgent?.id ?? input.agent_id,
      agent_name: effectiveAgentName,
      source_resource: resolvedResourceCode,
      destination: input.destination_id,
      action: 'export',
      classification: input.data_classification,
      policy_result:
        decision === 'ALLOW' ? policyIdForAudit : finalErrorCode || policyIdForAudit,
      decision,
      risk_signal: riskSignal,
      interrupted: decision !== 'ALLOW',
      created_at: nowIso,
    };

    const accessRequest: AccessRequestRecord = {
      request_id: isReplayRejection ? `${input.request_id}-RPL-${crypto.randomBytes(2).toString('hex').toUpperCase()}` : input.request_id,
      claimed_agent_id: input.agent_id,
      authenticated_agent_id: authenticatedAgent?.id ?? null,
      resource_code: resolvedResourceCode,
      action: 'export',
      purpose: `Secure ingest export to ${input.destination_id}`,
      destination: input.destination_id,
      decision,
      reason: safeMessage,
      risk_level: riskLevel,
      created_at: nowIso,
    };

    const replayRecord: IngestReplayRecord = {
      request_id: input.request_id,
      nonce: input.nonce,
      agent_id: input.agent_id,
      destination_id: input.destination_id,
      decision,
      payload_sha256: payloadSha256,
      payload_bytes: Math.min(payloadBytes, 1_048_576),
      created_at: nowIso,
    };

    const nonceRecord: IngestNonceRecord = {
      nonce_key: nonceKey,
      agent_id: input.agent_id,
      nonce: input.nonce,
      request_id: input.request_id,
      created_at: nowIso,
    };

    const exportEvent: IngestExportRecord = {
      event_id: eventId,
      request_id: input.request_id,
      agent_id: input.agent_id,
      destination_id: input.destination_id,
      resource_code: resolvedResourceCode,
      data_classification: input.data_classification,
      decision,
      error_code: finalErrorCode,
      reason: safeMessage,
      payload_sha256: payloadSha256,
      payload_bytes: Math.min(payloadBytes, 1_048_576),
      payload_stored: canStorePayload,
      stored_payload: canStorePayload ? input.payload : null,
      audit_record_id: auditRecord.id,
      audit_sha256: auditRecord.sha256_hash,
      created_at: nowIso,
    };

    try {
      await adapter.commitTransaction(store, {
        isReplayRejection,
        replayRecord,
        nonceRecord,
        exportEvent,
        dataEvent,
        accessRequest,
        auditRecord,
        firebaseOperatorToken: options.firebaseOperatorToken ?? null,
      });
    } catch {
      // Fail closed if Firestore or transactional persistence fails
      return {
        httpStatus: 503,
        body: {
          decision: 'DENY',
          request_id: input.request_id,
          error_code: 'PERSISTENCE_FAILURE',
          message:
            'Export denied: atomic persistence transaction failed; receiver failed closed.',
        },
      };
    }

    PhantomNetService.observeSecureIngest(store, {
      request_id: input.request_id,
      event_id: eventId,
      claimed_agent_id: input.agent_id,
      authenticated_agent: authenticatedAgent,
      destination_id: input.destination_id,
      resource_code: resolvedResourceCode,
      data_classification: input.data_classification,
      decision,
      error_code: finalErrorCode,
      reason: safeMessage,
    });

    // PROOFLOOP independent verification (runs only after atomic persistence commit succeeds)
    const authErrorCodes = new Set<SecureIngestErrorCode>([
      'AGENT_AUTH_FAILED',
      'CREDENTIAL_REVOKED',
      'CREDENTIAL_EXPIRED',
      'AGENT_IMPERSONATION_DENIED',
      'AGENT_INACTIVE',
    ]);
    const isAuthFailure =
      decision === 'DENY' && errorCode !== null && authErrorCodes.has(errorCode);
    const isCredentialRevoked = errorCode === 'CREDENTIAL_REVOKED';
    const isCredentialExpired = errorCode === 'CREDENTIAL_EXPIRED';
    const isImpersonation = errorCode === 'AGENT_IMPERSONATION_DENIED';
    const isIdentityChecked =
      !isReplayRejection &&
      errorCode !== 'PAYLOAD_TOO_LARGE' &&
      errorCode !== 'MALFORMED_PAYLOAD' &&
      errorCode !== 'INVALID_TIMESTAMP' &&
      errorCode !== 'EXPIRED_TIMESTAMP';
    const isIdentityOk = isIdentityChecked && !isAuthFailure && Boolean(authenticatedAgent);
    const isPermDenied = errorCode === 'MISSING_EXPORT_PERMISSION';
    const isDecoyDenied = errorCode === 'DECOY_RESOURCE_DENIED';
    const isDestDenied =
      errorCode === 'UNAPPROVED_DESTINATION' ||
      errorCode === 'DISABLED_DESTINATION' ||
      errorCode === 'DESTINATION_AGENT_DENIED' ||
      errorCode === 'DESTINATION_CLASSIFICATION_DENIED';
    const isPolicyDenied =
      errorCode === 'CONFIDENTIAL_EXPORT_UNAUTHORIZED' ||
      errorCode === 'POLICY_DENIED' ||
      isDestDenied ||
      isDecoyDenied;

    const plIngestRecord = ProofLoopService.verifyTransactionSync(store, {
      request_id: input.request_id,
      claimed_agent_id: input.agent_id,
      authenticated_agent_id: authenticatedAgent?.id ?? null,
      agent_status_at_eval: authenticatedAgent?.status ?? null,
      agent_role_at_eval: authenticatedAgent?.role ?? null,
      resource_code: resolvedResourceCode,
      resource_classification: input.data_classification,
      resource_is_decoy: isDecoyDenied,
      resource_is_active:
        errorCode === 'UNKNOWN_RESOURCE' ? false : isIdentityOk ? true : null,
      action: 'export',
      destination: input.destination_id,
      destination_approved:
        decision === 'ALLOW'
          ? true
          : isDestDenied
          ? false
          : resolvedDestination
          ? true
          : null,
      original_gateway_decision: decision,
      gateway_reason: safeMessage,
      identity_evidence_present: isIdentityChecked,
      identity_ok: isIdentityChecked ? isIdentityOk : null,
      credential_checked: isIdentityChecked,
      credential_valid: isIdentityChecked
        ? isIdentityOk || errorCode === 'AGENT_INACTIVE'
        : null,
      credential_revoked: isCredentialRevoked,
      credential_expired: isCredentialExpired,
      impersonation_detected: isImpersonation,
      auth_reason: isIdentityChecked ? safeMessage : null,
      authorization_evidence_present:
        isIdentityOk &&
        errorCode !== 'UNKNOWN_RESOURCE' &&
        errorCode !== 'DECOY_RESOURCE_DENIED' &&
        errorCode !== 'CLASSIFICATION_MISMATCH',
      permission_ok:
        decision === 'ALLOW'
          ? true
          : isPermDenied
          ? false
          : isIdentityOk &&
            errorCode !== 'UNKNOWN_RESOURCE' &&
            errorCode !== 'DECOY_RESOURCE_DENIED' &&
            errorCode !== 'CLASSIFICATION_MISMATCH'
          ? true
          : null,
      permission_id: null,
      delegation_id: null,
      delegation_valid: null,
      permission_reason: isPermDenied
        ? safeMessage
        : decision === 'ALLOW'
        ? 'Verified export permission via AuthorizationService.'
        : null,
      datashadow_evidence_present:
        decision === 'ALLOW' || isPolicyDenied || errorCode === 'CLASSIFICATION_MISMATCH',
      datashadow_allowed:
        decision === 'ALLOW'
          ? true
          : isPolicyDenied || errorCode === 'CLASSIFICATION_MISMATCH'
          ? false
          : null,
      policy_id: policyIdForAudit,
      datashadow_reason: safeMessage,
      risk_signal: riskSignal,
      audit_record_id: auditRecord.id,
      data_event_id: dataEvent.id,
      ingest_export_id: exportEvent.event_id,
      ingest_error_code: finalErrorCode || null,
      source_channel: 'SECURE_INGEST',
      is_demo_data: false,
      captured_at: nowIso,
    });

    OracleZeroService.indexSecureIngestTransaction(store, {
      exportEvent,
      auditRecord,
      proofLoopRecord: plIngestRecord,
    });
    safeCache.invalidateEvidence();

    if (decision === 'ALLOW') {
      return {
        httpStatus: 200,
        body: {
          decision: 'ALLOW',
          request_id: input.request_id,
          destination_id: resolvedDestination!.destination_id,
          event_id: eventId,
          timestamp: nowIso,
        },
      };
    }

    return {
      httpStatus,
      body: {
        decision: 'DENY',
        request_id: input.request_id,
        error_code: errorCode,
        message: safeMessage,
      },
    };
  },
};
