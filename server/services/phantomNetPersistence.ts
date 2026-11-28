import type { Request } from 'express';
import { getConfig, isBootstrapAdminIdentity } from '../config.ts';
import {
  resolveFirebaseOperatorRole,
  verifyAdminSessionToken,
  verifyFirebaseIdToken,
} from '../security/auth.ts';
import { computeAuditHash } from '../security/hashing.ts';
import { safeOutboundFetch } from '../security/outboundGuard.ts';
import { createDefaultContainmentPolicy, createDefaultScoringConfig, type TrustFabricStore } from '../store.ts';
import type {
  AccessRequestRecord,
  AgentRecord,
  AgentRiskScoreRecord,
  AgentRoleType,
  AgentStatusType,
  AllowedAction,
  AuditRecord,
  ClassificationLevel,
  ContainmentActionRecord,
  ContainmentPolicyConfig,
  CredentialRecord,
  DataEventRecord,
  DecisionType,
  DecoyResourceRecord,
  IngestExportRecord,
  IngestNonceRecord,
  IngestReplayRecord,
  OracleEvidenceRecord,
  OracleExportRecord,
  OracleForensicInvestigation,
  OracleIntegrityIncident,
  OracleIntegrityReport,
  OracleLedgerEntry,
  ProofLoopIntegrityIncident,
  ProofLoopIntegrityReport,
  ProofLoopVerificationRecord,
  RiskLevelType,
  ThreatAlertRecord,
  ThreatEventRecord,
  ThreatIncidentRecord,
  ThreatScoringConfig,
} from '../types.ts';
import { AuditService } from './auditService.ts';
import {
  ORACLE_LEDGER_GENESIS_HASH,
  ORACLE_LEDGER_VERSION,
  computeOracleEvidenceDigest,
  computeOracleLedgerHash,
} from './oracle/oracleAuditLedger.ts';
import { PhantomNetService } from './phantomNetService.ts';
import {
  PROOFLOOP_GENESIS_DIGEST,
  computeEvidenceDigest,
} from './proofloop/proofLoopIntegrityService.ts';

export type PersistenceMode = 'FIRESTORE_REST' | 'IN_MEMORY_ONLY';
export type RuntimeStorageMode = 'IN_MEMORY_WITH_OPERATOR_FIRESTORE_REST';
export type FirestoreConnectionStatus =
  | 'UNVERIFIED_NO_OPERATOR_SESSION'
  | 'OPERATOR_TOKEN_VERIFIED'
  | 'DEGRADED_OR_UNREACHABLE';
export type FirestoreWriteCapability = 'OPERATOR_AUTHENTICATED_REST_ONLY';
export type RehydrationStatus = 'NOT_ATTEMPTED' | 'REHYDRATED' | 'FAILED_CLOSED';
export type RecoveryIntegrityStatus =
  | 'UNVERIFIED'
  | 'VERIFIED_INTACT'
  | 'CORRUPTED_FAIL_CLOSED';

export class DurablePersistenceUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DurablePersistenceUnavailableError';
  }
}

export class RecoveryIntegrityError extends DurablePersistenceUnavailableError {
  constructor(message: string) {
    super(message);
    this.name = 'RecoveryIntegrityError';
  }
}

export interface PhantomNetStoreSnapshot {
  decoys: DecoyResourceRecord[];
  phantomThreatEvents: ThreatEventRecord[];
  phantomIncidents: ThreatIncidentRecord[];
  phantomAlerts: ThreatAlertRecord[];
  phantomRiskScores: AgentRiskScoreRecord[];
  phantomContainmentActions: ContainmentActionRecord[];
  phantomScoringConfig: ThreatScoringConfig;
  phantomContainmentPolicy: ContainmentPolicyConfig;
  agents: AgentRecord[];
  credentials: CredentialRecord[];
  auditRecords: AuditRecord[];
  accessRequests: AccessRequestRecord[];
  dataEvents: DataEventRecord[];
  ingestReplayRecords: IngestReplayRecord[];
  ingestNonces: IngestNonceRecord[];
  ingestExports: IngestExportRecord[];
  proofLoopRecords: ProofLoopVerificationRecord[];
  proofLoopIntegrityIncidents: ProofLoopIntegrityIncident[];
  proofLoopSequence: number;
  proofLoopLastIntegrityReport: ProofLoopIntegrityReport | null;
  oracleEvidence: OracleEvidenceRecord[];
  oracleLedger: OracleLedgerEntry[];
  oracleIntegrityIncidents: OracleIntegrityIncident[];
  oracleInvestigations: OracleForensicInvestigation[];
  oracleExports: OracleExportRecord[];
  oracleLastIntegrityReport: OracleIntegrityReport | null;
  oracleLedgerSequence: number;
  oracleExportSequence: number;
  demoSandboxSecrets: Map<string, string>;
}

export interface PhantomNetMutationBundle {
  ownerUid: string;
  firebaseIdToken: string;
  newThreatEvents: ThreatEventRecord[];
  newContainmentActions: ContainmentActionRecord[];
  newAuditRecords: AuditRecord[];
  newAccessRequests: AccessRequestRecord[];
  newDataEvents: DataEventRecord[];
  newProofLoopRecords: ProofLoopVerificationRecord[];
  newProofLoopIntegrityIncidents: ProofLoopIntegrityIncident[];
  newOracleEvidence: OracleEvidenceRecord[];
  newOracleLedgerEntries: OracleLedgerEntry[];
  newOracleIntegrityIncidents: OracleIntegrityIncident[];
  newOracleInvestigations: OracleForensicInvestigation[];
  newOracleExports: OracleExportRecord[];
  changedDecoys: DecoyResourceRecord[];
  changedIncidents: ThreatIncidentRecord[];
  changedAlerts: ThreatAlertRecord[];
  changedRiskScores: AgentRiskScoreRecord[];
  changedAgents: AgentRecord[];
  scoringConfig: ThreatScoringConfig | null;
  containmentPolicy: ContainmentPolicyConfig | null;
}

export interface PhantomNetRehydrateData {
  decoys?: Array<Partial<DecoyResourceRecord> & { decoy_id: string }>;
  threatEvents?: Array<Partial<ThreatEventRecord> & { event_id: string }>;
  incidents?: Array<Partial<ThreatIncidentRecord> & { incident_id: string }>;
  alerts?: Array<Partial<ThreatAlertRecord> & { alert_id: string }>;
  riskScores?: Array<Partial<AgentRiskScoreRecord> & { agent_id: string }>;
  containmentActions?: Array<Partial<ContainmentActionRecord> & { action_id: string }>;
  scoringConfig?: (Partial<ThreatScoringConfig> & Partial<ContainmentPolicyConfig>) | null;
  agents?: Array<Partial<AgentRecord> & { id: string }>;
  ingestRequests?: Array<Partial<IngestReplayRecord> & { request_id: string }>;
  ingestNonces?: Array<Partial<IngestNonceRecord> & { nonce_key: string }>;
  ingestExports?: Array<Partial<IngestExportRecord> & { event_id: string }>;
  accessRequests?: Array<Partial<AccessRequestRecord> & { request_id: string }>;
  dataEvents?: Array<Partial<DataEventRecord> & { id: string }>;
  auditRecords?: Array<Partial<AuditRecord> & { id: string }>;
  proofLoopVerifications?: Array<
    Partial<ProofLoopVerificationRecord> & { verification_id: string }
  >;
  proofLoopIntegrityIncidents?: Array<
    Partial<ProofLoopIntegrityIncident> & { incident_id: string }
  >;
  oracleEvidence?: Array<Partial<OracleEvidenceRecord> & { evidence_id: string }>;
  oracleLedgerEntries?: Array<
    Partial<OracleLedgerEntry> & { ledger_entry_id: string }
  >;
  oracleIntegrityIncidents?: Array<
    Partial<OracleIntegrityIncident> & { incident_id: string }
  >;
  oracleInvestigations?: Array<
    Partial<OracleForensicInvestigation> & { investigation_id: string }
  >;
  oracleExports?: Array<Partial<OracleExportRecord> & { export_id: string }>;
}

export interface PhantomNetRestTransport {
  commitMutationBundle(bundle: PhantomNetMutationBundle): Promise<void>;
  fetchCollections(opts: {
    firebaseIdToken: string;
    uid: string;
    isBootstrappedAdmin: boolean;
  }): Promise<PhantomNetRehydrateData>;
}

export interface PhantomNetPersistenceStatus {
  persistence_mode: PersistenceMode;
  last_commit_at: string | null;
  rehydrated_from_firestore: boolean;
  last_rehydrated_at: string | null;
  runtime_storage_mode: RuntimeStorageMode;
  firestore_connection_status: FirestoreConnectionStatus;
  firestore_write_capability: FirestoreWriteCapability;
  autonomous_durable_persistence: false;
  rehydration_status: RehydrationStatus;
  last_successful_persistence: string | null;
  recovery_integrity_status: RecoveryIntegrityStatus;
  last_recovery_error: string | null;
}

export interface PersistMutationResult {
  persisted_to_firestore: boolean;
  persistence_mode: PersistenceMode;
}

const persistenceStatusMap = new WeakMap<TrustFabricStore, PhantomNetPersistenceStatus>();
let customRestTransport: PhantomNetRestTransport | null = null;

export function setPhantomNetRestTransportForTests(
  transport: PhantomNetRestTransport | null
): void {
  customRestTransport = transport;
}

export function getPhantomNetPersistenceState(
  store: TrustFabricStore
): PhantomNetPersistenceStatus {
  const existing = persistenceStatusMap.get(store);
  if (existing) return existing;
  const init: PhantomNetPersistenceStatus = {
    persistence_mode: 'IN_MEMORY_ONLY',
    last_commit_at: null,
    rehydrated_from_firestore: false,
    last_rehydrated_at: null,
    runtime_storage_mode: 'IN_MEMORY_WITH_OPERATOR_FIRESTORE_REST',
    firestore_connection_status: 'UNVERIFIED_NO_OPERATOR_SESSION',
    firestore_write_capability: 'OPERATOR_AUTHENTICATED_REST_ONLY',
    autonomous_durable_persistence: false,
    rehydration_status: 'NOT_ATTEMPTED',
    last_successful_persistence: null,
    recovery_integrity_status: 'UNVERIFIED',
    last_recovery_error: null,
  };
  persistenceStatusMap.set(store, init);
  return init;
}

export function recordFirestoreWriteSuccess(store: TrustFabricStore): void {
  const statusState = getPhantomNetPersistenceState(store);
  const nowIso = new Date().toISOString();
  statusState.persistence_mode = 'FIRESTORE_REST';
  statusState.firestore_connection_status = 'OPERATOR_TOKEN_VERIFIED';
  statusState.last_commit_at = nowIso;
  statusState.last_successful_persistence = nowIso;
}

export function recordFirestoreWriteFailure(
  store: TrustFabricStore,
  reason: string
): void {
  const statusState = getPhantomNetPersistenceState(store);
  statusState.firestore_connection_status = 'DEGRADED_OR_UNREACHABLE';
  statusState.last_recovery_error = reason;
}

export function snapshotPhantomNetState(
  store: TrustFabricStore
): PhantomNetStoreSnapshot {
  return {
    decoys: structuredClone(store.decoys),
    phantomThreatEvents: structuredClone(store.phantomThreatEvents),
    phantomIncidents: structuredClone(store.phantomIncidents),
    phantomAlerts: structuredClone(store.phantomAlerts),
    phantomRiskScores: structuredClone(store.phantomRiskScores),
    phantomContainmentActions: structuredClone(store.phantomContainmentActions),
    phantomScoringConfig: structuredClone(store.phantomScoringConfig),
    phantomContainmentPolicy: structuredClone(store.phantomContainmentPolicy),
    agents: structuredClone(store.agents),
    credentials: structuredClone(store.credentials),
    auditRecords: structuredClone(store.auditRecords),
    accessRequests: structuredClone(store.accessRequests),
    dataEvents: structuredClone(store.dataEvents),
    ingestReplayRecords: structuredClone(store.ingestReplayRecords),
    ingestNonces: structuredClone(store.ingestNonces),
    ingestExports: structuredClone(store.ingestExports),
    proofLoopRecords: structuredClone(store.proofLoopRecords),
    proofLoopIntegrityIncidents: structuredClone(store.proofLoopIntegrityIncidents),
    proofLoopSequence: store.proofLoopSequence,
    proofLoopLastIntegrityReport: structuredClone(store.proofLoopLastIntegrityReport),
    oracleEvidence: structuredClone(store.oracleEvidence),
    oracleLedger: structuredClone(store.oracleLedger),
    oracleIntegrityIncidents: structuredClone(store.oracleIntegrityIncidents),
    oracleInvestigations: structuredClone(store.oracleInvestigations),
    oracleExports: structuredClone(store.oracleExports),
    oracleLastIntegrityReport: structuredClone(store.oracleLastIntegrityReport),
    oracleLedgerSequence: store.oracleLedgerSequence,
    oracleExportSequence: store.oracleExportSequence,
    demoSandboxSecrets: new Map(store.demoSandboxSecrets),
  };
}

export function restorePhantomNetState(
  store: TrustFabricStore,
  snapshot: PhantomNetStoreSnapshot
): void {
  store.decoys = structuredClone(snapshot.decoys);
  store.phantomThreatEvents = structuredClone(snapshot.phantomThreatEvents);
  store.phantomIncidents = structuredClone(snapshot.phantomIncidents);
  store.phantomAlerts = structuredClone(snapshot.phantomAlerts);
  store.phantomRiskScores = structuredClone(snapshot.phantomRiskScores);
  store.phantomContainmentActions = structuredClone(
    snapshot.phantomContainmentActions
  );
  store.phantomScoringConfig = structuredClone(snapshot.phantomScoringConfig);
  store.phantomContainmentPolicy = structuredClone(
    snapshot.phantomContainmentPolicy
  );
  store.agents = structuredClone(snapshot.agents);
  store.credentials = structuredClone(snapshot.credentials);
  store.auditRecords = structuredClone(snapshot.auditRecords);
  store.accessRequests = structuredClone(snapshot.accessRequests);
  store.dataEvents = structuredClone(snapshot.dataEvents);
  store.ingestReplayRecords = structuredClone(snapshot.ingestReplayRecords);
  store.ingestNonces = structuredClone(snapshot.ingestNonces);
  store.ingestExports = structuredClone(snapshot.ingestExports);
  store.proofLoopRecords = structuredClone(snapshot.proofLoopRecords);
  store.proofLoopIntegrityIncidents = structuredClone(
    snapshot.proofLoopIntegrityIncidents
  );
  store.proofLoopSequence = snapshot.proofLoopSequence;
  store.proofLoopLastIntegrityReport = structuredClone(
    snapshot.proofLoopLastIntegrityReport
  );
  store.oracleEvidence = structuredClone(snapshot.oracleEvidence);
  store.oracleLedger = structuredClone(snapshot.oracleLedger);
  store.oracleIntegrityIncidents = structuredClone(
    snapshot.oracleIntegrityIncidents
  );
  store.oracleInvestigations = structuredClone(snapshot.oracleInvestigations);
  store.oracleExports = structuredClone(snapshot.oracleExports);
  store.oracleLastIntegrityReport = structuredClone(
    snapshot.oracleLastIntegrityReport
  );
  store.oracleLedgerSequence = snapshot.oracleLedgerSequence;
  store.oracleExportSequence = snapshot.oracleExportSequence;
  store.demoSandboxSecrets = new Map(snapshot.demoSandboxSecrets);
}

export function extractFirebaseOperatorToken(
  req: Request,
  allowBearerFallback = true
): string | null {
  const explicitHeader =
    req.header('x-firebase-id-token') || req.header('X-Firebase-Id-Token');
  if (explicitHeader && explicitHeader.trim()) {
    return explicitHeader.trim();
  }
  if (!allowBearerFallback) {
    return null;
  }
  const authHeader = req.header('authorization') || req.header('Authorization');
  if (authHeader && authHeader.toLowerCase().startsWith('bearer ')) {
    const bearer = authHeader.slice(7).trim();
    if (!bearer) return null;
    // Ignore local HMAC admin session tokens; Firebase ID tokens are JWTs or test tokens
    if (verifyAdminSessionToken(bearer) === null) {
      return bearer;
    }
  }
  return null;
}

export function isDurablePersistenceRequired(req: Request): boolean {
  const val =
    req.header('x-require-durable-persistence') ||
    req.header('X-Require-Durable-Persistence');
  return (val || '').trim().toLowerCase() === 'true';
}

// --- Firestore REST v1 Serialization Helpers ---

type FsValue =
  | { nullValue: null }
  | { stringValue: string }
  | { integerValue: string }
  | { doubleValue: number }
  | { booleanValue: boolean }
  | { timestampValue: string }
  | { arrayValue: { values?: FsValue[] } }
  | { mapValue: { fields: Record<string, FsValue> } };

interface FsDocument {
  name?: string;
  fields?: Record<string, FsValue>;
}

function toFsValue(val: unknown): FsValue {
  if (val === null || val === undefined) {
    return { nullValue: null };
  }
  if (typeof val === 'boolean') {
    return { booleanValue: val };
  }
  if (typeof val === 'number') {
    if (Number.isInteger(val)) {
      return { integerValue: String(val) };
    }
    return { doubleValue: Number.isFinite(val) ? val : 0 };
  }
  if (Array.isArray(val)) {
    return {
      arrayValue: {
        values: val.map((item) => toFsValue(item)),
      },
    };
  }
  if (typeof val === 'object') {
    const fields: Record<string, FsValue> = {};
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      if (v !== undefined) {
        fields[k] = toFsValue(v);
      }
    }
    return { mapValue: { fields } };
  }
  return { stringValue: String(val) };
}

function fromFsValue(val: FsValue | undefined): unknown {
  if (!val) return undefined;
  if ('nullValue' in val) return null;
  if ('booleanValue' in val) return val.booleanValue;
  if ('integerValue' in val) return Number(val.integerValue);
  if ('doubleValue' in val) return Number(val.doubleValue);
  if ('timestampValue' in val) return val.timestampValue;
  if ('stringValue' in val) return val.stringValue;
  if ('arrayValue' in val) {
    return (val.arrayValue.values ?? []).map((v) => fromFsValue(v));
  }
  if ('mapValue' in val) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val.mapValue.fields ?? {})) {
      out[k] = fromFsValue(v);
    }
    return out;
  }
  return undefined;
}

function decodeFsDoc(doc: FsDocument): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(doc.fields ?? {})) {
    out[k] = fromFsValue(v);
  }
  return out;
}

function fsDocPath(
  projectId: string,
  databaseId: string,
  collectionPath: string,
  docId: string
): string {
  return `projects/${projectId}/databases/${databaseId}/documents/${collectionPath}/${docId}`;
}

function sanitizeFsDocId(raw: string, fallbackPrefix = 'DOC'): string {
  const cleaned = raw.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 128);
  return cleaned.length > 0 ? cleaned : `${fallbackPrefix}_${Date.now()}`;
}

function hasRecordChanged<T>(beforeItem: T | undefined, afterItem: T): boolean {
  if (!beforeItem) return true;
  return JSON.stringify(beforeItem) !== JSON.stringify(afterItem);
}

export function computePhantomNetMutationBundle(
  store: TrustFabricStore,
  snapshotBefore: PhantomNetStoreSnapshot,
  ownerUid: string,
  firebaseIdToken: string
): PhantomNetMutationBundle {
  const beforeEventIds = new Set(
    snapshotBefore.phantomThreatEvents.map((e) => e.event_id)
  );
  const beforeActionIds = new Set(
    snapshotBefore.phantomContainmentActions.map((a) => a.action_id)
  );
  const beforeAuditIds = new Set(
    snapshotBefore.auditRecords.map((a) => a.id)
  );
  const beforeRequestIds = new Set(
    snapshotBefore.accessRequests.map((r) => r.request_id)
  );
  const beforeDataEventIds = new Set(
    snapshotBefore.dataEvents.map((d) => d.id)
  );
  const beforeProofLoopIds = new Set(
    snapshotBefore.proofLoopRecords.map((r) => r.verification_id)
  );
  const beforeProofLoopIncidentIds = new Set(
    snapshotBefore.proofLoopIntegrityIncidents.map((i) => i.incident_id)
  );
  const beforeOracleEvidenceIds = new Set(
    snapshotBefore.oracleEvidence.map((e) => e.evidence_id)
  );
  const beforeOracleLedgerIds = new Set(
    snapshotBefore.oracleLedger.map((l) => l.ledger_entry_id)
  );
  const beforeOracleIncidentIds = new Set(
    snapshotBefore.oracleIntegrityIncidents.map((i) => i.incident_id)
  );
  const beforeOracleInvIds = new Set(
    snapshotBefore.oracleInvestigations.map((i) => i.investigation_id)
  );
  const beforeOracleExportIds = new Set(
    snapshotBefore.oracleExports.map((x) => x.export_id)
  );

  const beforeDecoys = new Map(
    snapshotBefore.decoys.map((d) => [d.decoy_id, d])
  );
  const beforeIncidents = new Map(
    snapshotBefore.phantomIncidents.map((i) => [i.incident_id, i])
  );
  const beforeAlerts = new Map(
    snapshotBefore.phantomAlerts.map((a) => [a.alert_id, a])
  );
  const beforeRiskScores = new Map(
    snapshotBefore.phantomRiskScores.map((r) => [r.agent_id, r])
  );
  const beforeAgents = new Map(
    snapshotBefore.agents.map((a) => [a.id, a])
  );

  const scoringChanged = hasRecordChanged(
    snapshotBefore.phantomScoringConfig,
    store.phantomScoringConfig
  );
  const policyChanged = hasRecordChanged(
    snapshotBefore.phantomContainmentPolicy,
    store.phantomContainmentPolicy
  );

  return {
    ownerUid,
    firebaseIdToken,
    newThreatEvents: store.phantomThreatEvents.filter(
      (e) => !beforeEventIds.has(e.event_id)
    ),
    newContainmentActions: store.phantomContainmentActions.filter(
      (a) => !beforeActionIds.has(a.action_id)
    ),
    newAuditRecords: store.auditRecords.filter((a) => !beforeAuditIds.has(a.id)),
    newAccessRequests: store.accessRequests.filter(
      (r) => !beforeRequestIds.has(r.request_id)
    ),
    newDataEvents: store.dataEvents.filter((d) => !beforeDataEventIds.has(d.id)),
    newProofLoopRecords: store.proofLoopRecords.filter(
      (r) => !beforeProofLoopIds.has(r.verification_id)
    ),
    newProofLoopIntegrityIncidents: store.proofLoopIntegrityIncidents.filter(
      (i) => !beforeProofLoopIncidentIds.has(i.incident_id)
    ),
    newOracleEvidence: store.oracleEvidence.filter(
      (e) => !beforeOracleEvidenceIds.has(e.evidence_id)
    ),
    newOracleLedgerEntries: store.oracleLedger.filter(
      (l) => !beforeOracleLedgerIds.has(l.ledger_entry_id)
    ),
    newOracleIntegrityIncidents: store.oracleIntegrityIncidents.filter(
      (i) => !beforeOracleIncidentIds.has(i.incident_id)
    ),
    newOracleInvestigations: store.oracleInvestigations.filter(
      (i) => !beforeOracleInvIds.has(i.investigation_id)
    ),
    newOracleExports: store.oracleExports.filter(
      (x) => !beforeOracleExportIds.has(x.export_id)
    ),
    changedDecoys: store.decoys.filter((d) =>
      hasRecordChanged(beforeDecoys.get(d.decoy_id), d)
    ),
    changedIncidents: store.phantomIncidents.filter((i) =>
      hasRecordChanged(beforeIncidents.get(i.incident_id), i)
    ),
    changedAlerts: store.phantomAlerts.filter((a) =>
      hasRecordChanged(beforeAlerts.get(a.alert_id), a)
    ),
    changedRiskScores: store.phantomRiskScores.filter((r) =>
      hasRecordChanged(beforeRiskScores.get(r.agent_id), r)
    ),
    changedAgents: store.agents.filter((a) =>
      hasRecordChanged(beforeAgents.get(a.id), a)
    ),
    scoringConfig:
      scoringChanged || policyChanged ? structuredClone(store.phantomScoringConfig) : null,
    containmentPolicy:
      scoringChanged || policyChanged ? structuredClone(store.phantomContainmentPolicy) : null,
  };
}

function bundleHasWrites(bundle: PhantomNetMutationBundle): boolean {
  return (
    bundle.newThreatEvents.length > 0 ||
    bundle.newContainmentActions.length > 0 ||
    bundle.newAuditRecords.length > 0 ||
    bundle.newAccessRequests.length > 0 ||
    bundle.newDataEvents.length > 0 ||
    bundle.newProofLoopRecords.length > 0 ||
    bundle.newProofLoopIntegrityIncidents.length > 0 ||
    bundle.newOracleEvidence.length > 0 ||
    bundle.newOracleLedgerEntries.length > 0 ||
    bundle.newOracleIntegrityIncidents.length > 0 ||
    bundle.newOracleInvestigations.length > 0 ||
    bundle.newOracleExports.length > 0 ||
    bundle.changedDecoys.length > 0 ||
    bundle.changedIncidents.length > 0 ||
    bundle.changedAlerts.length > 0 ||
    bundle.changedRiskScores.length > 0 ||
    bundle.changedAgents.length > 0 ||
    bundle.scoringConfig !== null ||
    bundle.containmentPolicy !== null
  );
}

const defaultFirestoreRestTransport: PhantomNetRestTransport = {
  async commitMutationBundle(bundle: PhantomNetMutationBundle): Promise<void> {
    if (!bundleHasWrites(bundle)) return;

    const cfg = getConfig();
    const baseUrl = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
      cfg.firebaseProjectId
    )}/databases/${encodeURIComponent(cfg.firestoreDatabaseId)}/documents`;

    const headers = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${bundle.firebaseIdToken}`,
    };

    const beginRes = await safeOutboundFetch(
      `${baseUrl}:beginTransaction`,
      {
        method: 'POST',
        headers,
        body: JSON.stringify({ options: { readWrite: {} } }),
      },
      { timeoutMs: 6000, expectJsonContentType: true }
    );
    if (!beginRes.ok) {
      throw new Error(`Firestore beginTransaction failed (${beginRes.status}).`);
    }
    const { transaction } = (await beginRes.json()) as { transaction?: string };
    if (!transaction) {
      throw new Error('Firestore beginTransaction returned no transaction token.');
    }

    // Batch-get mutable targets inside the read-write transaction to preserve immutable ownerUid/created_at on updates
    const mutableNames: string[] = [];
    for (const d of bundle.changedDecoys) {
      mutableNames.push(
        fsDocPath(
          cfg.firebaseProjectId,
          cfg.firestoreDatabaseId,
          'phantomnet_decoys',
          sanitizeFsDocId(d.decoy_id, 'DCY')
        )
      );
    }
    for (const inc of bundle.changedIncidents) {
      mutableNames.push(
        fsDocPath(
          cfg.firebaseProjectId,
          cfg.firestoreDatabaseId,
          'phantomnet_incidents',
          sanitizeFsDocId(inc.incident_id, 'INC')
        )
      );
    }
    for (const al of bundle.changedAlerts) {
      mutableNames.push(
        fsDocPath(
          cfg.firebaseProjectId,
          cfg.firestoreDatabaseId,
          'phantomnet_alerts',
          sanitizeFsDocId(al.alert_id, 'ALT')
        )
      );
    }
    for (const rs of bundle.changedRiskScores) {
      mutableNames.push(
        fsDocPath(
          cfg.firebaseProjectId,
          cfg.firestoreDatabaseId,
          'phantomnet_risk_scores',
          sanitizeFsDocId(rs.agent_id, 'AGT')
        )
      );
    }
    for (const ag of bundle.changedAgents) {
      mutableNames.push(
        fsDocPath(
          cfg.firebaseProjectId,
          cfg.firestoreDatabaseId,
          'agents',
          sanitizeFsDocId(ag.id, 'AGT')
        )
      );
    }
    if (bundle.scoringConfig) {
      mutableNames.push(
        fsDocPath(
          cfg.firebaseProjectId,
          cfg.firestoreDatabaseId,
          'phantomnet_scoring_config',
          sanitizeFsDocId(bundle.scoringConfig.config_id || 'default', 'CFG')
        )
      );
    }

    const existingDocs = new Map<string, FsDocument>();
    if (mutableNames.length > 0) {
      const batchRes = await safeOutboundFetch(
        `${baseUrl}:batchGet`,
        {
          method: 'POST',
          headers,
          body: JSON.stringify({
            documents: mutableNames,
            transaction,
          }),
        },
        { timeoutMs: 6000, expectJsonContentType: true }
      );
      if (!batchRes.ok) {
        throw new Error(`Firestore batchGet failed (${batchRes.status}).`);
      }
      const batchRows = (await batchRes.json()) as Array<{ found?: FsDocument }>;
      for (const row of batchRows) {
        if (row.found?.name) {
          existingDocs.set(row.found.name, row.found);
        }
      }
    }

    const writes: Array<Record<string, unknown>> = [];

    // 1. Mutable: Decoys
    for (const decoy of bundle.changedDecoys) {
      const decoyId = sanitizeFsDocId(decoy.decoy_id, 'DCY');
      const name = fsDocPath(
        cfg.firebaseProjectId,
        cfg.firestoreDatabaseId,
        'phantomnet_decoys',
        decoyId
      );
      const ex = existingDocs.get(name);
      if (!ex) {
        writes.push({
          update: {
            name,
            fields: {
              decoy_id: toFsValue(decoyId),
              decoy_name: toFsValue(decoy.decoy_name.slice(0, 160)),
              decoy_type: toFsValue(decoy.decoy_type),
              resource_code: toFsValue(decoy.resource_code.toUpperCase().slice(0, 80)),
              classification: toFsValue(decoy.classification),
              description: toFsValue(decoy.description.slice(0, 500)),
              status: toFsValue(decoy.status),
              visibility_scope: toFsValue(decoy.visibility_scope.slice(0, 120)),
              detection_rule_id: toFsValue(decoy.detection_rule_id.slice(0, 64)),
              created_by: toFsValue(decoy.created_by.slice(0, 128)),
              ownerUid: toFsValue(bundle.ownerUid),
            },
          },
          currentDocument: { exists: false },
          updateTransforms: [
            { fieldPath: 'created_at', setToServerValue: 'REQUEST_TIME' },
            { fieldPath: 'updated_at', setToServerValue: 'REQUEST_TIME' },
          ],
        });
      } else {
        const ef = ex.fields ?? {};
        writes.push({
          update: {
            name,
            fields: {
              decoy_id: ef.decoy_id ?? toFsValue(decoyId),
              decoy_name: toFsValue(decoy.decoy_name.slice(0, 160)),
              decoy_type: toFsValue(decoy.decoy_type),
              resource_code:
                ef.resource_code ??
                toFsValue(decoy.resource_code.toUpperCase().slice(0, 80)),
              classification: toFsValue(decoy.classification),
              description: toFsValue(decoy.description.slice(0, 500)),
              status: toFsValue(decoy.status),
              visibility_scope: toFsValue(decoy.visibility_scope.slice(0, 120)),
              detection_rule_id: toFsValue(decoy.detection_rule_id.slice(0, 64)),
              created_by: ef.created_by ?? toFsValue(decoy.created_by.slice(0, 128)),
              ownerUid: ef.ownerUid ?? toFsValue(bundle.ownerUid),
              ...(ef.created_at ? { created_at: ef.created_at } : {}),
            },
          },
          currentDocument: { exists: true },
          updateTransforms: [
            { fieldPath: 'updated_at', setToServerValue: 'REQUEST_TIME' },
          ],
        });
      }
    }

    // 2. Append-only immutable Threat Events
    for (const evt of bundle.newThreatEvents) {
      const eventId = sanitizeFsDocId(evt.event_id, 'PNT');
      const name = fsDocPath(
        cfg.firebaseProjectId,
        cfg.firestoreDatabaseId,
        'phantomnet_threat_events',
        eventId
      );
      writes.push({
        update: {
          name,
          fields: {
            event_id: toFsValue(eventId),
            source_event_id: toFsValue(evt.source_event_id.slice(0, 128)),
            request_id: toFsValue((evt.request_id || '').slice(0, 80)),
            agent_id: toFsValue(evt.agent_id.slice(0, 64)),
            signal_type: toFsValue(evt.signal_type.slice(0, 64)),
            source_module: toFsValue(evt.source_module),
            resource_code: toFsValue((evt.resource_code || '').slice(0, 80)),
            raw_severity: toFsValue(evt.raw_severity),
            base_weight: toFsValue(
              Math.max(0, Math.min(100, Math.round(evt.base_weight)))
            ),
            title: toFsValue(evt.title.slice(0, 160)),
            description: toFsValue(
              (evt.description || 'PHANTOMNET signal').slice(0, 500)
            ),
            is_demo_data: toFsValue(Boolean(evt.is_demo_data)),
            ownerUid: toFsValue(bundle.ownerUid),
          },
        },
        currentDocument: { exists: false },
        updateTransforms: [
          { fieldPath: 'created_at', setToServerValue: 'REQUEST_TIME' },
        ],
      });
    }

    // 3. Correlated Incidents
    for (const inc of bundle.changedIncidents) {
      const incidentId = sanitizeFsDocId(inc.incident_id, 'INC');
      const name = fsDocPath(
        cfg.firebaseProjectId,
        cfg.firestoreDatabaseId,
        'phantomnet_incidents',
        incidentId
      );
      const boundedEvents = inc.related_event_ids
        .map((id) => sanitizeFsDocId(id, 'PNT').slice(0, 64))
        .filter(Boolean)
        .slice(-50);
      const boundedRequests = inc.related_request_ids
        .map((id) => id.trim().slice(0, 80))
        .filter((s) => s.length >= 1)
        .slice(-50);
      const ex = existingDocs.get(name);
      if (!ex) {
        writes.push({
          update: {
            name,
            fields: {
              incident_id: toFsValue(incidentId),
              agent_id: toFsValue(inc.agent_id.slice(0, 64)),
              incident_type: toFsValue(inc.incident_type.slice(0, 64)),
              title: toFsValue(inc.title.slice(0, 160)),
              description: toFsValue(
                (inc.description || 'Correlated PHANTOMNET incident').slice(0, 600)
              ),
              severity: toFsValue(inc.severity),
              threat_score: toFsValue(
                Math.max(0, Math.min(100, Math.round(inc.threat_score)))
              ),
              related_event_ids: toFsValue(boundedEvents),
              related_request_ids: toFsValue(boundedRequests),
              status: toFsValue(inc.status),
              containment_status: toFsValue(inc.containment_status),
              assigned_to: toFsValue((inc.assigned_to || '').slice(0, 128)),
              resolution_notes: toFsValue((inc.resolution_notes || '').slice(0, 600)),
              is_demo_data: toFsValue(Boolean(inc.is_demo_data)),
              ownerUid: toFsValue(bundle.ownerUid),
            },
          },
          currentDocument: { exists: false },
          updateTransforms: [
            { fieldPath: 'created_at', setToServerValue: 'REQUEST_TIME' },
            { fieldPath: 'updated_at', setToServerValue: 'REQUEST_TIME' },
          ],
        });
      } else {
        const ef = ex.fields ?? {};
        writes.push({
          update: {
            name,
            fields: {
              incident_id: ef.incident_id ?? toFsValue(incidentId),
              agent_id: ef.agent_id ?? toFsValue(inc.agent_id.slice(0, 64)),
              incident_type: ef.incident_type ?? toFsValue(inc.incident_type.slice(0, 64)),
              title: ef.title ?? toFsValue(inc.title.slice(0, 160)),
              description: toFsValue(
                (inc.description || 'Correlated PHANTOMNET incident').slice(0, 600)
              ),
              severity: toFsValue(inc.severity),
              threat_score: toFsValue(
                Math.max(0, Math.min(100, Math.round(inc.threat_score)))
              ),
              related_event_ids: toFsValue(boundedEvents),
              related_request_ids: toFsValue(boundedRequests),
              status: toFsValue(inc.status),
              containment_status: toFsValue(inc.containment_status),
              assigned_to: toFsValue((inc.assigned_to || '').slice(0, 128)),
              resolution_notes: toFsValue((inc.resolution_notes || '').slice(0, 600)),
              is_demo_data: ef.is_demo_data ?? toFsValue(Boolean(inc.is_demo_data)),
              ownerUid: ef.ownerUid ?? toFsValue(bundle.ownerUid),
              ...(ef.created_at ? { created_at: ef.created_at } : {}),
            },
          },
          currentDocument: { exists: true },
          updateTransforms: [
            { fieldPath: 'updated_at', setToServerValue: 'REQUEST_TIME' },
          ],
        });
      }
    }

    // 4. Alerts (create or acknowledge false -> true)
    for (const al of bundle.changedAlerts) {
      const alertId = sanitizeFsDocId(al.alert_id, 'ALT');
      const name = fsDocPath(
        cfg.firebaseProjectId,
        cfg.firestoreDatabaseId,
        'phantomnet_alerts',
        alertId
      );
      const ex = existingDocs.get(name);
      if (!ex) {
        writes.push({
          update: {
            name,
            fields: {
              alert_id: toFsValue(alertId),
              incident_id: toFsValue((al.incident_id || '').slice(0, 64)),
              agent_id: toFsValue(al.agent_id.slice(0, 64)),
              severity: toFsValue(al.severity),
              alert_type: toFsValue(al.alert_type),
              message: toFsValue(al.message.slice(0, 500)),
              acknowledged: toFsValue(Boolean(al.acknowledged)),
              acknowledged_by: toFsValue((al.acknowledged_by || '').slice(0, 128)),
              ownerUid: toFsValue(bundle.ownerUid),
            },
          },
          currentDocument: { exists: false },
          updateTransforms: [
            { fieldPath: 'created_at', setToServerValue: 'REQUEST_TIME' },
            { fieldPath: 'updated_at', setToServerValue: 'REQUEST_TIME' },
          ],
        });
      } else {
        const ef = ex.fields ?? {};
        const wasAck =
          ef.acknowledged && 'booleanValue' in ef.acknowledged
            ? ef.acknowledged.booleanValue
            : false;
        if (!wasAck && al.acknowledged) {
          writes.push({
            update: {
              name,
              fields: {
                alert_id: ef.alert_id ?? toFsValue(alertId),
                incident_id: ef.incident_id ?? toFsValue((al.incident_id || '').slice(0, 64)),
                agent_id: ef.agent_id ?? toFsValue(al.agent_id.slice(0, 64)),
                severity: ef.severity ?? toFsValue(al.severity),
                alert_type: ef.alert_type ?? toFsValue(al.alert_type),
                message: ef.message ?? toFsValue(al.message.slice(0, 500)),
                acknowledged: toFsValue(true),
                acknowledged_by: toFsValue(
                  (al.acknowledged_by || 'admin').slice(0, 128)
                ),
                ownerUid: ef.ownerUid ?? toFsValue(bundle.ownerUid),
                ...(ef.created_at ? { created_at: ef.created_at } : {}),
              },
            },
            currentDocument: { exists: true },
            updateTransforms: [
              { fieldPath: 'updated_at', setToServerValue: 'REQUEST_TIME' },
            ],
          });
        }
      }
    }

    // 5. Risk Scores
    for (const rs of bundle.changedRiskScores) {
      const agentId = sanitizeFsDocId(rs.agent_id, 'AGT');
      const name = fsDocPath(
        cfg.firebaseProjectId,
        cfg.firestoreDatabaseId,
        'phantomnet_risk_scores',
        agentId
      );
      const ex = existingDocs.get(name);
      const explanation = (
        rs.explanation || 'Deterministic PHANTOMNET risk evaluation.'
      ).slice(0, 500);
      const windowMinutes = Math.max(
        5,
        Math.min(1440, Math.round(rs.window_minutes || 60))
      );
      if (!ex) {
        writes.push({
          update: {
            name,
            fields: {
              agent_id: toFsValue(agentId),
              score: toFsValue(Math.max(0, Math.min(100, Math.round(rs.score)))),
              severity: toFsValue(rs.severity),
              critical_floor_locked: toFsValue(Boolean(rs.critical_floor_locked)),
              explanation: toFsValue(explanation),
              window_minutes: toFsValue(windowMinutes),
              ownerUid: toFsValue(bundle.ownerUid),
            },
          },
          currentDocument: { exists: false },
          updateTransforms: [
            { fieldPath: 'calculated_at', setToServerValue: 'REQUEST_TIME' },
            { fieldPath: 'created_at', setToServerValue: 'REQUEST_TIME' },
            { fieldPath: 'updated_at', setToServerValue: 'REQUEST_TIME' },
          ],
        });
      } else {
        const ef = ex.fields ?? {};
        writes.push({
          update: {
            name,
            fields: {
              agent_id: ef.agent_id ?? toFsValue(agentId),
              score: toFsValue(Math.max(0, Math.min(100, Math.round(rs.score)))),
              severity: toFsValue(rs.severity),
              critical_floor_locked: toFsValue(Boolean(rs.critical_floor_locked)),
              explanation: toFsValue(explanation),
              window_minutes: toFsValue(windowMinutes),
              ownerUid: ef.ownerUid ?? toFsValue(bundle.ownerUid),
              ...(ef.created_at ? { created_at: ef.created_at } : {}),
            },
          },
          currentDocument: { exists: true },
          updateTransforms: [
            { fieldPath: 'calculated_at', setToServerValue: 'REQUEST_TIME' },
            { fieldPath: 'updated_at', setToServerValue: 'REQUEST_TIME' },
          ],
        });
      }
    }

    // 6. Append-only immutable Containment Actions
    for (const act of bundle.newContainmentActions) {
      const actionId = sanitizeFsDocId(act.action_id, 'CNT');
      const incidentId = sanitizeFsDocId(act.incident_id, 'INC');
      const name = fsDocPath(
        cfg.firebaseProjectId,
        cfg.firestoreDatabaseId,
        'phantomnet_containment_actions',
        actionId
      );
      writes.push({
        update: {
          name,
          fields: {
            action_id: toFsValue(actionId),
            incident_id: toFsValue(incidentId),
            agent_id: toFsValue(act.agent_id.slice(0, 64)),
            action_type: toFsValue(act.action_type),
            mode: toFsValue(act.mode),
            reason: toFsValue(act.reason.slice(0, 500)),
            resulting_agent_status: toFsValue(act.resulting_agent_status),
            executed_by: toFsValue((act.executed_by || 'admin').slice(0, 128)),
            ownerUid: toFsValue(bundle.ownerUid),
          },
        },
        currentDocument: { exists: false },
        updateTransforms: [
          { fieldPath: 'created_at', setToServerValue: 'REQUEST_TIME' },
        ],
      });
    }

    // 7. Scoring & Containment Policy Config
    if (bundle.scoringConfig) {
      const sc = bundle.scoringConfig;
      const cp = bundle.containmentPolicy;
      const configId = sanitizeFsDocId(sc.config_id || 'default', 'CFG');
      const name = fsDocPath(
        cfg.firebaseProjectId,
        cfg.firestoreDatabaseId,
        'phantomnet_scoring_config',
        configId
      );
      const ex = existingDocs.get(name);
      const baseFields: Record<string, FsValue> = {
        config_id: toFsValue(configId),
        window_minutes: toFsValue(
          Math.max(5, Math.min(1440, Math.round(sc.window_minutes)))
        ),
        decay_half_life_minutes: toFsValue(
          Math.max(5, Math.min(1440, Math.round(sc.decay_half_life_minutes)))
        ),
        frequency_threshold_per_minute: toFsValue(
          Math.max(2, Math.min(500, Math.round(sc.frequency_threshold_per_minute)))
        ),
        auto_contain_on_decoy: toFsValue(Boolean(cp?.auto_contain_on_decoy ?? false)),
        auto_contain_on_bypass: toFsValue(Boolean(cp?.auto_contain_on_bypass ?? false)),
        auto_contain_critical_threshold: toFsValue(
          cp?.auto_contain_critical_threshold ?? null
        ),
        default_containment_duration_minutes: toFsValue(
          cp?.default_containment_duration_minutes ?? null
        ),
        per_signal_caps: toFsValue(sc.per_signal_caps),
        weights: toFsValue(sc.weights),
        updated_by: toFsValue((sc.updated_by || cp?.updated_by || 'admin').slice(0, 128)),
        ownerUid: ex?.fields?.ownerUid ?? toFsValue(bundle.ownerUid),
      };
      if (!ex) {
        writes.push({
          update: { name, fields: baseFields },
          currentDocument: { exists: false },
          updateTransforms: [
            { fieldPath: 'created_at', setToServerValue: 'REQUEST_TIME' },
            { fieldPath: 'updated_at', setToServerValue: 'REQUEST_TIME' },
          ],
        });
      } else {
        if (ex.fields?.created_at) {
          baseFields.created_at = ex.fields.created_at;
        }
        writes.push({
          update: { name, fields: baseFields },
          currentDocument: { exists: true },
          updateTransforms: [
            { fieldPath: 'updated_at', setToServerValue: 'REQUEST_TIME' },
          ],
        });
      }
    }

    // 8. Changed Agents (from containment / release)
    for (const ag of bundle.changedAgents) {
      const agId = sanitizeFsDocId(ag.id, 'AGT');
      const name = fsDocPath(
        cfg.firebaseProjectId,
        cfg.firestoreDatabaseId,
        'agents',
        agId
      );
      const ex = existingDocs.get(name);
      if (!ex) {
        writes.push({
          update: {
            name,
            fields: {
              id: toFsValue(agId),
              name: toFsValue(ag.name.slice(0, 120)),
              agent_type: toFsValue(ag.agent_type.slice(0, 80)),
              role: toFsValue(ag.role),
              description: toFsValue((ag.description || '').slice(0, 500)),
              status: toFsValue(ag.status),
              model_name: toFsValue(ag.model_name.slice(0, 100)),
              did: toFsValue(ag.did.slice(0, 128)),
              delegator: toFsValue(ag.delegator.slice(0, 160)),
              delegation_depth: toFsValue(
                Math.max(0, Math.min(10, Math.round(ag.delegation_depth)))
              ),
              trust_score: toFsValue(
                Math.max(0, Math.min(100, Math.round(ag.trust_score)))
              ),
              anomaly_drift: toFsValue(
                Math.max(0, Math.min(1, Number(ag.anomaly_drift)))
              ),
              is_demo_seeded: toFsValue(Boolean(ag.is_demo_seeded)),
              ownerUid: toFsValue(bundle.ownerUid),
            },
          },
          currentDocument: { exists: false },
          updateTransforms: [
            { fieldPath: 'createdAt', setToServerValue: 'REQUEST_TIME' },
            { fieldPath: 'updatedAt', setToServerValue: 'REQUEST_TIME' },
          ],
        });
      } else {
        const ef = ex.fields ?? {};
        writes.push({
          update: {
            name,
            fields: {
              id: ef.id ?? toFsValue(agId),
              name: toFsValue(ag.name.slice(0, 120)),
              agent_type: ef.agent_type ?? toFsValue(ag.agent_type.slice(0, 80)),
              role: toFsValue(ag.role),
              description: toFsValue((ag.description || '').slice(0, 500)),
              status: toFsValue(ag.status),
              model_name: ef.model_name ?? toFsValue(ag.model_name.slice(0, 100)),
              did: ef.did ?? toFsValue(ag.did.slice(0, 128)),
              delegator: toFsValue(ag.delegator.slice(0, 160)),
              delegation_depth: toFsValue(
                Math.max(0, Math.min(10, Math.round(ag.delegation_depth)))
              ),
              trust_score: toFsValue(
                Math.max(0, Math.min(100, Math.round(ag.trust_score)))
              ),
              anomaly_drift: toFsValue(
                Math.max(0, Math.min(1, Number(ag.anomaly_drift)))
              ),
              is_demo_seeded:
                ef.is_demo_seeded ?? toFsValue(Boolean(ag.is_demo_seeded)),
              ownerUid: ef.ownerUid ?? toFsValue(bundle.ownerUid),
              ...(ef.createdAt ? { createdAt: ef.createdAt } : {}),
            },
          },
          currentDocument: { exists: true },
          updateTransforms: [
            { fieldPath: 'updatedAt', setToServerValue: 'REQUEST_TIME' },
          ],
        });
      }
    }

    // 9. Append-only Access Requests
    for (const ar of bundle.newAccessRequests) {
      const reqId = sanitizeFsDocId(ar.request_id, 'REQ');
      const name = fsDocPath(
        cfg.firebaseProjectId,
        cfg.firestoreDatabaseId,
        'access_requests',
        reqId
      );
      writes.push({
        update: {
          name,
          fields: {
            request_id: toFsValue(reqId),
            claimed_agent_id: toFsValue(ar.claimed_agent_id.slice(0, 64)),
            authenticated_agent_id: toFsValue(
              (ar.authenticated_agent_id ?? '').slice(0, 64)
            ),
            resource_code: toFsValue(ar.resource_code.slice(0, 80)),
            action: toFsValue(ar.action),
            purpose: toFsValue((ar.purpose || 'Gateway security evaluation').slice(0, 500)),
            destination: toFsValue((ar.destination ?? '').slice(0, 160)),
            decision: toFsValue(ar.decision),
            reason: toFsValue(ar.reason.slice(0, 500)),
            risk_level: toFsValue(ar.risk_level),
            ownerUid: toFsValue(bundle.ownerUid),
          },
        },
        currentDocument: { exists: false },
        updateTransforms: [
          { fieldPath: 'createdAt', setToServerValue: 'REQUEST_TIME' },
        ],
      });
    }

    // 10. Append-only Data Events
    for (const de of bundle.newDataEvents) {
      const evId = sanitizeFsDocId(de.id, 'DEV');
      const name = fsDocPath(
        cfg.firebaseProjectId,
        cfg.firestoreDatabaseId,
        'data_events',
        evId
      );
      writes.push({
        update: {
          name,
          fields: {
            id: toFsValue(evId),
            request_id: toFsValue(sanitizeFsDocId(de.request_id, 'REQ').slice(0, 80)),
            agent_id: toFsValue((de.agent_id ?? '').slice(0, 64)),
            agent_name: toFsValue(de.agent_name.slice(0, 120)),
            source_resource: toFsValue(de.source_resource.slice(0, 80)),
            destination: toFsValue((de.destination ?? '').slice(0, 160)),
            action: toFsValue(de.action.slice(0, 16)),
            classification: toFsValue(de.classification.slice(0, 16)),
            policy_result: toFsValue(de.policy_result.slice(0, 80)),
            decision: toFsValue(de.decision),
            risk_signal: toFsValue((de.risk_signal ?? '').slice(0, 255)),
            interrupted: toFsValue(Boolean(de.interrupted)),
            ownerUid: toFsValue(bundle.ownerUid),
          },
        },
        currentDocument: { exists: false },
        updateTransforms: [
          { fieldPath: 'createdAt', setToServerValue: 'REQUEST_TIME' },
        ],
      });
    }

    // 11. Append-only Audit Records
    for (const rec of bundle.newAuditRecords) {
      const recId = sanitizeFsDocId(rec.id, 'EV');
      const name = fsDocPath(
        cfg.firebaseProjectId,
        cfg.firestoreDatabaseId,
        'audit_records',
        recId
      );
      writes.push({
        update: {
          name,
          fields: {
            id: toFsValue(recId),
            request_id: toFsValue((rec.request_id ?? '').slice(0, 80)),
            event_type: toFsValue(rec.event_type.slice(0, 160)),
            agent_id: toFsValue(rec.agent_id.slice(0, 64)),
            agent_name: toFsValue(rec.agent_name.slice(0, 120)),
            resource_name: toFsValue(rec.resource_name.slice(0, 160)),
            decision: toFsValue(rec.decision),
            severity: toFsValue(rec.severity),
            policy_id: toFsValue(rec.policy_id.slice(0, 64)),
            summary: toFsValue(rec.summary.slice(0, 500)),
            payload: toFsValue(rec.payload ?? {}),
            sha256_hash: toFsValue(rec.sha256_hash),
            prev_hash: toFsValue(rec.prev_hash),
            ownerUid: toFsValue(bundle.ownerUid),
          },
        },
        currentDocument: { exists: false },
        updateTransforms: [
          { fieldPath: 'createdAt', setToServerValue: 'REQUEST_TIME' },
        ],
      });
    }

    // 12. Append-only PROOFLOOP Verification Records
    for (const pl of bundle.newProofLoopRecords) {
      const verId = sanitizeFsDocId(pl.verification_id, 'PLV');
      const name = fsDocPath(
        cfg.firebaseProjectId,
        cfg.firestoreDatabaseId,
        'proofloop_verifications',
        verId
      );
      writes.push({
        update: {
          name,
          fields: {
            verification_id: toFsValue(verId),
            request_id: toFsValue(pl.request_id.slice(0, 80)),
            agent_id: toFsValue(pl.agent_id.slice(0, 64)),
            resource_id: toFsValue(pl.resource_id.slice(0, 80)),
            action: toFsValue(pl.action.slice(0, 32)),
            original_gateway_decision: toFsValue(pl.original_gateway_decision),
            verification_status: toFsValue(pl.verification_status),
            verification_timestamp: toFsValue(pl.verification_timestamp.slice(0, 64)),
            identity_verification: toFsValue(pl.identity_verification),
            credential_verification: toFsValue(pl.credential_verification),
            authorization_verification: toFsValue(pl.authorization_verification),
            data_security_verification: toFsValue(pl.data_security_verification),
            threat_verification: toFsValue(pl.threat_verification),
            decision_consistency: toFsValue(pl.decision_consistency),
            audit_integrity_verification: toFsValue(pl.audit_integrity_verification),
            failed_checks: toFsValue(pl.failed_checks.slice(0, 50)),
            incomplete_checks: toFsValue(pl.incomplete_checks.slice(0, 50)),
            evidence_references: toFsValue(pl.evidence_references),
            evidence_digest: toFsValue(pl.evidence_digest),
            previous_evidence_digest: toFsValue(pl.previous_evidence_digest),
            verification_engine_version: toFsValue(
              pl.verification_engine_version.slice(0, 32)
            ),
            is_demo_data: toFsValue(Boolean(pl.is_demo_data)),
            source_channel: toFsValue(pl.source_channel),
            ownerUid: toFsValue(bundle.ownerUid),
          },
        },
        currentDocument: { exists: false },
        updateTransforms: [
          { fieldPath: 'created_at', setToServerValue: 'REQUEST_TIME' },
        ],
      });
    }

    // 13. Append-only PROOFLOOP Integrity Incidents
    for (const inc of bundle.newProofLoopIntegrityIncidents) {
      const incId = sanitizeFsDocId(inc.incident_id, 'PLI');
      const name = fsDocPath(
        cfg.firebaseProjectId,
        cfg.firestoreDatabaseId,
        'proofloop_integrity_incidents',
        incId
      );
      writes.push({
        update: {
          name,
          fields: {
            incident_id: toFsValue(incId),
            detected_at: toFsValue(inc.detected_at.slice(0, 64)),
            failure_type: toFsValue(inc.failure_type),
            verification_id: toFsValue(inc.verification_id),
            request_id: toFsValue(inc.request_id),
            expected_digest: toFsValue(inc.expected_digest),
            actual_digest: toFsValue(inc.actual_digest),
            detail: toFsValue(inc.detail.slice(0, 500)),
            severity: toFsValue(inc.severity),
            chain_position: toFsValue(inc.chain_position),
            ownerUid: toFsValue(bundle.ownerUid),
          },
        },
        currentDocument: { exists: false },
        updateTransforms: [
          { fieldPath: 'created_at', setToServerValue: 'REQUEST_TIME' },
        ],
      });
    }

    // 14. Append-only ORACLE ZERO Evidence Records
    for (const ev of bundle.newOracleEvidence) {
      const evId = sanitizeFsDocId(ev.evidence_id, 'OEV');
      const name = fsDocPath(
        cfg.firebaseProjectId,
        cfg.firestoreDatabaseId,
        'oracle_evidence',
        evId
      );
      writes.push({
        update: {
          name,
          fields: {
            evidence_id: toFsValue(evId),
            evidence_type: toFsValue(ev.evidence_type),
            source_module: toFsValue(ev.source_module),
            source_record_id: toFsValue(ev.source_record_id.slice(0, 80)),
            request_id: toFsValue(ev.request_id ? ev.request_id.slice(0, 80) : null),
            agent_id: toFsValue(ev.agent_id ? ev.agent_id.slice(0, 64) : null),
            resource_id: toFsValue(ev.resource_id ? ev.resource_id.slice(0, 80) : null),
            event_timestamp: toFsValue(ev.event_timestamp.slice(0, 64)),
            recorded_timestamp: toFsValue(ev.recorded_timestamp.slice(0, 64)),
            evidence_status: toFsValue(ev.evidence_status),
            provenance_category: toFsValue(ev.provenance_category),
            provenance_reference: toFsValue(ev.provenance_reference.slice(0, 160)),
            source_digest: toFsValue(ev.source_digest),
            evidence_digest: toFsValue(ev.evidence_digest),
            previous_evidence_digest: toFsValue(ev.previous_evidence_digest),
            integrity_status: toFsValue(ev.integrity_status),
            persistence_scope: toFsValue('OPERATOR_FIRESTORE_REST'),
            retention_classification: toFsValue(ev.retention_classification),
            decision: toFsValue(ev.decision),
            severity: toFsValue(ev.severity),
            proofloop_verification_id: toFsValue(ev.proofloop_verification_id),
            proofloop_status: toFsValue(ev.proofloop_status),
            audit_record_id: toFsValue(ev.audit_record_id),
            incident_id: toFsValue(ev.incident_id),
            summary: toFsValue(ev.summary.slice(0, 500)),
            metadata: toFsValue(ev.metadata),
            is_synthetic_demo: toFsValue(ev.is_synthetic_demo),
            ownerUid: toFsValue(bundle.ownerUid),
          },
        },
        currentDocument: { exists: false },
        updateTransforms: [
          { fieldPath: 'created_at', setToServerValue: 'REQUEST_TIME' },
        ],
      });
    }

    // 15. Append-only ORACLE ZERO Cryptographic Ledger Entries
    for (const le of bundle.newOracleLedgerEntries) {
      const entryId = sanitizeFsDocId(le.ledger_entry_id, 'OLG');
      const name = fsDocPath(
        cfg.firebaseProjectId,
        cfg.firestoreDatabaseId,
        'oracle_ledger_entries',
        entryId
      );
      writes.push({
        update: {
          name,
          fields: {
            ledger_entry_id: toFsValue(entryId),
            sequence_number: toFsValue(le.sequence_number),
            evidence_id: toFsValue(le.evidence_id),
            event_type: toFsValue(le.event_type.slice(0, 120)),
            source_module: toFsValue(le.source_module),
            event_timestamp: toFsValue(le.event_timestamp.slice(0, 64)),
            recorded_timestamp: toFsValue(le.recorded_timestamp.slice(0, 64)),
            actor_reference: toFsValue(le.actor_reference.slice(0, 128)),
            request_reference: toFsValue(
              le.request_reference ? le.request_reference.slice(0, 80) : null
            ),
            evidence_digest: toFsValue(le.evidence_digest),
            previous_ledger_hash: toFsValue(le.previous_ledger_hash),
            current_ledger_hash: toFsValue(le.current_ledger_hash),
            ledger_version: toFsValue(le.ledger_version.slice(0, 40)),
            persistence_scope: toFsValue('OPERATOR_FIRESTORE_REST'),
            is_synthetic_demo: toFsValue(le.is_synthetic_demo),
            ownerUid: toFsValue(bundle.ownerUid),
          },
        },
        currentDocument: { exists: false },
        updateTransforms: [
          { fieldPath: 'created_at', setToServerValue: 'REQUEST_TIME' },
        ],
      });
    }

    // 16. Append-only ORACLE ZERO Integrity Incidents
    for (const oinc of bundle.newOracleIntegrityIncidents) {
      const incId = sanitizeFsDocId(oinc.incident_id, 'OINC');
      const name = fsDocPath(
        cfg.firebaseProjectId,
        cfg.firestoreDatabaseId,
        'oracle_integrity_incidents',
        incId
      );
      writes.push({
        update: {
          name,
          fields: {
            incident_id: toFsValue(incId),
            detected_at: toFsValue(oinc.detected_at.slice(0, 64)),
            failure_type: toFsValue(oinc.failure_type),
            severity: toFsValue(oinc.severity),
            evidence_id: toFsValue(oinc.evidence_id),
            ledger_entry_id: toFsValue(oinc.ledger_entry_id),
            sequence_number: toFsValue(oinc.sequence_number),
            expected_hash: toFsValue(oinc.expected_hash),
            actual_hash: toFsValue(oinc.actual_hash),
            detail: toFsValue(oinc.detail.slice(0, 500)),
            persistence_scope: toFsValue('OPERATOR_FIRESTORE_REST'),
            ownerUid: toFsValue(bundle.ownerUid),
          },
        },
        currentDocument: { exists: false },
        updateTransforms: [
          { fieldPath: 'created_at', setToServerValue: 'REQUEST_TIME' },
        ],
      });
    }

    // 17. Append-only ORACLE ZERO Forensic Investigations (bounded references)
    for (const inv of bundle.newOracleInvestigations) {
      const invId = sanitizeFsDocId(inv.investigation_id, 'OINV');
      const name = fsDocPath(
        cfg.firebaseProjectId,
        cfg.firestoreDatabaseId,
        'oracle_investigations',
        invId
      );
      writes.push({
        update: {
          name,
          fields: {
            investigation_id: toFsValue(invId),
            title: toFsValue(inv.title.slice(0, 160)),
            created_by: toFsValue(inv.created_by.slice(0, 128)),
            matched_evidence_ids: toFsValue(inv.matched_evidence_ids.slice(0, 50)),
            matched_request_ids: toFsValue(inv.matched_request_ids.slice(0, 50)),
            matched_agent_ids: toFsValue(inv.matched_agent_ids.slice(0, 50)),
            contains_synthetic_demo_data: toFsValue(inv.contains_synthetic_demo_data),
            persistence_scope: toFsValue('OPERATOR_FIRESTORE_REST'),
            notes: toFsValue(inv.notes.slice(0, 500)),
            ownerUid: toFsValue(bundle.ownerUid),
          },
        },
        currentDocument: { exists: false },
        updateTransforms: [
          { fieldPath: 'created_at', setToServerValue: 'REQUEST_TIME' },
        ],
      });
    }

    // 18. Append-only ORACLE ZERO Controlled Evidence Exports
    for (const exp of bundle.newOracleExports) {
      const expId = sanitizeFsDocId(exp.export_id, 'OEXP');
      const name = fsDocPath(
        cfg.firebaseProjectId,
        cfg.firestoreDatabaseId,
        'oracle_exports',
        expId
      );
      writes.push({
        update: {
          name,
          fields: {
            export_id: toFsValue(expId),
            report_id: toFsValue(exp.report_id),
            investigation_id: toFsValue(exp.investigation_id),
            format: toFsValue(exp.format),
            generated_at: toFsValue(exp.generated_at.slice(0, 64)),
            generated_by: toFsValue(exp.generated_by.slice(0, 128)),
            evidence_count: toFsValue(exp.evidence_count),
            evidence_ids: toFsValue(exp.evidence_ids.slice(0, 50)),
            chain_integrity_status: toFsValue(exp.chain_integrity_status),
            export_digest: toFsValue(exp.export_digest),
            audit_record_id: toFsValue(exp.audit_record_id),
            oracle_evidence_id: toFsValue(exp.oracle_evidence_id),
            contains_synthetic_demo_data: toFsValue(exp.contains_synthetic_demo_data),
            persistence_scope: toFsValue('OPERATOR_FIRESTORE_REST'),
            ownerUid: toFsValue(bundle.ownerUid),
          },
        },
        currentDocument: { exists: false },
        updateTransforms: [
          { fieldPath: 'created_at', setToServerValue: 'REQUEST_TIME' },
        ],
      });
    }

    const commitRes = await safeOutboundFetch(
      `${baseUrl}:commit`,
      {
        method: 'POST',
        headers,
        body: JSON.stringify({ transaction, writes }),
      },
      { timeoutMs: 8000, expectJsonContentType: true }
    );
    if (!commitRes.ok) {
      throw new Error(`Firestore transaction commit failed (${commitRes.status}).`);
    }
  },

  async fetchCollections(opts: {
    firebaseIdToken: string;
    uid: string;
    isBootstrappedAdmin: boolean;
  }): Promise<PhantomNetRehydrateData> {
    const cfg = getConfig();
    const rootUrl = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
      cfg.firebaseProjectId
    )}/databases/${encodeURIComponent(cfg.firestoreDatabaseId)}/documents`;
    const headers = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${opts.firebaseIdToken}`,
    };

    const listCollection = async (
      colId: string
    ): Promise<Array<Record<string, unknown>>> => {
      if (opts.isBootstrappedAdmin) {
        const res = await safeOutboundFetch(
          `${rootUrl}/${colId}?pageSize=200`,
          {
            method: 'GET',
            headers,
          },
          { timeoutMs: 6000, expectJsonContentType: true }
        );
        if (!res.ok) {
          throw new Error(
            `Firestore collection read '${colId}' failed (${res.status}).`
          );
        }
        const json = (await res.json()) as { documents?: FsDocument[] };
        return (json.documents ?? []).map(decodeFsDoc);
      }
      // Secondary /users/{uid} admins satisfy allow list ownerUid predicate via :runQuery
      const res = await safeOutboundFetch(
        `${rootUrl}:runQuery`,
        {
          method: 'POST',
          headers,
          body: JSON.stringify({
            structuredQuery: {
              from: [{ collectionId: colId }],
              where: {
                fieldFilter: {
                  field: { fieldPath: 'ownerUid' },
                  op: 'EQUAL',
                  value: { stringValue: opts.uid },
                },
              },
              limit: 200,
            },
          }),
        },
        { timeoutMs: 6000, expectJsonContentType: true }
      );
      if (!res.ok) {
        throw new Error(
          `Firestore collection query '${colId}' failed (${res.status}).`
        );
      }
      const rows = (await res.json()) as Array<{ document?: FsDocument }>;
      return rows
        .filter((r) => Boolean(r.document))
        .map((r) => decodeFsDoc(r.document!));
    };

    const [
      decoys,
      threatEvents,
      incidents,
      alerts,
      riskScores,
      containmentActions,
      scoringConfigs,
      agents,
      ingestRequests,
      ingestNonces,
      ingestExports,
      accessRequests,
      dataEvents,
      auditRecords,
      proofLoopVerifications,
      proofLoopIntegrityIncidents,
      oracleEvidence,
      oracleLedgerEntries,
      oracleIntegrityIncidents,
      oracleInvestigations,
      oracleExports,
    ] = await Promise.all([
      listCollection('phantomnet_decoys'),
      listCollection('phantomnet_threat_events'),
      listCollection('phantomnet_incidents'),
      listCollection('phantomnet_alerts'),
      listCollection('phantomnet_risk_scores'),
      listCollection('phantomnet_containment_actions'),
      listCollection('phantomnet_scoring_config'),
      listCollection('agents'),
      listCollection('ingest_requests'),
      listCollection('ingest_nonces'),
      listCollection('ingest_exports'),
      listCollection('access_requests'),
      listCollection('data_events'),
      listCollection('audit_records'),
      listCollection('proofloop_verifications').catch(() => []),
      listCollection('proofloop_integrity_incidents').catch(() => []),
      listCollection('oracle_evidence').catch(() => []),
      listCollection('oracle_ledger_entries').catch(() => []),
      listCollection('oracle_integrity_incidents').catch(() => []),
      listCollection('oracle_investigations').catch(() => []),
      listCollection('oracle_exports').catch(() => []),
    ]);

    return {
      decoys: decoys as PhantomNetRehydrateData['decoys'],
      threatEvents: threatEvents as PhantomNetRehydrateData['threatEvents'],
      incidents: incidents as PhantomNetRehydrateData['incidents'],
      alerts: alerts as PhantomNetRehydrateData['alerts'],
      riskScores: riskScores as PhantomNetRehydrateData['riskScores'],
      containmentActions:
        containmentActions as PhantomNetRehydrateData['containmentActions'],
      scoringConfig:
        (scoringConfigs.find((c) => c.config_id === 'default') ??
          scoringConfigs[0] ??
          null) as PhantomNetRehydrateData['scoringConfig'],
      agents: agents as PhantomNetRehydrateData['agents'],
      ingestRequests: ingestRequests as PhantomNetRehydrateData['ingestRequests'],
      ingestNonces: ingestNonces as PhantomNetRehydrateData['ingestNonces'],
      ingestExports: ingestExports as PhantomNetRehydrateData['ingestExports'],
      accessRequests: accessRequests as PhantomNetRehydrateData['accessRequests'],
      dataEvents: dataEvents as PhantomNetRehydrateData['dataEvents'],
      auditRecords: auditRecords as PhantomNetRehydrateData['auditRecords'],
      proofLoopVerifications:
        proofLoopVerifications as PhantomNetRehydrateData['proofLoopVerifications'],
      proofLoopIntegrityIncidents:
        proofLoopIntegrityIncidents as PhantomNetRehydrateData['proofLoopIntegrityIncidents'],
      oracleEvidence: oracleEvidence as PhantomNetRehydrateData['oracleEvidence'],
      oracleLedgerEntries:
        oracleLedgerEntries as PhantomNetRehydrateData['oracleLedgerEntries'],
      oracleIntegrityIncidents:
        oracleIntegrityIncidents as PhantomNetRehydrateData['oracleIntegrityIncidents'],
      oracleInvestigations:
        oracleInvestigations as PhantomNetRehydrateData['oracleInvestigations'],
      oracleExports: oracleExports as PhantomNetRehydrateData['oracleExports'],
    };
  },
};

export async function persistPhantomNetMutation(
  store: TrustFabricStore,
  snapshotBefore: PhantomNetStoreSnapshot,
  options: {
    firebaseIdToken: string | null;
    requireDurable: boolean;
  }
): Promise<PersistMutationResult> {
  const statusState = getPhantomNetPersistenceState(store);

  if (!options.firebaseIdToken) {
    if (options.requireDurable) {
      restorePhantomNetState(store, snapshotBefore);
      throw new DurablePersistenceUnavailableError(
        'Durable Cloud Firestore persistence was required (X-Require-Durable-Persistence: true), but no verified Firebase administrator ID token was supplied. Under Firestore Starter Tier without billing/firebase-admin IAM permissions, autonomous agent requests cannot commit directly to Firestore.'
      );
    }
    return {
      persisted_to_firestore: false,
      persistence_mode: 'IN_MEMORY_ONLY',
    };
  }

  let claims;
  let role: 'admin' | 'user' = 'user';
  try {
    claims = await verifyFirebaseIdToken(options.firebaseIdToken);
    if (!claims.email_verified) {
      throw new Error('Verified email required for Cloud Firestore persistence.');
    }
    role = await resolveFirebaseOperatorRole(claims, options.firebaseIdToken);
    if (role !== 'admin') {
      throw new Error(
        'Administrator role required for durable PHANTOMNET Cloud Firestore persistence.'
      );
    }
  } catch (err) {
    restorePhantomNetState(store, snapshotBefore);
    throw new DurablePersistenceUnavailableError(
      err instanceof Error
        ? err.message
        : 'Firebase administrator verification failed for durable persistence.'
    );
  }

  const bundle = computePhantomNetMutationBundle(
    store,
    snapshotBefore,
    claims.uid,
    options.firebaseIdToken
  );

  if (!bundleHasWrites(bundle)) {
    return {
      persisted_to_firestore: false,
      persistence_mode: 'IN_MEMORY_ONLY',
    };
  }

  const transport = customRestTransport ?? defaultFirestoreRestTransport;
  try {
    await transport.commitMutationBundle(bundle);
  } catch (err) {
    restorePhantomNetState(store, snapshotBefore);
    const msg =
      err instanceof Error
        ? `Cloud Firestore REST persistence failed closed: ${err.message}`
        : 'Cloud Firestore REST persistence failed closed.';
    recordFirestoreWriteFailure(store, msg);
    throw new DurablePersistenceUnavailableError(msg);
  }

  recordFirestoreWriteSuccess(store);

  // Mark committed PROOFLOOP records accurately as operator-authenticated Firestore REST persisted
  if (bundle.newProofLoopRecords.length > 0) {
    const persistedIds = new Set(
      bundle.newProofLoopRecords.map((r) => r.verification_id)
    );
    for (const rec of store.proofLoopRecords) {
      if (persistedIds.has(rec.verification_id)) {
        rec.persistence_scope = 'OPERATOR_FIRESTORE_REST';
      }
    }
  }

  // Mark committed ORACLE ZERO records accurately as operator-authenticated Firestore REST persisted
  if (bundle.newOracleEvidence.length > 0) {
    const ids = new Set(bundle.newOracleEvidence.map((e) => e.evidence_id));
    for (const rec of store.oracleEvidence) {
      if (ids.has(rec.evidence_id)) {
        rec.persistence_scope = 'OPERATOR_FIRESTORE_REST';
      }
    }
  }
  if (bundle.newOracleLedgerEntries.length > 0) {
    const ids = new Set(bundle.newOracleLedgerEntries.map((l) => l.ledger_entry_id));
    for (const le of store.oracleLedger) {
      if (ids.has(le.ledger_entry_id)) {
        le.persistence_scope = 'OPERATOR_FIRESTORE_REST';
      }
    }
  }
  if (bundle.newOracleIntegrityIncidents.length > 0) {
    const ids = new Set(bundle.newOracleIntegrityIncidents.map((i) => i.incident_id));
    for (const inc of store.oracleIntegrityIncidents) {
      if (ids.has(inc.incident_id)) {
        inc.persistence_scope = 'OPERATOR_FIRESTORE_REST';
      }
    }
  }
  if (bundle.newOracleInvestigations.length > 0) {
    const ids = new Set(bundle.newOracleInvestigations.map((i) => i.investigation_id));
    for (const inv of store.oracleInvestigations) {
      if (ids.has(inv.investigation_id)) {
        inv.persistence_scope = 'OPERATOR_FIRESTORE_REST';
      }
    }
  }
  if (bundle.newOracleExports.length > 0) {
    const ids = new Set(bundle.newOracleExports.map((x) => x.export_id));
    for (const exp of store.oracleExports) {
      if (ids.has(exp.export_id)) {
        exp.persistence_scope = 'OPERATOR_FIRESTORE_REST';
      }
    }
  }

  return {
    persisted_to_firestore: true,
    persistence_mode: 'FIRESTORE_REST',
  };
}

const VALID_AGENT_STATUSES = new Set<AgentStatusType>([
  'ACTIVE',
  'INACTIVE',
  'SUSPENDED',
  'DEACTIVATED',
]);

const VALID_AGENT_ROLES = new Set<AgentRoleType>([
  'Research',
  'Finance',
  'HR',
  'Customer Support',
  'Operations',
  'Administrator',
]);

const HEX64_REGEX = /^[a-f0-9]{64}$/;

function verifyAndOrderRecoveredAuditChain(
  rawRecords: Array<Partial<AuditRecord> & { id: string }>,
  fallbackNowIso: string
): AuditRecord[] {
  const seenIds = new Set<string>();
  const byPrevHash = new Map<string, AuditRecord>();

  for (const raw of rawRecords) {
    if (
      !raw ||
      typeof raw.id !== 'string' ||
      raw.id.trim().length < 2 ||
      typeof raw.sha256_hash !== 'string' ||
      !HEX64_REGEX.test(raw.sha256_hash) ||
      typeof raw.prev_hash !== 'string' ||
      !HEX64_REGEX.test(raw.prev_hash) ||
      typeof raw.event_type !== 'string' ||
      typeof raw.agent_id !== 'string' ||
      typeof raw.resource_name !== 'string' ||
      (raw.decision !== 'ALLOW' && raw.decision !== 'DENY') ||
      typeof raw.policy_id !== 'string'
    ) {
      throw new RecoveryIntegrityError(
        `Audit chain recovery failed closed: untrusted or malformed audit record '${String(raw?.id ?? 'UNKNOWN')}'.`
      );
    }

    if (seenIds.has(raw.id)) {
      throw new RecoveryIntegrityError(
        `Audit chain recovery failed closed: duplicate audit record id '${raw.id}'.`
      );
    }
    seenIds.add(raw.id);

    if (byPrevHash.has(raw.prev_hash)) {
      throw new RecoveryIntegrityError(
        `Audit chain recovery failed closed: forked hash chain detected at prev_hash '${raw.prev_hash.slice(0, 12)}'.`
      );
    }

    const payloadObj =
      raw.payload && typeof raw.payload === 'object' && !Array.isArray(raw.payload)
        ? (raw.payload as Record<string, unknown>)
        : {};

    const rawReqId =
      raw.request_id === undefined || raw.request_id === null
        ? null
        : String(raw.request_id);

    let resolvedRequestId: string | null = rawReqId;
    const hashWithRaw = computeAuditHash(
      {
        id: raw.id,
        request_id: rawReqId,
        event_type: raw.event_type,
        agent_id: raw.agent_id,
        resource_name: raw.resource_name,
        decision: raw.decision,
        policy_id: raw.policy_id,
        details: payloadObj,
      },
      raw.prev_hash
    );

    if (hashWithRaw !== raw.sha256_hash) {
      // Firestore serializes null request_id as '' — verify if null form matches exact hash
      if (rawReqId === '') {
        const hashWithNull = computeAuditHash(
          {
            id: raw.id,
            request_id: null,
            event_type: raw.event_type,
            agent_id: raw.agent_id,
            resource_name: raw.resource_name,
            decision: raw.decision,
            policy_id: raw.policy_id,
            details: payloadObj,
          },
          raw.prev_hash
        );
        if (hashWithNull === raw.sha256_hash) {
          resolvedRequestId = null;
        } else {
          throw new RecoveryIntegrityError(
            `Audit chain recovery failed closed: SHA-256 hash mismatch on record '${raw.id}'.`
          );
        }
      } else {
        throw new RecoveryIntegrityError(
          `Audit chain recovery failed closed: SHA-256 hash mismatch on record '${raw.id}'.`
        );
      }
    }

    const normalized: AuditRecord = {
      id: raw.id,
      request_id: resolvedRequestId,
      event_type: raw.event_type,
      agent_id: raw.agent_id,
      agent_name: raw.agent_name || raw.agent_id,
      resource_name: raw.resource_name,
      decision: raw.decision,
      severity:
        raw.severity === 'INFO' ||
        raw.severity === 'WARNING' ||
        raw.severity === 'CRITICAL'
          ? raw.severity
          : 'INFO',
      policy_id: raw.policy_id,
      summary: raw.summary || 'Recovered audit record.',
      payload: payloadObj,
      sha256_hash: raw.sha256_hash,
      prev_hash: raw.prev_hash,
      created_at: String(
        raw.created_at ||
          (raw as unknown as { createdAt?: string }).createdAt ||
          fallbackNowIso
      ),
    };

    byPrevHash.set(raw.prev_hash, normalized);
  }

  const ordered: AuditRecord[] = [];
  let cursor = '0'.repeat(64);
  while (byPrevHash.has(cursor)) {
    const next = byPrevHash.get(cursor)!;
    ordered.push(next);
    cursor = next.sha256_hash;
    if (ordered.length > rawRecords.length) {
      throw new RecoveryIntegrityError(
        'Audit chain recovery failed closed: cycle detected in hash chain.'
      );
    }
  }

  if (ordered.length !== rawRecords.length) {
    throw new RecoveryIntegrityError(
      `Audit chain recovery failed closed: chain discontinuity detected (linked ${ordered.length} of ${rawRecords.length} records from genesis).`
    );
  }

  return ordered;
}

function verifyAndOrderRecoveredProofLoopChain(
  rawRecords: Array<Partial<ProofLoopVerificationRecord> & { verification_id: string }>
): ProofLoopVerificationRecord[] {
  const seenIds = new Set<string>();
  const byPrevDigest = new Map<string, ProofLoopVerificationRecord>();

  for (const raw of rawRecords) {
    if (
      !raw ||
      typeof raw.verification_id !== 'string' ||
      raw.verification_id.trim().length < 3 ||
      typeof raw.request_id !== 'string' ||
      typeof raw.agent_id !== 'string' ||
      typeof raw.resource_id !== 'string' ||
      typeof raw.action !== 'string' ||
      (raw.original_gateway_decision !== 'ALLOW' &&
        raw.original_gateway_decision !== 'DENY') ||
      typeof raw.verification_status !== 'string' ||
      typeof raw.verification_timestamp !== 'string' ||
      typeof raw.evidence_digest !== 'string' ||
      !HEX64_REGEX.test(raw.evidence_digest) ||
      typeof raw.previous_evidence_digest !== 'string' ||
      !HEX64_REGEX.test(raw.previous_evidence_digest) ||
      typeof raw.verification_engine_version !== 'string' ||
      !raw.identity_verification ||
      !raw.credential_verification ||
      !raw.authorization_verification ||
      !raw.data_security_verification ||
      !raw.threat_verification ||
      !raw.decision_consistency ||
      !raw.audit_integrity_verification ||
      !raw.evidence_references
    ) {
      throw new RecoveryIntegrityError(
        `PROOFLOOP recovery failed closed: malformed verification record '${String(
          raw?.verification_id ?? 'UNKNOWN'
        )}'.`
      );
    }

    if (seenIds.has(raw.verification_id)) {
      throw new RecoveryIntegrityError(
        `PROOFLOOP recovery failed closed: duplicate verification_id '${raw.verification_id}'.`
      );
    }
    seenIds.add(raw.verification_id);

    if (byPrevDigest.has(raw.previous_evidence_digest)) {
      throw new RecoveryIntegrityError(
        `PROOFLOOP recovery failed closed: forked evidence digest chain at '${raw.previous_evidence_digest.slice(0, 12)}'.`
      );
    }

    const normalized: ProofLoopVerificationRecord = {
      verification_id: raw.verification_id,
      request_id: raw.request_id,
      agent_id: raw.agent_id,
      resource_id: raw.resource_id,
      action: raw.action,
      original_gateway_decision: raw.original_gateway_decision,
      verification_status: raw.verification_status,
      verification_timestamp: raw.verification_timestamp,
      identity_verification: raw.identity_verification,
      credential_verification: raw.credential_verification,
      authorization_verification: raw.authorization_verification,
      data_security_verification: raw.data_security_verification,
      threat_verification: raw.threat_verification,
      decision_consistency: raw.decision_consistency,
      audit_integrity_verification: raw.audit_integrity_verification,
      failed_checks: Array.isArray(raw.failed_checks) ? raw.failed_checks : [],
      incomplete_checks: Array.isArray(raw.incomplete_checks)
        ? raw.incomplete_checks
        : [],
      evidence_references: raw.evidence_references,
      evidence_digest: raw.evidence_digest,
      previous_evidence_digest: raw.previous_evidence_digest,
      verification_engine_version: raw.verification_engine_version,
      is_demo_data: Boolean(raw.is_demo_data),
      source_channel: raw.source_channel || 'GATEWAY',
      persistence_scope: 'OPERATOR_FIRESTORE_REST',
    };

    const recomputed = computeEvidenceDigest(normalized);
    if (recomputed !== normalized.evidence_digest) {
      throw new RecoveryIntegrityError(
        `PROOFLOOP recovery failed closed: SHA-256 evidence digest mismatch on '${normalized.verification_id}'.`
      );
    }

    byPrevDigest.set(normalized.previous_evidence_digest, normalized);
  }

  const ordered: ProofLoopVerificationRecord[] = [];
  let cursor = PROOFLOOP_GENESIS_DIGEST;
  while (byPrevDigest.has(cursor)) {
    const next = byPrevDigest.get(cursor)!;
    ordered.push(next);
    cursor = next.evidence_digest;
    if (ordered.length > rawRecords.length) {
      throw new RecoveryIntegrityError(
        'PROOFLOOP recovery failed closed: cycle detected in evidence digest chain.'
      );
    }
  }

  if (ordered.length !== rawRecords.length) {
    throw new RecoveryIntegrityError(
      `PROOFLOOP recovery failed closed: chain discontinuity detected (linked ${ordered.length} of ${rawRecords.length} PROOFLOOP records from genesis).`
    );
  }

  return ordered;
}

function verifyAndOrderRecoveredOracleData(
  rawEvidence: Array<Partial<OracleEvidenceRecord> & { evidence_id: string }>,
  rawLedger: Array<Partial<OracleLedgerEntry> & { ledger_entry_id: string }>
): {
  evidence: OracleEvidenceRecord[];
  ledger: OracleLedgerEntry[];
} {
  // 1. Validate & verify every recovered ORACLE ZERO evidence record's canonical SHA-256 digest
  const evidenceById = new Map<string, OracleEvidenceRecord>();
  const verifiedEvidence: OracleEvidenceRecord[] = [];
  for (const raw of rawEvidence) {
    if (
      !raw ||
      !raw.evidence_id ||
      !raw.evidence_type ||
      !raw.source_module ||
      !raw.source_record_id ||
      !raw.evidence_digest ||
      !raw.previous_evidence_digest
    ) {
      throw new RecoveryIntegrityError(
        `ORACLE ZERO recovery failed closed: malformed evidence record '${raw?.evidence_id ?? 'UNKNOWN'}'.`
      );
    }
    if (evidenceById.has(raw.evidence_id)) {
      throw new RecoveryIntegrityError(
        `ORACLE ZERO recovery failed closed: duplicate evidence_id '${raw.evidence_id}'.`
      );
    }

    const normalized: OracleEvidenceRecord = {
      evidence_id: raw.evidence_id,
      evidence_type: raw.evidence_type,
      source_module: raw.source_module,
      source_record_id: raw.source_record_id,
      request_id: raw.request_id ?? null,
      agent_id: raw.agent_id ?? null,
      resource_id: raw.resource_id ?? null,
      event_timestamp: String(raw.event_timestamp ?? ''),
      recorded_timestamp: String(raw.recorded_timestamp ?? ''),
      evidence_status: raw.evidence_status ?? 'INDEXED',
      provenance_category: raw.provenance_category ?? 'ORIGINAL_SOURCE_EVIDENCE',
      provenance_reference: String(raw.provenance_reference ?? ''),
      source_digest: raw.source_digest ?? null,
      evidence_digest: raw.evidence_digest,
      previous_evidence_digest: raw.previous_evidence_digest,
      integrity_status: 'INTACT',
      persistence_scope: 'OPERATOR_FIRESTORE_REST',
      retention_classification: raw.retention_classification ?? 'REGULATED_SECURITY',
      decision: raw.decision ?? null,
      severity: raw.severity ?? 'INFO',
      proofloop_verification_id: raw.proofloop_verification_id ?? null,
      proofloop_status: raw.proofloop_status ?? null,
      audit_record_id: raw.audit_record_id ?? null,
      incident_id: raw.incident_id ?? null,
      summary: String(raw.summary ?? ''),
      metadata:
        raw.metadata && typeof raw.metadata === 'object'
          ? (raw.metadata as Record<string, unknown>)
          : {},
      is_synthetic_demo: Boolean(raw.is_synthetic_demo),
      exported_count: Number(raw.exported_count ?? 0),
      last_verified_at: raw.last_verified_at ?? null,
    };

    const recomputed = computeOracleEvidenceDigest(normalized);
    if (recomputed !== normalized.evidence_digest) {
      throw new RecoveryIntegrityError(
        `ORACLE ZERO recovery failed closed: SHA-256 evidence digest mismatch on '${normalized.evidence_id}'.`
      );
    }

    evidenceById.set(normalized.evidence_id, normalized);
    verifiedEvidence.push(normalized);
  }

  // 2. Order & cryptographically verify sequential ORACLE ZERO ledger from genesis
  const sortedLedger = [...rawLedger].sort(
    (a, b) => Number(a.sequence_number ?? 0) - Number(b.sequence_number ?? 0)
  );
  const verifiedLedger: OracleLedgerEntry[] = [];
  const seenIds = new Set<string>();
  let expectedPrevHash = ORACLE_LEDGER_GENESIS_HASH;
  let expectedSeq = 1;

  for (const raw of sortedLedger) {
    if (
      !raw ||
      !raw.ledger_entry_id ||
      typeof raw.sequence_number !== 'number' ||
      !raw.evidence_id ||
      !raw.evidence_digest ||
      !raw.previous_ledger_hash ||
      !raw.current_ledger_hash
    ) {
      throw new RecoveryIntegrityError(
        `ORACLE ZERO recovery failed closed: malformed ledger entry '${raw?.ledger_entry_id ?? 'UNKNOWN'}'.`
      );
    }
    if (seenIds.has(raw.ledger_entry_id)) {
      throw new RecoveryIntegrityError(
        `ORACLE ZERO recovery failed closed: duplicate ledger_entry_id '${raw.ledger_entry_id}'.`
      );
    }
    seenIds.add(raw.ledger_entry_id);

    if (raw.sequence_number !== expectedSeq) {
      throw new RecoveryIntegrityError(
        `ORACLE ZERO recovery failed closed: missing or out-of-order ledger sequence (expected ${expectedSeq}, got ${raw.sequence_number}).`
      );
    }
    if (raw.previous_ledger_hash !== expectedPrevHash) {
      throw new RecoveryIntegrityError(
        `ORACLE ZERO recovery failed closed: broken previous_ledger_hash link at '${raw.ledger_entry_id}' (seq ${raw.sequence_number}).`
      );
    }

    const normalized: OracleLedgerEntry = {
      ledger_entry_id: raw.ledger_entry_id,
      sequence_number: raw.sequence_number,
      evidence_id: raw.evidence_id,
      event_type: String(raw.event_type ?? ''),
      source_module: raw.source_module ?? 'ORACLE_ZERO',
      event_timestamp: String(raw.event_timestamp ?? ''),
      recorded_timestamp: String(raw.recorded_timestamp ?? ''),
      actor_reference: String(raw.actor_reference ?? 'system-security-engine'),
      request_reference: raw.request_reference ?? null,
      evidence_digest: raw.evidence_digest,
      previous_ledger_hash: raw.previous_ledger_hash,
      current_ledger_hash: raw.current_ledger_hash,
      ledger_version: String(raw.ledger_version ?? ORACLE_LEDGER_VERSION),
      persistence_scope: 'OPERATOR_FIRESTORE_REST',
      is_synthetic_demo: Boolean(raw.is_synthetic_demo),
    };

    const recomputedHash = computeOracleLedgerHash({
      ledger_entry_id: normalized.ledger_entry_id,
      sequence_number: normalized.sequence_number,
      evidence_id: normalized.evidence_id,
      event_type: normalized.event_type,
      source_module: normalized.source_module,
      event_timestamp: normalized.event_timestamp,
      recorded_timestamp: normalized.recorded_timestamp,
      actor_reference: normalized.actor_reference,
      request_reference: normalized.request_reference,
      evidence_digest: normalized.evidence_digest,
      previous_ledger_hash: normalized.previous_ledger_hash,
      ledger_version: normalized.ledger_version,
      is_synthetic_demo: normalized.is_synthetic_demo,
    });
    if (recomputedHash !== normalized.current_ledger_hash) {
      throw new RecoveryIntegrityError(
        `ORACLE ZERO recovery failed closed: SHA-256 ledger hash mismatch on '${normalized.ledger_entry_id}'.`
      );
    }

    const matchingEv = evidenceById.get(normalized.evidence_id);
    if (matchingEv && matchingEv.evidence_digest !== normalized.evidence_digest) {
      throw new RecoveryIntegrityError(
        `ORACLE ZERO recovery failed closed: ledger entry '${normalized.ledger_entry_id}' digest does not match evidence '${normalized.evidence_id}'.`
      );
    }

    verifiedLedger.push(normalized);
    expectedPrevHash = normalized.current_ledger_hash;
    expectedSeq += 1;
  }

  return { evidence: verifiedEvidence, ledger: verifiedLedger };
}

export async function loadPhantomNetFromFirestoreRest(
  store: TrustFabricStore,
  firebaseIdToken: string
): Promise<{
  rehydrated_from_firestore: true;
  persistence_mode: 'FIRESTORE_REST';
  recovery_integrity_status: 'VERIFIED_INTACT';
  audit_chain_verified: boolean;
  audit_chain_tip: string;
  proofloop_chain_verified: boolean;
  oracle_ledger_verified: boolean;
  counts: {
    agents: number;
    decoys: number;
    threat_events: number;
    incidents: number;
    alerts: number;
    risk_scores: number;
    containment_actions: number;
    ingest_requests: number;
    ingest_nonces: number;
    ingest_exports: number;
    access_requests: number;
    data_events: number;
    audit_records: number;
    proofloop_verifications: number;
    proofloop_integrity_incidents: number;
    oracle_evidence: number;
    oracle_ledger_entries: number;
    oracle_integrity_incidents: number;
    oracle_exports: number;
    scoring_config_loaded: boolean;
  };
}> {
  const statusState = getPhantomNetPersistenceState(store);
  const claims = await verifyFirebaseIdToken(firebaseIdToken);
  if (!claims.email_verified) {
    throw new DurablePersistenceUnavailableError(
      'Verified email required to rehydrate security state from Cloud Firestore.'
    );
  }
  const role = await resolveFirebaseOperatorRole(claims, firebaseIdToken);
  if (role !== 'admin') {
    throw new DurablePersistenceUnavailableError(
      'Administrator role required to rehydrate security state from Cloud Firestore.'
    );
  }

  const cfg = getConfig();
  const isBootstrappedAdmin = isBootstrapAdminIdentity(
    cfg,
    claims.uid,
    claims.email,
    claims.email_verified === true
  );

  const transport = customRestTransport ?? defaultFirestoreRestTransport;
  let fetched: PhantomNetRehydrateData;
  try {
    fetched = await transport.fetchCollections({
      firebaseIdToken,
      uid: claims.uid,
      isBootstrappedAdmin,
    });
  } catch (err) {
    const msg =
      err instanceof Error
        ? `Cloud Firestore rehydration failed closed: ${err.message}`
        : 'Cloud Firestore rehydration failed closed.';
    statusState.firestore_connection_status = 'DEGRADED_OR_UNREACHABLE';
    statusState.rehydration_status = 'FAILED_CLOSED';
    statusState.recovery_integrity_status = 'CORRUPTED_FAIL_CLOSED';
    statusState.last_recovery_error = msg;
    throw new DurablePersistenceUnavailableError(msg);
  }

  const beforeSnap = snapshotPhantomNetState(store);
  const nowIso = new Date().toISOString();

  try {
    // 0. Restore agents (preserving SUSPENDED/DEACTIVATED containment states)
    let mergedAgents = 0;
    for (const ag of fetched.agents ?? []) {
      if (!ag || typeof ag.id !== 'string' || !ag.id.trim()) {
        throw new RecoveryIntegrityError(
          'Recovery failed closed: untrusted agent record missing valid id.'
        );
      }
      if (ag.status !== undefined && !VALID_AGENT_STATUSES.has(ag.status)) {
        throw new RecoveryIntegrityError(
          `Recovery failed closed: untrusted agent status '${String(ag.status)}' on '${ag.id}'.`
        );
      }
      if (ag.role !== undefined && !VALID_AGENT_ROLES.has(ag.role)) {
        throw new RecoveryIntegrityError(
          `Recovery failed closed: untrusted agent role '${String(ag.role)}' on '${ag.id}'.`
        );
      }
      const existing = store.agents.find((a) => a.id === ag.id);
      if (!existing) {
        store.agents.push({
          id: ag.id,
          name: ag.name || ag.id,
          agent_type: ag.agent_type || 'Recovered Agent',
          role: ag.role || 'Operations',
          description: ag.description || 'Recovered from Cloud Firestore.',
          status: ag.status || 'SUSPENDED',
          model_name: ag.model_name || 'Tf-Recovered',
          did: ag.did || `did:trustfabric:${ag.id.toLowerCase()}`,
          delegator: ag.delegator || 'firestore-recovery',
          delegation_depth: Number(ag.delegation_depth ?? 0),
          trust_score: Number(ag.trust_score ?? 50),
          anomaly_drift: Number(ag.anomaly_drift ?? 0),
          is_demo_seeded: Boolean(ag.is_demo_seeded),
          created_at: String(
            ag.created_at ||
              (ag as unknown as { createdAt?: string }).createdAt ||
              nowIso
          ),
          updated_at: String(
            ag.updated_at ||
              (ag as unknown as { updatedAt?: string }).updatedAt ||
              nowIso
          ),
          last_activity_at: ag.last_activity_at ?? null,
        });
        mergedAgents += 1;
      } else {
        const statusChanged = ag.status !== undefined && existing.status !== ag.status;
        if (ag.status !== undefined) existing.status = ag.status;
        if (ag.role !== undefined) existing.role = ag.role;
        if (ag.name !== undefined) existing.name = ag.name;
        if (ag.trust_score !== undefined) existing.trust_score = Number(ag.trust_score);
        if (ag.anomaly_drift !== undefined) {
          existing.anomaly_drift = Number(ag.anomaly_drift);
        }
        existing.updated_at = String(
          ag.updated_at ||
            (ag as unknown as { updatedAt?: string }).updatedAt ||
            existing.updated_at
        );
        if (statusChanged) {
          mergedAgents += 1;
        }
      }
      if (ag.status === 'DEACTIVATED') {
        for (const cred of store.credentials) {
          if (cred.agent_id === ag.id && cred.is_active) {
            cred.is_active = false;
            cred.revoked_at = nowIso;
            cred.revocation_reason = 'Agent deactivated (restored from Firestore)';
          }
        }
      }
    }

    // 1. Merge decoys cleanly without duplicating resource_code or decoy_id
    let mergedDecoys = 0;
    for (const d of fetched.decoys ?? []) {
      if (!d.decoy_id || !d.resource_code) continue;
      const existing = store.decoys.find(
        (x) => x.decoy_id === d.decoy_id || x.resource_code === d.resource_code
      );
      if (!existing) {
        store.decoys.push({
          decoy_id: d.decoy_id,
          decoy_name: d.decoy_name || d.resource_code,
          decoy_type: d.decoy_type || 'DECOY_DATABASE',
          resource_code: d.resource_code,
          classification: d.classification || 'CONFIDENTIAL',
          description: d.description || 'Rehydrated synthetic decoy resource.',
          status: d.status || 'ACTIVE',
          visibility_scope: d.visibility_scope || 'internal-agent-discovery',
          detection_rule_id: d.detection_rule_id || 'PN-RULE-REHYDRATED',
          hit_count: Number(d.hit_count ?? 0),
          created_at: String(d.created_at || nowIso),
          updated_at: String(d.updated_at || nowIso),
          created_by: d.created_by || 'firestore-rehydrate',
        });
        mergedDecoys += 1;
      } else {
        existing.decoy_name = d.decoy_name ?? existing.decoy_name;
        existing.status = d.status ?? existing.status;
        existing.description = d.description ?? existing.description;
        existing.visibility_scope = d.visibility_scope ?? existing.visibility_scope;
        existing.updated_at = String(d.updated_at || existing.updated_at);
      }
    }

    // 2. Merge immutable threat events (dedup by event_id and source_event_id+signal_type)
    let mergedEvents = 0;
    for (const e of fetched.threatEvents ?? []) {
      if (!e.event_id) continue;
      const dup = store.phantomThreatEvents.some(
        (x) =>
          x.event_id === e.event_id ||
          (e.source_event_id &&
            e.signal_type &&
            x.source_event_id === e.source_event_id &&
            x.signal_type === e.signal_type)
      );
      if (!dup) {
        const agent = store.agents.find((a) => a.id === e.agent_id);
        store.phantomThreatEvents.push({
          event_id: e.event_id,
          source_event_id: e.source_event_id || `FS-${e.event_id}`,
          request_id: e.request_id || '',
          agent_id: e.agent_id || 'UNKNOWN',
          agent_name: e.agent_name || agent?.name || e.agent_id || 'UNKNOWN',
          signal_type: e.signal_type || 'REPEATED_UNAUTHORIZED_ACCESS',
          source_module: e.source_module || 'PHANTOMNET',
          resource_code: e.resource_code || '',
          raw_severity: e.raw_severity || 'MEDIUM',
          base_weight: Number(e.base_weight ?? 10),
          title: e.title || 'Rehydrated Threat Signal',
          description: e.description || 'Rehydrated from Cloud Firestore.',
          metadata: e.metadata ?? {},
          is_demo_data: Boolean(e.is_demo_data),
          created_at: String(e.created_at || nowIso),
        });
        mergedEvents += 1;
      }
    }

    // 3. Merge incidents
    let mergedIncidents = 0;
    for (const inc of fetched.incidents ?? []) {
      if (!inc.incident_id) continue;
      const existing = store.phantomIncidents.find(
        (x) => x.incident_id === inc.incident_id
      );
      const agent = store.agents.find((a) => a.id === inc.agent_id);
      if (!existing) {
        store.phantomIncidents.push({
          incident_id: inc.incident_id,
          agent_id: inc.agent_id || 'UNKNOWN',
          agent_name: inc.agent_name || agent?.name || inc.agent_id || 'UNKNOWN',
          incident_type: inc.incident_type || 'THREAT_INCIDENT',
          title: inc.title || 'Rehydrated Security Incident',
          description: inc.description || 'Rehydrated from Cloud Firestore.',
          severity: inc.severity || 'MEDIUM',
          threat_score: Number(inc.threat_score ?? 0),
          related_event_ids: Array.isArray(inc.related_event_ids)
            ? inc.related_event_ids
            : [],
          related_request_ids: Array.isArray(inc.related_request_ids)
            ? inc.related_request_ids
            : [],
          status: inc.status || 'NEW',
          containment_status: inc.containment_status || 'NONE',
          assigned_to: inc.assigned_to || '',
          resolution_notes: inc.resolution_notes || '',
          score_explanation:
            inc.score_explanation || 'Rehydrated deterministic incident record.',
          is_demo_data: Boolean(inc.is_demo_data),
          created_at: String(inc.created_at || nowIso),
          updated_at: String(inc.updated_at || nowIso),
        });
        mergedIncidents += 1;
      } else {
        existing.status = inc.status ?? existing.status;
        existing.containment_status =
          inc.containment_status ?? existing.containment_status;
        existing.assigned_to = inc.assigned_to ?? existing.assigned_to;
        existing.resolution_notes = inc.resolution_notes ?? existing.resolution_notes;
        existing.severity = inc.severity ?? existing.severity;
        existing.threat_score =
          inc.threat_score !== undefined
            ? Number(inc.threat_score)
            : existing.threat_score;
        existing.updated_at = String(inc.updated_at || existing.updated_at);
      }
    }

    // 4. Merge alerts
    let mergedAlerts = 0;
    for (const al of fetched.alerts ?? []) {
      if (!al.alert_id) continue;
      const existing = store.phantomAlerts.find((x) => x.alert_id === al.alert_id);
      const agent = store.agents.find((a) => a.id === al.agent_id);
      if (!existing) {
        store.phantomAlerts.push({
          alert_id: al.alert_id,
          incident_id: al.incident_id || '',
          agent_id: al.agent_id || 'UNKNOWN',
          agent_name: al.agent_name || agent?.name || al.agent_id || 'UNKNOWN',
          severity: al.severity || 'MEDIUM',
          alert_type: al.alert_type || 'NEW_INCIDENT',
          message: al.message || 'Rehydrated PHANTOMNET alert.',
          acknowledged: Boolean(al.acknowledged),
          acknowledged_by: al.acknowledged_by || '',
          acknowledged_at: al.acknowledged_at ?? null,
          created_at: String(al.created_at || nowIso),
          updated_at: String(al.updated_at || nowIso),
        });
        mergedAlerts += 1;
      } else if (!existing.acknowledged && al.acknowledged) {
        existing.acknowledged = true;
        existing.acknowledged_by = al.acknowledged_by || existing.acknowledged_by;
        existing.updated_at = String(al.updated_at || existing.updated_at);
      }
    }

    // 5. Merge containment actions & reconcile agent containment status
    let mergedActions = 0;
    for (const act of fetched.containmentActions ?? []) {
      if (!act.action_id) continue;
      if (
        !store.phantomContainmentActions.some((x) => x.action_id === act.action_id)
      ) {
        store.phantomContainmentActions.push({
          action_id: act.action_id,
          incident_id: act.incident_id || '',
          agent_id: act.agent_id || 'UNKNOWN',
          action_type: act.action_type || 'CONTAIN',
          mode: act.mode || 'MANUAL',
          reason: act.reason || 'Rehydrated containment action.',
          revoke_credentials: Boolean(act.revoke_credentials),
          resulting_agent_status: act.resulting_agent_status || 'SUSPENDED',
          expires_at: act.expires_at ?? null,
          executed_by: act.executed_by || 'admin',
          created_at: String(act.created_at || nowIso),
        });
        mergedActions += 1;
      }
    }

    // Reconcile latest containment action per agent so active containments always enforce SUSPENDED
    const latestActionByAgent = new Map<string, ContainmentActionRecord>();
    for (const act of store.phantomContainmentActions) {
      const prev = latestActionByAgent.get(act.agent_id);
      if (!prev || String(act.created_at) >= String(prev.created_at)) {
        latestActionByAgent.set(act.agent_id, act);
      }
    }
    for (const [agentId, latestAct] of latestActionByAgent.entries()) {
      const targetAgent = store.agents.find((a) => a.id === agentId);
      if (!targetAgent) continue;
      if (
        (latestAct.action_type === 'CONTAIN' ||
          latestAct.action_type === 'AUTO_CONTAIN') &&
        targetAgent.status === 'ACTIVE'
      ) {
        targetAgent.status = 'SUSPENDED';
        targetAgent.updated_at = nowIso;
      }
    }

    // 6. Apply scoring & containment policy configuration if present
    let scoringLoaded = false;
    if (fetched.scoringConfig) {
      const sc = fetched.scoringConfig;
      const baseScoring = createDefaultScoringConfig();
      const basePolicy = createDefaultContainmentPolicy();
      store.phantomScoringConfig = {
        config_id: sc.config_id || 'default',
        window_minutes: Number(sc.window_minutes ?? baseScoring.window_minutes),
        decay_half_life_minutes: Number(
          sc.decay_half_life_minutes ?? baseScoring.decay_half_life_minutes
        ),
        frequency_threshold_per_minute: Number(
          sc.frequency_threshold_per_minute ??
            baseScoring.frequency_threshold_per_minute
        ),
        per_signal_caps: {
          ...baseScoring.per_signal_caps,
          ...(sc.per_signal_caps ?? {}),
        },
        weights: {
          ...baseScoring.weights,
          ...(sc.weights ?? {}),
        },
        updated_at: String(sc.updated_at || nowIso),
        updated_by: sc.updated_by || 'firestore-rehydrate',
      };
      store.phantomContainmentPolicy = {
        auto_contain_on_decoy: Boolean(
          sc.auto_contain_on_decoy ?? basePolicy.auto_contain_on_decoy
        ),
        auto_contain_on_bypass: Boolean(
          sc.auto_contain_on_bypass ?? basePolicy.auto_contain_on_bypass
        ),
        auto_contain_critical_threshold:
          sc.auto_contain_critical_threshold !== undefined
            ? sc.auto_contain_critical_threshold
            : basePolicy.auto_contain_critical_threshold,
        default_containment_duration_minutes:
          sc.default_containment_duration_minutes !== undefined
            ? sc.default_containment_duration_minutes
            : basePolicy.default_containment_duration_minutes,
        updated_at: String(sc.updated_at || nowIso),
        updated_by: sc.updated_by || 'firestore-rehydrate',
      };
      scoringLoaded = true;
    }

    // 7. Restore replay protection & secure-ingest evidence (deduplicated)
    let mergedIngestReqs = 0;
    for (const r of fetched.ingestRequests ?? []) {
      if (!r || !r.request_id || !r.nonce || !r.agent_id) {
        throw new RecoveryIntegrityError(
          'Recovery failed closed: malformed ingest_requests replay record.'
        );
      }
      if (!store.ingestReplayRecords.some((x) => x.request_id === r.request_id)) {
        store.ingestReplayRecords.push({
          request_id: r.request_id,
          nonce: r.nonce,
          agent_id: r.agent_id,
          destination_id: r.destination_id || '',
          decision: (r.decision === 'ALLOW' ? 'ALLOW' : 'DENY') as DecisionType,
          payload_sha256: r.payload_sha256 || '0'.repeat(64),
          payload_bytes: Number(r.payload_bytes ?? 0),
          created_at: String(r.created_at || nowIso),
        });
        mergedIngestReqs += 1;
      }
    }

    let mergedIngestNonces = 0;
    for (const n of fetched.ingestNonces ?? []) {
      if (!n || !n.nonce_key || !n.agent_id || !n.nonce) {
        throw new RecoveryIntegrityError(
          'Recovery failed closed: malformed ingest_nonces replay record.'
        );
      }
      if (!store.ingestNonces.some((x) => x.nonce_key === n.nonce_key)) {
        store.ingestNonces.push({
          nonce_key: n.nonce_key,
          agent_id: n.agent_id,
          nonce: n.nonce,
          request_id: n.request_id || '',
          created_at: String(n.created_at || nowIso),
        });
        mergedIngestNonces += 1;
      }
    }

    let mergedIngestExports = 0;
    for (const ex of fetched.ingestExports ?? []) {
      if (!ex || !ex.event_id || !ex.request_id) continue;
      if (!store.ingestExports.some((x) => x.event_id === ex.event_id)) {
        store.ingestExports.push({
          event_id: ex.event_id,
          request_id: ex.request_id,
          agent_id: ex.agent_id || 'UNKNOWN',
          destination_id: ex.destination_id || '',
          resource_code: ex.resource_code || '',
          data_classification: (ex.data_classification || 'INTERNAL') as ClassificationLevel,
          decision: (ex.decision === 'ALLOW' ? 'ALLOW' : 'DENY') as DecisionType,
          error_code: ex.error_code || '',
          reason: ex.reason || 'Recovered secure-ingest export event.',
          payload_sha256: ex.payload_sha256 || '0'.repeat(64),
          payload_bytes: Number(ex.payload_bytes ?? 0),
          payload_stored: Boolean(ex.payload_stored),
          stored_payload: ex.stored_payload ?? null,
          audit_record_id: ex.audit_record_id || '',
          audit_sha256: ex.audit_sha256 || '0'.repeat(64),
          created_at: String(ex.created_at || nowIso),
        });
        mergedIngestExports += 1;
      }
    }

    // 8. Restore access requests & data events (deduplicated)
    let mergedAccessReqs = 0;
    for (const ar of fetched.accessRequests ?? []) {
      if (!ar || !ar.request_id) continue;
      if (!store.accessRequests.some((x) => x.request_id === ar.request_id)) {
        store.accessRequests.push({
          request_id: ar.request_id,
          claimed_agent_id: ar.claimed_agent_id || 'UNKNOWN',
          authenticated_agent_id: ar.authenticated_agent_id || null,
          resource_code: ar.resource_code || '',
          action: (ar.action || 'read') as AllowedAction,
          purpose: ar.purpose || 'Recovered gateway request.',
          destination: ar.destination || null,
          decision: (ar.decision === 'ALLOW' ? 'ALLOW' : 'DENY') as DecisionType,
          reason: ar.reason || 'Recovered decision record.',
          risk_level: (ar.risk_level || 'LOW') as RiskLevelType,
          created_at: String(
            ar.created_at ||
              (ar as unknown as { createdAt?: string }).createdAt ||
              nowIso
          ),
        });
        mergedAccessReqs += 1;
      }
    }

    let mergedDataEvents = 0;
    for (const de of fetched.dataEvents ?? []) {
      if (!de || !de.id) continue;
      if (!store.dataEvents.some((x) => x.id === de.id)) {
        store.dataEvents.push({
          id: de.id,
          request_id: de.request_id || '',
          agent_id: de.agent_id || null,
          agent_name: de.agent_name || de.agent_id || 'UNKNOWN',
          source_resource: de.source_resource || '',
          destination: de.destination || null,
          action: (de.action || 'read') as AllowedAction,
          classification: (de.classification || 'INTERNAL') as ClassificationLevel,
          policy_result: de.policy_result || '',
          decision: (de.decision === 'ALLOW' ? 'ALLOW' : 'DENY') as DecisionType,
          risk_signal: de.risk_signal || null,
          interrupted: Boolean(de.interrupted),
          created_at: String(
            de.created_at ||
              (de as unknown as { createdAt?: string }).createdAt ||
              nowIso
          ),
        });
        mergedDataEvents += 1;
      }
    }

    // 9. Restore & cryptographically verify audit records and hash-chain tip (fail closed on corruption!)
    let recoveredAuditCount = 0;
    if (fetched.auditRecords && fetched.auditRecords.length > 0) {
      const verifiedChain = verifyAndOrderRecoveredAuditChain(
        fetched.auditRecords,
        nowIso
      );
      store.auditRecords = verifiedChain;
      recoveredAuditCount = verifiedChain.length;
    }

    const finalChainCheck = AuditService.verifyAuditChain(store);
    if (!finalChainCheck.valid) {
      throw new RecoveryIntegrityError(
        `Recovery failed closed: SHA-256 audit hash-chain integrity check failed at record '${finalChainCheck.brokenAtId ?? 'UNKNOWN'}'.`
      );
    }

    // 9b. Restore & cryptographically verify PROOFLOOP evidence chain (fail closed on corruption!)
    let recoveredProofLoopCount = 0;
    if (fetched.proofLoopVerifications && fetched.proofLoopVerifications.length > 0) {
      const verifiedProofLoopChain = verifyAndOrderRecoveredProofLoopChain(
        fetched.proofLoopVerifications
      );
      store.proofLoopRecords = verifiedProofLoopChain;
      store.proofLoopSequence = Math.max(
        store.proofLoopSequence,
        verifiedProofLoopChain.length
      );
      recoveredProofLoopCount = verifiedProofLoopChain.length;
    }

    let recoveredProofLoopIncidents = 0;
    for (const inc of fetched.proofLoopIntegrityIncidents ?? []) {
      if (!inc || !inc.incident_id || !inc.failure_type) continue;
      if (
        !store.proofLoopIntegrityIncidents.some(
          (x) => x.incident_id === inc.incident_id
        )
      ) {
        store.proofLoopIntegrityIncidents.push({
          incident_id: inc.incident_id,
          detected_at: String(inc.detected_at || nowIso),
          failure_type: inc.failure_type,
          verification_id: inc.verification_id ?? null,
          request_id: inc.request_id ?? null,
          expected_digest: inc.expected_digest ?? null,
          actual_digest: inc.actual_digest ?? null,
          detail: inc.detail || 'Recovered PROOFLOOP integrity incident.',
          severity: inc.severity === 'HIGH' ? 'HIGH' : 'CRITICAL',
          chain_position:
            typeof inc.chain_position === 'number' ? inc.chain_position : null,
        });
        recoveredProofLoopIncidents += 1;
      }
    }

    // 9c. Restore & cryptographically verify ORACLE ZERO evidence digests and sequential SHA-256 ledger (fail closed on corruption!)
    let recoveredOracleEvidence = 0;
    let recoveredOracleLedger = 0;
    if (
      (fetched.oracleEvidence && fetched.oracleEvidence.length > 0) ||
      (fetched.oracleLedgerEntries && fetched.oracleLedgerEntries.length > 0)
    ) {
      const verifiedOracle = verifyAndOrderRecoveredOracleData(
        fetched.oracleEvidence ?? [],
        fetched.oracleLedgerEntries ?? []
      );
      store.oracleEvidence = verifiedOracle.evidence;
      store.oracleLedger = verifiedOracle.ledger;
      store.oracleLedgerSequence = Math.max(
        store.oracleLedgerSequence,
        verifiedOracle.ledger.length
      );
      recoveredOracleEvidence = verifiedOracle.evidence.length;
      recoveredOracleLedger = verifiedOracle.ledger.length;
    }

    let recoveredOracleIncidents = 0;
    for (const oinc of fetched.oracleIntegrityIncidents ?? []) {
      if (!oinc || !oinc.incident_id || !oinc.failure_type) continue;
      if (
        !store.oracleIntegrityIncidents.some(
          (x) => x.incident_id === oinc.incident_id
        )
      ) {
        store.oracleIntegrityIncidents.push({
          incident_id: oinc.incident_id,
          detected_at: String(oinc.detected_at || nowIso),
          failure_type: oinc.failure_type,
          severity: oinc.severity === 'HIGH' ? 'HIGH' : 'CRITICAL',
          evidence_id: oinc.evidence_id ?? null,
          ledger_entry_id: oinc.ledger_entry_id ?? null,
          sequence_number:
            typeof oinc.sequence_number === 'number' ? oinc.sequence_number : null,
          expected_hash: oinc.expected_hash ?? null,
          actual_hash: oinc.actual_hash ?? null,
          detail: oinc.detail || 'Recovered ORACLE ZERO integrity incident.',
          persistence_scope: 'OPERATOR_FIRESTORE_REST',
        });
        recoveredOracleIncidents += 1;
      }
    }

    let recoveredOracleExports = 0;
    for (const exp of fetched.oracleExports ?? []) {
      if (!exp || !exp.export_id || !exp.report_id) continue;
      if (!store.oracleExports.some((x) => x.export_id === exp.export_id)) {
        store.oracleExports.push({
          export_id: exp.export_id,
          report_id: exp.report_id,
          investigation_id: exp.investigation_id ?? null,
          format: exp.format === 'CSV' ? 'CSV' : 'JSON',
          generated_at: String(exp.generated_at || nowIso),
          generated_by: String(exp.generated_by || 'recovered-admin'),
          evidence_count: Number(exp.evidence_count ?? 0),
          evidence_ids: Array.isArray(exp.evidence_ids)
            ? exp.evidence_ids.map(String)
            : [],
          source_modules: Array.isArray(exp.source_modules)
            ? exp.source_modules
            : [],
          chain_integrity_status: exp.chain_integrity_status ?? 'NOT_VERIFIED',
          export_digest: String(exp.export_digest ?? '0'.repeat(64)),
          audit_record_id: String(exp.audit_record_id ?? ''),
          oracle_evidence_id: exp.oracle_evidence_id ?? null,
          contains_synthetic_demo_data: Boolean(exp.contains_synthetic_demo_data),
          persistence_scope: 'OPERATOR_FIRESTORE_REST',
          limitations_notice:
            exp.limitations_notice ??
            'Recovered ORACLE ZERO controlled export metadata.',
        });
        recoveredOracleExports += 1;
      }
    }

    // 10. Recompute risk scores deterministically across all seen agents, falling back to fetched risk score metadata
    const seenAgents = new Set<string>([
      ...store.phantomThreatEvents.map((e) => e.agent_id),
      ...store.phantomIncidents.map((i) => i.agent_id),
      ...(fetched.riskScores ?? []).map((r) => r.agent_id),
    ]);
    for (const agentId of seenAgents) {
      PhantomNetService.calculateAgentRisk(store, agentId);
    }
    for (const rs of fetched.riskScores ?? []) {
      if (!rs.agent_id) continue;
      const cur = store.phantomRiskScores.find((r) => r.agent_id === rs.agent_id);
      if (cur && cur.contributing_signals.length === 0 && typeof rs.score === 'number') {
        cur.score = rs.score;
        cur.severity = rs.severity ?? cur.severity;
        cur.critical_floor_locked = Boolean(rs.critical_floor_locked);
        cur.explanation = rs.explanation ?? cur.explanation;
      }
    }

    statusState.persistence_mode = 'FIRESTORE_REST';
    statusState.firestore_connection_status = 'OPERATOR_TOKEN_VERIFIED';
    statusState.rehydrated_from_firestore = true;
    statusState.rehydration_status = 'REHYDRATED';
    statusState.recovery_integrity_status = 'VERIFIED_INTACT';
    statusState.last_rehydrated_at = nowIso;
    statusState.last_recovery_error = null;

    return {
      rehydrated_from_firestore: true,
      persistence_mode: 'FIRESTORE_REST',
      recovery_integrity_status: 'VERIFIED_INTACT',
      audit_chain_verified: true,
      audit_chain_tip: AuditService.latestHash(store),
      proofloop_chain_verified: true,
      oracle_ledger_verified: true,
      counts: {
        agents: mergedAgents,
        decoys: mergedDecoys,
        threat_events: mergedEvents,
        incidents: mergedIncidents,
        alerts: mergedAlerts,
        risk_scores: store.phantomRiskScores.length,
        containment_actions: mergedActions,
        ingest_requests: mergedIngestReqs,
        ingest_nonces: mergedIngestNonces,
        ingest_exports: mergedIngestExports,
        access_requests: mergedAccessReqs,
        data_events: mergedDataEvents,
        audit_records: recoveredAuditCount,
        proofloop_verifications: recoveredProofLoopCount,
        proofloop_integrity_incidents: recoveredProofLoopIncidents,
        oracle_evidence: recoveredOracleEvidence,
        oracle_ledger_entries: recoveredOracleLedger,
        oracle_integrity_incidents: recoveredOracleIncidents,
        oracle_exports: recoveredOracleExports,
        scoring_config_loaded: scoringLoaded,
      },
    };
  } catch (err) {
    // Fail closed: restore store completely and mark recovery corrupted
    restorePhantomNetState(store, beforeSnap);
    const msg =
      err instanceof Error
        ? err.message
        : 'Recovery failed closed due to integrity validation error.';
    statusState.rehydration_status = 'FAILED_CLOSED';
    statusState.recovery_integrity_status = 'CORRUPTED_FAIL_CLOSED';
    statusState.last_recovery_error = msg;
    if (err instanceof DurablePersistenceUnavailableError) {
      throw err;
    }
    throw new RecoveryIntegrityError(msg);
  }
}
