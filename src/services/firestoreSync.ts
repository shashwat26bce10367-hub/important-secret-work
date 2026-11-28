import type { User } from 'firebase/auth';
import {
  collection,
  doc,
  getDoc,
  getDocs,
  limit,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
} from 'firebase/firestore';
import { db, handleFirestoreError, OperationType } from '../firebase';
import type {
  AgentOut,
  AgentRiskScoreOut,
  AuditRecordOut,
  ContainmentActionOut,
  ContainmentPolicyOut,
  DataEventOut,
  DecoyResourceOut,
  DestinationOut,
  EnterpriseRole,
  GatewayEvaluateResponse,
  IngestExportEventOut,
  PolicyOut,
  ResourceOut,
  ScoringConfigOut,
  ThreatAlertOut,
  ThreatEventOut,
  ThreatIncidentOut,
} from '../types/api';
import type { SystemConfigState } from '../types/nexus';

/**
 * Stage 3A: Authoritative security, audit, threat, verification, evidence, and
 * recovery collections MUST NEVER be written directly from browser clients.
 * All authoritative writes flow through backend security endpoints using
 * server-side validation and operator-authenticated Firestore REST commits.
 */
export const BROWSER_BLOCKED_AUTHORITATIVE_COLLECTIONS = [
  'agents',
  'credentials',
  'resources',
  'permissions',
  'delegations',
  'policies',
  'access_requests',
  'security_events',
  'threat_incidents',
  'data_events',
  'audit_records',
  'destinations',
  'ingest_requests',
  'ingest_nonces',
  'ingest_exports',
  'phantomnet_decoys',
  'phantomnet_threat_events',
  'phantomnet_incidents',
  'phantomnet_alerts',
  'phantomnet_risk_scores',
  'phantomnet_containment_actions',
  'phantomnet_scoring_config',
  'proofloop_verifications',
  'proofloop_integrity_incidents',
  'oracle_evidence',
  'oracle_ledger_entries',
  'oracle_integrity_incidents',
  'oracle_investigations',
  'oracle_exports',
  'recovery_snapshots',
] as const;

/**
 * Canonical schema reference for PHANTOMNET scoring_config fields persisted
 * exclusively by backend service `server/services/phantomNetPersistence.ts`
 * (aligned with firestore.rules and firebase-blueprint.json).
 */
export const AUTHORITATIVE_PHANTOMNET_SCORING_FIELDS = [
  'window_minutes',
  'decay_half_life_minutes',
  'frequency_threshold_per_minute',
  'auto_contain_on_decoy',
  'auto_contain_on_bypass',
  'auto_contain_critical_threshold',
  'default_containment_duration_minutes',
  'per_signal_caps',
  'weights',
] as const;

export class BrowserDirectWriteForbiddenError extends Error {
  readonly code = 'BROWSER_DIRECT_WRITE_FORBIDDEN';
  readonly collection: string;

  constructor(collectionName: string) {
    super(
      `Direct browser writes to authoritative security collection '${collectionName}' are forbidden. ` +
        `Use authenticated backend API routes so evidence and policy state remain server-validated.`
    );
    this.name = 'BrowserDirectWriteForbiddenError';
    this.collection = collectionName;
  }
}

export function isAuthoritativeCollection(collectionName: string): boolean {
  return (BROWSER_BLOCKED_AUTHORITATIVE_COLLECTIONS as readonly string[]).includes(
    collectionName
  );
}

export function assertBrowserWriteAllowed(collectionName: string): void {
  if (isAuthoritativeCollection(collectionName)) {
    throw new BrowserDirectWriteForbiddenError(collectionName);
  }
}

/**
 * Stage 7F.1 Security Fix: Deterministically resolves the canonical EnterpriseRole
 * allowed when a signed-in user creates their own initial `/users/{uid}` document.
 *
 * - NEVER hardcodes personal email addresses in client code.
 * - NEVER writes legacy `'admin'` or `'user'` strings.
 * - NEVER maps `SECURITY_ADMIN` (or any non-bootstrap role) to `SUPER_ADMIN` or `admin`.
 * - Browser self-registration ALWAYS creates a least-privileged `'VIEWER'` profile;
 *   elevated roles (`SUPER_ADMIN`, `SECURITY_ADMIN`, etc.) must be provisioned through
 *   controlled server-side or Firebase Admin initialization.
 */
export function resolveInitialFirestoreProfileRole(
  _email: string | null | undefined,
  _emailVerified: boolean,
  _serverRbacRole?: EnterpriseRole | null
): 'VIEWER' {
  return 'VIEWER';
}

function isTransientOfflineFirestoreError(error: unknown): boolean {
  const msg =
    error instanceof Error
      ? error.message
      : typeof error === 'string'
      ? error
      : '';
  const lower = msg.toLowerCase();
  return (
    lower.includes('client is offline') ||
    lower.includes('could not reach cloud firestore backend') ||
    lower.includes('failed to get document because the client is offline') ||
    lower.includes('failed to get document from server') ||
    lower.includes('network error') ||
    lower.includes('unavailable')
  );
}

/**
 * Approved non-authoritative browser write: updates ONLY the signed-in user's
 * own `/users/{uid}` displayName, or creates their initial profile document
 * with a canonical, least-privileged EnterpriseRole.
 * Never trusts arbitrary frontend-supplied roles and never overwrites existing roles.
 */
export async function upsertOperatorProfile(
  user: User,
  serverRbacRole?: EnterpriseRole | null
): Promise<void> {
  const path = `users/${user.uid}`;
  const ref = doc(db, 'users', user.uid);
  try {
    const snap = await getDoc(ref);
    const displayName = (user.displayName || user.email || 'Operator').slice(0, 120);
    if (!snap.exists()) {
      const canonicalRole = resolveInitialFirestoreProfileRole(
        user.email,
        user.emailVerified === true,
        serverRbacRole
      );
      await setDoc(ref, {
        uid: user.uid,
        email: user.email || '',
        displayName,
        role: canonicalRole,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    } else {
      await updateDoc(ref, {
        displayName,
        updatedAt: serverTimestamp(),
      });
    }
  } catch (error) {
    if (isTransientOfflineFirestoreError(error)) {
      return;
    }
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

/**
 * Approved non-authoritative browser write: persists UI control-plane preferences
 * in `/system_config/primary` (enforced by Firestore rules to admin-only).
 */
export async function persistSystemConfigToFirestore(
  user: User,
  config: SystemConfigState
): Promise<void> {
  const configId = 'primary';
  const path = `system_config/${configId}`;
  const ref = doc(db, 'system_config', configId);
  const rotation = Math.max(1, Math.min(168, Math.round(config.ed25519RotationHours)));
  const maxDepth = Math.max(1, Math.min(6, Math.round(config.maxDelegationDepth)));
  const retention = Math.max(1, Math.min(3650, Math.round(config.evidenceRetentionDays)));

  try {
    const snap = await getDoc(ref);
    if (!snap.exists()) {
      await setDoc(ref, {
        id: configId,
        ed25519RotationHours: rotation,
        maxDelegationDepth: maxDepth,
        autoQuarantineOnDecoy: Boolean(config.autoQuarantineOnDecoy),
        strictDlpInspection: Boolean(config.strictDlpInspection),
        evidenceRetentionDays: retention,
        ownerUid: user.uid,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
    } else {
      await updateDoc(ref, {
        ed25519RotationHours: rotation,
        maxDelegationDepth: maxDepth,
        autoQuarantineOnDecoy: Boolean(config.autoQuarantineOnDecoy),
        strictDlpInspection: Boolean(config.strictDlpInspection),
        evidenceRetentionDays: retention,
        updatedAt: serverTimestamp(),
      });
    }
  } catch (error) {
    if (isTransientOfflineFirestoreError(error)) {
      return;
    }
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export interface FirestoreConfigAndCountsResult {
  auditCount: number | null;
  auditCountUnavailableReason: string | null;
  configDoc: Partial<SystemConfigState> | null;
}

function redactSafeTelemetryMessage(error: unknown): string {
  const raw =
    error instanceof Error
      ? error.message
      : typeof error === 'string'
      ? error
      : 'Firestore query unavailable';
  return raw
    .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, 'Bearer [REDACTED]')
    .replace(/AIza[A-Za-z0-9_-]{12,}/g, '[REDACTED_API_KEY]')
    .replace(/tf_(?:demo|live|agent|admin)_[A-Za-z0-9_-]+/gi, '[REDACTED_KEY]')
    .slice(0, 220);
}

/**
 * Approved read-only Firestore helper: reads operator-owned audit count and
 * control-plane preferences without performing any browser-side mutations.
 *
 * Non-fatal degradation rule: failures in the secondary `audit_records` count
 * query (missing composite index, permission rules, offline/network errors)
 * degrade cleanly (`auditCount: null`) so operator sign-in, `system_config`,
 * and `/system/rehydrate` are never blocked.
 */
export async function loadFirestoreConfigAndCounts(
  user: User
): Promise<FirestoreConfigAndCountsResult> {
  let auditCount: number | null = null;
  let auditCountUnavailableReason: string | null = null;
  try {
    const q = query(
      collection(db, 'audit_records'),
      where('ownerUid', '==', user.uid),
      orderBy('createdAt', 'desc'),
      limit(25)
    );
    const snap = await getDocs(q);
    auditCount = snap.size;
  } catch (error) {
    auditCount = null;
    auditCountUnavailableReason = redactSafeTelemetryMessage(error);
    console.warn(
      '[TrustFabric] Non-fatal audit_records count hydration skipped:',
      auditCountUnavailableReason
    );
  }

  const cfgPath = 'system_config/primary';
  let configDoc: Partial<SystemConfigState> | null = null;
  try {
    const snap = await getDoc(doc(db, 'system_config', 'primary'));
    if (snap.exists()) {
      const data = snap.data();
      configDoc = {
        ed25519RotationHours: Number(data.ed25519RotationHours || 12),
        maxDelegationDepth: Number(data.maxDelegationDepth || 3),
        autoQuarantineOnDecoy: Boolean(data.autoQuarantineOnDecoy),
        strictDlpInspection: Boolean(data.strictDlpInspection),
        evidenceRetentionDays: Number(data.evidenceRetentionDays || 365),
      };
    }
  } catch (error) {
    if (
      error instanceof Error &&
      !error.message.includes('Missing or insufficient permissions') &&
      !isTransientOfflineFirestoreError(error)
    ) {
      handleFirestoreError(error, OperationType.GET, cfgPath);
    }
  }

  return { auditCount, auditCountUnavailableReason, configDoc };
}

// ============================================================================
// Stage 3A Hardened Guards — All Direct Browser Writes to Authoritative
// Security, Audit, Threat, Verification, and Evidence Collections Blocked.
// ============================================================================

export async function persistGatewayAuditToFirestore(
  _user: User,
  _res: GatewayEvaluateResponse,
  _latestAudit?: AuditRecordOut
): Promise<never> {
  assertBrowserWriteAllowed('audit_records');
  throw new BrowserDirectWriteForbiddenError('audit_records');
}

export async function syncAdminCatalogToFirestore(
  _user: User,
  _agents: AgentOut[],
  _resources: ResourceOut[],
  _policies: PolicyOut[],
  _events: DataEventOut[],
  _audits: AuditRecordOut[]
): Promise<never> {
  assertBrowserWriteAllowed('audit_records');
  throw new BrowserDirectWriteForbiddenError('audit_records');
}

export async function syncDestinationsToFirestore(
  _user: User,
  _destinations: DestinationOut[]
): Promise<never> {
  assertBrowserWriteAllowed('destinations');
  throw new BrowserDirectWriteForbiddenError('destinations');
}

export async function persistSecureIngestTransactionToFirestore(
  _user: User,
  _exportEvent: IngestExportEventOut,
  _nonceKey: string,
  _nonceValue: string
): Promise<never> {
  assertBrowserWriteAllowed('ingest_exports');
  throw new BrowserDirectWriteForbiddenError('ingest_exports');
}

export async function syncPhantomNetToFirestore(
  _user: User,
  _payload: {
    decoys: DecoyResourceOut[];
    threats: ThreatEventOut[];
    incidents: ThreatIncidentOut[];
    alerts: ThreatAlertOut[];
    riskScores?: AgentRiskScoreOut[];
    scoringConfig?: ScoringConfigOut | null;
    containmentPolicy?: ContainmentPolicyOut | null;
  }
): Promise<never> {
  assertBrowserWriteAllowed('phantomnet_threat_events');
  throw new BrowserDirectWriteForbiddenError('phantomnet_threat_events');
}

export async function persistContainmentActionToFirestore(
  _user: User,
  _action: ContainmentActionOut
): Promise<never> {
  assertBrowserWriteAllowed('phantomnet_containment_actions');
  throw new BrowserDirectWriteForbiddenError('phantomnet_containment_actions');
}
