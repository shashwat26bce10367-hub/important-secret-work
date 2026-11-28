import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { getApp, getApps, initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import {
  getConfig,
  getSecretSecurityIssues,
  isBootstrapAdminIdentity,
  isProductionEnvironment,
} from '../config.ts';
import { constantTimeEquals, sha256Hex } from './hashing.ts';
import { getRequestCorrelationId, securityLog } from './logger.ts';
import { safeOutboundFetch } from './outboundGuard.ts';
import {
  canAccessUserRecord,
  getPermissionsForRole,
  hasPermission,
  legacyRoleFromEnterpriseRole,
  normalizeEnterpriseRole,
  type EnterpriseRole,
  type Permission,
} from './rbac.ts';
import {
  clearPrincipalSessionRevocationsForTests,
  getMfaEnforcementConfig,
  isPrincipalSessionRevoked,
  recordFailedAuthenticationAttempt,
} from './mfaEnforcement.ts';

export interface VerifiedFirebaseClaims {
  uid: string;
  email: string;
  email_verified: boolean;
  name?: string;
  admin?: boolean;
  role?: string;
  rbac_role?: EnterpriseRole;
  iss?: string;
  aud?: string;
  exp?: number;
  iat?: number;
  auth_time?: number;
  mfa_enrolled?: boolean;
  second_factor?: string | null;
}

export type FirebaseTokenVerifier = (
  token: string
) => Promise<VerifiedFirebaseClaims>;

export type UserRoleLookup = (
  uid: string,
  firebaseIdToken: string
) => Promise<EnterpriseRole | 'admin' | 'user' | null>;

export interface MfaReadinessStatus {
  status: 'NOT_CONFIGURED' | 'ENROLLED';
  enrolled: boolean;
  second_factor: string | null;
  enforcement_supported: boolean;
  platform_limitation: string;
}

export interface CustomClaimsCapabilityStatus {
  supported_in_current_runtime: false;
  status: 'BLOCKED_BY_PLATFORM_LIMITATION';
  verified_claims_honored_on_read: true;
  reason: string;
}

const TOKEN_CLOCK_SKEW_SECONDS = 300;

function getFirebaseAdminApp() {
  const cfg = getConfig();
  if (getApps().length > 0) {
    return getApp();
  }
  return initializeApp({
    projectId: cfg.firebaseProjectId,
  });
}

export interface UserRoleWriteRequest {
  targetUid: string;
  role: EnterpriseRole;
  actorFirebaseIdToken: string;
  actorUid?: string;
  email?: string;
  displayName?: string;
}

export interface UserRoleWriteResult {
  persisted: boolean;
  persistence_mode: 'FIRESTORE_REST' | 'TEST_MOCK_PROCESS_LOCAL' | 'UNAVAILABLE';
  document_path: string;
  durable_across_restart: boolean;
}

export type UserRolePersistenceWriter = (
  req: UserRoleWriteRequest
) => Promise<UserRoleWriteResult>;

export class RolePersistenceError extends Error {
  readonly code:
    | 'ROLE_PERSISTENCE_FAILURE'
    | 'DURABLE_ROLE_PERSISTENCE_UNAVAILABLE';
  constructor(
    message: string,
    code:
      | 'ROLE_PERSISTENCE_FAILURE'
      | 'DURABLE_ROLE_PERSISTENCE_UNAVAILABLE' = 'ROLE_PERSISTENCE_FAILURE'
  ) {
    super(message);
    this.name = 'RolePersistenceError';
    this.code = code;
  }
}

let customVerifier: FirebaseTokenVerifier | null = null;
let customUserRoleLookup: UserRoleLookup | null = null;
let customUserRoleWriter: UserRolePersistenceWriter | null = null;

// Process-local cache of verified SUPER_ADMIN role assignments (used for immediate
// intra-process consistency AFTER authoritative Firestore REST persistence succeeds).
const operatorRoleOverrides = new Map<
  string,
  {
    role: EnterpriseRole;
    updated_at: string;
    updated_by: string;
    email?: string;
    persistence_mode?: 'FIRESTORE_REST' | 'TEST_MOCK_PROCESS_LOCAL';
  }
>();

// Bounded in-memory revocation registry for local development/test HMAC admin sessions.
// Maps session jti (or SHA-256 token digest fallback) -> expiry epoch seconds.
const revokedSessionRegistry = new Map<string, number>();

function pruneRevokedSessions(nowSeconds: number): void {
  if (revokedSessionRegistry.size === 0) return;
  for (const [key, exp] of revokedSessionRegistry.entries()) {
    if (exp <= nowSeconds) {
      revokedSessionRegistry.delete(key);
    }
  }
}

export function clearRevokedSessionsForTests(): void {
  revokedSessionRegistry.clear();
  clearPrincipalSessionRevocationsForTests();
}

export function getRevokedSessionsCount(): number {
  pruneRevokedSessions(Math.floor(Date.now() / 1000));
  return revokedSessionRegistry.size;
}

export function clearOperatorRoleOverridesForTests(): void {
  operatorRoleOverrides.clear();
}

export function setOperatorRoleOverride(
  uid: string,
  role: EnterpriseRole,
  updatedBy: string,
  email?: string
): {
  uid: string;
  rbac_role: EnterpriseRole;
  updated_at: string;
  updated_by: string;
  email?: string;
} {
  const nowIso = new Date().toISOString();
  const entry = {
    role,
    updated_at: nowIso,
    updated_by: updatedBy,
    email,
  };
  operatorRoleOverrides.set(uid, entry);
  return {
    uid,
    rbac_role: role,
    updated_at: nowIso,
    updated_by: updatedBy,
    email,
  };
}

export function getOperatorRoleOverride(uid: string): {
  role: EnterpriseRole;
  updated_at: string;
  updated_by: string;
  email?: string;
  persistence_mode?: 'FIRESTORE_REST' | 'TEST_MOCK_PROCESS_LOCAL';
} | null {
  return operatorRoleOverrides.get(uid) ?? null;
}

export function setFirebaseTokenVerifierForTests(
  verifier: FirebaseTokenVerifier | null
): void {
  customVerifier = verifier;
}

export function setUserRoleLookupForTests(lookup: UserRoleLookup | null): void {
  customUserRoleLookup = lookup;
}

export function setUserRolePersistenceWriterForTests(
  writer: UserRolePersistenceWriter | null
): void {
  customUserRoleWriter = writer;
}

/**
 * Persists a SUPER_ADMIN-authorized canonical EnterpriseRole change to Cloud Firestore
 * `/users/{targetUid}` using the SUPER_ADMIN's verified Firebase ID token via Firestore REST
 * atomic `:commit` with server `REQUEST_TIME` transforms.
 *
 * Fail-closed:
 * - Requires a verified Firebase operator token (local HMAC/X-Admin-Key cannot persist durably).
 * - If Firestore REST rejects or fails, throws RolePersistenceError and NEVER mutates
 *   in-memory role overrides or claims persistence succeeded.
 */
export async function persistOperatorRoleAssignment(params: {
  targetUid: string;
  role: EnterpriseRole;
  actorLabel: string;
  actorUid?: string;
  actorFirebaseIdToken: string | null;
  email?: string;
  displayName?: string;
}): Promise<{
  uid: string;
  rbac_role: EnterpriseRole;
  updated_at: string;
  updated_by: string;
  email?: string;
  persistence_mode: 'FIRESTORE_REST' | 'TEST_MOCK_PROCESS_LOCAL';
  durable_across_restart: boolean;
  document_path: string;
}> {
  if (!/^[a-zA-Z0-9_-]{1,128}$/.test(params.targetUid)) {
    throw new RolePersistenceError('Invalid target UID format.');
  }

  const documentPath = `users/${params.targetUid}`;

  if (!params.actorFirebaseIdToken) {
    throw new RolePersistenceError(
      'Durable role persistence requires a verified SUPER_ADMIN Firebase ID token. Starter Tier has no autonomous backend Firestore writer; failing closed rather than storing an ephemeral RAM-only role.',
      'DURABLE_ROLE_PERSISTENCE_UNAVAILABLE'
    );
  }

  let writeResult: UserRoleWriteResult;

  if (customUserRoleWriter) {
    try {
      writeResult = await customUserRoleWriter({
        targetUid: params.targetUid,
        role: params.role,
        actorFirebaseIdToken: params.actorFirebaseIdToken,
        actorUid: params.actorUid,
        email: params.email,
        displayName: params.displayName,
      });
    } catch (err) {
      throw new RolePersistenceError(
        err instanceof Error
          ? err.message
          : 'Authoritative Firestore role write failed closed.',
        'ROLE_PERSISTENCE_FAILURE'
      );
    }
    if (!writeResult.persisted) {
      throw new RolePersistenceError(
        'Authoritative Firestore role persistence returned persisted=false; failing closed.',
        'ROLE_PERSISTENCE_FAILURE'
      );
    }
  } else if (
    customVerifier &&
    process.env.ALLOW_FIRESTORE_ROLE_REST_IN_TESTS !== 'true'
  ) {
    // Unit-test mock verifier active without a Firestore REST writer injected:
    // allow process-local test verification while honestly marking non-durable.
    writeResult = {
      persisted: true,
      persistence_mode: 'TEST_MOCK_PROCESS_LOCAL',
      document_path: documentPath,
      durable_across_restart: false,
    };
  } else {
    writeResult = await commitFirestoreUserRoleViaRest({
      targetUid: params.targetUid,
      role: params.role,
      actorFirebaseIdToken: params.actorFirebaseIdToken,
      actorUid: params.actorUid,
      email: params.email,
      displayName: params.displayName,
    });
  }

  const nowIso = new Date().toISOString();
  const mode: 'FIRESTORE_REST' | 'TEST_MOCK_PROCESS_LOCAL' =
    writeResult.persistence_mode === 'FIRESTORE_REST'
      ? 'FIRESTORE_REST'
      : 'TEST_MOCK_PROCESS_LOCAL';

  operatorRoleOverrides.set(params.targetUid, {
    role: params.role,
    updated_at: nowIso,
    updated_by: params.actorLabel,
    email: params.email,
    persistence_mode: mode,
  });

  return {
    uid: params.targetUid,
    rbac_role: params.role,
    updated_at: nowIso,
    updated_by: params.actorLabel,
    email: params.email,
    persistence_mode: mode,
    durable_across_restart: writeResult.durable_across_restart,
    document_path: writeResult.document_path,
  };
}

async function commitFirestoreUserRoleViaRest(
  req: UserRoleWriteRequest
): Promise<UserRoleWriteResult> {
  const cfg = getConfig();
  const dbPrefix = `projects/${cfg.firebaseProjectId}/databases/${cfg.firestoreDatabaseId}/documents`;
  const docName = `${dbPrefix}/users/${req.targetUid}`;
  const docGetUrl = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
    cfg.firebaseProjectId
  )}/databases/${encodeURIComponent(
    cfg.firestoreDatabaseId
  )}/documents/users/${encodeURIComponent(req.targetUid)}`;
  const commitUrl = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
    cfg.firebaseProjectId
  )}/databases/${encodeURIComponent(
    cfg.firestoreDatabaseId
  )}/documents:commit`;

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  try {
    // 1. Probe whether /users/{targetUid} already exists so we choose update vs create cleanly
    const getRes = await safeOutboundFetch(
      docGetUrl,
      {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${req.actorFirebaseIdToken}`,
        },
        signal: controller.signal,
      },
      { timeoutMs: 5000 }
    );

    if (getRes.status !== 200 && getRes.status !== 404) {
      throw new RolePersistenceError(
        `Firestore role pre-check failed with HTTP ${getRes.status}.`,
        'ROLE_PERSISTENCE_FAILURE'
      );
    }

    const exists = getRes.status === 200;
    const writes: unknown[] = [];

    if (exists) {
      writes.push({
        update: {
          name: docName,
          fields: {
            role: { stringValue: req.role },
          },
        },
        updateMask: {
          fieldPaths: ['role'],
        },
        updateTransforms: [
          {
            fieldPath: 'updatedAt',
            setToServerValue: 'REQUEST_TIME',
          },
        ],
        currentDocument: { exists: true },
      });
    } else {
      const safeEmail = (req.email || `${req.targetUid}@operator.local`)
        .trim()
        .slice(0, 254);
      const safeDisplayName = (
        req.displayName ||
        req.email ||
        req.targetUid
      )
        .trim()
        .slice(0, 120);
      writes.push({
        update: {
          name: docName,
          fields: {
            uid: { stringValue: req.targetUid },
            email: { stringValue: safeEmail },
            displayName: { stringValue: safeDisplayName },
            role: { stringValue: req.role },
          },
        },
        updateTransforms: [
          {
            fieldPath: 'createdAt',
            setToServerValue: 'REQUEST_TIME',
          },
          {
            fieldPath: 'updatedAt',
            setToServerValue: 'REQUEST_TIME',
          },
        ],
        currentDocument: { exists: false },
      });
    }

    const commitRes = await safeOutboundFetch(
      commitUrl,
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${req.actorFirebaseIdToken}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({ writes }),
        signal: controller.signal,
      },
      { timeoutMs: 5000, expectJsonContentType: true }
    );

    if (!commitRes.ok) {
      throw new RolePersistenceError(
        `Firestore role commit failed with HTTP ${commitRes.status}.`,
        'ROLE_PERSISTENCE_FAILURE'
      );
    }

    return {
      persisted: true,
      persistence_mode: 'FIRESTORE_REST',
      document_path: `users/${req.targetUid}`,
      durable_across_restart: true,
    };
  } catch (err) {
    if (err instanceof RolePersistenceError) {
      throw err;
    }
    throw new RolePersistenceError(
      err instanceof Error
        ? `Firestore role persistence unreachable: ${err.message}`
        : 'Firestore role persistence unreachable.',
      'ROLE_PERSISTENCE_FAILURE'
    );
  } finally {
    clearTimeout(timeout);
  }
}

export function getCustomClaimsCapabilityStatus(): CustomClaimsCapabilityStatus {
  return {
    supported_in_current_runtime: false,
    status: 'BLOCKED_BY_PLATFORM_LIMITATION',
    verified_claims_honored_on_read: true,
    reason:
      'Firebase Admin SDK IAM service-account credentials are unavailable on Google AI Studio Starter Tier; custom claims cannot be minted from this runtime, though cryptographically verified custom claims present on Firebase ID tokens are honored.',
  };
}

export function getMfaReadinessStatus(
  claims?: VerifiedFirebaseClaims | null
): MfaReadinessStatus {
  const mfaCfg = getMfaEnforcementConfig();
  const enforcementActive = mfaCfg.mode === 'enforced';
  if (claims?.mfa_enrolled === true && claims.second_factor) {
    return {
      status: 'ENROLLED',
      enrolled: true,
      second_factor: claims.second_factor,
      enforcement_supported: enforcementActive,
      platform_limitation: enforcementActive
        ? 'Identity Platform second-factor claim verified and server-side MFA enforcement is active.'
        : 'Identity Platform second-factor claim detected on verified token; server-side MFA enrollment administration requires Identity Platform (Blaze billing tier).',
    };
  }
  return {
    status: 'NOT_CONFIGURED',
    enrolled: false,
    second_factor: null,
    enforcement_supported: enforcementActive,
    platform_limitation: enforcementActive
      ? 'Server-side privileged MFA enforcement is active; operator must enroll a second factor via Identity Platform.'
      : 'Firebase Authentication MFA requires Google Cloud Identity Platform (Blaze billing tier). MFA is NOT configured and NOT simulated on this Starter Tier runtime.',
  };
}

/**
 * Validates critical JWT claims on any verified Firebase ID token envelope
 * (UID binding, issuer, audience, expiration, issued-at skew). Fail-closed.
 */
export function validateVerifiedFirebaseClaimsEnvelope(
  claims: VerifiedFirebaseClaims
): VerifiedFirebaseClaims {
  const cfg = getConfig();
  const uid = (claims.uid || '').trim();
  if (!uid || uid.length > 128) {
    throw new Error('Firebase token missing valid uid subject.');
  }

  const expectedIssuer = `https://securetoken.google.com/${cfg.firebaseProjectId}`;
  if (claims.iss !== undefined && claims.iss !== expectedIssuer) {
    throw new Error('Firebase token issuer mismatch.');
  }
  if (claims.aud !== undefined && claims.aud !== cfg.firebaseProjectId) {
    throw new Error('Firebase token audience mismatch.');
  }

  const nowSeconds = Math.floor(Date.now() / 1000);
  if (claims.exp !== undefined) {
    if (!Number.isFinite(claims.exp) || claims.exp <= nowSeconds) {
      throw new Error('Firebase token is expired.');
    }
  }
  if (claims.iat !== undefined) {
    if (
      !Number.isFinite(claims.iat) ||
      claims.iat > nowSeconds + TOKEN_CLOCK_SKEW_SECONDS
    ) {
      throw new Error('Firebase token issued-at timestamp is invalid.');
    }
  }
  if (claims.auth_time !== undefined) {
    if (
      !Number.isFinite(claims.auth_time) ||
      claims.auth_time > nowSeconds + TOKEN_CLOCK_SKEW_SECONDS
    ) {
      throw new Error('Firebase token auth_time timestamp is invalid.');
    }
  }

  return {
    ...claims,
    uid,
    email: (claims.email || '').trim().toLowerCase(),
    email_verified: claims.email_verified === true,
  };
}

export async function verifyFirebaseIdToken(
  token: string
): Promise<VerifiedFirebaseClaims> {
  if (!token || typeof token !== 'string' || !token.trim()) {
    throw new Error('Empty Firebase ID token.');
  }
  if (customVerifier) {
    const mockClaims = await customVerifier(token);
    return validateVerifiedFirebaseClaimsEnvelope(mockClaims);
  }
  const app = getFirebaseAdminApp();
  const decoded = await getAuth(app).verifyIdToken(token);
  const rawRole =
    typeof decoded.role === 'string'
      ? decoded.role.trim()
      : typeof decoded.rbac_role === 'string'
      ? decoded.rbac_role.trim()
      : undefined;

  const firebaseSection = decoded.firebase as
    | { sign_in_second_factor?: string }
    | undefined;
  const secondFactor =
    typeof firebaseSection?.sign_in_second_factor === 'string' &&
    firebaseSection.sign_in_second_factor.trim().length > 0
      ? firebaseSection.sign_in_second_factor.trim()
      : null;

  return validateVerifiedFirebaseClaimsEnvelope({
    uid: decoded.uid,
    email: (decoded.email || '').trim().toLowerCase(),
    email_verified: decoded.email_verified === true,
    name: typeof decoded.name === 'string' ? decoded.name : undefined,
    admin: decoded.admin === true,
    role: rawRole,
    iss: typeof decoded.iss === 'string' ? decoded.iss : undefined,
    aud: typeof decoded.aud === 'string' ? decoded.aud : undefined,
    exp: typeof decoded.exp === 'number' ? decoded.exp : undefined,
    iat: typeof decoded.iat === 'number' ? decoded.iat : undefined,
    auth_time:
      typeof decoded.auth_time === 'number' ? decoded.auth_time : undefined,
    mfa_enrolled: secondFactor !== null,
    second_factor: secondFactor,
  });
}

async function lookupFirestoreUserRole(
  uid: string,
  firebaseIdToken: string
): Promise<EnterpriseRole | null> {
  if (customUserRoleLookup) {
    try {
      const lookedUp = await customUserRoleLookup(uid, firebaseIdToken);
      return lookedUp ? normalizeEnterpriseRole(lookedUp) : null;
    } catch {
      return null;
    }
  }

  if (
    customVerifier &&
    process.env.ALLOW_FIRESTORE_ROLE_REST_IN_TESTS !== 'true'
  ) {
    return null;
  }

  if (!/^[a-zA-Z0-9_-]{1,128}$/.test(uid)) {
    return null;
  }

  const cfg = getConfig();
  const url = `https://firestore.googleapis.com/v1/projects/${encodeURIComponent(
    cfg.firebaseProjectId
  )}/databases/${encodeURIComponent(
    cfg.firestoreDatabaseId
  )}/documents/users/${encodeURIComponent(uid)}`;

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 3000);
  try {
    const res = await safeOutboundFetch(
      url,
      {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${firebaseIdToken}`,
        },
        signal: controller.signal,
      },
      { timeoutMs: 3000, expectJsonContentType: true }
    );
    if (!res.ok) {
      return null;
    }
    const docJson = (await res.json()) as {
      fields?: {
        uid?: { stringValue?: string };
        role?: { stringValue?: string };
      };
    };
    const docUid = docJson.fields?.uid?.stringValue;
    const role = docJson.fields?.role?.stringValue;
    if (docUid !== uid || !role) {
      return null;
    }
    return normalizeEnterpriseRole(role);
  } catch {
    return null;
  } finally {
    clearTimeout(timeout);
  }
}

export async function lookupAuthoritativeFirestoreUserRole(
  uid: string,
  firebaseIdToken: string
): Promise<EnterpriseRole | null> {
  return lookupFirestoreUserRole(uid, firebaseIdToken);
}

/**
 * Resolves the canonical 5-role enterprise RBAC role for a cryptographically verified Firebase operator.
 * Stage 3.5 Authoritative Resolution Precedence (strictly server-side, fail-closed):
 * 1. Unverified email -> VIEWER (fail closed)
 * 2. Server-configured bootstrap admin email -> SUPER_ADMIN
 * 3. Immediate server-verified SUPER_ADMIN role override cache (updated atomically on durable commit)
 * 4. Authoritative Firestore /users/{uid}.role document (survives restarts; overrides stale JWT custom claims!)
 * 5. Verified Firebase Custom Claims ONLY when no authoritative Firestore/override record exists
 *    (legacy boolean `admin: true` or string `role: 'admin'` resolves to SECURITY_ADMIN, never SUPER_ADMIN)
 * 6. Default -> VIEWER
 */
export async function resolveEnterpriseOperatorRole(
  claims: VerifiedFirebaseClaims,
  firebaseIdToken?: string
): Promise<EnterpriseRole> {
  if (!claims.email_verified) {
    return 'VIEWER';
  }

  const cfg = getConfig();
  if (
    isBootstrapAdminIdentity(
      cfg,
      claims.uid,
      claims.email,
      claims.email_verified === true
    )
  ) {
    securityLog('info', 'bootstrap_super_admin_resolved', {
      uid: claims.uid,
      matchedByUid: Boolean(cfg.bootstrapAdminUid),
      matchedByEmail: Boolean(cfg.bootstrapAdminEmail),
    });
    return 'SUPER_ADMIN';
  }

  // 3. Authoritative durable Firestore /users/{uid}.role is queried FIRST when
  //    firebaseIdToken is present so external Firestore downgrades immediately defeat
  //    both stale JWT custom claims AND stale process-local override entries.
  //    (Exception: TEST_MOCK_PROCESS_LOCAL only occurs in unit tests that mocked
  //     the token verifier without injecting a durable Firestore writer mock.)
  const existingOverride = operatorRoleOverrides.get(claims.uid);
  if (existingOverride?.persistence_mode === 'TEST_MOCK_PROCESS_LOCAL') {
    return existingOverride.role;
  }

  if (firebaseIdToken) {
    const firestoreRole = await lookupFirestoreUserRole(
      claims.uid,
      firebaseIdToken
    );
    if (firestoreRole !== null) {
      if (existingOverride && existingOverride.role !== firestoreRole) {
        operatorRoleOverrides.delete(claims.uid);
      }
      return firestoreRole;
    }
  }

  // 4. Fallback process-local verified override cache (used when Firestore lookup
  //    returns null in mock-verifier unit tests or immediately before read visibility)
  const override = operatorRoleOverrides.get(claims.uid);
  if (override) {
    return override.role;
  }

  // 5. Verified Firebase Custom Claims fallback ONLY when no authoritative Firestore record exists.
  //    Note: legacy boolean `admin: true` maps to SECURITY_ADMIN (never silently elevated to SUPER_ADMIN).
  if (claims.rbac_role) {
    return normalizeEnterpriseRole(claims.rbac_role);
  }
  if (typeof claims.role === 'string' && claims.role.trim().length > 0) {
    const normalizedClaimRole = normalizeEnterpriseRole(claims.role);
    if (normalizedClaimRole !== 'VIEWER') {
      return normalizedClaimRole;
    }
  }
  if (claims.admin === true) {
    return 'SECURITY_ADMIN';
  }

  return 'VIEWER';
}

export async function resolveFirebaseOperatorRole(
  claims: VerifiedFirebaseClaims,
  firebaseIdToken?: string
): Promise<'admin' | 'user'> {
  const enterpriseRole = await resolveEnterpriseOperatorRole(
    claims,
    firebaseIdToken
  );
  return legacyRoleFromEnterpriseRole(enterpriseRole);
}

interface AdminHmacPayload {
  jti?: string;
  iat?: number;
  exp?: number;
  role?: string;
  rbac_role?: EnterpriseRole;
  sub?: string;
}

function decodeVerifiedHmacPayload(token: string): AdminHmacPayload | null {
  try {
    const cfg = getConfig();
    if (getSecretSecurityIssues(cfg).length > 0 || !cfg.sessionSecret.trim()) {
      return null;
    }
    const idx = token.indexOf('.');
    if (idx <= 0) return null;
    const b64 = token.slice(0, idx);
    const sig = token.slice(idx + 1);
    const expected = crypto
      .createHmac('sha256', cfg.sessionSecret)
      .update(b64, 'ascii')
      .digest('hex');
    if (!constantTimeEquals(sig, expected)) {
      return null;
    }
    const payload = JSON.parse(
      Buffer.from(b64, 'base64url').toString('utf8')
    ) as AdminHmacPayload;
    if (payload.role !== 'Administrator') return null;
    return payload;
  } catch {
    return null;
  }
}

export function issueAdminSessionToken(
  operatorId = 'admin',
  ttlSeconds = 3600,
  rbacRole: EnterpriseRole = 'SUPER_ADMIN'
): string {
  const cfg = getConfig();
  if (isProductionEnvironment(cfg.env)) {
    throw new Error(
      'Local HMAC admin session issuance is disabled in production; use verified Firebase administrator identity.'
    );
  }
  if (getSecretSecurityIssues(cfg).length > 0 || !cfg.sessionSecret.trim()) {
    throw new Error(
      'Cannot issue admin session token with invalid secret configuration.'
    );
  }
  const nowSeconds = Math.floor(Date.now() / 1000);
  const payload: AdminHmacPayload = {
    jti: crypto.randomUUID(),
    iat: nowSeconds,
    exp: nowSeconds + ttlSeconds,
    role: 'Administrator',
    rbac_role: rbacRole,
    sub: operatorId,
  };
  const b64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', cfg.sessionSecret)
    .update(b64, 'ascii')
    .digest('hex');
  return `${b64}.${sig}`;
}

export function revokeAdminSessionToken(token: string): boolean {
  const payload = decodeVerifiedHmacPayload(token);
  if (!payload) {
    return false;
  }
  const nowSeconds = Math.floor(Date.now() / 1000);
  pruneRevokedSessions(nowSeconds);
  const exp = Math.max(Number(payload.exp || 0), nowSeconds + 60);
  const hashKey = `hash:${sha256Hex(token)}`;
  revokedSessionRegistry.set(hashKey, exp);
  if (payload.jti) {
    revokedSessionRegistry.set(`jti:${payload.jti}`, exp);
  }
  return true;
}

function verifyAdminSessionPayload(token: string): AdminHmacPayload | null {
  try {
    const cfg = getConfig();
    if (isProductionEnvironment(cfg.env)) {
      return null;
    }
    const payload = decodeVerifiedHmacPayload(token);
    if (!payload) return null;
    const nowSeconds = Math.floor(Date.now() / 1000);
    if (Number(payload.exp || 0) < nowSeconds) return null;

    pruneRevokedSessions(nowSeconds);
    const hashKey = `hash:${sha256Hex(token)}`;
    if (
      revokedSessionRegistry.has(hashKey) ||
      (payload.jti && revokedSessionRegistry.has(`jti:${payload.jti}`))
    ) {
      return null;
    }
    return payload;
  } catch {
    return null;
  }
}

export function verifyAdminSessionToken(token: string): string | null {
  const payload = verifyAdminSessionPayload(token);
  return payload ? String(payload.sub || 'admin') : null;
}

export function extractBearerToken(req: Request): string | null {
  const auth = req.header('authorization') || req.header('Authorization');
  if (!auth) return null;
  if (auth.toLowerCase().startsWith('bearer ')) {
    return auth.slice(7).trim() || null;
  }
  return null;
}

export interface AuthenticatedOperator {
  actorLabel: string;
  role: 'admin' | 'user';
  rbacRole: EnterpriseRole;
  permissions: Permission[];
  authMethod: 'firebase_id_token' | 'dev_hmac_session' | 'dev_admin_key';
  uid?: string;
  email?: string;
  sessionExpiresAt?: string | null;
  authTimeSeconds?: number | null;
  issuedAtSeconds?: number | null;
  mfaStatus: MfaReadinessStatus;
}

export interface AuthenticatedRequest extends Request {
  operator?: AuthenticatedOperator;
}

export type OperatorCredentialAuthResult =
  | { ok: true; operator: AuthenticatedOperator }
  | { ok: false; statusCode: 401 | 403; detail: string; reasonCode: string };

/**
 * Shared fail-closed credential verification used by both Express HTTP routes
 * and the Phase B authenticated WebSocket server (zero competing auth systems).
 */
export async function authenticateOperatorCredentials(params: {
  bearerToken?: string | null;
  xAdminKey?: string | null;
}): Promise<OperatorCredentialAuthResult> {
  const cfg = getConfig();
  const isProd = isProductionEnvironment(cfg.env);
  const secretsValid = getSecretSecurityIssues(cfg).length === 0;
  const xAdminKey = params.xAdminKey?.trim() || null;

  if (
    !isProd &&
    secretsValid &&
    cfg.adminKey.trim().length > 0 &&
    xAdminKey &&
    constantTimeEquals(xAdminKey, cfg.adminKey)
  ) {
    const rbacRole: EnterpriseRole = 'SUPER_ADMIN';
    return {
      ok: true,
      operator: {
        actorLabel: 'administrator:api-key',
        role: 'admin',
        rbacRole,
        permissions: getPermissionsForRole(rbacRole),
        authMethod: 'dev_admin_key',
        sessionExpiresAt: null,
        mfaStatus: getMfaReadinessStatus(null),
      },
    };
  }

  const bearer = params.bearerToken?.trim() || null;
  if (!bearer) {
    return {
      ok: false,
      statusCode: 401,
      detail: 'Administrator authentication required.',
      reasonCode: 'MISSING_TOKEN',
    };
  }

  if (!isProd) {
    const hmacPayload = verifyAdminSessionPayload(bearer);
    if (hmacPayload) {
      const rbacRole = normalizeEnterpriseRole(
        hmacPayload.rbac_role ?? 'SUPER_ADMIN'
      );
      return {
        ok: true,
        operator: {
          actorLabel: `administrator:${String(hmacPayload.sub || 'admin')}`,
          role: legacyRoleFromEnterpriseRole(rbacRole),
          rbacRole,
          permissions: getPermissionsForRole(rbacRole),
          authMethod: 'dev_hmac_session',
          sessionExpiresAt: hmacPayload.exp
            ? new Date(hmacPayload.exp * 1000).toISOString()
            : null,
          mfaStatus: getMfaReadinessStatus(null),
        },
      };
    }
  }

  try {
    const claims = await verifyFirebaseIdToken(bearer);
    if (!claims.email_verified) {
      return {
        ok: false,
        statusCode: 403,
        detail: 'Verified email required for operator authentication.',
        reasonCode: 'EMAIL_NOT_VERIFIED',
      };
    }

    const revoked = await isPrincipalSessionRevoked(
      claims.uid,
      claims.iat ?? claims.auth_time
    );
    if (revoked) {
      return {
        ok: false,
        statusCode: 401,
        detail: 'Operator session has been revoked. Please re-authenticate.',
        reasonCode: 'SESSION_REVOKED',
      };
    }

    const rbacRole = await resolveEnterpriseOperatorRole(claims, bearer);
    const legacyRole = legacyRoleFromEnterpriseRole(rbacRole);
    const cleanEmail = (claims.email || '').trim().toLowerCase();
    return {
      ok: true,
      operator: {
        actorLabel: `${legacyRole === 'admin' ? 'administrator' : rbacRole.toLowerCase()}:${cleanEmail}`,
        role: legacyRole,
        rbacRole,
        permissions: getPermissionsForRole(rbacRole),
        authMethod: 'firebase_id_token',
        uid: claims.uid,
        email: cleanEmail,
        sessionExpiresAt: claims.exp
          ? new Date(claims.exp * 1000).toISOString()
          : null,
        authTimeSeconds: claims.auth_time ?? claims.iat ?? null,
        issuedAtSeconds: claims.iat ?? null,
        mfaStatus: getMfaReadinessStatus(claims),
      },
    };
  } catch {
    return {
      ok: false,
      statusCode: 401,
      detail: 'Administrator authentication required.',
      reasonCode: 'INVALID_OR_EXPIRED_TOKEN',
    };
  }
}

/**
 * Centralized Authentication Stage (distinct from Authorization).
 * Authenticates the caller via dev-only X-Admin-Key, dev-only HMAC session, or Firebase ID token.
 * Attaches `req.operator` with resolved EnterpriseRole & permissions. Fail-closed on invalid/expired tokens.
 */
export async function authenticateOperator(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  let authenticated = false;

  try {
    if (req.operator) {
      authenticated = true;
    } else {
      const cfg = getConfig();
      const isProd = isProductionEnvironment(cfg.env);
      const xAdminKey = req.header('x-admin-key') || req.header('X-Admin-Key');
      const secretsValid = getSecretSecurityIssues(cfg).length === 0;

      if (
        !isProd &&
        secretsValid &&
        cfg.adminKey.trim().length > 0 &&
        xAdminKey &&
        constantTimeEquals(xAdminKey, cfg.adminKey)
      ) {
        const rbacRole: EnterpriseRole = 'SUPER_ADMIN';
        req.operator = {
          actorLabel: 'administrator:api-key',
          role: 'admin',
          rbacRole,
          permissions: getPermissionsForRole(rbacRole),
          authMethod: 'dev_admin_key',
          sessionExpiresAt: null,
          mfaStatus: getMfaReadinessStatus(null),
        };
        authenticated = true;
      } else {
        if (isProd && xAdminKey) {
          securityLog('warn', 'prod_shared_admin_key_rejected', {
            correlationId: getRequestCorrelationId(req),
            method: req.method,
            path: req.originalUrl || req.path,
          });
        }

        const bearer = extractBearerToken(req);
        if (!bearer) {
          res.status(401).json({ detail: 'Administrator authentication required.' });
          return;
        }

        if (!isProd) {
          const hmacPayload = verifyAdminSessionPayload(bearer);
          if (hmacPayload) {
            const rbacRole = normalizeEnterpriseRole(
              hmacPayload.rbac_role ?? 'SUPER_ADMIN'
            );
            req.operator = {
              actorLabel: `administrator:${String(hmacPayload.sub || 'admin')}`,
              role: legacyRoleFromEnterpriseRole(rbacRole),
              rbacRole,
              permissions: getPermissionsForRole(rbacRole),
              authMethod: 'dev_hmac_session',
              sessionExpiresAt: hmacPayload.exp
                ? new Date(hmacPayload.exp * 1000).toISOString()
                : null,
              mfaStatus: getMfaReadinessStatus(null),
            };
            authenticated = true;
          }
        }

        if (!authenticated) {
          try {
            const claims = await verifyFirebaseIdToken(bearer);
            if (!claims.email_verified) {
              securityLog('warn', 'admin_auth_unverified_email', {
                correlationId: getRequestCorrelationId(req),
                uid: claims.uid,
                path: req.originalUrl || req.path,
              });
              res.status(403).json({
                detail: 'Verified email required for operator authentication.',
              });
              return;
            }

            const revoked = await isPrincipalSessionRevoked(
              claims.uid,
              claims.iat ?? claims.auth_time
            );
            if (revoked) {
              recordFailedAuthenticationAttempt({
                principalKey: claims.uid,
                clientIp: req.ip || 'unknown',
                reason: 'Revoked operator session presented',
                path: req.originalUrl || req.path,
              });
              res.status(401).json({
                detail: 'Operator session has been revoked. Please re-authenticate.',
              });
              return;
            }

            const rbacRole = await resolveEnterpriseOperatorRole(claims, bearer);
            const legacyRole = legacyRoleFromEnterpriseRole(rbacRole);
            const cleanEmail = (claims.email || '').trim().toLowerCase();
            req.operator = {
              actorLabel: `${legacyRole === 'admin' ? 'administrator' : rbacRole.toLowerCase()}:${cleanEmail}`,
              role: legacyRole,
              rbacRole,
              permissions: getPermissionsForRole(rbacRole),
              authMethod: 'firebase_id_token',
              uid: claims.uid,
              email: cleanEmail,
              sessionExpiresAt: claims.exp
                ? new Date(claims.exp * 1000).toISOString()
                : null,
              authTimeSeconds: claims.auth_time ?? claims.iat ?? null,
              issuedAtSeconds: claims.iat ?? null,
              mfaStatus: getMfaReadinessStatus(claims),
            };
            authenticated = true;
          } catch {
            recordFailedAuthenticationAttempt({
              principalKey: req.ip || 'unknown',
              clientIp: req.ip || 'unknown',
              reason: 'Invalid or expired bearer token',
              path: req.originalUrl || req.path,
            });
            securityLog('warn', 'admin_auth_invalid_token', {
              correlationId: getRequestCorrelationId(req),
              method: req.method,
              path: req.originalUrl || req.path,
            });
            res.status(401).json({ detail: 'Administrator authentication required.' });
            return;
          }
        }
      }
    }
  } catch (err) {
    next(err);
    return;
  }

  if (authenticated) {
    next();
  }
}

/**
 * Centralized Authorization Middleware enforcing a single canonical RBAC Permission.
 * Authenticates first (401 on missing/invalid credentials), then checks permission (403 on insufficient role).
 */
export function requirePermission(permission: Permission) {
  return async (
    req: AuthenticatedRequest,
    res: Response,
    next: NextFunction
  ): Promise<void> => {
    let authorized = false;
    let forwardedErr: unknown = undefined;
    let hasForwardedErr = false;

    try {
      await authenticateOperator(req, res, (authErr?: unknown) => {
        if (authErr !== undefined) {
          forwardedErr = authErr;
          hasForwardedErr = true;
          return;
        }
        const op = req.operator;
        if (!op || !hasPermission(op.rbacRole, permission)) {
          securityLog('warn', 'rbac_permission_denied', {
            correlationId: getRequestCorrelationId(req),
            uid: op?.uid ?? null,
            rbacRole: op?.rbacRole ?? 'UNAUTHENTICATED',
            requiredPermission: permission,
            method: req.method,
            path: req.originalUrl || req.path,
          });
          res.status(403).json({
            detail: `Forbidden: role '${op?.rbacRole ?? 'VIEWER'}' lacks required permission '${permission}'.`,
          });
          return;
        }
        authorized = true;
      });
    } catch (err) {
      next(err);
      return;
    }

    if (hasForwardedErr) {
      next(forwardedErr);
      return;
    }
    if (authorized) {
      next();
    }
  };
}

/**
 * Centralized Authorization Middleware enforcing explicit enterprise roles.
 */
export function requireEnterpriseRole(allowedRoles: readonly EnterpriseRole[]) {
  const allowedSet = new Set(allowedRoles);
  return async (
    req: AuthenticatedRequest,
    res: Response,
    next: NextFunction
  ): Promise<void> => {
    let authorized = false;
    let forwardedErr: unknown = undefined;
    let hasForwardedErr = false;

    try {
      await authenticateOperator(req, res, (authErr?: unknown) => {
        if (authErr !== undefined) {
          forwardedErr = authErr;
          hasForwardedErr = true;
          return;
        }
        const op = req.operator;
        if (!op || !allowedSet.has(op.rbacRole)) {
          securityLog('warn', 'rbac_role_denied', {
            correlationId: getRequestCorrelationId(req),
            uid: op?.uid ?? null,
            rbacRole: op?.rbacRole ?? 'UNAUTHENTICATED',
            allowedRoles: Array.from(allowedSet),
            method: req.method,
            path: req.originalUrl || req.path,
          });
          res.status(403).json({
            detail: `Forbidden: role '${op?.rbacRole ?? 'VIEWER'}' is not authorized for this endpoint.`,
          });
          return;
        }
        authorized = true;
      });
    } catch (err) {
      next(err);
      return;
    }

    if (hasForwardedErr) {
      next(forwardedErr);
      return;
    }
    if (authorized) {
      next();
    }
  };
}

/**
 * Object-level IDOR protection middleware: allows caller to access their own UID resource,
 * or any user resource if they hold the specified elevated permission (e.g. 'users:read').
 */
export function requireSelfOrPermission(
  paramName: string,
  permission: Permission
) {
  return async (
    req: AuthenticatedRequest,
    res: Response,
    next: NextFunction
  ): Promise<void> => {
    let authorized = false;
    let forwardedErr: unknown = undefined;
    let hasForwardedErr = false;

    try {
      await authenticateOperator(req, res, (authErr?: unknown) => {
        if (authErr !== undefined) {
          forwardedErr = authErr;
          hasForwardedErr = true;
          return;
        }
        const op = req.operator;
        const targetUid = String(req.params[paramName] ?? '').trim();
        if (
          !op ||
          (!canAccessUserRecord(op, targetUid) &&
            !hasPermission(op.rbacRole, permission))
        ) {
          securityLog('warn', 'idor_object_access_denied', {
            correlationId: getRequestCorrelationId(req),
            uid: op?.uid ?? null,
            targetUid,
            rbacRole: op?.rbacRole ?? 'UNAUTHENTICATED',
            path: req.originalUrl || req.path,
          });
          res.status(403).json({
            detail: 'Forbidden: cross-operator object access denied.',
          });
          return;
        }
        authorized = true;
      });
    } catch (err) {
      next(err);
      return;
    }

    if (hasForwardedErr) {
      next(forwardedErr);
      return;
    }
    if (authorized) {
      next();
    }
  };
}

/**
 * Backward-compatible administrator access guard requiring `system:admin`
 * (granted to SUPER_ADMIN and SECURITY_ADMIN).
 */
export async function requireAdminAccess(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    await requirePermission('system:admin')(req, res, next);
  } catch (err) {
    next(err);
  }
}

export async function requireFirebaseUser(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  let verified = false;

  try {
    const bearer = extractBearerToken(req);
    if (!bearer) {
      res.status(401).json({ detail: 'Firebase ID token required.' });
      return;
    }
    try {
      const claims = await verifyFirebaseIdToken(bearer);
      if (!claims.email_verified) {
        res.status(403).json({ detail: 'Email verification required.' });
        return;
      }
      const rbacRole = await resolveEnterpriseOperatorRole(claims, bearer);
      const legacyRole = legacyRoleFromEnterpriseRole(rbacRole);
      const cleanEmail = (claims.email || '').trim().toLowerCase();
      req.operator = {
        actorLabel: `${legacyRole === 'admin' ? 'administrator' : rbacRole.toLowerCase()}:${cleanEmail}`,
        role: legacyRole,
        rbacRole,
        permissions: getPermissionsForRole(rbacRole),
        authMethod: 'firebase_id_token',
        uid: claims.uid,
        email: cleanEmail,
        sessionExpiresAt: claims.exp
          ? new Date(claims.exp * 1000).toISOString()
          : null,
        mfaStatus: getMfaReadinessStatus(claims),
      };
      verified = true;
    } catch {
      res.status(401).json({ detail: 'Invalid or expired Firebase ID token.' });
      return;
    }
  } catch (err) {
    next(err);
    return;
  }

  if (verified) {
    next();
  }
}

export async function isRequestAdmin(req: Request): Promise<boolean> {
  const cfg = getConfig();
  const isProd = isProductionEnvironment(cfg.env);
  const xAdminKey = req.header('x-admin-key') || req.header('X-Admin-Key');
  const secretsValid = getSecretSecurityIssues(cfg).length === 0;

  if (
    !isProd &&
    secretsValid &&
    cfg.adminKey.trim().length > 0 &&
    xAdminKey &&
    constantTimeEquals(xAdminKey, cfg.adminKey)
  ) {
    return true;
  }

  const bearer = extractBearerToken(req);
  if (!bearer) {
    return false;
  }

  if (!isProd && verifyAdminSessionToken(bearer)) {
    return true;
  }

  try {
    const claims = await verifyFirebaseIdToken(bearer);
    if (!claims.email_verified) {
      return false;
    }
    const rbacRole = await resolveEnterpriseOperatorRole(claims, bearer);
    return hasPermission(rbacRole, 'system:admin');
  } catch {
    return false;
  }
}
