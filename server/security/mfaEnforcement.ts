/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import type { NextFunction, Response } from 'express';
import { parseMfaEnforcementMode } from '../config.ts';
import { getRequestCorrelationId, securityLog } from './logger.ts';
import { SecurityTelemetryService } from './securityTelemetryService.ts';
import { getSharedRedisAdapter } from './redisClient.ts';
import type { EnterpriseRole } from './rbac.ts';

export type MfaEnforcementMode = 'enforced' | 'advisory' | 'unconfigured';

export type PrivilegedOperationCategory =
  | 'CREDENTIAL_OPERATION'
  | 'KEY_ROTATION'
  | 'DELEGATION_ADMIN'
  | 'SECURITY_RESPONSE_EXECUTION'
  | 'SYSTEM_CONFIG_CHANGE'
  | 'EVIDENCE_RETENTION_CHANGE'
  | 'ROLE_MANAGEMENT'
  | 'CRITICAL_ADMIN_ACTION';

export interface MfaPolicySnapshot {
  enforcement_mode: MfaEnforcementMode;
  status: 'OPERATIONAL' | 'DEGRADED' | 'BLOCKED' | 'UNCONFIGURED';
  identity_platform_configured: boolean;
  server_side_enforcement_active: boolean;
  privileged_roles_requiring_mfa: readonly EnterpriseRole[];
  step_up_max_age_seconds: number;
  privileged_session_ttl_seconds: number;
  revoked_principals_count: number;
  failed_auth_attempts_window: number;
  suspicious_logins_detected: number;
  disclaimer: string;
}

export interface MfaVerificationContext {
  uid?: string;
  email?: string;
  rbacRole: EnterpriseRole;
  authMethod: 'firebase_id_token' | 'dev_hmac_session' | 'dev_admin_key';
  mfaEnrolled: boolean;
  secondFactor: string | null;
  authTimeSeconds?: number | null;
  issuedAtSeconds?: number | null;
  sessionExpiresAt?: string | null;
  clientIp?: string;
}

export interface MfaCheckResult {
  allowed: boolean;
  statusCode?: 401 | 403;
  errorCode?:
    | 'MFA_REQUIRED'
    | 'INVALID_SECOND_FACTOR'
    | 'STEP_UP_AUTH_REQUIRED'
    | 'PRIVILEGED_SESSION_EXPIRED'
    | 'SESSION_REVOKED';
  detail: string;
  mfa_verified: boolean;
  step_up_fresh: boolean;
}

const VALID_SECOND_FACTORS = new Set([
  'phone',
  'totp',
  'webauthn',
  'security_key',
  'sms',
]);

export const PRIVILEGED_MFA_ROLES: readonly EnterpriseRole[] = [
  'SUPER_ADMIN',
  'SECURITY_ADMIN',
] as const;

// Server-side revocation map: uid -> epoch seconds before which all tokens are revoked
const revokedPrincipalBeforeSeconds = new Map<string, number>();

// Immediate session revocation listeners (e.g., active WebSocket server connections)
type SessionRevocationListener = (uid: string, reason: string) => void;
const sessionRevocationListeners = new Set<SessionRevocationListener>();

export function registerSessionRevocationListener(
  listener: SessionRevocationListener
): () => void {
  sessionRevocationListeners.add(listener);
  return () => {
    sessionRevocationListeners.delete(listener);
  };
}

// Failed login and suspicious authentication monitoring
interface FailedAuthEntry {
  timestamps: number[];
  lastIp: string;
  distinctIps: Set<string>;
}
const failedAuthTracker = new Map<string, FailedAuthEntry>();
let totalFailedAuthCount = 0;
let suspiciousLoginCount = 0;

export function getMfaEnforcementConfig(): {
  mode: MfaEnforcementMode;
  identityPlatformConfigured: boolean;
  stepUpMaxAgeSeconds: number;
  privilegedSessionTtlSeconds: number;
} {
  const mode = parseMfaEnforcementMode(process.env.TRUSTFABRIC_MFA_ENFORCEMENT_MODE);
  const identityPlatformConfigured =
    (process.env.TRUSTFABRIC_IDENTITY_PLATFORM_ENABLED || 'false')
      .trim()
      .toLowerCase() === 'true';

  const rawStepUp = Number(process.env.TRUSTFABRIC_STEP_UP_MAX_AGE_SECONDS);
  const stepUpMaxAgeSeconds =
    Number.isFinite(rawStepUp) && rawStepUp >= 60 && rawStepUp <= 7200
      ? Math.floor(rawStepUp)
      : 900; // 15 min default for step-up actions

  const rawSessTtl = Number(process.env.TRUSTFABRIC_PRIVILEGED_SESSION_TTL_SECONDS);
  const privilegedSessionTtlSeconds =
    Number.isFinite(rawSessTtl) && rawSessTtl >= 300 && rawSessTtl <= 86_400
      ? Math.floor(rawSessTtl)
      : 3600; // 60 min privileged session lifetime

  return {
    mode,
    identityPlatformConfigured,
    stepUpMaxAgeSeconds,
    privilegedSessionTtlSeconds,
  };
}

export async function revokeOperatorSessions(
  uid: string,
  actor: string,
  reason = 'Administrative session revocation'
): Promise<{ uid: string; revoked_before_epoch: number; distributed: boolean }> {
  const nowSeconds = Math.floor(Date.now() / 1000);
  revokedPrincipalBeforeSeconds.set(uid, nowSeconds);

  // Immediately terminate active WebSocket or real-time sessions for this principal
  for (const listener of sessionRevocationListeners) {
    try {
      listener(uid, reason);
    } catch {
      // Never allow listener failure to block revocation
    }
  }

  let distributed = false;
  const redis = getSharedRedisAdapter();
  if (redis) {
    try {
      await redis.set(`tf:session:revoked_before:${uid}`, String(nowSeconds), {
        px: 86_400_000,
      });
      distributed = true;
    } catch {
      distributed = false;
    }
  }

  SecurityTelemetryService.record({
    category: 'AUTH_EVENT',
    severity: 'HIGH',
    source_module: 'MFA_SESSION_GUARD',
    actor,
    resource: `USER_SESSION:${uid}`,
    decision: 'DENY',
    summary: `Revoked privileged sessions for operator '${uid}': ${reason}`,
    metadata: { target_uid: uid, revoked_before_epoch: nowSeconds, distributed },
  });

  return { uid, revoked_before_epoch: nowSeconds, distributed };
}

export function terminateOperatorRealtimeSessions(
  uid: string,
  actor = 'system',
  reason = 'Role transition realtime session termination'
): { uid: string; terminated_listeners_notified: number } {
  let notified = 0;
  for (const listener of sessionRevocationListeners) {
    try {
      listener(uid, reason);
      notified += 1;
    } catch {
      // Never allow listener failure to block revocation
    }
  }
  SecurityTelemetryService.record({
    category: 'AUTH_EVENT',
    severity: 'MEDIUM',
    source_module: 'MFA_SESSION_GUARD',
    actor,
    resource: `USER_REALTIME_SESSION:${uid}`,
    decision: 'DENY',
    summary: `Terminated active real-time WebSocket sessions for operator '${uid}': ${reason}`,
    metadata: { target_uid: uid, terminated_listeners_notified: notified },
  });
  return { uid, terminated_listeners_notified: notified };
}

export function clearPrincipalSessionRevocationsForTests(): void {
  revokedPrincipalBeforeSeconds.clear();
}

export async function isPrincipalSessionRevoked(
  uid: string | undefined,
  issuedAtSeconds: number | null | undefined
): Promise<boolean> {
  if (!uid) return false;
  const localCutoff = revokedPrincipalBeforeSeconds.get(uid);
  let cutoff = localCutoff ?? 0;

  const redis = getSharedRedisAdapter();
  if (redis) {
    try {
      const remote = await redis.get(`tf:session:revoked_before:${uid}`);
      if (remote) {
        const parsed = Number.parseInt(remote, 10);
        if (Number.isFinite(parsed) && parsed > cutoff) {
          cutoff = parsed;
        }
      }
    } catch {
      // Fall back to local revocation watermark
    }
  }

  if (cutoff <= 0) return false;
  if (typeof issuedAtSeconds !== 'number' || !Number.isFinite(issuedAtSeconds)) {
    return true;
  }
  return issuedAtSeconds <= cutoff;
}

export function recordFailedAuthenticationAttempt(params: {
  principalKey: string;
  clientIp: string;
  reason: string;
  path?: string;
}): { suspicious: boolean; recentFailures: number } {
  const nowMs = Date.now();
  const windowMs = 10 * 60 * 1000;
  totalFailedAuthCount += 1;

  const entry = failedAuthTracker.get(params.principalKey) ?? {
    timestamps: [],
    lastIp: params.clientIp,
    distinctIps: new Set<string>(),
  };
  entry.timestamps = entry.timestamps.filter((ts) => nowMs - ts <= windowMs);
  entry.timestamps.push(nowMs);
  entry.distinctIps.add(params.clientIp);
  entry.lastIp = params.clientIp;
  failedAuthTracker.set(params.principalKey, entry);

  const suspicious = entry.timestamps.length >= 5 || entry.distinctIps.size >= 3;
  if (suspicious) {
    suspiciousLoginCount += 1;
  }

  const severity = suspicious ? 'CRITICAL' : 'MEDIUM';
  SecurityTelemetryService.record({
    category: 'AUTH_EVENT',
    severity,
    source_module: 'AUTH_MONITOR',
    actor: params.principalKey,
    resource: params.path ?? 'AUTH_ENDPOINT',
    decision: 'DENY',
    dedup_key: `AUTH_EVENT:AUTH_MONITOR:${params.principalKey}:${severity}`,
    summary: suspicious
      ? `Suspicious login anomaly detected for '${params.principalKey}' (${entry.timestamps.length} failures, ${entry.distinctIps.size} IPs): ${params.reason}`
      : `Failed authentication attempt for '${params.principalKey}': ${params.reason}`,
    metadata: {
      client_ip: params.clientIp,
      path: params.path ?? 'AUTH_ENDPOINT',
      recent_failures: entry.timestamps.length,
      distinct_ips: entry.distinctIps.size,
      suspicious,
    },
  });

  return { suspicious, recentFailures: entry.timestamps.length };
}

/**
 * Server-side privileged MFA & step-up authentication verification.
 * NEVER trusts frontend-only flags or custom client headers.
 */
export async function verifyPrivilegedMfaAccess(
  ctx: MfaVerificationContext,
  operation: PrivilegedOperationCategory,
  options?: { requireStepUpFreshness?: boolean }
): Promise<MfaCheckResult> {
  const cfg = getMfaEnforcementConfig();
  const nowSeconds = Math.floor(Date.now() / 1000);

  // 1. Always enforce server-side session revocation regardless of MFA mode
  const revoked = await isPrincipalSessionRevoked(
    ctx.uid,
    ctx.issuedAtSeconds ?? ctx.authTimeSeconds
  );
  if (revoked) {
    SecurityTelemetryService.record({
      category: 'MFA_FAILURE',
      severity: 'CRITICAL',
      source_module: 'MFA_ENFORCEMENT',
      actor: ctx.email || ctx.uid || 'unknown',
      resource: operation,
      decision: 'DENY',
      summary: `Blocked revoked session attempting privileged operation '${operation}'.`,
      metadata: { uid: ctx.uid, operation, error_code: 'SESSION_REVOKED' },
    });
    return {
      allowed: false,
      statusCode: 401,
      errorCode: 'SESSION_REVOKED',
      detail: 'Privileged session has been revoked. Re-authenticate with MFA.',
      mfa_verified: false,
      step_up_fresh: false,
    };
  }

  // 2. Always check privileged session expiration if sessionExpiresAt is present
  if (ctx.sessionExpiresAt) {
    const expMs = Date.parse(ctx.sessionExpiresAt);
    if (Number.isFinite(expMs) && expMs <= Date.now()) {
      return {
        allowed: false,
        statusCode: 401,
        errorCode: 'PRIVILEGED_SESSION_EXPIRED',
        detail: 'Privileged session has expired. Re-authenticate to continue.',
        mfa_verified: false,
        step_up_fresh: false,
      };
    }
  }

  const isPrivilegedRole = PRIVILEGED_MFA_ROLES.includes(ctx.rbacRole);
  const normalizedFactor = ctx.secondFactor ? ctx.secondFactor.trim().toLowerCase() : null;
  const factorValid = Boolean(
    ctx.mfaEnrolled && normalizedFactor && VALID_SECOND_FACTORS.has(normalizedFactor)
  );
  const authAgeSeconds =
    typeof ctx.authTimeSeconds === 'number' && Number.isFinite(ctx.authTimeSeconds)
      ? Math.max(0, nowSeconds - ctx.authTimeSeconds)
      : null;
  const stepUpFresh =
    authAgeSeconds !== null ? authAgeSeconds <= cfg.stepUpMaxAgeSeconds : false;

  // Non-privileged roles pass through (RBAC middleware independently restricts privileged routes)
  if (!isPrivilegedRole) {
    return {
      allowed: true,
      detail: 'Non-privileged role; MFA step-up not required.',
      mfa_verified: factorValid,
      step_up_fresh: stepUpFresh,
    };
  }

  // When server-side MFA enforcement is active, verify second factor + freshness strictly
  if (cfg.mode === 'enforced') {
    if (!ctx.mfaEnrolled || !normalizedFactor) {
      SecurityTelemetryService.record({
        category: 'MFA_FAILURE',
        severity: 'HIGH',
        source_module: 'MFA_ENFORCEMENT',
        actor: ctx.email || ctx.uid || 'privileged-operator',
        resource: operation,
        decision: 'DENY',
        summary: `Denied '${operation}' for ${ctx.rbacRole}: verified token lacks cryptographic second factor.`,
        metadata: { operation, rbac_role: ctx.rbacRole, error_code: 'MFA_REQUIRED' },
      });
      return {
        allowed: false,
        statusCode: 403,
        errorCode: 'MFA_REQUIRED',
        detail:
          'Multi-factor authentication (MFA) is mandatory for privileged operations. Enroll and authenticate with a second factor.',
        mfa_verified: false,
        step_up_fresh: false,
      };
    }

    if (!VALID_SECOND_FACTORS.has(normalizedFactor)) {
      SecurityTelemetryService.record({
        category: 'MFA_FAILURE',
        severity: 'CRITICAL',
        source_module: 'MFA_ENFORCEMENT',
        actor: ctx.email || ctx.uid || 'privileged-operator',
        resource: operation,
        decision: 'DENY',
        summary: `Rejected unrecognized or invalid second factor '${normalizedFactor}' on '${operation}'.`,
        metadata: { operation, second_factor: normalizedFactor },
      });
      return {
        allowed: false,
        statusCode: 403,
        errorCode: 'INVALID_SECOND_FACTOR',
        detail: `Second factor '${normalizedFactor}' is not an approved MFA method.`,
        mfa_verified: false,
        step_up_fresh: false,
      };
    }

    if (
      typeof ctx.authTimeSeconds === 'number' &&
      nowSeconds - ctx.authTimeSeconds > cfg.privilegedSessionTtlSeconds
    ) {
      SecurityTelemetryService.record({
        category: 'MFA_FAILURE',
        severity: 'HIGH',
        source_module: 'MFA_ENFORCEMENT',
        actor: ctx.email || ctx.uid || 'privileged-operator',
        resource: operation,
        decision: 'DENY',
        summary: `Privileged session exceeded maximum TTL (${cfg.privilegedSessionTtlSeconds}s) for '${operation}'.`,
        metadata: { operation, auth_age_seconds: authAgeSeconds },
      });
      return {
        allowed: false,
        statusCode: 401,
        errorCode: 'PRIVILEGED_SESSION_EXPIRED',
        detail: 'Privileged MFA session TTL exceeded. Please re-authenticate.',
        mfa_verified: true,
        step_up_fresh: false,
      };
    }

    if (options?.requireStepUpFreshness && !stepUpFresh) {
      SecurityTelemetryService.record({
        category: 'MFA_FAILURE',
        severity: 'HIGH',
        source_module: 'MFA_ENFORCEMENT',
        actor: ctx.email || ctx.uid || 'privileged-operator',
        resource: operation,
        decision: 'DENY',
        summary: `Step-up authentication required for '${operation}' (auth_time stale or missing).`,
        metadata: {
          operation,
          auth_age_seconds: authAgeSeconds,
          max_age_seconds: cfg.stepUpMaxAgeSeconds,
        },
      });
      return {
        allowed: false,
        statusCode: 403,
        errorCode: 'STEP_UP_AUTH_REQUIRED',
        detail: `Fresh step-up MFA authentication within ${cfg.stepUpMaxAgeSeconds}s is required for '${operation}'.`,
        mfa_verified: true,
        step_up_fresh: false,
      };
    }

    return {
      allowed: true,
      detail: `Verified cryptographic second factor (${normalizedFactor}) and session freshness.`,
      mfa_verified: true,
      step_up_fresh: stepUpFresh,
    };
  }

  // Advisory or unconfigured mode: log missing MFA transparently without breaking non-Identity-Platform runtime
  if (!factorValid && cfg.mode === 'advisory') {
    SecurityTelemetryService.record({
      category: 'MFA_FAILURE',
      severity: 'MEDIUM',
      source_module: 'MFA_ENFORCEMENT',
      actor: ctx.email || ctx.uid || 'privileged-operator',
      resource: operation,
      decision: 'ALERT',
      summary: `Advisory: Privileged operation '${operation}' executed by ${ctx.rbacRole} without MFA enrollment.`,
      metadata: { operation, rbac_role: ctx.rbacRole, mode: 'advisory' },
    });
  }

  return {
    allowed: true,
    detail:
      cfg.mode === 'advisory'
        ? 'Advisory MFA mode active; missing second factor recorded in security telemetry.'
        : 'Identity Platform MFA enforcement is UNCONFIGURED on Starter Tier runtime.',
    mfa_verified: factorValid,
    step_up_fresh: stepUpFresh,
  };
}

/**
 * Express middleware enforcing server-side privileged MFA & step-up freshness.
 * Must run AFTER `authenticateOperator` / `requirePermission`.
 */
export function requirePrivilegedMfa(
  operation: PrivilegedOperationCategory,
  options?: { requireStepUpFreshness?: boolean }
) {
  return async (
    req: {
      operator?: {
        uid?: string;
        email?: string;
        rbacRole: EnterpriseRole;
        authMethod: 'firebase_id_token' | 'dev_hmac_session' | 'dev_admin_key';
        sessionExpiresAt?: string | null;
        authTimeSeconds?: number | null;
        issuedAtSeconds?: number | null;
        mfaStatus: { enrolled: boolean; second_factor: string | null };
      };
      ip?: string;
      method: string;
      originalUrl?: string;
      path: string;
    },
    res: Response,
    next: NextFunction
  ): Promise<void> => {
    let mfaPassed = false;

    try {
      const op = req.operator;
      if (!op) {
        res.status(401).json({ detail: 'Administrator authentication required.' });
        return;
      }

      const result = await verifyPrivilegedMfaAccess(
        {
          uid: op.uid,
          email: op.email,
          rbacRole: op.rbacRole,
          authMethod: op.authMethod,
          mfaEnrolled: op.mfaStatus.enrolled,
          secondFactor: op.mfaStatus.second_factor,
          authTimeSeconds: op.authTimeSeconds ?? null,
          issuedAtSeconds: op.issuedAtSeconds ?? null,
          sessionExpiresAt: op.sessionExpiresAt ?? null,
          clientIp: req.ip,
        },
        operation,
        options
      );

      if (!result.allowed) {
        securityLog('warn', 'privileged_mfa_gate_denied', {
          correlationId: getRequestCorrelationId(req as never),
          uid: op.uid ?? null,
          rbacRole: op.rbacRole,
          operation,
          errorCode: result.errorCode,
        });
        res.status(result.statusCode ?? 403).json({
          detail: result.detail,
          error_code: result.errorCode,
          operation,
          mfa_verified: result.mfa_verified,
          step_up_fresh: result.step_up_fresh,
        });
        return;
      }

      mfaPassed = true;
    } catch (err) {
      next(err);
      return;
    }

    if (mfaPassed) {
      next();
    }
  };
}

export function getMfaPolicySnapshot(): MfaPolicySnapshot {
  const cfg = getMfaEnforcementConfig();
  const status: MfaPolicySnapshot['status'] =
    cfg.mode === 'enforced' && cfg.identityPlatformConfigured
      ? 'OPERATIONAL'
      : cfg.mode === 'enforced'
        ? 'BLOCKED'
        : cfg.mode === 'advisory'
          ? 'DEGRADED'
          : 'UNCONFIGURED';

  return {
    enforcement_mode: cfg.mode,
    status,
    identity_platform_configured: cfg.identityPlatformConfigured,
    server_side_enforcement_active: cfg.mode === 'enforced',
    privileged_roles_requiring_mfa: PRIVILEGED_MFA_ROLES,
    step_up_max_age_seconds: cfg.stepUpMaxAgeSeconds,
    privileged_session_ttl_seconds: cfg.privilegedSessionTtlSeconds,
    revoked_principals_count: revokedPrincipalBeforeSeconds.size,
    failed_auth_attempts_window: totalFailedAuthCount,
    suspicious_logins_detected: suspiciousLoginCount,
    disclaimer:
      cfg.mode === 'enforced' && cfg.identityPlatformConfigured
        ? 'Server-side Identity Platform MFA and step-up authentication enforcement is active for privileged operations.'
        : cfg.mode === 'enforced'
          ? 'MFA enforcement is active and failing closed on missing second factors, but Identity Platform is not configured (BLOCKED).'
          : 'Firebase Identity Platform MFA (Blaze billing tier) is not configured in this environment. Server-side enforcement gate is wired and activates when TRUSTFABRIC_MFA_ENFORCEMENT_MODE=enforced and Identity Platform is enabled.',
  };
}

export function resetMfaEnforcementStateForTests(): void {
  revokedPrincipalBeforeSeconds.clear();
  failedAuthTracker.clear();
  totalFailedAuthCount = 0;
  suspiciousLoginCount = 0;
}
