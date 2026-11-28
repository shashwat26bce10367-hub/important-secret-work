import { Router } from 'express';
import {
  getConfig,
  getSecretSecurityIssues,
  isProductionEnvironment,
} from '../config.ts';
import {
  RolePersistenceError,
  authenticateOperator,
  extractBearerToken,
  getCustomClaimsCapabilityStatus,
  getMfaReadinessStatus,
  getOperatorRoleOverride,
  issueAdminSessionToken,
  lookupAuthoritativeFirestoreUserRole,
  persistOperatorRoleAssignment,
  requireFirebaseUser,
  requirePermission,
  requireSelfOrPermission,
  revokeAdminSessionToken,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { asyncHandler } from '../security/asyncHandler.ts';
import { constantTimeEquals } from '../security/hashing.ts';
import { getSecurityHardeningStatus } from '../security/hardeningStatusService.ts';
import { getRequestCorrelationId, securityLog } from '../security/logger.ts';
import {
  getMfaPolicySnapshot,
  requirePrivilegedMfa,
  revokeOperatorSessions,
  terminateOperatorRealtimeSessions,
} from '../security/mfaEnforcement.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import { getSharedRedisAdapter } from '../security/redisClient.ts';
import { SecurityTelemetryService } from '../security/securityTelemetryService.ts';
import {
  ENTERPRISE_ROLES,
  getPermissionsForRole,
  getRbacMatrixSummary,
  isReadOnlyRole,
} from '../security/rbac.ts';
import { AuditService } from '../services/auditService.ts';
import {
  DurablePersistenceUnavailableError,
  extractFirebaseOperatorToken,
  getPhantomNetPersistenceState,
  loadPhantomNetFromFirestoreRest,
} from '../services/phantomNetPersistence.ts';
import { RecoverySnapshotService } from '../services/recoverySnapshotService.ts';
import { UnifiedIntegrityService } from '../services/unifiedIntegrityService.ts';
import { safeCache } from '../services/caching/safeCacheService.ts';
import type { TrustFabricStore } from '../store.ts';
import {
  AdminSessionRequestSchema,
  RecoverySnapshotCreateSchema,
  RecoverySnapshotRestoreSchema,
  SAFE_ID_PATTERN,
  UserRoleUpdateSchema,
  parseBody,
} from '../validation.ts';

export function createHealthRouter(store: TrustFabricStore): Router {
  const router = Router();
  const adminSessionLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 30,
    keyPrefix: 'admin-session',
    envMaxVar: 'TRUSTFABRIC_ADMIN_SESSION_RATE_LIMIT',
  });

  router.get('/health', asyncHandler(async (_req, res) => {
    const version = safeCache.getVersion('health');
    const redisAdapter = getSharedRedisAdapter();
    const redisConfigured = Boolean(
      redisAdapter && redisAdapter.mode === 'REDIS_REMOTE'
    );
    let redisConnected = false;
    let redisLastPingMs: number | null = null;
    let redisLastError: string | null = null;

    if (redisConfigured && redisAdapter) {
      const pingResult = await redisAdapter.ping(1000);
      redisConnected = pingResult.ok;
      redisLastPingMs = pingResult.latencyMs;
      redisLastError = pingResult.error ?? null;
    }

    const cacheKey = `health:${store.runtimePersistenceStatus}:${store.recoverySnapshots.length}:${redisConfigured ? (redisConnected ? 'redis_up' : 'redis_down') : 'local'}:v${version}`;
    const cached = safeCache.get<Record<string, unknown>>(cacheKey);
    if (cached) {
      res.json({
        ...cached,
        redis_configured: redisConfigured,
        redis_connected: redisConnected,
        redis_last_ping_ms: redisLastPingMs,
        redis_last_error: redisLastError,
        timestamp: new Date().toISOString(),
      });
      return;
    }

    const cfg = getConfig();
    const pState = getPhantomNetPersistenceState(store);

    let databaseStatus = 'IN_MEMORY_RAM (OPERATOR FIRESTORE REST ONLY)';
    if (
      pState.recovery_integrity_status === 'CORRUPTED_FAIL_CLOSED' ||
      store.runtimePersistenceStatus === 'RECOVERY_FAILED'
    ) {
      databaseStatus = 'DEGRADED (RECOVERY FAILED CLOSED)';
    } else if (pState.firestore_connection_status === 'DEGRADED_OR_UNREACHABLE') {
      databaseStatus = 'IN_MEMORY_RAM (FIRESTORE REST DEGRADED)';
    } else if (pState.firestore_connection_status === 'OPERATOR_TOKEN_VERIFIED') {
      databaseStatus = 'IN_MEMORY_RAM + OPERATOR_FIRESTORE_REST (NON-AUTONOMOUS)';
    }

    const redisUnavailable = redisConfigured && !redisConnected;
    const isDegraded =
      pState.recovery_integrity_status === 'CORRUPTED_FAIL_CLOSED' ||
      store.runtimePersistenceStatus === 'RECOVERY_FAILED' ||
      redisUnavailable;

    const mfaReadiness = getMfaReadinessStatus(null);
    const scopeLabel = redisConnected
      ? 'DISTRIBUTED_REDIS'
      : redisConfigured
      ? 'REDIS_UNAVAILABLE_FAIL_CLOSED'
      : 'PROCESS_LOCAL_IN_MEMORY';

    const healthPayload = {
      application_name: cfg.appName,
      status: isDegraded ? 'DEGRADED' : 'HEALTHY',
      database_status: databaseStatus,
      runtime_storage_mode: pState.runtime_storage_mode,
      persistence_status: store.runtimePersistenceStatus,
      firestore_connection_status: pState.firestore_connection_status,
      firestore_write_capability: pState.firestore_write_capability,
      autonomous_durable_persistence: pState.autonomous_durable_persistence,
      rehydration_status: pState.rehydration_status,
      last_successful_persistence: pState.last_successful_persistence,
      recovery_integrity_status: pState.recovery_integrity_status,
      recovery_snapshots_count: store.recoverySnapshots.length,
      redis_configured: redisConfigured,
      redis_connected: redisConnected,
      redis_last_ping_ms: redisLastPingMs,
      redis_last_error: redisLastError,
      rate_limiter_scope: scopeLabel,
      replay_protection_scope: scopeLabel,
      approval_persistence_scope: 'PROCESS_LOCAL_APPROVAL_STATE',
      firestore_rules_runtime_status: 'NOT_RUNTIME_VERIFIED_IN_APP',
      app_check_status: 'NOT_CONFIGURED',
      mfa_status: mfaReadiness.status,
      mfa_readiness: mfaReadiness,
      rbac_roles_supported: ENTERPRISE_ROLES,
      custom_claims_capability: getCustomClaimsCapabilityStatus(),
      demo_seeding_enabled: cfg.seedDemoData,
      bootstrap_admin_enabled: cfg.bootstrapAdminEnabled,
      legacy_python_backend_status: 'ISOLATED_DEPRECATED_NOT_MOUNTED',
      api_version: cfg.apiVersion,
      environment: cfg.env,
    };

    safeCache.setIfVersionMatches(cacheKey, healthPayload, 'health', version, 3000, [
      'health',
    ]);
    res.json({
      ...healthPayload,
      timestamp: new Date().toISOString(),
    });
  }));

  // Enterprise Security Hardening Live Readiness & Control Status
  router.get(
    '/security/hardening-status',
    authenticateOperator,
    asyncHandler(async (_req: AuthenticatedRequest, res) => {
      const report = await getSecurityHardeningStatus();
      res.json(report);
    })
  );

  // Stage 3C: Operator-triggered Cloud Firestore rehydration (SUPER_ADMIN only, audited)
  router.post(
    '/system/rehydrate',
    requirePermission('system:rehydrate'),
    requirePrivilegedMfa('SYSTEM_CONFIG_CHANGE', { requireStepUpFreshness: true }),
    asyncHandler(async (req: AuthenticatedRequest, res) => {
      const actor = req.operator?.actorLabel || 'administrator';
      const firebaseToken = extractFirebaseOperatorToken(req, true);
      if (!firebaseToken) {
        res.status(503).json({
          detail:
            'System recovery from Cloud Firestore requires a verified Firebase administrator ID token (Authorization: Bearer or X-Firebase-Id-Token). Local HMAC sessions cannot read Firestore on Starter Tier.',
        });
        return;
      }
      store.runtimePersistenceStatus = 'RECOVERY_IN_PROGRESS';
      try {
        const result = await loadPhantomNetFromFirestoreRest(store, firebaseToken);
        store.runtimePersistenceStatus = 'FIRESTORE_VERIFIED';
        safeCache.invalidateAll();
        securityLog('info', 'system_firestore_rehydration_succeeded', {
          correlationId: getRequestCorrelationId(req),
          actor,
          audit_chain_verified: result.audit_chain_verified,
          proofloop_chain_verified: result.proofloop_chain_verified,
          oracle_ledger_verified: result.oracle_ledger_verified,
        });
        res.json({
          ...result,
          persistence_status: store.runtimePersistenceStatus,
        });
      } catch (err) {
        store.runtimePersistenceStatus = 'RECOVERY_FAILED';
        safeCache.invalidateTag('health');
        const message =
          err instanceof Error ? err.message : 'System recovery failed closed.';
        securityLog('error', 'system_firestore_rehydration_failed_closed', {
          correlationId: getRequestCorrelationId(req),
          actor,
          error: message,
        });
        if (err instanceof DurablePersistenceUnavailableError) {
          res.status(503).json({ detail: err.message });
          return;
        }
        res.status(500).json({ detail: 'System recovery failed closed.' });
      }
    })
  );

  // Stage 3C: Versioned Recovery Snapshots (create, list, atomic recover)
  router.post(
    '/system/snapshots',
    requirePermission('system:snapshot:create'),
    (req: AuthenticatedRequest, res) => {
      const payload = parseBody(RecoverySnapshotCreateSchema, req, res);
      if (!payload) return;

      const actor = req.operator?.actorLabel || 'administrator';
      const hasFirebaseToken = Boolean(extractFirebaseOperatorToken(req, true));
      const scope = hasFirebaseToken
        ? 'OPERATOR_FIRESTORE_REST'
        : 'PROCESS_LOCAL_RAM';
      const snapshot = RecoverySnapshotService.createSnapshot(store, actor, scope);
      AuditService.recordAuditEvent(store, {
        request_id: null,
        event_type: 'Recovery Snapshot Created',
        agent_id: 'ADMINISTRATOR',
        agent_name: actor,
        resource_name: snapshot.snapshot_id,
        decision: 'ALLOW',
        severity: 'INFO',
        policy_id: 'RECOVERY-SNAPSHOT-V2',
        summary: `Created versioned recovery snapshot '${snapshot.snapshot_id}' (schema ${snapshot.schema_version}).`,
        payload: {
          snapshot_id: snapshot.snapshot_id,
          schema_version: snapshot.schema_version,
          snapshot_digest: snapshot.snapshot_digest,
          previous_snapshot_id: snapshot.previous_snapshot_id,
          notes: payload.notes ?? null,
        },
      });
      res.status(201).json(snapshot);
    }
  );

  router.get(
    '/system/snapshots',
    requirePermission('system:snapshot:read'),
    (_req, res) => {
      const snapshots = RecoverySnapshotService.listSnapshotSummaries(store);
      res.json({
        snapshots,
        total: snapshots.length,
        persistence_status: store.runtimePersistenceStatus,
        autonomous_durable_persistence: false,
      });
    }
  );

  router.post(
    '/system/snapshots/recover',
    requirePermission('system:rehydrate'),
    requirePrivilegedMfa('CRITICAL_ADMIN_ACTION', { requireStepUpFreshness: true }),
    (req: AuthenticatedRequest, res) => {
      const payload = parseBody(RecoverySnapshotRestoreSchema, req, res);
      if (!payload) return;

      const actor = req.operator?.actorLabel || 'administrator';
      let targetSnapshot: unknown = payload.snapshot;
      if (!targetSnapshot && payload.snapshot_id) {
        const found = store.recoverySnapshots.find(
          (s) => s.snapshot_id === payload.snapshot_id
        );
        if (!found) {
          res.status(404).json({
            detail: `Recovery snapshot '${payload.snapshot_id}' not found.`,
          });
          return;
        }
        targetSnapshot = found;
      }

      const result = RecoverySnapshotService.recoverAtomically(
        store,
        targetSnapshot,
        actor
      );
      if (!result.recovered) {
        safeCache.invalidateTag('health');
        res.status(422).json(result);
        return;
      }
      safeCache.invalidateAll();
      res.json(result);
    }
  );

  // Stage 3D: Strictly read-only cross-module unified integrity verification
  router.get(
    '/system/integrity',
    requirePermission('system:integrity:verify'),
    (_req, res) => {
      const report = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);
      res.json(report);
    }
  );

  // Stage 2A & 2B: Authenticated identity & RBAC claims inspection
  router.get('/auth/me', requireFirebaseUser, (req: AuthenticatedRequest, res) => {
    const op = req.operator;
    const rbacRole = op?.rbacRole ?? 'VIEWER';
    res.json({
      uid: op?.uid ?? '',
      email: op?.email ?? '',
      email_verified: true,
      role: op?.role ?? 'user',
      rbac_role: rbacRole,
      read_only: isReadOnlyRole(rbacRole),
      permissions: op?.permissions ?? getPermissionsForRole(rbacRole),
      session_expires_at: op?.sessionExpiresAt ?? null,
      mfa_status: op?.mfaStatus ?? getMfaReadinessStatus(null),
      custom_claims_capability: getCustomClaimsCapabilityStatus(),
    });
  });

  // Stage 2B: Honest MFA readiness endpoint
  router.get(
    '/auth/mfa-status',
    authenticateOperator,
    (req: AuthenticatedRequest, res) => {
      res.json(req.operator?.mfaStatus ?? getMfaReadinessStatus(null));
    }
  );

  // Enterprise MFA policy snapshot
  router.get(
    '/auth/mfa-policy',
    authenticateOperator,
    (_req: AuthenticatedRequest, res) => {
      res.json(getMfaPolicySnapshot());
    }
  );

  // Privileged server-side session revocation for a target operator
  router.post(
    '/auth/sessions/revoke',
    requirePermission('users:manage_roles'),
    requirePrivilegedMfa('CRITICAL_ADMIN_ACTION', { requireStepUpFreshness: true }),
    asyncHandler(async (req: AuthenticatedRequest, res) => {
      const targetUid =
        typeof req.body?.uid === 'string' ? req.body.uid.trim() : '';
      const reason =
        typeof req.body?.reason === 'string' && req.body.reason.trim()
          ? req.body.reason.trim().slice(0, 240)
          : 'Administrative session revocation';
      if (!targetUid || !SAFE_ID_PATTERN.test(targetUid)) {
        res.status(422).json({ detail: 'Valid target uid is required.' });
        return;
      }
      const actor = req.operator?.actorLabel || 'administrator';
      const revocation = await revokeOperatorSessions(targetUid, actor, reason);
      AuditService.recordAuditEvent(store, {
        request_id: null,
        event_type: 'Operator Sessions Revoked',
        agent_id: 'ADMINISTRATOR',
        agent_name: actor,
        resource_name: `USER:${targetUid}`,
        decision: 'DENY',
        severity: 'CRITICAL',
        policy_id: 'AUTH-SESSION-REVOCATION',
        summary: `Revoked active sessions for operator '${targetUid}': ${reason}`,
        payload: { target_uid: targetUid, reason, revoked_before_epoch: revocation.revoked_before_epoch },
      });
      SecurityTelemetryService.record({
        category: 'ADMIN_ACTION',
        severity: 'HIGH',
        source_module: 'AUTH_SESSION_REVOCATION',
        actor,
        resource: `USER:${targetUid}`,
        decision: 'DENY',
        summary: `Administrator '${actor}' revoked active sessions for '${targetUid}'.`,
        metadata: { target_uid: targetUid, reason },
      });
      res.json({
        revoked: true,
        ...revocation,
      });
    })
  );

  // Stage 2C: Enterprise RBAC matrix introspection
  router.get(
    '/auth/rbac-matrix',
    requirePermission('users:read'),
    (_req, res) => {
      res.json({
        roles: ENTERPRISE_ROLES,
        permissions_by_role: getRbacMatrixSummary(),
        custom_claims_capability: getCustomClaimsCapabilityStatus(),
      });
    }
  );

  // Stage 2C + 3.5: Object-level IDOR-protected operator profile read (self or users:read)
  // Consults authoritative Firestore /users/{uid} across server restarts.
  router.get(
    '/users/:uid',
    requireSelfOrPermission('uid', 'users:read'),
    asyncHandler(async (req: AuthenticatedRequest, res) => {
      const targetUid = String(req.params.uid || '').trim();
      if (!SAFE_ID_PATTERN.test(targetUid)) {
        res.status(422).json({ detail: 'Invalid uid parameter.' });
        return;
      }
      const isSelf = req.operator?.uid === targetUid;
      const firebaseToken = extractFirebaseOperatorToken(req, true);
      const firestoreRole = firebaseToken
        ? await lookupAuthoritativeFirestoreUserRole(targetUid, firebaseToken)
        : null;
      const override = getOperatorRoleOverride(targetUid);
      const effectiveRole =
        firestoreRole ??
        override?.role ??
        (isSelf ? req.operator!.rbacRole : 'VIEWER');
      res.json({
        uid: targetUid,
        email: isSelf ? req.operator?.email ?? null : override?.email ?? null,
        rbac_role: effectiveRole,
        read_only: isReadOnlyRole(effectiveRole),
        permissions: getPermissionsForRole(effectiveRole),
        role_source:
          firestoreRole !== null
            ? 'FIRESTORE_AUTHORITATIVE'
            : override
            ? override.persistence_mode === 'FIRESTORE_REST'
              ? 'FIRESTORE_REST_CACHED'
              : 'PROCESS_LOCAL_CACHE'
            : isSelf
            ? 'VERIFIED_OPERATOR_SESSION'
            : 'DEFAULT_VIEWER',
        role_updated_at: override?.updated_at ?? null,
        role_updated_by: override?.updated_by ?? null,
      });
    })
  );

  // Stage 2C + 3.5: SUPER_ADMIN-only authoritative role management endpoint
  // Prevents self-escalation, persists durably via SUPER_ADMIN-authenticated Firestore REST,
  // fails closed (503) if durable persistence is unavailable, and records an audit event on every attempt.
  router.patch(
    '/users/:uid/role',
    requirePermission('users:manage_roles'),
    requirePrivilegedMfa('ROLE_MANAGEMENT', { requireStepUpFreshness: true }),
    asyncHandler(async (req: AuthenticatedRequest, res) => {
      const targetUid = String(req.params.uid || '').trim();
      if (!SAFE_ID_PATTERN.test(targetUid)) {
        res.status(422).json({ detail: 'Invalid uid parameter.' });
        return;
      }
      const payload = parseBody(UserRoleUpdateSchema, req, res);
      if (!payload) return;

      const actorEmail = (req.operator?.email || '').trim().toLowerCase();
      const targetEmail = (payload.email || '').trim().toLowerCase();
      if (
        (req.operator?.uid && req.operator.uid === targetUid) ||
        (actorEmail && targetEmail && actorEmail === targetEmail)
      ) {
        res.status(403).json({
          detail: 'Self role modification is prohibited; another SUPER_ADMIN must perform role transitions.',
        });
        return;
      }

      const actor = req.operator?.actorLabel || 'administrator';
      const actorFirebaseIdToken =
        req.operator?.authMethod === 'firebase_id_token'
          ? extractBearerToken(req)
          : extractFirebaseOperatorToken(req, true);

      const previousFirestoreRole = actorFirebaseIdToken
        ? await lookupAuthoritativeFirestoreUserRole(
            targetUid,
            actorFirebaseIdToken
          )
        : null;
      const previousOverride = getOperatorRoleOverride(targetUid);
      const previousRole =
        previousFirestoreRole ?? previousOverride?.role ?? 'VIEWER';

      try {
        const updated = await persistOperatorRoleAssignment({
          targetUid,
          role: payload.role,
          actorLabel: actor,
          actorUid: req.operator?.uid,
          actorFirebaseIdToken,
          email: payload.email,
        });

        const roleChangeReason = `Role transitioned from ${previousRole} to ${payload.role}: ${payload.reason}`;
        const shouldRevokeHttpSessions = Boolean(
          (req.body as { revoke_sessions?: boolean } | undefined)?.revoke_sessions === true
        );
        const revocation = shouldRevokeHttpSessions
          ? await revokeOperatorSessions(targetUid, actor, roleChangeReason)
          : null;
        if (!shouldRevokeHttpSessions) {
          // Immediately terminate active WebSocket sessions so cached handshake roles cannot persist
          // while HTTP requests continue to re-resolve the authoritative role on every request.
          terminateOperatorRealtimeSessions(targetUid, actor, roleChangeReason);
        }

        securityLog('info', 'operator_rbac_role_updated', {
          correlationId: getRequestCorrelationId(req),
          actor,
          targetUid,
          previousRole,
          newRole: payload.role,
          persistenceMode: updated.persistence_mode,
          durableAcrossRestart: updated.durable_across_restart,
          websocketSessionsTerminated: true,
          httpSessionsRevoked: shouldRevokeHttpSessions,
          sessionsRevokedBeforeEpoch: revocation?.revoked_before_epoch ?? null,
        });

        const auditRec = AuditService.recordAuditEvent(store, {
          request_id: null,
          event_type: 'Operator Role Updated',
          agent_id: 'ADMINISTRATOR',
          agent_name: actor,
          resource_name: `USER:${targetUid}`,
          decision: 'ALLOW',
          severity: 'WARNING',
          policy_id: 'RBAC-ROLE-ASSIGN',
          summary: `Changed operator '${targetUid}' role from ${previousRole} to ${payload.role} (${updated.persistence_mode}) and terminated active WebSocket sessions: ${payload.reason}`,
          payload: {
            target_uid: targetUid,
            previous_role: previousRole,
            new_role: payload.role,
            reason: payload.reason,
            persistence_mode: updated.persistence_mode,
            durable_across_restart: updated.durable_across_restart,
            document_path: updated.document_path,
            websocket_sessions_terminated: true,
            http_sessions_revoked: shouldRevokeHttpSessions,
            sessions_revoked_before_epoch: revocation?.revoked_before_epoch ?? null,
          },
        });

        res.json({
          ...updated,
          previous_role: previousRole,
          permissions: getPermissionsForRole(payload.role),
          audit_record_id: auditRec.id,
          websocket_sessions_terminated: true,
          sessions_revoked: shouldRevokeHttpSessions,
          sessions_revoked_before_epoch: revocation?.revoked_before_epoch ?? null,
          role_persistence_status:
            updated.persistence_mode === 'FIRESTORE_REST'
              ? 'FIRESTORE_REST_PERSISTED'
              : 'TEST_MOCK_PROCESS_LOCAL',
          custom_claims_sync_status: 'BLOCKED_BY_PLATFORM_LIMITATION',
          persistence_disclaimer:
            updated.persistence_mode === 'FIRESTORE_REST'
              ? 'Persisted to Firestore /users/{uid} via SUPER_ADMIN-authenticated REST commit (survives server restarts). Autonomous backend persistence and Firebase Custom Claims minting remain unavailable on Starter Tier.'
              : 'Test harness mock verifier active without Firestore REST transport; role is process-local only and NOT durable across restarts.',
        });
      } catch (err) {
        const isRoleErr = err instanceof RolePersistenceError;
        const message =
          err instanceof Error
            ? err.message
            : 'Authoritative role persistence failed closed.';
        const errorCode = isRoleErr ? err.code : 'ROLE_PERSISTENCE_FAILURE';

        securityLog('error', 'operator_rbac_role_update_failed_closed', {
          correlationId: getRequestCorrelationId(req),
          actor,
          targetUid,
          attemptedRole: payload.role,
          errorCode,
          error: message,
        });

        const auditRec = AuditService.recordAuditEvent(store, {
          request_id: null,
          event_type: 'Operator Role Update Failed Closed',
          agent_id: 'ADMINISTRATOR',
          agent_name: actor,
          resource_name: `USER:${targetUid}`,
          decision: 'DENY',
          severity: 'CRITICAL',
          policy_id: 'RBAC-ROLE-PERSIST-GUARD',
          summary: `Failed closed changing operator '${targetUid}' role to ${payload.role}: ${message}`,
          payload: {
            target_uid: targetUid,
            previous_role: previousRole,
            attempted_role: payload.role,
            error_code: errorCode,
            reason: payload.reason,
          },
        });

        res.status(503).json({
          detail: message,
          error_code: errorCode,
          persisted: false,
          durable_across_restart: false,
          role_persistence_status: 'FAILED_CLOSED',
          audit_record_id: auditRec.id,
          custom_claims_sync_status: 'BLOCKED_BY_PLATFORM_LIMITATION',
        });
      }
    })
  );

  router.post('/auth/admin/session', adminSessionLimiter, (req, res) => {
    const payload = parseBody(AdminSessionRequestSchema, req, res);
    if (!payload) return;

    const cfg = getConfig();
    if (getSecretSecurityIssues(cfg).length > 0) {
      securityLog('error', 'admin_session_degraded_secrets', {
        correlationId: getRequestCorrelationId(req),
      });
      res.status(503).json({
        detail: 'Service Unavailable: Secret configuration degraded in production.',
      });
      return;
    }

    if (isProductionEnvironment(cfg.env)) {
      securityLog('warn', 'prod_hmac_session_blocked', {
        correlationId: getRequestCorrelationId(req),
      });
      res.status(403).json({
        detail:
          'Local HMAC admin sessions and shared admin keys are disabled in production. Authenticate with a verified Firebase administrator ID token.',
      });
      return;
    }

    if (!constantTimeEquals(payload.admin_key, cfg.adminKey)) {
      securityLog('warn', 'admin_session_invalid_key', {
        correlationId: getRequestCorrelationId(req),
      });
      AuditService.recordAuditEvent(store, {
        request_id: null,
        event_type: 'Admin Session Login Failed',
        agent_id: 'ADMINISTRATOR',
        agent_name: 'unauthenticated-caller',
        resource_name: 'AUTH_ADMIN_SESSION',
        decision: 'DENY',
        severity: 'WARNING',
        policy_id: 'AUTH-SESSION-GUARD',
        summary: 'Rejected invalid local administrator key attempt.',
        payload: { correlation_id: getRequestCorrelationId(req) },
      });
      res.status(401).json({ detail: 'Invalid administrator key.' });
      return;
    }

    try {
      const token = issueAdminSessionToken('trustfabric-admin', 3600, 'SUPER_ADMIN');
      AuditService.recordAuditEvent(store, {
        request_id: null,
        event_type: 'Admin Session Issued (Dev/Test HMAC)',
        agent_id: 'ADMINISTRATOR',
        agent_name: 'administrator:trustfabric-admin',
        resource_name: 'AUTH_ADMIN_SESSION',
        decision: 'ALLOW',
        severity: 'INFO',
        policy_id: 'AUTH-SESSION-GUARD',
        summary: 'Issued bounded 3600s dev/test HMAC SUPER_ADMIN session.',
        payload: { rbac_role: 'SUPER_ADMIN', ttl_seconds: 3600 },
      });
      res.json({
        token,
        role: 'Administrator',
        rbac_role: 'SUPER_ADMIN',
        expires_in_seconds: 3600,
      });
    } catch {
      res.status(503).json({
        detail: 'Service Unavailable: Secret configuration degraded in production.',
      });
    }
  });

  router.post('/auth/admin/logout', (req, res) => {
    const bearer = extractBearerToken(req);
    if (!bearer) {
      res.status(401).json({ detail: 'Bearer session token required.' });
      return;
    }
    const revoked = revokeAdminSessionToken(bearer);
    if (!revoked) {
      res.status(401).json({ detail: 'Invalid administrator session token.' });
      return;
    }
    securityLog('info', 'admin_session_revoked', {
      correlationId: getRequestCorrelationId(req),
    });
    AuditService.recordAuditEvent(store, {
      request_id: null,
      event_type: 'Admin Session Revoked',
      agent_id: 'ADMINISTRATOR',
      agent_name: 'administrator:session-logout',
      resource_name: 'AUTH_ADMIN_SESSION',
      decision: 'ALLOW',
      severity: 'INFO',
      policy_id: 'AUTH-SESSION-GUARD',
      summary: 'Revoked active administrator session token on logout.',
      payload: { correlation_id: getRequestCorrelationId(req) },
    });
    res.json({ revoked: true });
  });

  return router;
}
