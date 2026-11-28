import { Router, type Response } from 'express';
import {
  requirePermission,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { asyncHandler } from '../security/asyncHandler.ts';
import { IdentityService } from '../services/identityService.ts';
import {
  DurablePersistenceUnavailableError,
  extractFirebaseOperatorToken,
  getPhantomNetPersistenceState,
  isDurablePersistenceRequired,
  loadPhantomNetFromFirestoreRest,
  persistPhantomNetMutation,
  restorePhantomNetState,
  snapshotPhantomNetState,
} from '../services/phantomNetPersistence.ts';
import {
  PhantomNetConflictError,
  PhantomNetNotFoundError,
  PhantomNetService,
  PhantomNetValidationError,
} from '../services/phantomNetService.ts';
import { requestDeduplicator } from '../services/caching/requestDeduplicator.ts';
import { safeCache } from '../services/caching/safeCacheService.ts';
import type { TrustFabricStore } from '../store.ts';
import type { IncidentStatusType, RiskLevelType } from '../types.ts';
import {
  BypassObservationSchema,
  ContainmentPolicyUpdateSchema,
  ContainmentRequestSchema,
  DecoyCreateSchema,
  DecoyUpdateSchema,
  IncidentUpdateSchema,
  ReleaseContainmentRequestSchema,
  ScoringConfigUpdateSchema,
  parseBody,
} from '../validation.ts';

function parsePagination(query: Record<string, unknown>): {
  limit: number;
  offset: number;
} {
  const rawLimit = Number(query.limit ?? 50);
  const rawOffset = Number(query.offset ?? 0);
  const limit = Number.isFinite(rawLimit)
    ? Math.max(1, Math.min(200, Math.floor(rawLimit)))
    : 50;
  const offset = Number.isFinite(rawOffset) ? Math.max(0, Math.floor(rawOffset)) : 0;
  return { limit, offset };
}

function handleServiceError(err: unknown, res: Response) {
  if (err instanceof DurablePersistenceUnavailableError) {
    res.status(503).json({ detail: err.message });
    return;
  }
  if (err instanceof PhantomNetNotFoundError) {
    res.status(404).json({ detail: err.message });
    return;
  }
  if (err instanceof PhantomNetConflictError) {
    res.status(409).json({ detail: err.message });
    return;
  }
  if (err instanceof PhantomNetValidationError) {
    res.status(422).json({ detail: err.message });
    return;
  }
  res.status(500).json({ detail: 'Internal PHANTOMNET service error.' });
}

export function createPhantomNetRouter(store: TrustFabricStore): Router {
  const router = Router();

  async function executeMutationWithPersistence(
    req: AuthenticatedRequest,
    res: Response,
    successStatus = 200,
    mutationFn: () => unknown
  ) {
    const beforeSnap = snapshotPhantomNetState(store);
    const requireDurable = isDurablePersistenceRequired(req);
    const firebaseOperatorToken = extractFirebaseOperatorToken(req, true);

    if (requireDurable && !firebaseOperatorToken) {
      res.status(503).json({
        detail: 'Durable Firestore persistence required, but no verified Firebase operator token provided.',
      });
      return;
    }

    try {
      const result = mutationFn();
      const pnRes = await persistPhantomNetMutation(store, beforeSnap, {
        firebaseIdToken: firebaseOperatorToken,
        requireDurable,
      });
      safeCache.invalidateTag('decoys');
      safeCache.invalidateTag('phantomnet');
      safeCache.invalidateContainment();
      safeCache.invalidateTag('behavioral');
      safeCache.invalidateTag('intelligence');
      res.status(successStatus).json({
        ...(typeof result === 'object' && result !== null ? result : { result }),
        persisted_to_firestore: pnRes.persisted_to_firestore,
        persistence_mode: pnRes.persistence_mode,
      });
    } catch (err) {
      restorePhantomNetState(store, beforeSnap);
      handleServiceError(err, res);
    }
  }

  // Safe non-sensitive engine health summary & honest persistence capability disclosure
  router.get('/health', (_req, res) => {
    const statusState = getPhantomNetPersistenceState(store);
    res.json({
      status: 'ACTIVE',
      engine: 'PHANTOMNET Threat Detection, Deception & Response Engine',
      polling_interval_ms: 15000,
      auto_containment_default: false,
      rules_active: 12,
      active_decoys_count: store.decoys.filter((d) => d.status === 'ACTIVE').length,
      persistence_mode: statusState.persistence_mode,
      rehydrated_from_firestore: statusState.rehydrated_from_firestore,
      last_firestore_commit_at: statusState.last_commit_at,
      last_rehydrated_at: statusState.last_rehydrated_at,
      firestore_durable_autonomous_enabled: false,
      operator_token_firestore_rest_supported: true,
      timestamp: new Date().toISOString(),
    });
  });

  // Authenticated operator-driven rehydration from Cloud Firestore REST
  router.post(
    '/rehydrate',
    requirePermission('system:rehydrate'),
    asyncHandler(async (req: AuthenticatedRequest, res) => {
      const firebaseToken = extractFirebaseOperatorToken(req, true);
      if (!firebaseToken) {
        res.status(503).json({
          detail:
            'Rehydration from Cloud Firestore requires a verified Firebase administrator ID token (Authorization: Bearer or X-Firebase-Id-Token). Local HMAC sessions cannot read Firestore on Starter Tier.',
        });
        return;
      }
      try {
        const result = await loadPhantomNetFromFirestoreRest(store, firebaseToken);
        safeCache.invalidateAll();
        res.json(result);
      } catch (err) {
        handleServiceError(err, res);
      }
    })
  );

  // Threat event feed (admin-authenticated & paginated)
  router.get('/threats', requirePermission('phantomnet:read'), (req, res) => {
    const { limit, offset } = parsePagination(req.query as Record<string, unknown>);
    const agentId =
      typeof req.query.agent_id === 'string' ? req.query.agent_id.trim() : undefined;
    const severity =
      typeof req.query.severity === 'string'
        ? (req.query.severity.toUpperCase() as RiskLevelType)
        : undefined;
    const signalType =
      typeof req.query.signal_type === 'string'
        ? req.query.signal_type.trim()
        : undefined;

    res.json(
      PhantomNetService.listThreatEvents(store, {
        agent_id: agentId,
        severity,
        signal_type: signalType,
        limit,
        offset,
      })
    );
  });

  // Incidents list (admin-authenticated & paginated)
  router.get('/incidents', requirePermission('phantomnet:read'), (req, res) => {
    const { limit, offset } = parsePagination(req.query as Record<string, unknown>);
    const status =
      typeof req.query.status === 'string'
        ? (req.query.status.toUpperCase() as IncidentStatusType)
        : undefined;
    const severity =
      typeof req.query.severity === 'string'
        ? (req.query.severity.toUpperCase() as RiskLevelType)
        : undefined;
    const agentId =
      typeof req.query.agent_id === 'string' ? req.query.agent_id.trim() : undefined;

    res.json(
      PhantomNetService.listIncidents(store, {
        status,
        severity,
        agent_id: agentId,
        limit,
        offset,
      })
    );
  });

  // Incident detail with correlated events, alerts, containment history & score explanation
  router.get('/incidents/:incidentId', requirePermission('phantomnet:read'), (req, res) => {
    try {
      const detail = PhantomNetService.getIncidentDetail(
        store,
        String(req.params.incidentId)
      );
      res.json(detail);
    } catch (err) {
      handleServiceError(err, res);
    }
  });

  // Update incident investigation workflow
  router.patch(
    '/incidents/:incidentId',
    requirePermission('phantomnet:incidents:triage'),
    asyncHandler(async (req: AuthenticatedRequest, res) => {
      const payload = parseBody(IncidentUpdateSchema, req, res);
      if (!payload) return;
      const actor = req.operator?.actorLabel || 'administrator';
      await executeMutationWithPersistence(req, res, 200, () =>
        PhantomNetService.updateIncident(
          store,
          String(req.params.incidentId),
          payload,
          actor
        )
      );
    })
  );

  // Incidents and historical threat evidence are strictly non-deletable
  router.delete('/incidents/:incidentId', requirePermission('phantomnet:containment:execute'), (_req, res) => {
    res.status(403).json({
      detail:
        'PHANTOMNET incidents and historical threat evidence cannot be deleted; mark RESOLVED or FALSE_POSITIVE with justification instead.',
    });
  });

  // Alerts list (admin-authenticated & paginated)
  router.get('/alerts', requirePermission('phantomnet:read'), (req, res) => {
    const { limit, offset } = parsePagination(req.query as Record<string, unknown>);
    const ackParam = req.query.acknowledged;
    const acknowledged =
      ackParam === 'true' ? true : ackParam === 'false' ? false : undefined;
    const severity =
      typeof req.query.severity === 'string'
        ? (req.query.severity.toUpperCase() as RiskLevelType)
        : undefined;

    res.json(
      PhantomNetService.listAlerts(store, {
        acknowledged,
        severity,
        limit,
        offset,
      })
    );
  });

  // Acknowledge alert
  router.post(
    '/alerts/:alertId/acknowledge',
    requirePermission('phantomnet:incidents:triage'),
    asyncHandler(async (req: AuthenticatedRequest, res) => {
      const actor = req.operator?.actorLabel || 'administrator';
      await executeMutationWithPersistence(req, res, 200, () =>
        PhantomNetService.acknowledgeAlert(
          store,
          String(req.params.alertId),
          actor
        )
      );
    })
  );

  // Deception resource registry (admin-only — never leak decoy inventory to agents)
  router.get('/decoys', requirePermission('phantomnet:decoys:write'), (_req, res) => {
    res.json(PhantomNetService.listDecoys(store));
  });

  router.post(
    '/decoys',
    requirePermission('phantomnet:decoys:write'),
    asyncHandler(async (req: AuthenticatedRequest, res) => {
      const payload = parseBody(DecoyCreateSchema, req, res);
      if (!payload) return;
      const actor = req.operator?.actorLabel || 'administrator';
      await executeMutationWithPersistence(req, res, 201, () =>
        PhantomNetService.createDecoy(store, payload, actor)
      );
    })
  );

  router.patch(
    '/decoys/:decoyId',
    requirePermission('phantomnet:decoys:write'),
    asyncHandler(async (req: AuthenticatedRequest, res) => {
      const payload = parseBody(DecoyUpdateSchema, req, res);
      if (!payload) return;
      const actor = req.operator?.actorLabel || 'administrator';
      await executeMutationWithPersistence(req, res, 200, () =>
        PhantomNetService.updateDecoy(
          store,
          String(req.params.decoyId),
          payload,
          actor
        )
      );
    })
  );

  // Agent risk score & full signal explanation
  router.get('/agents/:agentId/risk', requirePermission('phantomnet:read'), (req, res) => {
    const agentId = String(req.params.agentId);
    const agent = IdentityService.getAgent(store, agentId);
    if (!agent) {
      res.status(404).json({ detail: `Agent '${agentId}' not found.` });
      return;
    }
    res.json(PhantomNetService.calculateAgentRisk(store, agentId));
  });

  // Controlled containment & recovery
  router.post(
    '/incidents/:incidentId/contain',
    requirePermission('phantomnet:containment:execute'),
    asyncHandler(async (req: AuthenticatedRequest, res) => {
      const payload = parseBody(ContainmentRequestSchema, req, res);
      if (!payload) return;
      const actor = req.operator?.actorLabel || 'administrator';
      await executeMutationWithPersistence(req, res, 200, () =>
        PhantomNetService.executeContainment(
          store,
          String(req.params.incidentId),
          {
            reason: payload.reason,
            revoke_credentials: payload.revoke_credentials,
            duration_minutes: payload.duration_minutes ?? null,
            mode: 'MANUAL',
            executed_by: actor,
          }
        )
      );
    })
  );

  router.post(
    '/incidents/:incidentId/release',
    requirePermission('phantomnet:containment:execute'),
    asyncHandler(async (req: AuthenticatedRequest, res) => {
      const payload = parseBody(ReleaseContainmentRequestSchema, req, res);
      if (!payload) return;
      const actor = req.operator?.actorLabel || 'administrator';
      await executeMutationWithPersistence(req, res, 200, () =>
        PhantomNetService.releaseContainment(
          store,
          String(req.params.incidentId),
          {
            reason: payload.reason,
            resolve_incident: payload.resolve_incident,
            executed_by: actor,
          }
        )
      );
    })
  );

  // Threat analytics & metrics
  router.get(
    '/analytics',
    requirePermission('phantomnet:read'),
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      const roleScope = req.operator?.rbacRole ?? 'NONE';
      const version = safeCache.getVersion('phantomnet');
      const sig = `${store.phantomThreatEvents.length}:${store.phantomIncidents.length}:${store.phantomAlerts.length}:${store.decoys.length}`;
      const cacheKey = `phantomnet:analytics:${roleScope}:v${version}:${sig}`;
      const cached = safeCache.get<Record<string, unknown>>(cacheKey);
      if (cached) {
        res.json(cached);
        return;
      }
      const data = await requestDeduplicator.executeScoped(
        roleScope,
        cacheKey,
        async () => PhantomNetService.getAnalytics(store)
      );
      safeCache.setIfVersionMatches(cacheKey, data, 'phantomnet', version, 5000, [
        'phantomnet',
        'intelligence',
      ]);
      res.json(data);
    })
  );

  // Scoring & Containment policy configuration
  router.get('/scoring-config', requirePermission('phantomnet:read'), (_req, res) => {
    res.json(PhantomNetService.getScoringConfig(store));
  });

  router.patch(
    '/scoring-config',
    requirePermission('phantomnet:config:write'),
    asyncHandler(async (req: AuthenticatedRequest, res) => {
      const payload = parseBody(ScoringConfigUpdateSchema, req, res);
      if (!payload) return;
      const actor = req.operator?.actorLabel || 'administrator';
      await executeMutationWithPersistence(req, res, 200, () =>
        PhantomNetService.updateScoringConfig(store, payload, actor)
      );
    })
  );

  router.get('/containment-policy', requirePermission('phantomnet:read'), (_req, res) => {
    res.json(PhantomNetService.getContainmentPolicy(store));
  });

  router.patch(
    '/containment-policy',
    requirePermission('phantomnet:config:write'),
    asyncHandler(async (req: AuthenticatedRequest, res) => {
      const payload = parseBody(ContainmentPolicyUpdateSchema, req, res);
      if (!payload) return;
      const actor = req.operator?.actorLabel || 'administrator';
      await executeMutationWithPersistence(req, res, 200, () =>
        PhantomNetService.updateContainmentPolicy(store, payload, actor)
      );
    })
  );

  // Admin-authenticated gateway bypass telemetry ingestion
  router.post(
    '/observe-bypass',
    requirePermission('phantomnet:config:write'),
    asyncHandler(async (req: AuthenticatedRequest, res) => {
      const payload = parseBody(BypassObservationSchema, req, res);
      if (!payload) return;
      await executeMutationWithPersistence(req, res, 201, () =>
        PhantomNetService.observeBypassAttempt(store, {
          agent_id: payload.agent_id,
          resource_code: payload.resource_code,
          detail: payload.detail,
        })
      );
    })
  );

  return router;
}
