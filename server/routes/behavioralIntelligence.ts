import { Router } from 'express';
import { asyncHandler } from '../security/asyncHandler.ts';
import {
  requirePermission,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import type { TrustFabricStore } from '../store.ts';
import type { BehavioralAnomalyCategory, RiskLevelType } from '../types.ts';
import {
  BehavioralAnalyzeRequestSchema,
  BehavioralAnomalyCategorySchema,
  BehavioralRecalculateBaselinesSchema,
  SAFE_ID_PATTERN,
  parseBody,
} from '../validation.ts';
import {
  BehavioralIntelligenceService,
  BehavioralNotFoundError,
} from '../services/behavioral/behavioralIntelligenceService.ts';
import { safeCache } from '../services/caching/safeCacheService.ts';
import { requestDeduplicator } from '../services/caching/requestDeduplicator.ts';

function isValidSafeId(raw: string): boolean {
  return Boolean(raw) && raw.length <= 80 && SAFE_ID_PATTERN.test(raw);
}

function getActorLabel(req: AuthenticatedRequest): string {
  return (
    req.operator?.actorLabel ||
    req.operator?.email ||
    req.operator?.uid ||
    'trustfabric-behavioral-analyst'
  );
}

function parseWindowMinutes(raw: unknown): number {
  const num = Number(raw);
  if (!Number.isFinite(num)) return 60;
  return Math.max(5, Math.min(1440, Math.floor(num)));
}

function parseIncludeSynthetic(raw: unknown): boolean {
  if (raw === 'false' || raw === false) return false;
  return true;
}

export function createBehavioralIntelligenceRouter(
  store: TrustFabricStore
): Router {
  const router = Router();

  const readLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 180,
    keyPrefix: 'behavioral-read',
    envMaxVar: 'TRUSTFABRIC_BEHAVIORAL_READ_RATE_LIMIT',
  });

  const analyzeLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 60,
    keyPrefix: 'behavioral-analyze',
    envMaxVar: 'TRUSTFABRIC_BEHAVIORAL_ANALYZE_RATE_LIMIT',
  });

  // GET /api/v1/behavioral/health
  router.get(
    '/health',
    readLimiter,
    requirePermission('behavioral:read'),
    (_req, res) => {
      res.json(BehavioralIntelligenceService.getHealth(store));
    }
  );

  // GET /api/v1/behavioral/overview
  router.get(
    '/overview',
    readLimiter,
    requirePermission('behavioral:read'),
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      const windowMinutes = parseWindowMinutes(req.query.window_minutes);
      const includeSynthetic = parseIncludeSynthetic(req.query.include_synthetic);
      const version = safeCache.getVersion('behavioral');
      const roleScope = req.operator?.rbacRole ?? 'NONE';
      const sig = `${store.behavioralAnomalies.length}:${store.behavioralAnalyses.length}:${store.behavioralBaselines.size}`;
      const cacheKey = `beh:overview:${roleScope}:${windowMinutes}:${includeSynthetic}:v${version}:${sig}`;
      const cached = safeCache.get<Record<string, unknown>>(cacheKey);
      if (cached) {
        res.json(cached);
        return;
      }
      const data = await requestDeduplicator.executeScoped(
        roleScope,
        cacheKey,
        async () =>
          BehavioralIntelligenceService.getOverview(store, {
            window_minutes: windowMinutes,
            include_synthetic: includeSynthetic,
          })
      );
      safeCache.setIfVersionMatches(cacheKey, data, 'behavioral', version, 10_000, [
        'behavioral',
      ]);
      res.json(data);
    })
  );

  // GET /api/v1/behavioral/agents
  router.get(
    '/agents',
    readLimiter,
    requirePermission('behavioral:read'),
    (req, res) => {
      const windowMinutes = parseWindowMinutes(req.query.window_minutes);
      const includeSynthetic = parseIncludeSynthetic(req.query.include_synthetic);
      res.json(
        BehavioralIntelligenceService.listAgentProfiles(store, {
          window_minutes: windowMinutes,
          include_synthetic: includeSynthetic,
        })
      );
    }
  );

  // GET /api/v1/behavioral/agents/:agentId/baseline
  router.get(
    '/agents/:agentId/baseline',
    readLimiter,
    requirePermission('behavioral:read'),
    (req, res, next) => {
      const agentId = String(req.params.agentId || '');
      if (!isValidSafeId(agentId)) {
        res.status(422).json({ detail: 'Invalid agentId format.' });
        return;
      }
      try {
        const baseline = BehavioralIntelligenceService.getAgentBaseline(
          store,
          agentId,
          {
            window_minutes: parseWindowMinutes(req.query.window_minutes),
            include_synthetic: parseIncludeSynthetic(req.query.include_synthetic),
          }
        );
        res.json(baseline);
      } catch (err) {
        if (err instanceof BehavioralNotFoundError) {
          res.status(404).json({ detail: err.message });
          return;
        }
        next(err);
      }
    }
  );

  // GET /api/v1/behavioral/agents/:agentId/assessment
  router.get(
    '/agents/:agentId/assessment',
    readLimiter,
    requirePermission('behavioral:read'),
    (req, res, next) => {
      const agentId = String(req.params.agentId || '');
      if (!isValidSafeId(agentId)) {
        res.status(422).json({ detail: 'Invalid agentId format.' });
        return;
      }
      try {
        const assessment = BehavioralIntelligenceService.getAgentAssessment(
          store,
          agentId,
          {
            window_minutes: parseWindowMinutes(req.query.window_minutes),
            include_synthetic: parseIncludeSynthetic(req.query.include_synthetic),
          }
        );
        res.json(assessment);
      } catch (err) {
        if (err instanceof BehavioralNotFoundError) {
          res.status(404).json({ detail: err.message });
          return;
        }
        next(err);
      }
    }
  );

  // GET /api/v1/behavioral/anomalies
  router.get(
    '/anomalies',
    readLimiter,
    requirePermission('behavioral:read'),
    (req, res) => {
      const rawAgentId =
        typeof req.query.agent_id === 'string' && req.query.agent_id.trim()
          ? req.query.agent_id.trim()
          : null;
      if (rawAgentId && !isValidSafeId(rawAgentId)) {
        res.status(422).json({ detail: 'Invalid agent_id query parameter.' });
        return;
      }

      let category: BehavioralAnomalyCategory | null = null;
      if (typeof req.query.category === 'string' && req.query.category.trim()) {
        const parsedCat = BehavioralAnomalyCategorySchema.safeParse(
          req.query.category.trim()
        );
        if (!parsedCat.success) {
          res.status(422).json({ detail: 'Invalid behavioral anomaly category.' });
          return;
        }
        category = parsedCat.data;
      }

      let severity: RiskLevelType | null = null;
      if (typeof req.query.severity === 'string' && req.query.severity.trim()) {
        const upper = req.query.severity.trim().toUpperCase();
        if (
          upper !== 'LOW' &&
          upper !== 'MEDIUM' &&
          upper !== 'HIGH' &&
          upper !== 'CRITICAL'
        ) {
          res.status(422).json({ detail: 'Invalid severity filter.' });
          return;
        }
        severity = upper;
      }

      const rawLimit = Number(req.query.limit ?? 50);
      const limit = Number.isFinite(rawLimit)
        ? Math.max(1, Math.min(200, Math.floor(rawLimit)))
        : 50;

      res.json(
        BehavioralIntelligenceService.listAnomalies(store, {
          agent_id: rawAgentId,
          category,
          severity,
          include_synthetic: parseIncludeSynthetic(req.query.include_synthetic),
          window_minutes: parseWindowMinutes(req.query.window_minutes),
          limit,
        })
      );
    }
  );

  // GET /api/v1/behavioral/anomalies/:anomalyId
  router.get(
    '/anomalies/:anomalyId',
    readLimiter,
    requirePermission('behavioral:read'),
    (req, res, next) => {
      const anomalyId = String(req.params.anomalyId || '');
      if (!isValidSafeId(anomalyId)) {
        res.status(422).json({ detail: 'Invalid anomalyId format.' });
        return;
      }
      try {
        res.json(BehavioralIntelligenceService.getAnomalyById(store, anomalyId));
      } catch (err) {
        if (err instanceof BehavioralNotFoundError) {
          res.status(404).json({ detail: err.message });
          return;
        }
        next(err);
      }
    }
  );

  // POST /api/v1/behavioral/analyze
  router.post(
    '/analyze',
    analyzeLimiter,
    requirePermission('behavioral:analyze'),
    asyncHandler<AuthenticatedRequest>(async (req, res, next) => {
      const body = parseBody(BehavioralAnalyzeRequestSchema, req, res);
      if (!body) return;
      try {
        const actor = getActorLabel(req);
        const result = await BehavioralIntelligenceService.runAnalysis(store, {
          agent_id: body.agent_id ?? null,
          simulation_run_id: body.simulation_run_id ?? null,
          window_minutes: body.window_minutes,
          include_synthetic: body.include_synthetic,
          include_ai_advisory: body.include_ai_advisory,
          actor,
        });
        safeCache.invalidateTag('behavioral');
        safeCache.invalidateTag('intelligence');
        res.status(201).json(result);
      } catch (err) {
        if (err instanceof BehavioralNotFoundError) {
          res.status(404).json({ detail: err.message });
          return;
        }
        next(err);
      }
    })
  );

  // POST /api/v1/behavioral/baselines/recalculate
  router.post(
    '/baselines/recalculate',
    analyzeLimiter,
    requirePermission('behavioral:analyze'),
    (req: AuthenticatedRequest, res, next) => {
      const body = parseBody(BehavioralRecalculateBaselinesSchema, req, res);
      if (!body) return;
      try {
        const actor = getActorLabel(req);
        const result = BehavioralIntelligenceService.recalculateBaselines(
          store,
          {
            agent_id: body.agent_id ?? null,
            window_minutes: body.window_minutes,
            include_synthetic: body.include_synthetic,
            reason: body.reason,
            actor,
          }
        );
        safeCache.invalidateTag('behavioral');
        safeCache.invalidateTag('intelligence');
        res.status(200).json(result);
      } catch (err) {
        if (err instanceof BehavioralNotFoundError) {
          res.status(404).json({ detail: err.message });
          return;
        }
        next(err);
      }
    }
  );

  return router;
}
