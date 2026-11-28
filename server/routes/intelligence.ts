import { Router } from 'express';
import { asyncHandler } from '../security/asyncHandler.ts';
import {
  requirePermission,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import {
  SecurityTelemetryService,
  type SecurityTelemetryCategory,
  type SecurityTelemetrySeverity,
} from '../security/securityTelemetryService.ts';
import { UnifiedIntelligenceService } from '../services/intelligence/unifiedIntelligenceService.ts';
import { LiveSecurityDefenseService } from '../services/liveSecurityDefenseService.ts';
import { UnifiedCommandCenterService } from '../services/phaseD/unifiedCommandCenterService.ts';
import type { EnterpriseRole } from '../security/rbac.ts';
import { safeCache } from '../services/caching/safeCacheService.ts';
import { requestDeduplicator } from '../services/caching/requestDeduplicator.ts';
import type { TrustFabricStore } from '../store.ts';
import type {
  IntelligenceSeverity,
  IntelligenceSourceModule,
} from '../types.ts';
import {
  IntelligenceCorrelateRequestSchema,
  IntelligenceExplainRequestSchema,
  IntelligenceSeveritySchema,
  IntelligenceSourceModuleSchema,
  LiveDefenseProbeRequestSchema,
  SAFE_ID_PATTERN,
  parseBody,
} from '../validation.ts';

const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function hasDangerousPayloadKey(value: unknown, depth = 0): boolean {
  if (depth > 8 || value === null || typeof value !== 'object') return false;
  if (Array.isArray(value)) {
    return value.some((item) => hasDangerousPayloadKey(item, depth + 1));
  }
  for (const key of Object.getOwnPropertyNames(value)) {
    if (DANGEROUS_KEYS.has(key)) return true;
    const child = (value as Record<string, unknown>)[key];
    if (hasDangerousPayloadKey(child, depth + 1)) return true;
  }
  return false;
}

function parseBoundedInt(
  raw: unknown,
  fallback: number,
  min: number,
  max: number
): number {
  if (typeof raw !== 'string') return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < min) return fallback;
  return Math.min(n, max);
}

function getActorLabel(req: AuthenticatedRequest): string {
  return (
    req.operator?.actorLabel ||
    req.operator?.email ||
    req.operator?.uid ||
    'trustfabric-analyst'
  );
}

export function createIntelligenceRouter(store: TrustFabricStore): Router {
  const router = Router();

  const readLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 180,
    keyPrefix: 'intelligence-read',
    envMaxVar: 'TRUSTFABRIC_INTELLIGENCE_READ_RATE_LIMIT',
  });

  const analyzeLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 40,
    keyPrefix: 'intelligence-analyze',
    envMaxVar: 'TRUSTFABRIC_INTELLIGENCE_ANALYZE_RATE_LIMIT',
  });

  // 1. GET /api/v1/intelligence/health
  router.get(
    '/health',
    requirePermission('intelligence:read'),
    readLimiter,
    (_req, res) => {
      res.json(UnifiedIntelligenceService.getHealth(store));
    }
  );

  // 2. GET /api/v1/intelligence/events
  router.get(
    '/events',
    requirePermission('intelligence:read'),
    readLimiter,
    (req, res) => {
      const validateOptId = (
        raw: unknown,
        name: string
      ): string | null | undefined => {
        if (typeof raw !== 'string' || !raw.trim()) return null;
        const trimmed = raw.trim();
        if (!SAFE_ID_PATTERN.test(trimmed)) {
          res.status(422).json({ detail: `Invalid ${name} query parameter.` });
          return undefined;
        }
        return trimmed;
      };

      const agentId = validateOptId(req.query.agent_id, 'agent_id');
      if (agentId === undefined) return;
      const requestId = validateOptId(req.query.request_id, 'request_id');
      if (requestId === undefined) return;

      let moduleFilter: IntelligenceSourceModule | null = null;
      if (typeof req.query.module === 'string' && req.query.module.trim()) {
        const parsed = IntelligenceSourceModuleSchema.safeParse(
          req.query.module.trim()
        );
        if (!parsed.success) {
          res
            .status(422)
            .json({ detail: `Invalid module filter '${req.query.module}'.` });
          return;
        }
        moduleFilter = parsed.data;
      }

      let severityFilter: IntelligenceSeverity | null = null;
      if (typeof req.query.severity === 'string' && req.query.severity.trim()) {
        const parsed = IntelligenceSeveritySchema.safeParse(
          req.query.severity.trim()
        );
        if (!parsed.success) {
          res.status(422).json({
            detail: `Invalid severity filter '${req.query.severity}'.`,
          });
          return;
        }
        severityFilter = parsed.data;
      }

      const includeSynthetic = req.query.include_synthetic !== 'false';
      const limit = parseBoundedInt(req.query.limit, 100, 1, 500);

      res.json(
        UnifiedIntelligenceService.listEvents(store, {
          agent_id: agentId,
          request_id: requestId,
          module: moduleFilter,
          severity: severityFilter,
          include_synthetic: includeSynthetic,
          limit,
        })
      );
    }
  );

  // 3. GET /api/v1/intelligence/overview
  router.get(
    '/overview',
    requirePermission('intelligence:read'),
    readLimiter,
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      const windowMinutes = parseBoundedInt(req.query.window_minutes, 60, 5, 1440);
      const includeSynthetic = req.query.include_synthetic !== 'false';
      const version = safeCache.getVersion('intelligence');
      const roleScope = req.operator?.rbacRole ?? 'NONE';
      const eventSignature = `${store.auditRecords.length}:${store.phantomThreatEvents.length}:${store.proofLoopRecords.length}`;
      const cacheKey = `intel:overview:${roleScope}:${windowMinutes}:${includeSynthetic}:v${version}:${eventSignature}`;
      const cached = safeCache.get<Record<string, unknown>>(cacheKey);
      if (cached) {
        res.json(cached);
        return;
      }
      const data = await requestDeduplicator.executeScoped(
        roleScope,
        cacheKey,
        async () =>
          UnifiedIntelligenceService.getOverview(store, {
            window_minutes: windowMinutes,
            include_synthetic: includeSynthetic,
          })
      );
      safeCache.setIfVersionMatches(cacheKey, data, 'intelligence', version, 10_000, [
        'intelligence',
      ]);
      res.json(data);
    })
  );

  // 4. GET /api/v1/intelligence/agents/:agentId/assessment
  router.get(
    '/agents/:agentId/assessment',
    requirePermission('intelligence:read'),
    readLimiter,
    (req, res) => {
      const agentId = String(req.params.agentId || '').trim();
      if (!agentId || !SAFE_ID_PATTERN.test(agentId)) {
        res.status(422).json({ detail: 'Invalid agentId parameter.' });
        return;
      }
      const windowMinutes = parseBoundedInt(req.query.window_minutes, 60, 5, 1440);
      const includeSynthetic = req.query.include_synthetic !== 'false';
      const assessment = UnifiedIntelligenceService.getAgentAssessment(
        store,
        agentId,
        {
          window_minutes: windowMinutes,
          include_synthetic: includeSynthetic,
        }
      );
      if (!assessment) {
        res.status(404).json({
          detail: `Agent '${agentId}' not found and has no recorded telemetry.`,
        });
        return;
      }
      res.json(assessment);
    }
  );

  // 5. POST /api/v1/intelligence/correlate
  router.post(
    '/correlate',
    requirePermission('intelligence:analyze'),
    analyzeLimiter,
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      const payload = parseBody(IntelligenceCorrelateRequestSchema, req, res);
      if (!payload) return;

      try {
        const analysis = await UnifiedIntelligenceService.runCorrelatedAnalysis(
          store,
          {
            agent_id: payload.agent_id ?? null,
            request_id: payload.request_id ?? null,
            window_minutes: payload.window_minutes,
            include_synthetic: payload.include_synthetic,
            include_ai_advisory: payload.include_ai_advisory ?? false,
            record_evidence: payload.record_evidence ?? true,
            actor: getActorLabel(req),
          }
        );
        safeCache.invalidateTag('intelligence');
        res.status(201).json(analysis);
      } catch {
        res
          .status(500)
          .json({ detail: 'Unified Intelligence correlation engine error.' });
      }
    })
  );

  // 6. GET /api/v1/intelligence/analyses
  router.get(
    '/analyses',
    requirePermission('intelligence:read'),
    readLimiter,
    (req, res) => {
      const limit = parseBoundedInt(req.query.limit, 50, 1, 200);
      const analyses = UnifiedIntelligenceService.listAnalyses(store, limit);
      res.json({
        analyses,
        total: analyses.length,
        total_in_store: store.intelligenceAnalyses.length,
      });
    }
  );

  // 7. GET /api/v1/intelligence/analyses/:analysisId
  router.get(
    '/analyses/:analysisId',
    requirePermission('intelligence:read'),
    readLimiter,
    (req, res) => {
      const analysisId = String(req.params.analysisId || '').trim();
      if (!analysisId || !SAFE_ID_PATTERN.test(analysisId)) {
        res.status(422).json({ detail: 'Invalid analysisId parameter.' });
        return;
      }
      const analysis = UnifiedIntelligenceService.getAnalysisById(
        store,
        analysisId
      );
      if (!analysis) {
        res
          .status(404)
          .json({ detail: `Intelligence analysis '${analysisId}' not found.` });
        return;
      }
      res.json(analysis);
    }
  );

  // 8. POST /api/v1/intelligence/explain
  router.post(
    '/explain',
    requirePermission('intelligence:analyze'),
    analyzeLimiter,
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      const payload = parseBody(IntelligenceExplainRequestSchema, req, res);
      if (!payload) return;

      try {
        const result = await UnifiedIntelligenceService.explainTarget(store, {
          agent_id: payload.agent_id ?? null,
          request_id: payload.request_id ?? null,
          incident_id: payload.incident_id ?? null,
          analysis_id: payload.analysis_id ?? null,
          use_ai: payload.use_ai ?? false,
        });
        if (!result) {
          res.status(404).json({
            detail: 'Requested target was not found in TRUSTFABRIC telemetry.',
          });
          return;
        }

        if (
          payload.strict_ai &&
          payload.use_ai &&
          result.ai_advisory.status !== 'GENERATED'
        ) {
          const statusCode =
            result.ai_advisory.status === 'UNAVAILABLE_NO_API_KEY' ? 503 : 502;
          res.status(statusCode).json({
            detail:
              result.ai_advisory.error_detail ||
              'AI advisory explanation is unavailable.',
            ...result,
          });
          return;
        }

        res.json(result);
      } catch {
        res
          .status(500)
          .json({ detail: 'Unified Intelligence explanation engine error.' });
      }
    })
  );

  // 9. GET /api/v1/intelligence/command-center (Phase D Unified Security Command Center)
  router.get(
    '/command-center',
    requirePermission('intelligence:read'),
    readLimiter,
    (req: AuthenticatedRequest, res) => {
      const op = req.operator;
      const viewer = {
        actorKey: op?.uid || op?.email || op?.actorLabel || 'trustfabric-analyst',
        rbacRole: (op?.rbacRole ?? 'VIEWER') as EnterpriseRole,
      };
      res.json(UnifiedCommandCenterService.getCommandCenterTelemetry(store, viewer));
    }
  );

  // 10. GET /api/v1/intelligence/tasks/:taskId/decision-chain (Phase D Security Decision Chain)
  router.get(
    '/tasks/:taskId/decision-chain',
    requirePermission('intelligence:read'),
    readLimiter,
    (req: AuthenticatedRequest, res) => {
      const taskId = String(req.params.taskId || '').trim();
      if (!taskId || !SAFE_ID_PATTERN.test(taskId)) {
        res.status(422).json({ detail: 'Invalid taskId parameter.' });
        return;
      }
      const op = req.operator;
      const viewer = {
        actorKey: op?.uid || op?.email || op?.actorLabel || 'trustfabric-analyst',
        rbacRole: (op?.rbacRole ?? 'VIEWER') as EnterpriseRole,
      };
      const result = UnifiedCommandCenterService.getTaskSecurityDecisionChain(
        store,
        taskId,
        viewer
      );
      if (!result.ok) {
        const errRes = result as { ok: false; statusCode: 403 | 404; error: string };
        res.status(errRes.statusCode).json({ detail: errRes.error });
        return;
      }
      res.json(result.chain);
    }
  );

  // 11. GET /api/v1/intelligence/telemetry (Centralized SIEM Security Telemetry)
  router.get(
    '/telemetry',
    requirePermission('intelligence:read'),
    readLimiter,
    (req: AuthenticatedRequest, res) => {
      const category =
        typeof req.query.category === 'string' && req.query.category.trim()
          ? (req.query.category.trim() as SecurityTelemetryCategory)
          : undefined;
      const severity =
        typeof req.query.severity === 'string' && req.query.severity.trim()
          ? (req.query.severity.trim() as SecurityTelemetrySeverity)
          : undefined;
      const agentId =
        typeof req.query.agent_id === 'string' && req.query.agent_id.trim()
          ? req.query.agent_id.trim()
          : undefined;
      const unacknowledgedOnly = req.query.unacknowledged === 'true';
      const limit = parseBoundedInt(req.query.limit, 100, 1, 500);

      const events = SecurityTelemetryService.listEvents({
        category,
        severity,
        agent_id: agentId,
        unacknowledged_only: unacknowledgedOnly,
        limit,
      });
      res.json({
        metrics: SecurityTelemetryService.getMetrics(),
        total_returned: events.length,
        events,
      });
    }
  );

  // 12. POST /api/v1/intelligence/telemetry/:eventId/acknowledge
  router.post(
    '/telemetry/:eventId/acknowledge',
    requirePermission('intelligence:analyze'),
    analyzeLimiter,
    (req: AuthenticatedRequest, res) => {
      const eventId = String(req.params.eventId || '').trim();
      if (!eventId || !SAFE_ID_PATTERN.test(eventId)) {
        res.status(422).json({ detail: 'Invalid eventId parameter.' });
        return;
      }
      const actor = req.operator?.actorLabel || 'security-analyst';
      const updated = SecurityTelemetryService.acknowledgeEvent(eventId, actor);
      if (!updated) {
        res.status(404).json({ detail: `Telemetry event '${eventId}' not found.` });
        return;
      }
      res.json(updated);
    }
  );

  // 13. POST /api/v1/intelligence/telemetry/:eventId/escalate
  router.post(
    '/telemetry/:eventId/escalate',
    requirePermission('intelligence:analyze'),
    analyzeLimiter,
    (req: AuthenticatedRequest, res) => {
      const eventId = String(req.params.eventId || '').trim();
      if (!eventId || !SAFE_ID_PATTERN.test(eventId)) {
        res.status(422).json({ detail: 'Invalid eventId parameter.' });
        return;
      }
      const actor = req.operator?.actorLabel || 'security-analyst';
      const updated = SecurityTelemetryService.escalateEvent(eventId, actor);
      if (!updated) {
        res.status(404).json({ detail: `Telemetry event '${eventId}' not found.` });
        return;
      }
      res.json(updated);
    }
  );

  // 14. GET /api/v1/intelligence/telemetry/export?format=json|csv
  router.get(
    '/telemetry/export',
    requirePermission('intelligence:read'),
    readLimiter,
    (req: AuthenticatedRequest, res) => {
      const format = req.query.format === 'csv' ? 'csv' : 'json';
      const report = SecurityTelemetryService.exportAuditReport(format);
      if (format === 'csv') {
        res.setHeader('Content-Type', 'text/csv; charset=utf-8');
        res.setHeader(
          'Content-Disposition',
          'attachment; filename="trustfabric-siem-telemetry.csv"'
        );
        res.send(report);
        return;
      }
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.send(report);
    }
  );

  // 15. GET /api/v1/intelligence/live-defenses (Live Replay, Tool-Access & Suspicious-Agent Snapshot)
  router.get(
    '/live-defenses',
    requirePermission('intelligence:read'),
    readLimiter,
    asyncHandler(async (_req: AuthenticatedRequest, res) => {
      const snapshot = await LiveSecurityDefenseService.getLiveDefenseSnapshot(store);
      res.json(snapshot);
    })
  );

  // 16. POST /api/v1/intelligence/live-defenses/probe (Run Isolated Live Security Defense Probe)
  router.post(
    '/live-defenses/probe',
    requirePermission('intelligence:analyze'),
    analyzeLimiter,
    asyncHandler(async (req: AuthenticatedRequest, res) => {
      if (hasDangerousPayloadKey(req.body)) {
        res.status(400).json({ detail: 'Invalid payload structure.' });
        return;
      }
      const payload = parseBody(LiveDefenseProbeRequestSchema, req, res);
      if (!payload) return;

      const actor = getActorLabel(req);
      const actorKey =
        req.operator?.uid || req.operator?.email || req.operator?.actorLabel || 'trustfabric-analyst';
      const actorRole = (req.operator?.rbacRole ?? 'SECURITY_ANALYST') as EnterpriseRole;

      const result = await LiveSecurityDefenseService.runLiveDefenseProbe(store, {
        probeType: payload.probe_type,
        actor,
        actorKey,
        actorRole,
      });
      res.json(result);
    })
  );

  return router;
}
