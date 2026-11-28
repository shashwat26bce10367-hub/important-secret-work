import { Router } from 'express';
import { asyncHandler } from '../security/asyncHandler.ts';
import {
  authenticateOperator,
  requirePermission,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import { hasPermission } from '../security/rbac.ts';
import { AiSecurityService } from '../services/aiSecurity/aiSecurityService.ts';
import {
  AiAdvisoryService,
  isAiAdvisoryConfigured,
  resolveAiAdvisoryModel,
} from '../services/intelligence/aiAdvisoryService.ts';
import { IntelligenceCorrelationEngine } from '../services/intelligence/intelligenceCorrelationEngine.ts';
import { UnifiedEventCollector } from '../services/intelligence/unifiedEventCollector.ts';
import { IdentityService } from '../services/identityService.ts';
import type { TrustFabricStore } from '../store.ts';
import type {
  AiSecurityEventProvenance,
  AiSecurityPolicyDecision,
  PromptInjectionCategory,
  RiskLevelType,
} from '../types.ts';
import {
  AiSecurityInspectRequestSchema,
  AiSecurityPolicyUpdateSchema,
  AiSecurityProtectedAdvisoryRequestSchema,
  AiSecuritySimulateRequestSchema,
  SAFE_ID_PATTERN,
  parseBody,
} from '../validation.ts';

function getActorLabel(req: AuthenticatedRequest): string {
  return (
    req.operator?.actorLabel ||
    req.operator?.email ||
    req.operator?.uid ||
    'trustfabric-operator'
  );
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

export function createAiSecurityRouter(store: TrustFabricStore): Router {
  const router = Router();

  const readLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 180,
    keyPrefix: 'ai-security-read',
  });

  const writeLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 60,
    keyPrefix: 'ai-security-write',
  });

  // 1. GET /api/v1/ai-security/status — Sanitized read-only capability summary for any authenticated operator (including VIEWER)
  router.get(
    '/status',
    authenticateOperator,
    readLimiter,
    (_req, res) => {
      const modelStatus = resolveAiAdvisoryModel();
      const metrics = AiSecurityService.getMetrics(store);
      res.json({
        stage: '7A',
        module: 'AI_PROMPT_INJECTION_AND_TRUST_BOUNDARY_PROTECTION',
        operational: true,
        policy_version: store.aiSecurityPolicyConfig.policy_version,
        advisory_model: modelStatus.model,
        advisory_model_valid: modelStatus.valid,
        ai_advisory_configured: isAiAdvisoryConfigured(),
        fail_closed_enabled:
          store.aiSecurityPolicyConfig.fail_closed_on_check_error,
        system_prompt_protection_active: true,
        totals_summary: {
          total_assessments: metrics.totals.total_assessments,
          blocked_or_quarantined:
            metrics.totals.blocked_count + metrics.totals.quarantined_count,
          review_required: metrics.totals.review_required_count,
        },
        non_exhaustive_disclaimer: metrics.non_exhaustive_disclaimer,
      });
    }
  );

  // 2. GET /api/v1/ai-security/metrics
  router.get(
    '/metrics',
    requirePermission('ai_security:read'),
    readLimiter,
    (_req, res) => {
      res.json(AiSecurityService.getMetrics(store));
    }
  );

  // 3. GET /api/v1/ai-security/events
  router.get(
    '/events',
    requirePermission('ai_security:read'),
    readLimiter,
    (req, res) => {
      const decision =
        typeof req.query.decision === 'string' && req.query.decision.trim()
          ? (req.query.decision.trim().toUpperCase() as AiSecurityPolicyDecision)
          : null;
      const provenance =
        typeof req.query.provenance === 'string' && req.query.provenance.trim()
          ? (req.query.provenance.trim().toUpperCase() as AiSecurityEventProvenance)
          : null;
      const category =
        typeof req.query.category === 'string' && req.query.category.trim()
          ? (req.query.category.trim().toUpperCase() as PromptInjectionCategory)
          : null;
      const riskLevel =
        typeof req.query.risk_level === 'string' && req.query.risk_level.trim()
          ? (req.query.risk_level.trim().toUpperCase() as RiskLevelType)
          : null;
      const limit = parseBoundedInt(req.query.limit, 100, 1, 200);

      const events = AiSecurityService.listEvents(store, {
        decision,
        provenance,
        category,
        risk_level: riskLevel,
        limit,
      });

      res.json({
        events,
        total: events.length,
        total_in_store: store.aiSecurityEvents.length,
      });
    }
  );

  // 4. GET /api/v1/ai-security/assessments/:assessmentId
  router.get(
    '/assessments/:assessmentId',
    requirePermission('ai_security:read'),
    readLimiter,
    (req, res) => {
      const id = String(req.params.assessmentId || '').trim();
      if (!id || !SAFE_ID_PATTERN.test(id)) {
        res.status(422).json({ detail: 'Invalid assessmentId parameter.' });
        return;
      }
      const found = store.aiSecurityAssessments.find(
        (a) => a.assessment_id === id
      );
      if (!found) {
        res.status(404).json({ detail: `AI security assessment '${id}' not found.` });
        return;
      }
      res.json(found);
    }
  );

  // 5. GET /api/v1/ai-security/policy
  router.get(
    '/policy',
    requirePermission('ai_security:read'),
    readLimiter,
    (_req, res) => {
      res.json(AiSecurityService.getPolicyConfig(store));
    }
  );

  // 6. PATCH /api/v1/ai-security/policy
  router.patch(
    '/policy',
    requirePermission('ai_security:policy:write'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const payload = parseBody(AiSecurityPolicyUpdateSchema, req, res);
      if (!payload) return;

      const updated = AiSecurityService.updatePolicyConfig(
        store,
        payload,
        getActorLabel(req)
      );
      res.json(updated);
    }
  );

  // 7. POST /api/v1/ai-security/detect
  router.post(
    '/detect',
    requirePermission('ai_security:detect'),
    writeLimiter,
    (req, res) => {
      const payload = parseBody(AiSecurityInspectRequestSchema, req, res);
      if (!payload) return;

      const result = AiSecurityService.detectOnly(store, {
        segments: payload.segments,
        conversation_history: payload.conversation_history,
        agent_id: payload.agent_id ?? null,
        session_id: payload.session_id ?? null,
      });
      res.json(result);
    }
  );

  // 8. POST /api/v1/ai-security/assess & POST /api/v1/ai-security/policy/evaluate
  const handleAssessOrEvaluate = (
    req: AuthenticatedRequest,
    res: import('express').Response
  ) => {
    const payload = parseBody(AiSecurityInspectRequestSchema, req, res);
    if (!payload) return;

    if (
      payload.simulate_mandatory_check_failure &&
      !hasPermission(req.operator?.rbacRole ?? 'VIEWER', 'ai_security:policy:write')
    ) {
      res.status(403).json({
        detail:
          'Forbidden: simulating mandatory check failures requires ai_security:policy:write permission.',
      });
      return;
    }

    const assessment = AiSecurityService.assessAndEnforce(store, {
      segments: payload.segments,
      conversation_history: payload.conversation_history,
      agent_id: payload.agent_id ?? null,
      session_id: payload.session_id ?? null,
      actor: getActorLabel(req),
      is_simulation: false,
      persist: payload.persist ?? true,
      simulate_mandatory_check_failure:
        payload.simulate_mandatory_check_failure ?? null,
    });
    res.status(201).json(assessment);
  };

  router.post(
    '/assess',
    requirePermission('ai_security:detect'),
    writeLimiter,
    handleAssessOrEvaluate
  );

  router.post(
    '/policy/evaluate',
    requirePermission('ai_security:detect'),
    writeLimiter,
    handleAssessOrEvaluate
  );

  // 9. POST /api/v1/ai-security/advisory/protected — End-to-end protected AI Advisory pipeline
  router.post(
    '/advisory/protected',
    requirePermission('ai_security:detect'),
    writeLimiter,
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      const payload = parseBody(
        AiSecurityProtectedAdvisoryRequestSchema,
        req,
        res
      );
      if (!payload) return;

      const agent = IdentityService.getAgent(store, payload.agent_id);
      if (!agent) {
        res
          .status(404)
          .json({ detail: `Target agent '${payload.agent_id}' not found.` });
        return;
      }

      const collected = UnifiedEventCollector.collect(store, {
        agent_id: agent.id,
        include_synthetic: true,
        limit: 80,
      });
      const risk = IntelligenceCorrelationEngine.calculateContextualRisk(
        store,
        {
          subject_type: 'AGENT',
          subject_id: agent.id,
          subject_name: agent.name,
          events: collected.events,
          agent,
        }
      );
      const patterns = IntelligenceCorrelationEngine.detectUnusualPatterns(
        store,
        collected.events
      );
      const suspicion =
        IntelligenceCorrelationEngine.buildDeterministicSuspicionExplanation(
          collected.events,
          patterns,
          risk
        );
      const recs = IntelligenceCorrelationEngine.generateRecommendedResponses(
        store,
        {
          agentId: agent.id,
          risk,
          patterns,
          events: collected.events,
        }
      );

      const envelope = await AiAdvisoryService.generateAdvisory({
        subject_id: agent.id,
        subject_name: agent.name,
        contextual_risk: risk,
        suspicion_explanation: suspicion,
        unusual_patterns: patterns,
        deterministic_recommendations: recs,
        contains_synthetic_demo_data: false,
        security_inputs: {
          segments: payload.segments,
          conversation_history: payload.conversation_history,
          agent_id: agent.id,
          session_id: payload.session_id ?? null,
          actor: getActorLabel(req),
          store,
        },
      });

      res.json({
        agent_id: agent.id,
        deterministic_risk_score: risk.score,
        deterministic_risk_level: risk.level,
        ai_advisory: envelope,
      });
    })
  );

  // 10. GET /api/v1/ai-security/simulations/catalog
  router.get(
    '/simulations/catalog',
    requirePermission('ai_security:read'),
    readLimiter,
    (_req, res) => {
      res.json({
        scenarios: AiSecurityService.getSimulationCatalog(),
      });
    }
  );

  // 11. GET /api/v1/ai-security/simulations/runs
  router.get(
    '/simulations/runs',
    requirePermission('ai_security:read'),
    readLimiter,
    (req, res) => {
      const limit = parseBoundedInt(req.query.limit, 25, 1, 100);
      res.json({
        runs: store.aiSecuritySimulationRuns.slice(0, limit),
        total: store.aiSecuritySimulationRuns.length,
      });
    }
  );

  // 12. POST /api/v1/ai-security/simulate
  router.post(
    '/simulate',
    requirePermission('ai_security:simulate'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const payload = parseBody(AiSecuritySimulateRequestSchema, req, res);
      if (!payload) return;

      try {
        const run = AiSecurityService.runSimulation(
          store,
          payload.scenario_id,
          getActorLabel(req)
        );
        res.status(201).json(run);
      } catch (err) {
        res.status(404).json({
          detail:
            err instanceof Error
              ? err.message
              : `Unknown simulation scenario '${payload.scenario_id}'.`,
        });
      }
    }
  );

  return router;
}
