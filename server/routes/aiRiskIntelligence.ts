import { Router } from 'express';
import { asyncHandler } from '../security/asyncHandler.ts';
import {
  authenticateOperator,
  requirePermission,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import {
  ROLE_PERMISSIONS,
  type EnterpriseRole,
} from '../security/rbac.ts';
import { EnforcementVerificationEngine } from '../services/aiRiskIntelligence/enforcementVerificationEngine.ts';
import { RiskExplainabilityEngine } from '../services/aiRiskIntelligence/riskExplainabilityEngine.ts';
import { UnifiedAgentRiskEngine } from '../services/aiRiskIntelligence/unifiedAgentRiskEngine.ts';
import { UnifiedAttackCorrelationEngine } from '../services/aiRiskIntelligence/unifiedAttackCorrelationEngine.ts';
import {
  UnifiedEnforcementEngine,
  type EnforcementActorContext,
} from '../services/aiRiskIntelligence/unifiedEnforcementEngine.ts';
import { UnifiedInvestigationReportGenerator } from '../services/aiRiskIntelligence/unifiedInvestigationReportGenerator.ts';
import { UnifiedSecurityPostureEngine } from '../services/aiRiskIntelligence/unifiedSecurityPostureEngine.ts';
import { UnifiedSecuritySignalCollector } from '../services/aiRiskIntelligence/unifiedSecuritySignalCollector.ts';
import { UnifiedThreatCampaignEngine } from '../services/aiRiskIntelligence/unifiedThreatCampaignEngine.ts';
import type { TrustFabricStore } from '../store.ts';
import {
  AiRiskAssessmentRunSchema,
  AiRiskCampaignInvestigateSchema,
  AiRiskCorrelationRunSchema,
  AiRiskEnforcementApproveSchema,
  AiRiskEnforcementEvaluateSchema,
  AiRiskEnforcementExecuteSchema,
  AiRiskEnforcementRejectSchema,
  AiRiskEnforcementVerifySchema,
  AiRiskReportGenerateSchema,
  SAFE_ID_PATTERN,
  parseBody,
} from '../validation.ts';

const PROTO_POLLUTION_KEYS = ['__proto__', 'constructor', 'prototype'] as const;

function findOwnProtoKey(value: unknown, depth = 0): string | null {
  if (depth > 6 || !value || typeof value !== 'object') return null;
  if (Array.isArray(value)) {
    for (const item of value) {
      const found = findOwnProtoKey(item, depth + 1);
      if (found) return found;
    }
    return null;
  }
  const ownKeys = Object.getOwnPropertyNames(value);
  for (const key of ownKeys) {
    if ((PROTO_POLLUTION_KEYS as readonly string[]).includes(key)) {
      return key;
    }
    const found = findOwnProtoKey(
      (value as Record<string, unknown>)[key],
      depth + 1,
    );
    if (found) return found;
  }
  return null;
}

function getActorContext(req: AuthenticatedRequest): EnforcementActorContext {
  const op = req.operator;
  const role: EnterpriseRole = op?.rbacRole ?? 'VIEWER';
  const actor = op?.actorLabel || op?.email || op?.uid || 'trustfabric-operator';
  const actorKey = op?.uid || op?.email || op?.actorLabel || actor;
  const permissions = Array.from(ROLE_PERMISSIONS[role] ?? []) as string[];
  return {
    actor,
    actorKey,
    actorUid: op?.uid ?? null,
    actorRole: role,
    permissions,
    authMethod: op?.authMethod,
  };
}

export function createAiRiskIntelligenceRouter(store: TrustFabricStore): Router {
  const router = Router();

  const readLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 300,
    keyPrefix: 'ai-risk-read',
  });

  const writeLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 150,
    keyPrefix: 'ai-risk-write',
  });

  // Prototype pollution guard across all POST requests
  router.use((req, res, next) => {
    if (req.method === 'POST' && req.body && typeof req.body === 'object') {
      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Rejected forbidden prototype key '${protoKey}' in request body.`,
        });
        return;
      }
    }
    next();
  });

  // ---------------------------------------------------------------------------
  // 1. GET /api/v1/ai-risk/overview
  // ---------------------------------------------------------------------------
  router.get(
    '/overview',
    authenticateOperator,
    readLimiter,
    requirePermission('ai-risk:read'),
    (req, res) => {
      const includeSynthetic = req.query.include_synthetic !== 'false';
      const posture = UnifiedSecurityPostureEngine.computePosture(store, {
        includeSynthetic,
      });
      const assessments = UnifiedAgentRiskEngine.assessAllAgents(store, {
        includeSynthetic,
        persist: false,
      });
      const campaigns = UnifiedThreatCampaignEngine.buildCampaigns(store, {
        includeSynthetic,
      });
      const signals = UnifiedSecuritySignalCollector.collectSignals(store, {
        includeSynthetic,
      });

      res.json({
        generatedAt: new Date().toISOString(),
        posture,
        agents: assessments,
        campaigns,
        recentDecisions: store.aiRiskEnforcementDecisions.slice(-25).reverse(),
        recentSignals: signals.slice(-40).reverse(),
        policyConfig: store.aiRiskEnforcementPolicy,
      });
    },
  );

  // ---------------------------------------------------------------------------
  // 2. GET /api/v1/ai-risk/posture
  // ---------------------------------------------------------------------------
  router.get(
    '/posture',
    authenticateOperator,
    readLimiter,
    requirePermission('ai-risk:read'),
    (req, res) => {
      const includeSynthetic = req.query.include_synthetic !== 'false';
      const posture = UnifiedSecurityPostureEngine.computePosture(store, {
        includeSynthetic,
      });
      res.json(posture);
    },
  );

  // ---------------------------------------------------------------------------
  // 3. GET /api/v1/ai-risk/agents
  // ---------------------------------------------------------------------------
  router.get(
    '/agents',
    authenticateOperator,
    readLimiter,
    requirePermission('ai-risk:read'),
    (req, res) => {
      const includeSynthetic = req.query.include_synthetic !== 'false';
      const assessments = UnifiedAgentRiskEngine.assessAllAgents(store, {
        includeSynthetic,
        persist: false,
      });
      res.json({
        total: assessments.length,
        includeSynthetic,
        agents: assessments,
      });
    },
  );

  // ---------------------------------------------------------------------------
  // 4. GET /api/v1/ai-risk/agents/:agentId/risk
  // ---------------------------------------------------------------------------
  router.get(
    '/agents/:agentId/risk',
    authenticateOperator,
    readLimiter,
    requirePermission('ai-risk:read'),
    (req, res) => {
      const { agentId } = req.params;
      if (!SAFE_ID_PATTERN.test(agentId)) {
        res.status(400).json({ detail: 'Invalid agentId format.' });
        return;
      }
      const includeSynthetic = req.query.include_synthetic !== 'false';
      const assessment = UnifiedAgentRiskEngine.assessAgentRisk(store, agentId, {
        includeSynthetic,
        persist: false,
      });
      res.json(assessment);
    },
  );

  // ---------------------------------------------------------------------------
  // 5. GET /api/v1/ai-risk/assessments
  // ---------------------------------------------------------------------------
  router.get(
    '/assessments',
    authenticateOperator,
    readLimiter,
    requirePermission('ai-risk:read'),
    (req, res) => {
      const includeSynthetic = req.query.include_synthetic !== 'false';
      if (store.aiRiskAssessments.length === 0) {
        UnifiedAgentRiskEngine.assessAllAgents(store, {
          includeSynthetic: true,
          persist: true,
        });
      }
      const list = includeSynthetic
        ? store.aiRiskAssessments
        : store.aiRiskAssessments.filter((a) => !a.syntheticIncluded);
      res.json({
        total: list.length,
        assessments: [...list].reverse(),
      });
    },
  );

  // ---------------------------------------------------------------------------
  // 6. GET /api/v1/ai-risk/assessments/:assessmentId
  // ---------------------------------------------------------------------------
  router.get(
    '/assessments/:assessmentId',
    authenticateOperator,
    readLimiter,
    requirePermission('ai-risk:read'),
    (req, res) => {
      const { assessmentId } = req.params;
      if (!SAFE_ID_PATTERN.test(assessmentId)) {
        res.status(400).json({ detail: 'Invalid assessmentId format.' });
        return;
      }
      const found = store.aiRiskAssessments.find(
        (a) => a.assessmentId === assessmentId,
      );
      if (!found) {
        res.status(404).json({
          detail: `Risk assessment '${assessmentId}' not found.`,
        });
        return;
      }
      res.json(found);
    },
  );

  // ---------------------------------------------------------------------------
  // 7. GET /api/v1/ai-risk/campaigns
  // ---------------------------------------------------------------------------
  router.get(
    '/campaigns',
    authenticateOperator,
    readLimiter,
    requirePermission('ai-risk:read'),
    (req, res) => {
      const includeSynthetic = req.query.include_synthetic !== 'false';
      const campaigns = UnifiedThreatCampaignEngine.buildCampaigns(store, {
        includeSynthetic,
      });
      res.json({
        total: campaigns.length,
        includeSynthetic,
        campaigns,
      });
    },
  );

  // ---------------------------------------------------------------------------
  // 8. GET /api/v1/ai-risk/campaigns/:campaignId
  // ---------------------------------------------------------------------------
  router.get(
    '/campaigns/:campaignId',
    authenticateOperator,
    readLimiter,
    requirePermission('ai-risk:read'),
    (req, res) => {
      const { campaignId } = req.params;
      if (!SAFE_ID_PATTERN.test(campaignId)) {
        res.status(400).json({ detail: 'Invalid campaignId format.' });
        return;
      }
      UnifiedThreatCampaignEngine.buildCampaigns(store, {
        includeSynthetic: true,
      });
      const found = store.aiRiskCampaigns.find(
        (c) => c.campaignId === campaignId,
      );
      if (!found) {
        res.status(404).json({
          detail: `Threat campaign '${campaignId}' not found.`,
        });
        return;
      }
      res.json(found);
    },
  );

  // ---------------------------------------------------------------------------
  // 9. GET /api/v1/ai-risk/explanations/:assessmentId
  // ---------------------------------------------------------------------------
  router.get(
    '/explanations/:assessmentId',
    authenticateOperator,
    readLimiter,
    requirePermission('ai-risk:read'),
    asyncHandler(async (req, res) => {
      const { assessmentId } = req.params;
      if (!SAFE_ID_PATTERN.test(assessmentId)) {
        res.status(400).json({ detail: 'Invalid assessmentId format.' });
        return;
      }

      let assessment = store.aiRiskAssessments.find(
        (a) => a.assessmentId === assessmentId,
      );
      if (!assessment && assessmentId.startsWith('ASR-7F-EVAL-')) {
        const agentId = assessmentId.replace('ASR-7F-EVAL-', '');
        assessment = UnifiedAgentRiskEngine.assessAgentRisk(store, agentId, {
          includeSynthetic: true,
          persist: true,
        });
      }
      if (!assessment) {
        res.status(404).json({
          detail: `Assessment '${assessmentId}' not found for explainability lookup.`,
        });
        return;
      }

      const requestAiAdvisory = req.query.include_ai_advisory === 'true';
      const explanation = await RiskExplainabilityEngine.buildExplanation(
        store,
        assessment,
        { requestAiAdvisory },
      );
      res.json(explanation);
    }),
  );

  // ---------------------------------------------------------------------------
  // 10. GET /api/v1/ai-risk/enforcement/decisions
  // ---------------------------------------------------------------------------
  router.get(
    '/enforcement/decisions',
    authenticateOperator,
    readLimiter,
    requirePermission('ai-risk:read'),
    (_req, res) => {
      res.json({
        total: store.aiRiskEnforcementDecisions.length,
        policy: store.aiRiskEnforcementPolicy,
        decisions: [...store.aiRiskEnforcementDecisions].reverse(),
      });
    },
  );

  // ---------------------------------------------------------------------------
  // 11. GET /api/v1/ai-risk/enforcement/:decisionId
  // ---------------------------------------------------------------------------
  router.get(
    '/enforcement/:decisionId',
    authenticateOperator,
    readLimiter,
    requirePermission('ai-risk:read'),
    (req, res) => {
      const { decisionId } = req.params;
      if (!SAFE_ID_PATTERN.test(decisionId)) {
        res.status(400).json({ detail: 'Invalid decisionId format.' });
        return;
      }
      const found = store.aiRiskEnforcementDecisions.find(
        (d) => d.decisionId === decisionId,
      );
      if (!found) {
        res.status(404).json({
          detail: `Enforcement decision '${decisionId}' not found.`,
        });
        return;
      }
      res.json(found);
    },
  );

  // ---------------------------------------------------------------------------
  // 12. POST /api/v1/ai-risk/assessments/run
  // ---------------------------------------------------------------------------
  router.post(
    '/assessments/run',
    authenticateOperator,
    writeLimiter,
    requirePermission('ai-risk:assess'),
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      const payload = parseBody(AiRiskAssessmentRunSchema, req, res);
      if (!payload) return;

      const actorCtx = getActorContext(req);
      const targetAgentId = payload.agentId ?? payload.agent_id;
      const includeSynthetic =
        payload.includeSynthetic ?? payload.include_synthetic ?? true;
      const includeAiAdvisory =
        payload.includeAiAdvisory ?? payload.include_ai_advisory ?? false;
      const windowMinutes =
        payload.windowMinutes ?? payload.window_minutes;

      if (targetAgentId) {
        const assessment = UnifiedAgentRiskEngine.assessAgentRisk(
          store,
          targetAgentId,
          {
            includeSynthetic,
            windowMinutes,
            actor: actorCtx.actor,
            persist: true,
          },
        );
        const explanation = await RiskExplainabilityEngine.buildExplanation(
          store,
          assessment,
          { requestAiAdvisory: includeAiAdvisory },
        );
        res.json({
          totalAssessed: 1,
          assessments: [assessment],
          primaryAssessment: assessment,
          explanation,
        });
        return;
      }

      const assessments = UnifiedAgentRiskEngine.assessAllAgents(store, {
        includeSynthetic,
        windowMinutes,
        actor: actorCtx.actor,
        persist: true,
      });
      res.json({
        totalAssessed: assessments.length,
        assessments,
        primaryAssessment: assessments[0] ?? null,
      });
    }),
  );

  // ---------------------------------------------------------------------------
  // 13. POST /api/v1/ai-risk/correlation/run
  // ---------------------------------------------------------------------------
  router.post(
    '/correlation/run',
    authenticateOperator,
    writeLimiter,
    requirePermission('ai-risk:assess'),
    (req, res) => {
      const payload = parseBody(AiRiskCorrelationRunSchema, req, res);
      if (!payload) return;

      const agentId = payload.agentId ?? payload.agent_id;
      const includeSynthetic =
        payload.includeSynthetic ?? payload.include_synthetic ?? true;
      const windowMinutes =
        payload.windowMinutes ?? payload.window_minutes;

      const correlation = UnifiedAttackCorrelationEngine.correlateAttacks(
        store,
        {
          agentId,
          includeSynthetic,
          windowMinutes,
        },
      );
      const campaigns = UnifiedThreatCampaignEngine.buildCampaigns(store, {
        agentId,
        includeSynthetic,
        windowMinutes,
      });

      res.json({
        ...correlation,
        campaignsCount: campaigns.length,
        campaigns,
      });
    },
  );

  // ---------------------------------------------------------------------------
  // 14. POST /api/v1/ai-risk/enforcement/evaluate
  // ---------------------------------------------------------------------------
  router.post(
    '/enforcement/evaluate',
    authenticateOperator,
    writeLimiter,
    requirePermission('ai-risk:enforce'),
    (req: AuthenticatedRequest, res) => {
      const payload = parseBody(AiRiskEnforcementEvaluateSchema, req, res);
      if (!payload) return;

      const agentId = payload.agentId ?? payload.agent_id;
      if (!agentId) {
        res.status(400).json({
          detail: 'agentId (or agent_id) is required for enforcement evaluation.',
        });
        return;
      }

      const actorCtx = getActorContext(req);
      const evalResult = UnifiedEnforcementEngine.evaluateEnforcementWithResult(
        store,
        {
          agentId,
          assessmentId: payload.assessmentId ?? payload.assessment_id,
          campaignId:
            payload.campaignId ?? payload.campaign_id ?? undefined,
          policyVersion: payload.policyVersion ?? payload.policy_version,
          requestedAction:
            payload.requestedAction ?? payload.requested_action,
          exceptionRequested:
            payload.exceptionRequested ?? payload.exception_requested,
          exceptionReason:
            payload.exceptionReason ?? payload.exception_reason,
          aiAdvisorySuggestedAction:
            payload.aiAdvisorySuggestedAction ??
            payload.ai_advisory_recommendation,
          includeSynthetic:
            payload.includeSynthetic ?? payload.include_synthetic,
          reason: payload.reason,
        },
        actorCtx,
      );

      if (!evalResult.ok || !evalResult.decision) {
        res.status(evalResult.httpStatus).json({
          ok: false,
          errorCode: evalResult.errorCode ?? 'ENFORCEMENT_EVALUATION_REJECTED',
          detail: evalResult.message,
          message: evalResult.message,
          decision: evalResult.decision,
        });
        return;
      }

      res.json(evalResult.decision);
    },
  );

  // ---------------------------------------------------------------------------
  // 14B. POST /api/v1/ai-risk/enforcement/:decisionId/approve
  //      Authenticated dual-control approval (approver derived strictly from req.operator)
  // ---------------------------------------------------------------------------
  router.post(
    '/enforcement/:decisionId/approve',
    authenticateOperator,
    writeLimiter,
    requirePermission('ai-risk:approve'),
    (req: AuthenticatedRequest, res) => {
      const { decisionId } = req.params;
      if (!SAFE_ID_PATTERN.test(decisionId)) {
        res.status(400).json({ detail: 'Invalid decisionId format.' });
        return;
      }

      const payload = parseBody(AiRiskEnforcementApproveSchema, req, res);
      if (!payload) return;

      const approverCtx = getActorContext(req);
      const result = UnifiedEnforcementEngine.approveEnforcement(
        store,
        {
          decisionId,
          reason:
            payload.approvalReason ??
            payload.approval_reason ??
            payload.reason,
          bindingDigest: payload.bindingDigest ?? payload.binding_digest,
          policyVersion: payload.policyVersion ?? payload.policy_version,
          ttlMinutes: payload.ttlMinutes ?? payload.ttl_minutes,
        },
        approverCtx,
      );

      res.status(result.httpStatus).json({
        ok: result.ok,
        errorCode: result.errorCode ?? null,
        message: result.message,
        decision: result.decision,
      });
    },
  );

  // ---------------------------------------------------------------------------
  // 14C. POST /api/v1/ai-risk/enforcement/:decisionId/reject
  // ---------------------------------------------------------------------------
  router.post(
    '/enforcement/:decisionId/reject',
    authenticateOperator,
    writeLimiter,
    requirePermission('ai-risk:approve'),
    (req: AuthenticatedRequest, res) => {
      const { decisionId } = req.params;
      if (!SAFE_ID_PATTERN.test(decisionId)) {
        res.status(400).json({ detail: 'Invalid decisionId format.' });
        return;
      }

      const payload = parseBody(AiRiskEnforcementRejectSchema, req, res);
      if (!payload) return;

      const approverCtx = getActorContext(req);
      const result = UnifiedEnforcementEngine.rejectEnforcement(
        store,
        {
          decisionId,
          reason: payload.reason,
        },
        approverCtx,
      );

      res.status(result.httpStatus).json({
        ok: result.ok,
        errorCode: result.errorCode ?? null,
        message: result.message,
        decision: result.decision,
      });
    },
  );

  // ---------------------------------------------------------------------------
  // 15. POST /api/v1/ai-risk/enforcement/execute
  // ---------------------------------------------------------------------------
  router.post(
    '/enforcement/execute',
    authenticateOperator,
    writeLimiter,
    requirePermission('ai-risk:enforce'),
    (req: AuthenticatedRequest, res) => {
      const payload = parseBody(AiRiskEnforcementExecuteSchema, req, res);
      if (!payload) return;

      const actorCtx = getActorContext(req);
      const result = UnifiedEnforcementEngine.executeEnforcement(
        store,
        {
          decisionId: payload.decisionId ?? payload.decision_id,
          agentId: payload.agentId ?? payload.agent_id,
          assessmentId: payload.assessmentId ?? payload.assessment_id,
          campaignId: payload.campaignId ?? payload.campaign_id,
          policyVersion: payload.policyVersion ?? payload.policy_version,
          action: payload.action,
          reason: payload.reason,
          idempotencyKey:
            payload.idempotencyKey ?? payload.idempotency_key,
        },
        actorCtx,
      );

      res.status(result.httpStatus).json({
        ok: result.ok,
        errorCode: result.errorCode ?? null,
        message: result.message,
        decision: result.decision,
      });
    },
  );

  // ---------------------------------------------------------------------------
  // 16. POST /api/v1/ai-risk/enforcement/:decisionId/verify
  // ---------------------------------------------------------------------------
  router.post(
    '/enforcement/:decisionId/verify',
    authenticateOperator,
    writeLimiter,
    requirePermission('ai-risk:enforce'),
    (req: AuthenticatedRequest, res) => {
      const { decisionId } = req.params;
      if (!SAFE_ID_PATTERN.test(decisionId)) {
        res.status(400).json({ detail: 'Invalid decisionId format.' });
        return;
      }

      const payload = parseBody(AiRiskEnforcementVerifySchema, req, res);
      if (!payload) return;

      const decision = store.aiRiskEnforcementDecisions.find(
        (d) => d.decisionId === decisionId,
      );
      if (!decision) {
        res.status(404).json({
          detail: `Enforcement decision '${decisionId}' not found.`,
        });
        return;
      }

      const actorCtx = getActorContext(req);
      const report = EnforcementVerificationEngine.verifyDecisionState(
        store,
        decision,
        actorCtx.actor,
      );
      res.json(report);
    },
  );

  // ---------------------------------------------------------------------------
  // 17. POST /api/v1/ai-risk/campaigns/:campaignId/investigate
  // ---------------------------------------------------------------------------
  router.post(
    '/campaigns/:campaignId/investigate',
    authenticateOperator,
    writeLimiter,
    requirePermission('ai-risk:investigate'),
    (req: AuthenticatedRequest, res) => {
      const { campaignId } = req.params;
      if (!SAFE_ID_PATTERN.test(campaignId)) {
        res.status(400).json({ detail: 'Invalid campaignId format.' });
        return;
      }

      const payload = parseBody(
        AiRiskCampaignInvestigateSchema,
        req,
        res,
      );
      if (!payload) return;

      const actorCtx = getActorContext(req);
      const updated = UnifiedThreatCampaignEngine.investigateCampaign(
        store,
        campaignId,
        {
          investigatorNotes:
            payload.investigatorNotes ?? payload.summary,
          statusTransition: payload.statusTransition ?? payload.status,
        },
        actorCtx.actor,
      );

      if (!updated) {
        res.status(404).json({
          detail: `Threat campaign '${campaignId}' not found.`,
        });
        return;
      }

      res.json(updated);
    },
  );

  // ---------------------------------------------------------------------------
  // 18. POST /api/v1/ai-risk/reports/generate
  // ---------------------------------------------------------------------------
  router.post(
    '/reports/generate',
    authenticateOperator,
    writeLimiter,
    requirePermission('ai-risk:report'),
    (req: AuthenticatedRequest, res) => {
      const payload = parseBody(AiRiskReportGenerateSchema, req, res);
      if (!payload) return;

      const targetType = payload.targetType ?? payload.target_type;
      const targetId = payload.targetId ?? payload.target_id;
      if (!targetType || !targetId) {
        res.status(400).json({
          detail: 'targetType (AGENT | CAMPAIGN) and targetId are required.',
        });
        return;
      }

      const rawFormat = (payload.format ?? 'JSON').toUpperCase() as
        | 'JSON'
        | 'HTML';
      const includeSynthetic =
        payload.includeSynthetic ?? payload.include_synthetic ?? true;

      const actorCtx = getActorContext(req);
      const { report, html } = UnifiedInvestigationReportGenerator.generateReport(
        store,
        {
          targetType,
          targetId,
          includeSynthetic,
          format: rawFormat,
        },
        actorCtx.actor,
      );

      res.json({
        format: rawFormat,
        report,
        html: html ?? null,
      });
    },
  );

  return router;
}
