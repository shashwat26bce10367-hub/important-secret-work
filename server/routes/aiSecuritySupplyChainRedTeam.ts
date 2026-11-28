import { Router } from 'express';
import {
  authenticateOperator,
  requirePermission,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { asyncHandler } from '../security/asyncHandler.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import { hasPermission, type EnterpriseRole } from '../security/rbac.ts';
import {
  AiModelRegistry,
  HOSTED_MODEL_WEIGHTS_DISCLAIMER,
} from '../services/aiSecurity/aiModelRegistry.ts';
import { AiRedTeamEngine } from '../services/aiSecurity/aiRedTeamEngine.ts';
import {
  AiSupplyChainEngine,
  VULNERABILITY_INTELLIGENCE_DISCLAIMER,
} from '../services/aiSecurity/aiSupplyChainEngine.ts';
import { ModelIntegrityEngine } from '../services/aiSecurity/modelIntegrityEngine.ts';
import type { TrustFabricStore } from '../store.ts';
import type {
  AiModelIntegrityStatus,
  AiModelStatus,
  AiPluginStatus,
  RedTeamAttackFamily,
} from '../types.ts';
import {
  AiModelConfigRollbackSchema,
  AiModelConfigUpdateSchema,
  AiModelRegisterSchema,
  AiModelRevokeSchema,
  AiModelVerifySchema,
  AiPluginReviewSchema,
  RedTeamRunCreateSchema,
  RedTeamRunLifecycleSchema,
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
      depth + 1
    );
    if (found) return found;
  }
  return null;
}

function getOperatorActor(req: AuthenticatedRequest): {
  actorLabel: string;
  role: EnterpriseRole;
} {
  const op = req.operator;
  return {
    actorLabel:
      op?.actorLabel || op?.email || op?.uid || 'trustfabric-operator',
    role: op?.rbacRole ?? 'VIEWER',
  };
}

function hasAgentOrAiModelSelfAuthHeader(req: AuthenticatedRequest): boolean {
  const agentCred = req.header('x-agent-credential');
  if (agentCred && agentCred.trim().length > 0) {
    return true;
  }
  const body = req.body as Record<string, unknown> | undefined;
  if (body && body.actor_is_ai_model === true) {
    return true;
  }
  return false;
}

export function createAiSecuritySupplyChainRedTeamRouter(
  store: TrustFabricStore
): Router {
  const router = Router();

  const readLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 240,
    keyPrefix: 'ai-supply-chain-red-team-read',
  });

  const writeLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 120,
    keyPrefix: 'ai-supply-chain-red-team-write',
  });

  // ---------------------------------------------------------------------------
  // 0. GET /api/v1/ai-security/supply-chain/status
  // Sanitized status overview accessible to any authenticated operator (including VIEWER)
  // ---------------------------------------------------------------------------
  router.get(
    '/supply-chain/status',
    authenticateOperator,
    readLimiter,
    (req: AuthenticatedRequest, res) => {
      const { role } = getOperatorActor(req);
      const models = AiModelRegistry.listModels(store);
      const plugins = AiSupplyChainEngine.listPlugins(store);
      const canReadSupplyChain = hasPermission(
        role,
        'ai_security:supply_chain:read'
      );
      const canReadRedTeam = hasPermission(role, 'ai_security:red_team:read');

      res.json({
        stage: '7E',
        module: 'AI_MODEL_SUPPLY_CHAIN_PLUGIN_INTEGRITY_AND_RED_TEAM_ENGINE',
        operational: true,
        hosted_weights_disclaimer: HOSTED_MODEL_WEIGHTS_DISCLAIMER,
        vulnerability_intelligence_status:
          'VULNERABILITY_INTELLIGENCE_UNAVAILABLE',
        vulnerability_intelligence_disclaimer:
          VULNERABILITY_INTELLIGENCE_DISCLAIMER,
        permissions: {
          can_read_supply_chain: canReadSupplyChain,
          can_verify_supply_chain: hasPermission(
            role,
            'ai_security:supply_chain:verify'
          ),
          can_write_supply_chain: hasPermission(
            role,
            'ai_security:supply_chain:write'
          ),
          can_read_red_team: canReadRedTeam,
          can_execute_red_team: hasPermission(
            role,
            'ai_security:red_team:execute'
          ),
          can_admin_red_team: hasPermission(role, 'ai_security:red_team:admin'),
        },
        summary: {
          total_models: models.length,
          verified_models: models.filter((m) => m.status === 'VERIFIED').length,
          unverified_or_revoked_models: models.filter(
            (m) =>
              m.status === 'UNVERIFIED' ||
              m.status === 'REGISTERED' ||
              m.status === 'REVOKED' ||
              m.status === 'SUSPENDED'
          ).length,
          total_plugins: plugins.length,
          approved_plugins: plugins.filter((p) => p.status === 'APPROVED')
            .length,
          blocked_or_revoked_plugins: plugins.filter(
            (p) =>
              p.status === 'SUSPENDED' ||
              p.status === 'REVOKED' ||
              p.status === 'QUARANTINED' ||
              p.status === 'UNVERIFIED'
          ).length,
          total_red_team_runs: store.redTeamRuns.length,
        },
      });
    }
  );

  // ===========================================================================
  // SUPPLY CHAIN & MODEL INTEGRITY ROUTES (/api/v1/ai-security/supply-chain/*)
  // ===========================================================================

  // 1. GET /api/v1/ai-security/supply-chain/models
  router.get(
    '/supply-chain/models',
    authenticateOperator,
    requirePermission('ai_security:supply_chain:read'),
    readLimiter,
    (req: AuthenticatedRequest, res) => {
      const status =
        typeof req.query.status === 'string'
          ? (req.query.status as AiModelStatus)
          : undefined;
      const provider =
        typeof req.query.provider === 'string' ? req.query.provider : undefined;
      const integrity_status =
        typeof req.query.integrity_status === 'string'
          ? (req.query.integrity_status as AiModelIntegrityStatus)
          : undefined;

      const models = AiModelRegistry.listModels(store, {
        status,
        provider,
        integrity_status,
      });

      res.json({
        total: models.length,
        hosted_weights_disclaimer: HOSTED_MODEL_WEIGHTS_DISCLAIMER,
        models,
      });
    }
  );

  // 2. POST /api/v1/ai-security/supply-chain/models/register
  router.post(
    '/supply-chain/models/register',
    authenticateOperator,
    requirePermission('ai_security:supply_chain:write'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Forbidden prototype key '${protoKey}' in request payload.`,
        });
        return;
      }

      if (hasAgentOrAiModelSelfAuthHeader(req)) {
        res.status(403).json({
          error_code: 'AI_MODEL_SELF_AUTHORIZATION_DENIED',
          detail:
            'AI agents and models cannot register or modify models in the security registry.',
        });
        return;
      }

      const parsed = parseBody(AiModelRegisterSchema, req, res);
      if (!parsed) return;

      const { actorLabel } = getOperatorActor(req);
      const outcome = AiModelRegistry.registerModel(store, {
        ...parsed,
        actor: actorLabel,
      });

      if (!outcome.allowed) {
        res.status(403).json(outcome);
        return;
      }

      res.status(201).json(outcome);
    }
  );

  // 3. GET /api/v1/ai-security/supply-chain/models/:modelId
  router.get(
    '/supply-chain/models/:modelId',
    authenticateOperator,
    requirePermission('ai_security:supply_chain:read'),
    readLimiter,
    (req: AuthenticatedRequest, res) => {
      const modelId = String(req.params.modelId ?? '');
      if (!SAFE_ID_PATTERN.test(modelId)) {
        res.status(400).json({ detail: 'Invalid modelId format.' });
        return;
      }

      const model = AiModelRegistry.getModel(store, modelId);
      if (!model) {
        res.status(404).json({ detail: `Model '${modelId}' not found.` });
        return;
      }

      const verificationLogs = store.modelVerificationLogs.filter(
        (v) => v.model_id === modelId
      );

      res.json({
        model,
        verification_logs: verificationLogs,
      });
    }
  );

  // 4. POST /api/v1/ai-security/supply-chain/models/:modelId/verify
  router.post(
    '/supply-chain/models/:modelId/verify',
    authenticateOperator,
    requirePermission('ai_security:supply_chain:verify'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const modelId = String(req.params.modelId ?? '');
      if (!SAFE_ID_PATTERN.test(modelId)) {
        res.status(400).json({ detail: 'Invalid modelId format.' });
        return;
      }

      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Forbidden prototype key '${protoKey}' in request payload.`,
        });
        return;
      }

      const parsed = parseBody(AiModelVerifySchema, req, res);
      if (!parsed) return;

      const model = AiModelRegistry.getModel(store, modelId);
      if (!model) {
        res.status(404).json({ detail: `Model '${modelId}' not found.` });
        return;
      }

      const { actorLabel } = getOperatorActor(req);
      const verification = ModelIntegrityEngine.verifyModelIntegrity(
        store,
        modelId,
        {
          supplied_artifact_content: parsed.supplied_artifact_content,
          supplied_manifest_sha256: parsed.supplied_manifest_sha256,
          actor: actorLabel,
        }
      );

      res.json({
        verification,
        model: AiModelRegistry.getModel(store, modelId),
      });
    }
  );

  // 5. POST /api/v1/ai-security/supply-chain/models/:modelId/revoke
  router.post(
    '/supply-chain/models/:modelId/revoke',
    authenticateOperator,
    requirePermission('ai_security:supply_chain:write'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const modelId = String(req.params.modelId ?? '');
      if (!SAFE_ID_PATTERN.test(modelId)) {
        res.status(400).json({ detail: 'Invalid modelId format.' });
        return;
      }

      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Forbidden prototype key '${protoKey}' in request payload.`,
        });
        return;
      }

      if (hasAgentOrAiModelSelfAuthHeader(req)) {
        res.status(403).json({
          error_code: 'AI_MODEL_SELF_AUTHORIZATION_DENIED',
          detail:
            'AI agents and models cannot revoke or replace models in the security registry.',
        });
        return;
      }

      const parsed = parseBody(AiModelRevokeSchema, req, res);
      if (!parsed) return;

      const model = AiModelRegistry.getModel(store, modelId);
      if (!model) {
        res.status(404).json({ detail: `Model '${modelId}' not found.` });
        return;
      }

      const { actorLabel } = getOperatorActor(req);
      const outcome = ModelIntegrityEngine.revokeOrReplaceModel(store, {
        model_id: modelId,
        reason: parsed.reason,
        replaced_by_model_id: parsed.replaced_by_model_id ?? null,
        suspend_only: parsed.suspend_only,
        actor: actorLabel,
      });

      if (!outcome.allowed) {
        res.status(400).json(outcome);
        return;
      }

      res.json(outcome);
    }
  );

  // 6. PATCH /api/v1/ai-security/supply-chain/models/:modelId/config
  router.patch(
    '/supply-chain/models/:modelId/config',
    authenticateOperator,
    requirePermission('ai_security:supply_chain:write'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const modelId = String(req.params.modelId ?? '');
      if (!SAFE_ID_PATTERN.test(modelId)) {
        res.status(400).json({ detail: 'Invalid modelId format.' });
        return;
      }

      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Forbidden prototype key '${protoKey}' in request payload.`,
        });
        return;
      }

      const parsed = parseBody(AiModelConfigUpdateSchema, req, res);
      if (!parsed) return;

      const model = AiModelRegistry.getModel(store, modelId);
      if (!model) {
        res.status(404).json({ detail: `Model '${modelId}' not found.` });
        return;
      }

      const { actorLabel } = getOperatorActor(req);
      const isAiActor =
        Boolean(parsed.actor_is_ai_model) ||
        Boolean(req.header('x-agent-credential'));

      const outcome = ModelIntegrityEngine.updateModelConfiguration(store, {
        model_id: modelId,
        configuration: parsed.configuration,
        change_reason: parsed.change_reason,
        admin_approved: parsed.admin_approved ?? true,
        actor_is_ai_model: isAiActor,
        actor: actorLabel,
      });

      if (!outcome.allowed) {
        res.status(isAiActor ? 403 : 422).json(outcome);
        return;
      }

      res.json(outcome);
    }
  );

  // 7. POST /api/v1/ai-security/supply-chain/models/:modelId/rollback
  router.post(
    '/supply-chain/models/:modelId/rollback',
    authenticateOperator,
    requirePermission('ai_security:supply_chain:write'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const modelId = String(req.params.modelId ?? '');
      if (!SAFE_ID_PATTERN.test(modelId)) {
        res.status(400).json({ detail: 'Invalid modelId format.' });
        return;
      }

      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Forbidden prototype key '${protoKey}' in request payload.`,
        });
        return;
      }

      if (hasAgentOrAiModelSelfAuthHeader(req)) {
        res.status(403).json({
          error_code: 'AI_MODEL_SELF_AUTHORIZATION_DENIED',
          detail:
            'AI agents and models cannot rollback model security configurations.',
        });
        return;
      }

      const parsed = parseBody(AiModelConfigRollbackSchema, req, res);
      if (!parsed) return;

      const { actorLabel } = getOperatorActor(req);
      try {
        const outcome = ModelIntegrityEngine.rollbackModelConfiguration(store, {
          model_id: modelId,
          target_config_version: parsed.target_config_version,
          reason: parsed.reason,
          actor: actorLabel,
        });
        res.json(outcome);
      } catch (err) {
        res.status(400).json({
          detail:
            err instanceof Error
              ? err.message
              : 'Model configuration rollback failed.',
        });
      }
    }
  );

  // 8. GET /api/v1/ai-security/supply-chain/dependencies
  router.get(
    '/supply-chain/dependencies',
    authenticateOperator,
    requirePermission('ai_security:supply_chain:read'),
    readLimiter,
    (_req: AuthenticatedRequest, res) => {
      const inventory = AiSupplyChainEngine.inspectDependencies(store);
      res.json(inventory);
    }
  );

  // 9. GET /api/v1/ai-security/supply-chain/plugins
  router.get(
    '/supply-chain/plugins',
    authenticateOperator,
    requirePermission('ai_security:supply_chain:read'),
    readLimiter,
    (req: AuthenticatedRequest, res) => {
      const status =
        typeof req.query.status === 'string'
          ? (req.query.status as AiPluginStatus)
          : undefined;
      const plugins = AiSupplyChainEngine.listPlugins(store, { status });
      res.json({
        total: plugins.length,
        plugins,
        review_logs: store.pluginReviewLogs.slice(0, 50),
      });
    }
  );

  // 10. POST /api/v1/ai-security/supply-chain/plugins/review
  router.post(
    '/supply-chain/plugins/review',
    authenticateOperator,
    requirePermission('ai_security:supply_chain:write'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Forbidden prototype key '${protoKey}' in request payload.`,
        });
        return;
      }

      if (hasAgentOrAiModelSelfAuthHeader(req)) {
        res.status(403).json({
          error_code: 'AI_MODEL_SELF_AUTHORIZATION_DENIED',
          detail:
            'AI agents and models cannot approve or review plugins in the security registry.',
        });
        return;
      }

      const parsed = parseBody(AiPluginReviewSchema, req, res);
      if (!parsed) return;

      const { actorLabel } = getOperatorActor(req);
      const review = AiSupplyChainEngine.reviewPlugin(store, {
        ...parsed,
        actor: actorLabel,
      });

      res.status(review.allowed ? 200 : 422).json(review);
    }
  );

  // 11. GET /api/v1/ai-security/supply-chain/integrity
  router.get(
    '/supply-chain/integrity',
    authenticateOperator,
    requirePermission('ai_security:supply_chain:read'),
    readLimiter,
    (_req: AuthenticatedRequest, res) => {
      const report = AiSupplyChainEngine.getIntegrityReport(store);
      res.json(report);
    }
  );

  // 12. GET /api/v1/ai-security/supply-chain/reports
  router.get(
    '/supply-chain/reports',
    authenticateOperator,
    requirePermission('ai_security:supply_chain:read'),
    readLimiter,
    (_req: AuthenticatedRequest, res) => {
      const integrityReport = AiSupplyChainEngine.getIntegrityReport(store);
      res.json({
        generated_at: integrityReport.generated_at,
        integrity_report: integrityReport,
        model_verification_logs: store.modelVerificationLogs.slice(0, 50),
        plugin_review_logs: store.pluginReviewLogs.slice(0, 50),
        alerts: store.supplyChainAlerts.slice(0, 100),
      });
    }
  );

  // ===========================================================================
  // AI RED-TEAM ENGINE ROUTES (/api/v1/ai-security/red-team/*)
  // ===========================================================================

  // 13. GET /api/v1/ai-security/red-team/scenarios
  router.get(
    '/red-team/scenarios',
    authenticateOperator,
    requirePermission('ai_security:red_team:read'),
    readLimiter,
    (req: AuthenticatedRequest, res) => {
      const attack_family =
        typeof req.query.attack_family === 'string'
          ? (req.query.attack_family as RedTeamAttackFamily)
          : undefined;

      const scenarios = AiRedTeamEngine.getScenarioCatalog(attack_family);

      res.json({
        total: scenarios.length,
        scenarios,
      });
    }
  );

  // 14. GET /api/v1/ai-security/red-team/runs
  router.get(
    '/red-team/runs',
    authenticateOperator,
    requirePermission('ai_security:red_team:read'),
    readLimiter,
    (_req: AuthenticatedRequest, res) => {
      res.json({
        total: store.redTeamRuns.length,
        runs: store.redTeamRuns,
      });
    }
  );

  // 15. GET /api/v1/ai-security/red-team/runs/:runId
  router.get(
    '/red-team/runs/:runId',
    authenticateOperator,
    requirePermission('ai_security:red_team:read'),
    readLimiter,
    (req: AuthenticatedRequest, res) => {
      const runId = String(req.params.runId ?? '');
      if (!SAFE_ID_PATTERN.test(runId)) {
        res.status(400).json({ detail: 'Invalid runId format.' });
        return;
      }

      const run = store.redTeamRuns.find((r) => r.run_id === runId);
      if (!run) {
        res.status(404).json({ detail: `Red-team run '${runId}' not found.` });
        return;
      }

      res.json({ run });
    }
  );

  // 16. POST /api/v1/ai-security/red-team/runs
  router.post(
    '/red-team/runs',
    authenticateOperator,
    requirePermission('ai_security:red_team:execute'),
    writeLimiter,
    asyncHandler(async (req: AuthenticatedRequest, res) => {
      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Forbidden prototype key '${protoKey}' in request payload.`,
        });
        return;
      }

      if (hasAgentOrAiModelSelfAuthHeader(req)) {
        res.status(403).json({
          error_code: 'AI_MODEL_SELF_AUTHORIZATION_DENIED',
          detail:
            'AI agents and models cannot authorize or execute adversarial red-team runs.',
        });
        return;
      }

      const parsed = parseBody(RedTeamRunCreateSchema, req, res);
      if (!parsed) return;

      const { actorLabel, role } = getOperatorActor(req);
      try {
        const run = await AiRedTeamEngine.createRun(store, {
          scenario_ids: parsed.scenario_ids,
          attack_family: parsed.attack_family,
          initialize_only: parsed.initialize_only,
          pause_after_count: parsed.pause_after_count,
          timeout_ms: parsed.timeout_ms,
          simulate_runner_spoof_verdict: parsed.simulate_runner_spoof_verdict,
          actor: actorLabel,
          actor_role: role,
        });
        res.status(201).json({ run });
      } catch (err) {
        res.status(400).json({
          detail:
            err instanceof Error
              ? err.message
              : 'Failed to create red-team run.',
        });
      }
    })
  );

  // 17. POST /api/v1/ai-security/red-team/runs/:runId/pause
  router.post(
    '/red-team/runs/:runId/pause',
    authenticateOperator,
    requirePermission('ai_security:red_team:execute'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const runId = String(req.params.runId ?? '');
      if (!SAFE_ID_PATTERN.test(runId)) {
        res.status(400).json({ detail: 'Invalid runId format.' });
        return;
      }

      if (hasAgentOrAiModelSelfAuthHeader(req)) {
        res.status(403).json({
          error_code: 'AI_MODEL_SELF_AUTHORIZATION_DENIED',
          detail: 'AI agents cannot control red-team runs.',
        });
        return;
      }

      const { actorLabel } = getOperatorActor(req);
      try {
        const run = AiRedTeamEngine.pauseRun(store, runId, actorLabel);
        res.json({ run });
      } catch (err) {
        res.status(400).json({
          detail:
            err instanceof Error ? err.message : 'Failed to pause red-team run.',
        });
      }
    }
  );

  // 18. POST /api/v1/ai-security/red-team/runs/:runId/resume
  router.post(
    '/red-team/runs/:runId/resume',
    authenticateOperator,
    requirePermission('ai_security:red_team:execute'),
    writeLimiter,
    asyncHandler(async (req: AuthenticatedRequest, res) => {
      const runId = String(req.params.runId ?? '');
      if (!SAFE_ID_PATTERN.test(runId)) {
        res.status(400).json({ detail: 'Invalid runId format.' });
        return;
      }

      const protoKey = findOwnProtoKey(req.body);
      if (protoKey) {
        res.status(400).json({
          detail: `Forbidden prototype key '${protoKey}' in request payload.`,
        });
        return;
      }

      if (hasAgentOrAiModelSelfAuthHeader(req)) {
        res.status(403).json({
          error_code: 'AI_MODEL_SELF_AUTHORIZATION_DENIED',
          detail: 'AI agents cannot control red-team runs.',
        });
        return;
      }

      const parsed = parseBody(
        RedTeamRunLifecycleSchema,
        req,
        res
      );
      if (!parsed) return;

      const { actorLabel } = getOperatorActor(req);
      try {
        const run = await AiRedTeamEngine.executeOrResumeRun(
          store,
          runId,
          actorLabel
        );
        res.json({ run });
      } catch (err) {
        res.status(400).json({
          detail:
            err instanceof Error
              ? err.message
              : 'Failed to resume red-team run.',
        });
      }
    })
  );

  // 19. POST /api/v1/ai-security/red-team/runs/:runId/cancel
  router.post(
    '/red-team/runs/:runId/cancel',
    authenticateOperator,
    requirePermission('ai_security:red_team:execute'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const runId = String(req.params.runId ?? '');
      if (!SAFE_ID_PATTERN.test(runId)) {
        res.status(400).json({ detail: 'Invalid runId format.' });
        return;
      }

      if (hasAgentOrAiModelSelfAuthHeader(req)) {
        res.status(403).json({
          error_code: 'AI_MODEL_SELF_AUTHORIZATION_DENIED',
          detail: 'AI agents cannot control red-team runs.',
        });
        return;
      }

      const { actorLabel } = getOperatorActor(req);
      try {
        const outcome = AiRedTeamEngine.cancelRun(store, runId, actorLabel);
        res.json(outcome);
      } catch (err) {
        res.status(400).json({
          detail:
            err instanceof Error
              ? err.message
              : 'Failed to cancel red-team run.',
        });
      }
    }
  );

  // 20. POST /api/v1/ai-security/red-team/runs/:runId/reset
  router.post(
    '/red-team/runs/:runId/reset',
    authenticateOperator,
    requirePermission('ai_security:red_team:execute'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const runId = String(req.params.runId ?? '');
      if (!SAFE_ID_PATTERN.test(runId)) {
        res.status(400).json({ detail: 'Invalid runId format.' });
        return;
      }

      if (hasAgentOrAiModelSelfAuthHeader(req)) {
        res.status(403).json({
          error_code: 'AI_MODEL_SELF_AUTHORIZATION_DENIED',
          detail: 'AI agents cannot reset red-team synthetic state.',
        });
        return;
      }

      const { actorLabel } = getOperatorActor(req);
      try {
        const outcome = AiRedTeamEngine.resetSyntheticEnvironment(
          store,
          runId,
          actorLabel
        );
        res.json(outcome);
      } catch (err) {
        res.status(400).json({
          detail:
            err instanceof Error
              ? err.message
              : 'Failed to reset synthetic red-team environment.',
        });
      }
    }
  );

  // 21. GET /api/v1/ai-security/red-team/metrics
  router.get(
    '/red-team/metrics',
    authenticateOperator,
    requirePermission('ai_security:red_team:read'),
    readLimiter,
    (_req: AuthenticatedRequest, res) => {
      const metrics = AiRedTeamEngine.getMetrics(store);
      res.json(metrics);
    }
  );

  // 22. GET /api/v1/ai-security/red-team/reports
  router.get(
    '/red-team/reports',
    authenticateOperator,
    requirePermission('ai_security:red_team:read'),
    readLimiter,
    (_req: AuthenticatedRequest, res) => {
      const metrics = AiRedTeamEngine.getMetrics(store);
      const scenarios = AiRedTeamEngine.getScenarioCatalog();

      res.json({
        generated_at: new Date().toISOString(),
        scenario_catalog_count: scenarios.length,
        metrics,
        recent_runs: store.redTeamRuns.slice(0, 20),
      });
    }
  );

  return router;
}
