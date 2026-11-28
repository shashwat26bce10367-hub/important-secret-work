import { Router } from 'express';
import { asyncHandler } from '../security/asyncHandler.ts';
import {
  authenticateOperator,
  requirePermission,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import { hasPermission } from '../security/rbac.ts';
import {
  SANDBOX_BOUNDARY_NOTE,
  SecureToolExecutionGateway,
  TOOL_SECURITY_SIMULATION_CATALOG,
} from '../services/aiSecurity/secureToolExecutionGateway.ts';
import { SecureToolRegistry } from '../services/aiSecurity/secureToolRegistry.ts';
import type { TrustFabricStore } from '../store.ts';
import type {
  DecisionType,
  ToolApprovalStatus,
  ToolExecutionStatus,
  ToolSecuritySimulationScenario,
} from '../types.ts';
import {
  SAFE_ID_PATTERN,
  ToolApprovalCreateSchema,
  ToolApprovalDecisionSchema,
  ToolExecuteRequestSchema,
  ToolExecutionCancelSchema,
  ToolGatewayPolicyUpdateSchema,
  ToolGatewaySimulateSchema,
  ToolRegistryToggleSchema,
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
    const found = findOwnProtoKey((value as Record<string, unknown>)[key], depth + 1);
    if (found) return found;
  }
  return null;
}

function getOperatorIdentity(req: AuthenticatedRequest): {
  actorLabel: string;
  actorKey: string;
  role: string;
  canExecute: boolean;
} {
  const op = req.operator;
  const actorLabel =
    op?.actorLabel || op?.email || op?.uid || 'trustfabric-operator';
  const actorKey = op?.uid
    ? `uid:${op.uid}`
    : op?.email
    ? `email:${op.email.toLowerCase()}`
    : `actor:${actorLabel}`;
  const role = op?.rbacRole ?? 'VIEWER';
  const canExecute = hasPermission(role, 'ai_security:tools:execute');
  return { actorLabel, actorKey, role, canExecute };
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

export function createAiSecurityToolsRouter(store: TrustFabricStore): Router {
  const router = Router();

  const readLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 240,
    keyPrefix: 'ai-tools-read',
  });

  const writeLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 120,
    keyPrefix: 'ai-tools-write',
  });

  // 1. GET /api/v1/ai-security/tools/registry
  // Authenticated operators (including VIEWER) may read sanitized tool metadata.
  router.get('/registry', authenticateOperator, readLimiter, (req: AuthenticatedRequest, res) => {
    const tools = SecureToolRegistry.listTools(store);
    const canReadDetailed = hasPermission(
      req.operator?.rbacRole ?? 'VIEWER',
      'ai_security:tools:read'
    );
    res.json({
      stage: '7B',
      execution_environment: 'CONTROLLED_BACKEND_SYNTHETIC',
      environment_boundary_disclaimer: SANDBOX_BOUNDARY_NOTE,
      dynamic_registration_allowed: false,
      total: tools.length,
      tools: canReadDetailed
        ? tools
        : tools.map((t) => ({
            tool_id: t.tool_id,
            tool_name: t.tool_name,
            category: t.category,
            risk_classification: t.risk_classification,
            data_classification: t.data_classification,
            approval_requirement: t.approval_requirement,
            dual_control_required: t.dual_control_required,
            enabled: t.enabled,
            execution_environment: t.execution_environment,
          })),
    });
  });

  // Explicit rejection endpoint ensuring AI/clients cannot register tools dynamically
  router.post(
    '/register',
    requirePermission('ai_security:tools:execute'),
    writeLimiter,
    (_req, res) => {
      try {
        SecureToolRegistry.attemptDynamicRegistration({});
      } catch (err) {
        res.status(403).json({
          detail:
            err instanceof Error
              ? err.message
              : 'Dynamic tool registration is strictly forbidden.',
        });
      }
    }
  );

  // 2. PATCH /api/v1/ai-security/tools/registry/:toolId (Admin toggle only)
  router.patch(
    '/registry/:toolId',
    requirePermission('ai_security:tools:admin'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const toolId = String(req.params.toolId || '').trim();
      if (!toolId || !/^[A-Za-z0-9_.-]+$/.test(toolId)) {
        res.status(422).json({ detail: 'Invalid toolId parameter.' });
        return;
      }
      const payload = parseBody(ToolRegistryToggleSchema, req, res);
      if (!payload) return;

      const op = getOperatorIdentity(req);
      try {
        const updated = SecureToolExecutionGateway.toggleToolEnabled(
          store,
          toolId,
          payload.enabled,
          op.actorLabel,
          payload.reason
        );
        res.json(updated);
      } catch (err) {
        res.status(404).json({
          detail:
            err instanceof Error ? err.message : `Tool '${toolId}' not found.`,
        });
      }
    }
  );

  // 3. GET /api/v1/ai-security/tools/executions
  router.get(
    '/executions',
    requirePermission('ai_security:tools:read'),
    readLimiter,
    (req, res) => {
      const agentId =
        typeof req.query.agent_id === 'string' && req.query.agent_id.trim()
          ? req.query.agent_id.trim()
          : null;
      const toolId =
        typeof req.query.tool_id === 'string' && req.query.tool_id.trim()
          ? req.query.tool_id.trim().toUpperCase()
          : null;
      const status =
        typeof req.query.status === 'string' && req.query.status.trim()
          ? (req.query.status.trim().toUpperCase() as ToolExecutionStatus)
          : null;
      const decision =
        typeof req.query.decision === 'string' && req.query.decision.trim()
          ? (req.query.decision.trim().toUpperCase() as DecisionType)
          : null;
      const provenance =
        typeof req.query.provenance === 'string' && req.query.provenance.trim()
          ? (req.query.provenance.trim().toUpperCase() as
              | 'OBSERVED_TOOL_EXECUTION'
              | 'SYNTHETIC_TOOL_DEMO')
          : null;
      const limit = parseBoundedInt(req.query.limit, 100, 1, 200);

      const executions = SecureToolExecutionGateway.listExecutions(store, {
        agent_id: agentId,
        tool_id: toolId,
        status,
        decision,
        provenance,
        limit,
      });

      res.json({
        executions,
        total: executions.length,
        total_in_store: store.toolGatewayExecutions.length,
      });
    }
  );

  // 4. GET /api/v1/ai-security/tools/executions/:executionId
  router.get(
    '/executions/:executionId',
    requirePermission('ai_security:tools:read'),
    readLimiter,
    (req, res) => {
      const id = String(req.params.executionId || '').trim();
      if (!id || !SAFE_ID_PATTERN.test(id)) {
        res.status(422).json({ detail: 'Invalid executionId parameter.' });
        return;
      }
      const found = store.toolGatewayExecutions.find(
        (e) => e.execution_id === id
      );
      if (!found) {
        res
          .status(404)
          .json({ detail: `Tool execution '${id}' not found.` });
        return;
      }
      res.json(found);
    }
  );

  // 5. POST /api/v1/ai-security/tools/execute
  router.post(
    '/execute',
    requirePermission('ai_security:tools:execute'),
    writeLimiter,
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      const rawProtoKey =
        req.body && typeof req.body === 'object'
          ? findOwnProtoKey((req.body as Record<string, unknown>).arguments)
          : null;
      const payload = parseBody(ToolExecuteRequestSchema, req, res);
      if (!payload) return;

      const argsForGateway: Record<string, unknown> = {
        ...(payload.arguments ?? {}),
      };
      if (rawProtoKey) {
        Object.defineProperty(argsForGateway, rawProtoKey, {
          value: true,
          enumerable: true,
          configurable: true,
          writable: true,
        });
      }

      const op = getOperatorIdentity(req);
      const presentedSecret =
        req.header('x-agent-credential') ||
        req.header('X-Agent-Credential') ||
        payload.agent_secret ||
        null;

      const record = await SecureToolExecutionGateway.executeTool(store, {
        agent_id: payload.agent_id,
        agent_secret: presentedSecret,
        tool_id: payload.tool_id,
        arguments: argsForGateway,
        delegation_id: payload.delegation_id ?? null,
        approval_id: payload.approval_id ?? null,
        prompt_context: payload.prompt_context ?? null,
        retrieved_segments: payload.retrieved_segments,
        session_id: payload.session_id ?? null,
        timeout_ms: payload.timeout_ms,
        is_synthetic_demo: payload.is_synthetic_demo ?? false,
        actor: op.actorLabel,
        actor_key: op.actorKey,
        actor_role: op.role,
        actor_has_execute_permission: op.canExecute,
      });

      res.json(record);
    })
  );

  // 6. POST /api/v1/ai-security/tools/approvals
  router.post(
    '/approvals',
    requirePermission('ai_security:tools:execute'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const payload = parseBody(ToolApprovalCreateSchema, req, res);
      if (!payload) return;

      const op = getOperatorIdentity(req);
      try {
        const created = SecureToolExecutionGateway.createApprovalRequest(
          store,
          {
            agent_id: payload.agent_id,
            tool_id: payload.tool_id,
            arguments: payload.arguments ?? {},
            justification: payload.justification,
            ttl_minutes: payload.ttl_minutes,
            is_synthetic_actor: payload.is_synthetic_actor,
            actor: op.actorLabel,
            actor_key: op.actorKey,
          }
        );
        res.status(201).json(created);
      } catch (err) {
        res.status(400).json({
          detail:
            err instanceof Error
              ? err.message
              : 'Failed to create tool approval request.',
        });
      }
    }
  );

  // 7. GET /api/v1/ai-security/tools/approvals
  router.get(
    '/approvals',
    requirePermission('ai_security:tools:read'),
    readLimiter,
    (req, res) => {
      const status =
        typeof req.query.status === 'string' && req.query.status.trim()
          ? (req.query.status.trim().toUpperCase() as ToolApprovalStatus)
          : null;
      const agentId =
        typeof req.query.agent_id === 'string' && req.query.agent_id.trim()
          ? req.query.agent_id.trim()
          : null;
      const toolId =
        typeof req.query.tool_id === 'string' && req.query.tool_id.trim()
          ? req.query.tool_id.trim().toUpperCase()
          : null;
      const limit = parseBoundedInt(req.query.limit, 100, 1, 200);

      const approvals = SecureToolExecutionGateway.listApprovals(store, {
        status,
        agent_id: agentId,
        tool_id: toolId,
        limit,
      });

      res.json({
        approvals,
        total: approvals.length,
        total_in_store: store.toolGatewayApprovals.length,
      });
    }
  );

  // 8. POST /api/v1/ai-security/tools/approvals/:approvalId/decision
  router.post(
    '/approvals/:approvalId/decision',
    requirePermission('ai_security:tools:approve'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const id = String(req.params.approvalId || '').trim();
      if (!id || !SAFE_ID_PATTERN.test(id)) {
        res.status(422).json({ detail: 'Invalid approvalId parameter.' });
        return;
      }
      const payload = parseBody(ToolApprovalDecisionSchema, req, res);
      if (!payload) return;

      const op = getOperatorIdentity(req);
      const outcome = SecureToolExecutionGateway.decideApproval(store, {
        approval_id: id,
        decision: payload.decision,
        reason: payload.reason,
        actor: op.actorLabel,
        actor_key: op.actorKey,
        is_synthetic_approver: payload.is_synthetic_approver,
        approver_type: payload.approver_type,
      });

      if (outcome.statusCode !== 200 || !outcome.approval) {
        res
          .status(outcome.statusCode)
          .json({ detail: outcome.error ?? 'Approval decision rejected.' });
        return;
      }
      res.json(outcome.approval);
    }
  );

  // 9. POST /api/v1/ai-security/tools/executions/:executionId/cancel
  router.post(
    '/executions/:executionId/cancel',
    requirePermission('ai_security:tools:execute'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const id = String(req.params.executionId || '').trim();
      if (!id || !SAFE_ID_PATTERN.test(id)) {
        res.status(422).json({ detail: 'Invalid executionId parameter.' });
        return;
      }
      const payload = parseBody(ToolExecutionCancelSchema, req, res);
      if (!payload) return;

      const op = getOperatorIdentity(req);
      const outcome = SecureToolExecutionGateway.cancelExecution(
        store,
        id,
        op.actorLabel,
        payload.reason
      );
      if (outcome.statusCode !== 200 || !outcome.execution) {
        res
          .status(outcome.statusCode)
          .json({ detail: outcome.error ?? 'Cancellation rejected.' });
        return;
      }
      res.json(outcome.execution);
    }
  );

  // 10. GET /api/v1/ai-security/tools/metrics
  router.get(
    '/metrics',
    requirePermission('ai_security:tools:read'),
    readLimiter,
    (_req, res) => {
      res.json(SecureToolExecutionGateway.getMetrics(store));
    }
  );

  // 11. GET /api/v1/ai-security/tools/policy & PATCH /api/v1/ai-security/tools/policy
  router.get(
    '/policy',
    requirePermission('ai_security:tools:read'),
    readLimiter,
    (_req, res) => {
      res.json(SecureToolExecutionGateway.getPolicyConfig(store));
    }
  );

  router.patch(
    '/policy',
    requirePermission('ai_security:tools:admin'),
    writeLimiter,
    (req: AuthenticatedRequest, res) => {
      const payload = parseBody(ToolGatewayPolicyUpdateSchema, req, res);
      if (!payload) return;
      const op = getOperatorIdentity(req);
      const updated = SecureToolExecutionGateway.updatePolicyConfig(
        store,
        payload,
        op.actorLabel
      );
      res.json(updated);
    }
  );

  // 12. Controlled Synthetic Simulations (Scenarios A-F)
  router.get(
    '/simulations/catalog',
    requirePermission('ai_security:tools:read'),
    readLimiter,
    (_req, res) => {
      res.json({
        scenarios: TOOL_SECURITY_SIMULATION_CATALOG,
        total: TOOL_SECURITY_SIMULATION_CATALOG.length,
        is_synthetic_demo_catalog: true,
        execution_environment: 'CONTROLLED_BACKEND_SYNTHETIC',
      });
    }
  );

  router.get(
    '/simulations/runs',
    requirePermission('ai_security:tools:read'),
    readLimiter,
    (req, res) => {
      const limit = parseBoundedInt(req.query.limit, 50, 1, 100);
      const runs = store.toolGatewaySimulationRuns.slice(0, limit);
      res.json({
        runs,
        total: runs.length,
        total_in_store: store.toolGatewaySimulationRuns.length,
      });
    }
  );

  router.post(
    '/simulate',
    requirePermission('ai_security:tools:execute'),
    writeLimiter,
    asyncHandler<AuthenticatedRequest>(async (req, res) => {
      const payload = parseBody(ToolGatewaySimulateSchema, req, res);
      if (!payload) return;
      const op = getOperatorIdentity(req);
      const run = await SecureToolExecutionGateway.runSimulationScenario(
        store,
        payload.scenario_id as ToolSecuritySimulationScenario['scenario_id'],
        op.actorLabel,
        op.actorKey,
        op.role
      );
      res.json(run);
    })
  );

  return router;
}
