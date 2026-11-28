import { Router, type Response } from 'express';
import {
  requirePermission,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { asyncHandler } from '../security/asyncHandler.ts';
import { requirePrivilegedMfa } from '../security/mfaEnforcement.ts';
import { hasPermission } from '../security/rbac.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import type { TrustFabricStore } from '../store.ts';
import {
  ResponseApprovalRequestSchema,
  ResponseEvaluateRequestSchema,
  ResponseExecuteRequestSchema,
  ResponseModeUpdateSchema,
  ResponseRejectionRequestSchema,
  SAFE_ID_PATTERN,
  parseBody,
} from '../validation.ts';
import {
  ResponseConflictError,
  ResponseForbiddenError,
  ResponseNotFoundError,
  ResponseValidationError,
} from '../services/response/responsePolicyEngine.ts';
import {
  SecurityResponseOrchestrator,
  type OperatorActorContext,
} from '../services/response/securityResponseOrchestrator.ts';

function isValidSafeId(raw: string): boolean {
  return Boolean(raw) && raw.length <= 80 && SAFE_ID_PATTERN.test(raw);
}

function getOperatorContext(req: AuthenticatedRequest): OperatorActorContext {
  const op = req.operator;
  const actorLabel =
    op?.actorLabel || op?.email || op?.uid || 'trustfabric-operator';
  const actorKey = op?.uid
    ? `uid:${op.uid}`
    : op?.email
    ? `email:${op.email.toLowerCase()}`
    : `actor:${actorLabel}`;
  return { actorLabel, actorKey };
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

function handleResponseError(err: unknown, res: Response): boolean {
  if (err instanceof ResponseNotFoundError) {
    res.status(404).json({ detail: err.message });
    return true;
  }
  if (err instanceof ResponseValidationError) {
    res.status(422).json({ detail: err.message });
    return true;
  }
  if (err instanceof ResponseForbiddenError) {
    res.status(403).json({ detail: err.message, code: err.code });
    return true;
  }
  if (err instanceof ResponseConflictError) {
    res.status(409).json({ detail: err.message, code: err.code });
    return true;
  }
  return false;
}

export function createResponseRouter(store: TrustFabricStore): Router {
  const router = Router();

  const readLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 180,
    keyPrefix: 'response-read',
    envMaxVar: 'TRUSTFABRIC_RESPONSE_READ_RATE_LIMIT',
  });

  const writeLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 60,
    keyPrefix: 'response-write',
    envMaxVar: 'TRUSTFABRIC_RESPONSE_WRITE_RATE_LIMIT',
  });

  // GET /api/v1/response/health
  router.get(
    '/health',
    readLimiter,
    requirePermission('response:read'),
    (_req, res) => {
      res.json(SecurityResponseOrchestrator.getHealth(store));
    }
  );

  // GET /api/v1/response/policies
  router.get(
    '/policies',
    readLimiter,
    requirePermission('response:read'),
    (_req, res) => {
      const policies = SecurityResponseOrchestrator.listPolicies();
      res.json({
        policies,
        total: policies.length,
        policy_version: store.responsePolicyVersion,
        mode: store.responseMode,
      });
    }
  );

  // GET /api/v1/response/actions
  router.get(
    '/actions',
    readLimiter,
    requirePermission('response:read'),
    (_req, res) => {
      const actions = SecurityResponseOrchestrator.listActions();
      res.json({
        actions,
        total: actions.length,
      });
    }
  );

  // GET /api/v1/response/mode
  router.get(
    '/mode',
    readLimiter,
    requirePermission('response:read'),
    (_req, res) => {
      res.json(SecurityResponseOrchestrator.getMode(store));
    }
  );

  // PATCH /api/v1/response/mode
  router.patch(
    '/mode',
    writeLimiter,
    requirePermission('response:configure'),
    requirePrivilegedMfa('SECURITY_RESPONSE_EXECUTION', { requireStepUpFreshness: true }),
    (req: AuthenticatedRequest, res) => {
      const body = parseBody(ResponseModeUpdateSchema, req, res);
      if (!body) return;
      const actor = getOperatorContext(req);
      const updated = SecurityResponseOrchestrator.setMode(store, {
        mode: body.mode,
        reason: body.reason,
        actor: actor.actorLabel,
      });
      res.json(updated);
    }
  );

  // GET /api/v1/response/plans
  router.get(
    '/plans',
    readLimiter,
    requirePermission('response:read'),
    (req, res) => {
      const statusFilter =
        typeof req.query.status === 'string' && req.query.status.trim()
          ? req.query.status.trim()
          : null;
      const limit = parseBoundedInt(req.query.limit, 50, 1, 250);
      const plans = SecurityResponseOrchestrator.listPlans(store, {
        status: statusFilter,
        limit,
      });
      res.json({
        plans,
        total: plans.length,
        total_in_store: store.responsePlans.length,
      });
    }
  );

  // GET /api/v1/response/plans/:planId
  router.get(
    '/plans/:planId',
    readLimiter,
    requirePermission('response:read'),
    (req, res) => {
      const planId = String(req.params.planId || '').trim();
      if (!isValidSafeId(planId)) {
        res.status(422).json({ detail: 'Invalid planId parameter.' });
        return;
      }
      const plan = SecurityResponseOrchestrator.getPlan(store, planId);
      if (!plan) {
        res.status(404).json({ detail: `Response plan '${planId}' not found.` });
        return;
      }
      res.json(plan);
    }
  );

  // POST /api/v1/response/evaluate
  router.post(
    '/evaluate',
    writeLimiter,
    requirePermission('response:evaluate'),
    asyncHandler(async (req: AuthenticatedRequest, res, next) => {
      const body = parseBody(ResponseEvaluateRequestSchema, req, res);
      if (!body) return;

      if (
        body.auto_execute === true &&
        (!req.operator || !hasPermission(req.operator.rbacRole, 'response:execute'))
      ) {
        res.status(403).json({
          detail: `Forbidden: role '${req.operator?.rbacRole ?? 'VIEWER'}' lacks 'response:execute' required for auto_execute.`,
          code: 'EXECUTION_PERMISSION_REQUIRED',
        });
        return;
      }

      try {
        const actor = getOperatorContext(req);
        const result = await SecurityResponseOrchestrator.evaluate(
          store,
          body,
          actor
        );
        res.status(201).json(result);
      } catch (err) {
        if (handleResponseError(err, res)) return;
        next(err);
      }
    })
  );

  // POST /api/v1/response/plans/:planId/approve
  router.post(
    '/plans/:planId/approve',
    writeLimiter,
    requirePermission('response:approve'),
    requirePrivilegedMfa('SECURITY_RESPONSE_EXECUTION', { requireStepUpFreshness: true }),
    asyncHandler(async (req: AuthenticatedRequest, res, next) => {
      const planId = String(req.params.planId || '').trim();
      if (!isValidSafeId(planId)) {
        res.status(422).json({ detail: 'Invalid planId parameter.' });
        return;
      }
      const body = parseBody(ResponseApprovalRequestSchema, req, res);
      if (!body) return;

      if (
        body.execute_immediately === true &&
        (!req.operator || !hasPermission(req.operator.rbacRole, 'response:execute'))
      ) {
        res.status(403).json({
          detail: `Forbidden: role '${req.operator?.rbacRole ?? 'VIEWER'}' lacks 'response:execute' for immediate execution.`,
          code: 'EXECUTION_PERMISSION_REQUIRED',
        });
        return;
      }

      try {
        const actor = getOperatorContext(req);
        const result = await SecurityResponseOrchestrator.approvePlan(
          store,
          planId,
          actor,
          body
        );
        res.json(result);
      } catch (err) {
        if (handleResponseError(err, res)) return;
        next(err);
      }
    })
  );

  // POST /api/v1/response/plans/:planId/reject
  router.post(
    '/plans/:planId/reject',
    writeLimiter,
    requirePermission('response:approve'),
    asyncHandler(async (req: AuthenticatedRequest, res, next) => {
      const planId = String(req.params.planId || '').trim();
      if (!isValidSafeId(planId)) {
        res.status(422).json({ detail: 'Invalid planId parameter.' });
        return;
      }
      const body = parseBody(ResponseRejectionRequestSchema, req, res);
      if (!body) return;

      try {
        const actor = getOperatorContext(req);
        const plan = await SecurityResponseOrchestrator.rejectPlan(
          store,
          planId,
          actor,
          body
        );
        res.json({ plan });
      } catch (err) {
        if (handleResponseError(err, res)) return;
        next(err);
      }
    })
  );

  // POST /api/v1/response/plans/:planId/execute
  router.post(
    '/plans/:planId/execute',
    writeLimiter,
    requirePermission('response:execute'),
    requirePrivilegedMfa('SECURITY_RESPONSE_EXECUTION', { requireStepUpFreshness: true }),
    asyncHandler(async (req: AuthenticatedRequest, res, next) => {
      const planId = String(req.params.planId || '').trim();
      if (!isValidSafeId(planId)) {
        res.status(422).json({ detail: 'Invalid planId parameter.' });
        return;
      }
      const body =
        req.body && Object.keys(req.body as Record<string, unknown>).length > 0
          ? parseBody(ResponseExecuteRequestSchema, req, res)
          : {};
      if (!body) return;

      try {
        const actor = getOperatorContext(req);
        const execution = await SecurityResponseOrchestrator.executePlan(
          store,
          planId,
          actor,
          body
        );
        res.status(201).json({ execution });
      } catch (err) {
        if (handleResponseError(err, res)) return;
        next(err);
      }
    })
  );

  // GET /api/v1/response/history
  router.get(
    '/history',
    readLimiter,
    requirePermission('response:read'),
    (req, res) => {
      const statusFilter =
        typeof req.query.status === 'string' && req.query.status.trim()
          ? req.query.status.trim()
          : null;
      const limit = parseBoundedInt(req.query.limit, 50, 1, 250);
      const history = SecurityResponseOrchestrator.listHistory(store, {
        status: statusFilter,
        limit,
      });
      res.json({
        executions: history,
        total: history.length,
        total_in_store: store.responseExecutions.length,
      });
    }
  );

  // GET /api/v1/response/history/:responseId
  router.get(
    '/history/:responseId',
    readLimiter,
    requirePermission('response:read'),
    (req, res) => {
      const responseId = String(req.params.responseId || '').trim();
      if (!isValidSafeId(responseId)) {
        res.status(422).json({ detail: 'Invalid responseId parameter.' });
        return;
      }
      const execution = SecurityResponseOrchestrator.getHistoryDetail(
        store,
        responseId
      );
      if (!execution) {
        res.status(404).json({
          detail: `Response execution '${responseId}' not found.`,
        });
        return;
      }
      res.json(execution);
    }
  );

  return router;
}
