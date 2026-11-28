import { Router, type Response } from 'express';
import {
  requirePermission,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { asyncHandler } from '../security/asyncHandler.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import { hasPermission } from '../security/rbac.ts';
import { EndToEndTrustOrchestrator } from '../services/e2e/endToEndTrustOrchestrator.ts';
import {
  E2eConflictError,
  E2eForbiddenError,
  E2eNotFoundError,
  E2eValidationError,
} from '../services/e2e/trustTransactionRegistry.ts';
import {
  ResponseConflictError,
  ResponseForbiddenError,
  ResponseNotFoundError,
  ResponseValidationError,
} from '../services/response/responsePolicyEngine.ts';
import type { OperatorActorContext } from '../services/response/securityResponseOrchestrator.ts';
import type { TrustFabricStore } from '../store.ts';
import {
  E2eCancelRunRequestSchema,
  E2eRetryRunRequestSchema,
  E2eStartRunRequestSchema,
  SAFE_ID_PATTERN,
  parseBody,
} from '../validation.ts';

function isValidTransactionId(raw: string): boolean {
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

function getCallerPermissions(req: AuthenticatedRequest) {
  const role = req.operator?.rbacRole ?? 'VIEWER';
  return {
    role,
    canConfigureResponse: hasPermission(role, 'response:configure'),
    canApproveOrExecuteResponse:
      hasPermission(role, 'response:approve') &&
      hasPermission(role, 'response:execute'),
    canInjectFaults: hasPermission(role, 'e2e:fault_inject'),
  };
}

function handleE2eError(err: unknown, res: Response): boolean {
  if (err instanceof E2eNotFoundError || err instanceof ResponseNotFoundError) {
    res.status(404).json({ detail: err.message });
    return true;
  }
  if (
    err instanceof E2eValidationError ||
    err instanceof ResponseValidationError
  ) {
    res.status(422).json({ detail: err.message });
    return true;
  }
  if (
    err instanceof E2eForbiddenError ||
    err instanceof ResponseForbiddenError
  ) {
    res.status(403).json({ detail: err.message, code: err.code });
    return true;
  }
  if (err instanceof E2eConflictError || err instanceof ResponseConflictError) {
    res.status(409).json({ detail: err.message, code: err.code });
    return true;
  }
  return false;
}

export function createE2eRouter(store: TrustFabricStore): Router {
  const router = Router();

  const readLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 180,
    keyPrefix: 'e2e-read',
  });

  const runLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 45,
    keyPrefix: 'e2e-run',
  });

  router.get(
    '/scenarios',
    readLimiter,
    requirePermission('e2e:read'),
    (_req, res) => {
      res.json({
        scenarios: EndToEndTrustOrchestrator.listScenarios(),
      });
    }
  );

  // POST /api/v1/e2e/runs
  router.post(
    '/runs',
    runLimiter,
    requirePermission('e2e:run'),
    asyncHandler(async (req: AuthenticatedRequest, res, next) => {
      const body = parseBody(E2eStartRunRequestSchema, req, res);
      if (!body) return;

      const perms = getCallerPermissions(req);
      try {
        const record = await EndToEndTrustOrchestrator.startRun(
          store,
          body,
          getOperatorContext(req),
          perms.role,
          perms
        );
        res.status(201).json(record);
      } catch (err) {
        if (!handleE2eError(err, res)) next(err);
      }
    })
  );

  // GET /api/v1/e2e/runs
  router.get(
    '/runs',
    readLimiter,
    requirePermission('e2e:read'),
    (req, res) => {
      const scenarioId =
        typeof req.query.scenario_id === 'string' &&
        req.query.scenario_id.trim()
          ? req.query.scenario_id.trim()
          : null;
      const status =
        typeof req.query.status === 'string' && req.query.status.trim()
          ? req.query.status.trim()
          : null;
      const verdict =
        typeof req.query.verdict === 'string' && req.query.verdict.trim()
          ? req.query.verdict.trim()
          : null;
      const rawLimit = Number(req.query.limit ?? 25);
      const limit = Number.isFinite(rawLimit)
        ? Math.max(1, Math.min(100, Math.floor(rawLimit)))
        : 25;
      const rawOffset = Number(req.query.offset ?? 0);
      const offset = Number.isFinite(rawOffset)
        ? Math.max(0, Math.floor(rawOffset))
        : 0;

      const result = EndToEndTrustOrchestrator.listRuns(store, {
        scenario_id: scenarioId,
        status,
        verdict,
        limit,
        offset,
      });
      res.json(result);
    }
  );

  // GET /api/v1/e2e/runs/:transactionId
  router.get(
    '/runs/:transactionId',
    readLimiter,
    requirePermission('e2e:read'),
    (req, res, next) => {
      const txnId = String(req.params.transactionId || '').trim();
      if (!isValidTransactionId(txnId)) {
        res.status(422).json({ detail: 'Invalid transactionId parameter.' });
        return;
      }
      try {
        const run = EndToEndTrustOrchestrator.getRun(store, txnId);
        res.json(run);
      } catch (err) {
        if (!handleE2eError(err, res)) next(err);
      }
    }
  );

  // GET /api/v1/e2e/runs/:transactionId/timeline
  router.get(
    '/runs/:transactionId/timeline',
    readLimiter,
    requirePermission('e2e:read'),
    (req, res, next) => {
      const txnId = String(req.params.transactionId || '').trim();
      if (!isValidTransactionId(txnId)) {
        res.status(422).json({ detail: 'Invalid transactionId parameter.' });
        return;
      }
      try {
        res.json(EndToEndTrustOrchestrator.getTimeline(store, txnId));
      } catch (err) {
        if (!handleE2eError(err, res)) next(err);
      }
    }
  );

  // GET /api/v1/e2e/runs/:transactionId/evidence
  router.get(
    '/runs/:transactionId/evidence',
    readLimiter,
    requirePermission('e2e:read'),
    (req, res, next) => {
      const txnId = String(req.params.transactionId || '').trim();
      if (!isValidTransactionId(txnId)) {
        res.status(422).json({ detail: 'Invalid transactionId parameter.' });
        return;
      }
      try {
        res.json(EndToEndTrustOrchestrator.getEvidenceGraph(store, txnId));
      } catch (err) {
        if (!handleE2eError(err, res)) next(err);
      }
    }
  );

  // GET /api/v1/e2e/runs/:transactionId/verification
  router.get(
    '/runs/:transactionId/verification',
    readLimiter,
    requirePermission('e2e:read'),
    (req, res, next) => {
      const txnId = String(req.params.transactionId || '').trim();
      if (!isValidTransactionId(txnId)) {
        res.status(422).json({ detail: 'Invalid transactionId parameter.' });
        return;
      }
      try {
        res.json(EndToEndTrustOrchestrator.getVerification(store, txnId));
      } catch (err) {
        if (!handleE2eError(err, res)) next(err);
      }
    }
  );

  // GET /api/v1/e2e/runs/:transactionId/verdict
  router.get(
    '/runs/:transactionId/verdict',
    readLimiter,
    requirePermission('e2e:read'),
    (req, res, next) => {
      const txnId = String(req.params.transactionId || '').trim();
      if (!isValidTransactionId(txnId)) {
        res.status(422).json({ detail: 'Invalid transactionId parameter.' });
        return;
      }
      try {
        res.json(EndToEndTrustOrchestrator.getVerdict(store, txnId));
      } catch (err) {
        if (!handleE2eError(err, res)) next(err);
      }
    }
  );

  // GET /api/v1/e2e/runs/:transactionId/report
  router.get(
    '/runs/:transactionId/report',
    readLimiter,
    requirePermission('e2e:report'),
    (req, res, next) => {
      const txnId = String(req.params.transactionId || '').trim();
      if (!isValidTransactionId(txnId)) {
        res.status(422).json({ detail: 'Invalid transactionId parameter.' });
        return;
      }
      const format =
        String(req.query.format || 'json').toLowerCase() === 'html'
          ? 'html'
          : 'json';
      try {
        const report = EndToEndTrustOrchestrator.getReport(
          store,
          txnId,
          format
        );
        if (report.contentType === 'text/html') {
          res.setHeader('Content-Type', 'text/html; charset=utf-8');
          res.setHeader(
            'Content-Disposition',
            `inline; filename="trustfabric-e2e-${txnId}.html"`
          );
          res.send(report.body);
          return;
        }
        if (req.query.download === 'true' || req.query.download === '1') {
          res.setHeader(
            'Content-Disposition',
            `attachment; filename="trustfabric-e2e-${txnId}.json"`
          );
        }
        res.json(report.body);
      } catch (err) {
        if (!handleE2eError(err, res)) next(err);
      }
    }
  );

  // POST /api/v1/e2e/runs/:transactionId/cancel
  router.post(
    '/runs/:transactionId/cancel',
    runLimiter,
    requirePermission('e2e:run'),
    (req: AuthenticatedRequest, res, next) => {
      const txnId = String(req.params.transactionId || '').trim();
      if (!isValidTransactionId(txnId)) {
        res.status(422).json({ detail: 'Invalid transactionId parameter.' });
        return;
      }
      const body = parseBody(E2eCancelRunRequestSchema, req, res);
      if (!body) return;
      try {
        const record = EndToEndTrustOrchestrator.cancelRun(
          store,
          txnId,
          getOperatorContext(req),
          body.reason
        );
        res.json(record);
      } catch (err) {
        if (!handleE2eError(err, res)) next(err);
      }
    }
  );

  // POST /api/v1/e2e/runs/:transactionId/retry
  router.post(
    '/runs/:transactionId/retry',
    runLimiter,
    requirePermission('e2e:run'),
    asyncHandler(async (req: AuthenticatedRequest, res, next) => {
      const txnId = String(req.params.transactionId || '').trim();
      if (!isValidTransactionId(txnId)) {
        res.status(422).json({ detail: 'Invalid transactionId parameter.' });
        return;
      }
      const body = parseBody(E2eRetryRunRequestSchema, req, res);
      if (!body) return;
      const perms = getCallerPermissions(req);
      try {
        const newAttempt = await EndToEndTrustOrchestrator.retryRun(
          store,
          txnId,
          body,
          getOperatorContext(req),
          perms.role,
          perms
        );
        res.status(201).json(newAttempt);
      } catch (err) {
        if (!handleE2eError(err, res)) next(err);
      }
    })
  );

  return router;
}
