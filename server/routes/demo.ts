import { Router, type Response } from 'express';
import {
  requirePermission,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { asyncHandler } from '../security/asyncHandler.ts';
import { hasPermission, ROLE_PERMISSIONS, type EnterpriseRole } from '../security/rbac.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import type { TrustFabricStore } from '../store.ts';
import {
  DemoApproveResponseSchema,
  DemoInitializeSchema,
  DemoResetSchema,
  DemoResumeSchema,
  DemoStartSchema,
  PhaseDHackathonResetSchema,
  PhaseDHackathonRunSchema,
  SAFE_ID_PATTERN,
  parseBody,
} from '../validation.ts';
import { DemoReportGenerator } from '../services/demo/demoReportGenerator.ts';
import { HackathonDemoService } from '../services/phaseD/hackathonDemoService.ts';
import { DemoScenarioRegistry } from '../services/demo/demoScenarioRegistry.ts';
import {
  DemoConflictError,
  DemoForbiddenError,
  DemoNotFoundError,
  DemoValidationError,
  SignatureDemoOrchestrator,
} from '../services/demo/signatureDemoOrchestrator.ts';
import {
  ResponseConflictError,
  ResponseForbiddenError,
  ResponseNotFoundError,
  ResponseValidationError,
} from '../services/response/responsePolicyEngine.ts';
import type { OperatorActorContext } from '../services/response/securityResponseOrchestrator.ts';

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

function handleDemoError(err: unknown, res: Response): boolean {
  if (err instanceof DemoNotFoundError || err instanceof ResponseNotFoundError) {
    res.status(404).json({ detail: err.message });
    return true;
  }
  if (err instanceof DemoValidationError || err instanceof ResponseValidationError) {
    res.status(422).json({ detail: err.message });
    return true;
  }
  if (err instanceof DemoForbiddenError || err instanceof ResponseForbiddenError) {
    res.status(403).json({ detail: err.message, code: err.code });
    return true;
  }
  if (err instanceof DemoConflictError || err instanceof ResponseConflictError) {
    res.status(409).json({ detail: err.message, code: err.code });
    return true;
  }
  return false;
}

export function createDemoRouter(store: TrustFabricStore): Router {
  const router = Router();
  const readLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 120,
    keyPrefix: 'demo-read',
  });
  const controlLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 40,
    keyPrefix: 'demo-control',
  });

  router.get(
    '/health',
    readLimiter,
    requirePermission('demo:read'),
    (_req, res) => {
      res.json(SignatureDemoOrchestrator.getHealth(store));
    }
  );

  router.get(
    '/scenarios',
    readLimiter,
    requirePermission('demo:read'),
    (_req, res) => {
      res.json({ scenarios: DemoScenarioRegistry.listScenarios() });
    }
  );

  router.get(
    '/status',
    readLimiter,
    requirePermission('demo:read'),
    (_req, res) => {
      res.json(SignatureDemoOrchestrator.getStatus(store));
    }
  );

  router.get(
    '/runs',
    readLimiter,
    requirePermission('demo:read'),
    (req, res) => {
      const limit = parseBoundedInt(req.query.limit, 25, 1, 50);
      res.json({ runs: SignatureDemoOrchestrator.listRuns(store, limit) });
    }
  );

  router.get(
    '/runs/:runId',
    readLimiter,
    requirePermission('demo:read'),
    (req, res) => {
      const runId = String(req.params.runId || '');
      if (!isValidSafeId(runId)) {
        res.status(400).json({ detail: 'Invalid runId format.' });
        return;
      }
      const run = SignatureDemoOrchestrator.getRun(store, runId);
      if (!run) {
        res.status(404).json({ detail: `Demo run '${runId}' not found.` });
        return;
      }
      res.json(run);
    }
  );

  router.post(
    '/initialize',
    controlLimiter,
    requirePermission('demo:control'),
    (req: AuthenticatedRequest, res, next) => {
      const body = parseBody(DemoInitializeSchema, req, res);
      if (!body) return;
      try {
        const result = SignatureDemoOrchestrator.initializeEnvironment(
          store,
          getOperatorContext(req),
          Boolean(body.force_reset_previous)
        );
        res.status(201).json(result);
      } catch (err) {
        if (!handleDemoError(err, res)) next(err);
      }
    }
  );

  router.post(
    '/start',
    controlLimiter,
    requirePermission('demo:control'),
    asyncHandler(async (req: AuthenticatedRequest, res, next) => {
      const body = parseBody(DemoStartSchema, req, res);
      if (!body) return;

      const role = req.operator?.rbacRole ?? 'VIEWER';
      if (
        body.response_mode &&
        body.response_mode !== store.responseMode &&
        !hasPermission(role, 'response:configure')
      ) {
        res.status(403).json({
          detail:
            'Forbidden: changing response orchestration mode requires response:configure privilege.',
          code: 'DEMO_MODE_ESCALATION_DENIED',
        });
        return;
      }
      if (
        body.auto_approve_synthetic &&
        (!hasPermission(role, 'response:approve') ||
          !hasPermission(role, 'response:execute'))
      ) {
        res.status(403).json({
          detail:
            'Forbidden: auto-approving synthetic containment requires response:approve and response:execute privileges.',
          code: 'DEMO_AUTO_APPROVE_DENIED',
        });
        return;
      }

      try {
        const run = await SignatureDemoOrchestrator.startDemo(
          store,
          body,
          getOperatorContext(req),
          role
        );
        res.status(201).json(run);
      } catch (err) {
        if (!handleDemoError(err, res)) next(err);
      }
    })
  );

  router.post(
    '/runs/:runId/advance',
    controlLimiter,
    requirePermission('demo:control'),
    asyncHandler(async (req: AuthenticatedRequest, res, next) => {
      const runId = String(req.params.runId || '');
      if (!isValidSafeId(runId)) {
        res.status(400).json({ detail: 'Invalid runId format.' });
        return;
      }
      try {
        const run = await SignatureDemoOrchestrator.advanceRun(
          store,
          runId,
          getOperatorContext(req)
        );
        res.json(run);
      } catch (err) {
        if (!handleDemoError(err, res)) next(err);
      }
    })
  );

  router.post(
    '/runs/:runId/pause',
    controlLimiter,
    requirePermission('demo:control'),
    (req: AuthenticatedRequest, res, next) => {
      const runId = String(req.params.runId || '');
      if (!isValidSafeId(runId)) {
        res.status(400).json({ detail: 'Invalid runId format.' });
        return;
      }
      try {
        const run = SignatureDemoOrchestrator.pauseRun(
          store,
          runId,
          getOperatorContext(req)
        );
        res.json(run);
      } catch (err) {
        if (!handleDemoError(err, res)) next(err);
      }
    }
  );

  router.post(
    '/runs/:runId/resume',
    controlLimiter,
    requirePermission('demo:control'),
    (req: AuthenticatedRequest, res, next) => {
      const runId = String(req.params.runId || '');
      if (!isValidSafeId(runId)) {
        res.status(400).json({ detail: 'Invalid runId format.' });
        return;
      }
      const body = parseBody(DemoResumeSchema, req, res);
      if (!body) return;
      try {
        const run = SignatureDemoOrchestrator.resumeRun(
          store,
          runId,
          getOperatorContext(req),
          body.playback_speed
        );
        res.json(run);
      } catch (err) {
        if (!handleDemoError(err, res)) next(err);
      }
    }
  );

  router.post(
    '/runs/:runId/stop',
    controlLimiter,
    requirePermission('demo:control'),
    (req: AuthenticatedRequest, res, next) => {
      const runId = String(req.params.runId || '');
      if (!isValidSafeId(runId)) {
        res.status(400).json({ detail: 'Invalid runId format.' });
        return;
      }
      try {
        const run = SignatureDemoOrchestrator.stopRun(
          store,
          runId,
          getOperatorContext(req)
        );
        res.json(run);
      } catch (err) {
        if (!handleDemoError(err, res)) next(err);
      }
    }
  );

  router.post(
    '/runs/:runId/restart',
    controlLimiter,
    requirePermission('demo:control'),
    asyncHandler(async (req: AuthenticatedRequest, res, next) => {
      const runId = String(req.params.runId || '');
      if (!isValidSafeId(runId)) {
        res.status(400).json({ detail: 'Invalid runId format.' });
        return;
      }
      try {
        const run = await SignatureDemoOrchestrator.restartRun(
          store,
          runId,
          getOperatorContext(req),
          req.operator?.rbacRole ?? 'VIEWER'
        );
        res.status(201).json(run);
      } catch (err) {
        if (!handleDemoError(err, res)) next(err);
      }
    })
  );

  router.post(
    '/runs/:runId/approve-response',
    controlLimiter,
    requirePermission('demo:control'),
    requirePermission('response:approve'),
    requirePermission('response:execute'),
    asyncHandler(async (req: AuthenticatedRequest, res, next) => {
      const runId = String(req.params.runId || '');
      if (!isValidSafeId(runId)) {
        res.status(400).json({ detail: 'Invalid runId format.' });
        return;
      }
      const body = parseBody(DemoApproveResponseSchema, req, res);
      if (!body) return;
      try {
        const run = await SignatureDemoOrchestrator.approveRunResponse(
          store,
          runId,
          getOperatorContext(req),
          body.reason
        );
        res.json(run);
      } catch (err) {
        if (!handleDemoError(err, res)) next(err);
      }
    })
  );

  router.post(
    '/reset',
    controlLimiter,
    requirePermission('demo:control'),
    (req: AuthenticatedRequest, res, next) => {
      const body = parseBody(DemoResetSchema, req, res);
      if (!body) return;
      try {
        const result = SignatureDemoOrchestrator.resetSyntheticEnvironment(
          store,
          getOperatorContext(req),
          body.reason
        );
        res.json(result);
      } catch (err) {
        if (!handleDemoError(err, res)) next(err);
      }
    }
  );

  router.get(
    '/runs/:runId/report',
    readLimiter,
    requirePermission('demo:report'),
    (req, res) => {
      const runId = String(req.params.runId || '');
      if (!isValidSafeId(runId)) {
        res.status(400).json({ detail: 'Invalid runId format.' });
        return;
      }
      const run = SignatureDemoOrchestrator.getRun(store, runId);
      if (!run) {
        res.status(404).json({ detail: `Demo run '${runId}' not found.` });
        return;
      }

      const format = String(req.query.format || 'json').toLowerCase();
      if (format === 'html') {
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        res.setHeader(
          'Content-Disposition',
          `inline; filename="trustfabric-demo-${run.run_id}.html"`
        );
        res.send(DemoReportGenerator.renderHtmlReport(store, run));
        return;
      }

      res.json(DemoReportGenerator.buildJsonReport(store, run));
    }
  );

  // --- Phase D: Hackathon Attack-to-Defense Demonstration Endpoints ---

  const findProtoKey = (value: unknown, depth = 0): string | null => {
    if (depth > 6 || !value || typeof value !== 'object') return null;
    if (Array.isArray(value)) {
      for (const item of value) {
        const hit = findProtoKey(item, depth + 1);
        if (hit) return hit;
      }
      return null;
    }
    for (const k of Object.getOwnPropertyNames(value)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') return k;
      const hit = findProtoKey((value as Record<string, unknown>)[k], depth + 1);
      if (hit) return hit;
    }
    return null;
  };

  router.get(
    '/phase-d/scenarios',
    readLimiter,
    requirePermission('demo:read'),
    (_req, res) => {
      res.json({ scenarios: HackathonDemoService.listScenarios() });
    }
  );

  router.get(
    '/phase-d/runs',
    readLimiter,
    requirePermission('demo:read'),
    (req, res) => {
      const limit = parseBoundedInt(req.query.limit, 25, 1, 50);
      const runs = HackathonDemoService.listRuns(store, limit);
      res.json({ total: runs.length, runs });
    }
  );

  router.post(
    '/phase-d/run',
    controlLimiter,
    requirePermission('demo:control'),
    asyncHandler(async (req: AuthenticatedRequest, res, next) => {
      const protoHit = findProtoKey(req.body);
      if (protoHit) {
        res.status(400).json({ detail: `Forbidden key '${protoHit}' in request payload.` });
        return;
      }
      const body = parseBody(PhaseDHackathonRunSchema, req, res);
      if (!body) return;

      const ctx = getOperatorContext(req);
      const role = (req.operator?.rbacRole ?? 'VIEWER') as EnterpriseRole;
      const permissions = Array.from(ROLE_PERMISSIONS[role] ?? []) as string[];
      const opCtx = {
        actor: ctx.actorLabel,
        actorKey: ctx.actorKey,
        actorRole: role,
        permissions,
      };

      try {
        if (body.run_all || body.runAll) {
          const runs = await HackathonDemoService.runAllScenarios(store, opCtx);
          res.status(201).json({ runs, total: runs.length });
          return;
        }
        const scenarioId =
          body.scenario_id ?? body.scenarioId ?? 'HACK-A-PROMPT-INJECTION';
        const run = await HackathonDemoService.runScenario(store, scenarioId, opCtx);
        res.status(201).json({ run });
      } catch (err) {
        next(err);
      }
    })
  );

  router.post(
    '/phase-d/reset',
    controlLimiter,
    requirePermission('demo:control'),
    (req: AuthenticatedRequest, res) => {
      const protoHit = findProtoKey(req.body);
      if (protoHit) {
        res.status(400).json({ detail: `Forbidden key '${protoHit}' in request payload.` });
        return;
      }
      const body = parseBody(PhaseDHackathonResetSchema, req, res);
      if (!body) return;
      const ctx = getOperatorContext(req);
      const result = HackathonDemoService.resetHackathonSandbox(
        store,
        { actor: ctx.actorLabel, actorKey: ctx.actorKey },
        body.reason
      );
      res.json(result);
    }
  );

  return router;
}
