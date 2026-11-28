import { Router } from 'express';
import {
  requirePermission,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { asyncHandler } from '../security/asyncHandler.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import {
  ValidationConflictError,
  ValidationNotFoundError,
  ValidationOrchestrator,
} from '../services/validation/validationOrchestrator.ts';
import type { TrustFabricStore } from '../store.ts';
import type { ValidationRunScope } from '../types.ts';
import {
  SAFE_ID_PATTERN,
  ValidationRunRequestSchema,
  ValidationRunScopeSchema,
  parseBody,
} from '../validation.ts';

function isValidSafeId(raw: string): boolean {
  return Boolean(raw) && raw.length <= 80 && SAFE_ID_PATTERN.test(raw);
}

function getActorLabel(req: AuthenticatedRequest): string {
  return (
    req.operator?.actorLabel ||
    req.operator?.email ||
    req.operator?.uid ||
    'trustfabric-validator'
  );
}

export function createValidationRouter(store: TrustFabricStore): Router {
  const router = Router();

  const readLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 180,
    keyPrefix: 'validation-read',
    envMaxVar: 'TRUSTFABRIC_VALIDATION_READ_RATE_LIMIT',
  });

  const runLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 30,
    keyPrefix: 'validation-run',
    envMaxVar: 'TRUSTFABRIC_VALIDATION_RUN_RATE_LIMIT',
  });

  // GET /api/v1/validation/summary
  router.get(
    '/summary',
    readLimiter,
    requirePermission('validation:read'),
    (_req, res) => {
      res.json(ValidationOrchestrator.getSummary(store));
    }
  );

  // POST /api/v1/validation/run
  router.post(
    '/run',
    runLimiter,
    requirePermission('validation:run'),
    asyncHandler(async (req: AuthenticatedRequest, res, next) => {
      const body = parseBody(ValidationRunRequestSchema, req, res);
      if (!body) return;
      try {
        const record = await ValidationOrchestrator.runValidation(store, {
          scope: body.scope,
          include_ai_advisory: body.include_ai_advisory,
          target_agent_id: body.target_agent_id ?? null,
          actor: getActorLabel(req),
        });
        res.status(201).json(record);
      } catch (err) {
        if (err instanceof ValidationConflictError) {
          res.status(409).json({ detail: err.message });
          return;
        }
        next(err);
      }
    })
  );

  // GET /api/v1/validation/runs
  router.get(
    '/runs',
    readLimiter,
    requirePermission('validation:read'),
    (req, res) => {
      let scopeFilter: ValidationRunScope | null = null;
      if (typeof req.query.scope === 'string' && req.query.scope.trim()) {
        const parsed = ValidationRunScopeSchema.safeParse(req.query.scope.trim());
        if (!parsed.success) {
          res.status(422).json({ detail: 'Invalid validation scope filter.' });
          return;
        }
        scopeFilter = parsed.data;
      }

      const rawLimit = Number(req.query.limit ?? 25);
      const limit = Number.isFinite(rawLimit)
        ? Math.max(1, Math.min(100, Math.floor(rawLimit)))
        : 25;

      const runs = ValidationOrchestrator.listRuns(store, {
        scope: scopeFilter,
        limit,
      });

      res.json({
        runs,
        total: runs.length,
        total_in_store: store.validationRuns.length,
      });
    }
  );

  // GET /api/v1/validation/runs/:runId
  router.get(
    '/runs/:runId',
    readLimiter,
    requirePermission('validation:read'),
    (req, res) => {
      const runId = String(req.params.runId || '').trim();
      if (!isValidSafeId(runId)) {
        res.status(422).json({ detail: 'Invalid runId parameter.' });
        return;
      }
      const run = ValidationOrchestrator.getRun(store, runId);
      if (!run) {
        res.status(404).json({ detail: `Validation run '${runId}' not found.` });
        return;
      }
      res.json(run);
    }
  );

  // GET /api/v1/validation/runs/:runId/metrics
  router.get(
    '/runs/:runId/metrics',
    readLimiter,
    requirePermission('validation:read'),
    (req, res) => {
      const runId = String(req.params.runId || '').trim();
      if (!isValidSafeId(runId)) {
        res.status(422).json({ detail: 'Invalid runId parameter.' });
        return;
      }
      const run = ValidationOrchestrator.getRun(store, runId);
      if (!run) {
        res.status(404).json({ detail: `Validation run '${runId}' not found.` });
        return;
      }
      res.json({
        run_id: run.run_id,
        scope: run.scope,
        dataset_version: run.dataset_version,
        is_synthetic_evaluation: run.is_synthetic_evaluation,
        summary: run.summary,
        detection_accuracy: run.detection_accuracy,
        behavioral_validation: run.behavioral_validation,
        ai_advisory_reliability: run.ai_advisory_reliability,
        adversarial_robustness: run.adversarial_robustness,
        integrity_and_provenance: run.integrity_and_provenance,
      });
    }
  );

  // GET /api/v1/validation/runs/:runId/explanations
  router.get(
    '/runs/:runId/explanations',
    readLimiter,
    requirePermission('validation:read'),
    (req, res) => {
      const runId = String(req.params.runId || '').trim();
      if (!isValidSafeId(runId)) {
        res.status(422).json({ detail: 'Invalid runId parameter.' });
        return;
      }
      const run = ValidationOrchestrator.getRun(store, runId);
      if (!run) {
        res.status(404).json({ detail: `Validation run '${runId}' not found.` });
        return;
      }
      res.json({
        run_id: run.run_id,
        dataset_version: run.dataset_version,
        is_synthetic_evaluation: run.is_synthetic_evaluation,
        risk_explainability: run.risk_explainability,
      });
    }
  );

  // GET /api/v1/validation/runs/:runId/correlation
  router.get(
    '/runs/:runId/correlation',
    readLimiter,
    requirePermission('validation:read'),
    (req, res) => {
      const runId = String(req.params.runId || '').trim();
      if (!isValidSafeId(runId)) {
        res.status(422).json({ detail: 'Invalid runId parameter.' });
        return;
      }
      const run = ValidationOrchestrator.getRun(store, runId);
      if (!run) {
        res.status(404).json({ detail: `Validation run '${runId}' not found.` });
        return;
      }
      res.json({
        run_id: run.run_id,
        dataset_version: run.dataset_version,
        is_synthetic_evaluation: run.is_synthetic_evaluation,
        correlation_quality: run.correlation_quality,
      });
    }
  );

  // GET /api/v1/validation/runs/:runId/report
  router.get(
    '/runs/:runId/report',
    readLimiter,
    requirePermission('validation:read'),
    (req, res, next) => {
      const runId = String(req.params.runId || '').trim();
      if (!isValidSafeId(runId)) {
        res.status(422).json({ detail: 'Invalid runId parameter.' });
        return;
      }
      try {
        const report = ValidationOrchestrator.buildReportPayload(store, runId);
        if (req.query.download === 'true' || req.query.download === '1') {
          res.setHeader(
            'Content-Disposition',
            `attachment; filename="trustfabric-validation-${runId}.json"`
          );
        }
        res.json(report);
      } catch (err) {
        if (err instanceof ValidationNotFoundError) {
          res.status(404).json({ detail: err.message });
          return;
        }
        next(err);
      }
    }
  );

  return router;
}
