import { Router } from 'express';
import {
  requirePermission,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { asyncHandler } from '../security/asyncHandler.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import {
  SimulationNotFoundError,
  SimulationSafetyError,
} from '../services/simulation/attackResultService.ts';
import { AttackSimulationEngine } from '../services/simulation/attackSimulationEngine.ts';
import type { TrustFabricStore } from '../store.ts';
import {
  AttackScenarioIdSchema,
  AttackSimulationExecuteRequestSchema,
  AttackSimulationResetRequestSchema,
  SAFE_ID_PATTERN,
  parseBody,
} from '../validation.ts';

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
    'trustfabric-security-tester'
  );
}

export function createSimulationRouter(store: TrustFabricStore): Router {
  const router = Router();

  const readLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 180,
    keyPrefix: 'simulation-read',
    envMaxVar: 'TRUSTFABRIC_SIMULATION_READ_RATE_LIMIT',
  });

  const executeLimiter = createRateLimiter({
    windowMs: 60_000,
    max: 60,
    keyPrefix: 'simulation-execute',
    envMaxVar: 'TRUSTFABRIC_SIMULATION_EXECUTE_RATE_LIMIT',
  });

  // 1. GET /api/v1/simulation/health
  router.get(
    '/health',
    requirePermission('simulation:read'),
    readLimiter,
    (_req, res) => {
      res.json(AttackSimulationEngine.getHealth(store));
    }
  );

  // 2. GET /api/v1/simulation/scenarios
  router.get(
    '/scenarios',
    requirePermission('simulation:read'),
    readLimiter,
    (_req, res) => {
      const scenarios = AttackSimulationEngine.listScenarios();
      res.json({
        scenarios,
        total: scenarios.length,
        is_synthetic_demo_catalog: true,
      });
    }
  );

  // 3. GET /api/v1/simulation/scenarios/:scenarioId
  router.get(
    '/scenarios/:scenarioId',
    requirePermission('simulation:read'),
    readLimiter,
    (req, res) => {
      const scenarioId = String(req.params.scenarioId || '').trim();
      if (!scenarioId || !SAFE_ID_PATTERN.test(scenarioId)) {
        res.status(422).json({ detail: 'Invalid scenarioId parameter.' });
        return;
      }
      const scenario = AttackSimulationEngine.getScenario(scenarioId);
      if (!scenario) {
        res.status(404).json({
          detail: `Attack simulation scenario '${scenarioId}' not found.`,
        });
        return;
      }
      res.json(scenario);
    }
  );

  // 4. POST /api/v1/simulation/execute
  router.post(
    '/execute',
    requirePermission('simulation:execute'),
    executeLimiter,
    asyncHandler(async (req: AuthenticatedRequest, res) => {
      const payload = parseBody(AttackSimulationExecuteRequestSchema, req, res);
      if (!payload) return;

      try {
        const run = await AttackSimulationEngine.executeScenario(store, {
          scenario_id: payload.scenario_id,
          actor: getActorLabel(req),
          execute_controlled_containment:
            payload.execute_controlled_containment,
          custom_destination: payload.custom_destination,
          notes: payload.notes,
        });
        res.status(201).json(run);
      } catch (err) {
        res.status(500).json({
          detail:
            err instanceof Error
              ? err.message
              : 'Attack simulation execution failed.',
        });
      }
    })
  );

  // 5. GET /api/v1/simulation/runs
  router.get(
    '/runs',
    requirePermission('simulation:read'),
    readLimiter,
    (req, res) => {
      let scenarioFilter: string | null = null;
      if (
        typeof req.query.scenario_id === 'string' &&
        req.query.scenario_id.trim()
      ) {
        const parsed = AttackScenarioIdSchema.safeParse(
          req.query.scenario_id.trim()
        );
        if (!parsed.success) {
          res.status(422).json({
            detail: `Invalid scenario_id filter '${req.query.scenario_id}'.`,
          });
          return;
        }
        scenarioFilter = parsed.data;
      }

      const limit = parseBoundedInt(req.query.limit, 50, 1, 200);
      const runs = AttackSimulationEngine.listRuns(store, {
        scenario_id: scenarioFilter,
        limit,
      });

      res.json({
        runs,
        total: runs.length,
        total_in_store: store.attackSimulationRuns.length,
      });
    }
  );

  // 6. GET /api/v1/simulation/runs/:runId
  router.get(
    '/runs/:runId',
    requirePermission('simulation:read'),
    readLimiter,
    (req, res) => {
      const runId = String(req.params.runId || '').trim();
      if (!runId || !SAFE_ID_PATTERN.test(runId)) {
        res.status(422).json({ detail: 'Invalid runId parameter.' });
        return;
      }
      const run = AttackSimulationEngine.getRun(store, runId);
      if (!run) {
        res.status(404).json({
          detail: `Attack simulation run '${runId}' not found.`,
        });
        return;
      }
      res.json(run);
    }
  );

  // 7. POST /api/v1/simulation/runs/:runId/reset
  router.post(
    '/runs/:runId/reset',
    requirePermission('simulation:execute'),
    executeLimiter,
    (req: AuthenticatedRequest, res) => {
      const runId = String(req.params.runId || '').trim();
      if (!runId || !SAFE_ID_PATTERN.test(runId)) {
        res.status(422).json({ detail: 'Invalid runId parameter.' });
        return;
      }

      const body =
        req.body && Object.keys(req.body as Record<string, unknown>).length > 0
          ? parseBody(AttackSimulationResetRequestSchema, req, res)
          : {};
      if (!body) return;

      try {
        const result = AttackSimulationEngine.resetRun(
          store,
          runId,
          getActorLabel(req),
          body.reason
        );
        res.json(result);
      } catch (err) {
        if (err instanceof SimulationNotFoundError) {
          res.status(404).json({ detail: err.message });
          return;
        }
        if (err instanceof SimulationSafetyError) {
          res.status(403).json({ detail: err.message });
          return;
        }
        res.status(500).json({ detail: 'Simulation reset failed.' });
      }
    }
  );

  return router;
}
