import { Router } from 'express';
import {
  requirePermission,
  type AuthenticatedRequest,
} from '../security/auth.ts';
import { asyncHandler } from '../security/asyncHandler.ts';
import { createRateLimiter } from '../security/rateLimit.ts';
import type { TrustFabricStore } from '../store.ts';
import { ConcurrencyAndResilienceService } from '../services/reliability/concurrencyAndResilienceService.ts';
import { MemoryRetentionService } from '../services/reliability/memoryRetentionService.ts';
import { PerformanceProfilerService } from '../services/reliability/performanceProfilerService.ts';
import { ReliabilityScorecardService } from '../services/reliability/reliabilityScorecardService.ts';

export function createReliabilityRouter(store: TrustFabricStore): Router {
  const router = Router();

  const readRateLimit = createRateLimiter({
    windowMs: 60_000,
    max: 120,
    keyPrefix: 'reliability-read',
  });

  const runRateLimit = createRateLimiter({
    windowMs: 60_000,
    max: 25,
    keyPrefix: 'reliability-run',
  });

  /**
   * GET /api/v1/reliability/overview
   * Returns complete Stage 5E overview separating:
   * - Historical Baseline Benchmark
   * - Current Synthetic Benchmark Run (if executed in this session)
   * - Live Runtime Telemetry
   * - Concurrency & Failure Resilience Report
   * - Memory & Collection Retention Governance
   * - Deterministic 7-Category Reliability Scorecard
   */
  router.get(
    '/overview',
    readRateLimit,
    requirePermission('validation:read'),
    asyncHandler(async (_req, res, next) => {
      try {
        const historicalBaseline =
          await PerformanceProfilerService.getHistoricalBaseline();
        const currentSyntheticRun =
          PerformanceProfilerService.getLatestSyntheticRun();
        const liveTelemetry =
          PerformanceProfilerService.getLiveRuntimeTelemetry();
        const concurrencyAndResilience =
          await ConcurrencyAndResilienceService.getLatestOrRunSuite();
        const memoryRetention = MemoryRetentionService.inspectStoreMemory(store);
        const scorecard = ReliabilityScorecardService.evaluateScorecard({
          store,
          benchmark: currentSyntheticRun ?? historicalBaseline,
          concurrencyAndResilience,
          memoryRetention,
        });

        res.json({
          stage: '5E',
          module: 'PERFORMANCE_CONCURRENCY_RELIABILITY_AND_RESILIENCE_ENGINE',
          generated_at: new Date().toISOString(),
          historical_baseline: historicalBaseline,
          historical_baseline_benchmark: historicalBaseline,
          current_synthetic_benchmark: currentSyntheticRun,
          current_synthetic_benchmark_run: currentSyntheticRun,
          live_runtime_telemetry: liveTelemetry,
          concurrency_and_resilience: concurrencyAndResilience,
          memory_retention: memoryRetention,
          reliability_scorecard: scorecard,
          scorecard,
        });
      } catch (err) {
        next(err);
      }
    })
  );

  /**
   * POST /api/v1/reliability/run-benchmark
   * Runs an isolated synthetic performance & load benchmark suite.
   */
  router.post(
    '/run-benchmark',
    runRateLimit,
    requirePermission('validation:run'),
    asyncHandler(async (req: AuthenticatedRequest, res, next) => {
      try {
        const rawScale = req.body?.sample_scale;
        const sampleScale: 'FAST' | 'STANDARD' =
          rawScale === 'FAST' ? 'FAST' : 'STANDARD';

        const benchmark = await PerformanceProfilerService.runBenchmarkSuite({
          sampleScale,
          provenance: 'CURRENT_SYNTHETIC_BENCHMARK_RUN',
        });
        const concurrencyAndResilience =
          await ConcurrencyAndResilienceService.getLatestOrRunSuite();
        const memoryRetention = MemoryRetentionService.inspectStoreMemory(store);
        const scorecard = ReliabilityScorecardService.evaluateScorecard({
          store,
          benchmark,
          concurrencyAndResilience,
          memoryRetention,
        });

        res.json({
          benchmark,
          scorecard,
          memory_retention: memoryRetention,
        });
      } catch (err) {
        next(err);
      }
    })
  );

  /**
   * POST /api/v1/reliability/run-resilience
   * Runs all 12 concurrency workloads, 15 controlled failure tests, and 6 security-under-load checks.
   */
  router.post(
    '/run-resilience',
    runRateLimit,
    requirePermission('validation:run'),
    asyncHandler(async (_req: AuthenticatedRequest, res, next) => {
      try {
        const concurrencyAndResilience =
          await ConcurrencyAndResilienceService.runFullSuite();
        const benchmark =
          PerformanceProfilerService.getLatestSyntheticRun() ??
          (await PerformanceProfilerService.getHistoricalBaseline());
        const memoryRetention = MemoryRetentionService.inspectStoreMemory(store);
        const scorecard = ReliabilityScorecardService.evaluateScorecard({
          store,
          benchmark,
          concurrencyAndResilience,
          memoryRetention,
        });

        res.json({
          concurrency_and_resilience: concurrencyAndResilience,
          scorecard,
          memory_retention: memoryRetention,
        });
      } catch (err) {
        next(err);
      }
    })
  );

  /**
   * POST /api/v1/reliability/enforce-retention
   * Safely prunes unpinned ephemeral caches while preserving all hash chains and active E2E evidence.
   */
  router.post(
    '/enforce-retention',
    runRateLimit,
    requirePermission('validation:run'),
    (_req: AuthenticatedRequest, res, next) => {
      try {
        const report = MemoryRetentionService.enforceSafeRetention(store);
        res.json(report);
      } catch (err) {
        next(err);
      }
    }
  );

  /**
   * POST /api/v1/reliability/client-telemetry
   * Accepts real client browser WebGL frame-timing & draw-call telemetry.
   */
  router.post(
    '/client-telemetry',
    readRateLimit,
    requirePermission('validation:read'),
    (req, res, next) => {
      try {
        PerformanceProfilerService.recordClientWebGLTelemetry({
          fps: Number(req.body?.fps) || 0,
          avg_frame_time_ms: Number(req.body?.avg_frame_time_ms) || 0,
          geometries_count: Number(req.body?.geometries_count) || 0,
          textures_count: Number(req.body?.textures_count) || 0,
          draw_calls: Number(req.body?.draw_calls) || 0,
          webgl_supported: Boolean(req.body?.webgl_supported),
          is_software_gl: Boolean(req.body?.is_software_gl),
          reported_at: new Date().toISOString(),
        });
        res.json({ recorded: true });
      } catch (err) {
        next(err);
      }
    }
  );

  return router;
}
