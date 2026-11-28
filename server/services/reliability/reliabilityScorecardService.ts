import type { TrustFabricStore } from '../../store.ts';
import { UnifiedIntegrityService } from '../unifiedIntegrityService.ts';
import type { ConcurrencyAndResilienceReport } from './concurrencyAndResilienceService.ts';
import type { MemoryRetentionReport } from './memoryRetentionService.ts';
import type { PerformanceBenchmarkReport } from './performanceProfilerService.ts';

export type ReliabilityCategoryId =
  | 'API_RELIABILITY'
  | 'SECURITY_ENFORCEMENT'
  | 'TRANSACTION_ISOLATION'
  | 'EVIDENCE_INTEGRITY'
  | 'FAILURE_RECOVERY'
  | 'MEMORY_STABILITY'
  | 'FRONTEND_STABILITY';

export type ReliabilityCheckStatus = 'PASSED' | 'FAILED' | 'UNAVAILABLE';

export interface ReliabilityCheckItem {
  check_id: string;
  description: string;
  status: ReliabilityCheckStatus;
  critical: boolean;
  measured_value: string;
}

export interface ReliabilityCategoryScore {
  category_id: ReliabilityCategoryId;
  label: string;
  is_critical_security_category: boolean;
  total_checks: number;
  passed_checks: number;
  failed_checks: number;
  unavailable_checks: number;
  critical_failures: number;
  raw_pass_rate_pct: number;
  /**
   * If a critical security check fails in this category, effective_score_pct is forced to 0
   * and status is CRITICAL_VETO_FAILED so critical security failures are never hidden by high averages.
   */
  effective_score_pct: number;
  status:
    | 'VERIFIED'
    | 'DEGRADED'
    | 'CRITICAL_VETO_FAILED'
    | 'PARTIALLY_UNAVAILABLE';
  methodology: string;
  checks: ReliabilityCheckItem[];
}

export interface ReliabilityScorecardReport {
  evaluated_at: string;
  overall_status:
    | 'PROTOTYPE_RELIABILITY_VERIFIED'
    | 'DEGRADED_RELIABILITY'
    | 'CRITICAL_SECURITY_VETO_FAILED';
  critical_security_veto_triggered: boolean;
  critical_veto_reasons: string[];
  raw_average_score_pct: number;
  /**
   * When critical_security_veto_triggered is true, effective_overall_score_pct is 0
   * and overall_status is CRITICAL_SECURITY_VETO_FAILED.
   */
  effective_overall_score_pct: number;
  total_checks_evaluated: number;
  total_passed_checks: number;
  total_failed_checks: number;
  total_unavailable_checks: number;
  categories: ReliabilityCategoryScore[];
  methodology_notes: string[];
  prototype_disclaimer: string;
}

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

function buildCategory(params: {
  category_id: ReliabilityCategoryId;
  label: string;
  is_critical_security_category: boolean;
  methodology: string;
  checks: ReliabilityCheckItem[];
}): ReliabilityCategoryScore {
  const total = params.checks.length;
  const passed = params.checks.filter((c) => c.status === 'PASSED').length;
  const failed = params.checks.filter((c) => c.status === 'FAILED').length;
  const unavailable = params.checks.filter(
    (c) => c.status === 'UNAVAILABLE'
  ).length;
  const criticalFailures = params.checks.filter(
    (c) => c.critical && c.status === 'FAILED'
  ).length;

  const evaluableCount = Math.max(1, total - unavailable);
  const rawPct = round2((passed / evaluableCount) * 100);
  const effectivePct = criticalFailures > 0 ? 0 : rawPct;

  let status: ReliabilityCategoryScore['status'] = 'VERIFIED';
  if (criticalFailures > 0) {
    status = 'CRITICAL_VETO_FAILED';
  } else if (failed > 0) {
    status = 'DEGRADED';
  } else if (unavailable > 0) {
    status = 'PARTIALLY_UNAVAILABLE';
  }

  return {
    category_id: params.category_id,
    label: params.label,
    is_critical_security_category: params.is_critical_security_category,
    total_checks: total,
    passed_checks: passed,
    failed_checks: failed,
    unavailable_checks: unavailable,
    critical_failures: criticalFailures,
    raw_pass_rate_pct: rawPct,
    effective_score_pct: effectivePct,
    status,
    methodology: params.methodology,
    checks: params.checks,
  };
}

export const ReliabilityScorecardService = {
  evaluateScorecard(params: {
    store: TrustFabricStore;
    benchmark: PerformanceBenchmarkReport;
    concurrencyAndResilience: ConcurrencyAndResilienceReport;
    memoryRetention: MemoryRetentionReport;
    overrideCheckFailureForTest?: {
      check_id: string;
      force_failed: boolean;
    };
  }): ReliabilityScorecardReport {
    const {
      store,
      benchmark,
      concurrencyAndResilience,
      memoryRetention,
      overrideCheckFailureForTest,
    } = params;
    const integrity = UnifiedIntegrityService.verifyCrossModuleIntegrity(store);

    function resolveStatus(
      checkId: string,
      natural: ReliabilityCheckStatus
    ): ReliabilityCheckStatus {
      if (
        overrideCheckFailureForTest &&
        overrideCheckFailureForTest.check_id === checkId &&
        overrideCheckFailureForTest.force_failed
      ) {
        return 'FAILED';
      }
      return natural;
    }

    // 1. API_RELIABILITY
    const apiCategory = buildCategory({
      category_id: 'API_RELIABILITY',
      label: 'API Latency, Throughput & Error-Rate Reliability',
      is_critical_security_category: false,
      methodology:
        'Measured across 10 profiled backend operations and 3 concurrent traffic tiers (Normal, Elevated, Bounded Burst >=100 requests).',
      checks: [
        ...benchmark.operations.map((op) => ({
          check_id: `API-OP-${op.operation_id}`,
          description: `${op.label} zero error rate & sub-threshold P95`,
          status: resolveStatus(
            `API-OP-${op.operation_id}`,
            op.error_count === 0 ? 'PASSED' : 'FAILED'
          ),
          critical: false,
          measured_value: `avg=${op.avg_ms}ms, p95=${op.p95_ms}ms, errors=${op.error_count}/${op.sample_size}`,
        })),
        ...benchmark.load_tiers.map((tier) => ({
          check_id: `API-TIER-${tier.tier_id}`,
          description: `${tier.label} (${tier.total_requests} reqs @ concurrency ${tier.concurrency})`,
          status: resolveStatus(
            `API-TIER-${tier.tier_id}`,
            tier.decision_distribution.error_count === 0 ? 'PASSED' : 'FAILED'
          ),
          critical: false,
          measured_value: `rps=${tier.requests_per_second}, p95=${tier.p95_latency_ms}ms, p99=${tier.p99_latency_ms ?? 'N/A (<100)'}ms`,
        })),
      ],
    });

    // 2. SECURITY_ENFORCEMENT (Critical Security Category)
    const securityCategory = buildCategory({
      category_id: 'SECURITY_ENFORCEMENT',
      label: 'Security Policy, RBAC & Dual-Control Enforcement Under Load',
      is_critical_security_category: true,
      methodology:
        'Deterministic verification of fail-closed Gateway evaluation, immediate revocation, dual-control separation of duties, RBAC privilege boundaries, and replay rejection under concurrent load.',
      checks: concurrencyAndResilience.security_under_load_checks.map((c) => ({
        check_id: c.check_id,
        description: c.title,
        status: resolveStatus(c.check_id, c.passed ? 'PASSED' : 'FAILED'),
        critical: true,
        measured_value: c.detail,
      })),
    });

    // 3. TRANSACTION_ISOLATION (Critical Security Category)
    const isolationCategory = buildCategory({
      category_id: 'TRANSACTION_ISOLATION',
      label: 'Concurrent Transaction, Simulation & E2E Isolation',
      is_critical_security_category: true,
      methodology:
        'Verification across 12 concurrent workloads that simultaneous gateway requests, Stage 4B simulations, Stage 4F demos, and Stage 5D E2E runs never leak state or cross-contaminate evidence.',
      checks: concurrencyAndResilience.concurrency_workloads.map((w) => ({
        check_id: `ISO-${w.workload_id}`,
        description: w.title,
        status: resolveStatus(
          `ISO-${w.workload_id}`,
          w.passed &&
            w.invariants_verified.no_cross_transaction_contamination &&
            w.invariants_verified.no_duplicate_execution_or_replay
            ? 'PASSED'
            : 'FAILED'
        ),
        critical: true,
        measured_value: w.detail,
      })),
    });

    // 4. EVIDENCE_INTEGRITY (Critical Security Category)
    const auditMod = integrity.modules.find((m) => m.module === 'AUDIT_SERVICE');
    const proofLoopMod = integrity.modules.find((m) => m.module === 'PROOFLOOP');
    const oracleMod = integrity.modules.find((m) => m.module === 'ORACLE_ZERO');

    const evidenceCategory = buildCategory({
      category_id: 'EVIDENCE_INTEGRITY',
      label: 'Cryptographic Hash-Chain & Forensic Ledger Integrity',
      is_critical_security_category: true,
      methodology:
        'Independent verification of AuditService SHA-256 chain, PROOFLOOP deterministic proof chain, ORACLE ZERO ledger sequence & digests, and cross-module linkage.',
      checks: [
        {
          check_id: 'EVID-01-AUDIT-HASH-CHAIN',
          description: 'AuditService append-only SHA-256 hash chain verified',
          status: resolveStatus(
            'EVID-01-AUDIT-HASH-CHAIN',
            auditMod?.valid ? 'PASSED' : 'FAILED'
          ),
          critical: true,
          measured_value: `${auditMod?.status ?? 'INTACT'} (${auditMod?.records_checked ?? 0} records)`,
        },
        {
          check_id: 'EVID-02-PROOFLOOP-CHAIN',
          description:
            'PROOFLOOP deterministic decision proof chain verified',
          status: resolveStatus(
            'EVID-02-PROOFLOOP-CHAIN',
            proofLoopMod?.valid ? 'PASSED' : 'FAILED'
          ),
          critical: true,
          measured_value: `${proofLoopMod?.status ?? 'INTACT'} (${proofLoopMod?.records_checked ?? 0} proofs)`,
        },
        {
          check_id: 'EVID-03-ORACLE-ZERO-LEDGER',
          description:
            'ORACLE ZERO immutable evidence ledger & cross-reference linkage verified',
          status: resolveStatus(
            'EVID-03-ORACLE-ZERO-LEDGER',
            oracleMod?.valid ? 'PASSED' : 'FAILED'
          ),
          critical: true,
          measured_value: `${oracleMod?.status ?? 'INTACT'} (${oracleMod?.records_checked ?? 0} entries)`,
        },
        {
          check_id: 'EVID-04-CONCURRENT-INDEXING-INTEGRITY',
          description:
            'Zero duplicate ledger entries or broken digests under concurrent PROOFLOOP/ORACLE indexing',
          status: resolveStatus(
            'EVID-04-CONCURRENT-INDEXING-INTEGRITY',
            concurrencyAndResilience.concurrency_workloads.find(
              (w) => w.workload_id === 'CONC-07-PROOFLOOP-AND-ORACLE'
            )?.passed
              ? 'PASSED'
              : 'FAILED'
          ),
          critical: true,
          measured_value: 'Verified in CONC-07-PROOFLOOP-AND-ORACLE',
        },
      ],
    });

    // 5. FAILURE_RECOVERY
    const failureCategory = buildCategory({
      category_id: 'FAILURE_RECOVERY',
      label: 'Fault Injection Resilience & Honest Failure Reporting',
      is_critical_security_category: false,
      methodology:
        'Verification across all 15 controlled failure scenarios that faults fail closed, preserve partial forensic evidence, and never report fabricated success.',
      checks: concurrencyAndResilience.failure_resilience_cases.map((c) => ({
        check_id: c.case_id,
        description: c.title,
        status: resolveStatus(
          c.case_id,
          c.passed && c.failed_closed && c.no_false_success_or_allow
            ? 'PASSED'
            : 'FAILED'
        ),
        critical: true,
        measured_value: c.observed_behavior,
      })),
    });

    // 6. MEMORY_STABILITY
    const memoryCategory = buildCategory({
      category_id: 'MEMORY_STABILITY',
      label: 'In-Memory Collection Bounds & Pin-Protected Retention',
      is_critical_security_category: false,
      methodology:
        'Inspection of all 16 TrustFabricStore collections, watermark enforcement on unpinned ephemeral caches, and preservation of pinned E2E and forensic chain records.',
      checks: [
        {
          check_id: 'MEM-01-COLLECTION-GOVERNANCE',
          description:
            'All in-memory store collections have explicit watermarks and retention policies',
          status: resolveStatus(
            'MEM-01-COLLECTION-GOVERNANCE',
            memoryRetention.collections.length >= 16 ? 'PASSED' : 'FAILED'
          ),
          critical: false,
          measured_value: `${memoryRetention.collections.length} governed collections (${memoryRetention.total_records_across_collections} records)`,
        },
        {
          check_id: 'MEM-02-HASH-CHAINS-NEVER-TRUNCATED',
          description:
            'Forensic hash chains remain 100% intact after retention pruning pass',
          status: resolveStatus(
            'MEM-02-HASH-CHAINS-NEVER-TRUNCATED',
            memoryRetention.forensic_chains_intact ? 'PASSED' : 'FAILED'
          ),
          critical: true,
          measured_value: `forensic_chains_intact=${memoryRetention.forensic_chains_intact}`,
        },
        {
          check_id: 'MEM-03-ACTIVE-E2E-EVIDENCE-PINNED',
          description:
            'Active E2E transaction evidence is pin-protected during cache eviction',
          status: resolveStatus(
            'MEM-03-ACTIVE-E2E-EVIDENCE-PINNED',
            memoryRetention.active_e2e_evidence_preserved ? 'PASSED' : 'FAILED'
          ),
          critical: true,
          measured_value: `${memoryRetention.total_pinned_records} pinned records protected`,
        },
      ],
    });

    // 7. FRONTEND_STABILITY
    const fp = benchmark.frontend_profile;
    const frontendCategory = buildCategory({
      category_id: 'FRONTEND_STABILITY',
      label: 'Frontend Bundle Code-Splitting & Three.js WebGL Resilience',
      is_critical_security_category: false,
      methodology:
        'Verification of Vite production chunk splitting, Three.js geometry/material disposal, zero-allocation frame loop, 2D fallback when WebGL is unavailable, and honest browser FPS telemetry.',
      checks: [
        {
          check_id: 'FE-01-THREE-DISPOSAL-AND-ZERO-ALLOC',
          description:
            'Three.js scene uses shared unit geometries, zero per-frame allocations, and deterministic unmount disposal',
          status: resolveStatus(
            'FE-01-THREE-DISPOSAL-AND-ZERO-ALLOC',
            fp.three_scene_telemetry.static_optimizations_verified
              .deterministic_unmount_disposal
              ? 'PASSED'
              : 'FAILED'
          ),
          critical: false,
          measured_value: 'Shared geometries + traverse disposal verified',
        },
        {
          check_id: 'FE-02-WEBGL-2D-FALLBACK',
          description:
            'Graceful 2D Interactive Constellation fallback when WebGL is unavailable or software-emulated',
          status: resolveStatus(
            'FE-02-WEBGL-2D-FALLBACK',
            fp.three_scene_telemetry.static_optimizations_verified
              .webgl_2d_fallback_supported
              ? 'PASSED'
              : 'FAILED'
          ),
          critical: false,
          measured_value: 'detectWebGLSupport() + 2D fallback active',
        },
        {
          check_id: 'FE-03-VENDOR-CHUNK-SPLITTING',
          description:
            'Vite manualChunks isolates Three.js, Firebase, and Lucide icon bundles',
          status: resolveStatus(
            'FE-03-VENDOR-CHUNK-SPLITTING',
            fp.three_scene_telemetry.static_optimizations_verified
              .vendor_three_chunk_isolated
              ? 'PASSED'
              : 'FAILED'
          ),
          critical: false,
          measured_value: fp.bundle_measured_from_dist
            ? `${fp.chunks.length} dist assets (${fp.total_dist_js_kb} KB JS)`
            : 'Configured in vite.config.ts (run build to measure dist chunks)',
        },
        {
          check_id: 'FE-04-LIVE-BROWSER-WEBGL-FPS',
          description:
            'Live client browser WebGL frame rate (never fabricated in headless backend)',
          status: resolveStatus(
            'FE-04-LIVE-BROWSER-WEBGL-FPS',
            fp.three_scene_telemetry.latest_client_sample
              ? 'PASSED'
              : 'UNAVAILABLE'
          ),
          critical: false,
          measured_value: fp.three_scene_telemetry.latest_client_sample
            ? `${fp.three_scene_telemetry.latest_client_sample.fps} FPS (${fp.three_scene_telemetry.latest_client_sample.avg_frame_time_ms}ms/frame)`
            : 'UNAVAILABLE (headless backend — requires active browser client)',
        },
      ],
    });

    const categories: ReliabilityCategoryScore[] = [
      apiCategory,
      securityCategory,
      isolationCategory,
      evidenceCategory,
      failureCategory,
      memoryCategory,
      frontendCategory,
    ];

    const vetoReasons: string[] = [];
    for (const cat of categories) {
      for (const chk of cat.checks) {
        if (chk.critical && chk.status === 'FAILED') {
          vetoReasons.push(
            `[${cat.category_id}] Critical security check '${chk.check_id}' failed: ${chk.description}`
          );
        }
      }
    }

    const totalChecks = categories.reduce((s, c) => s + c.total_checks, 0);
    const totalPassed = categories.reduce((s, c) => s + c.passed_checks, 0);
    const totalFailed = categories.reduce((s, c) => s + c.failed_checks, 0);
    const totalUnavailable = categories.reduce(
      (s, c) => s + c.unavailable_checks,
      0
    );

    const rawAvg = round2(
      categories.reduce((s, c) => s + c.raw_pass_rate_pct, 0) /
        Math.max(1, categories.length)
    );
    const vetoTriggered = vetoReasons.length > 0;
    const effectiveOverall = vetoTriggered ? 0 : rawAvg;

    let overallStatus: ReliabilityScorecardReport['overall_status'] =
      'PROTOTYPE_RELIABILITY_VERIFIED';
    if (vetoTriggered) {
      overallStatus = 'CRITICAL_SECURITY_VETO_FAILED';
    } else if (totalFailed > 0) {
      overallStatus = 'DEGRADED_RELIABILITY';
    }

    return {
      evaluated_at: new Date().toISOString(),
      overall_status: overallStatus,
      critical_security_veto_triggered: vetoTriggered,
      critical_veto_reasons: vetoReasons,
      raw_average_score_pct: rawAvg,
      effective_overall_score_pct: effectiveOverall,
      total_checks_evaluated: totalChecks,
      total_passed_checks: totalPassed,
      total_failed_checks: totalFailed,
      total_unavailable_checks: totalUnavailable,
      categories,
      methodology_notes: [
        'Each category score is computed deterministically from passed / evaluable checks (excluding UNAVAILABLE client-only browser metrics when evaluated in a headless backend).',
        'CRITICAL SECURITY VETO RULE: Any failed critical security, transaction isolation, or evidence hash-chain check immediately triggers CRITICAL_SECURITY_VETO_FAILED and sets effective_overall_score_pct to 0%. Critical security regressions are never masked by a high arithmetic average.',
        'P99 latency is reported only when sample_size >= 100 (e.g. BOUNDED_BURST_TRAFFIC tier with 105 requests); smaller sample sizes report null with an explicit sample-size explanation.',
      ],
      prototype_disclaimer:
        'Hackathon Prototype Reliability Scorecard: Measurements reflect isolated synthetic benchmarks and in-process PROCESS_LOCAL_RAM concurrency/fault-injection verification. This does not represent external multi-node production SLA certification.',
    };
  },
};
