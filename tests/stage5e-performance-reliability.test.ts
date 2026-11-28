import { describe, expect, it } from 'vitest';
import request from 'supertest';
import { createSecurityApiApp } from '../server/app.ts';
import { getConfig } from '../server/config.ts';
import { MemoryRetentionService } from '../server/services/reliability/memoryRetentionService.ts';
import { PerformanceProfilerService } from '../server/services/reliability/performanceProfilerService.ts';
import { ConcurrencyAndResilienceService } from '../server/services/reliability/concurrencyAndResilienceService.ts';
import { ReliabilityScorecardService } from '../server/services/reliability/reliabilityScorecardService.ts';
import { AuditService } from '../server/services/auditService.ts';
import { ProofLoopIntegrityService } from '../server/services/proofloop/proofLoopIntegrityService.ts';
import { OracleIntegrityService } from '../server/services/oracle/oracleIntegrityService.ts';
import { OracleZeroService } from '../server/services/oracle/oracleZeroService.ts';
import { TrustFabricStore } from '../server/store.ts';
import { seedDemoData } from '../server/seed.ts';

function createFreshStore(): TrustFabricStore {
  const s = new TrustFabricStore();
  seedDemoData(s);
  const firstAudit = s.auditRecords[0];
  if (firstAudit) {
    OracleZeroService.indexEvidenceSync(s, {
      evidence_type: 'AUDIT_RECORD',
      source_module: 'ORACLE_ZERO',
      source_record_id: firstAudit.id,
      source_digest: firstAudit.sha256_hash,
      audit_record_id: firstAudit.id,
      summary: 'Initial audit ledger evidence',
      is_synthetic_demo: true,
      actor_reference: 'System-Init',
    });
  }
  return s;
}

describe('STAGE 5E — Performance, Concurrency, Reliability & Resilience Engineering', () => {
  it('Part 1 & Part 3: executes baseline performance profiling across all 10 operations and 3 load tiers with honest P99 reporting', async () => {
    const report = await PerformanceProfilerService.runBenchmarkSuite({
      sampleScale: 'FAST',
      provenance: 'CURRENT_SYNTHETIC_BENCHMARK_RUN',
    });

    expect(report.benchmark_id).toMatch(/^BMK-5E-/);
    expect(report.provenance).toBe('CURRENT_SYNTHETIC_BENCHMARK_RUN');
    expect(report.operations.length).toBe(10);

    for (const op of report.operations) {
      expect(op.sample_size).toBeGreaterThanOrEqual(2);
      expect(op.avg_ms).toBeGreaterThanOrEqual(0);
      expect(op.p95_ms).toBeGreaterThanOrEqual(op.median_ms);
      expect(op.error_count).toBe(0);
      // Sample size < 100 must report null P99 with an explicit statistical honesty note
      if (op.sample_size < 100) {
        expect(op.p99_ms).toBeNull();
        expect(op.p99_note).toContain('P99 omitted');
      }
    }

    expect(report.load_tiers.length).toBe(3);
    const normalTier = report.load_tiers.find((t) => t.tier_id === 'NORMAL_TRAFFIC')!;
    const elevatedTier = report.load_tiers.find((t) => t.tier_id === 'ELEVATED_CONCURRENT_TRAFFIC')!;
    const burstTier = report.load_tiers.find((t) => t.tier_id === 'BOUNDED_BURST_TRAFFIC')!;

    expect(normalTier.error_rate_pct).toBe(0);
    expect(elevatedTier.error_rate_pct).toBe(0);
    expect(burstTier.error_rate_pct).toBe(0);
    expect(burstTier.total_requests).toBeGreaterThanOrEqual(100);
    expect(burstTier.p99_latency_ms).not.toBeNull();
  }, 15_000);

  it('Part 2, Part 4 & Part 7: executes all 12 concurrency workloads, 15 failure resilience tests, and 6 security-under-load gates with zero regressions', async () => {
    const report = await ConcurrencyAndResilienceService.runFullSuite();

    for (const cTest of report.concurrency_workloads) {
      expect(cTest.passed, `Workload ${cTest.workload_id} failed: ${cTest.detail}`).toBe(true);
      expect(cTest.unexpected_errors).toBe(0);
      expect(cTest.invariants_verified.no_cross_transaction_contamination).toBe(true);
      expect(cTest.invariants_verified.no_duplicate_execution_or_replay).toBe(true);
      expect(cTest.invariants_verified.hash_chains_intact).toBe(true);
      expect(cTest.invariants_verified.deterministic_verdicts).toBe(true);
    }

    expect(report.concurrency_summary.total_workloads).toBe(12);
    expect(report.concurrency_summary.failed_workloads).toBe(0);
    expect(report.concurrency_summary.passed_workloads).toBe(12);
    expect(report.concurrency_summary.all_passed).toBe(true);

    for (const rTest of report.failure_resilience_cases) {
      expect(rTest.passed, `Resilience case ${rTest.case_id} failed: ${rTest.observed_behavior}`).toBe(true);
      expect(rTest.failed_closed).toBe(true);
      expect(rTest.no_false_success_or_allow).toBe(true);
    }

    expect(report.resilience_summary.total_cases).toBe(15);
    expect(report.resilience_summary.failed_cases).toBe(0);
    expect(report.resilience_summary.passed_cases).toBe(15);
    expect(report.resilience_summary.all_passed).toBe(true);

    expect(report.security_under_load_summary.critical_failures).toBe(0);
    expect(report.security_under_load_summary.zero_deny_to_allow_regressions).toBe(true);
    expect(report.security_under_load_checks.every((c) => c.passed)).toBe(true);
  }, 30000);

  it('Part 5: enforces bounded memory retention while protecting active E2E evidence and preserving all 3 cryptographic hash chains', () => {
    const store = createFreshStore();

    // Populate 320 synthetic intelligence analyses (> 150 hard limit)
    for (let i = 0; i < 320; i++) {
      store.intelligenceAnalyses.push({
        analysis_id: `IA-MEM-${i}`,
        created_at: new Date().toISOString(),
        created_by: 'mem-test',
        scope: {
          agent_id: null,
          request_id: null,
          window_minutes: 60,
          include_synthetic: true,
        },
        decision_authority: 'DETERMINISTIC_ENGINE',
        events_analyzed: 1,
        modules_connected: ['DELEGATE_ZERO'],
        module_event_counts: {
          DELEGATE_ZERO: 1,
          DATASHADOW: 0,
          PHANTOMNET: 0,
          PROOFLOOP: 0,
          ORACLE_ZERO: 0,
        },
        contextual_risk: {
          score: 10,
          level: 'LOW',
          confidence: 0.9,
          primary_driver: 'test',
          factors: [],
        },
        unusual_patterns: [],
        correlated_clusters: [],
        suspicion_explanation: {
          summary: 'test',
          primary_anomaly: 'test',
          behavioral_drift: false,
          rule_violations: [],
          recommended_containment: [],
        },
        recommended_responses: [],
        ai_advisory: {
          decision_authority: 'AI_ADVISORY_NON_BINDING',
          can_override_deterministic_decision: false,
          status: 'NOT_REQUESTED',
          model: null,
          generated_at: null,
          advisory: null,
          error_detail: null,
          separation_notice: 'Synthetic notice',
        },
        evidence_traceability: {
          analysis_digest: '0'.repeat(64),
          audit_record_id: 'AUD-1',
          audit_sha256: '0'.repeat(64),
          oracle_evidence_id: 'EV-1',
          oracle_ledger_entry_id: null,
        },
      } as any);
    }

    const auditLenBefore = store.auditRecords.length;
    const proofLenBefore = store.proofLoopRecords.length;
    const oracleLenBefore = store.oracleLedger.length;

    const retentionReport = MemoryRetentionService.enforceSafeRetention(store);
    expect(retentionReport.total_pruned_records).toBeGreaterThan(150);
    expect(store.intelligenceAnalyses.length).toBeLessThanOrEqual(150);
    expect(retentionReport.forensic_chains_intact).toBe(true);

    // Hash-chained forensic ledgers must never be truncated
    expect(store.auditRecords.length).toBe(auditLenBefore);
    expect(store.proofLoopRecords.length).toBe(proofLenBefore);
    expect(store.oracleLedger.length).toBe(oracleLenBefore);
    expect(AuditService.verifyAuditChain(store).valid).toBe(true);
    expect(ProofLoopIntegrityService.verifyChain(store).valid).toBe(true);
    expect(OracleIntegrityService.verifyFullLedger(store).valid).toBe(true);
  });

  it('Part 8: enforces the Critical Security Veto Rule on the Reliability Scorecard so a critical security failure zeroes the effective score', async () => {
    const store = createFreshStore();
    const benchmark = await PerformanceProfilerService.getHistoricalBaseline();
    const concurrencyAndResilience = await ConcurrencyAndResilienceService.getLatestOrRunSuite();
    const memoryRetention = MemoryRetentionService.inspectStoreMemory(store);

    const healthyCard = ReliabilityScorecardService.evaluateScorecard({
      store,
      benchmark,
      concurrencyAndResilience,
      memoryRetention,
    });
    expect(healthyCard.critical_security_veto_triggered).toBe(false);
    expect(healthyCard.effective_overall_score_pct).toBeGreaterThanOrEqual(90);

    // Simulate a critical security failure in a synthetic report
    const tamperedResilience = structuredClone(concurrencyAndResilience);
    tamperedResilience.security_under_load_summary.critical_failures = 1;
    tamperedResilience.security_under_load_summary.zero_deny_to_allow_regressions = false;
    tamperedResilience.security_under_load_checks[0].passed = false;

    const vetoedCard = ReliabilityScorecardService.evaluateScorecard({
      store,
      benchmark,
      concurrencyAndResilience: tamperedResilience,
      memoryRetention,
    });
    expect(vetoedCard.critical_security_veto_triggered).toBe(true);
    expect(vetoedCard.effective_overall_score_pct).toBe(0);
    expect(vetoedCard.overall_status).toBe('CRITICAL_SECURITY_VETO_FAILED');
  });

  it('Part 9 & API Routes: serves RBAC-protected /api/v1/reliability endpoints and separates baseline, synthetic run, and live runtime telemetry', async () => {
    const { app } = createSecurityApiApp({ seed: true });
    const adminKey = getConfig().adminKey;

    // Unauthenticated call must fail closed (401)
    const unauthRes = await request(app).get('/api/v1/reliability/overview');
    expect(unauthRes.status).toBe(401);

    // Authenticated overview call
    const overviewRes = await request(app)
      .get('/api/v1/reliability/overview')
      .set('X-Admin-Key', adminKey);
    expect(overviewRes.status).toBe(200);
    expect(overviewRes.body.historical_baseline_benchmark).toBeDefined();
    expect(overviewRes.body.historical_baseline_benchmark.provenance).toBe(
      'HISTORICAL_BASELINE_BENCHMARK'
    );
    expect(overviewRes.body.scorecard).toBeDefined();
    expect(overviewRes.body.memory_retention).toBeDefined();
    expect(overviewRes.body.memory_retention.forensic_chains_intact).toBe(true);

    // Post client WebGL telemetry
    const clientTelRes = await request(app)
      .post('/api/v1/reliability/client-telemetry')
      .set('X-Admin-Key', adminKey)
      .send({
        fps: 59.8,
        avg_frame_time_ms: 16.72,
        geometries_count: 42,
        textures_count: 4,
        draw_calls: 68,
        webgl_supported: true,
        is_software_gl: false,
      });
    expect(clientTelRes.status).toBe(200);
    expect(clientTelRes.body.recorded).toBe(true);
  }, 30000);
});
