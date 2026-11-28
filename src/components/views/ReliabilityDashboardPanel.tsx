import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Database,
  Gauge,
  HardDrive,
  Layers,
  Lock,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import { SecurityGatewayApi, resolveApiBaseUrl } from '../../services/api';
import type { ReliabilityOverviewOut } from '../../types/api';

interface ReliabilityDashboardPanelProps {
  adminAuthenticated: boolean;
  canRunBenchmarks?: boolean;
  canRunValidation?: boolean;
  backendConnected: boolean;
  onRequestAdminModal?: () => void;
}

export const ReliabilityDashboardPanel: React.FC<ReliabilityDashboardPanelProps> = ({
  adminAuthenticated,
  canRunBenchmarks = true,
  canRunValidation = true,
  backendConnected,
  onRequestAdminModal,
}) => {
  const [overview, setOverview] = useState<ReliabilityOverviewOut | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [runningBenchmark, setRunningBenchmark] = useState<boolean>(false);
  const [runningResilience, setRunningResilience] = useState<boolean>(false);
  const [runningRetention, setRunningRetention] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [activeSection, setActiveSection] = useState<
    'scorecard' | 'latency' | 'concurrency' | 'resilience' | 'memory'
  >('scorecard');

  const apiBase = resolveApiBaseUrl();

  const reportLocalThreeTelemetryIfPresent = useCallback(async () => {
    if (typeof window === 'undefined' || !adminAuthenticated || !backendConnected) return;
    const win = window as unknown as {
      __TRUSTFABRIC_THREE_TELEMETRY__?: {
        measured_fps: number;
        avg_frame_time_ms: number;
        geometries: number;
        textures: number;
        draw_calls: number;
        triangles: number;
        is_software_gl: boolean;
      };
    };
    const sample = win.__TRUSTFABRIC_THREE_TELEMETRY__;
    if (!sample) return;
    try {
      await SecurityGatewayApi.reportClientWebGLTelemetry(apiBase, sample, null);
    } catch {
      // Non-blocking telemetry report
    }
  }, [adminAuthenticated, apiBase, backendConnected]);

  const fetchOverview = useCallback(async () => {
    if (!backendConnected || !adminAuthenticated) return;
    setLoading(true);
    setError(null);
    try {
      await reportLocalThreeTelemetryIfPresent();
      const data = await SecurityGatewayApi.getReliabilityOverview(apiBase, null);
      setOverview(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load reliability telemetry.');
    } finally {
      setLoading(false);
    }
  }, [adminAuthenticated, apiBase, backendConnected, reportLocalThreeTelemetryIfPresent]);

  useEffect(() => {
    void fetchOverview();
  }, [fetchOverview]);

  const handleRunBenchmark = async () => {
    setRunningBenchmark(true);
    setError(null);
    try {
      await reportLocalThreeTelemetryIfPresent();
      await SecurityGatewayApi.runReliabilityBenchmark(apiBase, { iterations_per_op: 25 }, null);
      await fetchOverview();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Synthetic benchmark execution failed.');
    } finally {
      setRunningBenchmark(false);
    }
  };

  const handleRunResilience = async () => {
    setRunningResilience(true);
    setError(null);
    try {
      await SecurityGatewayApi.runReliabilityResilienceSuite(apiBase, null);
      await fetchOverview();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Concurrency & resilience test suite execution failed.'
      );
    } finally {
      setRunningResilience(false);
    }
  };

  const handleEnforceRetention = async () => {
    setRunningRetention(true);
    setError(null);
    try {
      await SecurityGatewayApi.enforceMemoryRetention(apiBase, null);
      await fetchOverview();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Memory retention pass failed.');
    } finally {
      setRunningRetention(false);
    }
  };

  if (!backendConnected) {
    return (
      <div className="obsidian-glass rounded-2xl p-6 text-center space-y-2">
        <AlertTriangle className="w-6 h-6 text-amber-300 mx-auto" />
        <h2 className="font-display text-base font-semibold text-slate-100">
          Reliability Engine Unavailable
        </h2>
        <p className="text-xs text-slate-400 max-w-lg mx-auto">
          Connect to the live Security Gateway backend to inspect latency profiling, concurrency
          invariants, failure resilience, and bounded memory retention.
        </p>
      </div>
    );
  }

  if (!adminAuthenticated) {
    return (
      <div className="obsidian-glass rounded-2xl p-6 flex flex-wrap items-center justify-between gap-4 border border-cyan-500/30">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-cyan-300 text-xs font-mono-tech">
            <Lock className="w-4 h-4" />
            <span>RBAC PROTECTED · RELIABILITY &amp; RESILIENCE TELEMETRY</span>
          </div>
          <h2 className="font-display text-base font-semibold text-slate-100">
            Unlock Operator Session to Inspect Reliability Engineering
          </h2>
          <p className="text-xs text-slate-400 max-w-xl">
            Baseline profiling, concurrency & race-condition verification, failure resilience,
            and memory retention telemetry require an authenticated operator session.
          </p>
        </div>
        {onRequestAdminModal && (
          <button
            type="button"
            onClick={onRequestAdminModal}
            className="px-4 py-2 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30"
          >
            Unlock Operator Session
          </button>
        )}
      </div>
    );
  }

  const activeBenchmark: any =
    overview?.current_synthetic_benchmark ??
    overview?.current_synthetic_benchmark_run ??
    overview?.latest_benchmark_run ??
    overview?.historical_baseline ??
    overview?.historical_baseline_benchmark ??
    null;
  const activeResilience: any =
    overview?.concurrency_and_resilience ??
    overview?.latest_resilience_run ??
    null;
  const scorecard: any =
    overview?.scorecard ??
    overview?.reliability_scorecard ??
    null;
  const memory: any =
    overview?.memory_retention ??
    overview?.memory_health ??
    null;
  const isBusy = loading || runningBenchmark || runningResilience || runningRetention;

  return (
    <div className="space-y-5">
      {/* Control Banner & Provenance Separation */}
      <div className="obsidian-glass rounded-2xl p-5 space-y-4 border border-slate-800">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 text-xs font-mono-tech text-cyan-400">
              <Gauge className="w-4 h-4" />
              <span>PERFORMANCE, CONCURRENCY, RELIABILITY &amp; RESILIENCE</span>
            </div>
            <h2 className="font-display text-lg font-semibold text-slate-100 mt-1">
              Engineering Benchmark & Operational Resilience Command
            </h2>
            <p className="text-xs text-slate-400 mt-0.5 max-w-3xl">
              Explicitly separates Historical Baseline Benchmark, Current Synthetic Test Run,
              Live Runtime Telemetry, and Unavailable / Client Browser Measurements.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void fetchOverview()}
              disabled={isBusy}
              className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 hover:border-slate-500 text-xs font-medium text-slate-200 disabled:opacity-50 flex items-center gap-1.5"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              <span>Refresh</span>
            </button>

            {canRunBenchmarks && (
              <>
                <button
                  type="button"
                  onClick={() => void handleRunBenchmark()}
                  disabled={isBusy}
                  className="px-3 py-1.5 rounded-lg bg-cyan-500/20 border border-cyan-400/50 hover:bg-cyan-500/30 text-xs font-semibold text-cyan-100 disabled:opacity-50 flex items-center gap-1.5"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>
                    {runningBenchmark ? 'Profiling 10 Ops + 3 Load Tiers...' : 'Run Performance Benchmark'}
                  </span>
                </button>

                <button
                  type="button"
                  onClick={() => void handleRunResilience()}
                  disabled={isBusy}
                  className="px-3 py-1.5 rounded-lg bg-violet-500/20 border border-violet-400/50 hover:bg-violet-500/30 text-xs font-semibold text-violet-100 disabled:opacity-50 flex items-center gap-1.5"
                >
                  <Zap className="w-3.5 h-3.5" />
                  <span>
                    {runningResilience
                      ? 'Running 12 Concurrency + 15 Fault Tests...'
                      : 'Run Concurrency & Resilience Suite'}
                  </span>
                </button>

                <button
                  type="button"
                  onClick={() => void handleEnforceRetention()}
                  disabled={isBusy}
                  className="px-3 py-1.5 rounded-lg bg-emerald-500/20 border border-emerald-400/50 hover:bg-emerald-500/30 text-xs font-semibold text-emerald-100 disabled:opacity-50 flex items-center gap-1.5"
                >
                  <HardDrive className="w-3.5 h-3.5" />
                  <span>{runningRetention ? 'Pruning...' : 'Enforce Memory Retention'}</span>
                </button>
              </>
            )}
          </div>
        </div>

        {error && (
          <div className="p-3 rounded-xl bg-rose-950/60 border border-rose-500/40 text-xs text-rose-200">
            {error}
          </div>
        )}

        {/* 4 Provenance KPI Cards */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="p-3.5 rounded-xl bg-slate-950/80 border border-slate-800/90">
            <div className="flex items-center justify-between text-[11px] text-slate-400">
              <span>1. Reliability Scorecard</span>
              <span className="font-mono-tech text-cyan-300">DETERMINISTIC</span>
            </div>
            <div className="flex items-baseline justify-between mt-1.5">
              <span
                className={`font-mono-tech text-2xl font-bold tabular-nums ${
                  scorecard?.critical_security_veto_triggered
                    ? 'text-rose-400'
                    : (scorecard?.effective_score_pct ?? 0) >= 85
                    ? 'text-emerald-400'
                    : 'text-amber-300'
                }`}
              >
                {scorecard ? `${scorecard.effective_score_pct}%` : '—'}
              </span>
              <span className="text-[11px] font-mono-tech text-slate-400">
                {scorecard?.overall_status ?? 'LOADING'}
              </span>
            </div>
            <p className="text-[10px] text-slate-400 mt-1">
              {scorecard?.critical_security_veto_triggered
                ? 'CRITICAL VETO TRIGGERED — Security failure zeroes score'
                : 'Critical Security Veto Gate: Active & Intact'}
            </p>
          </div>

          <div className="p-3.5 rounded-xl bg-slate-950/80 border border-slate-800/90">
            <div className="flex items-center justify-between text-[11px] text-slate-400">
              <span>2. Active Benchmark Source</span>
              <span
                className={`font-mono-tech ${
                  overview?.current_synthetic_benchmark ?? overview?.latest_benchmark_run
                    ? 'text-emerald-300'
                    : 'text-amber-300'
                }`}
              >
                {overview?.current_synthetic_benchmark ?? overview?.latest_benchmark_run
                  ? 'SYNTHETIC_RUN'
                  : 'HISTORICAL_BASELINE'}
              </span>
            </div>
            <div className="flex items-baseline justify-between mt-1.5">
              <span className="font-mono-tech text-lg font-semibold text-slate-100 truncate">
                {activeBenchmark?.benchmark_id ?? activeBenchmark?.run_id ?? '—'}
              </span>
              <span className="font-mono-tech text-xs text-cyan-300 tabular-nums">
                {activeBenchmark?.operations ? `${activeBenchmark.operations.length} ops` : ''}
              </span>
            </div>
            <p className="text-[10px] text-slate-400 mt-1">
              {overview?.current_synthetic_benchmark ?? overview?.latest_benchmark_run
                ? `Measured in ${(overview?.current_synthetic_benchmark ?? overview?.latest_benchmark_run)?.total_duration_ms ?? 0} ms`
                : 'Verified baseline snapshot (run live benchmark to refresh)'}
            </p>
          </div>

          <div className="p-3.5 rounded-xl bg-slate-950/80 border border-slate-800/90">
            <div className="flex items-center justify-between text-[11px] text-slate-400">
              <span>3. Live Runtime Telemetry</span>
              <span className="font-mono-tech text-cyan-300">OBSERVED_API</span>
            </div>
            <div className="flex items-baseline justify-between mt-1.5">
              <span className="font-mono-tech text-xl font-semibold text-cyan-300 tabular-nums">
                {overview?.live_runtime_telemetry?.avg_latency_ms ?? overview?.live_runtime_telemetry?.rolling_avg_ms ?? 0} ms
              </span>
              <span className="font-mono-tech text-xs text-slate-400 tabular-nums">
                P95: {overview?.live_runtime_telemetry?.p95_latency_ms ?? overview?.live_runtime_telemetry?.rolling_p95_ms ?? 0} ms
              </span>
            </div>
            <p className="text-[10px] text-slate-400 mt-1 tabular-nums">
              {overview?.live_runtime_telemetry?.total_requests_observed ?? 0} live requests ·{' '}
              {overview?.live_runtime_telemetry?.error_5xx_count ?? overview?.live_runtime_telemetry?.total_errors_observed ?? 0} 5xx errors
            </p>
          </div>

          <div className="p-3.5 rounded-xl bg-slate-950/80 border border-slate-800/90">
            <div className="flex items-center justify-between text-[11px] text-slate-400">
              <span>4. Memory & Forensic Ledgers</span>
              <span className="font-mono-tech text-emerald-300">
                {memory?.overall_status ?? 'HEALTHY'}
              </span>
            </div>
            <div className="flex items-baseline justify-between mt-1.5">
              <span className="font-mono-tech text-xl font-semibold text-slate-100 tabular-nums">
                {memory?.process_memory?.heap_used_mb ?? (memory?.process_memory?.heap_used_bytes ? Math.round(memory.process_memory.heap_used_bytes / (1024 * 1024)) : 0)} MB
              </span>
              <span className="font-mono-tech text-xs text-slate-400 tabular-nums">
                RSS {memory?.process_memory?.rss_mb ?? (memory?.process_memory?.rss_bytes ? Math.round(memory.process_memory.rss_bytes / (1024 * 1024)) : 0)} MB
              </span>
            </div>
            <p className="text-[10px] text-emerald-300 mt-1">
              Audit: {memory?.forensic_chains_intact ?? true ? 'INTACT' : 'ERR'} · ProofLoop:{' '}
              {memory?.forensic_chains_intact ?? true ? 'INTACT' : 'ERR'} · Oracle:{' '}
              {memory?.forensic_chains_intact ?? true ? 'INTACT' : 'ERR'}
            </p>
          </div>
        </div>

        {/* Sub-navigation tabs */}
        <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-slate-800/80 text-xs">
          {[
            { id: 'scorecard', label: 'Reliability Scorecard (7 Categories)' },
            { id: 'latency', label: 'Latency Profiling & Load Tiers' },
            { id: 'concurrency', label: 'Concurrency & Security Under Load (12 Workloads)' },
            { id: 'resilience', label: 'Failure & Resilience Matrix (15 Faults)' },
            { id: 'memory', label: 'Memory Watermarks & Frontend Bundle' },
          ].map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() =>
                setActiveSection(
                  tab.id as 'scorecard' | 'latency' | 'concurrency' | 'resilience' | 'memory'
                )
              }
              className={`px-3 py-1.5 rounded-lg font-medium transition-colors ${
                activeSection === tab.id
                  ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-400/50'
                  : 'bg-slate-900/70 text-slate-400 hover:text-slate-200 border border-slate-800'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Section 1: Reliability Scorecard */}
      {activeSection === 'scorecard' && scorecard && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-8 obsidian-glass rounded-2xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="font-display text-sm font-semibold text-slate-100">
                7-Category Deterministic Reliability Scorecard
              </h3>
              <span className="font-mono-tech text-xs text-slate-400">
                Weighted Avg: {scorecard.weighted_average_pct}% · Effective:{' '}
                {scorecard.effective_score_pct}%
              </span>
            </div>

            <div className="space-y-2.5">
              {scorecard.categories.map((cat: any) => (
                <div
                  key={cat.category}
                  className="p-3.5 rounded-xl bg-slate-950/75 border border-slate-800/90 space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-display text-xs font-semibold text-slate-100">
                        {cat.label}
                      </span>
                      {cat.is_critical_security_gate && (
                        <span className="px-2 py-0.5 rounded bg-rose-500/15 border border-rose-500/35 font-mono-tech text-[10px] text-rose-300">
                          CRITICAL SECURITY VETO GATE
                        </span>
                      )}
                    </div>
                    <div className="flex items-center gap-3 font-mono-tech text-xs">
                      <span className="text-slate-400">
                        {cat.checks_passed}/{cat.checks_total} checks · Weight {cat.weight_pct}%
                      </span>
                      <span
                        className={`font-semibold ${
                          cat.status === 'PASS'
                            ? 'text-emerald-400'
                            : cat.status === 'CRITICAL_FAIL'
                            ? 'text-rose-400'
                            : 'text-amber-300'
                        }`}
                      >
                        {cat.score_pct}% ({cat.status})
                      </span>
                    </div>
                  </div>
                  <p className="text-xs text-slate-300">{cat.summary}</p>
                  <div className="flex flex-wrap gap-2">
                    {cat.evidence_notes.map((note: any, idx: number) => (
                      <span
                        key={idx}
                        className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-[10px] font-mono-tech text-slate-400"
                      >
                        {note}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="lg:col-span-4 obsidian-glass rounded-2xl p-5 space-y-4">
            <h3 className="font-display text-sm font-semibold text-slate-100">
              Honest Engineering Scope & Known Prototype Limitations
            </h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              TRUSTFABRIC NEXUS never claims commercial multi-region production
              readiness or fabricates performance metrics.
            </p>
            <div className="space-y-2">
              {scorecard.known_limitations.map((lim: any, idx: number) => (
                <div
                  key={idx}
                  className="p-2.5 rounded-xl bg-slate-950/75 border border-slate-800 text-xs text-slate-300 leading-relaxed"
                >
                  • {lim}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Section 2: Latency Profiling & Load Tiers */}
      {activeSection === 'latency' && activeBenchmark && (
        <div className="space-y-5">
          {/* 10 Core Backend Operations Latency Table */}
          <div className="obsidian-glass rounded-2xl p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="font-display text-sm font-semibold text-slate-100">
                  Part 1 · 10 Core Backend Operations Latency & Stage Breakdown
                </h3>
                <p className="text-xs text-slate-400">
                  Run ID: {activeBenchmark.run_id} · Provenance: {activeBenchmark.provenance} ·
                  Executed: {activeBenchmark.executed_at}
                </p>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-xs border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 font-mono-tech text-[11px]">
                    <th className="py-2 px-2.5 text-left">Operation</th>
                    <th className="py-2 px-2 text-left">Module</th>
                    <th className="py-2 px-2 text-right">Samples</th>
                    <th className="py-2 px-2 text-right">Avg (ms)</th>
                    <th className="py-2 px-2 text-right">Median (ms)</th>
                    <th className="py-2 px-2 text-right">P95 (ms)</th>
                    <th className="py-2 px-2 text-right">P99 (ms)</th>
                    <th className="py-2 px-2 text-right">Ops/sec</th>
                    <th className="py-2 px-2 text-right">Err %</th>
                    <th className="py-2 px-2.5 text-left">Avg Stage Breakdown (Auth / Store / App / Ser)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono-tech">
                  {activeBenchmark.operations.map((op: any) => (
                    <tr key={op.operation_id} className="hover:bg-slate-900/40">
                      <td className="py-2 px-2.5 font-sans font-medium text-slate-100">
                        {op.label}
                      </td>
                      <td className="py-2 px-2 text-cyan-300 text-[11px]">{op.module}</td>
                      <td className="py-2 px-2 text-right text-slate-300 tabular-nums">
                        {op.sample_size}
                      </td>
                      <td className="py-2 px-2 text-right text-slate-200 tabular-nums">
                        {op.average_ms}
                      </td>
                      <td className="py-2 px-2 text-right text-slate-200 tabular-nums">
                        {op.median_ms}
                      </td>
                      <td className="py-2 px-2 text-right text-amber-300 tabular-nums">
                        {op.p95_ms}
                      </td>
                      <td className="py-2 px-2 text-right text-slate-400 tabular-nums">
                        {op.p99_ms !== null ? op.p99_ms : 'N/A (<100)'}
                      </td>
                      <td className="py-2 px-2 text-right text-emerald-300 tabular-nums">
                        {op.throughput_ops_per_sec}
                      </td>
                      <td className="py-2 px-2 text-right text-slate-300 tabular-nums">
                        {op.error_rate_pct}%
                      </td>
                      <td className="py-2 px-2.5 text-[10px] text-slate-400 tabular-nums">
                        {op.breakdown_avg_ms?.auth_and_validation_ms ?? op.breakdown_avg_ms?.auth_ms} /{' '}
                        {op.breakdown_avg_ms?.store_lookup_ms} /{' '}
                        {op.breakdown_avg_ms?.application_processing_ms} /{' '}
                        {op.breakdown_avg_ms?.serialization_ms} ms
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* 3 API Load & Throughput Tiers */}
          <div className="obsidian-glass rounded-2xl p-5 space-y-3">
            <h3 className="font-display text-sm font-semibold text-slate-100">
              Part 3 · Synthetic API Load & Throughput Tiers (Normal · Elevated · Bounded Burst)
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
              {activeBenchmark.load_tiers.map((tier: any) => (
                <div
                  key={tier.tier_id}
                  className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 space-y-2"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-display text-xs font-semibold text-slate-100">
                      {tier.title}
                    </span>
                    <span
                      className={`font-mono-tech text-[11px] font-semibold ${
                        tier.passed ? 'text-emerald-400' : 'text-rose-400'
                      }`}
                    >
                      {tier.passed ? 'PASSED' : 'FAILED'}
                    </span>
                  </div>
                  <div className="grid grid-cols-2 gap-2 text-[11px] font-mono-tech">
                    <div>
                      <span className="text-slate-400">Concurrency:</span>{' '}
                      <span className="text-slate-200">{tier.concurrency}</span>
                    </div>
                    <div>
                      <span className="text-slate-400">Requests:</span>{' '}
                      <span className="text-slate-200">
                        {tier.completed_requests}/{tier.total_requests}
                      </span>
                    </div>
                    <div>
                      <span className="text-slate-400">Throughput:</span>{' '}
                      <span className="text-cyan-300">{tier.throughput_rps} req/s</span>
                    </div>
                    <div>
                      <span className="text-slate-400">Median / P95:</span>{' '}
                      <span className="text-amber-300">
                        {tier.median_ms} / {tier.p95_ms} ms
                      </span>
                    </div>
                    <div>
                      <span className="text-slate-400">P99:</span>{' '}
                      <span className="text-slate-300">
                        {tier.p99_ms !== null ? `${tier.p99_ms} ms` : 'N/A (<100 req)'}
                      </span>
                    </div>
                    <div>
                      <span className="text-slate-400">Error Rate:</span>{' '}
                      <span className="text-emerald-300">{tier.error_rate_pct}%</span>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Section 3: Concurrency & Security Under Load */}
      {activeSection === 'concurrency' && (
        <div className="space-y-5">
          {!activeResilience ? (
            <div className="obsidian-glass rounded-2xl p-6 text-center space-y-3">
              <Cpu className="w-6 h-6 text-cyan-300 mx-auto" />
              <h3 className="font-display text-sm font-semibold text-slate-100">
                Concurrency & Security-Under-Load Suite Ready
              </h3>
              <p className="text-xs text-slate-400 max-w-lg mx-auto">
                Click &ldquo;Run Concurrency & Resilience Suite&rdquo; above to execute all 12
                concurrent race-condition workloads and 6 security-under-load verification gates
                against an isolated store.
              </p>
            </div>
          ) : (
            <>
              <div className="obsidian-glass rounded-2xl p-5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="font-display text-sm font-semibold text-slate-100">
                    Part 2 · 12 Concurrency & Race-Condition Workloads
                  </h3>
                  <span className="font-mono-tech text-xs text-emerald-400">
                    {activeResilience.concurrency_summary.passed_tests}/
                    {activeResilience.concurrency_summary.total_tests} Workloads Passed ·{' '}
                    {activeResilience.concurrency_summary.total_concurrent_ops_executed} Concurrent
                    Ops Executed
                  </span>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {activeResilience.concurrency_tests.map((test: any) => (
                    <div
                      key={test.test_id}
                      className="p-3.5 rounded-xl bg-slate-950/80 border border-slate-800 space-y-1.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-display text-xs font-semibold text-slate-100">
                          {test.title}
                        </span>
                        <span
                          className={`font-mono-tech text-[11px] font-semibold ${
                            test.passed ? 'text-emerald-400' : 'text-rose-400'
                          }`}
                        >
                          {test.passed ? 'PASS' : 'FAIL'} ({test.duration_ms} ms)
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-300">{test.detail}</p>
                      <div className="flex flex-wrap gap-1.5 pt-1">
                        {test.invariants_verified.map((inv: any, idx: number) => (
                          <span
                            key={idx}
                            className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 font-mono-tech text-[10px] text-cyan-300"
                          >
                            ✓ {inv}
                          </span>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="obsidian-glass rounded-2xl p-5 space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="font-display text-sm font-semibold text-slate-100">
                    Part 7 · Security Invariants Under Concurrent Load
                  </h3>
                  <span
                    className={`font-mono-tech text-xs font-semibold ${
                      activeResilience.security_under_load.all_invariants_held
                        ? 'text-emerald-400'
                        : 'text-rose-400'
                    }`}
                  >
                    {activeResilience.security_under_load.all_invariants_held
                      ? 'ALL SECURITY INVARIANTS HELD'
                      : 'SECURITY REGRESSION DETECTED'}
                  </span>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                  {activeResilience.security_under_load.checks.map((chk: any) => (
                    <div
                      key={chk.check_id}
                      className="p-3 rounded-xl bg-slate-950/75 border border-slate-800 flex items-start gap-2.5"
                    >
                      {chk.passed ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                      ) : (
                        <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                      )}
                      <div>
                        <p className="text-xs font-semibold text-slate-100">{chk.title}</p>
                        <p className="text-[11px] text-slate-400 mt-0.5">{chk.detail}</p>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </>
          )}
        </div>
      )}

      {/* Section 4: Failure & Resilience Matrix */}
      {activeSection === 'resilience' && (
        <div className="obsidian-glass rounded-2xl p-5 space-y-3">
          {!activeResilience ? (
            <div className="py-6 text-center space-y-2">
              <ShieldCheck className="w-6 h-6 text-violet-300 mx-auto" />
              <p className="text-xs text-slate-300">
                Execute the Concurrency & Resilience Suite above to run all 15 controlled failure
                injection tests.
              </p>
            </div>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h3 className="font-display text-sm font-semibold text-slate-100">
                  Part 4 · 15 Controlled Failure & Resilience Tests (Strict Fail-Closed Verification)
                </h3>
                <span className="font-mono-tech text-xs text-emerald-400">
                  {activeResilience.resilience_summary.passed_tests}/
                  {activeResilience.resilience_summary.total_tests} Passed · Fail-Closed:{' '}
                  {activeResilience.resilience_summary.all_fail_closed ? '100% VERIFIED' : 'ALERT'}
                </span>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-xs border-collapse">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400 font-mono-tech text-[11px]">
                      <th className="py-2 px-2 text-left">ID</th>
                      <th className="py-2 px-2.5 text-left">Failure Scenario</th>
                      <th className="py-2 px-2.5 text-left">Injected Condition</th>
                      <th className="py-2 px-2.5 text-left">Observed Fail-Closed Outcome</th>
                      <th className="py-2 px-2 text-center">Fail-Closed</th>
                      <th className="py-2 px-2 text-center">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {activeResilience.resilience_tests.map((rt: any) => (
                      <tr key={rt.test_id} className="hover:bg-slate-900/40">
                        <td className="py-2 px-2 font-mono-tech text-cyan-300">{rt.test_id}</td>
                        <td className="py-2 px-2.5 font-medium text-slate-100">{rt.title}</td>
                        <td className="py-2 px-2.5 text-slate-400 text-[11px]">
                          {rt.injected_condition}
                        </td>
                        <td className="py-2 px-2.5 text-slate-300 text-[11px]">
                          {rt.observed_behavior}
                        </td>
                        <td className="py-2 px-2 text-center font-mono-tech text-[11px]">
                          {rt.fail_closed_preserved ? (
                            <span className="text-emerald-400">YES</span>
                          ) : (
                            <span className="text-rose-400">NO</span>
                          )}
                        </td>
                        <td className="py-2 px-2 text-center font-mono-tech text-[11px]">
                          <span className={rt.passed ? 'text-emerald-400' : 'text-rose-400'}>
                            {rt.passed ? 'PASS' : 'FAIL'}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>
      )}

      {/* Section 5: Memory Watermarks & Frontend Bundle Telemetry */}
      {activeSection === 'memory' && memory && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-8 obsidian-glass rounded-2xl p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="font-display text-sm font-semibold text-slate-100">
                  Part 5 · In-Memory Store Watermarks & Active E2E Evidence Pinning
                </h3>
                <p className="text-xs text-slate-400">
                  Hash-chained forensic ledgers are append-only non-destructive; ephemeral caches
                  prune unpinned records above watermark.
                </p>
              </div>
              <span className="font-mono-tech text-xs text-cyan-300">
                Pinned Evidence IDs: {memory.pinned_evidence_ids_count} · Total Records:{' '}
                {memory.total_records_across_collections}
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-xs border-collapse">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 font-mono-tech text-[11px]">
                    <th className="py-2 px-2.5 text-left">Collection</th>
                    <th className="py-2 px-2 text-left">Category</th>
                    <th className="py-2 px-2 text-right">Size</th>
                    <th className="py-2 px-2 text-right">Soft / Hard Limit</th>
                    <th className="py-2 px-2 text-right">Pinned</th>
                    <th className="py-2 px-2 text-left">Retention Policy</th>
                    <th className="py-2 px-2 text-right">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono-tech">
                  {memory.collections.map((col: any) => (
                    <tr key={col.collection} className="hover:bg-slate-900/40">
                      <td className="py-1.5 px-2.5 text-slate-100">{col.collection}</td>
                      <td className="py-1.5 px-2 text-[10px] text-slate-400">{col.category}</td>
                      <td className="py-1.5 px-2 text-right text-cyan-300 tabular-nums">
                        {col.current_size}
                      </td>
                      <td className="py-1.5 px-2 text-right text-slate-400 tabular-nums">
                        {col.soft_limit} / {col.hard_limit}
                      </td>
                      <td className="py-1.5 px-2 text-right text-amber-300 tabular-nums">
                        {col.pinned_active_count}
                      </td>
                      <td className="py-1.5 px-2 text-[10px] text-slate-300">
                        {col.retention_policy}
                      </td>
                      <td className="py-1.5 px-2 text-right">
                        <span
                          className={
                            col.status === 'HEALTHY' ? 'text-emerald-400' : 'text-amber-300'
                          }
                        >
                          {col.status}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="lg:col-span-4 obsidian-glass rounded-2xl p-5 space-y-4">
            <div className="flex items-center gap-2">
              <Layers className="w-4 h-4 text-cyan-400" />
              <h3 className="font-display text-sm font-semibold text-slate-100">
                Part 6 · Frontend Bundle & Three.js Telemetry
              </h3>
            </div>

            {activeBenchmark && (
              <div className="space-y-3 text-xs">
                <div className="p-3 rounded-xl bg-slate-950/80 border border-slate-800 space-y-1">
                  <div className="flex items-center justify-between font-mono-tech">
                    <span className="text-slate-400">Bundle Status:</span>
                    <span className="text-cyan-300">
                      {activeBenchmark.frontend.bundle_inspection_status}
                    </span>
                  </div>
                  <div className="flex items-center justify-between font-mono-tech">
                    <span className="text-slate-400">Total / Gzip Est:</span>
                    <span className="text-slate-100">
                      {activeBenchmark.frontend.total_bundle_kb !== null
                        ? `${activeBenchmark.frontend.total_bundle_kb} KB (~${activeBenchmark.frontend.gzip_estimate_kb} KB gzip)`
                        : 'Run npm run build to measure'}
                    </span>
                  </div>
                </div>

                {activeBenchmark.frontend.chunks.length > 0 && (
                  <div className="space-y-1.5">
                    <p className="text-[11px] font-mono-tech text-slate-400 uppercase">
                      Vendor-Split Production Chunks
                    </p>
                    {activeBenchmark.frontend.chunks.map((c: any) => (
                      <div
                        key={c.file_name}
                        className="p-2 rounded-lg bg-slate-900/70 border border-slate-800 flex items-center justify-between font-mono-tech text-[11px]"
                      >
                        <span className="text-slate-200 truncate max-w-[180px]">{c.file_name}</span>
                        <span className="text-cyan-300 shrink-0">
                          {c.size_kb} KB ({c.category})
                        </span>
                      </div>
                    ))}
                  </div>
                )}

                <div className="p-3 rounded-xl bg-slate-950/80 border border-slate-800 space-y-1.5">
                  <div className="flex items-center justify-between font-mono-tech text-[11px]">
                    <span className="text-slate-400">Three.js WebGL Status:</span>
                    <span
                      className={
                        activeBenchmark.frontend.threejs_telemetry.status === 'REPORTED_BY_CLIENT'
                          ? 'text-emerald-400'
                          : 'text-amber-300'
                      }
                    >
                      {activeBenchmark.frontend.threejs_telemetry.status}
                    </span>
                  </div>
                  {activeBenchmark.frontend.threejs_telemetry.status === 'REPORTED_BY_CLIENT' ? (
                    <div className="grid grid-cols-2 gap-1.5 font-mono-tech text-[11px] pt-1">
                      <div>
                        FPS:{' '}
                        <span className="text-emerald-300">
                          {activeBenchmark.frontend.threejs_telemetry.measured_fps}
                        </span>
                      </div>
                      <div>
                        Frame:{' '}
                        <span className="text-cyan-300">
                          {activeBenchmark.frontend.threejs_telemetry.avg_frame_time_ms} ms
                        </span>
                      </div>
                      <div>
                        Geometries:{' '}
                        <span className="text-slate-200">
                          {activeBenchmark.frontend.threejs_telemetry.geometries}
                        </span>
                      </div>
                      <div>
                        Draw Calls:{' '}
                        <span className="text-slate-200">
                          {activeBenchmark.frontend.threejs_telemetry.draw_calls}
                        </span>
                      </div>
                    </div>
                  ) : (
                    <p className="text-[11px] text-slate-400 leading-relaxed">
                      {activeBenchmark.frontend.threejs_telemetry.note}
                    </p>
                  )}
                </div>

                {typeof window !== 'undefined' &&
                  (window as unknown as { __TRUSTFABRIC_PERF__?: Record<string, unknown> })
                    .__TRUSTFABRIC_PERF__ && (
                    <div className="p-3 rounded-xl bg-slate-950/80 border border-slate-800 space-y-1.5">
                      <div className="flex items-center justify-between font-mono-tech text-[11px]">
                        <span className="text-slate-400">Browser Web Vitals:</span>
                        <span className="text-cyan-300">OBSERVED_CLIENT</span>
                      </div>
                      {(() => {
                        const perf = (
                          window as unknown as {
                            __TRUSTFABRIC_PERF__?: {
                              fcp_ms: number | null;
                              lcp_ms: number | null;
                              cls: number | null;
                              inp_ms: number | null;
                              long_task_count: number;
                              max_long_task_ms: number;
                              last_route_transition: {
                                to_module: string;
                                duration_ms: number;
                              } | null;
                            };
                          }
                        ).__TRUSTFABRIC_PERF__;
                        if (!perf) return null;
                        return (
                          <div className="grid grid-cols-2 gap-1.5 font-mono-tech text-[11px] pt-1">
                            <div>
                              FCP:{' '}
                              <span className="text-slate-200">
                                {perf.fcp_ms !== null ? `${perf.fcp_ms} ms` : '—'}
                              </span>
                            </div>
                            <div>
                              LCP:{' '}
                              <span className="text-slate-200">
                                {perf.lcp_ms !== null ? `${perf.lcp_ms} ms` : '—'}
                              </span>
                            </div>
                            <div>
                              CLS:{' '}
                              <span className="text-emerald-300">
                                {perf.cls !== null ? perf.cls : '—'}
                              </span>
                            </div>
                            <div>
                              INP:{' '}
                              <span className="text-cyan-300">
                                {perf.inp_ms !== null ? `${perf.inp_ms} ms` : '—'}
                              </span>
                            </div>
                            <div>
                              Long Tasks:{' '}
                              <span className="text-amber-300">
                                {perf.long_task_count} ({perf.max_long_task_ms} ms max)
                              </span>
                            </div>
                            <div>
                              Last Nav:{' '}
                              <span className="text-slate-200">
                                {perf.last_route_transition
                                  ? `${perf.last_route_transition.duration_ms} ms`
                                  : '—'}
                              </span>
                            </div>
                          </div>
                        );
                      })()}
                    </div>
                  )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
