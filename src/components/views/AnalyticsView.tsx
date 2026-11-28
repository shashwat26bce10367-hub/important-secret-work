import React, { Suspense, lazy, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Brain,
  GitBranch,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import type {
  AttackSimulationRunOut,
  AuditRecordOut,
  BehavioralAgentAssessmentOut,
  BehavioralAnalysisRunOut,
  BehavioralAnomalyCategory,
  BehavioralAnomalyOut,
  BehavioralBaselineType,
  BehavioralDetectionStatus,
  BehavioralOverviewOut,
  IntelligenceOverviewOut,
  RiskLevelType,
  ThreatIncidentOut,
  UnifiedSecurityEventOut,
  ValidationRunRecordOut,
  ValidationRunScope,
  ValidationSummaryOut,
} from '../../types/api';
import { AutonomousAgent, EnterpriseResource, ModuleId } from '../../types/nexus';
import { buildTemporalTelemetrySeries } from '../../utils/securityMetrics';
import { RiskHeatmapPanel } from '../visualizations/RiskHeatmapPanel';
import { VirtualList } from '../common/VirtualList';
import { ViewLoadingFallback } from './ViewLoadingFallback';

const AiSecurityDashboardPanel = lazy(() =>
  import('./AiSecurityDashboardPanel').then((m) => ({ default: m.AiSecurityDashboardPanel }))
);
const IntelligenceValidationView = lazy(() =>
  import('./IntelligenceValidationView').then((m) => ({ default: m.IntelligenceValidationView }))
);
const ReliabilityDashboardPanel = lazy(() =>
  import('./ReliabilityDashboardPanel').then((m) => ({ default: m.ReliabilityDashboardPanel }))
);

interface AnalyticsViewProps {
  agents: AutonomousAgent[];
  resources: EnterpriseResource[];
  behavioralOverview?: BehavioralOverviewOut | null;
  latestBehavioralAnalysis?: BehavioralAnalysisRunOut | null;
  intelligenceOverview?: IntelligenceOverviewOut | null;
  incidents?: ThreatIncidentOut[];
  attackRuns?: AttackSimulationRunOut[];
  unifiedEvents?: UnifiedSecurityEventOut[];
  auditRecords?: AuditRecordOut[];
  behavioralBusy?: boolean;
  behavioralError?: string | null;
  adminAuthenticated?: boolean;
  canAnalyzeBehavioral?: boolean;
  backendConnected?: boolean;
  onRefreshBehavioral?: () => void;
  onRunBehavioralAnalysis?: (options: {
    agentId?: string | null;
    includeAiAdvisory?: boolean;
    includeSynthetic?: boolean;
  }) => Promise<BehavioralAnalysisRunOut | null>;
  onRecalculateBaselines?: (agentId?: string | null) => Promise<void>;
  validationSummary?: ValidationSummaryOut | null;
  validationRuns?: ValidationRunRecordOut[];
  activeValidationRun?: ValidationRunRecordOut | null;
  validationBusy?: boolean;
  validationError?: string | null;
  canRunValidation?: boolean;
  onRefreshValidation?: () => void;
  onRunValidation?: (options: {
    scope: ValidationRunScope;
    includeAiAdvisory: boolean;
  }) => Promise<ValidationRunRecordOut | null>;
  onSelectValidationRun?: (runId: string) => void;
  onDownloadValidationReport?: (runId: string) => Promise<void>;
  onRequestAdminModal?: () => void;
  onNavigateModule?: (mod: ModuleId) => void;
  adminToken?: string | null;
  canDetectAiSecurity?: boolean;
  canSimulateAiSecurity?: boolean;
  canWriteAiSecurityPolicy?: boolean;
  canApproveAiSecurityTools?: boolean;
  canManageAgentKeys?: boolean;
  canDelegateAgentTrust?: boolean;
  canCommunicateAgentTrust?: boolean;
}

function baselineLabel(type: BehavioralBaselineType): string {
  switch (type) {
    case 'OBSERVED_BASELINE':
      return 'Observed Baseline';
    case 'SYNTHETIC_DEMO_BASELINE':
      return 'Synthetic Demo Baseline';
    case 'INSUFFICIENT_DATA':
      return 'Insufficient Data';
    case 'COLD_START':
    default:
      return 'Cold Start';
  }
}

function baselineTextColor(type: BehavioralBaselineType): string {
  switch (type) {
    case 'OBSERVED_BASELINE':
      return 'text-emerald-300';
    case 'SYNTHETIC_DEMO_BASELINE':
      return 'text-violet-300';
    case 'INSUFFICIENT_DATA':
      return 'text-amber-300';
    case 'COLD_START':
    default:
      return 'text-slate-400';
  }
}

function statusTextColor(status: BehavioralDetectionStatus): string {
  switch (status) {
    case 'CONFIRMED_VIOLATION':
      return 'text-rose-400';
    case 'HIGH_RISK':
      return 'text-orange-400';
    case 'SUSPICIOUS':
      return 'text-amber-300';
    case 'SYNTHETIC_DEMO_ACTIVITY':
      return 'text-violet-300';
    case 'NORMAL':
      return 'text-cyan-300';
    case 'COLD_START':
    case 'INSUFFICIENT_DATA':
    default:
      return 'text-slate-400';
  }
}

function severityTextColor(sev: string): string {
  switch (sev.toUpperCase()) {
    case 'CRITICAL':
      return 'text-rose-400';
    case 'HIGH':
      return 'text-orange-300';
    case 'MEDIUM':
      return 'text-amber-300';
    default:
      return 'text-cyan-300';
  }
}

function nodeFillHex(status: BehavioralDetectionStatus): string {
  switch (status) {
    case 'CONFIRMED_VIOLATION':
      return '#ef4444';
    case 'HIGH_RISK':
      return '#f97316';
    case 'SUSPICIOUS':
      return '#f59e0b';
    case 'SYNTHETIC_DEMO_ACTIVITY':
      return '#a855f7';
    case 'NORMAL':
      return '#22d3ee';
    default:
      return '#64748b';
  }
}

function formatCategory(cat: string): string {
  return cat.replace(/_/g, ' ').toLowerCase().replace(/\b\w/g, (c) => c.toUpperCase());
}

export const AnalyticsView: React.FC<AnalyticsViewProps> = React.memo(({
  agents,
  resources,
  behavioralOverview = null,
  latestBehavioralAnalysis = null,
  intelligenceOverview = null,
  incidents = [],
  attackRuns = [],
  unifiedEvents = [],
  auditRecords = [],
  behavioralBusy = false,
  behavioralError = null,
  adminAuthenticated = false,
  canAnalyzeBehavioral = false,
  backendConnected = false,
  onRefreshBehavioral,
  onRunBehavioralAnalysis,
  onRecalculateBaselines,
  validationSummary = null,
  validationRuns = [],
  activeValidationRun = null,
  validationBusy = false,
  validationError = null,
  canRunValidation = false,
  onRefreshValidation,
  onRunValidation,
  onSelectValidationRun,
  onDownloadValidationReport,
  onRequestAdminModal,
  onNavigateModule,
  adminToken = null,
  canDetectAiSecurity = false,
  canSimulateAiSecurity = false,
  canWriteAiSecurityPolicy = false,
  canApproveAiSecurityTools = false,
  canManageAgentKeys = false,
  canDelegateAgentTrust = false,
  canCommunicateAgentTrust = false,
}) => {
  const [activeTab, setActiveTab] = useState<
    'behavioral' | 'validation' | 'ai-security' | 'reliability' | 'heatmap' | 'telemetry'
  >('behavioral');
  const [selectedAgentId, setSelectedAgentId] = useState<string>('AGT-RES-001');
  const [selectedAnomalyId, setSelectedAnomalyId] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState<'ALL' | RiskLevelType>('ALL');
  const [categoryFilter, setCategoryFilter] = useState<'ALL' | BehavioralAnomalyCategory>('ALL');
  const [provenanceFilter, setProvenanceFilter] = useState<'ALL' | 'OBSERVED' | 'SYNTHETIC'>('ALL');
  const [selectedHourIdx, setSelectedHourIdx] = useState<number>(7);
  const [radarAgentId, setRadarAgentId] = useState<string>(agents[0]?.id ?? '');

  const assessments = behavioralOverview?.agent_assessments ?? [];
  const selectedAssessment: BehavioralAgentAssessmentOut | null = useMemo(() => {
    if (assessments.length === 0) return null;
    return assessments.find((a) => a.agent_id === selectedAgentId) ?? assessments[0];
  }, [assessments, selectedAgentId]);

  const allAnomalies = behavioralOverview?.recent_anomalies ?? [];
  const filteredAnomalies = useMemo(() => {
    return allAnomalies.filter((a) => {
      if (severityFilter !== 'ALL' && a.severity !== severityFilter) return false;
      if (categoryFilter !== 'ALL' && a.category !== categoryFilter) return false;
      if (provenanceFilter === 'OBSERVED' && a.is_synthetic_demo) return false;
      if (provenanceFilter === 'SYNTHETIC' && !a.is_synthetic_demo) return false;
      return true;
    });
  }, [allAnomalies, severityFilter, categoryFilter, provenanceFilter]);

  const inspectedAnomaly: BehavioralAnomalyOut | null = useMemo(() => {
    if (selectedAnomalyId) {
      const found = allAnomalies.find((a) => a.anomaly_id === selectedAnomalyId);
      if (found) return found;
    }
    if (selectedAssessment && selectedAssessment.anomalies.length > 0) {
      return selectedAssessment.anomalies[0];
    }
    return filteredAnomalies[0] ?? null;
  }, [allAnomalies, selectedAnomalyId, selectedAssessment, filteredAnomalies]);

  const availableCategories = useMemo(() => {
    const set = new Set<BehavioralAnomalyCategory>();
    allAnomalies.forEach((a) => set.add(a.category));
    return Array.from(set);
  }, [allAnomalies]);

  // Cross-agent interaction graph circular layout
  const graphLayout = useMemo(() => {
    const nodes = behavioralOverview?.interaction_graph.nodes ?? [];
    const edges = behavioralOverview?.interaction_graph.edges ?? [];
    const width = 460;
    const height = 220;
    const cx = width / 2;
    const cy = height / 2;
    const rx = Math.min(165, width * 0.36);
    const ry = Math.min(76, height * 0.35);

    const positioned = nodes.slice(0, 10).map((n, idx, arr) => {
      const angle = (idx / Math.max(1, arr.length)) * Math.PI * 2 - Math.PI / 2;
      return {
        ...n,
        x: cx + Math.cos(angle) * rx,
        y: cy + Math.sin(angle) * ry,
      };
    });
    const byId = new Map(positioned.map((p) => [p.agent_id, p]));
    const visibleEdges = edges.filter(
      (e) => byId.has(e.source_agent_id) && byId.has(e.target_agent_id)
    );
    return { width, height, nodes: positioned, byId, edges: visibleEdges };
  }, [behavioralOverview]);

  // Observed-event temporal telemetry series (live + synthetic provenance separated)
  const temporalSeries = useMemo(
    () =>
      buildTemporalTelemetrySeries({
        unifiedEvents,
        auditRecords,
        incidents,
        attackRuns,
        bucketCount: 8,
      }),
    [unifiedEvents, auditRecords, incidents, attackRuns]
  );

  const radarAgent = agents.find((a) => a.id === radarAgentId) ?? agents[0];
  const safeHourIdx =
    temporalSeries.buckets.length > 0
      ? Math.min(Math.max(0, selectedHourIdx), temporalSeries.buckets.length - 1)
      : 0;
  const activeSlice = temporalSeries.buckets[safeHourIdx] ?? null;
  const width = 680;
  const height = 190;
  const maxAuth = Math.max(
    1,
    ...temporalSeries.buckets.map((d) => Math.max(d.authorized, d.blocked, 1))
  );
  const maxAnom = Math.max(1, ...temporalSeries.buckets.map((d) => d.anomaly));
  const sliceDenom = Math.max(1, temporalSeries.buckets.length - 1);
  const authPoints = temporalSeries.buckets.map((d, i) => ({
    x: (i / sliceDenom) * width,
    y: height - (d.authorized / maxAuth) * (height - 30) - 15,
  }));
  const authPath = authPoints
    .map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`)
    .join(' ');
  const authArea =
    authPoints.length > 0 ? `${authPath} L ${width} ${height} L 0 ${height} Z` : '';
  const anomPoints = temporalSeries.buckets.map((d, i) => ({
    x: (i / sliceDenom) * width,
    y: height - (d.anomaly / maxAnom) * (height - 45) - 15,
  }));
  const anomPath = anomPoints
    .map((p, i) => `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`)
    .join(' ');

  const axes = [
    { label: 'Trust', val: radarAgent ? radarAgent.trustScore / 100 : 0.8 },
    { label: 'Stability', val: radarAgent ? Math.max(0.1, 1 - radarAgent.anomalyDrift) : 0.7 },
    {
      label: 'Key Hygiene',
      val: radarAgent ? (radarAgent.status === 'quarantined' ? 0.15 : 0.94) : 0.9,
    },
    {
      label: 'Scope Tightness',
      val: radarAgent ? Math.max(0.25, 1 - radarAgent.delegationDepth * 0.18) : 0.75,
    },
    {
      label: 'Velocity Control',
      val: radarAgent ? Math.max(0.2, 1 - radarAgent.actionsPerMin / 320) : 0.65,
    },
  ];
  const cx = 130;
  const cy = 125;
  const maxR = 82;
  const radarPolygon = axes
    .map((ax, idx) => {
      const ang = (idx / axes.length) * Math.PI * 2 - Math.PI / 2;
      const r = ax.val * maxR;
      return `${(cx + Math.cos(ang) * r).toFixed(1)},${(cy + Math.sin(ang) * r).toFixed(1)}`;
    })
    .join(' ');

  const summary = behavioralOverview?.summary;
  const activeAdvisory =
    latestBehavioralAnalysis?.ai_advisory ?? selectedAssessment?.ai_advisory ?? null;

  return (
    <div className="fixed inset-0 z-20 pt-20 pb-20 px-6 overflow-y-auto">
      <div className="max-w-7xl mx-auto space-y-5">
        {/* Top Header */}
        <div className="obsidian-glass rounded-2xl p-5 flex flex-wrap items-center justify-between gap-4">
          <div>
            <p className="text-xs font-mono-tech text-cyan-400 uppercase tracking-wider">
              AI Agent Behavioral Intelligence & Spatial Telemetry
            </p>
            <h1 className="font-display text-2xl font-semibold text-slate-100 mt-0.5">
              Intelligence Analytics
            </h1>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            {/* View Switcher */}
            <div className="flex items-center p-1 rounded-lg bg-slate-950/85 border border-slate-800 text-xs">
              <button
                type="button"
                onClick={() => setActiveTab('behavioral')}
                className={`px-3 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap ${
                  activeTab === 'behavioral'
                    ? 'bg-cyan-500/20 text-cyan-200'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Behavioral Intelligence
              </button>
              <button
                type="button"
                onClick={() => setActiveTab('validation')}
                className={`px-3 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap ${
                  activeTab === 'validation'
                    ? 'bg-cyan-500/20 text-cyan-200'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Intelligence Validation
              </button>
              <button
                type="button"
                onClick={() => setActiveTab('ai-security')}
                className={`px-3 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap ${
                  activeTab === 'ai-security'
                    ? 'bg-cyan-500/20 text-cyan-200'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                AI Security
              </button>
              <button
                type="button"
                onClick={() => setActiveTab('reliability')}
                className={`px-3 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap ${
                  activeTab === 'reliability'
                    ? 'bg-cyan-500/20 text-cyan-200'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Performance & Reliability
              </button>
              <button
                type="button"
                onClick={() => setActiveTab('heatmap')}
                className={`px-3 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap ${
                  activeTab === 'heatmap'
                    ? 'bg-cyan-500/20 text-cyan-200'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Risk Heatmap
              </button>
              <button
                type="button"
                onClick={() => setActiveTab('telemetry')}
                className={`px-3 py-1.5 rounded-md font-medium transition-colors whitespace-nowrap ${
                  activeTab === 'telemetry'
                    ? 'bg-cyan-500/20 text-cyan-200'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Temporal & Matrix
              </button>
            </div>

            {activeTab === 'behavioral' && adminAuthenticated && backendConnected && (
              <div className="flex items-center gap-2">
                {onRefreshBehavioral && (
                  <button
                    type="button"
                    onClick={onRefreshBehavioral}
                    disabled={behavioralBusy}
                    className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 hover:border-slate-500 text-xs font-medium text-slate-200 disabled:opacity-50 flex items-center gap-1.5 whitespace-nowrap"
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${behavioralBusy ? 'animate-spin' : ''}`} />
                    <span>Refresh</span>
                  </button>
                )}
                {canAnalyzeBehavioral && onRecalculateBaselines && (
                  <button
                    type="button"
                    onClick={() => void onRecalculateBaselines(null)}
                    disabled={behavioralBusy}
                    className="px-3 py-1.5 rounded-lg bg-slate-800 border border-slate-700 hover:border-cyan-500/40 text-xs font-medium text-slate-100 disabled:opacity-50 whitespace-nowrap"
                  >
                    Recalculate Baselines
                  </button>
                )}
                {canAnalyzeBehavioral && onRunBehavioralAnalysis && (
                  <button
                    type="button"
                    onClick={() =>
                      void onRunBehavioralAnalysis({
                        agentId: selectedAssessment?.agent_id ?? null,
                        includeAiAdvisory: true,
                        includeSynthetic: true,
                      })
                    }
                    disabled={behavioralBusy}
                    className="px-3 py-1.5 rounded-lg bg-cyan-500/20 border border-cyan-400/50 hover:bg-cyan-500/30 text-xs font-semibold text-cyan-100 disabled:opacity-50 flex items-center gap-1.5 whitespace-nowrap"
                  >
                    <Sparkles className="w-3.5 h-3.5" />
                    <span>{behavioralBusy ? 'Analyzing...' : 'Run Behavioral Analysis'}</span>
                  </button>
                )}
              </div>
            )}
          </div>
        </div>

        {activeTab === 'behavioral' ? (
          <>
            {/* Unauthenticated / Offline State */}
            {!backendConnected ? (
              <div className="obsidian-glass rounded-2xl p-6 text-center space-y-2">
                <AlertTriangle className="w-6 h-6 text-amber-300 mx-auto" />
                <h2 className="font-display text-base font-semibold text-slate-100">
                  Behavioral Intelligence Backend Unavailable
                </h2>
                <p className="text-xs text-slate-400 max-w-lg mx-auto">
                  Connect to the live Security Gateway backend to evaluate individual AI agent
                  baselines, anomaly detection, and evidence-backed risk scoring.
                </p>
              </div>
            ) : !adminAuthenticated ? (
              <div className="obsidian-glass rounded-2xl p-6 flex flex-wrap items-center justify-between gap-4 border border-cyan-500/30">
                <div className="space-y-1">
                  <div className="flex items-center gap-2 text-cyan-300 text-xs font-mono-tech">
                    <Lock className="w-4 h-4" />
                    <span>RBAC PROTECTED · BEHAVIORAL TELEMETRY</span>
                  </div>
                  <h2 className="font-display text-base font-semibold text-slate-100">
                    Sign In or Unlock Operator Session
                  </h2>
                  <p className="text-xs text-slate-400 max-w-xl">
                    Behavioral baselines, cross-agent anomaly detection, and explainable
                    risk assessments require an authenticated operator session (Auditor, Analyst,
                    Security Admin, or Super Admin).
                  </p>
                </div>
                {onRequestAdminModal && (
                  <button
                    type="button"
                    onClick={onRequestAdminModal}
                    className="px-4 py-2 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30 whitespace-nowrap"
                  >
                    Unlock Operator Session
                  </button>
                )}
              </div>
            ) : (
              <>
                {behavioralError && (
                  <div className="p-3 rounded-xl bg-rose-950/50 border border-rose-500/40 text-xs text-rose-200">
                    {behavioralError}
                  </div>
                )}

                {/* Summary KPI Strip */}
                <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
                  <div className="obsidian-glass rounded-xl p-4">
                    <p className="text-[11px] text-slate-400">Core Profiles</p>
                    <p className="font-mono-tech text-xl font-semibold text-cyan-300 tabular-nums mt-1">
                      {summary?.core_agents_monitored ?? 0}
                      <span className="text-xs text-slate-500 font-normal">
                        {' '}
                        / {summary?.total_agents_assessed ?? 0} total
                      </span>
                    </p>
                  </div>
                  <div className="obsidian-glass rounded-xl p-4">
                    <p className="text-[11px] text-slate-400">Observed Baselines</p>
                    <p className="font-mono-tech text-xl font-semibold text-emerald-400 tabular-nums mt-1">
                      {summary?.observed_baselines ?? 0}
                    </p>
                    <p className="text-[10px] text-slate-400 mt-0.5 tabular-nums">
                      {summary?.cold_start_agents ?? 0} cold-start ·{' '}
                      {summary?.insufficient_data_agents ?? 0} limited
                    </p>
                  </div>
                  <div className="obsidian-glass rounded-xl p-4">
                    <p className="text-[11px] text-slate-400">Detected Anomalies</p>
                    <p className="font-mono-tech text-xl font-semibold text-amber-300 tabular-nums mt-1">
                      {summary?.total_anomalies ?? 0}
                    </p>
                    <p className="text-[10px] text-rose-300 mt-0.5 tabular-nums">
                      {summary?.critical_or_high_anomalies ?? 0} critical/high
                    </p>
                  </div>
                  <div className="obsidian-glass rounded-xl p-4">
                    <p className="text-[11px] text-slate-400">Peak Behavioral Risk</p>
                    <p className="font-mono-tech text-xl font-semibold text-rose-400 tabular-nums mt-1">
                      {summary?.highest_risk_score ?? 0}
                      <span className="text-xs text-slate-500">/100</span>
                    </p>
                    <p className="text-[10px] font-mono-tech text-slate-400 mt-0.5 truncate">
                      {summary?.highest_risk_agent_id ?? 'No elevated risk'}
                    </p>
                  </div>
                  <div className="obsidian-glass rounded-xl p-4">
                    <p className="text-[11px] text-slate-400">Provenance Mix</p>
                    <p className="font-mono-tech text-sm font-semibold text-slate-100 mt-1.5">
                      {summary?.contains_synthetic_demo_data
                        ? 'Observed + Synthetic'
                        : 'Observed Runtime Only'}
                    </p>
                    <p className="text-[10px] text-slate-400 mt-0.5">
                      Deterministic engine authority
                    </p>
                  </div>
                </div>

                {/* Main Workspace: Agent Profiles + Explainable Assessment & 8-Factor Risk */}
                <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
                  {/* Left: Individual Agent Behavioral Profiles */}
                  <div className="lg:col-span-4 obsidian-glass rounded-2xl p-4 flex flex-col max-h-[560px]">
                    <div className="flex items-center justify-between pb-3 border-b border-slate-800/80">
                      <div>
                        <h2 className="font-display text-sm font-semibold text-slate-100">
                          Agent Behavioral Profiles
                        </h2>
                        <p className="text-[11px] text-slate-400">
                          5 core profiles + active synthetic actors
                        </p>
                      </div>
                      <span className="font-mono-tech text-[11px] text-slate-400 tabular-nums">
                        {assessments.length} tracked
                      </span>
                    </div>

                    <div className="mt-3 flex-1 overflow-y-auto space-y-2 pr-1">
                      {assessments.length === 0 ? (
                        <p className="text-xs text-slate-500 py-6 text-center">
                          Syncing behavioral profiles...
                        </p>
                      ) : (
                        assessments.map((a) => {
                          const active = selectedAssessment?.agent_id === a.agent_id;
                          return (
                            <button
                              key={a.agent_id}
                              type="button"
                              onClick={() => {
                                setSelectedAgentId(a.agent_id);
                                if (a.anomalies.length > 0) {
                                  setSelectedAnomalyId(a.anomalies[0].anomaly_id);
                                }
                              }}
                              className={`w-full text-left p-3 rounded-xl border transition-colors ${
                                active
                                  ? 'bg-cyan-950/50 border-cyan-400/60'
                                  : 'bg-slate-900/55 border-slate-800 hover:border-slate-600'
                              }`}
                            >
                              <div className="flex items-center justify-between gap-2">
                                <span className="font-display text-sm font-semibold text-slate-100 truncate">
                                  {a.agent_name}
                                </span>
                                <span
                                  className={`font-mono-tech text-xs font-semibold tabular-nums shrink-0 ${severityTextColor(
                                    a.risk.severity
                                  )}`}
                                >
                                  {a.risk.risk_score}/100
                                </span>
                              </div>
                              <div className="flex items-center justify-between gap-2 mt-1 text-[11px]">
                                <span className="font-mono-tech text-slate-400 truncate">
                                  {a.agent_id}
                                  {a.is_synthetic_actor ? ' · SYNTHETIC' : ''}
                                </span>
                                <span
                                  className={`font-mono-tech text-[10px] shrink-0 ${statusTextColor(
                                    a.risk.detection_status
                                  )}`}
                                >
                                  {a.risk.detection_status}
                                </span>
                              </div>
                              <div className="flex items-center justify-between gap-2 mt-1.5 text-[10px] text-slate-400">
                                <span className={baselineTextColor(a.baseline.baseline_type)}>
                                  {baselineLabel(a.baseline.baseline_type)}
                                </span>
                                <span className="font-mono-tech tabular-nums">
                                  Conf {Math.round(a.baseline.baseline_confidence * 100)}% ·{' '}
                                  {a.anomaly_count} anm
                                </span>
                              </div>
                            </button>
                          );
                        })
                      )}
                    </div>
                  </div>

                  {/* Right: Selected Agent Baseline, 8-Factor Explainable Risk & Trend */}
                  <div className="lg:col-span-8 obsidian-glass rounded-2xl p-5 space-y-4">
                    {!selectedAssessment ? (
                      <p className="text-xs text-slate-400 py-10 text-center">
                        Select an agent profile to inspect its baseline, risk factors, and
                        behavioral deviations.
                      </p>
                    ) : (
                      <>
                        {/* Agent Header */}
                        <div className="flex flex-wrap items-start justify-between gap-3 pb-3 border-b border-slate-800/80">
                          <div>
                            <div className="flex items-center gap-2 text-xs font-mono-tech">
                              <span className="text-cyan-400">{selectedAssessment.agent_id}</span>
                              <span className="text-slate-600">·</span>
                              <span className={baselineTextColor(selectedAssessment.baseline.baseline_type)}>
                                {baselineLabel(selectedAssessment.baseline.baseline_type)}
                              </span>
                              <span className="text-slate-600">·</span>
                              <span className="text-slate-400">{selectedAssessment.provenance}</span>
                            </div>
                            <h2 className="font-display text-lg font-semibold text-slate-100 mt-0.5">
                              {selectedAssessment.agent_name}
                            </h2>
                            <p className="text-xs text-slate-400">
                              Role: {selectedAssessment.agent_role} · Approved Resources:{' '}
                              {selectedAssessment.baseline.approved_resources.join(', ') || 'None'}
                            </p>
                          </div>

                          <div className="grid grid-cols-4 gap-3 text-right">
                            <div>
                              <p className="text-[10px] text-slate-400">Risk Score</p>
                              <p
                                className={`font-mono-tech text-base font-semibold tabular-nums ${severityTextColor(
                                  selectedAssessment.risk.severity
                                )}`}
                              >
                                {selectedAssessment.risk.risk_score}/100
                              </p>
                            </div>
                            <div>
                              <p className="text-[10px] text-slate-400">Severity</p>
                              <p
                                className={`font-mono-tech text-xs font-semibold mt-1 ${severityTextColor(
                                  selectedAssessment.risk.severity
                                )}`}
                              >
                                {selectedAssessment.risk.severity}
                              </p>
                            </div>
                            <div>
                              <p className="text-[10px] text-slate-400">Confidence</p>
                              <p className="font-mono-tech text-sm font-semibold text-cyan-300 tabular-nums mt-0.5">
                                {Math.round(selectedAssessment.risk.confidence * 100)}%
                              </p>
                            </div>
                            <div>
                              <p className="text-[10px] text-slate-400">Coverage</p>
                              <p className="font-mono-tech text-xs font-semibold text-slate-200 mt-1">
                                {selectedAssessment.risk.evidence_coverage}
                              </p>
                            </div>
                          </div>
                        </div>

                        {/* Honest Cold-Start / Insufficient Data Notice */}
                        {selectedAssessment.baseline.cold_start_reason && (
                          <div className="p-3 rounded-xl bg-slate-900/80 border border-amber-500/35 text-xs text-amber-200 flex items-start gap-2.5">
                            <Activity className="w-4 h-4 text-amber-300 shrink-0 mt-0.5" />
                            <div>
                              <p className="font-semibold">
                                {baselineLabel(selectedAssessment.baseline.baseline_type)} Notice
                              </p>
                              <p className="text-slate-300 mt-0.5 leading-relaxed">
                                {selectedAssessment.baseline.cold_start_reason}
                              </p>
                            </div>
                          </div>
                        )}

                        {/* 8-Factor Explainable Behavioral Risk Breakdown */}
                        <div>
                          <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                            <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider">
                              Explainable 8-Factor Behavioral Risk Breakdown
                            </h3>
                            <span className="text-[11px] font-mono-tech text-slate-400">
                              Status:{' '}
                              <span
                                className={statusTextColor(
                                  selectedAssessment.risk.detection_status
                                )}
                              >
                                {selectedAssessment.risk.detection_status}
                              </span>
                              {selectedAssessment.risk.stage4a_overlap_prevented && (
                                <> · Correlation Overlap Guard Active</>
                              )}
                            </span>
                          </div>

                          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                            {selectedAssessment.risk.factors.map((f) => {
                              const pct = Math.min(100, Math.round((f.score / f.max_score) * 100));
                              return (
                                <div
                                  key={f.factor_key}
                                  className="p-2.5 rounded-xl bg-slate-950/75 border border-slate-800/90 space-y-1.5"
                                >
                                  <div className="flex items-center justify-between gap-2 text-xs">
                                    <span className="font-medium text-slate-200 truncate">
                                      {f.label}
                                    </span>
                                    <span className="font-mono-tech text-[11px] text-cyan-300 tabular-nums shrink-0">
                                      {f.score}/{f.max_score}
                                    </span>
                                  </div>
                                  <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
                                    <div
                                      className={`h-full rounded-full ${
                                        pct >= 70
                                          ? 'bg-rose-400'
                                          : pct >= 35
                                          ? 'bg-amber-400'
                                          : 'bg-cyan-400'
                                      }`}
                                      style={{ width: `${pct}%` }}
                                    />
                                  </div>
                                  <p className="text-[11px] text-slate-400 leading-snug">
                                    {f.rationale}
                                  </p>
                                </div>
                              );
                            })}
                          </div>

                          <p className="text-[11px] text-slate-400 mt-2.5 leading-relaxed">
                            <span className="text-slate-300 font-medium">Interpretation Caveat:</span>{' '}
                            {selectedAssessment.risk.non_malicious_caveat}
                          </p>
                        </div>

                        {/* Agent Risk Trend Strip */}
                        <div className="pt-2 border-t border-slate-800/80">
                          <div className="flex items-center justify-between mb-2">
                            <h3 className="text-xs font-semibold text-slate-200 uppercase tracking-wider">
                              Agent Risk Trend (Window Buckets)
                            </h3>
                            <span className="text-[11px] font-mono-tech text-slate-400 tabular-nums">
                              Observed: {selectedAssessment.baseline.observed_event_count} ·
                              Synthetic: {selectedAssessment.baseline.synthetic_event_count}
                            </span>
                          </div>
                          <div className="grid grid-cols-6 gap-2 items-end h-20 pt-2">
                            {selectedAssessment.risk_trend.map((b) => (
                              <div
                                key={b.bucket_label}
                                className="flex flex-col items-center gap-1 h-full justify-end"
                              >
                                <span className="font-mono-tech text-[10px] text-slate-400 tabular-nums">
                                  {b.risk_score}
                                </span>
                                <div className="w-full bg-slate-900 rounded-t-md h-12 flex items-end overflow-hidden border border-slate-800">
                                  <div
                                    className={`w-full transition-all ${
                                      b.risk_score >= 70
                                        ? 'bg-rose-500/80'
                                        : b.risk_score >= 40
                                        ? 'bg-amber-400/80'
                                        : 'bg-cyan-400/75'
                                    }`}
                                    style={{ height: `${Math.max(6, b.risk_score)}%` }}
                                  />
                                </div>
                                <span className="font-mono-tech text-[10px] text-slate-500">
                                  {b.bucket_label}
                                </span>
                              </div>
                            ))}
                          </div>
                        </div>
                      </>
                    )}
                  </div>
                </div>

                {/* Row 2: Live Anomaly Detection Feed + Evidence-Linked Investigation Panel */}
                <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
                  {/* Live Anomaly Feed */}
                  <div className="lg:col-span-6 obsidian-glass rounded-2xl p-5 flex flex-col max-h-[440px]">
                    <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800/80">
                      <div className="flex items-center gap-2">
                        <ShieldAlert className="w-4 h-4 text-amber-300" />
                        <h2 className="font-display text-sm font-semibold text-slate-100">
                          Live Behavioral Anomaly Feed
                        </h2>
                      </div>
                      <span className="font-mono-tech text-[11px] text-slate-400 tabular-nums">
                        {filteredAnomalies.length} of {allAnomalies.length}
                      </span>
                    </div>

                    {/* Compact Filter Bar */}
                    <div className="flex flex-wrap items-center gap-2 mt-3 text-xs">
                      <select
                        value={severityFilter}
                        onChange={(e) => setSeverityFilter(e.target.value as 'ALL' | RiskLevelType)}
                        className="px-2 py-1 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200"
                      >
                        <option value="ALL">All Severities</option>
                        <option value="CRITICAL">Critical</option>
                        <option value="HIGH">High</option>
                        <option value="MEDIUM">Medium</option>
                        <option value="LOW">Low</option>
                      </select>
                      <select
                        value={categoryFilter}
                        onChange={(e) =>
                          setCategoryFilter(e.target.value as 'ALL' | BehavioralAnomalyCategory)
                        }
                        className="px-2 py-1 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200 max-w-[200px]"
                      >
                        <option value="ALL">All Categories</option>
                        {availableCategories.map((c) => (
                          <option key={c} value={c}>
                            {formatCategory(c)}
                          </option>
                        ))}
                      </select>
                      <select
                        value={provenanceFilter}
                        onChange={(e) =>
                          setProvenanceFilter(
                            e.target.value as 'ALL' | 'OBSERVED' | 'SYNTHETIC'
                          )
                        }
                        className="px-2 py-1 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200"
                      >
                        <option value="ALL">All Provenance</option>
                        <option value="OBSERVED">Observed Runtime</option>
                        <option value="SYNTHETIC">Synthetic Demo</option>
                      </select>
                    </div>

                    <div className="mt-3 flex-1 min-h-0">
                      {filteredAnomalies.length === 0 ? (
                        <div className="py-10 text-center text-xs text-slate-400 space-y-1">
                          <ShieldCheck className="w-5 h-5 text-emerald-400 mx-auto" />
                          <p>No behavioral anomalies match the active filters.</p>
                          <p className="text-[11px] text-slate-500">
                            Execute gateway actions or an attack simulation to observe
                            real-time behavioral deviations.
                          </p>
                        </div>
                      ) : (
                        <VirtualList
                          items={filteredAnomalies}
                          itemHeight={98}
                          containerHeight={320}
                          maxHeightClassName="max-h-[320px] overflow-y-auto"
                          threshold={30}
                          className="space-y-2 pr-1"
                          ariaLabel="Behavioral anomalies feed"
                          getKey={(anm) => anm.anomaly_id}
                          renderItem={(anm) => {
                            const isSelected = inspectedAnomaly?.anomaly_id === anm.anomaly_id;
                            return (
                              <button
                                type="button"
                                onClick={() => setSelectedAnomalyId(anm.anomaly_id)}
                                className={`w-full text-left p-3 rounded-xl border transition-colors ${
                                  isSelected
                                    ? 'bg-cyan-950/45 border-cyan-400/60'
                                    : 'bg-slate-900/60 border-slate-800 hover:border-slate-600'
                                }`}
                              >
                                <div className="flex items-center justify-between gap-2 text-[11px]">
                                  <span className="font-medium text-slate-100 truncate">
                                    {formatCategory(anm.category)}
                                  </span>
                                  <span
                                    className={`font-mono-tech font-semibold shrink-0 ${severityTextColor(
                                      anm.severity
                                    )}`}
                                  >
                                    {anm.severity}
                                  </span>
                                </div>
                                <p className="text-[11px] text-slate-300 mt-1 line-clamp-2">
                                  {anm.observed_behavior}
                                </p>
                                <div className="flex items-center justify-between gap-2 mt-1.5 text-[10px] font-mono-tech text-slate-400">
                                  <span>
                                    {anm.agent_id} · {anm.evidence_references.length} ev refs
                                  </span>
                                  <span>
                                    {anm.is_synthetic_demo ? 'SYNTHETIC_DEMO' : 'OBSERVED_RUNTIME'} ·{' '}
                                    {Math.round(anm.confidence * 100)}%
                                  </span>
                                </div>
                              </button>
                            );
                          }}
                        />
                      )}
                    </div>
                  </div>

                  {/* Evidence-Linked Anomaly Investigation Panel */}
                  <div className="lg:col-span-6 obsidian-glass rounded-2xl p-5 flex flex-col max-h-[440px]">
                    <div className="flex items-center justify-between pb-3 border-b border-slate-800/80">
                      <h2 className="font-display text-sm font-semibold text-slate-100">
                        Evidence-Linked Anomaly Investigation
                      </h2>
                      {inspectedAnomaly && (
                        <span className="font-mono-tech text-[11px] text-cyan-300">
                          {inspectedAnomaly.anomaly_id}
                        </span>
                      )}
                    </div>

                    {!inspectedAnomaly ? (
                      <p className="text-xs text-slate-400 py-10 text-center">
                        Select an anomaly from the feed to inspect observed vs. expected behavior,
                        contributing factors, and grounded evidence references.
                      </p>
                    ) : (
                      <div className="mt-3 flex-1 overflow-y-auto space-y-3 pr-1 text-xs">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-semibold text-slate-100">
                            {formatCategory(inspectedAnomaly.category)}
                          </span>
                          <span className="font-mono-tech text-[11px] text-slate-400">
                            {inspectedAnomaly.provenance} · Conf{' '}
                            {Math.round(inspectedAnomaly.confidence * 100)}%
                          </span>
                        </div>

                        <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                          <div className="p-2.5 rounded-xl bg-rose-950/25 border border-rose-500/35">
                            <p className="text-[10px] font-mono-tech text-rose-300 uppercase">
                              Observed Behavior
                            </p>
                            <p className="text-[11px] text-slate-200 mt-1 leading-relaxed">
                              {inspectedAnomaly.observed_behavior}
                            </p>
                          </div>
                          <div className="p-2.5 rounded-xl bg-slate-900/75 border border-slate-800">
                            <p className="text-[10px] font-mono-tech text-cyan-300 uppercase">
                              Expected Baseline
                            </p>
                            <p className="text-[11px] text-slate-300 mt-1 leading-relaxed">
                              {inspectedAnomaly.expected_behavior}
                            </p>
                          </div>
                        </div>

                        <div>
                          <p className="text-[11px] font-medium text-slate-300 mb-1">
                            Contributing Factors
                          </p>
                          <ul className="space-y-1 text-[11px] text-slate-400 list-disc pl-4">
                            {inspectedAnomaly.contributing_factors.map((cf, idx) => (
                              <li key={idx}>{cf}</li>
                            ))}
                          </ul>
                        </div>

                        <div className="p-2.5 rounded-xl bg-cyan-950/25 border border-cyan-500/30">
                          <p className="text-[10px] font-mono-tech text-cyan-300 uppercase">
                            Recommended Action (Operator Controlled)
                          </p>
                          <p className="text-[11px] text-slate-200 mt-1">
                            {inspectedAnomaly.recommended_action}
                          </p>
                        </div>

                        <div>
                          <div className="flex items-center justify-between mb-1">
                            <p className="text-[11px] font-medium text-slate-300">
                              Grounded Evidence References ({inspectedAnomaly.evidence_references.length})
                            </p>
                            {onNavigateModule && (
                              <button
                                type="button"
                                onClick={() => onNavigateModule('evidence')}
                                className="text-[11px] text-cyan-400 hover:text-cyan-300"
                              >
                                Open Oracle Vault
                              </button>
                            )}
                          </div>
                          <div className="space-y-1">
                            {inspectedAnomaly.evidence_references.slice(0, 6).map((ref, idx) => (
                              <div
                                key={`${ref.record_id}-${idx}`}
                                className="px-2.5 py-1.5 rounded-lg bg-slate-950/80 border border-slate-800 flex items-center justify-between gap-2 font-mono-tech text-[10px]"
                              >
                                <span className="text-cyan-300 truncate">{ref.record_id}</span>
                                <span className="text-slate-400 shrink-0">
                                  {ref.ref_type} · {ref.source_module}
                                </span>
                              </div>
                            ))}
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                </div>

                {/* Row 3: Cross-Agent Interaction Graph + Deviation Timeline + AI Advisory Panel */}
                <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
                  {/* Cross-Agent Interaction Graph */}
                  <div className="lg:col-span-5 obsidian-glass rounded-2xl p-5 flex flex-col">
                    <div className="flex items-center justify-between pb-3 border-b border-slate-800/80">
                      <div className="flex items-center gap-2">
                        <GitBranch className="w-4 h-4 text-cyan-400" />
                        <h2 className="font-display text-sm font-semibold text-slate-100">
                          Cross-Agent Interaction Graph
                        </h2>
                      </div>
                      <span className="font-mono-tech text-[10px] text-slate-400 tabular-nums">
                        {graphLayout.nodes.length} nodes · {graphLayout.edges.length} edges
                      </span>
                    </div>

                    <div className="mt-2 flex-1 flex items-center justify-center">
                      <svg
                        className="w-full h-56"
                        viewBox={`0 0 ${graphLayout.width} ${graphLayout.height}`}
                      >
                        {graphLayout.edges.map((edge) => {
                          const src = graphLayout.byId.get(edge.source_agent_id);
                          const dst = graphLayout.byId.get(edge.target_agent_id);
                          if (!src || !dst) return null;
                          return (
                            <line
                              key={edge.edge_id}
                              x1={src.x}
                              y1={src.y}
                              x2={dst.x}
                              y2={dst.y}
                              stroke={edge.suspicious ? '#f43f5e' : '#22d3ee'}
                              strokeWidth={edge.suspicious ? 2 : 1.3}
                              strokeDasharray={edge.suspicious ? '4 3' : undefined}
                              opacity={0.75}
                            />
                          );
                        })}
                        {graphLayout.nodes.map((node) => (
                          <g
                            key={node.agent_id}
                            className="cursor-pointer"
                            onClick={() => setSelectedAgentId(node.agent_id)}
                          >
                            <circle
                              cx={node.x}
                              cy={node.y}
                              r={selectedAssessment?.agent_id === node.agent_id ? 14 : 11}
                              fill="#0f172a"
                              stroke={nodeFillHex(node.detection_status)}
                              strokeWidth={selectedAssessment?.agent_id === node.agent_id ? 2.5 : 1.8}
                            />
                            <text
                              x={node.x}
                              y={node.y + 3}
                              textAnchor="middle"
                              fill="#e2e8f0"
                              fontSize="8"
                              fontFamily="monospace"
                            >
                              {node.risk_score}
                            </text>
                            <text
                              x={node.x}
                              y={node.y + 24}
                              textAnchor="middle"
                              fill="#94a3b8"
                              fontSize="8.5"
                            >
                              {node.agent_id.replace('SIM-AGT-', 'SIM-')}
                            </text>
                          </g>
                        ))}
                      </svg>
                    </div>
                    {graphLayout.edges.length === 0 && (
                      <p className="text-[11px] text-slate-500 text-center">
                        No cross-agent delegation, impersonation, or coordinated edges recorded in
                        the active window.
                      </p>
                    )}
                  </div>

                  {/* Behavioral Deviation Timeline */}
                  <div className="lg:col-span-3 obsidian-glass rounded-2xl p-5 flex flex-col max-h-[320px]">
                    <h2 className="font-display text-sm font-semibold text-slate-100 pb-3 border-b border-slate-800/80">
                      Deviation Timeline
                    </h2>
                    <div className="mt-2.5 flex-1 overflow-y-auto space-y-2 pr-1">
                      {(behavioralOverview?.deviation_timeline ?? []).length === 0 ? (
                        <p className="text-xs text-slate-500 py-6 text-center">
                          No behavioral deviations recorded yet.
                        </p>
                      ) : (
                        (behavioralOverview?.deviation_timeline ?? []).slice(0, 10).map((item) => (
                          <button
                            key={item.anomaly_id}
                            type="button"
                            onClick={() => setSelectedAnomalyId(item.anomaly_id)}
                            className="w-full text-left p-2 rounded-lg bg-slate-900/60 hover:bg-slate-800/70 border border-slate-800 text-[11px]"
                          >
                            <div className="flex items-center justify-between gap-1 font-mono-tech text-[10px]">
                              <span className="text-cyan-300 truncate">{item.agent_id}</span>
                              <span className={severityTextColor(item.severity)}>
                                {item.severity}
                              </span>
                            </div>
                            <p className="text-slate-200 mt-0.5 line-clamp-2">{item.summary}</p>
                          </button>
                        ))
                      )}
                    </div>
                  </div>

                  {/* AI Analyst Advisory Panel (Strictly Non-Binding) */}
                  <div className="lg:col-span-4 obsidian-glass rounded-2xl p-5 flex flex-col justify-between space-y-3">
                    <div>
                      <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800/80">
                        <div className="flex items-center gap-2">
                          <Brain className="w-4 h-4 text-violet-300" />
                          <h2 className="font-display text-sm font-semibold text-slate-100">
                            AI Analyst Advisory
                          </h2>
                        </div>
                        <span className="font-mono-tech text-[10px] text-amber-300">
                          NON-BINDING ONLY
                        </span>
                      </div>

                      <div className="mt-3 text-xs space-y-2">
                        <div className="flex items-center justify-between font-mono-tech text-[10px] text-slate-400">
                          <span>Model: {behavioralOverview?.ai_advisory_status.model ?? 'gemini'}</span>
                          <span>
                            {activeAdvisory
                              ? activeAdvisory.status
                              : behavioralOverview?.ai_advisory_status.configured
                              ? 'READY'
                              : 'UNAVAILABLE_NO_API_KEY'}
                          </span>
                        </div>

                        {activeAdvisory?.status === 'GENERATED' && activeAdvisory.advisory ? (
                          <div className="space-y-2">
                            <p className="text-slate-200 leading-relaxed">
                              {activeAdvisory.advisory.executive_summary}
                            </p>
                            <p className="text-[11px] text-slate-400 leading-relaxed">
                              {activeAdvisory.advisory.attack_hypothesis}
                            </p>
                          </div>
                        ) : activeAdvisory?.status === 'UNAVAILABLE_NO_API_KEY' ? (
                          <p className="text-[11px] text-amber-200 bg-amber-950/30 border border-amber-500/30 rounded-lg p-2.5 leading-relaxed">
                            AI advisory unavailable (GEMINI_API_KEY not configured). Deterministic
                            behavioral anomaly detection and 8-factor risk scoring remain fully
                            operational.
                          </p>
                        ) : activeAdvisory?.status === 'BLOCKED_BY_AI_SECURITY_POLICY' ? (
                          <p className="text-[11px] text-rose-200 bg-rose-950/30 border border-rose-500/30 rounded-lg p-2.5 leading-relaxed">
                            Blocked by AI Security Policy:{' '}
                            {activeAdvisory.error_detail ||
                              'Prompt boundary or output inspection policy rejected response.'}
                          </p>
                        ) : activeAdvisory?.status === 'UPSTREAM_ERROR' ? (
                          <p className="text-[11px] text-rose-200 bg-rose-950/30 border border-rose-500/30 rounded-lg p-2.5 leading-relaxed">
                            Upstream AI advisory error: {activeAdvisory.error_detail || 'Unavailable'}.
                            Deterministic decisions are unaffected.
                          </p>
                        ) : (
                          <p className="text-[11px] text-slate-400 leading-relaxed">
                            Request an optional AI behavioral narrative for the selected agent. AI
                            advisory output cannot override deterministic authorization, risk scores,
                            or containment state.
                          </p>
                        )}
                      </div>
                    </div>

                    <div className="pt-2 border-t border-slate-800/80 space-y-2">
                      {canAnalyzeBehavioral && onRunBehavioralAnalysis && (
                        <button
                          type="button"
                          disabled={behavioralBusy}
                          onClick={() =>
                            void onRunBehavioralAnalysis({
                              agentId: selectedAssessment?.agent_id ?? null,
                              includeAiAdvisory: true,
                              includeSynthetic: true,
                            })
                          }
                          className="w-full py-2 px-3 rounded-lg bg-violet-500/15 border border-violet-400/40 hover:bg-violet-500/25 text-xs font-medium text-violet-200 disabled:opacity-50 transition-colors"
                        >
                          {behavioralBusy
                            ? 'Generating Advisory...'
                            : 'Generate Non-Binding AI Advisory'}
                        </button>
                      )}
                      <p className="text-[10px] text-slate-500">
                        can_override_deterministic_decision: false · Authority:
                        DETERMINISTIC_BEHAVIORAL_ENGINE
                      </p>
                    </div>
                  </div>
                </div>
              </>
            )}
          </>
        ) : activeTab === 'validation' ? (
          <Suspense fallback={<ViewLoadingFallback viewName="Intelligence Validation" />}>
            <IntelligenceValidationView
              validationSummary={validationSummary}
              validationRuns={validationRuns}
              activeValidationRun={activeValidationRun}
              validationBusy={validationBusy}
              validationError={validationError}
              adminAuthenticated={adminAuthenticated}
              canRunValidation={canRunValidation}
              backendConnected={backendConnected}
              onRefresh={() => onRefreshValidation?.()}
              onRunValidation={
                onRunValidation ?? (async () => null)
              }
              onSelectRun={(runId) => onSelectValidationRun?.(runId)}
              onDownloadReport={
                onDownloadValidationReport ?? (async () => undefined)
              }
              onRequestAdminModal={onRequestAdminModal}
              onNavigateModule={onNavigateModule}
            />
          </Suspense>
        ) : activeTab === 'ai-security' ? (
          <Suspense fallback={<ViewLoadingFallback viewName="AI Security Engine" />}>
            <AiSecurityDashboardPanel
              adminAuthenticated={adminAuthenticated}
              adminToken={adminToken}
              backendConnected={backendConnected}
              canDetectAiSecurity={canDetectAiSecurity}
              canSimulateAiSecurity={canSimulateAiSecurity}
              canWriteAiSecurityPolicy={canWriteAiSecurityPolicy}
              canApproveAiSecurityTools={canApproveAiSecurityTools}
              canManageAgentKeys={canManageAgentKeys}
              canDelegateAgentTrust={canDelegateAgentTrust}
              canCommunicateAgentTrust={canCommunicateAgentTrust}
              onRequestAdminModal={onRequestAdminModal}
            />
          </Suspense>
        ) : activeTab === 'reliability' ? (
          <Suspense fallback={<ViewLoadingFallback viewName="Reliability & Performance" />}>
            <ReliabilityDashboardPanel
              adminAuthenticated={adminAuthenticated}
              backendConnected={backendConnected}
              canRunValidation={canRunValidation}
              onRequestAdminModal={onRequestAdminModal}
            />
          </Suspense>
        ) : activeTab === 'heatmap' ? (
          <RiskHeatmapPanel
            behavioralOverview={behavioralOverview}
            intelligenceOverview={intelligenceOverview}
            incidents={incidents}
            attackRuns={attackRuns}
            resources={resources}
            onNavigateModule={onNavigateModule}
          />
        ) : (
          /* PRESERVED 24H TEMPORAL POSTURE & ACCESS GRAVITY MATRIX */
          <>
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
              <div className="lg:col-span-7 obsidian-glass rounded-2xl p-5 flex flex-col justify-between">
                <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
                  <div>
                    <h2 className="font-display text-base font-semibold text-slate-100">
                      Observed Temporal Posture & Anomaly Stream
                    </h2>
                    <p className="text-xs text-slate-400">
                      Derived directly from backend security events (
                      {temporalSeries.totalLive} live · {temporalSeries.totalSynthetic} synthetic).
                    </p>
                  </div>
                  <div className="font-mono-tech text-xs text-slate-200 tabular-nums">
                    {activeSlice
                      ? `${activeSlice.label} · ${activeSlice.authorized} auth · ${activeSlice.blocked} blocked`
                      : 'No events observed'}
                  </div>
                </div>

                {!temporalSeries.hasEvents || !activeSlice ? (
                  <div className="h-52 flex items-center justify-center rounded-xl bg-slate-950/70 border border-slate-800/80 px-6 text-center">
                    <p className="text-xs text-slate-400 max-w-md">
                      No telemetry events have been recorded yet. Evaluate a gateway decision or run
                      a controlled attack simulation to populate real chronological buckets.
                    </p>
                  </div>
                ) : (
                  <>
                    <svg className="w-full h-52 overflow-visible" viewBox={`0 0 ${width} ${height}`}>
                      <defs>
                        <linearGradient id="authFill" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="0%" stopColor="#22d3ee" stopOpacity="0.32" />
                          <stop offset="100%" stopColor="#22d3ee" stopOpacity="0.01" />
                        </linearGradient>
                      </defs>
                      {[0.25, 0.5, 0.75].map((f) => (
                        <line
                          key={f}
                          x1="0"
                          y1={height * f}
                          x2={width}
                          y2={height * f}
                          stroke="rgba(148,163,184,0.1)"
                          strokeWidth="1"
                        />
                      ))}
                      {authArea && <path d={authArea} fill="url(#authFill)" />}
                      {authPath && <path d={authPath} fill="none" stroke="#22d3ee" strokeWidth="2.2" />}
                      {anomPath && (
                        <path
                          d={anomPath}
                          fill="none"
                          stroke="#f43f5e"
                          strokeWidth="1.8"
                          strokeDasharray="4 4"
                        />
                      )}

                      {authPoints.map((pt, idx) => {
                        const bucket = temporalSeries.buckets[idx];
                        return (
                          <g key={`${bucket.label}-${idx}`}>
                            <circle
                              cx={pt.x}
                              cy={pt.y}
                              r={idx === safeHourIdx ? 6 : 3.5}
                              fill={idx === safeHourIdx ? '#22d3ee' : '#0f172a'}
                              stroke="#22d3ee"
                              strokeWidth="2"
                              className="cursor-pointer"
                              onClick={() => setSelectedHourIdx(idx)}
                            />
                          </g>
                        );
                      })}
                    </svg>

                    <div className="mt-2 flex items-center justify-between text-[11px] font-mono-tech text-slate-400">
                      {temporalSeries.buckets.map((slice, idx) => (
                        <button
                          key={`${slice.label}-${idx}`}
                          type="button"
                          onClick={() => setSelectedHourIdx(idx)}
                          className={`px-1.5 py-0.5 rounded transition-colors ${
                            idx === safeHourIdx
                              ? 'text-cyan-300 bg-cyan-500/15'
                              : 'hover:text-slate-200'
                          }`}
                        >
                          {slice.label}
                        </button>
                      ))}
                    </div>
                  </>
                )}
              </div>

              <div className="lg:col-span-5 obsidian-glass rounded-2xl p-5 flex flex-col">
                <div className="flex items-center justify-between gap-2 mb-2">
                  <h2 className="font-display text-base font-semibold text-slate-100">
                    Agent Polar Risk Profile
                  </h2>
                  <select
                    value={radarAgent?.id ?? ''}
                    onChange={(e) => setRadarAgentId(e.target.value)}
                    className="px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100"
                  >
                    {agents.map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name}
                      </option>
                    ))}
                  </select>
                </div>

                <div className="flex-1 flex items-center justify-center">
                  <svg width="260" height="250" viewBox="0 0 260 250">
                    {[0.33, 0.66, 1].map((scale) => (
                      <polygon
                        key={scale}
                        points={axes
                          .map((_, idx) => {
                            const ang = (idx / axes.length) * Math.PI * 2 - Math.PI / 2;
                            const r = scale * maxR;
                            return `${(cx + Math.cos(ang) * r).toFixed(1)},${(
                              cy +
                              Math.sin(ang) * r
                            ).toFixed(1)}`;
                          })
                          .join(' ')}
                        fill="none"
                        stroke="rgba(148,163,184,0.16)"
                        strokeWidth="1"
                      />
                    ))}
                    {axes.map((ax, idx) => {
                      const ang = (idx / axes.length) * Math.PI * 2 - Math.PI / 2;
                      const x2 = cx + Math.cos(ang) * maxR;
                      const y2 = cy + Math.sin(ang) * maxR;
                      const lx = cx + Math.cos(ang) * (maxR + 22);
                      const ly = cy + Math.sin(ang) * (maxR + 16);
                      return (
                        <g key={ax.label}>
                          <line
                            x1={cx}
                            y1={cy}
                            x2={x2}
                            y2={y2}
                            stroke="rgba(148,163,184,0.16)"
                            strokeWidth="1"
                          />
                          <text
                            x={lx}
                            y={ly}
                            textAnchor="middle"
                            dominantBaseline="middle"
                            fill="#94a3b8"
                            fontSize="10"
                          >
                            {ax.label}
                          </text>
                        </g>
                      );
                    })}
                    <polygon
                      points={radarPolygon}
                      fill="rgba(34, 211, 238, 0.22)"
                      stroke="#22d3ee"
                      strokeWidth="2"
                    />
                  </svg>
                </div>
              </div>
            </div>

            <div className="obsidian-glass rounded-2xl p-5">
              <div className="flex items-center justify-between mb-4">
                <div>
                  <h2 className="font-display text-base font-semibold text-slate-100">
                    Agent × Resource Access Gravity Matrix
                  </h2>
                  <p className="text-xs text-slate-400">
                    Real-time interaction intensity and trust enforcement across connected
                    enterprise systems.
                  </p>
                </div>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-xs border-collapse">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400">
                      <th className="py-2.5 px-3 text-left font-medium">Autonomous Agent</th>
                      {resources.map((res) => (
                        <th key={res.id} className="py-2.5 px-2 text-center font-medium">
                          <span className="block truncate max-w-[115px] mx-auto">
                            {res.name.split(' ')[0]}
                          </span>
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {agents.map((agent) => (
                      <tr key={agent.id} className="hover:bg-slate-900/40">
                        <td className="py-2.5 px-3 font-medium text-slate-200 whitespace-nowrap">
                          {agent.name}
                        </td>
                        {resources.map((res) => {
                          const connected = agent.connectedResources.includes(res.id);
                          const isBlocked =
                            connected &&
                            (agent.status === 'quarantined' ||
                              agent.status === 'suspicious' ||
                              res.isDecoy);
                          return (
                            <td key={res.id} className="py-2 px-2 text-center">
                              {connected ? (
                                <span
                                  className={`inline-block w-full py-1 rounded font-mono-tech text-[10px] uppercase ${
                                    isBlocked
                                      ? 'bg-rose-500/20 text-rose-300 border border-rose-500/35'
                                      : 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                                  }`}
                                >
                                  {isBlocked ? 'Blocked' : 'Active'}
                                </span>
                              ) : (
                                <span className="text-slate-700">—</span>
                              )}
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
});
