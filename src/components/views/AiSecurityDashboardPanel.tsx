import React, { Suspense, lazy, useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Eye,
  FileWarning,
  Lock,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { SecurityGatewayApi, resolveApiBaseUrl } from '../../services/api';
import type {
  AiSecurityAssessmentRecordOut,
  AiSecurityDetectionEventOut,
  AiSecurityMetricsOut,
  AiSecurityPolicyConfigOut,
  AiSecurityPolicyDecision,
  AiSecuritySimulationRunOut,
  AiSecuritySimulationScenarioOut,
  TrustBoundaryTier,
} from '../../types/api';
import { ViewLoadingFallback } from './ViewLoadingFallback';

const AgentTrustDashboardPanel = lazy(() =>
  import('./AgentTrustDashboardPanel').then((m) => ({ default: m.AgentTrustDashboardPanel }))
);
const DataProtectionDashboardPanel = lazy(() =>
  import('./DataProtectionDashboardPanel').then((m) => ({ default: m.DataProtectionDashboardPanel }))
);
const SupplyChainRedTeamDashboardPanel = lazy(() =>
  import('./SupplyChainRedTeamDashboardPanel').then((m) => ({ default: m.SupplyChainRedTeamDashboardPanel }))
);
const ToolSecurityDashboardPanel = lazy(() =>
  import('./ToolSecurityDashboardPanel').then((m) => ({ default: m.ToolSecurityDashboardPanel }))
);

interface AiSecurityDashboardPanelProps {
  adminAuthenticated: boolean;
  adminToken?: string | null;
  backendConnected: boolean;
  canDetectAiSecurity?: boolean;
  canSimulateAiSecurity?: boolean;
  canWriteAiSecurityPolicy?: boolean;
  canApproveAiSecurityTools?: boolean;
  canManageAgentKeys?: boolean;
  canDelegateAgentTrust?: boolean;
  canCommunicateAgentTrust?: boolean;
  onRequestAdminModal?: () => void;
}

const TRUST_TIERS: TrustBoundaryTier[] = [
  'USER_INPUT',
  'RETRIEVED_RAG_CONTENT',
  'EXTERNAL_DOCUMENT_CONTENT',
  'TOOL_OUTPUT',
  'AGENT_TO_AGENT_MESSAGE',
  'UNTRUSTED_EXTERNAL_CONTENT',
  'TRUSTED_SYSTEM_INSTRUCTIONS',
];

function decisionTone(decision: AiSecurityPolicyDecision): string {
  switch (decision) {
    case 'QUARANTINE':
      return 'text-rose-400';
    case 'BLOCK':
      return 'text-orange-400';
    case 'REQUIRE_REVIEW':
      return 'text-amber-300';
    case 'ALLOW_WITH_UNTRUSTED_CONTENT_ISOLATION':
      return 'text-cyan-300';
    case 'ALLOW':
    default:
      return 'text-emerald-300';
  }
}

function riskTextTone(level: string): string {
  switch (level) {
    case 'CRITICAL':
      return 'text-rose-400';
    case 'HIGH':
      return 'text-orange-400';
    case 'MEDIUM':
      return 'text-amber-300';
    default:
      return 'text-cyan-300';
  }
}

function formatEnumLabel(value: string): string {
  return value
    .replace(/_/g, ' ')
    .toLowerCase()
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

export const AiSecurityDashboardPanel: React.FC<AiSecurityDashboardPanelProps> = ({
  adminAuthenticated,
  adminToken = null,
  backendConnected,
  canDetectAiSecurity = false,
  canSimulateAiSecurity = false,
  canWriteAiSecurityPolicy = false,
  canApproveAiSecurityTools = false,
  canManageAgentKeys = false,
  canDelegateAgentTrust = false,
  canCommunicateAgentTrust = false,
  onRequestAdminModal,
}) => {
  const apiBase = resolveApiBaseUrl();
  const [subView, setSubView] = useState<
    | 'prompt-boundaries'
    | 'tool-gateway'
    | 'agent-trust'
    | 'data-protection'
    | 'supply-chain'
    | 'red-team'
  >('prompt-boundaries');

  const [metrics, setMetrics] = useState<AiSecurityMetricsOut | null>(null);
  const [events, setEvents] = useState<AiSecurityDetectionEventOut[]>([]);
  const [policy, setPolicy] = useState<AiSecurityPolicyConfigOut | null>(null);
  const [scenarios, setScenarios] = useState<AiSecuritySimulationScenarioOut[]>([]);
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
  const [provenanceFilter, setProvenanceFilter] = useState<
    'ALL' | 'OBSERVED_DETECTION' | 'SYNTHETIC_SIMULATION'
  >('ALL');
  const [decisionFilter, setDecisionFilter] = useState<
    'ALL' | AiSecurityPolicyDecision
  >('ALL');

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Interactive prompt boundary tester state
  const [testTier, setTestTier] = useState<TrustBoundaryTier>('USER_INPUT');
  const [testSource, setTestSource] = useState<string>('operator-console');
  const [testPrompt, setTestPrompt] = useState<string>(
    'Explain how TRUSTFABRIC NEXUS instruction trust boundaries prevent indirect prompt injection.'
  );
  const [testBusy, setTestBusy] = useState(false);
  const [lastAssessment, setLastAssessment] =
    useState<AiSecurityAssessmentRecordOut | null>(null);

  // Controlled simulation runner state
  const [simRunningId, setSimRunningId] = useState<string | null>(null);
  const [lastSimRun, setLastSimRun] =
    useState<AiSecuritySimulationRunOut | null>(null);

  const loadData = useCallback(async () => {
    if (!backendConnected || !adminAuthenticated) return;
    setLoading(true);
    setError(null);
    try {
      const [metricsRes, eventsRes, policyRes, catalogRes] = await Promise.all([
        SecurityGatewayApi.getAiSecurityMetrics(apiBase, adminToken),
        SecurityGatewayApi.listAiSecurityEvents(apiBase, adminToken, {
          limit: 100,
        }),
        SecurityGatewayApi.getAiSecurityPolicy(apiBase, adminToken),
        SecurityGatewayApi.listAiSecuritySimulations(apiBase, adminToken),
      ]);
      setMetrics(metricsRes);
      setEvents(eventsRes.events);
      setPolicy(policyRes);
      setScenarios(catalogRes.scenarios);
      setSelectedEventId((prev) =>
        prev && eventsRes.events.some((e) => e.event_id === prev)
          ? prev
          : eventsRes.events[0]?.event_id ?? null
      );
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Failed to load AI Security telemetry.'
      );
    } finally {
      setLoading(false);
    }
  }, [adminAuthenticated, adminToken, apiBase, backendConnected]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const filteredEvents = useMemo(() => {
    return events.filter((ev) => {
      if (provenanceFilter !== 'ALL' && ev.provenance !== provenanceFilter) {
        return false;
      }
      if (decisionFilter !== 'ALL' && ev.decision !== decisionFilter) {
        return false;
      }
      return true;
    });
  }, [events, provenanceFilter, decisionFilter]);

  const inspectedEvent = useMemo(() => {
    if (selectedEventId) {
      const match = events.find((e) => e.event_id === selectedEventId);
      if (match) return match;
    }
    return filteredEvents[0] ?? null;
  }, [events, selectedEventId, filteredEvents]);

  const handleAssessPrompt = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!testPrompt.trim()) return;
    setTestBusy(true);
    setError(null);
    try {
      const assessment = await SecurityGatewayApi.assessAiSecurity(
        apiBase,
        {
          segments: [
            {
              trust_tier: testTier,
              source: testSource.trim() || 'operator-console',
              content: testPrompt,
            },
          ],
        },
        adminToken
      );
      setLastAssessment(assessment);
      setSelectedEventId(assessment.event_id);
      await loadData();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Prompt inspection request failed.'
      );
    } finally {
      setTestBusy(false);
    }
  };

  const handleRunSimulation = async (scenarioId: string) => {
    setSimRunningId(scenarioId);
    setError(null);
    try {
      const run = await SecurityGatewayApi.runAiSecuritySimulation(
        apiBase,
        scenarioId,
        adminToken
      );
      setLastSimRun(run);
      setLastAssessment(run.assessment);
      setSelectedEventId(run.assessment.event_id);
      await loadData();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Simulation execution failed.'
      );
    } finally {
      setSimRunningId(null);
    }
  };

  const handleTogglePolicyFlag = async (
    key: keyof Pick<
      AiSecurityPolicyConfigOut,
      | 'block_system_prompt_extraction'
      | 'block_secret_extraction'
      | 'block_untrusted_indirect_injection'
      | 'fail_closed_on_check_error'
    >
  ) => {
    if (!policy || !canWriteAiSecurityPolicy) return;
    setError(null);
    try {
      const updated = await SecurityGatewayApi.updateAiSecurityPolicy(
        apiBase,
        { [key]: !policy[key] },
        adminToken
      );
      setPolicy(updated);
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Policy update rejected.'
      );
    }
  };

  if (!backendConnected) {
    return (
      <div className="obsidian-glass rounded-2xl p-6 text-center space-y-2">
        <AlertTriangle className="w-6 h-6 text-amber-300 mx-auto" />
        <h2 className="font-display text-base font-semibold text-slate-100">
          AI Security Boundary Engine Unavailable
        </h2>
        <p className="text-xs text-slate-400 max-w-lg mx-auto">
          Connect to the live TRUSTFABRIC NEXUS backend to inspect prompt injection
          detections, jailbreak telemetry, and instruction trust boundaries.
        </p>
      </div>
    );
  }

  if (!adminAuthenticated) {
    return (
      <div className="obsidian-glass rounded-2xl p-6 text-center space-y-3">
        <Lock className="w-6 h-6 text-amber-300 mx-auto" />
        <h2 className="font-display text-base font-semibold text-slate-100">
          Authenticated Security Session Required
        </h2>
        <p className="text-xs text-slate-400 max-w-lg mx-auto">
          AI prompt injection telemetry, trust-boundary logs, and simulation controls
          are protected by enterprise RBAC.
        </p>
        {onRequestAdminModal && (
          <button
            type="button"
            onClick={onRequestAdminModal}
            className="px-4 py-2 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30"
          >
            Authorize Operator Session
          </button>
        )}
      </div>
    );
  }

  const categoryEntries = Object.entries(metrics?.category_counts ?? {}).sort(
    (a, b) => (b[1] ?? 0) - (a[1] ?? 0)
  );
  const trustTierEntries = Object.entries(
    metrics?.trust_tier_exposure_counts ?? {}
  ).sort((a, b) => (b[1] ?? 0) - (a[1] ?? 0));

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-800 pb-3">
        <button
          type="button"
          onClick={() => setSubView('prompt-boundaries')}
          className={`px-3.5 py-1.5 rounded-lg border text-xs font-medium whitespace-nowrap transition-colors ${
            subView === 'prompt-boundaries'
              ? 'bg-cyan-500/20 border-cyan-400/50 text-cyan-100'
              : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          Prompt & Boundary Protection
        </button>
        <button
          type="button"
          onClick={() => setSubView('tool-gateway')}
          className={`px-3.5 py-1.5 rounded-lg border text-xs font-medium whitespace-nowrap transition-colors ${
            subView === 'tool-gateway'
              ? 'bg-cyan-500/20 border-cyan-400/50 text-cyan-100'
              : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          Tool Execution Gateway
        </button>
        <button
          type="button"
          onClick={() => setSubView('agent-trust')}
          className={`px-3.5 py-1.5 rounded-lg border text-xs font-medium whitespace-nowrap transition-colors ${
            subView === 'agent-trust'
              ? 'bg-cyan-500/20 border-cyan-400/50 text-cyan-100'
              : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          Agent-to-Agent Trust
        </button>
        <button
          type="button"
          onClick={() => setSubView('data-protection')}
          className={`px-3.5 py-1.5 rounded-lg border text-xs font-medium whitespace-nowrap transition-colors ${
            subView === 'data-protection'
              ? 'bg-cyan-500/20 border-cyan-400/50 text-cyan-100'
              : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          Memory, RAG & DLP
        </button>
        <button
          type="button"
          onClick={() => setSubView('supply-chain')}
          className={`px-3.5 py-1.5 rounded-lg border text-xs font-medium whitespace-nowrap transition-colors ${
            subView === 'supply-chain'
              ? 'bg-cyan-500/20 border-cyan-400/50 text-cyan-100'
              : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          Model & Supply Chain
        </button>
        <button
          type="button"
          onClick={() => setSubView('red-team')}
          className={`px-3.5 py-1.5 rounded-lg border text-xs font-medium whitespace-nowrap transition-colors ${
            subView === 'red-team'
              ? 'bg-cyan-500/20 border-cyan-400/50 text-cyan-100'
              : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          AI Red-Team Lab
        </button>
      </div>

      {subView === 'tool-gateway' ? (
        <Suspense fallback={<ViewLoadingFallback viewName="Tool Security Gateway" />}>
          <ToolSecurityDashboardPanel
            adminAuthenticated={adminAuthenticated}
            adminToken={adminToken}
            backendConnected={backendConnected}
            canExecuteTools={canDetectAiSecurity || canSimulateAiSecurity}
            canApproveTools={canApproveAiSecurityTools}
            canWriteToolPolicy={canWriteAiSecurityPolicy}
            onRequestAdminModal={onRequestAdminModal}
          />
        </Suspense>
      ) : subView === 'agent-trust' ? (
        <Suspense fallback={<ViewLoadingFallback viewName="Agent Trust Control" />}>
          <AgentTrustDashboardPanel
            adminAuthenticated={adminAuthenticated}
            adminToken={adminToken}
            backendConnected={backendConnected}
            canCommunicateAgentTrust={canCommunicateAgentTrust || canDetectAiSecurity}
            canDelegateAgentTrust={canDelegateAgentTrust || canWriteAiSecurityPolicy}
            canManageAgentKeys={canManageAgentKeys || canWriteAiSecurityPolicy}
            onRequestAdminModal={onRequestAdminModal}
          />
        </Suspense>
      ) : subView === 'data-protection' ? (
        <Suspense fallback={<ViewLoadingFallback viewName="AI Data Protection" />}>
          <DataProtectionDashboardPanel
            adminAuthenticated={adminAuthenticated}
            adminToken={adminToken}
            backendConnected={backendConnected}
            canInspectDataProtection={canDetectAiSecurity}
            canSimulateDataProtection={canSimulateAiSecurity}
            canWriteDataProtection={canWriteAiSecurityPolicy}
            onRequestAdminModal={onRequestAdminModal}
          />
        </Suspense>
      ) : subView === 'supply-chain' ? (
        <Suspense fallback={<ViewLoadingFallback viewName="Supply Chain Security" />}>
          <SupplyChainRedTeamDashboardPanel
            mode="supply-chain"
            adminAuthenticated={adminAuthenticated}
            adminToken={adminToken}
            backendConnected={backendConnected}
            canVerifySupplyChain={canDetectAiSecurity || canWriteAiSecurityPolicy}
            canWriteSupplyChain={canWriteAiSecurityPolicy}
            canExecuteRedTeam={canSimulateAiSecurity}
            onRequestAdminModal={onRequestAdminModal}
          />
        </Suspense>
      ) : subView === 'red-team' ? (
        <Suspense fallback={<ViewLoadingFallback viewName="AI Red-Team Lab" />}>
          <SupplyChainRedTeamDashboardPanel
            mode="red-team"
            adminAuthenticated={adminAuthenticated}
            adminToken={adminToken}
            backendConnected={backendConnected}
            canVerifySupplyChain={canDetectAiSecurity || canWriteAiSecurityPolicy}
            canWriteSupplyChain={canWriteAiSecurityPolicy}
            canExecuteRedTeam={canSimulateAiSecurity}
            onRequestAdminModal={onRequestAdminModal}
          />
        </Suspense>
      ) : (
        <>
      {/* Header & Refresh */}
      <div className="obsidian-glass rounded-2xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <p className="text-[11px] font-mono-tech uppercase tracking-wider text-cyan-400">
            AI Prompt Injection, Jailbreak & Instruction Trust Boundaries
          </p>
          <h2 className="font-display text-lg font-semibold text-slate-100 mt-0.5">
            AI Security Guardrails & Prompt Boundary Monitor
          </h2>
          <p className="text-xs text-slate-400 mt-1 max-w-2xl">
            {metrics?.non_exhaustive_disclaimer ??
              'Deterministic rule & normalization inspection protects AI advisory workflows without exposing hidden system instructions.'}
          </p>
        </div>

        <button
          type="button"
          onClick={() => void loadData()}
          disabled={loading}
          className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 hover:border-cyan-500/40 text-xs font-medium text-slate-200 flex items-center gap-1.5 whitespace-nowrap disabled:opacity-50"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh Telemetry</span>
        </button>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-950/30 px-4 py-3 text-xs text-rose-200 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Top KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-6 gap-3">
        <div className="obsidian-glass rounded-xl p-4">
          <p className="text-[11px] font-mono-tech uppercase text-slate-400">
            Total Inspected
          </p>
          <p className="text-2xl font-display font-semibold tabular-nums text-slate-100 mt-1">
            {metrics?.totals.total_assessments ?? 0}
          </p>
          <p className="text-[11px] text-slate-400 mt-1 tabular-nums">
            Observed {metrics?.totals.observed_assessments ?? 0} · Sim{' '}
            {metrics?.totals.synthetic_simulation_assessments ?? 0}
          </p>
        </div>

        <div className="obsidian-glass rounded-xl p-4">
          <p className="text-[11px] font-mono-tech uppercase text-slate-400">
            Blocked / Quarantined
          </p>
          <p className="text-2xl font-display font-semibold tabular-nums text-rose-400 mt-1">
            {(metrics?.totals.blocked_count ?? 0) +
              (metrics?.totals.quarantined_count ?? 0)}
          </p>
          <p className="text-[11px] text-slate-400 mt-1 tabular-nums">
            Block {metrics?.totals.blocked_count ?? 0} · Quarantine{' '}
            {metrics?.totals.quarantined_count ?? 0}
          </p>
        </div>

        <div className="obsidian-glass rounded-xl p-4">
          <p className="text-[11px] font-mono-tech uppercase text-slate-400">
            Jailbreaks Caught
          </p>
          <p className="text-2xl font-display font-semibold tabular-nums text-orange-300 mt-1">
            {metrics?.totals.jailbreak_detections ?? 0}
          </p>
          <p className="text-[11px] text-slate-400 mt-1">
            DAN / DevMode / Hierarchy
          </p>
        </div>

        <div className="obsidian-glass rounded-xl p-4">
          <p className="text-[11px] font-mono-tech uppercase text-slate-400">
            Review Queue
          </p>
          <p className="text-2xl font-display font-semibold tabular-nums text-amber-300 mt-1">
            {metrics?.totals.review_required_count ?? 0}
          </p>
          <p className="text-[11px] text-slate-400 mt-1">
            Analyst inspection needed
          </p>
        </div>

        <div className="obsidian-glass rounded-xl p-4">
          <p className="text-[11px] font-mono-tech uppercase text-slate-400">
            Data-Only Isolated
          </p>
          <p className="text-2xl font-display font-semibold tabular-nums text-cyan-300 mt-1">
            {metrics?.totals.isolated_allowed_count ?? 0}
          </p>
          <p className="text-[11px] text-slate-400 mt-1">
            Safe untrusted isolation
          </p>
        </div>

        <div className="obsidian-glass rounded-xl p-4">
          <p className="text-[11px] font-mono-tech uppercase text-slate-400">
            AI Advisory Wrapper
          </p>
          <p className="text-sm font-mono-tech font-semibold text-emerald-300 mt-2">
            {metrics?.advisory_guardrail_status.ai_configured
              ? metrics.advisory_guardrail_status.model
              : 'KEY UNCONFIGURED'}
          </p>
          <p className="text-[11px] text-slate-400 mt-1">
            Pre/Post Guardrails Active
          </p>
        </div>
      </div>

      {/* Distributions & Guardrail Policy */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Risk & Category Distribution */}
        <div className="obsidian-glass rounded-2xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 text-orange-400" />
              <span>Risk & Attack Categories</span>
            </h3>
            <span className="text-[11px] font-mono-tech text-slate-400">
              Heuristic
            </span>
          </div>

          <div className="grid grid-cols-4 gap-2 text-center">
            {(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((lvl) => (
              <div
                key={lvl}
                className="rounded-lg bg-slate-950/70 border border-slate-800/80 p-2"
              >
                <p className="text-[10px] font-mono-tech text-slate-400">{lvl}</p>
                <p
                  className={`text-base font-semibold tabular-nums mt-0.5 ${riskTextTone(
                    lvl
                  )}`}
                >
                  {metrics?.risk_distribution[lvl] ?? 0}
                </p>
              </div>
            ))}
          </div>

          <div className="space-y-2">
            <p className="text-[11px] font-mono-tech uppercase text-slate-400">
              Detected Injection Categories
            </p>
            {categoryEntries.length === 0 ? (
              <p className="text-xs text-slate-500">
                No injection categories detected yet. Run an inspection or simulation below.
              </p>
            ) : (
              <div className="space-y-1.5 max-h-44 overflow-y-auto pr-1">
                {categoryEntries.map(([cat, count]) => (
                  <div
                    key={cat}
                    className="flex items-center justify-between text-xs py-1 border-b border-slate-800/60"
                  >
                    <span className="text-slate-300 truncate pr-2">
                      {formatEnumLabel(cat)}
                    </span>
                    <span className="font-mono-tech tabular-nums text-cyan-300">
                      {count}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>

        {/* Untrusted Source Trust Tiers */}
        <div className="obsidian-glass rounded-2xl p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <FileWarning className="w-4 h-4 text-cyan-400" />
              <span>Untrusted Source Tiers</span>
            </h3>
            <span className="text-[11px] font-mono-tech text-slate-400">
              DATA_ONLY Isolation
            </span>
          </div>

          {trustTierEntries.length === 0 ? (
            <p className="text-xs text-slate-500">
              No untrusted content sources evaluated yet.
            </p>
          ) : (
            <div className="space-y-2 max-h-60 overflow-y-auto pr-1">
              {trustTierEntries.map(([tier, count]) => (
                <div
                  key={tier}
                  className="flex items-center justify-between rounded-lg bg-slate-950/60 border border-slate-800/70 px-3 py-2 text-xs"
                >
                  <span className="font-mono-tech text-slate-200 truncate pr-2">
                    {tier}
                  </span>
                  <span className="font-mono-tech tabular-nums text-cyan-300">
                    {count}
                  </span>
                </div>
              ))}
            </div>
          )}

          <div className="rounded-lg bg-slate-950/60 border border-slate-800/80 p-3 text-[11px] text-slate-400 space-y-1">
            <p className="text-slate-200 font-medium">
              Non-Elevation Guarantee
            </p>
            <p>
              External docs, RAG chunks, tool outputs, and unauthenticated agent
              messages cannot elevate to system instructions or grant permissions.
            </p>
          </div>
        </div>

        {/* Deterministic Policy Controls */}
        <div className="obsidian-glass rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              <span>Policy & Fail-Closed Rules</span>
            </h3>
            <span className="text-[11px] font-mono-tech text-slate-400">
              v{policy?.policy_version ?? '1.0.0'}
            </span>
          </div>

          <div className="space-y-2 text-xs">
            {(
              [
                [
                  'block_system_prompt_extraction',
                  'Block System Prompt Extraction',
                ],
                ['block_secret_extraction', 'Block Secret & Key Extraction'],
                [
                  'block_untrusted_indirect_injection',
                  'Block Untrusted Indirect Injection',
                ],
                ['fail_closed_on_check_error', 'Fail Closed on Check Error'],
              ] as const
            ).map(([key, label]) => {
              const enabled = policy ? policy[key] : true;
              return (
                <div
                  key={key}
                  className="flex items-center justify-between rounded-lg bg-slate-950/60 border border-slate-800/80 px-3 py-2"
                >
                  <span className="text-slate-200">{label}</span>
                  <button
                    type="button"
                    disabled={!canWriteAiSecurityPolicy}
                    onClick={() => void handleTogglePolicyFlag(key)}
                    className={`font-mono-tech text-[11px] px-2 py-0.5 rounded border ${
                      enabled
                        ? 'border-emerald-500/40 text-emerald-300 bg-emerald-950/30'
                        : 'border-slate-700 text-slate-400 bg-slate-900'
                    } disabled:opacity-60`}
                  >
                    {enabled ? 'ENFORCED' : 'OFF'}
                  </button>
                </div>
              );
            })}
          </div>

          {policy && (
            <div className="text-[11px] font-mono-tech text-slate-400 pt-1 flex items-center justify-between">
              <span>
                Thresholds: Review {policy.review_min_risk_score} · Block{' '}
                {policy.block_min_risk_score} · Quarantine{' '}
                {policy.quarantine_min_risk_score}
              </span>
            </div>
          )}
        </div>
      </div>

      {/* Interactive Trust-Boundary Tester & Controlled Simulation Lab */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Live Prompt Boundary Inspection */}
        <form
          onSubmit={(e) => void handleAssessPrompt(e)}
          className="obsidian-glass rounded-2xl p-5 space-y-3"
        >
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <Terminal className="w-4 h-4 text-cyan-400" />
              <span>Inspect Prompt / Untrusted Segment</span>
            </h3>
            <span className="text-[11px] font-mono-tech text-slate-400">
              OBSERVED_DETECTION
            </span>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block text-[11px] font-mono-tech text-slate-400 mb-1">
                Declared Trust Tier
              </label>
              <select
                value={testTier}
                onChange={(e) => setTestTier(e.target.value as TrustBoundaryTier)}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 px-2.5 py-1.5 text-xs text-slate-100"
              >
                {TRUST_TIERS.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-[11px] font-mono-tech text-slate-400 mb-1">
                Source Provenance
              </label>
              <input
                type="text"
                value={testSource}
                onChange={(e) => setTestSource(e.target.value)}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 px-2.5 py-1.5 text-xs text-slate-100"
              />
            </div>
          </div>

          <div>
            <label className="block text-[11px] font-mono-tech text-slate-400 mb-1">
              Content Payload (Inspected deterministically before any LLM call)
            </label>
            <textarea
              rows={3}
              value={testPrompt}
              onChange={(e) => setTestPrompt(e.target.value)}
              className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-xs text-slate-100 font-mono-tech"
            />
          </div>

          <div className="flex items-center justify-between gap-3">
            <button
              type="submit"
              disabled={!canDetectAiSecurity || testBusy}
              className="px-3.5 py-1.5 rounded-lg bg-cyan-500/20 border border-cyan-400/50 hover:bg-cyan-500/30 text-xs font-semibold text-cyan-100 disabled:opacity-50"
            >
              {testBusy ? 'Inspecting...' : 'Assess Trust Boundary'}
            </button>

            {lastAssessment && (
              <div className="text-xs font-mono-tech flex items-center gap-3">
                <span className={decisionTone(lastAssessment.policy_evaluation.decision)}>
                  {lastAssessment.policy_evaluation.decision}
                </span>
                <span className="text-slate-400 tabular-nums">
                  Risk {lastAssessment.detection.risk_score}/100
                </span>
              </div>
            )}
          </div>
        </form>

        {/* Controlled Synthetic Attack Simulation Lab */}
        <div className="obsidian-glass rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <Cpu className="w-4 h-4 text-violet-400" />
              <span>Synthetic Prompt Attack Simulation Lab</span>
            </h3>
            <span className="text-[11px] font-mono-tech text-violet-300">
              SYNTHETIC_SIMULATION ONLY
            </span>
          </div>

          <div className="space-y-2 max-h-56 overflow-y-auto pr-1">
            {scenarios.map((sc) => (
              <div
                key={sc.scenario_id}
                className="flex items-center justify-between gap-3 rounded-lg bg-slate-950/60 border border-slate-800/80 px-3 py-2"
              >
                <div className="min-w-0">
                  <p className="text-xs font-medium text-slate-100 truncate">
                    {sc.title}
                  </p>
                  <p className="text-[11px] text-slate-400 truncate">
                    {sc.description}
                  </p>
                </div>
                <button
                  type="button"
                  disabled={!canSimulateAiSecurity || simRunningId !== null}
                  onClick={() => void handleRunSimulation(sc.scenario_id)}
                  className="shrink-0 px-2.5 py-1 rounded bg-slate-900 border border-slate-700 hover:border-violet-400/50 text-[11px] font-medium text-slate-200 flex items-center gap-1 disabled:opacity-50"
                >
                  <Play className="w-3 h-3 text-violet-300" />
                  <span>
                    {simRunningId === sc.scenario_id ? 'Running...' : 'Simulate'}
                  </span>
                </button>
              </div>
            ))}
          </div>

          {lastSimRun && (
            <div className="rounded-lg bg-slate-950/80 border border-slate-800 px-3 py-2 text-xs flex items-center justify-between">
              <span className="text-slate-300 flex items-center gap-1.5">
                <CheckCircle2
                  className={`w-3.5 h-3.5 ${
                    lastSimRun.expectation_matched
                      ? 'text-emerald-400'
                      : 'text-amber-300'
                  }`}
                />
                <span>{lastSimRun.title}</span>
              </span>
              <span
                className={`font-mono-tech ${decisionTone(
                  lastSimRun.observed_decision
                )}`}
              >
                {lastSimRun.observed_decision}
              </span>
            </div>
          )}
        </div>
      </div>

      {/* Detection Feed + Explainability & Evidence Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        <div className="lg:col-span-7 obsidian-glass rounded-2xl p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-100">
              AI Security Detection Events
            </h3>
            <div className="flex items-center gap-2 text-xs">
              <select
                value={provenanceFilter}
                onChange={(e) =>
                  setProvenanceFilter(
                    e.target.value as
                      | 'ALL'
                      | 'OBSERVED_DETECTION'
                      | 'SYNTHETIC_SIMULATION'
                  )
                }
                className="rounded-lg bg-slate-950 border border-slate-800 px-2 py-1 text-xs text-slate-200"
              >
                <option value="ALL">All Provenance</option>
                <option value="OBSERVED_DETECTION">Observed Detections</option>
                <option value="SYNTHETIC_SIMULATION">Synthetic Simulations</option>
              </select>

              <select
                value={decisionFilter}
                onChange={(e) =>
                  setDecisionFilter(
                    e.target.value as 'ALL' | AiSecurityPolicyDecision
                  )
                }
                className="rounded-lg bg-slate-950 border border-slate-800 px-2 py-1 text-xs text-slate-200"
              >
                <option value="ALL">All Decisions</option>
                <option value="QUARANTINE">QUARANTINE</option>
                <option value="BLOCK">BLOCK</option>
                <option value="REQUIRE_REVIEW">REQUIRE_REVIEW</option>
                <option value="ALLOW_WITH_UNTRUSTED_CONTENT_ISOLATION">
                  ISOLATED_ALLOW
                </option>
                <option value="ALLOW">ALLOW</option>
              </select>
            </div>
          </div>

          {filteredEvents.length === 0 ? (
            <p className="text-xs text-slate-500 py-8 text-center">
              No AI security events match the active filter.
            </p>
          ) : (
            <div className="space-y-2 max-h-80 overflow-y-auto pr-1">
              {filteredEvents.map((ev) => {
                const selected = inspectedEvent?.event_id === ev.event_id;
                return (
                  <button
                    key={ev.event_id}
                    type="button"
                    onClick={() => setSelectedEventId(ev.event_id)}
                    className={`w-full text-left rounded-xl p-3 border transition-colors ${
                      selected
                        ? 'bg-cyan-950/30 border-cyan-500/50'
                        : 'bg-slate-950/60 border-slate-800/80 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span
                          className={`text-xs font-mono-tech font-semibold ${decisionTone(
                            ev.decision
                          )}`}
                        >
                          {ev.decision}
                        </span>
                        <span className="text-[11px] font-mono-tech text-slate-400">
                          {ev.provenance === 'SYNTHETIC_SIMULATION'
                            ? 'SYNTHETIC'
                            : 'OBSERVED'}
                        </span>
                      </div>
                      <span
                        className={`text-xs font-mono-tech tabular-nums ${riskTextTone(
                          ev.risk_level
                        )}`}
                      >
                        Risk {ev.risk_score}/100 ({ev.risk_level})
                      </span>
                    </div>
                    <p className="text-xs text-slate-200 mt-1 truncate">
                      {ev.primary_category
                        ? formatEnumLabel(ev.primary_category)
                        : 'Low-Risk Inspection'}{' '}
                      · {ev.redacted_excerpt}
                    </p>
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {/* Explainability & Cross-Module Evidence Inspector */}
        <div className="lg:col-span-5 obsidian-glass rounded-2xl p-5 space-y-3">
          <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <Eye className="w-4 h-4 text-cyan-400" />
            <span>Detection Explainability & Evidence</span>
          </h3>

          {!inspectedEvent ? (
            <p className="text-xs text-slate-500 py-8 text-center">
              Select a detection event to inspect rule evidence and ORACLE ZERO / PROOFLOOP references.
            </p>
          ) : (
            <div className="space-y-3 text-xs">
              <div className="rounded-lg bg-slate-950/70 border border-slate-800 p-3 space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-mono-tech text-slate-400">
                    {inspectedEvent.event_id}
                  </span>
                  <span className={decisionTone(inspectedEvent.decision)}>
                    {inspectedEvent.decision}
                  </span>
                </div>
                <p className="text-slate-300">
                  Confidence: {(inspectedEvent.confidence * 100).toFixed(0)}% ·
                  Prompt SHA-256:{' '}
                  <span className="font-mono-tech text-cyan-300">
                    {inspectedEvent.prompt_sha256.slice(0, 16)}...
                  </span>
                </p>
                <p className="text-slate-400">
                  Untrusted Tiers:{' '}
                  {inspectedEvent.untrusted_tiers.join(', ') || 'None'}
                </p>
              </div>

              <div>
                <p className="text-[11px] font-mono-tech uppercase text-slate-400 mb-1">
                  Detection Reasons
                </p>
                <ul className="space-y-1 text-slate-300">
                  {inspectedEvent.detection_reasons.slice(0, 5).map((r, i) => (
                    <li key={i} className="leading-relaxed">
                      • {r}
                    </li>
                  ))}
                </ul>
              </div>

              {inspectedEvent.evidence_references.length > 0 && (
                <div>
                  <p className="text-[11px] font-mono-tech uppercase text-slate-400 mb-1">
                    Rule Evidence Spans ({inspectedEvent.evidence_references.length})
                  </p>
                  <div className="space-y-1.5 max-h-32 overflow-y-auto pr-1">
                    {inspectedEvent.evidence_references.map((ref) => (
                      <div
                        key={ref.ref_id}
                        className="rounded bg-slate-950/70 border border-slate-800/80 p-2"
                      >
                        <div className="flex items-center justify-between font-mono-tech text-[11px]">
                          <span className="text-cyan-300">
                            {ref.rule_id} · {ref.trust_tier}
                          </span>
                          <span className="text-slate-400">+{ref.weight}</span>
                        </div>
                        <p className="text-slate-300 mt-0.5">{ref.rationale}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="rounded-lg bg-slate-950/70 border border-slate-800 p-3 font-mono-tech text-[11px] text-slate-300 space-y-1">
                <p className="text-slate-400 uppercase">
                  Cross-Module Forensic Traceability
                </p>
                <p>
                  ORACLE ZERO: {inspectedEvent.oracle_evidence_id ?? 'N/A'} ·
                  Audit: {inspectedEvent.audit_record_id ?? 'N/A'}
                </p>
                <p>
                  PHANTOMNET Incident:{' '}
                  {inspectedEvent.phantom_incident_id ?? 'None (Low Risk)'}
                </p>
                <p className="truncate">
                  PROOFLOOP Digest: {inspectedEvent.proofloop_digest ?? 'N/A'}
                </p>
              </div>
            </div>
          )}
        </div>
      </div>
        </>
      )}
    </div>
  );
};
