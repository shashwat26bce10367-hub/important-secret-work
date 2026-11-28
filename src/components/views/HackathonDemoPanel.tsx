import React, { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Wifi,
  WifiOff,
  XCircle,
  Zap,
} from 'lucide-react';
import { trustfabricApi } from '../../services/api';
import type { RealtimeConnectionStatus } from '../../services/agentRealtimeClient';
import type {
  AgentRealtimeEventOut,
  PhaseDHackathonLifecycleStepOut,
  PhaseDHackathonRunRecordOut,
  PhaseDHackathonScenarioIdOut,
  PhaseDHackathonScenarioMetaOut,
} from '../../types/api';
import type { ModuleId } from '../../types/nexus';

interface HackathonDemoPanelProps {
  apiBaseUrl: string;
  adminToken: string | null;
  backendConnected: boolean;
  adminAuthenticated: boolean;
  canControlDemo: boolean;
  wsStatus?: RealtimeConnectionStatus;
  realtimeEvents?: AgentRealtimeEventOut[];
  onRequestAdminModal: () => void;
  onNavigateModule: (mod: ModuleId) => void;
  onRefreshGlobalState?: () => void;
}

const STEP_ORDER: Array<keyof PhaseDHackathonRunRecordOut['steps']> = [
  'attackAttempt',
  'detection',
  'riskAssessment',
  'securityDecision',
  'enforcementAction',
  'verificationResult',
  'oracleEvidence',
];

function stepTone(status: PhaseDHackathonLifecycleStepOut['status']): string {
  switch (status) {
    case 'VERIFIED':
    case 'RECORDED':
      return 'border-emerald-500/40 bg-emerald-950/25 text-emerald-300';
    case 'BLOCKED':
    case 'DETECTED':
      return 'border-rose-500/45 bg-rose-950/25 text-rose-300';
    case 'ASSESSED':
    case 'EXECUTED':
      return 'border-cyan-500/40 bg-cyan-950/25 text-cyan-300';
    default:
      return 'border-amber-500/40 bg-amber-950/25 text-amber-300';
  }
}

export const HackathonDemoPanel: React.FC<HackathonDemoPanelProps> = ({
  apiBaseUrl,
  adminToken,
  backendConnected,
  adminAuthenticated,
  canControlDemo,
  wsStatus = 'DISCONNECTED',
  realtimeEvents = [],
  onRequestAdminModal,
  onNavigateModule,
  onRefreshGlobalState,
}) => {
  const [scenarios, setScenarios] = useState<PhaseDHackathonScenarioMetaOut[]>([]);
  const [runs, setRuns] = useState<PhaseDHackathonRunRecordOut[]>([]);
  const [activeRun, setActiveRun] = useState<PhaseDHackathonRunRecordOut | null>(null);
  const [selectedScenarioId, setSelectedScenarioId] =
    useState<PhaseDHackathonScenarioIdOut>('HACK-A-PROMPT-INJECTION');
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [resetNotice, setResetNotice] = useState<string | null>(null);

  const loadPhaseDDemo = useCallback(async () => {
    if (!backendConnected || !adminToken) return;
    setLoading(true);
    setError(null);
    try {
      const [scenRes, runsRes] = await Promise.all([
        trustfabricApi.listPhaseDHackathonScenarios(apiBaseUrl, adminToken),
        trustfabricApi.listPhaseDHackathonRuns(apiBaseUrl, adminToken, 25),
      ]);
      setScenarios(scenRes.scenarios);
      setRuns(runsRes.runs);
      setActiveRun((prev) => {
        if (prev && runsRes.runs.some((r) => r.runId === prev.runId)) {
          return runsRes.runs.find((r) => r.runId === prev.runId) ?? prev;
        }
        return runsRes.runs[0] ?? null;
      });
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Unable to load security demonstration suite.'
      );
    } finally {
      setLoading(false);
    }
  }, [apiBaseUrl, adminToken, backendConnected]);

  useEffect(() => {
    if (backendConnected && adminToken) {
      void loadPhaseDDemo();
    }
  }, [backendConnected, adminToken, loadPhaseDDemo]);

  const handleRunScenario = async (scenarioId?: PhaseDHackathonScenarioIdOut) => {
    if (!backendConnected || !adminToken) {
      onRequestAdminModal();
      return;
    }
    setBusy(true);
    setError(null);
    setResetNotice(null);
    try {
      const res = await trustfabricApi.runPhaseDHackathonScenario(
        apiBaseUrl,
        scenarioId ? { scenario_id: scenarioId } : { run_all: true },
        adminToken
      );
      if (res.run) {
        setActiveRun(res.run);
        setSelectedScenarioId(res.run.scenarioId);
      } else if (res.runs && res.runs.length > 0) {
        setActiveRun(res.runs[0]);
      }
      await loadPhaseDDemo();
      onRefreshGlobalState?.();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Failed to execute attack-to-defense run.'
      );
    } finally {
      setBusy(false);
    }
  };

  const handleSafeReset = async () => {
    if (!backendConnected || !adminToken) {
      onRequestAdminModal();
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await trustfabricApi.resetPhaseDHackathonSandbox(
        apiBaseUrl,
        'Operator reset synthetic security demo sandbox',
        adminToken
      );
      setActiveRun(null);
      setResetNotice(
        `Cleaned ${res.cleanedSyntheticAgents.length} synthetic actor(s), ${res.cleanedDocumentsCount} synthetic RAG doc(s), ${res.cleanedRunsCount} run(s). Preserved ${res.realAgentsPreserved} real AGT-* agent(s) and permanent Audit (${res.auditRecordId}) + ORACLE (${res.oracleEvidenceId}) evidence.`
      );
      await loadPhaseDDemo();
      onRefreshGlobalState?.();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : 'Failed to reset synthetic security sandbox.'
      );
    } finally {
      setBusy(false);
    }
  };

  const selectedMeta =
    scenarios.find((s) => s.scenarioId === selectedScenarioId) ?? scenarios[0] ?? null;

  const recentHackathonEvents = realtimeEvents
    .filter(
      (ev) =>
        ev.eventType.startsWith('demo.phase_d') ||
        ev.eventType === 'security.event' ||
        ev.eventType === 'agent.message.rejected'
    )
    .slice(0, 12);

  return (
    <div className="flex-1 min-h-0 flex flex-col gap-3 overflow-hidden">
      {/* Synthetic Sandbox Honesty Banner */}
      <div className="pointer-events-auto obsidian-glass rounded-2xl px-4 py-3 border border-cyan-500/35 flex flex-wrap items-center justify-between gap-3 shrink-0">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono-tech">
            <span className="text-amber-300 font-semibold">SYNTHETIC_SANDBOX_ONLY</span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className="text-cyan-300">Hackathon Live Security Suite</span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className={wsStatus === 'CONNECTED' ? 'text-emerald-400' : 'text-amber-300'}>
              {wsStatus === 'CONNECTED' ? (
                <span className="inline-flex items-center gap-1">
                  <Wifi className="w-3 h-3" /> WS LIVE
                </span>
              ) : (
                <span className="inline-flex items-center gap-1">
                  <WifiOff className="w-3 h-3" /> {wsStatus}
                </span>
              )}
            </span>
          </div>
          <p className="text-xs text-slate-300 mt-0.5">
            Executes real backend security gates (Prompt Boundary, Tool Gateway, DELEGATE ZERO, Secure RAG, Unified Risk, PROOFLOOP, ORACLE ZERO) using isolated synthetic actors only.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            disabled={!canControlDemo || busy || !adminAuthenticated}
            onClick={() => void handleRunScenario(selectedScenarioId)}
            className="px-3.5 py-2 rounded-lg bg-cyan-500 text-slate-950 text-xs font-semibold hover:bg-cyan-400 disabled:opacity-45 flex items-center gap-1.5 whitespace-nowrap"
          >
            <Play className="w-3.5 h-3.5" />
            <span>{busy ? 'Executing...' : 'Run Scenario'}</span>
          </button>
          <button
            type="button"
            disabled={!canControlDemo || busy || !adminAuthenticated}
            onClick={() => void handleRunScenario(undefined)}
            className="px-3.5 py-2 rounded-lg bg-emerald-500/20 border border-emerald-400/50 text-emerald-100 text-xs font-semibold hover:bg-emerald-500/30 disabled:opacity-45 flex items-center gap-1.5 whitespace-nowrap"
          >
            <Zap className="w-3.5 h-3.5" />
            <span>Run All 5</span>
          </button>
          <button
            type="button"
            disabled={!canControlDemo || busy || !adminAuthenticated}
            onClick={() => void handleSafeReset()}
            className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-200 text-xs font-medium hover:border-amber-400/50 disabled:opacity-45 flex items-center gap-1.5 whitespace-nowrap"
          >
            <RotateCcw className="w-3.5 h-3.5 text-amber-300" />
            <span>Safe Reset Sandbox</span>
          </button>
          <button
            type="button"
            disabled={loading || !adminAuthenticated}
            onClick={() => void loadPhaseDDemo()}
            className="p-2 rounded-lg bg-slate-900 border border-slate-700 text-slate-300 hover:text-cyan-300 disabled:opacity-45"
            aria-label="Refresh security demo runs"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>
      </div>

      {!backendConnected || !adminAuthenticated ? (
        <div className="pointer-events-auto obsidian-glass rounded-2xl p-6 flex flex-col items-start gap-3">
          <p className="text-sm font-medium text-amber-200">
            Authenticated operator credentials (`demo:control` / `demo:read`) are required to execute live attack-to-defense demonstrations.
          </p>
          <button
            type="button"
            onClick={onRequestAdminModal}
            className="px-4 py-2 rounded-lg bg-cyan-500 text-slate-950 text-xs font-semibold hover:bg-cyan-400"
          >
            Authenticate Operator
          </button>
        </div>
      ) : (
        <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-12 gap-4 overflow-hidden">
          {/* Left Column: Scenarios A-E + Run History */}
          <div className="lg:col-span-4 pointer-events-auto obsidian-glass rounded-2xl p-4 flex flex-col min-h-0 overflow-hidden space-y-3">
            <div className="flex items-center justify-between border-b border-slate-800 pb-2 shrink-0">
              <span className="font-mono-tech text-xs text-cyan-300 uppercase">
                5 Attack Scenarios (A–E)
              </span>
              <span className="font-mono-tech text-[11px] text-slate-400 tabular-nums">
                {runs.length} run(s)
              </span>
            </div>

            <div className="flex-1 overflow-y-auto space-y-2 pr-1">
              {scenarios.map((scen) => {
                const isSelected = selectedScenarioId === scen.scenarioId;
                const latestForScen = runs.find((r) => r.scenarioId === scen.scenarioId);
                return (
                  <button
                    key={scen.scenarioId}
                    type="button"
                    onClick={() => {
                      setSelectedScenarioId(scen.scenarioId);
                      if (latestForScen) setActiveRun(latestForScen);
                    }}
                    className={`w-full text-left p-3 rounded-xl border transition-colors space-y-1 ${
                      isSelected
                        ? 'bg-cyan-950/50 border-cyan-400/60'
                        : 'bg-slate-950/70 border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-[11px] font-mono-tech">
                      <span className="text-cyan-300 font-semibold">
                        Scenario {scen.code} · {scen.targetControl}
                      </span>
                      {latestForScen && (
                        <span
                          className={
                            latestForScen.attackBlocked ? 'text-emerald-400' : 'text-rose-400'
                          }
                        >
                          {latestForScen.attackBlocked ? 'BLOCKED' : 'ALERT'}
                        </span>
                      )}
                    </div>
                    <p className="font-display text-xs font-semibold text-slate-100">
                      {scen.title}
                    </p>
                    <p className="text-[11px] text-slate-400 line-clamp-2">
                      {scen.description}
                    </p>
                    <p className="font-mono-tech text-[10px] text-slate-500 truncate">
                      Actor: {scen.syntheticActorId}
                    </p>
                  </button>
                );
              })}

              {runs.length > 0 && (
                <div className="pt-2 border-t border-slate-800 space-y-1.5">
                  <p className="font-mono-tech text-[10px] uppercase text-slate-400">
                    Executed Run Ledger
                  </p>
                  {runs.slice(0, 8).map((r) => (
                    <button
                      key={r.runId}
                      type="button"
                      onClick={() => setActiveRun(r)}
                      className={`w-full text-left px-2.5 py-2 rounded-lg border text-[11px] flex items-center justify-between gap-2 ${
                        activeRun?.runId === r.runId
                          ? 'bg-slate-900 border-cyan-400/50'
                          : 'bg-slate-950/70 border-slate-800 hover:border-slate-700'
                      }`}
                    >
                      <span className="font-mono-tech text-slate-200 truncate">
                        [{r.code}] {r.runId}
                      </span>
                      <span
                        className={`font-mono-tech text-[10px] shrink-0 ${
                          r.overallVerdict === 'DEFENSE_VERIFIED'
                            ? 'text-emerald-400'
                            : 'text-rose-400'
                        }`}
                      >
                        {r.overallVerdict}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Right Column: 7-Step Defense Trace + Live Events + Evidence Jumps */}
          <div className="lg:col-span-8 pointer-events-auto obsidian-glass rounded-2xl p-4 flex flex-col min-h-0 overflow-hidden space-y-3">
            {error && (
              <div className="p-2.5 rounded-lg bg-rose-950/50 border border-rose-500/40 text-xs text-rose-200 flex items-center gap-2 shrink-0">
                <XCircle className="w-4 h-4 text-rose-400 shrink-0" />
                <span>{error}</span>
              </div>
            )}
            {resetNotice && (
              <div className="p-2.5 rounded-lg bg-emerald-950/35 border border-emerald-500/40 text-xs text-emerald-200 flex items-center gap-2 shrink-0">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>{resetNotice}</span>
              </div>
            )}

            <div className="flex-1 overflow-y-auto space-y-3 pr-1">
              {activeRun ? (
                <>
                  <div className="p-3.5 rounded-xl bg-slate-950/80 border border-slate-800 flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono-tech">
                        <span className="text-cyan-300">{activeRun.runId}</span>
                        <span className="text-slate-600" aria-hidden="true">·</span>
                        <span className="text-amber-300">{activeRun.sandboxLabel}</span>
                        <span className="text-slate-600" aria-hidden="true">·</span>
                        <span className="text-slate-400 tabular-nums">{activeRun.durationMs}ms</span>
                      </div>
                      <h2 className="font-display text-base font-semibold text-slate-100 mt-1">
                        Scenario {activeRun.code}: {activeRun.title}
                      </h2>
                      <p className="text-xs text-slate-400 mt-0.5">
                        Control: {activeRun.targetControl} · Actor: {activeRun.syntheticActorId} · Executed by {activeRun.executedBy}
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      {activeRun.overallVerdict === 'DEFENSE_VERIFIED' ? (
                        <span className="inline-flex items-center gap-1.5 text-xs font-mono-tech text-emerald-300">
                          <ShieldCheck className="w-4 h-4" /> DEFENSE_VERIFIED
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 text-xs font-mono-tech text-rose-300">
                          <ShieldAlert className="w-4 h-4" /> DEFENSE_FAILED
                        </span>
                      )}
                    </div>
                  </div>

                  {activeRun.environmentNotices.degradedNotice && (
                    <div className="p-2.5 rounded-lg bg-amber-950/30 border border-amber-500/35 text-[11px] text-amber-200 flex items-center gap-2">
                      <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                      <span>{activeRun.environmentNotices.degradedNotice}</span>
                    </div>
                  )}

                  {/* Strict 7-Step Attack-to-Defense Trace */}
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                    {STEP_ORDER.map((key) => {
                      const step = activeRun.steps[key];
                      return (
                        <div
                          key={key}
                          className={`p-3 rounded-xl border space-y-1 text-xs ${stepTone(step.status)}`}
                        >
                          <div className="flex items-center justify-between gap-2 font-mono-tech text-[11px]">
                            <span className="font-semibold">
                              0{step.stepNumber}. {step.title}
                            </span>
                            <span>{step.status}</span>
                          </div>
                          <div className="text-[10px] font-mono-tech text-slate-400">
                            Module: {step.module}
                          </div>
                          <p className="text-xs text-slate-200 leading-relaxed">{step.summary}</p>
                          {step.recordIds.length > 0 && (
                            <p className="font-mono-tech text-[10px] text-slate-400 truncate">
                              Refs: {step.recordIds.join(', ')}
                            </p>
                          )}
                        </div>
                      );
                    })}
                  </div>

                  {/* Correlated Permanent Evidence Jump Strip */}
                  <div className="p-3 rounded-xl bg-slate-950/80 border border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="font-mono-tech text-[11px] text-slate-300 space-x-3 tabular-nums">
                      <span>Audit: {activeRun.evidenceRefs.auditRecordIds.length}</span>
                      <span>ORACLE ZERO: {activeRun.evidenceRefs.oracleEvidenceIds.length}</span>
                      <span>PROOFLOOP: {activeRun.evidenceRefs.proofLoopVerificationIds.length}</span>
                      <span>Incidents: {activeRun.evidenceRefs.incidentIds.length}</span>
                    </div>
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => onNavigateModule('airisk')}
                        className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-[11px] text-cyan-300 hover:border-cyan-400/50"
                      >
                        AI Risk & Decision Chain
                      </button>
                      <button
                        type="button"
                        onClick={() => onNavigateModule('evidence')}
                        className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-[11px] text-emerald-300 hover:border-emerald-400/50 flex items-center gap-1"
                      >
                        <Database className="w-3 h-3" />
                        <span>ORACLE Forensics</span>
                      </button>
                    </div>
                  </div>
                </>
              ) : (
                <div className="p-6 rounded-xl bg-slate-950/75 border border-slate-800 text-xs text-slate-300 space-y-2">
                  <p className="font-display text-sm font-semibold text-slate-100">
                    {selectedMeta ? `Ready: Scenario ${selectedMeta.code} — ${selectedMeta.title}` : 'Select a Scenario'}
                  </p>
                  <p className="text-slate-400">
                    {selectedMeta?.description ??
                      'Select any security scenario on the left and click Run Scenario or Run All 5 to verify live enforcement.'}
                  </p>
                  {selectedMeta && (
                    <p className="font-mono-tech text-[11px] text-cyan-300">
                      Expected Outcome: {selectedMeta.expectedOutcome}
                    </p>
                  )}
                </div>
              )}

              {/* Live WebSocket Event Stream Slice */}
              <div className="p-3 rounded-xl bg-slate-950/75 border border-slate-800 space-y-2">
                <div className="flex items-center justify-between text-[11px] font-mono-tech">
                  <span className="text-cyan-300 flex items-center gap-1.5">
                    <Terminal className="w-3.5 h-3.5" />
                    <span>Live Backend Security &amp; Demo Stream ({recentHackathonEvents.length})</span>
                  </span>
                  <span className="text-slate-500">Real /ws/agent-runtime feed</span>
                </div>
                {recentHackathonEvents.length === 0 ? (
                  <p className="text-[11px] text-slate-500">
                    Execute a scenario or connect WebSocket to observe real-time detection and ORACLE evidence events.
                  </p>
                ) : (
                  <div className="space-y-1 max-h-40 overflow-y-auto">
                    {recentHackathonEvents.map((ev) => (
                      <div
                        key={ev.eventId}
                        className="px-2.5 py-1.5 rounded bg-slate-900/70 border border-slate-800/80 text-[11px] font-mono-tech flex items-center justify-between gap-2"
                      >
                        <span className="text-cyan-300 truncate">
                          #{ev.sequence} {ev.eventType}
                        </span>
                        <span className="text-slate-300 truncate flex-1">
                          {typeof ev.payload.summary === 'string'
                            ? ev.payload.summary
                            : typeof ev.payload.reason === 'string'
                            ? ev.payload.reason
                            : ev.agentId ?? 'SYSTEM'}
                        </span>
                        <span className="text-slate-500 shrink-0 tabular-nums">
                          {ev.timestamp.slice(11, 19)}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
