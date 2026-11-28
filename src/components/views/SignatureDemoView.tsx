import React, { useMemo, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Download,
  Eye,
  FileCode2,
  Maximize2,
  Minimize2,
  Pause,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Square,
  StepForward,
  XCircle,
} from 'lucide-react';
import type {
  DemoLifecycleStageName,
  DemoPlaybackSpeed,
  DemoResetResultOut,
  DemoRunRecordOut,
  DemoScenarioDefinitionOut,
  DemoScenarioId,
  DemoStageExecutionStatus,
  DemoStatusOut,
  DemoVerdictOutcome,
  ResponseMode,
} from '../../types/api';

interface SignatureDemoViewProps {
  scenarios: DemoScenarioDefinitionOut[];
  demoStatus: DemoStatusOut | null;
  activeRun: DemoRunRecordOut | null;
  demoRuns: DemoRunRecordOut[];
  selectedScenarioId: DemoScenarioId;
  playbackSpeed: DemoPlaybackSpeed;
  selectedResponseMode: ResponseMode;
  autoApproveSynthetic: boolean;
  includeAiAdvisory: boolean;
  demoBusy: boolean;
  demoError: string | null;
  lastResetResult: DemoResetResultOut | null;
  presentationMode: boolean;
  backendConnected: boolean;
  adminAuthenticated: boolean;
  canControlDemo: boolean;
  canConfigureResponse: boolean;
  canApproveOrExecuteResponse: boolean;
  onSelectScenario: (id: DemoScenarioId) => void;
  onChangePlaybackSpeed: (speed: DemoPlaybackSpeed) => void;
  onChangeResponseMode: (mode: ResponseMode) => void;
  onToggleAutoApproveSynthetic: (val: boolean) => void;
  onToggleIncludeAiAdvisory: (val: boolean) => void;
  onInitializeDemo: () => Promise<void>;
  onStartDemo: (stepByStep: boolean) => Promise<void>;
  onAdvanceDemo: () => Promise<void>;
  onPauseDemo: () => Promise<void>;
  onResumeDemo: () => Promise<void>;
  onStopDemo: () => Promise<void>;
  onRestartDemo: () => Promise<void>;
  onResetDemo: () => Promise<void>;
  onApproveRunResponse: (runId: string) => Promise<void>;
  onSelectRun: (run: DemoRunRecordOut) => void;
  onFetchJsonReport: (runId: string) => Promise<Record<string, unknown> | null>;
  onFetchHtmlReport: (runId: string) => Promise<string | null>;
  onTogglePresentationMode: (next: boolean) => void;
  onRequestAdminModal: () => void;
}

const ALL_STAGES: readonly DemoLifecycleStageName[] = [
  'INITIALIZATION',
  'ATTACK_INITIATION',
  'IDENTITY_VALIDATION',
  'AUTHORIZATION',
  'DATA_SECURITY',
  'THREAT_DETECTION',
  'BEHAVIORAL_INTELLIGENCE',
  'UNIFIED_CORRELATION',
  'RESPONSE_DECISION',
  'RESPONSE_EXECUTION',
  'PROOFLOOP_VERIFICATION',
  'ORACLE_ZERO_EVIDENCE',
  'FINAL_VERDICT',
];

function stageStatusStyle(status: DemoStageExecutionStatus): string {
  switch (status) {
    case 'COMPLETED':
      return 'text-emerald-300 border-emerald-500/40 bg-emerald-950/35';
    case 'BLOCKED':
      return 'text-amber-300 border-amber-500/45 bg-amber-950/35';
    case 'FAILED':
      return 'text-rose-300 border-rose-500/45 bg-rose-950/35';
    case 'INCOMPLETE':
      return 'text-orange-300 border-orange-500/40 bg-orange-950/30';
    default:
      return 'text-slate-400 border-slate-700 bg-slate-900/50';
  }
}

function verdictStyle(outcome: DemoVerdictOutcome | null): string {
  switch (outcome) {
    case 'ATTACK_CONTAINED_AND_VERIFIED':
    case 'ATTACK_BLOCKED_AND_VERIFIED':
      return 'border-emerald-500/50 bg-emerald-950/40 text-emerald-200';
    case 'ATTACK_DETECTED_RESPONSE_PENDING':
    case 'ATTACK_BLOCKED_EVIDENCE_INCOMPLETE':
      return 'border-amber-500/50 bg-amber-950/40 text-amber-200';
    case 'ATTACK_DETECTED_RESPONSE_FAILED':
    case 'DEMONSTRATION_FAILED':
    case 'DEMONSTRATION_INCOMPLETE':
      return 'border-rose-500/50 bg-rose-950/40 text-rose-200';
    default:
      return 'border-slate-700 bg-slate-900/60 text-slate-300';
  }
}

interface EightStageLifecycleStep {
  id: string;
  label: string;
  mappedStages: readonly DemoLifecycleStageName[];
}

const E2E_EIGHT_STAGES: readonly EightStageLifecycleStep[] = [
  { id: 'ATTACK', label: '1. Attack', mappedStages: ['INITIALIZATION', 'ATTACK_INITIATION'] },
  {
    id: 'DETECT',
    label: '2. Detect',
    mappedStages: ['IDENTITY_VALIDATION', 'AUTHORIZATION', 'DATA_SECURITY', 'THREAT_DETECTION'],
  },
  {
    id: 'ANALYZE',
    label: '3. Analyze',
    mappedStages: ['BEHAVIORAL_INTELLIGENCE', 'UNIFIED_CORRELATION'],
  },
  { id: 'DECIDE', label: '4. Decide', mappedStages: ['RESPONSE_DECISION'] },
  { id: 'RESPOND', label: '5. Respond', mappedStages: ['RESPONSE_EXECUTION'] },
  { id: 'VERIFY', label: '6. Verify', mappedStages: ['PROOFLOOP_VERIFICATION'] },
  { id: 'RECORD', label: '7. Record', mappedStages: ['ORACLE_ZERO_EVIDENCE'] },
  { id: 'REPORT', label: '8. Report', mappedStages: ['FINAL_VERDICT'] },
] as const;

function getEightStageStatus(
  activeRun: DemoRunRecordOut | null,
  step: EightStageLifecycleStep
): 'COMPLETED' | 'BLOCKED' | 'FAILED' | 'RUNNING' | 'PENDING' {
  if (!activeRun) return 'PENDING';
  const entries = activeRun.timeline.filter((t) => step.mappedStages.includes(t.stage));
  if (entries.some((e) => e.execution_status === 'FAILED')) return 'FAILED';
  if (entries.some((e) => e.execution_status === 'BLOCKED')) return 'BLOCKED';
  const isCurrent =
    activeRun.current_stage && step.mappedStages.includes(activeRun.current_stage);
  if (isCurrent && activeRun.status === 'RUNNING') return 'RUNNING';
  if (
    entries.length > 0 &&
    (entries.every(
      (e) =>
        e.execution_status === 'COMPLETED' ||
        e.execution_status === 'NOT_TRIGGERED'
    ) ||
      activeRun.status === 'COMPLETED')
  ) {
    return 'COMPLETED';
  }
  return 'PENDING';
}

function eightStageStatusBadgeClass(
  status: 'COMPLETED' | 'BLOCKED' | 'FAILED' | 'RUNNING' | 'PENDING'
): string {
  switch (status) {
    case 'COMPLETED':
      return 'border-emerald-500/60 bg-emerald-950/50 text-emerald-300';
    case 'BLOCKED':
      return 'border-amber-500/60 bg-amber-950/50 text-amber-300';
    case 'FAILED':
      return 'border-rose-500/60 bg-rose-950/50 text-rose-300';
    case 'RUNNING':
      return 'border-cyan-400/80 bg-cyan-950/60 text-cyan-200';
    default:
      return 'border-slate-800 bg-slate-900/60 text-slate-500';
  }
}

function triggerFileDownload(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export const SignatureDemoView: React.FC<SignatureDemoViewProps> = ({
  scenarios,
  demoStatus,
  activeRun,
  demoRuns,
  selectedScenarioId,
  playbackSpeed,
  selectedResponseMode,
  autoApproveSynthetic,
  includeAiAdvisory,
  demoBusy,
  demoError,
  lastResetResult,
  presentationMode,
  backendConnected,
  adminAuthenticated,
  canControlDemo,
  canConfigureResponse,
  canApproveOrExecuteResponse,
  onSelectScenario,
  onChangePlaybackSpeed,
  onChangeResponseMode,
  onToggleAutoApproveSynthetic,
  onToggleIncludeAiAdvisory,
  onInitializeDemo,
  onStartDemo,
  onAdvanceDemo,
  onPauseDemo,
  onResumeDemo,
  onStopDemo,
  onRestartDemo,
  onResetDemo,
  onApproveRunResponse,
  onSelectRun,
  onFetchJsonReport,
  onFetchHtmlReport,
  onTogglePresentationMode,
  onRequestAdminModal,
}) => {
  const [rightSection, setRightSection] = useState<
    'lifecycle' | 'overview' | 'attack' | 'intelligence' | 'response' | 'evidence'
  >('lifecycle');
  const [reportBusy, setReportBusy] = useState(false);
  const [reportPreviewHtml, setReportPreviewHtml] = useState<string | null>(null);

  const selectedScenario = useMemo(
    () =>
      scenarios.find((s) => s.scenario_id === selectedScenarioId) ??
      scenarios[0] ??
      null,
    [scenarios, selectedScenarioId]
  );

  const latestTimelineEntry = useMemo(() => {
    if (!activeRun || activeRun.timeline.length === 0) return null;
    return activeRun.timeline[activeRun.timeline.length - 1];
  }, [activeRun]);

  const isRunning = activeRun?.status === 'RUNNING';
  const isPaused = activeRun?.status === 'PAUSED';
  const canAdvance =
    Boolean(activeRun) &&
    activeRun?.status === 'RUNNING' &&
    (activeRun?.current_stage_index ?? 0) < ALL_STAGES.length - 1;

  const handleDownloadJson = async () => {
    if (!activeRun) return;
    setReportBusy(true);
    try {
      const json = await onFetchJsonReport(activeRun.run_id);
      if (json) {
        triggerFileDownload(
          `trustfabric-demo-${activeRun.run_id}.json`,
          JSON.stringify(json, null, 2),
          'application/json'
        );
      }
    } finally {
      setReportBusy(false);
    }
  };

  const handleDownloadHtml = async (previewOnly = false) => {
    if (!activeRun) return;
    setReportBusy(true);
    try {
      const html = await onFetchHtmlReport(activeRun.run_id);
      if (html) {
        if (previewOnly) {
          setReportPreviewHtml(html);
        } else {
          triggerFileDownload(
            `trustfabric-demo-${activeRun.run_id}.html`,
            html,
            'text/html;charset=utf-8'
          );
        }
      }
    } finally {
      setReportBusy(false);
    }
  };

  // Judge Presentation Mode: clean spatial overlay centered on live 3D universe
  if (presentationMode) {
    return (
      <div className="pointer-events-none fixed inset-0 z-30 p-6 flex flex-col justify-between">
        {/* Top Narrative Bar */}
        <div className="flex justify-center">
          <div className="pointer-events-auto obsidian-glass rounded-2xl px-5 py-3.5 border border-cyan-500/35 max-w-5xl w-full flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div className="min-w-0">
              <div className="flex items-center gap-2.5 text-[11px] font-mono-tech">
                <span className="text-cyan-300 uppercase tracking-wider">
                  TRUSTFABRIC NEXUS · JUDGE PRESENTATION MODE
                </span>
                <span className="text-slate-600">|</span>
                <span className="text-violet-300">SYNTHETIC SANDBOX ONLY</span>
                {activeRun && (
                  <>
                    <span className="text-slate-600">|</span>
                    <span className="text-slate-200 tabular-nums">{activeRun.run_id}</span>
                  </>
                )}
              </div>
              <h2 className="font-display text-lg font-semibold text-slate-100 mt-1 truncate">
                {activeRun?.scenario_title || selectedScenario?.title || 'The Compromised Agent'}
              </h2>
              <p className="text-xs text-slate-300 mt-0.5 line-clamp-2">
                {latestTimelineEntry
                  ? `[${latestTimelineEntry.stage}] ${latestTimelineEntry.description}`
                  : 'Select a scenario and press Play Full Lifecycle or Step-by-Step to observe real multi-module defense in 3D.'}
              </p>
            </div>

            <div className="flex items-center gap-2 shrink-0 flex-wrap">
              {activeRun && (
                <>
                  <button
                    type="button"
                    disabled={reportBusy}
                    onClick={() => void handleDownloadJson()}
                    className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-200 hover:border-cyan-400/50 flex items-center gap-1"
                  >
                    <FileCode2 className="w-3.5 h-3.5 text-cyan-300" />
                    JSON
                  </button>
                  <button
                    type="button"
                    disabled={reportBusy}
                    onClick={() => void handleDownloadHtml(false)}
                    className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-200 hover:border-emerald-400/50 flex items-center gap-1"
                  >
                    <Download className="w-3.5 h-3.5 text-emerald-300" />
                    HTML
                  </button>
                </>
              )}
              {activeRun?.verdict.outcome && (
                <div
                  className={`px-3 py-1.5 rounded-lg border text-xs font-mono-tech font-semibold ${verdictStyle(
                    activeRun.verdict.outcome
                  )}`}
                >
                  {activeRun.verdict.outcome}
                </div>
              )}
              <button
                type="button"
                onClick={() => onTogglePresentationMode(false)}
                className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-medium text-slate-200 hover:border-cyan-400/60 flex items-center gap-1.5 whitespace-nowrap"
              >
                <Minimize2 className="w-3.5 h-3.5" />
                Exit Presentation
              </button>
            </div>
          </div>
        </div>

        {/* Bottom Presentation Strip: 8-Stage Lifecycle + 13-Stage Progress + Compact Playback Controls */}
        <div className="flex justify-center">
          <div className="pointer-events-auto obsidian-glass rounded-2xl p-4 border border-slate-800 max-w-5xl w-full space-y-3">
            {/* 8-Stage Lifecycle High-Level Progress */}
            <div className="grid grid-cols-4 md:grid-cols-8 gap-1.5">
              {E2E_EIGHT_STAGES.map((step) => {
                const st = getEightStageStatus(activeRun, step);
                const badgeCls = eightStageStatusBadgeClass(st);
                return (
                  <div
                    key={step.id}
                    className={`px-2 py-1 rounded-md border text-[10px] font-mono-tech flex items-center justify-between gap-1 ${badgeCls}`}
                  >
                    <span className="truncate">{step.label}</span>
                    <span className="text-[9px] tabular-nums font-bold">
                      {st === 'COMPLETED' ? '✓' : st === 'RUNNING' ? '●' : st === 'BLOCKED' ? '!' : '·'}
                    </span>
                  </div>
                );
              })}
            </div>

            {/* Granular 13-Stage Bars */}
            <div className="grid grid-cols-13 gap-1">
              {ALL_STAGES.map((stage, idx) => {
                const entry = activeRun?.timeline.find((t) => t.stage === stage);
                const isCurrent = activeRun?.current_stage === stage;
                const cls = entry
                  ? entry.execution_status === 'BLOCKED'
                    ? 'bg-amber-500/80 border-amber-400'
                    : entry.execution_status === 'FAILED' ||
                      entry.execution_status === 'INCOMPLETE'
                    ? 'bg-rose-500/80 border-rose-400'
                    : entry.execution_status === 'NOT_TRIGGERED' ||
                      entry.execution_status === 'NOT_APPLICABLE'
                    ? 'bg-slate-700 border-slate-600'
                    : 'bg-emerald-500/80 border-emerald-400'
                  : isCurrent
                  ? 'bg-cyan-500/70 border-cyan-300'
                  : 'bg-slate-900 border-slate-800';
                return (
                  <div key={stage} title={`${idx + 1}. ${stage}`} className="space-y-1">
                    <div className={`h-2 rounded-sm border ${cls}`} />
                    <div className="text-[9px] font-mono-tech text-slate-400 truncate text-center tabular-nums">
                      {idx + 1}
                    </div>
                  </div>
                );
              })}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2 flex-wrap">
                {!adminAuthenticated ? (
                  <button
                    type="button"
                    onClick={onRequestAdminModal}
                    className="px-3 py-1.5 rounded-lg bg-amber-500/20 border border-amber-400/50 text-xs font-medium text-amber-100"
                  >
                    Authenticate Operator to Run
                  </button>
                ) : (
                  <>
                    <button
                      type="button"
                      disabled={demoBusy || !canControlDemo || isRunning || isPaused}
                      onClick={() => void onStartDemo(false)}
                      className="px-3 py-1.5 rounded-lg bg-cyan-500/20 border border-cyan-400/50 text-xs font-medium text-cyan-100 hover:bg-cyan-500/30 disabled:opacity-40 flex items-center gap-1.5"
                    >
                      <Play className="w-3.5 h-3.5" />
                      Run Lifecycle
                    </button>
                    <button
                      type="button"
                      disabled={demoBusy || !canControlDemo || isRunning || isPaused}
                      onClick={() => void onStartDemo(true)}
                      className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs font-medium text-slate-200 hover:border-cyan-400/50 disabled:opacity-40 flex items-center gap-1.5"
                    >
                      <StepForward className="w-3.5 h-3.5" />
                      Step-by-Step
                    </button>
                    {canAdvance && (
                      <button
                        type="button"
                        disabled={demoBusy || !canControlDemo}
                        onClick={() => void onAdvanceDemo()}
                        className="px-3 py-1.5 rounded-lg bg-indigo-500/20 border border-indigo-400/50 text-xs font-medium text-indigo-100 disabled:opacity-40"
                      >
                        Next Stage
                      </button>
                    )}
                    {isRunning && (
                      <button
                        type="button"
                        disabled={demoBusy || !canControlDemo}
                        onClick={() => void onPauseDemo()}
                        className="px-3 py-1.5 rounded-lg bg-amber-500/20 border border-amber-400/50 text-xs font-medium text-amber-100 flex items-center gap-1"
                      >
                        <Pause className="w-3.5 h-3.5" />
                        Pause
                      </button>
                    )}
                    {isPaused && (
                      <button
                        type="button"
                        disabled={demoBusy || !canControlDemo}
                        onClick={() => void onResumeDemo()}
                        className="px-3 py-1.5 rounded-lg bg-emerald-500/20 border border-emerald-400/50 text-xs font-medium text-emerald-100 flex items-center gap-1"
                      >
                        <Play className="w-3.5 h-3.5" />
                        Resume
                      </button>
                    )}
                    {(isRunning || isPaused) && (
                      <button
                        type="button"
                        disabled={demoBusy || !canControlDemo}
                        onClick={() => void onStopDemo()}
                        className="px-3 py-1.5 rounded-lg bg-rose-500/20 border border-rose-400/50 text-xs font-medium text-rose-100 flex items-center gap-1"
                      >
                        <Square className="w-3.5 h-3.5" />
                        Stop Safely
                      </button>
                    )}
                    <button
                      type="button"
                      disabled={demoBusy || !canControlDemo || isRunning || isPaused}
                      onClick={() => void onResetDemo()}
                      className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-300 hover:border-slate-500 disabled:opacity-40 flex items-center gap-1"
                    >
                      <RotateCcw className="w-3.5 h-3.5" />
                      Reset Synthetic
                    </button>
                  </>
                )}
              </div>

              <div className="flex items-center gap-2 text-[11px] font-mono-tech text-slate-400 tabular-nums">
                <span>Speed</span>
                {([0.5, 1, 2] as const).map((sp) => (
                  <button
                    key={sp}
                    type="button"
                    onClick={() => onChangePlaybackSpeed(sp)}
                    className={`px-2 py-1 rounded border ${
                      playbackSpeed === sp
                        ? 'bg-cyan-500/20 border-cyan-400/50 text-cyan-200'
                        : 'bg-slate-900 border-slate-800 text-slate-400'
                    }`}
                  >
                    {sp}x
                  </button>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="flex-1 min-h-0 flex flex-col lg:flex-row justify-between items-stretch gap-5">
      {/* LEFT COLUMN: Scenario Selection & Orchestration Controls */}
      <div className="pointer-events-auto w-full lg:w-[400px] obsidian-glass rounded-2xl p-4 flex flex-col min-h-0 overflow-hidden">
        <div className="pb-3 border-b border-slate-800/80 shrink-0">
          <div className="flex items-center justify-between gap-2 text-[11px]">
            <span className="font-mono-tech text-cyan-400">
              SIGNATURE DEMONSTRATION &amp; JUDGE COMMAND CENTER
            </span>
            <span
              className={`font-mono-tech ${
                backendConnected ? 'text-emerald-400' : 'text-rose-400'
              }`}
            >
              {backendConnected ? 'Real Engines Active' : 'Gateway Offline'}
            </span>
          </div>
          <div className="flex items-center justify-between gap-2 mt-1">
            <h1 className="font-display text-lg font-semibold text-slate-100">
              {activeRun?.scenario_title || selectedScenario?.title || 'The Compromised Agent'}
            </h1>
            <button
              type="button"
              onClick={() => onTogglePresentationMode(true)}
              className="px-2.5 py-1 rounded-lg bg-cyan-500/15 border border-cyan-400/40 text-[11px] font-medium text-cyan-200 hover:bg-cyan-500/25 flex items-center gap-1 whitespace-nowrap"
            >
              <Maximize2 className="w-3 h-3" />
              Judge View
            </button>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            Isolated 5-agent synthetic universe (<code className="text-cyan-300">SIM-AGT-DEMO-*</code>). Real operational agents &amp; ledgers never mutated.
          </p>
        </div>

        <div className="flex-1 min-h-0 overflow-y-auto pr-1 mt-3 space-y-3">
          {!adminAuthenticated && (
            <div className="p-3 rounded-xl bg-amber-950/35 border border-amber-500/40 text-xs text-amber-200 space-y-2">
              <p>Authenticate as an authorized operator to run live security demonstrations.</p>
              <button
                type="button"
                onClick={onRequestAdminModal}
                className="w-full py-1.5 px-3 rounded-lg bg-amber-500/20 border border-amber-400/50 text-amber-100 font-medium"
              >
                Authenticate Operator
              </button>
            </div>
          )}

          {/* Scenario Cards */}
          <div className="space-y-2">
            <div className="text-[11px] font-mono-tech text-slate-400 uppercase">
              Demonstration Scenarios
            </div>
            {scenarios.map((sc) => {
              const selected = sc.scenario_id === selectedScenarioId;
              return (
                <button
                  key={sc.scenario_id}
                  type="button"
                  onClick={() => onSelectScenario(sc.scenario_id)}
                  className={`w-full text-left p-3 rounded-xl border transition-colors ${
                    selected
                      ? 'bg-cyan-950/50 border-cyan-400/70'
                      : 'bg-slate-900/70 border-slate-800 hover:border-slate-600'
                  }`}
                >
                  <div className="text-xs font-semibold text-slate-100">{sc.title}</div>
                  <div className="text-[11px] text-slate-400 mt-1">{sc.subtitle}</div>
                </button>
              );
            })}
          </div>

          {/* Options */}
          <div className="p-3 rounded-xl bg-slate-900/75 border border-slate-800 space-y-2.5 text-xs">
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400">Playback Speed</span>
              <div className="flex items-center gap-1">
                {([0.5, 1, 2] as const).map((sp) => (
                  <button
                    key={sp}
                    type="button"
                    onClick={() => onChangePlaybackSpeed(sp)}
                    className={`px-2 py-0.5 rounded border font-mono-tech text-[11px] tabular-nums ${
                      playbackSpeed === sp
                        ? 'bg-cyan-500/20 border-cyan-400/50 text-cyan-200'
                        : 'bg-slate-950 border-slate-800 text-slate-400'
                    }`}
                  >
                    {sp}x
                  </button>
                ))}
              </div>
            </div>

            <div>
              <label className="block text-slate-400 mb-1">Response Orchestration Mode</label>
              <select
                value={selectedResponseMode}
                disabled={!canConfigureResponse || isRunning || isPaused}
                onChange={(e) => onChangeResponseMode(e.target.value as ResponseMode)}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 px-2.5 py-1.5 text-xs text-slate-200 disabled:opacity-50"
              >
                <option value="MONITOR">MONITOR (Read-Only / No Containment)</option>
                <option value="APPROVAL_REQUIRED">APPROVAL_REQUIRED (Dual-Control)</option>
                <option value="POLICY_AUTHORIZED_AUTOMATION">
                  POLICY_AUTHORIZED_AUTOMATION (Auto Synthetic Contain)
                </option>
              </select>
              {!canConfigureResponse && (
                <p className="text-[10px] text-slate-500 mt-1">
                  Role lacks response:configure; using current server mode ({demoStatus?.response_mode ?? 'MONITOR'}).
                </p>
              )}
            </div>

            {selectedResponseMode === 'APPROVAL_REQUIRED' && canApproveOrExecuteResponse && (
              <label className="flex items-center gap-2 text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={autoApproveSynthetic}
                  onChange={(e) => onToggleAutoApproveSynthetic(e.target.checked)}
                />
                <span>Auto-approve synthetic containment</span>
              </label>
            )}

            <label className="flex items-center gap-2 text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={includeAiAdvisory}
                onChange={(e) => onToggleIncludeAiAdvisory(e.target.checked)}
              />
              <span>Include non-binding Gemini advisory</span>
            </label>
          </div>

          {/* Execution Buttons */}
          <div className="space-y-2">
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                disabled={!adminAuthenticated || !canControlDemo || demoBusy || isRunning || isPaused}
                onClick={() => void onStartDemo(false)}
                className="py-2 px-3 rounded-xl bg-cyan-500/20 border border-cyan-400/50 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30 disabled:opacity-40 flex items-center justify-center gap-1.5"
              >
                <Play className="w-3.5 h-3.5" />
                Run Full Lifecycle
              </button>
              <button
                type="button"
                disabled={!adminAuthenticated || !canControlDemo || demoBusy || isRunning || isPaused}
                onClick={() => void onStartDemo(true)}
                className="py-2 px-3 rounded-xl bg-indigo-500/20 border border-indigo-400/50 text-xs font-semibold text-indigo-100 hover:bg-indigo-500/30 disabled:opacity-40 flex items-center justify-center gap-1.5"
              >
                <StepForward className="w-3.5 h-3.5" />
                Step-by-Step
              </button>
            </div>

            <div className="grid grid-cols-3 gap-1.5">
              <button
                type="button"
                disabled={!adminAuthenticated || !canControlDemo || demoBusy || isRunning || isPaused}
                onClick={() => void onInitializeDemo()}
                className="py-1.5 px-2 rounded-lg bg-slate-900 border border-slate-700 text-[11px] text-slate-200 hover:border-slate-500 disabled:opacity-40"
              >
                Initialize
              </button>
              {isPaused ? (
                <button
                  type="button"
                  disabled={!canControlDemo || demoBusy}
                  onClick={() => void onResumeDemo()}
                  className="py-1.5 px-2 rounded-lg bg-emerald-500/20 border border-emerald-400/50 text-[11px] text-emerald-100 disabled:opacity-40"
                >
                  Resume
                </button>
              ) : (
                <button
                  type="button"
                  disabled={!canControlDemo || demoBusy || !isRunning}
                  onClick={() => void onPauseDemo()}
                  className="py-1.5 px-2 rounded-lg bg-amber-500/20 border border-amber-400/50 text-[11px] text-amber-100 disabled:opacity-40"
                >
                  Pause
                </button>
              )}
              <button
                type="button"
                disabled={!canControlDemo || demoBusy || (!isRunning && !isPaused)}
                onClick={() => void onStopDemo()}
                className="py-1.5 px-2 rounded-lg bg-rose-500/20 border border-rose-400/50 text-[11px] text-rose-100 disabled:opacity-40"
              >
                Stop Safely
              </button>
            </div>

            <div className="grid grid-cols-2 gap-1.5">
              {canAdvance ? (
                <button
                  type="button"
                  disabled={!canControlDemo || demoBusy}
                  onClick={() => void onAdvanceDemo()}
                  className="py-1.5 px-2 rounded-lg bg-cyan-950/70 border border-cyan-500/50 text-[11px] font-medium text-cyan-200 disabled:opacity-40"
                >
                  Advance Next Stage
                </button>
              ) : (
                <button
                  type="button"
                  disabled={!adminAuthenticated || !canControlDemo || demoBusy || !activeRun}
                  onClick={() => void onRestartDemo()}
                  className="py-1.5 px-2 rounded-lg bg-slate-900 border border-slate-700 text-[11px] text-slate-200 hover:border-cyan-400/50 disabled:opacity-40"
                >
                  Replay Run
                </button>
              )}
              <button
                type="button"
                disabled={!adminAuthenticated || !canControlDemo || demoBusy || isRunning || isPaused}
                onClick={() => void onResetDemo()}
                className="py-1.5 px-2 rounded-lg bg-slate-900 border border-slate-700 text-[11px] text-slate-300 hover:border-slate-500 disabled:opacity-40 flex items-center justify-center gap-1"
              >
                <RotateCcw className="w-3 h-3" />
                Reset Synthetic
              </button>
            </div>
          </div>

          {demoError && (
            <div className="p-2.5 rounded-xl bg-rose-950/50 border border-rose-500/45 text-xs text-rose-200">
              {demoError}
            </div>
          )}

          {lastResetResult && (
            <div className="p-2.5 rounded-xl bg-slate-900/90 border border-emerald-500/40 text-[11px] text-emerald-200">
              Reset complete: {lastResetResult.synthetic_agents_cleaned.length} synthetic agent(s) cleaned. Audit &amp; ORACLE ZERO evidence preserved ({lastResetResult.oracle_evidence_id}).
            </div>
          )}

          {/* Recent Demo Runs */}
          {demoRuns.length > 0 && (
            <div className="space-y-1.5 pt-2 border-t border-slate-800/80">
              <div className="text-[11px] font-mono-tech text-slate-400 uppercase">
                Recent Signature Runs ({demoRuns.length})
              </div>
              {demoRuns.slice(0, 4).map((r) => (
                <button
                  key={r.run_id}
                  type="button"
                  onClick={() => onSelectRun(r)}
                  className={`w-full text-left p-2 rounded-lg border text-[11px] transition-colors ${
                    activeRun?.run_id === r.run_id
                      ? 'bg-cyan-950/45 border-cyan-400/60'
                      : 'bg-slate-900/60 border-slate-800 hover:border-slate-600'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 font-mono-tech">
                    <span className="text-cyan-300">{r.run_id}</span>
                    <span className="text-slate-300">{r.status}</span>
                  </div>
                  <div className="text-slate-400 truncate mt-0.5">
                    {r.verdict.outcome || r.scenario_id}
                  </div>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* RIGHT COLUMN: Live 13-Stage Execution, Verdict, Intelligence, Response & Reports */}
      <div className="pointer-events-auto flex-1 min-w-0 obsidian-glass rounded-2xl p-4 flex flex-col min-h-0 overflow-hidden">
        {/* Top Verdict & Tabs */}
        <div className="pb-3 border-b border-slate-800/80 shrink-0 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="text-[11px] font-mono-tech text-slate-400">
                {activeRun
                  ? `${activeRun.run_id} · ${activeRun.status} · Mode ${activeRun.response_mode_used} · Stage ${activeRun.timeline.length}/${activeRun.total_stages}`
                  : 'READY FOR LIVE SIGNATURE EXECUTION'}
              </div>
              <h2 className="font-display text-base font-semibold text-slate-100 mt-0.5">
                {activeRun?.scenario_title || selectedScenario?.title || 'Select Scenario'}
              </h2>
            </div>

            {activeRun && (
              <div className="flex items-center gap-2 flex-wrap">
                <button
                  type="button"
                  disabled={reportBusy}
                  onClick={() => void handleDownloadJson()}
                  className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-[11px] text-slate-200 hover:border-cyan-400/50 flex items-center gap-1"
                >
                  <FileCode2 className="w-3.5 h-3.5 text-cyan-300" />
                  Export JSON
                </button>
                <button
                  type="button"
                  disabled={reportBusy}
                  onClick={() => void handleDownloadHtml(false)}
                  className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-[11px] text-slate-200 hover:border-cyan-400/50 flex items-center gap-1"
                >
                  <Download className="w-3.5 h-3.5 text-emerald-300" />
                  HTML Report
                </button>
                <button
                  type="button"
                  disabled={reportBusy}
                  onClick={() => void handleDownloadHtml(true)}
                  className="px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-[11px] text-slate-200 hover:border-cyan-400/50 flex items-center gap-1"
                >
                  <Eye className="w-3.5 h-3.5 text-slate-300" />
                  Preview
                </button>
              </div>
            )}
          </div>

          {activeRun && (
            <div
              className={`p-3 rounded-xl border ${verdictStyle(activeRun.verdict.outcome)}`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  {activeRun.verdict.outcome === 'ATTACK_CONTAINED_AND_VERIFIED' ||
                  activeRun.verdict.outcome === 'ATTACK_BLOCKED_AND_VERIFIED' ? (
                    <ShieldCheck className="w-4 h-4 text-emerald-300 shrink-0" />
                  ) : activeRun.verdict.outcome ? (
                    <ShieldAlert className="w-4 h-4 text-amber-300 shrink-0" />
                  ) : (
                    <Activity className="w-4 h-4 text-cyan-300 shrink-0" />
                  )}
                  <span className="font-mono-tech text-xs font-bold">
                    {activeRun.verdict.outcome || `EXECUTING: ${activeRun.current_stage || 'INIT'}`}
                  </span>
                </div>
                <span className="font-mono-tech text-[10px] text-slate-400">
                  PROVENANCE: {activeRun.provenance_label}
                </span>
              </div>
              <p className="text-xs mt-1 text-slate-200">{activeRun.verdict.summary}</p>
            </div>
          )}

          {/* 8-Stage Lifecycle Stepper */}
          <div className="grid grid-cols-4 md:grid-cols-8 gap-1.5 p-2 rounded-xl bg-slate-950/80 border border-slate-800">
            {E2E_EIGHT_STAGES.map((step) => {
              const st = getEightStageStatus(activeRun, step);
              const badgeCls = eightStageStatusBadgeClass(st);
              return (
                <div
                  key={step.id}
                  className={`px-2 py-1 rounded-md border text-[10px] font-mono-tech flex items-center justify-between gap-1 ${badgeCls}`}
                >
                  <span className="truncate">{step.label}</span>
                  <span className="text-[9px] tabular-nums font-bold">
                    {st === 'COMPLETED' ? '✓' : st === 'RUNNING' ? '●' : st === 'BLOCKED' ? '!' : '·'}
                  </span>
                </div>
              );
            })}
          </div>

          <div className="grid grid-cols-3 sm:grid-cols-6 gap-1 p-1 rounded-lg bg-slate-950/80 border border-slate-800">
            {(
              [
                ['lifecycle', `Lifecycle (${activeRun?.timeline.length ?? 0}/13)`],
                ['overview', 'Architecture'],
                ['attack', 'Attack Path'],
                ['intelligence', 'Intelligence'],
                ['response', 'Response & Contain'],
                ['evidence', 'ProofLoop & Ledger'],
              ] as const
            ).map(([k, label]) => (
              <button
                key={k}
                type="button"
                onClick={() => setRightSection(k)}
                className={`py-1.5 px-2 rounded text-[11px] font-medium transition-colors whitespace-nowrap text-center ${
                  rightSection === k
                    ? 'bg-cyan-500/20 text-cyan-100 border border-cyan-500/40'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        {/* Main Detail Body */}
        <div className="flex-1 min-h-0 overflow-y-auto pr-1 mt-3 space-y-2.5">
          {reportPreviewHtml ? (
            <div className="space-y-2 h-full flex flex-col">
              <div className="flex items-center justify-between text-xs">
                <span className="font-mono-tech text-cyan-300">
                  Redacted Investigation Report Preview
                </span>
                <button
                  type="button"
                  onClick={() => setReportPreviewHtml(null)}
                  className="px-2.5 py-1 rounded bg-slate-900 border border-slate-700 text-slate-200"
                >
                  Close Preview
                </button>
              </div>
              <iframe
                title="Investigation Report"
                sandbox=""
                srcDoc={reportPreviewHtml}
                className="w-full flex-1 min-h-[380px] rounded-xl border border-slate-800 bg-[#070b14]"
              />
            </div>
          ) : !activeRun ? (
            <div className="p-6 rounded-xl bg-slate-900/60 border border-slate-800 text-center space-y-2">
              <p className="text-sm font-medium text-slate-200">
                End-to-End Trust Lifecycle Ready
              </p>
              <p className="text-xs text-slate-400 max-w-xl mx-auto">
                Click <strong className="text-cyan-300">Run Full Lifecycle</strong> or{' '}
                <strong className="text-indigo-300">Step-by-Step</strong> to execute real{' '}
                DELEGATE ZERO, DATASHADOW, PHANTOMNET, Behavioral Intelligence, Unified Intelligence, Response Orchestration, PROOFLOOP, and ORACLE ZERO workflows across an isolated synthetic 5-agent universe.
              </p>
            </div>
          ) : rightSection === 'overview' ? (
            <div className="space-y-3 text-xs">
              <div className="p-3.5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-2">
                <div className="font-mono-tech text-[11px] text-cyan-300 uppercase">
                  Platform Architecture · Zero-Trust Multi-Agent Defense
                </div>
                <p className="text-slate-300">
                  TRUSTFABRIC NEXUS introduces a zero-trust cryptographic perimeter designed specifically for autonomous AI agents. Rather than relying on static network perimeters or API key handshakes, every interaction is bounded by multi-layer cryptographic verification.
                </p>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 mt-2">
                  <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                    <span className="font-semibold text-slate-100">DELEGATE ZERO</span>
                    <p className="text-[11px] text-slate-400">
                      Cryptographic identity, atomic rotation, scoped delegations, depth caps, and instant credential revocation.
                    </p>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                    <span className="font-semibold text-slate-100">DATASHADOW</span>
                    <p className="text-[11px] text-slate-400">
                      Dynamic data classification (Confidential/Restricted), policy egress enforcement, and exfiltration blocking.
                    </p>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                    <span className="font-semibold text-slate-100">PHANTOMNET</span>
                    <p className="text-[11px] text-slate-400">
                      Deception grid, high-interaction canaries, breadcrumb traps, and automatic decoy breach detection.
                    </p>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                    <span className="font-semibold text-slate-100">PROOFLOOP &amp; ORACLE</span>
                    <p className="text-[11px] text-slate-400">
                      Independent memory state verification (never trusting HTTP 200) and SHA-256 tamper-evident ledger sealing.
                    </p>
                  </div>
                </div>
              </div>
            </div>
          ) : rightSection === 'attack' ? (
            <div className="space-y-3 text-xs">
              <div className="p-3.5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-2">
                <div className="font-mono-tech text-[11px] text-cyan-300 uppercase">
                  Adversarial Attack Path &amp; Surface
                </div>
                <div className="space-y-1.5 text-slate-300">
                  <div className="flex justify-between">
                    <span className="text-slate-400">Target Resource</span>
                    <span className="font-mono-tech text-cyan-300">{activeRun.target_resource_code}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">Classification</span>
                    <span className="font-mono-tech text-amber-300">
                      {selectedScenario?.target_classification ?? 'CONFIDENTIAL'}
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">Egress Drop Destination</span>
                    <span className="font-mono-tech text-slate-300 truncate max-w-[220px]">
                      {activeRun.target_destination || 'None (In-Memory Probe)'}
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">Primary Synthetic Attacker</span>
                    <span className="font-mono-tech text-rose-300">
                      {activeRun.synthetic_attacker_agent_ids[0] || 'Pending provisioning'}
                    </span>
                  </div>
                  {activeRun.synthetic_attacker_agent_ids.length > 1 && (
                    <div className="flex justify-between">
                      <span className="text-slate-400">Auxiliary / Delegated Actor</span>
                      <span className="font-mono-tech text-indigo-300">
                        {activeRun.synthetic_attacker_agent_ids[1]}
                      </span>
                    </div>
                  )}
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1 mt-2">
                  <span className="text-[11px] text-slate-400 font-mono-tech">Attack Vector</span>
                  <p className="text-xs text-slate-200">
                    {selectedScenario?.attack_vector ?? 'Adversarial simulation payload.'}
                  </p>
                </div>
                {activeRun.attack_request_ids.length > 0 && (
                  <div className="p-2 rounded bg-slate-950 border border-slate-800 text-[10px] font-mono-tech text-slate-400">
                    Dispatched Request IDs: {activeRun.attack_request_ids.join(', ')}
                  </div>
                )}
              </div>
            </div>
          ) : rightSection === 'lifecycle' ? (
            <div className="space-y-2">
              {activeRun.timeline.map((item) => (
                <div
                  key={item.entry_id}
                  className="p-3 rounded-xl bg-slate-900/75 border border-slate-800/90 space-y-1.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="font-mono-tech text-[11px] text-slate-500 tabular-nums">
                        #{String(item.step_index + 1).padStart(2, '0')}
                      </span>
                      <span className="text-xs font-semibold text-slate-100">
                        {item.title}
                      </span>
                      <span className="font-mono-tech text-[10px] text-cyan-300">
                        {item.module}
                      </span>
                    </div>
                    <span
                      className={`px-2 py-0.5 rounded border font-mono-tech text-[10px] font-semibold ${stageStatusStyle(
                        item.execution_status
                      )}`}
                    >
                      {item.execution_status}
                    </span>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">{item.description}</p>
                  <div className="flex flex-wrap items-center gap-3 text-[10px] font-mono-tech text-slate-400 tabular-nums">
                    <span>{item.timestamp}</span>
                    {item.event_id && <span>Event: {item.event_id}</span>}
                    {item.evidence_ref && <span>Ref: {item.evidence_ref}</span>}
                    <span>{item.duration_ms}ms</span>
                  </div>
                </div>
              ))}
            </div>
          ) : rightSection === 'intelligence' ? (
            <div className="space-y-3 text-xs">
              <div className="p-3.5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-2">
                <div className="font-mono-tech text-[11px] text-cyan-300 uppercase">
                  Behavioral Intelligence
                </div>
                {activeRun.behavioral_summary ? (
                  <div className="space-y-1.5 text-slate-300">
                    <div className="flex justify-between">
                      <span className="text-slate-400">Agents Analyzed / Anomalies</span>
                      <span className="font-mono-tech tabular-nums">
                        {activeRun.behavioral_summary.agents_analyzed} agents ·{' '}
                        {activeRun.behavioral_summary.anomalies_detected} anomalies
                      </span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-slate-400">Peak Behavioral Risk</span>
                      <span className="font-mono-tech text-amber-300 tabular-nums">
                        {activeRun.behavioral_summary.highest_risk_score}/100 (
                        {activeRun.behavioral_summary.highest_risk_agent_id})
                      </span>
                    </div>
                    {activeRun.behavioral_summary.expected_vs_observed && (
                      <div className="p-2 rounded bg-slate-950 border border-slate-800 font-mono-tech text-[11px]">
                        {activeRun.behavioral_summary.expected_vs_observed}
                      </div>
                    )}
                  </div>
                ) : (
                  <p className="text-slate-500">Behavioral step not executed yet.</p>
                )}
              </div>

              <div className="p-3.5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-2">
                <div className="font-mono-tech text-[11px] text-cyan-300 uppercase">
                  Unified Intelligence Correlation (Deterministic)
                </div>
                {activeRun.intelligence_summary ? (
                  <div className="space-y-1.5 text-slate-300">
                    <div className="flex justify-between">
                      <span className="text-slate-400">Contextual Risk</span>
                      <span className="font-mono-tech text-rose-300 tabular-nums">
                        {activeRun.intelligence_summary.contextual_risk_score}/100 (
                        {activeRun.intelligence_summary.contextual_risk_level})
                      </span>
                    </div>
                    <p className="text-slate-300">
                      {activeRun.intelligence_summary.deterministic_primary_reason}
                    </p>
                  </div>
                ) : (
                  <p className="text-slate-500">Unified correlation stage not executed yet.</p>
                )}
              </div>

              <div className="p-3.5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="font-mono-tech text-[11px] text-violet-300 uppercase">
                    Non-Binding AI Advisory Layer
                  </span>
                  <span className="font-mono-tech text-[10px] text-slate-400">
                    {activeRun.ai_advisory?.status ?? 'NOT_REQUESTED'}
                  </span>
                </div>
                <p className="text-[11px] text-slate-400">
                  {activeRun.ai_advisory?.advisory?.executive_summary ||
                    activeRun.ai_advisory?.error_detail ||
                    activeRun.ai_advisory?.separation_notice ||
                    'AI advisory was not requested or API key is unconfigured. Deterministic policies enforce all decisions.'}
                </p>
              </div>
            </div>
          ) : rightSection === 'response' ? (
            <div className="space-y-3 text-xs">
              {activeRun.response_summary ? (
                <div className="p-3.5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-2.5">
                  <div className="flex items-center justify-between">
                    <span className="font-mono-tech text-cyan-300">
                      Plan {activeRun.response_plan_id}
                    </span>
                    <span className="font-mono-tech text-amber-300">
                      {activeRun.response_summary.plan_status}
                    </span>
                  </div>
                  <p className="text-slate-300">
                    {activeRun.response_summary.policy_justification}
                  </p>
                  <div className="text-[11px] font-mono-tech text-slate-400 space-y-1">
                    <div>
                      Actions Planned:{' '}
                      {activeRun.response_summary.actions_planned.join(', ') || 'None'}
                    </div>
                    <div>
                      Actions Executed:{' '}
                      {activeRun.response_summary.actions_executed.join(', ') || 'None'}
                    </div>
                    <div>
                      Verification Passed:{' '}
                      {activeRun.response_summary.verification_passed === null
                        ? 'NOT RUN'
                        : activeRun.response_summary.verification_passed
                        ? 'TRUE'
                        : 'FALSE'}
                    </div>
                  </div>
                  {activeRun.response_summary.plan_status === 'PENDING_APPROVAL' &&
                    canApproveOrExecuteResponse && (
                      <button
                        type="button"
                        disabled={demoBusy}
                        onClick={() => void onApproveRunResponse(activeRun.run_id)}
                        className="w-full py-2 px-3 rounded-lg bg-emerald-500/20 border border-emerald-400/50 text-xs font-semibold text-emerald-100 hover:bg-emerald-500/30 disabled:opacity-40"
                      >
                        Approve &amp; Execute Synthetic Containment Now
                      </button>
                    )}
                </div>
              ) : (
                <p className="text-xs text-slate-500 p-3">
                  Response decision stage not reached yet.
                </p>
              )}

              <div className="p-3.5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-2">
                <div className="font-mono-tech text-[11px] text-slate-400 uppercase">
                  Synthetic Universe Agent States (SIM-AGT-DEMO-* Only)
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  {activeRun.synthetic_universe_agents.map((ag) => (
                    <div
                      key={ag.agent_id}
                      className="p-2 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between gap-2"
                    >
                      <div className="min-w-0">
                        <div className="text-slate-200 font-medium truncate">
                          {ag.agent_name}
                        </div>
                        <div className="font-mono-tech text-[10px] text-slate-500 truncate">
                          {ag.agent_id}
                        </div>
                      </div>
                      <span
                        className={`font-mono-tech text-[10px] shrink-0 ${
                          ag.current_status === 'ACTIVE'
                            ? 'text-emerald-300'
                            : 'text-rose-300'
                        }`}
                      >
                        {ag.current_status}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          ) : (
            <div className="space-y-3 text-xs">
              <div className="p-3.5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="font-mono-tech text-cyan-300 uppercase">
                    PROOFLOOP Verification Summary
                  </span>
                  {activeRun.proofloop_summary?.all_verified ? (
                    <span className="flex items-center gap-1 text-emerald-300 font-mono-tech">
                      <CheckCircle2 className="w-3.5 h-3.5" /> ALL VERIFIED
                    </span>
                  ) : (
                    <span className="flex items-center gap-1 text-amber-300 font-mono-tech">
                      <XCircle className="w-3.5 h-3.5" /> INCOMPLETE / PENDING
                    </span>
                  )}
                </div>
                <div className="font-mono-tech text-[11px] text-slate-300 tabular-nums">
                  Checked: {activeRun.proofloop_summary?.total_checked ?? 0} · Verified:{' '}
                  {activeRun.proofloop_summary?.verified_count ?? 0} · Failed:{' '}
                  {activeRun.proofloop_summary?.failed_count ?? 0}
                </div>
                <div className="text-[11px] font-mono-tech text-slate-400 break-all">
                  IDs: {activeRun.proofloop_verification_ids.join(', ') || 'None yet'}
                </div>
              </div>

              <div className="p-3.5 rounded-xl bg-slate-900/80 border border-slate-800 space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="font-mono-tech text-cyan-300 uppercase">
                    ORACLE ZERO &amp; Cross-Module Integrity
                  </span>
                  <span className="font-mono-tech text-emerald-300">
                    {activeRun.cross_module_integrity?.overall_status ?? 'PENDING'}
                  </span>
                </div>
                <div className="font-mono-tech text-[11px] text-slate-300 tabular-nums">
                  Audit Records: {activeRun.audit_record_ids.length} · ORACLE ZERO Evidence:{' '}
                  {activeRun.oracle_evidence_ids.length} · Ledger Entries:{' '}
                  {activeRun.oracle_ledger_entry_ids.length}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
