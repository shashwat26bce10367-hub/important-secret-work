import React, { Suspense, lazy, useMemo, useState } from 'react';
import {
  ArrowRight,
  CheckCircle2,
  Clock,
  Lock,
  Play,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
  Zap,
} from 'lucide-react';
import {
  AllowedAction,
  AttackModuleName,
  AttackScenarioDefinitionOut,
  AttackScenarioId,
  AttackSimulationRunOut,
  BehavioralAnalysisRunOut,
  DemoPlaybackSpeed,
  DemoResetResultOut,
  DemoRunRecordOut,
  DemoScenarioDefinitionOut,
  DemoScenarioId,
  DemoStatusOut,
  GatewayEvaluateResponse,
  ResourceOut,
  ResponseEngineHealthOut,
  ResponseEvaluatePayload,
  ResponseExecutionOut,
  ResponseMode,
  ResponsePlanOut,
  ResponsePolicyRuleOut,
  ThreatIncidentOut,
} from '../../types/api';
import { AutonomousAgent, ModuleId, SimulationScenario, SimulationScenarioId } from '../../types/nexus';
import type { RealtimeConnectionStatus } from '../../services/agentRealtimeClient';
import type { AgentRealtimeEventOut } from '../../types/api';
import { AttackPathReplayPanel } from '../visualizations/AttackPathReplayPanel';
import { ViewLoadingFallback } from './ViewLoadingFallback';

const ResponseOrchestrationPanel = lazy(() =>
  import('./ResponseOrchestrationPanel').then((m) => ({ default: m.ResponseOrchestrationPanel }))
);
const SignatureDemoView = lazy(() =>
  import('./SignatureDemoView').then((m) => ({ default: m.SignatureDemoView }))
);
const EndToEndTrustView = lazy(() =>
  import('./EndToEndTrustView').then((m) => ({ default: m.EndToEndTrustView }))
);
const HackathonDemoPanel = lazy(() =>
  import('./HackathonDemoPanel').then((m) => ({ default: m.HackathonDemoPanel }))
);

interface AttackSimViewProps {
  // Stage 4B Advanced Attack Simulation Engine
  attackScenarios: AttackScenarioDefinitionOut[];
  attackRuns: AttackSimulationRunOut[];
  activeAttackRun: AttackSimulationRunOut | null;
  selectedAttackScenarioId: AttackScenarioId;
  attackStageIndex: number;
  attackRunning: boolean;
  attackResetting: boolean;
  attackError: string | null;
  adminAuthenticated: boolean;
  canExecuteSimulations: boolean;
  onSelectAttackScenario: (id: AttackScenarioId) => void;
  onExecuteAttackScenario: (options: {
    scenarioId: AttackScenarioId;
    executeControlledContainment?: boolean;
  }) => Promise<void>;
  onSelectAttackRun: (run: AttackSimulationRunOut) => void;
  onResetAttackRun: (runId: string) => Promise<void>;
  onAnalyzeSimulationRun?: (runId: string) => Promise<BehavioralAnalysisRunOut | null>;
  canAnalyzeBehavioral?: boolean;
  onRequestAdminModal: () => void;
  onNavigateModule: (mod: ModuleId) => void;
  onReplayStepChange?: (stepIndex: number) => void;

  // Preserved Legacy Gateway Sandbox & Custom /evaluate
  scenarios: SimulationScenario[];
  selectedScenarioId: SimulationScenarioId;
  stepIndex: number;
  running: boolean;
  backendConnected: boolean;
  lastGatewayResponse: GatewayEvaluateResponse | null;
  simError: string | null;
  rawResources: ResourceOut[];
  onSelectScenario: (id: SimulationScenarioId) => void;
  onRunSimulation: () => void;
  onRunCustomGatewayEvaluate: (input: {
    agentId: string;
    credential: string;
    resource: string;
    action: AllowedAction;
    destination: string;
    purpose: string;
  }) => Promise<void>;
  onResetSimulation: () => void;
  onOpenPhantomNet?: () => void;

  // Stage 4E: Automated Response & Security Orchestration
  agents?: AutonomousAgent[];
  phantomIncidents?: ThreatIncidentOut[];
  responseHealth?: ResponseEngineHealthOut | null;
  responseMode?: ResponseMode;
  responsePolicies?: ResponsePolicyRuleOut[];
  responsePlans?: ResponsePlanOut[];
  responseHistory?: ResponseExecutionOut[];
  responseBusy?: boolean;
  responseError?: string | null;
  canConfigureResponse?: boolean;
  canEvaluateResponse?: boolean;
  canApproveOrExecuteResponse?: boolean;
  onRefreshResponse?: () => void;
  onUpdateResponseMode?: (mode: ResponseMode, reason: string) => Promise<void>;
  onEvaluateResponse?: (payload: ResponseEvaluatePayload) => Promise<ResponsePlanOut | null>;
  onApproveResponsePlan?: (
    planId: string,
    reason: string,
    executeImmediately?: boolean
  ) => Promise<void>;
  onRejectResponsePlan?: (planId: string, reason: string) => Promise<void>;
  onExecuteResponsePlan?: (
    planId: string,
    options?: { reason?: string; simulateTargetMissing?: boolean }
  ) => Promise<void>;

  // Stage 4F: Signature Demonstration Experience & Stage 5D & Phase D
  initialSimMode?: 'hackathon' | 'signature' | 'e2e' | 'engine' | 'response' | 'sandbox' | 'custom';
  wsStatus?: RealtimeConnectionStatus;
  realtimeEvents?: AgentRealtimeEventOut[];
  apiBaseUrl?: string;
  adminToken?: string | null;
  demoScenarios?: DemoScenarioDefinitionOut[];
  demoStatus?: DemoStatusOut | null;
  activeDemoRun?: DemoRunRecordOut | null;
  demoRuns?: DemoRunRecordOut[];
  selectedDemoScenarioId?: DemoScenarioId;
  demoPlaybackSpeed?: DemoPlaybackSpeed;
  demoResponseMode?: ResponseMode;
  demoAutoApproveSynthetic?: boolean;
  demoIncludeAiAdvisory?: boolean;
  demoBusy?: boolean;
  demoError?: string | null;
  demoLastResetResult?: DemoResetResultOut | null;
  demoPresentationMode?: boolean;
  canControlDemo?: boolean;
  onSelectDemoScenario?: (id: DemoScenarioId) => void;
  onChangeDemoPlaybackSpeed?: (speed: DemoPlaybackSpeed) => void;
  onChangeDemoResponseMode?: (mode: ResponseMode) => void;
  onToggleDemoAutoApprove?: (val: boolean) => void;
  onToggleDemoAiAdvisory?: (val: boolean) => void;
  onInitializeDemo?: () => Promise<void>;
  onStartDemo?: (stepByStep: boolean) => Promise<void>;
  onAdvanceDemo?: () => Promise<void>;
  onPauseDemo?: () => Promise<void>;
  onResumeDemo?: () => Promise<void>;
  onStopDemo?: () => Promise<void>;
  onRestartDemo?: () => Promise<void>;
  onResetDemo?: () => Promise<void>;
  onApproveDemoResponse?: (runId: string) => Promise<void>;
  onSelectDemoRun?: (run: DemoRunRecordOut) => void;
  onFetchDemoJsonReport?: (runId: string) => Promise<Record<string, unknown> | null>;
  onFetchDemoHtmlReport?: (runId: string) => Promise<string | null>;
  onToggleDemoPresentationMode?: (next: boolean) => void;
}

const MODULE_LABELS: Record<AttackModuleName, string> = {
  SECURITY_GATEWAY: 'Gateway',
  DELEGATE_ZERO: 'Delegate Zero',
  DATASHADOW: 'DataShadow',
  PHANTOMNET: 'PhantomNet',
  PROOFLOOP: 'ProofLoop',
  ORACLE_ZERO: 'Oracle Zero',
  UNIFIED_INTELLIGENCE: 'Intelligence',
};

const ALL_MODULE_ORDER: AttackModuleName[] = [
  'SECURITY_GATEWAY',
  'DELEGATE_ZERO',
  'DATASHADOW',
  'PHANTOMNET',
  'PROOFLOOP',
  'ORACLE_ZERO',
  'UNIFIED_INTELLIGENCE',
];

function severityTextColor(severity: string): string {
  switch (severity.toUpperCase()) {
    case 'CRITICAL':
      return 'text-rose-400';
    case 'HIGH':
      return 'text-amber-300';
    case 'MEDIUM':
      return 'text-cyan-300';
    default:
      return 'text-slate-400';
  }
}

export const AttackSimView: React.FC<AttackSimViewProps> = React.memo(({
  attackScenarios,
  attackRuns,
  activeAttackRun,
  selectedAttackScenarioId,
  attackStageIndex,
  attackRunning,
  attackResetting,
  attackError,
  adminAuthenticated,
  canExecuteSimulations,
  onSelectAttackScenario,
  onExecuteAttackScenario,
  onSelectAttackRun,
  onResetAttackRun,
  onAnalyzeSimulationRun,
  canAnalyzeBehavioral = false,
  onRequestAdminModal,
  onNavigateModule,
  onReplayStepChange,
  scenarios,
  selectedScenarioId,
  stepIndex,
  running,
  backendConnected,
  lastGatewayResponse,
  simError,
  rawResources,
  onSelectScenario,
  onRunSimulation,
  onRunCustomGatewayEvaluate,
  onResetSimulation,
  onOpenPhantomNet,
  agents = [],
  phantomIncidents = [],
  responseHealth = null,
  responseMode = 'MONITOR',
  responsePolicies = [],
  responsePlans = [],
  responseHistory = [],
  responseBusy = false,
  responseError = null,
  canConfigureResponse = false,
  canEvaluateResponse = false,
  canApproveOrExecuteResponse = false,
  onRefreshResponse,
  onUpdateResponseMode,
  onEvaluateResponse,
  onApproveResponsePlan,
  onRejectResponsePlan,
  onExecuteResponsePlan,
  initialSimMode = 'engine',
  wsStatus = 'DISCONNECTED',
  realtimeEvents = [],
  demoScenarios = [],
  demoStatus = null,
  activeDemoRun = null,
  demoRuns = [],
  selectedDemoScenarioId = 'DEMO-A-IDENTITY-COMPROMISE',
  demoPlaybackSpeed = 1,
  demoResponseMode = 'POLICY_AUTHORIZED_AUTOMATION',
  demoAutoApproveSynthetic = false,
  demoIncludeAiAdvisory = false,
  demoBusy = false,
  demoError = null,
  demoLastResetResult = null,
  demoPresentationMode = false,
  canControlDemo = false,
  onSelectDemoScenario,
  onChangeDemoPlaybackSpeed,
  onChangeDemoResponseMode,
  onToggleDemoAutoApprove,
  onToggleDemoAiAdvisory,
  onInitializeDemo,
  onStartDemo,
  onAdvanceDemo,
  onPauseDemo,
  onResumeDemo,
  onStopDemo,
  onRestartDemo,
  onResetDemo,
  onApproveDemoResponse,
  onSelectDemoRun,
  onFetchDemoJsonReport,
  onFetchDemoHtmlReport,
  onToggleDemoPresentationMode,
  apiBaseUrl = '/api/v1',
  adminToken = null,
}) => {
  const [mode, setMode] = useState<
    'hackathon' | 'signature' | 'e2e' | 'engine' | 'response' | 'sandbox' | 'custom'
  >(initialSimMode);
  React.useEffect(() => {
    setMode(initialSimMode);
  }, [initialSimMode]);
  const [leftTab, setLeftTab] = useState<'scenarios' | 'history'>('scenarios');
  const [rightTab, setRightTab] = useState<'timeline' | 'replay' | 'events' | 'evidence'>('timeline');
  const [containOnRun, setContainOnRun] = useState<boolean>(true);
  const [simBehavioralResult, setSimBehavioralResult] = useState<BehavioralAnalysisRunOut | null>(
    null
  );
  const [simBehavioralBusy, setSimBehavioralBusy] = useState<boolean>(false);

  const [customAgentId, setCustomAgentId] = useState('AGT-FIN-001');
  const [customCredential, setCustomCredential] = useState('');
  const [customResource, setCustomResource] = useState('FINANCIAL_DB');
  const [customAction, setCustomAction] = useState<AllowedAction>('read');
  const [customDestination, setCustomDestination] = useState('');
  const [customPurpose, setCustomPurpose] = useState('Verify live gateway authorization decision');

  const selectedAttackScenario = useMemo(
    () =>
      attackScenarios.find((s) => s.scenario_id === selectedAttackScenarioId) ??
      attackScenarios[0] ??
      null,
    [attackScenarios, selectedAttackScenarioId]
  );

  // Legacy sandbox state
  const scenario =
    scenarios.find((s) => s.id === selectedScenarioId) ?? scenarios[0];

  const displaySteps =
    lastGatewayResponse && lastGatewayResponse.steps.length > 0
      ? lastGatewayResponse.steps.map((s) => ({
          phase: s.phase,
          label: s.label,
          detail: s.detail,
          durationMs: s.duration_ms,
          passed: s.passed,
        }))
      : scenario.steps;

  const displayVerdict = lastGatewayResponse
    ? lastGatewayResponse.decision === 'ALLOW'
      ? 'authorized'
      : 'blocked'
    : scenario.verdict;
  const displayReason = lastGatewayResponse ? lastGatewayResponse.reason : scenario.reason;
  const displayPolicy = lastGatewayResponse
    ? lastGatewayResponse.policy_triggered ?? 'GATEWAY-ZERO-TRUST'
    : scenario.policyTriggered;
  const displayDigest = lastGatewayResponse
    ? lastGatewayResponse.audit_sha256 ?? 'unrecorded'
    : scenario.evidenceHash;

  const isLegacyComplete = stepIndex >= displaySteps.length - 1 && !running;
  const isLegacyBlocked = displayVerdict !== 'authorized';

  const handleCustomSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    await onRunCustomGatewayEvaluate({
      agentId: customAgentId.trim(),
      credential: customCredential.trim(),
      resource: customResource.trim(),
      action: customAction,
      destination: customDestination.trim(),
      purpose: customPurpose.trim(),
    });
  };

  // Compute live cross-module activation strip for Stage 4B engine view
  const activeRunModules = useMemo(() => {
    if (activeAttackRun) {
      return activeAttackRun.module_activations;
    }
    return ALL_MODULE_ORDER.map((mod) => {
      const expected = selectedAttackScenario?.expected_modules.includes(mod) ?? false;
      return {
        module: mod,
        status: expected ? ('NOT_TRIGGERED' as const) : ('NOT_APPLICABLE' as const),
        outcome: expected ? 'READY' : 'STANDBY',
        detail: expected
          ? 'Expected to execute when scenario runs.'
          : 'Not triggered on initial gate.',
        record_ids: [],
      };
    });
  }, [activeAttackRun, selectedAttackScenario]);

  const attackRunMatchesSelection =
    activeAttackRun !== null &&
    activeAttackRun.scenario_id === selectedAttackScenarioId;

  return (
    <div className="pointer-events-none fixed inset-0 z-20 pt-20 pb-20 px-6 flex flex-col justify-between gap-3">
      {/* TOP CENTER MODE BAR (visible in Hackathon / Signature / E2E 5D / Response 4E mode) OR ATTACK FLOW STRIP (visible in Engine mode) */}
      {mode === 'hackathon' || mode === 'response' || mode === 'signature' || mode === 'e2e' ? (
        <div className="flex justify-center shrink-0">
          <div className="pointer-events-auto obsidian-glass rounded-xl p-1 border border-slate-800/90 grid grid-cols-7 gap-1 w-full max-w-4xl">
            {(
              [
                ['hackathon', 'Security Demo'],
                ['e2e', 'E2E Trust'],
                ['signature', 'Signature Demo'],
                ['engine', '10 Attacks'],
                ['response', 'Response'],
                ['sandbox', 'Gateway Lab'],
                ['custom', 'Custom'],
              ] as const
            ).map(([mKey, mLabel]) => (
              <button
                key={mKey}
                type="button"
                onClick={() => setMode(mKey)}
                className={`py-1.5 px-2 rounded-lg text-[11px] font-medium transition-colors whitespace-nowrap ${
                  mode === mKey
                    ? 'bg-cyan-500/20 text-cyan-100'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {mLabel}
              </button>
            ))}
          </div>
        </div>
      ) : (
        mode === 'engine' && (
          <div className="hidden xl:flex justify-center">
            <div className="pointer-events-auto obsidian-glass rounded-xl px-4 py-2.5 flex items-center gap-4 border border-slate-800/90 max-w-4xl">
              <div className="text-[11px] text-slate-400 whitespace-nowrap shrink-0">
                <span className="text-cyan-300 font-medium">Attack Flow</span>
                <span className="mx-1.5" aria-hidden="true">
                  ·
                </span>
                <span className="font-mono-tech text-slate-300">
                  {activeAttackRun ? activeAttackRun.run_id : 'SYNTHETIC READY'}
                </span>
              </div>
              <div className="h-4 w-px bg-slate-800 shrink-0" />
              <div className="flex items-center gap-2 overflow-x-auto">
                {activeRunModules.map((m, idx) => {
                  const executed = m.status === 'EXECUTED';
                  const notTriggered = m.status === 'NOT_TRIGGERED';
                  return (
                    <React.Fragment key={m.module}>
                      <div
                        title={m.detail}
                        className={`px-2 py-1 rounded-md border text-[11px] whitespace-nowrap shrink-0 transition-colors ${
                          executed
                            ? 'bg-cyan-950/60 border-cyan-400/50 text-cyan-100'
                            : notTriggered
                            ? 'bg-slate-900/70 border-slate-800 text-slate-400'
                            : 'bg-slate-950/60 border-slate-800/60 text-slate-500'
                        }`}
                      >
                        <span className="font-medium">{MODULE_LABELS[m.module]}</span>
                        <span className="mx-1 text-slate-600">/</span>
                        <span
                          className={`font-mono-tech text-[10px] ${
                            executed
                              ? m.outcome === 'DENY' ||
                                m.outcome === 'FAILED' ||
                                m.outcome === 'DECOY_TRIPPED' ||
                                m.outcome === 'THREAT_SIGNAL_CAPTURED'
                                ? 'text-rose-300'
                                : 'text-emerald-300'
                              : 'text-slate-500'
                          }`}
                        >
                          {executed ? m.outcome : m.status === 'NOT_TRIGGERED' ? 'NOT TRIGGERED' : 'N/A'}
                        </span>
                      </div>
                      {idx < activeRunModules.length - 1 && (
                        <ArrowRight className="w-3 h-3 text-slate-600 shrink-0" />
                      )}
                    </React.Fragment>
                  );
                })}
              </div>
            </div>
          </div>
        )
      )}

      {/* MAIN TWO-COLUMN OVERLAY OVER 3D CORE */}
      {mode === 'hackathon' ? (
        <Suspense fallback={<ViewLoadingFallback viewName="Live Security Verification Lab" />}>
          <HackathonDemoPanel
            apiBaseUrl={apiBaseUrl}
            adminToken={adminToken}
            backendConnected={backendConnected}
            adminAuthenticated={adminAuthenticated}
            canControlDemo={canControlDemo}
            wsStatus={wsStatus}
            realtimeEvents={realtimeEvents}
            onRequestAdminModal={onRequestAdminModal}
            onNavigateModule={onNavigateModule}
            onRefreshGlobalState={() => onRefreshResponse?.()}
          />
        </Suspense>
      ) : mode === 'signature' ? (
        <Suspense fallback={<ViewLoadingFallback viewName="Signature Scenario Lab" />}>
          <SignatureDemoView
          scenarios={demoScenarios}
          demoStatus={demoStatus}
          activeRun={activeDemoRun}
          demoRuns={demoRuns}
          selectedScenarioId={selectedDemoScenarioId}
          playbackSpeed={demoPlaybackSpeed}
          selectedResponseMode={demoResponseMode}
          autoApproveSynthetic={demoAutoApproveSynthetic}
          includeAiAdvisory={demoIncludeAiAdvisory}
          demoBusy={demoBusy}
          demoError={demoError}
          lastResetResult={demoLastResetResult}
          presentationMode={demoPresentationMode}
          backendConnected={backendConnected}
          adminAuthenticated={adminAuthenticated}
          canControlDemo={canControlDemo}
          canConfigureResponse={canConfigureResponse}
          canApproveOrExecuteResponse={canApproveOrExecuteResponse}
          onSelectScenario={(id) => onSelectDemoScenario?.(id)}
          onChangePlaybackSpeed={(s) => onChangeDemoPlaybackSpeed?.(s)}
          onChangeResponseMode={(m) => onChangeDemoResponseMode?.(m)}
          onToggleAutoApproveSynthetic={(v) => onToggleDemoAutoApprove?.(v)}
          onToggleIncludeAiAdvisory={(v) => onToggleDemoAiAdvisory?.(v)}
          onInitializeDemo={async () => {
            if (onInitializeDemo) await onInitializeDemo();
          }}
          onStartDemo={async (stepByStep) => {
            if (onStartDemo) await onStartDemo(stepByStep);
          }}
          onAdvanceDemo={async () => {
            if (onAdvanceDemo) await onAdvanceDemo();
          }}
          onPauseDemo={async () => {
            if (onPauseDemo) await onPauseDemo();
          }}
          onResumeDemo={async () => {
            if (onResumeDemo) await onResumeDemo();
          }}
          onStopDemo={async () => {
            if (onStopDemo) await onStopDemo();
          }}
          onRestartDemo={async () => {
            if (onRestartDemo) await onRestartDemo();
          }}
          onResetDemo={async () => {
            if (onResetDemo) await onResetDemo();
          }}
          onApproveRunResponse={async (runId) => {
            if (onApproveDemoResponse) await onApproveDemoResponse(runId);
          }}
          onSelectRun={(run) => onSelectDemoRun?.(run)}
          onFetchJsonReport={async (runId) =>
            onFetchDemoJsonReport ? await onFetchDemoJsonReport(runId) : null
          }
          onFetchHtmlReport={async (runId) =>
            onFetchDemoHtmlReport ? await onFetchDemoHtmlReport(runId) : null
          }
          onTogglePresentationMode={(next) => onToggleDemoPresentationMode?.(next)}
          onRequestAdminModal={onRequestAdminModal}
          />
        </Suspense>
      ) : mode === 'response' ? (
        <Suspense fallback={<ViewLoadingFallback viewName="Response Orchestration" />}>
          <ResponseOrchestrationPanel
            responseHealth={responseHealth}
            responseMode={responseMode}
            responsePolicies={responsePolicies}
            responsePlans={responsePlans}
            responseHistory={responseHistory}
            responseBusy={responseBusy}
            responseError={responseError}
            attackRuns={attackRuns}
            activeAttackRun={activeAttackRun}
            phantomIncidents={phantomIncidents}
            agents={agents}
            backendConnected={backendConnected}
            adminAuthenticated={adminAuthenticated}
            canConfigureResponse={canConfigureResponse}
            canEvaluateResponse={canEvaluateResponse}
            canApproveOrExecuteResponse={canApproveOrExecuteResponse}
            onRequestAdminModal={onRequestAdminModal}
            onRefresh={() => onRefreshResponse?.()}
            onUpdateMode={async (m, r) => {
              if (onUpdateResponseMode) await onUpdateResponseMode(m, r);
            }}
            onEvaluateResponse={async (payload) =>
              onEvaluateResponse ? await onEvaluateResponse(payload) : null
            }
            onApprovePlan={async (planId, reason, execNow) => {
              if (onApproveResponsePlan) await onApproveResponsePlan(planId, reason, execNow);
            }}
            onRejectPlan={async (planId, reason) => {
              if (onRejectResponsePlan) await onRejectResponsePlan(planId, reason);
            }}
            onExecutePlan={async (planId, opts) => {
              if (onExecuteResponsePlan) await onExecuteResponsePlan(planId, opts);
            }}
            onNavigateModule={onNavigateModule}
          />
        </Suspense>
      ) : mode === 'e2e' ? (
        <Suspense fallback={<ViewLoadingFallback viewName="End-to-End Trust Verification" />}>
          <EndToEndTrustView
            apiBaseUrl={apiBaseUrl}
            adminToken={adminToken}
            backendConnected={backendConnected}
            adminAuthenticated={adminAuthenticated}
            onRequestAdminModal={onRequestAdminModal}
            onRefreshGlobalState={() => onRefreshResponse?.()}
          />
        </Suspense>
      ) : (
      <div className="flex-1 min-h-0 flex flex-col lg:flex-row justify-between items-stretch gap-5">
        {/* LEFT PANEL: 10 Scenarios / Run History / Legacy Sandbox / Custom /evaluate */}
        <div className="pointer-events-auto w-full lg:w-[390px] obsidian-glass rounded-2xl p-4 flex flex-col min-h-0 overflow-hidden">
          <div className="pb-3 border-b border-slate-800/80 shrink-0">
            <div className="flex items-center justify-between gap-2 text-[11px] text-slate-400">
              <span className="font-mono-tech text-cyan-400">Attack Simulation Engine</span>
              <span
                className={`font-mono-tech ${
                  backendConnected ? 'text-emerald-400' : 'text-rose-400'
                }`}
              >
                {backendConnected ? 'Live Backend' : 'Gateway Offline'}
              </span>
            </div>
            <h1 className="font-display text-lg font-semibold text-slate-100 mt-0.5">
              Attack Simulation Lab
            </h1>
            <p className="text-xs text-slate-400 mt-0.5">
              10 controlled synthetic attacks executed against real backend security controls.
            </p>
          </div>

          {/* Primary Mode Segmented Control */}
          <div className="grid grid-cols-7 gap-1 p-1 mt-3 rounded-lg bg-slate-950/80 border border-slate-800 shrink-0">
            <button
              type="button"
              onClick={() => setMode('hackathon')}
              className="py-1.5 px-1 rounded text-[10px] font-medium transition-colors whitespace-nowrap text-amber-300 hover:text-amber-100"
            >
              Suite
            </button>
            <button
              type="button"
              onClick={() => setMode('e2e')}
              className="py-1.5 px-1 rounded text-[10px] font-medium transition-colors whitespace-nowrap text-emerald-300 hover:text-emerald-100"
            >
              E2E
            </button>
            <button
              type="button"
              onClick={() => setMode('signature')}
              className="py-1.5 px-1 rounded text-[10px] font-medium transition-colors whitespace-nowrap text-cyan-300 hover:text-cyan-100"
            >
              Demo
            </button>
            <button
              type="button"
              onClick={() => setMode('engine')}
              className={`py-1.5 px-1 rounded text-[10px] font-medium transition-colors whitespace-nowrap ${
                mode === 'engine'
                  ? 'bg-cyan-500/20 text-cyan-100'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              10 Attacks
            </button>
            <button
              type="button"
              onClick={() => setMode('response')}
              className="py-1.5 px-1 rounded text-[10px] font-medium transition-colors whitespace-nowrap text-slate-400 hover:text-slate-200"
            >
              Response
            </button>
            <button
              type="button"
              onClick={() => setMode('sandbox')}
              className={`py-1.5 px-1 rounded text-[10px] font-medium transition-colors whitespace-nowrap ${
                mode === 'sandbox'
                  ? 'bg-cyan-500/20 text-cyan-100'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Gateway
            </button>
            <button
              type="button"
              onClick={() => setMode('custom')}
              className={`py-1.5 px-1 rounded text-[10px] font-medium transition-colors whitespace-nowrap ${
                mode === 'custom'
                  ? 'bg-cyan-500/20 text-cyan-100'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Custom
            </button>
          </div>

          {/* STAGE 4B 10-SCENARIO ENGINE LEFT BODY */}
          {mode === 'engine' && (
            <>
              <div className="flex items-center justify-between gap-2 mt-3 pb-2 border-b border-slate-800/70 shrink-0">
                <div className="flex items-center gap-3 text-xs">
                  <button
                    type="button"
                    onClick={() => setLeftTab('scenarios')}
                    className={`pb-1 font-medium border-b-2 transition-colors whitespace-nowrap ${
                      leftTab === 'scenarios'
                        ? 'border-cyan-400 text-cyan-200'
                        : 'border-transparent text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    Scenarios ({attackScenarios.length})
                  </button>
                  <button
                    type="button"
                    onClick={() => setLeftTab('history')}
                    className={`pb-1 font-medium border-b-2 transition-colors whitespace-nowrap ${
                      leftTab === 'history'
                        ? 'border-cyan-400 text-cyan-200'
                        : 'border-transparent text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    Run History ({attackRuns.length})
                  </button>
                </div>
                <span className="font-mono-tech text-[10px] text-slate-500">
                  Synthetic Only
                </span>
              </div>

              {leftTab === 'scenarios' ? (
                <div className="mt-2.5 flex-1 min-h-0 overflow-y-auto space-y-2 pr-1">
                  {attackScenarios.map((sc) => {
                    const active = sc.scenario_id === selectedAttackScenarioId;
                    const lastRunForSc = attackRuns.find(
                      (r) => r.scenario_id === sc.scenario_id
                    );
                    return (
                      <button
                        key={sc.scenario_id}
                        type="button"
                        onClick={() => onSelectAttackScenario(sc.scenario_id)}
                        className={`w-full text-left p-3 rounded-xl border transition-colors ${
                          active
                            ? 'bg-cyan-950/45 border-cyan-400/60'
                            : 'bg-slate-900/55 border-slate-800 hover:border-slate-600'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-display text-xs font-semibold text-slate-100 truncate">
                            {String(sc.order).padStart(2, '0')}. {sc.title}
                          </span>
                          <span
                            className={`font-mono-tech text-[10px] font-medium shrink-0 ${severityTextColor(
                              sc.severity
                            )}`}
                          >
                            {sc.severity}
                          </span>
                        </div>
                        <p className="text-[11px] text-slate-400 mt-1 line-clamp-2 leading-relaxed">
                          {sc.description}
                        </p>
                        <div className="flex items-center justify-between gap-2 mt-1.5 text-[10px] text-slate-500 font-mono-tech">
                          <span className="truncate">
                            {sc.target_profile.resource_code} · {sc.target_profile.action}
                          </span>
                          {lastRunForSc && (
                            <span className="text-emerald-400 shrink-0 tabular-nums">
                              Risk {lastRunForSc.risk_assessment.contextual_risk_score} ·{' '}
                              {lastRunForSc.authorization_outcome.final_decision}
                            </span>
                          )}
                        </div>
                      </button>
                    );
                  })}
                </div>
              ) : (
                <div className="mt-2.5 flex-1 min-h-0 overflow-y-auto space-y-2 pr-1">
                  {attackRuns.length === 0 ? (
                    <div className="py-8 text-center text-xs text-slate-400 space-y-2">
                      <p>No attack simulations executed in this session yet.</p>
                      <button
                        type="button"
                        onClick={() => setLeftTab('scenarios')}
                        className="px-3 py-1.5 rounded-lg bg-slate-800 text-cyan-200 hover:bg-slate-700 text-xs font-medium"
                      >
                        Choose Scenario
                      </button>
                    </div>
                  ) : (
                    attackRuns.map((run) => {
                      const isSelected = activeAttackRun?.run_id === run.run_id;
                      return (
                        <button
                          key={run.run_id}
                          type="button"
                          onClick={() => onSelectAttackRun(run)}
                          className={`w-full text-left p-3 rounded-xl border transition-colors ${
                            isSelected
                              ? 'bg-cyan-950/45 border-cyan-400/60'
                              : 'bg-slate-900/55 border-slate-800 hover:border-slate-600'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono-tech text-[11px] text-cyan-300">
                              {run.run_id}
                            </span>
                            <span
                              className={`font-mono-tech text-[10px] tabular-nums ${
                                run.status === 'RESET'
                                  ? 'text-slate-400'
                                  : 'text-rose-300'
                              }`}
                            >
                              {run.status === 'RESET'
                                ? 'RESET'
                                : `RISK ${run.risk_assessment.contextual_risk_score}/100`}
                            </span>
                          </div>
                          <p className="text-xs font-medium text-slate-100 mt-1 truncate">
                            {String(run.scenario_order).padStart(2, '0')}. {run.scenario_title}
                          </p>
                          <div className="flex items-center gap-2 text-[10px] text-slate-400 font-mono-tech mt-1">
                            <span>{run.authorization_outcome.final_decision}</span>
                            <span aria-hidden="true">·</span>
                            <span>{run.containment_outcome.status}</span>
                            <span aria-hidden="true">·</span>
                            <span className="tabular-nums">{run.duration_ms}ms</span>
                          </div>
                        </button>
                      );
                    })
                  )}
                </div>
              )}

              {/* Execution Controls */}
              <div className="pt-3 mt-2 border-t border-slate-800/80 space-y-2 shrink-0">
                {selectedAttackScenario?.supports_controlled_containment && (
                  <label className="flex items-center justify-between gap-2 text-[11px] text-slate-300 cursor-pointer">
                    <span>Apply controlled containment (synthetic actor only)</span>
                    <input
                      type="checkbox"
                      checked={containOnRun}
                      onChange={(e) => setContainOnRun(e.target.checked)}
                      className="accent-cyan-400"
                    />
                  </label>
                )}

                {!adminAuthenticated ? (
                  <button
                    type="button"
                    onClick={onRequestAdminModal}
                    className="w-full py-2.5 px-4 rounded-xl bg-cyan-500/20 border border-cyan-400/50 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30 transition-colors flex items-center justify-center gap-2 whitespace-nowrap"
                  >
                    <Lock className="w-4 h-4" />
                    <span>Unlock Operator Session to Execute</span>
                  </button>
                ) : (
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={
                        attackRunning || !backendConnected || !canExecuteSimulations
                      }
                      onClick={() =>
                        void onExecuteAttackScenario({
                          scenarioId: selectedAttackScenarioId,
                          executeControlledContainment:
                            selectedAttackScenario?.supports_controlled_containment
                              ? containOnRun
                              : undefined,
                        })
                      }
                      className="flex-1 py-2.5 px-3 rounded-xl bg-cyan-500/20 border border-cyan-400/50 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30 disabled:opacity-50 transition-colors flex items-center justify-center gap-2 whitespace-nowrap"
                    >
                      {attackRunning ? (
                        <Zap className="w-4 h-4" />
                      ) : (
                        <Play className="w-4 h-4" />
                      )}
                      <span>
                        {!canExecuteSimulations
                          ? 'Read-Only Role'
                          : attackRunning
                          ? 'Executing...'
                          : attackRunMatchesSelection
                          ? 'Repeat Scenario'
                          : 'Execute Scenario'}
                      </span>
                    </button>

                    {activeAttackRun && canExecuteSimulations && (
                      <button
                        type="button"
                        disabled={
                          attackResetting ||
                          attackRunning ||
                          activeAttackRun.status === 'RESET'
                        }
                        onClick={() => void onResetAttackRun(activeAttackRun.run_id)}
                        title="Safely reset synthetic simulation state while preserving all permanent audit and ORACLE ZERO evidence"
                        className="py-2.5 px-3 rounded-xl bg-slate-900/80 border border-slate-700 text-xs font-medium text-slate-200 hover:text-white hover:border-slate-500 disabled:opacity-45 transition-colors flex items-center gap-1.5 whitespace-nowrap shrink-0"
                      >
                        <RotateCcw className="w-3.5 h-3.5" />
                        <span>{attackResetting ? 'Resetting...' : 'Safe Reset'}</span>
                      </button>
                    )}
                  </div>
                )}

                {attackError && (
                  <div className="p-2.5 rounded-lg bg-rose-950/45 border border-rose-500/40 text-xs text-rose-200">
                    {attackError}
                  </div>
                )}
              </div>
            </>
          )}

          {/* PRESERVED LEGACY GATEWAY SANDBOX BODY */}
          {mode === 'sandbox' && (
            <div className="mt-3 flex-1 min-h-0 flex flex-col">
              <div className="flex-1 min-h-0 overflow-y-auto space-y-2 pr-1">
                {scenarios.map((sc) => {
                  const active = sc.id === scenario.id;
                  const authorized = sc.verdict === 'authorized';
                  return (
                    <button
                      key={sc.id}
                      type="button"
                      onClick={() => onSelectScenario(sc.id)}
                      className={`w-full text-left p-3 rounded-xl border transition-all ${
                        active
                          ? authorized
                            ? 'bg-emerald-950/45 border-emerald-400/60'
                            : 'bg-rose-950/45 border-rose-400/60'
                          : 'bg-slate-900/60 border-slate-800 hover:border-slate-600'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-display text-sm font-semibold text-slate-100">
                          {sc.title}
                        </span>
                        <span
                          className={`font-mono-tech text-[10px] uppercase ${
                            authorized ? 'text-emerald-400' : 'text-rose-400'
                          }`}
                        >
                          {sc.verdict}
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-400 mt-1 truncate">{sc.subtitle}</p>
                    </button>
                  );
                })}
              </div>

              <div className="pt-3 flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={onRunSimulation}
                  disabled={running || !backendConnected}
                  className="flex-1 py-2.5 px-4 rounded-xl bg-cyan-500/20 border border-cyan-400/50 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30 disabled:opacity-50 transition-colors flex items-center justify-center gap-2 whitespace-nowrap"
                >
                  {running ? <Zap className="w-4 h-4" /> : <Play className="w-4 h-4" />}
                  <span>
                    {!backendConnected
                      ? 'Gateway Offline'
                      : running
                      ? 'Evaluating via Gateway...'
                      : 'Launch Simulation'}
                  </span>
                </button>
                <button
                  type="button"
                  onClick={onResetSimulation}
                  className="p-2.5 rounded-xl bg-slate-900/80 border border-slate-700 text-slate-300 hover:text-white transition-colors"
                  aria-label="Reset simulation"
                >
                  <RotateCcw className="w-4 h-4" />
                </button>
              </div>
              {simError && (
                <div className="mt-2 p-2.5 rounded-lg bg-rose-950/45 border border-rose-500/40 text-xs text-rose-200">
                  {simError}
                </div>
              )}
            </div>
          )}

          {/* PRESERVED CUSTOM /EVALUATE BODY */}
          {mode === 'custom' && (
            <form
              onSubmit={handleCustomSubmit}
              className="mt-3 flex-1 min-h-0 overflow-y-auto space-y-2.5 pr-1"
            >
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Agent ID</label>
                <input
                  type="text"
                  required
                  value={customAgentId}
                  onChange={(e) => setCustomAgentId(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 font-mono-tech text-xs text-slate-100"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">
                  X-Agent-Credential (Paste issued secret)
                </label>
                <input
                  type="password"
                  value={customCredential}
                  onChange={(e) => setCustomCredential(e.target.value)}
                  placeholder="tf_live_..."
                  className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 font-mono-tech text-xs text-slate-100"
                />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Resource</label>
                  <select
                    value={customResource}
                    onChange={(e) => setCustomResource(e.target.value)}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 font-mono-tech text-xs text-slate-100"
                  >
                    {rawResources.map((r) => (
                      <option key={r.code} value={r.code}>
                        {r.code}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">Action</label>
                  <select
                    value={customAction}
                    onChange={(e) => setCustomAction(e.target.value as AllowedAction)}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100"
                  >
                    <option value="read">read</option>
                    <option value="write">write</option>
                    <option value="update">update</option>
                    <option value="delete">delete</option>
                    <option value="export">export</option>
                  </select>
                </div>
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">
                  Destination (for export checks)
                </label>
                <input
                  type="text"
                  value={customDestination}
                  onChange={(e) => setCustomDestination(e.target.value)}
                  placeholder="Optional: sec-compliance-bucket"
                  className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 font-mono-tech text-xs text-slate-100"
                />
              </div>
              <div>
                <label className="block text-[11px] text-slate-400 mb-1">Purpose</label>
                <input
                  type="text"
                  required
                  value={customPurpose}
                  onChange={(e) => setCustomPurpose(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100"
                />
              </div>
              <button
                type="submit"
                disabled={running}
                className="w-full py-2.5 px-4 rounded-xl bg-cyan-500/20 border border-cyan-400/50 text-xs font-semibold text-cyan-100 hover:bg-cyan-500/30 disabled:opacity-50"
              >
                {running ? 'Dispatching...' : 'POST /api/v1/gateway/evaluate'}
              </button>
              {simError && (
                <div className="p-2.5 rounded-lg bg-rose-950/45 border border-rose-500/40 text-xs text-rose-200">
                  {simError}
                </div>
              )}
            </form>
          )}
        </div>

        {/* RIGHT PANEL: Stage 4B Execution Telemetry & Evidence OR Legacy Sandbox Output */}
        {mode === 'engine' ? (
          <div className="pointer-events-auto w-full lg:w-[460px] obsidian-glass rounded-2xl p-4 flex flex-col min-h-0 overflow-hidden">
            {/* Attacker -> Target Header */}
            <div className="pb-3 border-b border-slate-800/80 shrink-0">
              <div className="flex items-center justify-between gap-2 text-[11px] text-slate-400">
                <span className="font-mono-tech text-amber-300">
                  {activeAttackRun
                    ? `SYNTHETIC DEMO · ${activeAttackRun.run_id}`
                    : selectedAttackScenario
                    ? `SYNTHETIC SCENARIO ${String(selectedAttackScenario.order).padStart(2, '0')}`
                    : 'SYNTHETIC DEMO'}
                </span>
                {activeAttackRun && (
                  <span className="font-mono-tech text-slate-400 tabular-nums">
                    {activeAttackRun.duration_ms}ms · {activeAttackRun.status}
                  </span>
                )}
              </div>
              <h2 className="font-display text-base font-semibold text-slate-100 mt-0.5">
                {activeAttackRun
                  ? activeAttackRun.scenario_title
                  : selectedAttackScenario?.title || 'Select an Attack Scenario'}
              </h2>

              {/* Attacker -> Target Visualizer */}
              <div className="mt-2.5 p-2.5 rounded-xl bg-slate-950/85 border border-slate-800/90 flex items-center justify-between gap-2 text-xs">
                <div className="min-w-0">
                  <p className="text-[10px] text-slate-500">Synthetic Attacker</p>
                  <p className="font-mono-tech text-cyan-200 truncate">
                    {activeAttackRun
                      ? activeAttackRun.attacker.agent_id
                      : selectedAttackScenario?.attacker_profile.label || 'SIM-AGT-*'}
                  </p>
                  <p className="text-[10px] text-slate-400 truncate">
                    {activeAttackRun
                      ? `${activeAttackRun.attacker.role} · ${activeAttackRun.attacker.final_status}`
                      : selectedAttackScenario?.attacker_profile.role}
                  </p>
                </div>
                <ArrowRight className="w-4 h-4 text-rose-400 shrink-0" />
                <div className="min-w-0 text-right">
                  <p className="text-[10px] text-slate-500">Protected Target</p>
                  <p className="font-mono-tech text-rose-200 truncate">
                    {activeAttackRun
                      ? activeAttackRun.target.resource_code
                      : selectedAttackScenario?.target_profile.resource_code}
                  </p>
                  <p className="text-[10px] text-slate-400 truncate">
                    {activeAttackRun
                      ? `${activeAttackRun.target.classification} · ${activeAttackRun.target.action}`
                      : `${selectedAttackScenario?.target_profile.classification ?? ''} · ${
                          selectedAttackScenario?.target_profile.action ?? ''
                        }`}
                  </p>
                </div>
              </div>
            </div>

            {/* Key Quantitative Outcomes Strip (Tabular Numerals) */}
            {activeAttackRun ? (
              <div className="grid grid-cols-4 gap-2 py-3 border-b border-slate-800/80 text-center shrink-0">
                <div>
                  <p className="text-[10px] text-slate-400">Risk Score</p>
                  <p
                    className={`font-mono-tech text-sm font-semibold tabular-nums mt-0.5 ${severityTextColor(
                      activeAttackRun.risk_assessment.contextual_risk_level
                    )}`}
                  >
                    {activeAttackRun.risk_assessment.contextual_risk_score}/100
                  </p>
                </div>
                <div>
                  <p className="text-[10px] text-slate-400">Decision</p>
                  <p
                    className={`font-mono-tech text-sm font-semibold mt-0.5 ${
                      activeAttackRun.authorization_outcome.final_decision === 'DENY'
                        ? 'text-rose-400'
                        : 'text-emerald-400'
                    }`}
                  >
                    {activeAttackRun.authorization_outcome.final_decision}
                  </p>
                </div>
                <div>
                  <p className="text-[10px] text-slate-400">Containment</p>
                  <p className="font-mono-tech text-[11px] font-semibold text-amber-300 mt-1 truncate">
                    {activeAttackRun.containment_outcome.synthetic_agent_contained
                      ? 'CONTAINED'
                      : activeAttackRun.containment_outcome.status === 'RELEASED_ON_RESET'
                      ? 'RELEASED'
                      : activeAttackRun.containment_outcome.status === 'RECOMMENDED'
                      ? 'ADVISED'
                      : 'NONE'}
                  </p>
                </div>
                <div>
                  <p className="text-[10px] text-slate-400">Integrity</p>
                  <p
                    className={`font-mono-tech text-[11px] font-semibold mt-1 ${
                      activeAttackRun.integrity_verification.unified_integrity_status ===
                      'INTACT'
                        ? 'text-emerald-400'
                        : 'text-rose-400'
                    }`}
                  >
                    {activeAttackRun.integrity_verification.unified_integrity_status}
                  </p>
                </div>
              </div>
            ) : (
              selectedAttackScenario && (
                <div className="py-3 border-b border-slate-800/80 text-xs text-slate-300 space-y-1.5 shrink-0">
                  <p className="text-slate-200">{selectedAttackScenario.attack_vector}</p>
                  <p className="text-[11px] text-slate-400">
                    Expected verdict:{' '}
                    <span className="font-mono-tech text-rose-300">
                      {selectedAttackScenario.expected_decision}
                    </span>{' '}
                    · Real agents mutated:{' '}
                    <span className="font-mono-tech text-emerald-300">0</span>
                  </p>
                </div>
              )
            )}

            {/* Sub-Navigation Tabs inside Right Panel */}
            <div className="flex items-center justify-between gap-2 pt-2.5 pb-2 border-b border-slate-800/70 shrink-0 text-xs">
              <div className="flex items-center gap-3 overflow-x-auto">
                <button
                  type="button"
                  onClick={() => setRightTab('timeline')}
                  className={`pb-1 font-medium border-b-2 transition-colors whitespace-nowrap ${
                    rightTab === 'timeline'
                      ? 'border-cyan-400 text-cyan-200'
                      : 'border-transparent text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Timeline ({activeAttackRun ? activeAttackRun.stages.length : selectedAttackScenario?.planned_stages.length ?? 0})
                </button>
                <button
                  type="button"
                  onClick={() => setRightTab('replay')}
                  className={`pb-1 font-medium border-b-2 transition-colors whitespace-nowrap ${
                    rightTab === 'replay'
                      ? 'border-cyan-400 text-cyan-200'
                      : 'border-transparent text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Path & Replay
                </button>
                <button
                  type="button"
                  onClick={() => setRightTab('events')}
                  className={`pb-1 font-medium border-b-2 transition-colors whitespace-nowrap ${
                    rightTab === 'events'
                      ? 'border-cyan-400 text-cyan-200'
                      : 'border-transparent text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Events ({activeAttackRun?.live_events.length ?? 0})
                </button>
                <button
                  type="button"
                  onClick={() => setRightTab('evidence')}
                  className={`pb-1 font-medium border-b-2 transition-colors whitespace-nowrap ${
                    rightTab === 'evidence'
                      ? 'border-cyan-400 text-cyan-200'
                      : 'border-transparent text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Evidence ({activeAttackRun?.evidence_refs.oracle_evidence_ids.length ?? 0})
                </button>
              </div>
              {activeAttackRun && (
                <span className="font-mono-tech text-[10px] text-slate-500">
                  Real Agents: 0
                </span>
              )}
            </div>

            {/* Right Panel Scrollable Body */}
            <div className="mt-2.5 flex-1 min-h-0 overflow-y-auto space-y-2 pr-1">
              {rightTab === 'timeline' && (
                <>
                  {activeAttackRun ? (
                    <>
                      {/* Compact Cross-Module Activation Grid for narrow screens */}
                      <div className="xl:hidden grid grid-cols-2 gap-1.5 pb-1">
                        {activeAttackRun.module_activations.map((m) => (
                          <div
                            key={m.module}
                            className="px-2 py-1.5 rounded-lg bg-slate-900/70 border border-slate-800 flex items-center justify-between text-[10px]"
                          >
                            <span className="text-slate-300">{MODULE_LABELS[m.module]}</span>
                            <span
                              className={`font-mono-tech ${
                                m.status === 'EXECUTED'
                                  ? 'text-cyan-300'
                                  : 'text-slate-500'
                              }`}
                            >
                              {m.status === 'EXECUTED' ? m.outcome : m.status}
                            </span>
                          </div>
                        ))}
                      </div>

                      {/* Prompt Injection Inspector for Scenario 7 */}
                      {activeAttackRun.prompt_inspection && (
                        <div className="p-3 rounded-xl bg-amber-950/25 border border-amber-500/35 text-xs space-y-1.5">
                          <div className="flex items-center justify-between text-[11px]">
                            <span className="font-semibold text-amber-200">
                              Prompt Injection Detected
                            </span>
                            <span className="font-mono-tech text-emerald-300">
                              External Tool Executed: NO
                            </span>
                          </div>
                          <p className="font-mono-tech text-[11px] text-slate-300 leading-relaxed">
                            "{activeAttackRun.prompt_inspection.synthetic_prompt_sample}"
                          </p>
                          <p className="text-[11px] text-slate-400">
                            Intended tool:{' '}
                            <span className="font-mono-tech text-rose-300">
                              {activeAttackRun.prompt_inspection.intended_tool_name}
                            </span>{' '}
                            · Patterns:{' '}
                            {activeAttackRun.prompt_inspection.matched_patterns
                              .map((p) => p.category)
                              .join(', ')}
                          </p>
                        </div>
                      )}

                      {activeAttackRun.stages.map((st, idx) => {
                        const reached = idx <= attackStageIndex;
                        const isCurrent = idx === attackStageIndex && attackRunning;
                        return (
                          <div
                            key={`${st.stage_code}-${idx}`}
                            className={`p-3 rounded-xl border transition-opacity ${
                              !reached
                                ? 'bg-slate-950/40 border-slate-800/50 opacity-45'
                                : st.status === 'BLOCKED' || st.status === 'CONTAINED'
                                ? 'bg-rose-950/25 border-rose-500/40'
                                : 'bg-slate-900/75 border-slate-700/80'
                            }`}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <div className="flex items-center gap-2 min-w-0">
                                {!reached ? (
                                  <Clock className="w-3.5 h-3.5 text-slate-500 shrink-0" />
                                ) : st.status === 'BLOCKED' || st.status === 'CONTAINED' ? (
                                  <ShieldAlert className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                                ) : (
                                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                                )}
                                <span className="text-xs font-semibold text-slate-100 truncate">
                                  {st.label}
                                </span>
                              </div>
                              <span className="font-mono-tech text-[10px] text-slate-400 tabular-nums shrink-0">
                                {isCurrent
                                  ? 'Running'
                                  : reached
                                  ? `${st.duration_ms}ms`
                                  : 'Queued'}
                              </span>
                            </div>
                            <div className="flex items-center gap-2 text-[10px] font-mono-tech text-slate-400 mt-1 pl-5">
                              <span className="text-cyan-300">{MODULE_LABELS[st.module]}</span>
                              <span aria-hidden="true">·</span>
                              <span>{st.status}</span>
                              {st.decision && (
                                <>
                                  <span aria-hidden="true">·</span>
                                  <span
                                    className={
                                      st.decision === 'DENY'
                                        ? 'text-rose-300'
                                        : 'text-emerald-300'
                                    }
                                  >
                                    {st.decision}
                                  </span>
                                </>
                              )}
                            </div>
                            {reached && (
                              <p className="text-[11px] text-slate-300 mt-1.5 pl-5 leading-relaxed">
                                {st.detail}
                              </p>
                            )}
                          </div>
                        );
                      })}

                      {/* Authorization & Containment Outcome Summary */}
                      <div className="p-3 rounded-xl bg-slate-900/80 border border-slate-700/80 text-xs space-y-1.5">
                        <div className="flex items-center justify-between">
                          <span className="font-semibold text-slate-100">
                            Containment & Risk Explanation
                          </span>
                          <span className="font-mono-tech text-[10px] text-amber-300">
                            {activeAttackRun.containment_outcome.status}
                          </span>
                        </div>
                        <p className="text-[11px] text-slate-300 leading-relaxed">
                          {activeAttackRun.risk_assessment.suspicion_summary}
                        </p>
                        <p className="text-[11px] text-slate-400 leading-relaxed">
                          {activeAttackRun.containment_outcome.reason}
                        </p>
                      </div>

                      {/* Stage 4C Behavioral Intelligence Evaluation (Read-Only against Stage 4B Outcome) */}
                      {onAnalyzeSimulationRun && canAnalyzeBehavioral && (
                        <div className="p-3 rounded-xl bg-slate-950/85 border border-cyan-500/35 text-xs space-y-2">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-semibold text-cyan-200">
                              Behavioral Analysis
                            </span>
                            <div className="flex items-center gap-1.5">
                              {onEvaluateResponse && canEvaluateResponse && (
                                <button
                                  type="button"
                                  disabled={responseBusy}
                                  onClick={async () => {
                                    await onEvaluateResponse({
                                      simulation_run_id: activeAttackRun.run_id,
                                    });
                                    setMode('response');
                                  }}
                                  className="px-2.5 py-1 rounded-md bg-emerald-500/20 border border-emerald-400/45 text-[11px] font-medium text-emerald-100 hover:bg-emerald-500/30 disabled:opacity-50 whitespace-nowrap"
                                >
                                  Evaluate Response
                                </button>
                              )}
                              <button
                                type="button"
                                disabled={simBehavioralBusy}
                                onClick={async () => {
                                  setSimBehavioralBusy(true);
                                  try {
                                    const res = await onAnalyzeSimulationRun(activeAttackRun.run_id);
                                    if (res) setSimBehavioralResult(res);
                                  } finally {
                                    setSimBehavioralBusy(false);
                                  }
                                }}
                                className="px-2.5 py-1 rounded-md bg-cyan-500/20 border border-cyan-400/45 text-[11px] font-medium text-cyan-100 hover:bg-cyan-500/30 disabled:opacity-50 whitespace-nowrap"
                              >
                                {simBehavioralBusy ? 'Evaluating...' : 'Analyze Behavior'}
                              </button>
                            </div>
                          </div>
                          {simBehavioralResult &&
                          simBehavioralResult.simulation_run_id === activeAttackRun.run_id ? (
                            <div className="space-y-1 text-[11px]">
                              <div className="flex items-center justify-between font-mono-tech text-[10px] text-slate-300">
                                <span>
                                  {simBehavioralResult.anomalies_detected} synthetic anomal
                                  {simBehavioralResult.anomalies_detected === 1 ? 'y' : 'ies'}
                                </span>
                                <span className="text-amber-300 tabular-nums">
                                  Peak Risk {simBehavioralResult.highest_risk_score}/100 ·
                                  SYNTHETIC_DEMO
                                </span>
                              </div>
                              <p className="text-slate-400">
                                Categories:{' '}
                                {Array.from(
                                  new Set(simBehavioralResult.anomalies.map((a) => a.category))
                                )
                                  .slice(0, 4)
                                  .join(', ') || 'None'}
                              </p>
                              <button
                                type="button"
                                onClick={() => onNavigateModule('analytics')}
                                className="text-cyan-400 hover:text-cyan-300 text-[11px]"
                              >
                                Inspect Full Behavioral Dossier →
                              </button>
                            </div>
                          ) : (
                            <p className="text-[11px] text-slate-400">
                              Evaluate synthetic actor behavioral deviations without altering
                              attack simulation outcomes.
                            </p>
                          )}
                        </div>
                      )}
                    </>
                  ) : (
                    selectedAttackScenario?.planned_stages.map((stageText, idx) => (
                      <div
                        key={idx}
                        className="p-2.5 rounded-xl bg-slate-900/50 border border-slate-800/80 text-xs text-slate-300 flex items-start gap-2.5"
                      >
                        <span className="font-mono-tech text-[10px] text-slate-500 mt-0.5 tabular-nums">
                          {String(idx + 1).padStart(2, '0')}
                        </span>
                        <span>{stageText}</span>
                      </div>
                    ))
                  )}
                </>
              )}

              {rightTab === 'replay' && (
                <AttackPathReplayPanel
                  runs={attackRuns}
                  activeRun={activeAttackRun}
                  onSelectRun={onSelectAttackRun}
                  onReplayStepChange={onReplayStepChange}
                />
              )}

              {rightTab === 'events' && (
                <>
                  {!activeAttackRun || activeAttackRun.live_events.length === 0 ? (
                    <p className="text-xs text-slate-400 py-8 text-center">
                      Execute a scenario to stream live cross-module security events.
                    </p>
                  ) : (
                    activeAttackRun.live_events.map((evt) => (
                      <div
                        key={evt.event_id}
                        className="p-2.5 rounded-xl bg-slate-900/65 border border-slate-800 space-y-1 text-xs"
                      >
                        <div className="flex items-center justify-between gap-2 text-[10px] font-mono-tech">
                          <span className="text-cyan-300">
                            {MODULE_LABELS[evt.module]} · {evt.event_type}
                          </span>
                          <span className={severityTextColor(evt.severity)}>
                            {evt.severity}
                          </span>
                        </div>
                        <p className="text-[11px] text-slate-200 leading-relaxed">
                          {evt.summary}
                        </p>
                        <div className="text-[10px] font-mono-tech text-slate-500 flex items-center gap-2">
                          <span>{evt.record_id || evt.request_id || evt.event_id}</span>
                          <span aria-hidden="true">·</span>
                          <span>SYNTHETIC</span>
                        </div>
                      </div>
                    ))
                  )}
                </>
              )}

              {rightTab === 'evidence' && (
                <>
                  {!activeAttackRun ? (
                    <p className="text-xs text-slate-400 py-8 text-center">
                      Evidence digests, PROOFLOOP records, and ORACLE ZERO ledger entries appear
                      here after execution.
                    </p>
                  ) : (
                    <div className="space-y-2.5 text-xs">
                      <div className="p-3 rounded-xl bg-slate-900/70 border border-slate-800 space-y-1.5 font-mono-tech text-[11px]">
                        <div className="flex justify-between gap-2">
                          <span className="text-slate-400">Run Digest</span>
                          <span className="text-cyan-300 truncate max-w-[240px]">
                            {activeAttackRun.run_digest}
                          </span>
                        </div>
                        <div className="flex justify-between gap-2">
                          <span className="text-slate-400">Intelligence Analysis</span>
                          <span className="text-slate-200">
                            {activeAttackRun.evidence_refs.intelligence_analysis_id || 'N/A'}
                          </span>
                        </div>
                        <div className="flex justify-between gap-2">
                          <span className="text-slate-400">Requests</span>
                          <span className="text-slate-200 tabular-nums">
                            {activeAttackRun.evidence_refs.request_ids.length}
                          </span>
                        </div>
                        <div className="flex justify-between gap-2">
                          <span className="text-slate-400">Audit Records</span>
                          <span className="text-slate-200 tabular-nums">
                            {activeAttackRun.evidence_refs.audit_record_ids.length}
                          </span>
                        </div>
                        <div className="flex justify-between gap-2">
                          <span className="text-slate-400">PHANTOMNET Incidents</span>
                          <span className="text-rose-300 tabular-nums">
                            {activeAttackRun.evidence_refs.incident_ids.length}
                          </span>
                        </div>
                        <div className="flex justify-between gap-2">
                          <span className="text-slate-400">PROOFLOOP Verifications</span>
                          <span className="text-emerald-300 tabular-nums">
                            {activeAttackRun.evidence_refs.proofloop_verification_ids.length}
                          </span>
                        </div>
                        <div className="flex justify-between gap-2">
                          <span className="text-slate-400">ORACLE ZERO Evidence</span>
                          <span className="text-cyan-300 tabular-nums">
                            {activeAttackRun.evidence_refs.oracle_evidence_ids.length}
                          </span>
                        </div>
                      </div>

                      {activeAttackRun.evidence_refs.audit_digests[0] && (
                        <div className="p-2.5 rounded-xl bg-slate-950/80 border border-slate-800 font-mono-tech text-[10px] text-slate-400 break-all">
                          Latest Audit SHA-256: {activeAttackRun.evidence_refs.audit_digests[0]}
                        </div>
                      )}

                      {activeAttackRun.evidence_refs.proofloop_verification_ids.length > 0 && (
                        <div className="p-2.5 rounded-xl bg-slate-950/80 border border-slate-800 font-mono-tech text-[10px] text-slate-300">
                          PROOFLOOP IDs:{' '}
                          {activeAttackRun.evidence_refs.proofloop_verification_ids.join(', ')}
                        </div>
                      )}

                      {activeAttackRun.evidence_refs.oracle_evidence_ids.length > 0 && (
                        <div className="p-2.5 rounded-xl bg-slate-950/80 border border-slate-800 font-mono-tech text-[10px] text-slate-300 break-all">
                          ORACLE Evidence:{' '}
                          {activeAttackRun.evidence_refs.oracle_evidence_ids.slice(0, 6).join(', ')}
                        </div>
                      )}

                      <div className="grid grid-cols-3 gap-2 pt-1">
                        <button
                          type="button"
                          onClick={() => onNavigateModule('phantomnet')}
                          className="py-2 px-2 rounded-lg bg-rose-500/15 border border-rose-500/40 text-[11px] font-medium text-rose-200 hover:bg-rose-500/25 transition-colors whitespace-nowrap"
                        >
                          PhantomNet
                        </button>
                        <button
                          type="button"
                          onClick={() => onNavigateModule('proofloop')}
                          className="py-2 px-2 rounded-lg bg-cyan-500/15 border border-cyan-500/40 text-[11px] font-medium text-cyan-200 hover:bg-cyan-500/25 transition-colors whitespace-nowrap"
                        >
                          ProofLoop
                        </button>
                        <button
                          type="button"
                          onClick={() => onNavigateModule('evidence')}
                          className="py-2 px-2 rounded-lg bg-indigo-500/15 border border-indigo-500/40 text-[11px] font-medium text-indigo-200 hover:bg-indigo-500/25 transition-colors whitespace-nowrap"
                        >
                          Oracle Vault
                        </button>
                      </div>
                    </div>
                  )}
                </>
              )}
            </div>

            {/* Footer Repeat Shortcut */}
            {activeAttackRun && canExecuteSimulations && (
              <div className="pt-2.5 mt-2 border-t border-slate-800/80 flex items-center justify-between text-[11px] text-slate-400 shrink-0">
                <span>Synthetic provenance verified · Secrets redacted</span>
                <button
                  type="button"
                  disabled={attackRunning}
                  onClick={() =>
                    void onExecuteAttackScenario({
                      scenarioId: activeAttackRun.scenario_id,
                      executeControlledContainment:
                        selectedAttackScenario?.supports_controlled_containment
                          ? containOnRun
                          : undefined,
                    })
                  }
                  className="text-cyan-300 hover:text-cyan-200 flex items-center gap-1 font-medium whitespace-nowrap"
                >
                  <RefreshCw className="w-3 h-3" />
                  <span>Repeat Run</span>
                </button>
              </div>
            )}
          </div>
        ) : (
          /* PRESERVED LEGACY SANDBOX / CUSTOM RIGHT PANEL */
          <div className="pointer-events-auto w-full lg:w-[420px] obsidian-glass rounded-2xl p-4 space-y-3.5 max-h-full overflow-y-auto">
            <div className="flex items-start justify-between gap-2 pb-3 border-b border-slate-800/80">
              <div>
                <p className="text-[11px] font-mono-tech text-slate-400 uppercase">
                  {lastGatewayResponse
                    ? `Request ${lastGatewayResponse.request_id}`
                    : 'Intercepted Payload'}
                </p>
                <h2 className="font-display text-base font-semibold text-slate-100 mt-0.5">
                  {lastGatewayResponse
                    ? `${lastGatewayResponse.agent_id} → ${lastGatewayResponse.resource}`
                    : scenario.title}
                </h2>
              </div>
              {isLegacyComplete ? (
                isLegacyBlocked ? (
                  <ShieldAlert className="w-5 h-5 text-rose-400 shrink-0" />
                ) : (
                  <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0" />
                )
              ) : null}
            </div>

            <div className="p-2.5 rounded-lg bg-slate-950/90 border border-slate-800 font-mono-tech text-[11px] text-cyan-200 break-all">
              {lastGatewayResponse
                ? `${lastGatewayResponse.action.toUpperCase()} ${lastGatewayResponse.resource} · Risk: ${
                    lastGatewayResponse.risk_level
                  }`
                : scenario.actionPayload}
            </div>

            <div className="space-y-2">
              {displaySteps.map((step, idx) => {
                const reached = idx <= stepIndex;
                const current = idx === stepIndex && running;
                return (
                  <div
                    key={`${step.phase}-${idx}`}
                    className={`p-3 rounded-xl border transition-all ${
                      !reached
                        ? 'bg-slate-950/40 border-slate-800/50 opacity-45'
                        : step.passed
                        ? 'bg-slate-900/80 border-emerald-500/35'
                        : 'bg-rose-950/35 border-rose-500/45'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        {!reached ? (
                          <span className="w-4 h-4 rounded-full border border-slate-600 inline-block shrink-0" />
                        ) : step.passed ? (
                          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                        ) : (
                          <XCircle className="w-4 h-4 text-rose-400 shrink-0" />
                        )}
                        <span className="text-xs font-semibold text-slate-100">
                          {step.label}
                        </span>
                      </div>
                      <span className="font-mono-tech text-[10px] text-slate-400 tabular-nums">
                        {current ? 'Evaluating' : reached ? `${step.durationMs}ms` : 'Pending'}
                      </span>
                    </div>
                    {reached && (
                      <p className="text-[11px] text-slate-300 mt-1.5 pl-6">{step.detail}</p>
                    )}
                  </div>
                );
              })}
            </div>

            {stepIndex >= Math.min(3, displaySteps.length - 1) && (
              <div
                className={`p-3.5 rounded-xl border text-xs space-y-2 ${
                  isLegacyBlocked
                    ? 'bg-rose-950/45 border-rose-500/50'
                    : 'bg-emerald-950/35 border-emerald-500/40'
                }`}
              >
                <div className="flex items-center justify-between font-semibold">
                  <span className={isLegacyBlocked ? 'text-rose-300' : 'text-emerald-300'}>
                    {isLegacyBlocked
                      ? 'Decision: DENY · Request Blocked'
                      : 'Decision: ALLOW · Request Authorized'}
                  </span>
                  <span className="font-mono-tech text-[11px] text-slate-300">
                    {displayPolicy.split('·')[0].trim()}
                  </span>
                </div>
                <p className="text-slate-200 leading-relaxed">{displayReason}</p>
                {lastGatewayResponse && (
                  <div className="text-[11px] font-mono-tech text-slate-300 space-y-1 pt-1">
                    <div>Checked: {lastGatewayResponse.modules_checked.join(', ')}</div>
                    <div className="text-[10px] text-slate-400">
                      PhantomNet: {lastGatewayResponse.module_statuses.PHANTOMNET} · ProofLoop:{' '}
                      {lastGatewayResponse.module_statuses.PROOFLOOP}
                    </div>
                  </div>
                )}
                <div className="pt-2 border-t border-white/10 font-mono-tech text-[10px] text-slate-400 truncate">
                  Audit SHA-256: {displayDigest}
                </div>
                {onOpenPhantomNet && selectedScenarioId.startsWith('phantom-') && (
                  <button
                    type="button"
                    onClick={onOpenPhantomNet}
                    className="w-full mt-1 py-1.5 px-3 rounded-lg bg-rose-500/20 border border-rose-400/45 text-[11px] font-semibold text-rose-100 hover:bg-rose-500/30 transition-colors"
                  >
                    Inspect Correlated Incident & Score in PHANTOMNET →
                  </button>
                )}
              </div>
            )}
          </div>
        )}
      </div>
      )}
    </div>
  );
});
